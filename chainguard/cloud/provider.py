"""GitHub App user authorization and verified repository discovery."""
import hashlib
import base64
import re
from urllib.parse import urlencode

import httpx
from ..github import FULL_NAME, API

AUTH = 'https://github.com/login/oauth'
MAX_PAGES=5


class ProviderUnavailable(ValueError):
    pass


def challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')


def numeric_id(value):
    return type(value) is int and 0<value<2**63


def authorization_url(config,state,verifier):
    return AUTH+'/authorize?'+urlencode({'client_id':config.client_id,'redirect_uri':config.callback,
        'state':state,'code_challenge':challenge(verifier),'code_challenge_method':'S256'})


class GitHubProvider:
    def __init__(self,config,transport=None):
        self.config=config
        self.transport=transport

    def client(self):
        return httpx.Client(timeout=12,follow_redirects=False,trust_env=False,transport=self.transport)

    @staticmethod
    def object(response):
        if response.status_code!=200:
            raise ProviderUnavailable('GitHub authorization or API request failed')
        try:
            body=response.json()
        except ValueError as exc:
            raise ProviderUnavailable('Invalid response from GitHub') from exc
        if not isinstance(body,dict):
            raise ProviderUnavailable('Invalid response from GitHub')
        return body

    def exchange(self,code,verifier):
        try:
            with self.client() as client:
                body=self.object(client.post(AUTH+'/access_token',headers={'Accept':'application/json'},
                    data={'client_id':self.config.client_id,'client_secret':self.config.client_credential,
                          'code':code,'redirect_uri':self.config.callback,'code_verifier':verifier}))
                token=body.get('access_token')
                lifetime=body.get('expires_in')
                if not isinstance(token,str) or not re.fullmatch(r'[A-Za-z0-9_]{20,250}',token) or body.get('token_type','').lower()!='bearer':
                    raise ProviderUnavailable('GitHub did not return a user access token')
                # Require expiring tokens; discard refresh token, force periodic reauthorization.
                if type(lifetime) is not int or not 1<=lifetime<=28800:
                    raise ProviderUnavailable('GitHub App must use expiring user access tokens')
                user=self.object(client.get(API+'/user',headers=self.headers(token)))
                uid,login=user.get('id'),user.get('login')
                if not numeric_id(uid) or not isinstance(login,str) or not re.fullmatch(r'[A-Za-z0-9-]{1,100}',login):
                    raise ProviderUnavailable('Invalid GitHub identity')
                return uid,login,token,min(lifetime,3600)
        except httpx.HTTPError as exc:
            raise ProviderUnavailable('GitHub connection failed') from exc

    @staticmethod
    def headers(token):
        return {'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json',
                'X-GitHub-Api-Version':'2022-11-28'}

    def pages(self,client,path,key,token):
        for page in range(1,MAX_PAGES+1):
            response=client.get(API+path,headers=self.headers(token),params={'per_page':100,'page':page})
            body=self.object(response)
            rows=body.get(key)
            if not isinstance(rows,list) or len(rows)>100 or any(not isinstance(x,dict) for x in rows):
                raise ProviderUnavailable('Invalid GitHub discovery data')
            yield from rows
            if 'next' not in response.links:
                return
        raise ProviderUnavailable('Discovery exceeds supported repository or installation limit')

    def repositories(self,token,require_admin=True):
        try:
            with self.client() as client:
                found={}
                installations=list(self.pages(client,'/user/installations','installations',token))
                if len(installations)>20:
                    raise ProviderUnavailable('Too many installations for this workspace')
                for installation in installations:
                    iid=installation.get('id')
                    if not numeric_id(iid):
                        raise ProviderUnavailable('Invalid installation identity')
                    if installation.get('suspended_at'):
                        continue
                    for row in self.pages(client,f'/user/installations/{iid}/repositories','repositories',token):
                        permissions=row.get('permissions')
                        if not isinstance(permissions,dict) or (permissions.get('admin') is not True and (require_admin or permissions.get('pull') is not True)):
                            continue
                        rid,name,branch=row.get('id'),row.get('full_name'),row.get('default_branch')
                        if not numeric_id(rid) or not isinstance(name,str) or not FULL_NAME.fullmatch(name):
                            raise ProviderUnavailable('Invalid repository identity')
                        if not isinstance(branch,str) or not 1<=len(branch)<=250 or any(ord(c)<32 or ord(c)==127 for c in branch):
                            raise ProviderUnavailable('Invalid default branch')
                        if rid in found and found[rid]['installation_id']!=iid:
                            raise ProviderUnavailable('Ambiguous repository installation')
                        found[rid]={'id':rid,'installation_id':iid,'full_name':name,'default_branch':branch,
                                    'private':row.get('private') is True,'admin':permissions.get('admin') is True}
                        if len(found)>500:
                            raise ProviderUnavailable('Workspace discovery exceeds quota')
                return sorted(found.values(),key=lambda x:x['full_name'].lower())
        except httpx.HTTPError as exc:
            raise ProviderUnavailable('GitHub discovery unavailable') from exc

    def resolve_user(self,token,login):
        if not re.fullmatch(r'[A-Za-z0-9-]{1,39}',login):
            raise ProviderUnavailable('Invalid GitHub username')
        try:
            with self.client() as client:
                body=self.object(client.get(API+'/users/'+login,headers=self.headers(token)))
                uid,actual=body.get('id'),body.get('login')
                if not numeric_id(uid) or not isinstance(actual,str) or actual.lower()!=login.lower() or body.get('type')!='User':
                    raise ProviderUnavailable('GitHub user not available')
                return {'id':uid,'login':actual}
        except httpx.HTTPError as exc:
            raise ProviderUnavailable('GitHub user lookup failed') from exc

    def default_head(self,token,repo):
        from urllib.parse import quote
        from ..github import SHA
        try:
            with self.client() as client:
                current=self.object(client.get(API+'/repos/'+repo['full_name'],headers=self.headers(token)))
                if current.get('id')!=repo['id'] or current.get('default_branch')!=repo['default_branch']:
                    raise ProviderUnavailable('Repository identity or default branch changed; refresh')
                response=self.object(client.get(API+'/repos/'+repo['full_name']+'/commits/'+quote(repo['default_branch'],safe=''),
                                                headers=self.headers(token)))
                sha=response.get('sha')
                if not isinstance(sha,str) or not SHA.fullmatch(sha):
                    raise ProviderUnavailable('Invalid default branch commit')
                return sha
        except httpx.HTTPError as exc:
            raise ProviderUnavailable('GitHub branch lookup failed') from exc

    def pull_requests(self,token,repo):
        from .pull_requests import listing
        try:
            with self.client() as client:
                current=self.object(client.get(API+'/repos/'+repo['full_name'],headers=self.headers(token)))
                if current.get('id')!=repo['id']:raise ProviderUnavailable('Repository identity changed')
                return listing(client,API+'/repos/'+repo['full_name']+'/pulls',self.headers(token),repo['id'])
        except (httpx.HTTPError,ValueError) as exc:
            if isinstance(exc,ProviderUnavailable):raise
            raise ProviderUnavailable('GitHub pull request discovery unavailable') from exc

    def pull_request(self,token,repo,number):
        from .pull_requests import target
        if not numeric_id(number):raise ProviderUnavailable('Invalid pull request number')
        try:
            with self.client() as client:
                current=self.object(client.get(API+'/repos/'+repo['full_name'],headers=self.headers(token)))
                if current.get('id')!=repo['id']:raise ProviderUnavailable('Repository identity changed')
                row=self.object(client.get(API+'/repos/'+repo['full_name']+'/pulls/'+str(number),headers=self.headers(token)))
                if row.get('number')!=number:raise ProviderUnavailable('Pull request identity changed')
                return target(row,repo['id'])
        except httpx.HTTPError as exc:
            raise ProviderUnavailable('GitHub pull request lookup failed') from exc

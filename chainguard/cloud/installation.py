"""Short-lived, repository-ID-scoped GitHub App credentials and immutable archives."""
from pathlib import Path
from urllib.parse import urlsplit,quote
import base64
import hashlib
from uuid import UUID
import time
import re

import httpx
import jwt

from ..archive import MAX_UPLOAD
from ..github import API,FULL_NAME,SHA,_headers
from .provider import numeric_id,ProviderUnavailable


class ForkUnavailable(ProviderUnavailable):
    """Fixed diagnostic for a fork requiring fresh or unavailable source evidence."""


class InstallationClient:
    def __init__(self,app_id,key_file,transport=None):
        if not isinstance(app_id,str) or not re.fullmatch(r'[0-9]{1,20}',app_id):
            raise ValueError('Invalid GitHub App ID')
        path=Path(key_file)
        if not path.is_file() or path.stat().st_mode & 0o077:
            raise RuntimeError('GitHub App key must be a private regular file')
        self.app_id,self.key,self.transport=app_id,path.read_bytes(),transport

    def client(self):
        return httpx.Client(timeout=25,follow_redirects=False,trust_env=False,transport=self.transport)

    def scoped(self,client,job,write=False,remediation=False,pull_requests=False,checks=False,head_lookup=False):
        iid,rid=job['github_installation_id'],job['github_repository_id']
        if not numeric_id(iid) or not numeric_id(rid) or not FULL_NAME.fullmatch(job['full_name']) or (not (pull_requests or head_lookup) and not SHA.fullmatch(job['commit_sha'])):
            raise ProviderUnavailable('Invalid stored scan identity')
        t=int(time.time())
        auth=jwt.encode({'iat':t-60,'exp':t+540,'iss':self.app_id},self.key,algorithm='RS256')
        permissions={'contents':'read'}
        if write: permissions['statuses']='write'
        if remediation: permissions={'contents':'write','pull_requests':'write'}
        if pull_requests: permissions['pull_requests']='read'
        if checks: permissions['checks']='write'
        response=client.post(f'{API}/app/installations/{iid}/access_tokens',headers=_headers(auth),
                             json={'repository_ids':[rid],'permissions':permissions})
        if response.status_code!=201:
            raise ProviderUnavailable('Installation credential unavailable')
        body=response.json()
        token=body.get('token')
        if not isinstance(token,str) or not 20<=len(token)<=512:
            raise ProviderUnavailable('Invalid installation credential')
        # Verify the currently accessible repository still has the expected immutable ID.
        repo=client.get(f'{API}/repos/{job["full_name"]}',headers=_headers(token))
        if repo.status_code!=200 or repo.json().get('id')!=rid:
            raise ProviderUnavailable('Repository identity or authorization changed')
        return token

    def open_pull_requests(self,repo):
        from .pull_requests import listing
        try:
            with self.client() as client:
                token=self.scoped(client,repo,pull_requests=True)
                return listing(client,f'{API}/repos/{repo["full_name"]}/pulls',_headers(token),repo['github_repository_id'])
        except (httpx.HTTPError,ValueError) as exc:
            if isinstance(exc,ProviderUnavailable):raise
            raise ProviderUnavailable('Pull request discovery unavailable') from exc

    def default_head(self,repo):
        try:
            with self.client() as client:
                token=self.scoped(client,repo,head_lookup=True)
                prefix=f'{API}/repos/{repo["full_name"]}'
                headers=_headers(token)
                current=client.get(prefix,headers=headers)
                if current.status_code!=200 or current.json().get('id')!=repo['github_repository_id'] or current.json().get('default_branch')!=repo['default_branch']:
                    raise ProviderUnavailable('Default branch or repository identity changed')
                response=client.get(prefix+'/commits/'+quote(repo['default_branch'],safe=''),headers=headers)
                sha=response.json().get('sha') if response.status_code==200 else None
                if not isinstance(sha,str) or not SHA.fullmatch(sha):raise ProviderUnavailable('Invalid default branch head')
                return sha
        except (httpx.HTTPError,ValueError) as exc:
            if isinstance(exc,ProviderUnavailable):raise
            raise ProviderUnavailable('Default branch discovery unavailable') from exc

    def _download(self,client,destination):
        with client.stream('GET',destination) as stream:
            if stream.status_code!=200:
                raise ProviderUnavailable('Archive download failed')
            data=bytearray()
            for chunk in stream.iter_bytes(65536):
                if len(data)+len(chunk)>MAX_UPLOAD:
                    raise ProviderUnavailable('Archive exceeds size limit')
                data.extend(chunk)
            return bytes(data)

    def fork_archive(self,job):
        # The base repository token is used ONLY to verify current PR metadata.
        # Public fork source retrieval is anonymous, immutable, and never follows redirects.
        from .pull_requests import target
        number=job.get('pull_request_number')
        if not numeric_id(number) or job.get('branch_ref')!=f'refs/pull/{number}/head':
            raise ForkUnavailable('Fork pull request identity is invalid')
        with self.client() as client:
            token=self.scoped(client,job,pull_requests=True)
            response=client.get(f'{API}/repos/{job["full_name"]}/pulls/{number}',headers=_headers(token))
            if response.status_code!=200:
                raise ForkUnavailable('Fork pull request metadata unavailable')
            body=response.json()
            pr=target(body,job['github_repository_id'])
            if not pr or not pr['fork'] or pr['number']!=number or pr['commit']!=job['commit_sha']:
                raise ForkUnavailable('Fork head changed; reassess the current pull request')
            head=body['head'].get('repo')
            if not isinstance(head,dict) or head.get('private') is not False or not numeric_id(head.get('id')):
                raise ForkUnavailable('Private or deleted fork cannot be scanned anonymously')
            full_name=head.get('full_name')
            if not isinstance(full_name,str) or not FULL_NAME.fullmatch(full_name) or any(x in ('.','..') for x in full_name.split('/')):
                raise ForkUnavailable('Fork repository identity unavailable')
            # Independently confirm the public repo name still resolves to the same ID.
            with self.client() as anonymous:
                public=anonymous.get(f'{API}/repos/{full_name}',headers={'Accept':'application/vnd.github+json'})
                if public.status_code!=200 or public.json().get('id')!=head['id'] or public.json().get('private') is not False:
                    raise ForkUnavailable('Public fork repository identity changed')
                return self._download(anonymous,f'https://codeload.github.com/{full_name}/zip/{pr["commit"]}')

    def archive(self,job):
        if str(job.get('branch_ref','')).startswith('refs/pull/'):
            return self.fork_archive(job)
        with self.client() as client:
            token=self.scoped(client,job)
            response=client.get(f'{API}/repos/{job["full_name"]}/zipball/{job["commit_sha"]}',headers=_headers(token))
            if response.status_code!=302:
                raise ProviderUnavailable('Commit archive unavailable')
            destination=response.headers.get('location','')
            url=urlsplit(destination)
            if url.scheme!='https' or url.hostname!='codeload.github.com' or url.port is not None or url.username or url.password:
                raise ProviderUnavailable('Untrusted archive redirect')
            return self._download(client,destination)

    def report(self,job,state):
        if state not in ('pending','failure','success'):
            raise ValueError('Invalid commit status')
        with self.client() as client:
            token=self.scoped(client,job,write=True)
            response=client.post(f'{API}/repos/{job["full_name"]}/statuses/{job["commit_sha"]}',
                headers=_headers(token),json={'state':state,'context':'chainguard/cloud-source-assessment',
                  'description':'ChainGuard source assessment: '+state+' (not release authorization)'})
            if response.status_code!=201:
                raise ProviderUnavailable('Commit status delivery failed')

    def report_check(self,job,state,assessment=None):
        """Optional completed check with bounded annotations from verified evidence only."""
        if state not in ('success','failure'):raise ValueError('Invalid check conclusion')
        name='ChainGuard findings'
        findings=assessment.get('findings',[]) if assessment else []
        annotations=[]
        seen=set()
        severity_order={'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3,'INFO':4}
        for f in sorted(findings,key=lambda x:severity_order.get(x.get('severity'),0)):
            path,line,rule=f.get('file'),f.get('line'),f.get('rule')
            if (not isinstance(path,str) or not re.fullmatch(r'[A-Za-z0-9_./-]{3,400}',path)
                or len(path.split('/'))<2 or any(p in ('','.','..') for p in path.split('/'))
                or type(line) is not int or not 1<=line<=2_000_000
                or not isinstance(rule,str) or not re.fullmatch(r'[A-Za-z0-9._:/-]{1,250}',rule)):
                continue
            relative=path.split('/',1)[1]
            level='failure' if f.get('severity') in ('CRITICAL','HIGH','UNKNOWN') else 'warning' if f.get('severity')=='MEDIUM' else 'notice'
            identity=(relative,line,rule)
            if identity in seen:continue
            seen.add(identity)
            annotations.append({'path':relative,'start_line':line,'end_line':line,
                                'annotation_level':level,'message':'Scanner rule: '+rule})
            if len(annotations)>=50:break
        prefix=f'{API}/repos/{job["full_name"]}'
        external=str(UUID(str(job['id'])))
        summary=(f'{len(findings)} recorded findings; {len(annotations)} inline annotations (maximum 50). '
                 'Source assessment only; not release authorization.' if assessment is not None
                 else 'Verified assessment evidence unavailable. Source assessment failed closed.')
        with self.client() as client:
            token=self.scoped(client,job,checks=True)
            headers=_headers(token)
            existing=client.get(prefix+'/commits/'+job['commit_sha']+'/check-runs',headers=headers,
                params={'check_name':name,'filter':'all','per_page':100})
            if existing.status_code!=200 or 'next' in existing.links:
                raise ProviderUnavailable('Unable to verify existing check runs')
            rows=existing.json().get('check_runs',[])
            if not isinstance(rows,list):raise ProviderUnavailable('Invalid check list')
            own=[r for r in rows if r.get('external_id')==external and (r.get('app') or {}).get('id')==int(self.app_id)]
            if own:
                if len(own)!=1 or own[0].get('head_sha')!=job['commit_sha'] or own[0].get('conclusion')!=state or own[0].get('status')!='completed':
                    raise ProviderUnavailable('Existing check run differs from assessment')
                return
            response=client.post(prefix+'/check-runs',headers=headers,json={
                'name':name,'head_sha':job['commit_sha'],'external_id':external,
                'status':'completed','conclusion':state,'output':{'title':'Source assessment: '+state.upper(),
                'summary':summary,'annotations':annotations}})
            if response.status_code!=201:
                raise ProviderUnavailable('Check-run permission unavailable or publication failed')
            published=response.json()
            if published.get('head_sha')!=job['commit_sha'] or published.get('external_id')!=external:
                raise ProviderUnavailable('Check-run identity could not be verified')

    def publish_draft(self,job,task_id,relative,original,candidate,active):
        """Create a single-file draft PR from the approved immutable base; never merge."""
        branch='chainguard/remediation/'+str(UUID(str(task_id)))
        base=job['commit_sha']
        prefix=f'{API}/repos/{job["full_name"]}'
        with self.client() as client:
            token=self.scoped(client,job,remediation=True)
            headers=_headers(token)
            def call(method,path,status,**kwargs):
                if not active():raise ProviderUnavailable('Publication approval no longer active')
                response=client.request(method,prefix+path,headers=headers,**kwargs)
                if response.status_code!=status:raise ProviderUnavailable('GitHub draft operation failed')
                return response.json()
            repo=call('GET','',200)
            rid=job['github_repository_id']
            default=repo.get('default_branch')
            if repo.get('id')!=rid or not isinstance(default,str) or not default or len(default)>250:
                raise ProviderUnavailable('Default branch or repository identity unavailable')
            assessment_ref=job.get('branch_ref','')
            number=job.get('pull_request_number')
            if not isinstance(assessment_ref,str) or not assessment_ref.startswith('refs/heads/'):
                raise ProviderUnavailable('Only same-repository branch heads may receive remediation')
            target_branch=assessment_ref.removeprefix('refs/heads/')
            if (not 1<=len(target_branch)<=250 or any(ord(c)<32 or ord(c)==127 for c in target_branch)
                or target_branch.startswith('chainguard/remediation/')):
                raise ProviderUnavailable('Unsupported remediation target branch')
            if number is None and target_branch!=default:
                raise ProviderUnavailable('Only a default branch or verified open pull request may receive remediation')
            if number is not None and not numeric_id(number):
                raise ProviderUnavailable('Invalid pull request identity')

            def current_head():
                if number is not None:
                    # Re-read the original PR by immutable repo/PR identity. Forks, drafts,
                    # closed PRs, branch retargets and changed commit heads never qualify.
                    from .pull_requests import target
                    current=target(call('GET','/pulls/'+str(number),200),rid)
                    if (not current or current['fork'] or current['draft'] or current['number']!=number
                        or current['branch']!=assessment_ref or current['commit']!=base):
                        raise ProviderUnavailable('Pull request changed; assess the latest head')
                else:
                    current_repo=call('GET','',200)
                    if current_repo.get('id')!=rid or current_repo.get('default_branch')!=target_branch:
                        raise ProviderUnavailable('Default branch changed; assess the latest commit')
                return call('GET','/commits/'+quote(target_branch,safe=''),200).get('sha')
            if current_head()!=base:
                raise ProviderUnavailable('Target branch changed; assess the latest commit')
            path='/contents/'+quote(relative,safe='/')
            def check_file(ref,raw):
                item=call('GET',path,200,params={'ref':ref})
                encoded=item.get('content','')
                expected=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw,usedforsecurity=False).hexdigest()
                if (item.get('type')!='file' or item.get('encoding')!='base64' or item.get('sha')!=expected
                    or base64.b64decode(encoded.replace('\n',''),validate=True)!=raw):
                    raise ProviderUnavailable('GitHub file differs from approved snapshot')
                return expected
            original_sha=check_file(base,original)
            ref=call('POST','/git/refs',201,json={'ref':'refs/heads/'+branch,'sha':base})
            if ref.get('ref')!='refs/heads/'+branch or ref.get('object',{}).get('sha')!=base:
                raise ProviderUnavailable('Unexpected new branch identity')
            changed=call('PUT',path,200,json={'message':'fix: ChainGuard verified security remediation',
                'content':base64.b64encode(candidate).decode(),'sha':original_sha,'branch':branch})
            commit=changed.get('commit',{}).get('sha','')
            if not SHA.fullmatch(commit):raise ProviderUnavailable('Invalid remediation commit')
            committed=call('GET','/git/commits/'+commit,200)
            if [x.get('sha') for x in committed.get('parents',[])]!=[base]:
                raise ProviderUnavailable('Unexpected remediation commit ancestry')
            comparison=call('GET','/compare/'+base+'...'+commit,200)
            files=comparison.get('files',[])
            if comparison.get('total_commits')!=1 or len(files)!=1 or files[0].get('filename')!=relative or files[0].get('status')!='modified':
                raise ProviderUnavailable('Unexpected remediation changes')
            check_file(commit,candidate)
            if current_head()!=base or call('GET','/git/ref/heads/'+quote(branch,safe='/'),200).get('object',{}).get('sha')!=commit:
                raise ProviderUnavailable('Branch changed before draft creation')
            pr=call('POST','/pulls',201,json={'title':'fix: ChainGuard security remediation',
                'body':'AI-proposed source patch, independently scanned and approved for draft review. '
                'Application behavior and repository CI require human verification. No release authorization. '
                'Source assessment: '+str(job['id'])+'; remediation: '+str(task_id),
                'base':target_branch,'head':branch,'draft':True})
            number=pr.get('number')
            if (type(number) is not int or number<1 or pr.get('draft') is not True
                or pr.get('head',{}).get('sha')!=commit or pr.get('base',{}).get('sha')!=base
                or pr.get('head',{}).get('ref')!=branch or pr.get('base',{}).get('ref')!=target_branch
                or pr.get('head',{}).get('repo',{}).get('id')!=rid or pr.get('base',{}).get('repo',{}).get('id')!=rid):
                raise ProviderUnavailable('Draft creation response could not be verified')
            expected='https://github.com/'+job['full_name']+'/pull/'+str(number)
            if pr.get('html_url')!=expected:raise ProviderUnavailable('Unexpected draft URL')
            return expected

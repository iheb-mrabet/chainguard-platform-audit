"""Provider protocol and HTTP trust-boundary tests without live GitHub credentials."""
import base64
import hashlib
import unittest
from urllib.parse import parse_qs,urlsplit
from uuid import uuid4

import httpx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from chainguard.cloud.api import create_app
from chainguard.cloud.config import Config
from chainguard.cloud.provider import GitHubProvider,ProviderUnavailable
from chainguard.cloud.store import EnrollmentConflict


def config():
    return Config('http://127.0.0.1:8002','Iv1_example','example-client-credential',
                  'chainguard-platform',Fernet(Fernet.generate_key()),True)


class MemoryStore:
    """Test double only; runtime always requires PostgreSQL."""
    def __init__(self):
        self.attempts={};self.sessions={};self.repos={};self.ids={}
    def create_attempt(self,state,browser,value,kind="github-login",link_session=None): self.attempts[(state,browser)]=value; self.flow=(kind,link_session)
    def consume_attempt(self,state,browser): return self.attempts.pop((state,browser),None)
    def consume_flow(self,state,browser,provider,previous):
        kind,bound=self.flow
        if not kind.startswith(provider) or (bound and bound!=previous):return None
        value=self.consume_attempt(state,browser)
        return {"flow_kind":kind,"verifier":value} if value else None
    def create_session(self,uid,login,value,credential,expiry,previous=None):
        self.sessions.pop(previous,None)
        self.sessions[value]={'workspace_id':self.ids.setdefault(uid,uuid4()),'github_login':login,
                              'github_user_id':uid,'github_credential':credential}
    def session(self,value): return self.sessions.get(value)
    def logout(self,value): self.sessions.pop(value,None)
    def list_repositories(self,workspace): return list(self.repos.get(workspace,{}).values())
    def enroll(self,workspace,repo):
        if any(repo['id'] in rows for key,rows in self.repos.items() if key!=workspace):
            raise EnrollmentConflict('Cannot enroll')
        self.repos.setdefault(workspace,{})[repo['id']]={'github_repository_id':repo['id'],
            'github_installation_id':repo['installation_id'],'connected_at':'2026-01-01','pr_checks_enabled':False}
    def enroll_many(self,workspace,repos,enabled):
        if any(repo['id'] in rows for repo in repos for key,rows in self.repos.items() if key!=workspace):
            raise EnrollmentConflict('Cannot enroll')
        for repo in repos:
            self.enroll(workspace,repo)
            self.repos[workspace][repo['id']]['pr_checks_enabled']=enabled
    def ready(self):return True
    def set_default_monitor(self,workspace,repo,enabled):
        self.repos[workspace][repo['id']]['default_monitor_enabled']=enabled
        return True
    def set_pr_checks(self,workspace,repo,enabled):
        self.repos[workspace][repo['id']]['pr_checks_enabled']=enabled
        return True
    def change_policy(self,workspace,repo,profile,expected_revision,commit):
        from chainguard.cloud.queue import QueueUnavailable
        row=self.repos[workspace][repo['id']]
        if expected_revision!=row.get('policy_revision',1):raise QueueUnavailable('Policy changed')
        row['policy_revision']=expected_revision+1;row['policy_profile']=profile
        return {**self.schedule(workspace,repo,commit),'policy_revision':row['policy_revision']}

    def schedule_pr(self,workspace,repo,pr):
        self.pr=pr
        return self.schedule(workspace,repo,pr['commit'])
    def disconnect(self,workspace,repo): return bool(self.repos.get(workspace,{}).pop(repo,None))
    def audit(self,workspace): return []
    def schedule(self,workspace,repo,commit):
        if repo['id'] not in self.repos.get(workspace,{}):
            from chainguard.cloud.queue import QueueUnavailable
            raise QueueUnavailable('Connect repository first')
        self.scheduled=(workspace,repo['id'],commit)
        return {'id':str(uuid4()),'status':'queued'}
    def retry_scan(self,workspace,identifier,accessible):return None
    def list_scans(self,workspace,accessible): return []
    def get_scan(self,workspace,identifier,accessible): return None
    def posture(self,workspace,accessible):return {"repositories":[]}
    def vulnerability_history(self,workspace,rid,accessible):return None


class CloudTests(unittest.TestCase):
    def setUp(self):
        self.config=config();self.store=MemoryStore();self.calls=[]
        self.repo={'id':9007199254740993,'full_name':'owner/private','default_branch':'main',
                   'permissions':{'admin':True},'private':True}
        self.visible=True
        def handler(req):
            self.calls.append(req)
            if req.url.path=='/login/oauth/access_token':
                body=parse_qs(req.content.decode());self.assertEqual(body['redirect_uri'],[self.config.callback])
                self.assertIn('code_verifier',body)
                self.assertEqual(req.url.host,'github.com')
                return httpx.Response(200,json={'access_token':'fixture_'+('x'*24),'expires_in':28800,'token_type':'bearer'})
            if req.url.path=='/user':
                return httpx.Response(200,json={'id':27,'login':'owner'})
            if req.url.path=='/user/installations':
                return httpx.Response(200,json={'installations':[{'id':11,'suspended_at':None},{'id':12,'suspended_at':'2026-01-01'}]})
            if req.url.path=='/user/installations/11/repositories':
                rows=[self.repo,{'id':43,'full_name':'owner/no-admin','default_branch':'main','permissions':{'admin':False,'pull':True}}] if self.visible else []
                return httpx.Response(200,json={'repositories':rows})
            if req.url.path=='/repos/owner/private':
                return httpx.Response(200,json={'id':self.repo['id'],'default_branch':'main'})
            if req.url.path in ('/repos/owner/private/pulls','/repos/owner/private/pulls/42','/repos/owner/private/pulls/43'):
                pr={'number':42,'state':'open','draft':False,'title':'Fix source','base':{'repo':{'id':self.repo['id']}},
                    'head':{'repo':{'id':self.repo['id']},'sha':'b'*40,'ref':'feature'}}
                fork={**pr,'number':43,'head':{**pr['head'],'repo':{'id':999}}}
                return httpx.Response(200,json=[pr,fork] if req.url.path.endswith('/pulls') else fork if req.url.path.endswith('/43') else pr)
            if req.url.path=='/repos/owner/private/commits/main':
                return httpx.Response(200,json={'sha':'a'*40})
            raise AssertionError('Unexpected external request')
        provider=GitHubProvider(self.config,httpx.MockTransport(handler))
        self.client=TestClient(create_app(self.config,self.store,provider),base_url=self.config.origin,follow_redirects=False)
        self.origin={'Origin':self.config.origin}

    def sign_in(self):
        response=self.client.get('/auth/github')
        self.assertEqual(response.status_code,303)
        state=parse_qs(urlsplit(response.headers['location']).query)['state'][0]
        self.assertEqual(parse_qs(urlsplit(response.headers['location']).query)['code_challenge_method'],['S256'])
        browser=self.client.cookies.get(self.config.oauth_cookie)
        verifier=self.config.cipher.decrypt(self.store.attempts[(state,browser)])
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).decode().rstrip('=')
        self.assertEqual(parse_qs(urlsplit(response.headers['location']).query)['code_challenge'],[challenge])
        result=self.client.get('/auth/github/callback',params={'state':state,'code':'test-code'})
        self.assertEqual(result.status_code,303)
        self.assertIn('HttpOnly',result.headers['set-cookie'])
        self.assertEqual(result.headers['location'],'/')
        return state,browser

    def test_auth_pkce_encryption_logout_and_replay(self):
        self.assertEqual(self.client.get('/api/me').status_code,401)
        state,browser=self.sign_in()
        principal=self.store.sessions[self.client.cookies.get(self.config.session_cookie)]
        self.assertNotIn(b'fixture_',principal['github_credential'])
        self.assertEqual(self.client.get('/api/me').json()['github_login'],'owner')
        self.client.cookies.set(self.config.oauth_cookie,browser)
        self.assertEqual(self.client.get('/auth/github/callback',params={'state':state,'code':'test-code'}).status_code,400)
        self.assertEqual(self.client.post('/api/logout').status_code,403)
        self.assertEqual(self.client.post('/api/logout',headers=self.origin).status_code,200)
        self.assertEqual(self.client.get('/api/me').status_code,401)

    def test_browser_binding_and_no_callback_reuse(self):
        response=self.client.get('/auth/github')
        state=parse_qs(urlsplit(response.headers['location']).query)['state'][0]
        self.client.cookies.clear()
        self.assertEqual(self.client.get('/auth/github/callback',params={'state':state,'code':'test-code'}).status_code,400)
        self.assertFalse(self.calls)

    def test_discovery_admin_only_csrf_stale_access_and_ids(self):
        self.sign_in()
        available=self.client.get('/api/repositories').json()['available']
        self.assertEqual([x['id'] for x in available],[str(self.repo['id'])])
        path='/api/repositories/'+str(self.repo['id'])
        self.assertEqual(self.client.post(path,headers={'Origin':'https://attacker.invalid'}).status_code,403)
        self.assertEqual(self.client.post('/api/repositories/43',headers=self.origin).status_code,404)
        self.assertEqual(self.client.post(path,headers=self.origin).status_code,201)
        self.assertTrue(self.client.get('/api/repositories').json()['repositories'][0]['accessible'])
        self.visible=False
        result=self.client.get('/api/repositories').json()['repositories'][0]
        self.assertFalse(result['accessible'])
        self.assertNotIn('full_name',result)
        self.assertEqual(self.client.delete(path,headers=self.origin).status_code,200)
        self.assertEqual(self.client.delete(path,headers=self.origin).status_code,404)

    def test_readiness_and_default_monitor_access(self):
        self.assertEqual(self.client.get('/readyz').status_code,200)
        from unittest.mock import patch
        with patch.object(self.store,'ready',return_value=False):
            self.assertEqual(self.client.get('/readyz').status_code,503)
        self.sign_in()
        path='/api/repositories/'+str(self.repo['id'])
        self.assertEqual(self.client.post(path,headers=self.origin).status_code,201)
        url=path+'/default-monitor'
        self.assertEqual(self.client.post(url,json={'enabled':True}).status_code,403)
        self.assertEqual(self.client.post(url,json={'enabled':True},headers=self.origin).json(),{'enabled':True})
        self.assertEqual(self.client.get('/api/posture').status_code,200)
        self.visible=False
        self.assertEqual(self.client.post(url,json={'enabled':False},headers=self.origin).status_code,404)
        self.assertEqual(self.client.get(path+'/vulnerabilities').status_code,404)

    def test_team_read_access_does_not_grant_repository_administration(self):
        self.sign_in()
        from unittest.mock import patch
        personal=self.store.sessions[self.client.cookies.get(self.config.session_cookie)]['workspace_id']
        team=uuid4()
        access={'id':team,'name':'Engineering','kind':'team','role':'admin'}
        headers={**self.origin,'X-CG-Workspace':str(team)}
        with patch.object(self.store,'workspace_access',create=True,return_value=access),patch.object(self.store,'list_repositories',return_value=[{'github_repository_id':43,'github_installation_id':11,'connected_at':'2026-01-01'}]):
            rows=self.client.get('/api/repositories',headers=headers).json()
            self.assertEqual(rows['repositories'][0]['id'],'43')
            self.assertFalse(rows['repositories'][0]['admin'])
            self.assertNotIn('43',[r['id'] for r in rows['available']])
            self.assertEqual(self.client.post('/api/repositories/43/policy',headers=headers,json={'profile':'strict','revision':1}).status_code,404)
            self.assertEqual(self.client.post('/api/repositories/43',headers=headers).status_code,404)

    def test_workspace_selection_role_and_revoked_access(self):
        from unittest.mock import patch
        self.sign_in()
        personal=self.store.sessions[self.client.cookies.get(self.config.session_cookie)]['workspace_id']
        team=uuid4()
        access={'id':team,'name':'Engineering','kind':'team','role':'viewer'}
        headers={**self.origin,'X-CG-Workspace':str(team)}
        with patch.object(self.store,'workspace_access',create=True,side_effect=lambda actor,wid:access if actor==personal and wid==team else None),patch.object(self.store,'list_repositories',return_value=[]):
            me=self.client.get('/api/me',headers=headers)
            self.assertEqual(me.status_code,200)
            self.assertEqual(me.json()['role'],'viewer')
            self.assertEqual(me.json()['workspace_id'],str(team))
            path='/api/repositories/'+str(self.repo['id'])
            self.assertEqual(self.client.post(path+'/scan',headers=headers).status_code,403)
            self.assertEqual(self.client.post(path+'/policy',headers=headers,json={'profile':'strict','revision':1}).status_code,403)
            self.assertEqual(self.client.delete(path,headers=headers).status_code,403)
            self.assertEqual(self.client.post('/api/team/invitations',headers=headers,json={'github_login':'example','role':'admin'}).status_code,403)
            self.assertEqual(self.client.get('/api/me',headers={**headers,'X-CG-Workspace':str(uuid4())}).status_code,403)
            access['role']='analyst'
            self.assertEqual(self.client.post(path+'/policy',headers=headers,json={'profile':'strict','revision':1}).status_code,403)
            access['role']='admin'
            self.assertEqual(self.client.post('/api/team/invitations',headers=headers,json={'github_login':'example','role':'admin'}).status_code,403)
            self.assertEqual(self.client.get('/api/me').json()['workspace_id'],str(personal))
        with patch.object(self.store,'workspace_access',create=True,return_value=None):
            self.assertEqual(self.client.get('/api/me',headers=headers).status_code,403)
            self.assertEqual(self.client.get('/api/scans/'+str(uuid4())+'/evidence?workspace='+str(team)).status_code,403)

    def test_no_legacy_api_or_workspace_override(self):
        self.sign_in()
        self.assertEqual(self.client.get('/api/jobs').status_code,404)
        self.assertEqual(self.client.get('/api/repositories?workspace_id='+str(uuid4())).json()['repositories'],[])
        self.assertEqual(self.client.get('/',headers={'Host':'evil.invalid'}).status_code,400)

    def test_hosted_requires_https(self):
        with self.assertRaises(ValueError):
            Config('http://example.org','Iv1_example','example-client-credential','app',Fernet(Fernet.generate_key()))
        hosted=Config('https://security.example.org','Iv1_example','example-client-credential','app',Fernet(Fernet.generate_key()))
        self.assertTrue(hosted.session_cookie.startswith('__Host-'))

    def test_non_expiring_tokens_rejected(self):
        provider=GitHubProvider(self.config,httpx.MockTransport(lambda req:httpx.Response(200,json={
            'access_token':'fixture_'+('x'*24),'token_type':'bearer'})))
        with self.assertRaises(ProviderUnavailable): provider.exchange('code','verifier')

    def test_manual_scan_exact_head_and_no_cross_tenant_detail(self):
        self.sign_in()
        path='/api/repositories/'+str(self.repo['id'])
        self.assertEqual(self.client.post(path+'/scan',headers=self.origin).status_code,409)
        self.client.post(path,headers=self.origin)
        self.assertEqual(self.client.post(path+'/scan',headers=self.origin).status_code,202)
        self.assertEqual(self.store.scheduled[1:],(self.repo['id'],'a'*40))
        self.assertEqual(self.client.get('/api/scans/'+str(uuid4())).status_code,404)
        retry='/api/scans/'+str(uuid4())+'/retry'
        self.assertEqual(self.client.post(retry).status_code,403)
        self.assertEqual(self.client.post(retry,headers=self.origin).status_code,404)
        self.visible=False
        self.assertEqual(self.client.post(path+'/scan',headers=self.origin).status_code,404)

    def test_dependency_resolution_consent_and_inventory_access(self):
        from unittest.mock import patch
        from hashlib import sha256
        from chainguard.cloud.queue import REQUIRED_SCANNERS
        self.sign_in()
        scan_id=uuid4()
        rid=self.repo['id']
        stages=[{'scanner':s,'status':'complete'} for s in REQUIRED_SCANNERS-{'trivy'}]
        stages.append({'scanner':'trivy','status':'incomplete','diagnostic':'dependency_inventory_missing','manifest_families':['python']})
        row={'id':scan_id,'github_repository_id':rid,'github_installation_id':11,'status':'completed',
             'delivery_state':'sent','result':{'signed_evidence':{'fixture':True},'scans':stages,'findings':[]}}
        self.store.get_scan=lambda workspace,identifier,accessible:row if identifier==scan_id and accessible.get(rid)==11 else None
        self.store.resolve_scan=lambda workspace,identifier,accessible: {'id':str(uuid4()),'status':'queued'} if identifier==scan_id and accessible.get(rid)==11 else None
        url='/api/scans/'+str(scan_id)
        with patch.dict('os.environ',{'CG_PYTHON_RESOLVER_IMAGE':'example/uv@sha256:'+'a'*64}):
            self.assertTrue(self.client.get(url).json()['resolution_available'])
            self.assertEqual(self.client.post(url+'/resolve-dependencies?consent=true').status_code,403)
            self.assertEqual(self.client.post(url+'/resolve-dependencies',headers=self.origin).status_code,400)
            self.assertEqual(self.client.post(url+'/resolve-dependencies?consent=true',headers=self.origin).status_code,202)
            self.assertEqual(self.client.get(url+'/dependency-inventory').status_code,404)
            pins='example==1.0\n'
            row['result']['dependency_resolution']={'state':'scanned','pins':pins,'pins_sha256':sha256(pins.encode()).hexdigest()}
            response=self.client.get(url+'/dependency-inventory')
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.text,pins)
            row['result']['dependency_resolution']['pins_sha256']='bad'
            self.assertEqual(self.client.get(url+'/dependency-inventory').status_code,409)
            self.visible=False
            self.assertEqual(self.client.post(url+'/resolve-dependencies?consent=true',headers=self.origin).status_code,404)
            self.assertEqual(self.client.get(url+'/dependency-inventory').status_code,404)

    def test_batch_onboarding_pr_access_and_exact_head(self):
        self.sign_in()
        rid=str(self.repo['id'])
        path='/api/repositories/'+rid
        selection='/api/repositories/connect'
        valid={'repository_ids':[rid],'pr_checks_enabled':True}
        self.assertEqual(self.client.post(selection,json=valid).status_code,403)
        self.assertEqual(self.client.post(selection,headers=self.origin,json={'repository_ids':[self.repo['id']]}).status_code,422)
        self.assertEqual(self.client.post(selection,headers=self.origin,json={'repository_ids':[rid,'43']}).status_code,404)
        self.assertEqual(self.client.get('/api/repositories').json()['repositories'],[])
        self.assertEqual(self.client.get(path+'/pull-requests').status_code,404)
        self.assertEqual(self.client.post(selection,headers=self.origin,json=valid).status_code,201)
        self.assertTrue(self.client.get('/api/repositories').json()['repositories'][0]['pr_checks_enabled'])
        self.assertEqual(self.client.post(path+'/pr-checks',headers=self.origin,json={'enabled':False}).status_code,200)
        self.assertFalse(self.client.get('/api/repositories').json()['repositories'][0]['pr_checks_enabled'])
        prs=self.client.get(path+'/pull-requests').json()['pull_requests']
        self.assertEqual([pr['number'] for pr in prs],[42,43])
        self.assertTrue(prs[1]['fork'])
        self.assertEqual(self.client.post(path+'/pull-requests/43/scan',headers=self.origin).status_code,202)
        self.assertEqual(self.client.post(path+'/pull-requests/42/scan',headers=self.origin).status_code,202)
        self.assertEqual(self.store.pr['commit'],'b'*40)
        self.assertEqual(self.store.pr['branch'],'refs/heads/feature')
        self.visible=False
        self.assertEqual(self.client.get(path+'/pull-requests').status_code,404)
        self.assertEqual(self.client.post(path+'/pull-requests/42/scan',headers=self.origin).status_code,404)

    def test_policy_change_requires_current_admin_and_csrf(self):
        self.sign_in()
        path='/api/repositories/'+str(self.repo['id'])
        settings={'profile':'strict','revision':1}
        self.assertEqual(self.client.post(path+'/policy',headers=self.origin,json=settings).status_code,404)
        self.client.post(path,headers=self.origin)
        self.assertEqual(self.client.post(path+'/policy',json=settings).status_code,403)
        self.assertEqual(self.client.post(path+'/policy',headers=self.origin,json={'profile':'relaxed','revision':1}).status_code,422)
        self.assertEqual(self.client.post(path+'/policy',headers=self.origin,json=settings).status_code,202)
        self.assertEqual(self.store.scheduled[1:],(self.repo['id'],'a'*40))
        repo=self.client.get('/api/repositories').json()['repositories'][0]
        self.assertEqual((repo['policy_profile'],repo['policy_revision']),('strict',2))
        self.assertEqual(self.client.post(path+'/policy',headers=self.origin,json=settings).status_code,409)
        self.visible=False
        self.assertEqual(self.client.post(path+'/policy',headers=self.origin,json={'profile':'standard','revision':2}).status_code,404)

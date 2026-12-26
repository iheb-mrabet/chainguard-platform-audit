"""Webhook, token scoping and worker evidence contracts (no live external API)."""
import hashlib
import hmac
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from chainguard.cloud.ingress import create_app,event_data
from chainguard.cloud.installation import InstallationClient
from chainguard.cloud.worker import process_one,status_for,deliver_one
from chainguard.evidence import generate,verify
from chainguard.cloud.provider import ProviderUnavailable
from chainguard.cloud.queue import retryable_scan,REQUIRED_SCANNERS


class CloudPipelineTests(unittest.TestCase):
    def test_retry_eligibility_fail_closed(self):
        stages=[{'scanner':s,'status':'complete'} for s in REQUIRED_SCANNERS]
        complete={'status':'completed','delivery_state':'sent','assessment_attempt':1,
                  'result':{'signed_evidence':{'fixture':True},'scans':stages,'outcome':'DENY'}}
        self.assertFalse(retryable_scan(complete))
        incomplete={**complete,'result':{**complete['result'],'scans':stages[:-1]}}
        self.assertTrue(retryable_scan(incomplete))
        self.assertFalse(retryable_scan({**incomplete,'assessment_attempt':3}))
        self.assertTrue(retryable_scan({**incomplete,'assessment_attempt':8,'retry_count':0}))
        self.assertFalse(retryable_scan({**incomplete,'assessment_attempt':10,'retry_count':2}))
        self.assertFalse(retryable_scan({**incomplete,'delivery_state':'pending'}))
        self.assertFalse(retryable_scan({**incomplete,'latest_attempt':False}))
        self.assertFalse(retryable_scan({**incomplete,'status':'running'}))

    def test_dependency_inventory_gap_is_not_a_retryable_crash(self):
        from chainguard.cloud.remediation_queue import preview_evidence,complete_evidence
        scans=[{'scanner':s,'status':'complete'} for s in REQUIRED_SCANNERS-{'trivy'}]
        scans.append({'scanner':'trivy','status':'incomplete','diagnostic':'dependency_inventory_missing'})
        row={'status':'completed','delivery_state':'sent','assessment_attempt':1,
             'result':{'signed_evidence':{'fixture':True},'scans':scans,'outcome':'DENY'}}
        self.assertFalse(retryable_scan(row))
        self.assertTrue(preview_evidence(scans))
        self.assertFalse(complete_evidence(scans))
        self.assertFalse(preview_evidence(scans[:-1]))
        for stage in scans[:-1]:
            stage['status']='error'
            self.assertFalse(preview_evidence(scans))
            stage['status']='complete'
        scans[-1]['status']='error'
        self.assertFalse(preview_evidence(scans))

    def test_webhook_signature_dispatch_and_no_legacy_api(self):
        credential='example-'+('a'*32)
        class Ingress:
            def __init__(self):self.events=[]
            def accept(self,delivery,digest,event):
                self.events.append((delivery,digest,event));return 'accepted'
        store=Ingress()
        client=TestClient(create_app(store,credential,'testserver'))
        payload={'installation':{'id':7},'repository':{'id':8,'full_name':'untrusted/name'},
                 'after':'a'*40,'ref':'refs/heads/main'}
        data=json.dumps(payload).encode()
        headers={'X-GitHub-Delivery':'test-1','X-GitHub-Event':'push'}
        self.assertEqual(client.post('/api/webhooks/github',content=data,headers=headers).status_code,401)
        self.assertFalse(store.events)
        headers['X-Hub-Signature-256']='sha256='+hmac.new(credential.encode(),data,hashlib.sha256).hexdigest()
        self.assertEqual(client.post('/api/webhooks/github',content=data,headers=headers).status_code,202)
        self.assertEqual(store.events[0][2],{'action':'push','installation':7,'repository':8,'commit':'a'*40,'branch':'refs/heads/main'})
        self.assertEqual(client.get('/api/me').status_code,404)
        self.assertEqual(event_data('push',json.dumps({**payload,'ref':'refs/tags/v1'}))['action'],'ignore')
        self.assertEqual(event_data('installation',json.dumps({'installation':{'id':7},'action':'deleted'}))['action'],'revoke_installation')

    def test_token_scoping_and_no_token_on_redirect(self):
        with TemporaryDirectory() as d:
            path=Path(d)/'app-key.pem'
            key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            path.chmod(0o600)
            def handler(request):
                if request.url.path=='/app/installations/7/access_tokens':
                    body=json.loads(request.content)
                    self.assertEqual(body['permissions'],{'contents':'read'})
                    self.assertIn(body['repository_ids'],([8],[9]))
                    return httpx.Response(201,json={'token':'fixture_'+('x'*24)})
                if request.url.path=='/repos/owner/repo':
                    return httpx.Response(200,json={'id':8})
                if '/zipball/' in request.url.path:
                    return httpx.Response(302,headers={'Location':'https://codeload.github.com/owner/repo/zip/commit'})
                self.assertEqual(request.url.host,'codeload.github.com')
                self.assertNotIn('Authorization',request.headers)
                return httpx.Response(200,content=b'PKfixture')
            app=InstallationClient('12345',path,httpx.MockTransport(handler))
            job={'github_installation_id':7,'github_repository_id':8,'full_name':'owner/repo','commit_sha':'a'*40}
            self.assertEqual(app.archive(job),b'PKfixture')
            with self.assertRaises(ProviderUnavailable):app.archive({**job,'github_repository_id':9})

    def test_public_fork_archive_uses_no_credentials_and_validates_live_head(self):
        from chainguard.cloud.installation import ForkUnavailable
        with TemporaryDirectory() as d:
            path=Path(d)/'app-key.pem'
            key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            path.chmod(0o600)
            head={'id':9,'full_name':'contributor/project','private':False}
            pr={'number':42,'state':'open','base':{'repo':{'id':8}},
                'head':{'repo':head,'sha':'b'*40,'ref':'feature'}}
            downloads=[]
            def handler(request):
                if request.url.path=='/app/installations/7/access_tokens':
                    self.assertEqual(json.loads(request.content),{'repository_ids':[8],
                        'permissions':{'contents':'read','pull_requests':'read'}})
                    return httpx.Response(201,json={'token':'fixture_'+('x'*24)})
                if request.url.path=='/repos/owner/repo':
                    return httpx.Response(200,json={'id':8})
                if request.url.path=='/repos/owner/repo/pulls/42':
                    self.assertIn('Authorization',request.headers)
                    return httpx.Response(200,json=pr)
                self.assertNotIn('Authorization',request.headers)
                if request.url.path=='/repos/contributor/project':
                    return httpx.Response(200,json={'id':9,'private':False})
                self.assertEqual(str(request.url),'https://codeload.github.com/contributor/project/zip/'+'b'*40)
                downloads.append(str(request.url))
                return httpx.Response(200,content=b'PKfixture')
            app=InstallationClient('12345',path,httpx.MockTransport(handler))
            job={'github_installation_id':7,'github_repository_id':8,'full_name':'owner/repo','commit_sha':'b'*40,
                 'branch_ref':'refs/pull/42/head','pull_request_number':42}
            self.assertEqual(app.archive(job),b'PKfixture')
            with self.assertRaises(ForkUnavailable):app.archive({**job,'commit_sha':'c'*40})
            head['private']=True
            with self.assertRaises(ForkUnavailable):app.archive(job)
            head['private']=False;head['full_name']='../../unsafe'
            with self.assertRaises(ForkUnavailable):app.archive(job)
            self.assertEqual(len(downloads),1)

    def test_signed_worker_result_and_tenant_binding(self):
        job={'id':uuid4(),'workspace_id':uuid4(),'enrollment_id':uuid4(),'github_repository_id':8,
             'github_installation_id':7,'commit_sha':'a'*40,'full_name':'owner/repo'}
        class Queue:
            def claim(self):return job
            def active(self,_):return True
            def finish(self,j,result,source):
                self.result={**j,'result':result,'source_sha256':source}
                return True
            def claim_delivery(self):return self.result
            def delivered(self,j,success):self.sent=success
        class GitHub:
            def __init__(self):self.states=[]
            def report(self,j,state):self.states.append(state)
            def archive(self,j):return b'PKfixture'
        store=Queue();github=GitHub()
        with TemporaryDirectory() as d:
            key=Path(d)/'key.pem';public=Path(d)/'public.pem';generate(key,public)
            result={'outcome':'ALLOW','release_authorized':False,'policy_version':'0.2.0','findings':[]}
            self.assertTrue(process_one(store,github,key,scanner=lambda *args:result))
            self.assertTrue(verify(store.result['result']['signed_evidence'],public))
            self.assertEqual(status_for(store.result,public),'success')
            self.assertEqual(status_for({**store.result,'workspace_id':uuid4()},public),'failure')
            self.assertEqual(status_for({**store.result,'source_sha256':'b'*64},public),'failure')
            self.assertTrue(deliver_one(store,github,public))
            self.assertEqual(github.states,['pending','success'])
            self.assertTrue(store.sent)

    def test_pull_request_discovery_and_webhook_scope(self):
        from chainguard.cloud.discovery import cycle
        pull={'number':42,'state':'open','draft':False,'base':{'repo':{'id':8}},
              'head':{'repo':{'id':8},'sha':'b'*40,'ref':'feature'}}
        payload={'installation':{'id':7},'repository':{'id':8},'action':'synchronize','pull_request':pull}
        event=event_data('pull_request',json.dumps(payload))
        self.assertEqual(event,{'action':'pull_request','installation':7,'repository':8,'commit':'b'*40,'branch':'refs/heads/feature','number':42})
        self.assertEqual(event_data('pull_request',json.dumps({**payload,'pull_request':{**pull,'draft':True}})),{'action':'ignore'})
        fork={**pull,'head':{**pull['head'],'repo':{'id':9}}}
        self.assertEqual(event_data('pull_request',json.dumps({**payload,'pull_request':fork})),{**event,'branch':'refs/pull/42/head'})
        class Store:
            def __init__(self):self.scheduled=[]
            def repositories(self,after):return [{'github_repository_id':8}]
            def schedule(self,repo,pr):self.scheduled.append(pr['number'])
        class GitHub:
            def open_pull_requests(self,repo):return [{'number':42,'draft':False},{'number':43,'draft':True}]
        store=Store()
        self.assertEqual(cycle(store,GitHub()),0)
        self.assertEqual(store.scheduled,[42])

    def test_check_runs_are_scoped_bounded_and_idempotent(self):
        with TemporaryDirectory() as d:
            key=Path(d)/'app-key.pem'
            key.write_bytes(rsa.generate_private_key(public_exponent=65537,key_size=2048).private_bytes(
                serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            key.chmod(0o600)
            published=[]
            job={'id':uuid4(),'github_installation_id':7,'github_repository_id':8,'full_name':'owner/repo','commit_sha':'a'*40}
            def respond(req):
                if req.url.path=='/app/installations/7/access_tokens':
                    self.assertEqual(json.loads(req.content)['permissions'],{'contents':'read','checks':'write'})
                    self.assertEqual(json.loads(req.content)['repository_ids'],[8])
                    return httpx.Response(201,json={'token':'fixture_'+('x'*24)})
                if req.url.path=='/repos/owner/repo':
                    return httpx.Response(200,json={'id':8})
                if req.method=='GET' and req.url.path.endswith('/check-runs'):
                    return httpx.Response(200,json={'check_runs':published})
                if req.method=='POST' and req.url.path.endswith('/check-runs'):
                    data=json.loads(req.content);annotations=data['output']['annotations']
                    self.assertEqual(len(annotations),50)
                    self.assertTrue(all(a['path']=='src/a.py' for a in annotations))
                    self.assertNotIn('private-source-data',json.dumps(data))
                    self.assertEqual(data['head_sha'],job['commit_sha'])
                    published.append({**data,'app':{'id':12345}})
                    return httpx.Response(201,json=published[-1])
                raise AssertionError('Unexpected provider request')
            app=InstallationClient('12345',key,httpx.MockTransport(respond))
            findings=[{'file':'archive/src/a.py','line':i,'rule':'test-rule','severity':'HIGH','message':'private-source-data'} for i in range(1,60)]
            findings.insert(0,{'file':'archive/../unsafe','line':1,'rule':'test-rule','severity':'CRITICAL'})
            app.report_check(job,'failure',{'findings':findings})
            app.report_check(job,'failure',{'findings':findings})
            self.assertEqual(len(published),1)

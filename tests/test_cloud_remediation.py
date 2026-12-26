"""Signed source repair, independent policy and draft publication contracts."""
import base64
import hashlib
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock,patch
from uuid import uuid4
import zipfile

import httpx
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from chainguard.evidence import generate,sign,verify,canonical
from chainguard.cloud.worker import binding
from chainguard.cloud.repair import (PROPOSAL_SCHEMA,ALL_SCANNERS,RepairError,sha,select,apply,validate_candidate,verify_target,verified_source)
from chainguard.cloud.repair_model import suggest,suggest_local,suggest_groq,operator_config
from chainguard.cloud.remediator import process_one,publish
from chainguard.cloud.installation import InstallationClient
from chainguard.cloud.provider import ProviderUnavailable
from chainguard.cloud.api import create_app
from tests.test_cloud import config

PATH='owner-repo-commit/app.py'
SOURCE=b'def parse(text):\n    return '+b'ev'+b'al(text)\n'
REPLACEMENT='    return int(text)\n'
FINDING={'scanner':'baseline-code','rule':'unsafe-call','severity':'HIGH','category':'code','file':PATH,'line':2}
RESPONSE={'replacement':REPLACEMENT,'rationale':'Parse the input as an integer, without dynamic execution.','verification':'Test integer strings and invalid input.'}


def archive(source=SOURCE):
    out=BytesIO()
    with zipfile.ZipFile(out,'w') as z:
        z.writestr(PATH,source)
        z.writestr('owner-repo-commit/README.md','Project documentation')
    return out.getvalue()


def assessment(findings):
    return {'outcome':'DENY' if findings else 'ALLOW','release_authorized':False,
        'policy_version':'0.4.0','findings':findings,'scans':[{'scanner':s,'status':'complete','findings':0} for s in sorted(ALL_SCANNERS)]}


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.private=Path(self.tmp.name)/'key.pem';self.public=Path(self.tmp.name)/'public.pem'
        generate(self.private,self.public)
        self.repair_key=Path(self.tmp.name)/'repair.pem';self.repair_public=Path(self.tmp.name)/'repair-public.pem'
        generate(self.repair_key,self.repair_public)
        self.blob=archive()
        result=assessment([FINDING])
        self.job={'id':uuid4(),'workspace_id':uuid4(),'enrollment_id':uuid4(),'github_repository_id':8,
            'github_installation_id':7,'commit_sha':'a'*40,'full_name':'owner/repo','branch_ref':'refs/heads/main',
            'status':'completed','source_sha256':sha(self.blob)}
        envelope=sign({**binding(self.job),'source_sha256':self.job['source_sha256'],'assessment':result,
            'outcome':result['outcome'],'release_authorized':False,'result_sha256':sha(canonical(result))},self.private)
        self.job['result']={**result,'signed_evidence':envelope}
        self.task={'id':uuid4(),'finding_index':0,'status':'generating','lease_id':uuid4()}
        self.store=Mock();self.store.claim.return_value={'scan':self.job,'task':self.task}
        self.store.active.return_value=True
        self.github=Mock();self.github.archive.return_value=self.blob
        self.provider=Mock(return_value=RESPONSE)
        self.scanner=Mock(return_value=assessment([]))

    def test_internal_pull_request_is_bound_to_signed_source_evidence(self):
        job={**self.job,'branch_ref':'refs/heads/feature','pull_request_number':9}
        with self.assertRaises(RepairError):verified_source(job,self.public)
        result=assessment([FINDING])
        envelope=sign({**binding(job),'source_sha256':job['source_sha256'],'assessment':result,
            'outcome':result['outcome'],'release_authorized':False,'result_sha256':sha(canonical(result))},self.private)
        job['result']={**result,'signed_evidence':envelope}
        verified_source(job,self.public)
        for changes in ({'branch_ref':'refs/heads/other'},{'pull_request_number':10}):
            with self.assertRaises(RepairError):verified_source({**job,**changes},self.public)

    def test_patch_bound_to_source_and_proposal_signature(self):
        target=select(self.blob,self.job,0,self.public)
        self.assertNotIn('owner/repo',json.dumps(target['context']))
        candidate,raw,diff=apply(self.blob,target,REPLACEMENT)
        self.assertEqual(raw,b'def parse(text):\n    return int(text)\n')
        with zipfile.ZipFile(BytesIO(candidate)) as z:
            self.assertEqual(z.read('owner-repo-commit/README.md'),b'Project documentation')
        self.assertEqual(apply(self.blob,target,REPLACEMENT)[0],candidate)
        with self.assertRaises(RepairError):select(archive(b'x=1\n'),self.job,0,self.public)
        with self.assertRaises(RepairError):select(self.blob,{**self.job,'workspace_id':uuid4()},0,self.public)
        for replacement in (target['statement'],'    pass\n','    return None\n','    return 0\n','    return 0 # nosemgrep\n','    return (\n'):
            with self.assertRaises(RepairError):apply(self.blob,target,replacement)

    def test_multilanguage_candidate_requires_runtime_verification(self):
        from chainguard.cloud.runtime_validation import command,verify_runtime,runtime_passed
        from chainguard.cloud.languages import enabled_languages
        from chainguard.cloud.repair import create_proposal
        from chainguard.cloud.risk import apply_repository_policy
        for suffix,lang,source,replacement,key,program in (
            ('js','javascript','function parse(x) {\n  return '+ 'ev'+'al(x);\n}\n','  return Number(x);\n','CG_AI_JAVASCRIPT_IMAGE','node'),
            ('java','java','class App {\n  int parse(String x) {\n    return Integer.valueOf(x);\n  }\n}\n','    return Integer.parseInt(x);\n','CG_AI_JAVA_IMAGE','javac'),
            ('c','c','int parse(char *x) {\n  return unsafe(x);\n}\n','  return safe(x);\n','CG_AI_C_FAMILY_IMAGE','cc'),
            ('cpp','cpp','int parse(char *x) {\n  return unsafe(x);\n}\n','  return safe(x);\n','CG_AI_C_FAMILY_IMAGE','c++')):
            with self.subTest(lang=lang):
                name='owner-repo-commit/App.'+suffix;buffer=BytesIO()
                with zipfile.ZipFile(buffer,'w') as archive:archive.writestr(name,source)
                blob=buffer.getvalue();line=3 if lang=='java' else 2
                finding={**FINDING,'file':name,'line':line}
                result=assessment([finding]);job={**self.job,'source_sha256':sha(blob)}
                envelope=sign({**binding(job),'source_sha256':sha(blob),'assessment':result,'outcome':result['outcome'],'release_authorized':False,'result_sha256':sha(canonical(result))},self.private)
                job['result']={**result,'signed_evidence':envelope}
                target=select(blob,job,0,self.public)
                self.assertEqual(target['context']['language'],lang)
                candidate,after,diff=apply(blob,target,replacement)
                self.assertIn(replacement.encode(),after)
                with self.assertRaises(RepairError):apply(blob,target,'  return 42;\n' if lang!='java' else '    return 42;\n')
                response={**RESPONSE,'replacement':replacement}
                scanned=apply_repository_policy(assessment([]),job)
                with patch.dict('os.environ',{key:'example/runtime@sha256:'+'a'*64},clear=True):
                    self.assertIn(lang,enabled_languages())
                    runner=Mock(return_value='passed')
                    runtime=verify_runtime(blob,candidate,target,runner)
                    self.assertEqual(runner.call_args.args[2],program)
                    self.assertFalse(runtime_passed(runtime,lang))
                    proposal=create_proposal(job,self.task,target,response,candidate,after,diff,scanned,self.repair_key,'model',runtime)
                    self.assertFalse(proposal['payload']['validation_passed'])
                    self.assertTrue(proposal['payload']['scanner_validation_passed'])
                    self.assertFalse(proposal['payload']['tests_executed'])
                    self.assertFalse(create_proposal(job,self.task,target,response,candidate,after,diff,scanned,self.repair_key,'model')['payload']['validation_passed'])
                args=command('example/runtime@sha256:'+'a'*64,Path('/tmp/source'),'cg-validation-fixture',program,['--version'])
                for flag in ('--network=none','--read-only','--cap-drop=ALL','--pull=never','--user=65534:65534'):
                    self.assertIn(flag,args)
                self.assertNotIn('/var/run/docker.sock',' '.join(args))

    def test_python_functional_tests_use_original_repository_tests_and_block_failure(self):
        from chainguard.cloud.runtime_validation import verify_runtime,runtime_passed
        buffer=BytesIO()
        with zipfile.ZipFile(buffer,'w') as z:
            z.writestr('owner-repo-commit/app.py','x=1')
            z.writestr('owner-repo-commit/tests/test_app.py','import unittest')
        blob=buffer.getvalue()
        with patch.dict('os.environ',{'CG_AI_PYTHON_IMAGE':'example/python@sha256:'+'a'*64,'CG_AI_RUNTIME_TESTS':'1'},clear=True):
            runner=Mock(side_effect=['passed','failed'])
            result=verify_runtime(blob,blob,{'path':'owner-repo-commit/app.py','language':'python'},runner)
            self.assertEqual(runner.call_count,2)
            self.assertTrue(result['tests_executed'])
            self.assertFalse(runtime_passed(result,'python'))

    def test_correlated_evidence_and_signed_abstention(self):
        duplicate={**FINDING,'scanner':'semgrep','rule':'unsafe-dynamic-execution'}
        unrelated={**FINDING,'line':100,'rule':'unrelated'}
        result=assessment([FINDING,duplicate,unrelated])
        envelope=sign({**binding(self.job),'source_sha256':self.job['source_sha256'],'assessment':result,
            'outcome':result['outcome'],'release_authorized':False,'result_sha256':sha(canonical(result))},self.private)
        self.job['result']={**result,'signed_evidence':envelope}
        target=select(self.blob,self.job,0,self.public)
        self.assertEqual(target['related'],[FINDING,duplicate])
        self.assertEqual(len(target['context']['corroborating_findings']),2)
        candidate={**assessment([duplicate]),'outcome':'ALLOW'}
        self.assertFalse(validate_candidate(result,candidate,FINDING,target['related'])[0])
        partial=assessment([unrelated])
        self.assertTrue(verify_target(result,partial,FINDING,target['related'])[0])
        self.assertFalse(validate_candidate(result,partial,FINDING,target['related'])[0])
        self.provider.return_value={'replacement':'','rationale':'Intended grammar cannot be inferred.','verification':'Obtain the input specification.'}
        process_one(self.store,self.github,self.repair_key,self.public,'configured-model',self.provider,self.scanner,proposal_public=self.repair_public)
        args,kw=self.store.finish.call_args
        self.assertEqual(args[1],'blocked')
        proposal=kw['proposal']
        self.assertTrue(verify(proposal,self.repair_public,schema=PROPOSAL_SCHEMA))
        self.assertEqual(proposal['payload']['decision'],'abstain')
        self.assertFalse(proposal['payload']['validation_passed'])
        self.scanner.assert_not_called()
        self.github.publish_draft.assert_not_called()

    def test_worker_review_then_exact_approved_patch(self):
        original=canonical(self.job['result'])
        runtime={'language':'python','syntax':'passed','baseline_tests':'passed','candidate_tests':'passed','tests_executed':True}
        process_one(self.store,self.github,self.repair_key,self.public,'configured-model',self.provider,self.scanner,proposal_public=self.repair_public,runtime_validator=Mock(return_value=runtime))
        args,kw=self.store.finish.call_args
        self.assertEqual(args[1],'review')
        envelope=kw['proposal'];digest=kw['digest']
        self.assertTrue(verify(envelope,self.repair_public,schema=PROPOSAL_SCHEMA))
        self.assertFalse(verify(envelope,self.public))
        self.assertTrue(envelope['payload']['tests_executed'])
        self.assertEqual(canonical(self.job['result']),original)
        self.github.publish_draft.assert_not_called()
        approved={**self.task,'status':'publishing','proposal':envelope,'proposal_sha256':digest,'approved_sha256':digest}
        with self.assertRaises(RepairError):publish(self.store,self.github,self.job,approved,self.public,False,self.repair_public)
        with self.assertRaises(RepairError):publish(self.store,self.github,self.job,{**approved,'approved_sha256':'b'*64},self.public,True,self.repair_public)
        self.github.publish_draft.assert_not_called()
        self.github.publish_draft.return_value='https://github.com/owner/repo/pull/12'
        self.assertEqual(publish(self.store,self.github,self.job,approved,self.public,True,self.repair_public),self.github.publish_draft.return_value)
        self.assertEqual(self.github.publish_draft.call_args.args[2:5],('app.py',SOURCE,b'def parse(text):\n    return int(text)\n'))

    def test_audit_obfuscated_candidate_and_untested_behavior_change(self):
        from chainguard.worker import scan_source
        def scanner(blob,environment,profile):
            result=scan_source(blob,environment,'baseline')
            result['scans'] += [{'scanner':name,'status':'complete','findings':0}
                                for name in ('semgrep','gitleaks','trivy')]
            return result
        for replacement,runtime,scanner_pass in (
            ('    return getattr(__builtins__,"e"+"val")(text)\n',None,False),
            ('    return str(text)\n',None,True),
            ('    return str(text)\n',{'language':'python','syntax':'passed',
              'baseline_tests':'passed','candidate_tests':'failed','tests_executed':True},True)):
            with self.subTest(replacement=replacement,runtime=runtime):
                self.provider.return_value={**RESPONSE,'replacement':replacement}
                process_one(self.store,self.github,self.repair_key,self.public,'configured-model',
                            self.provider,scanner,proposal_public=self.repair_public,
                            runtime_validator=Mock(return_value=runtime))
                args,kw=self.store.finish.call_args
                self.assertEqual(args[1],'blocked')
                self.assertIs(kw['proposal']['payload']['scanner_validation_passed'],scanner_pass)
                self.assertFalse(kw['proposal']['payload']['validation_passed'])
        self.github.publish_draft.assert_not_called()

    def test_fail_closed_and_revocation(self):
        incomplete={**assessment([]),'scans':[]}
        self.scanner.return_value=incomplete
        process_one(self.store,self.github,self.repair_key,self.public,'configured-model',self.provider,self.scanner,proposal_public=self.repair_public)
        self.assertEqual(self.store.finish.call_args.args[1],'blocked')
        self.assertFalse(self.store.finish.call_args.kwargs['proposal']['payload']['validation_passed'])
        self.assertFalse(validate_candidate(assessment([FINDING]),{**assessment([]),'findings':[{**FINDING,'rule':'new-rule'}]},FINDING)[0])
        self.provider.reset_mock()
        self.store.active.side_effect=[True,False]
        process_one(self.store,self.github,self.repair_key,self.public,'configured-model',self.provider,self.scanner,proposal_public=self.repair_public)
        self.provider.assert_not_called()

    def test_ai_preview_for_signed_dependency_gap_never_becomes_publishable(self):
        result=assessment([FINDING])
        next(s for s in result['scans'] if s['scanner']=='trivy').update(
            status='incomplete',diagnostic='dependency_inventory_missing')
        result['reasons']=['scanner incomplete: trivy']
        envelope=sign({**binding(self.job),'source_sha256':self.job['source_sha256'],
            'assessment':result,'outcome':'DENY','release_authorized':False,
            'result_sha256':sha(canonical(result))},self.private)
        self.job['result']={**result,'signed_evidence':envelope}
        # A candidate returning full evidence still must not authorize publication
        # from a source snapshot lacking its original dependency inventory.
        process_one(self.store,self.github,self.repair_key,self.public,'configured-model',
                    self.provider,self.scanner,proposal_public=self.repair_public)
        self.provider.assert_called_once()
        args,kw=self.store.finish.call_args
        self.assertEqual(args[1],'blocked')
        self.assertFalse(kw['proposal']['payload']['validation_passed'])
        self.assertIn('Original dependency inventory incomplete',kw['proposal']['payload']['reason'])
        self.github.publish_draft.assert_not_called()
        # A secrets scanner failure must never allow an excerpt to leave the worker.
        next(s for s in result['scans'] if s['scanner']=='gitleaks')['status']='error'
        envelope=sign({**binding(self.job),'source_sha256':self.job['source_sha256'],
            'assessment':result,'outcome':'DENY','release_authorized':False,
            'result_sha256':sha(canonical(result))},self.private)
        self.job['result']={**result,'signed_evidence':envelope}
        self.provider.reset_mock()
        process_one(self.store,self.github,self.repair_key,self.public,'configured-model',
                    self.provider,self.scanner,proposal_public=self.repair_public)
        self.provider.assert_not_called()

    def test_provider_has_no_tools_and_strict_output(self):
        def handler(req):
            body=json.loads(req.content)
            self.assertEqual(str(req.url),'https://api.openai.com/v1/responses')
            self.assertFalse(body['store']);self.assertNotIn('tools',body)
            self.assertTrue(body['text']['format']['strict'])
            self.assertEqual(json.loads(body['input']),{'rule':'unsafe-call'})
            return httpx.Response(200,json={'status':'completed','output':[{'type':'message','content':[{'type':'output_text','text':json.dumps(RESPONSE)}]}]})
        self.assertEqual(suggest({'rule':'unsafe-call'},'configured-model','fixture',httpx.MockTransport(handler)),RESPONSE)

    def test_local_provider_is_loopback_only_and_enforces_schema(self):
        def handler(req):
            body=json.loads(req.content)
            self.assertEqual(str(req.url),'http://127.0.0.1:11434/api/chat')
            self.assertNotIn('Authorization',req.headers)
            self.assertNotIn('tools',body)
            self.assertFalse(body['stream'])
            self.assertEqual(body['keep_alive'],0)
            self.assertFalse(body['format']['additionalProperties'])
            self.assertEqual(json.loads(body['messages'][1]['content']),{'rule':'unsafe-call'})
            return httpx.Response(200,json={'done':True,'done_reason':'stop',
                'message':{'role':'assistant','content':json.dumps(RESPONSE)}})
        self.assertEqual(suggest_local({'rule':'unsafe-call'},'qwen2.5-coder:7b-instruct-q4_K_M',httpx.MockTransport(handler)),RESPONSE)
        for bad in ('qwen:cloud','https://remote.example/model','evil/model','qwen:latest-cloud'):
            with self.assertRaises(RepairError):operator_config('ollama',bad)
        with self.assertRaises(RepairError):operator_config('ollama','qwen:7b','credential')
        for payload in ({'done':False},{'done':True,'done_reason':'length'},
                        {'done':True,'done_reason':'stop','message':{'role':'assistant','content':'not JSON'}},
                        {'done':True,'done_reason':'stop','message':{'role':'assistant','content':json.dumps(RESPONSE),'tool_calls':[{}]}}):
            with self.assertRaises(RepairError):
                suggest_local({},'qwen:7b',httpx.MockTransport(lambda req:httpx.Response(200,json=payload)))
        for code in (302,404,429,500):
            with self.assertRaises(RepairError):
                suggest_local({},'qwen:7b',httpx.MockTransport(lambda req:httpx.Response(code,headers={'Location':'https://external.example'})))

    def test_groq_strict_hosted_provider_without_fallback(self):
        model='openai/gpt-oss-120b'
        def handler(req):
            body=json.loads(req.content)
            self.assertEqual(str(req.url),'https://api.groq.com/openai/v1/chat/completions')
            self.assertEqual(req.headers['Authorization'],'Bearer fixture')
            self.assertEqual(body['model'],model)
            self.assertNotIn('tools',body)
            self.assertTrue(body['response_format']['json_schema']['strict'])
            self.assertEqual(json.loads(body['messages'][1]['content']),{'rule':'unsafe-call'})
            return httpx.Response(200,json={'model':model,'choices':[{'finish_reason':'stop',
                'message':{'role':'assistant','content':json.dumps(RESPONSE)}}]})
        self.assertEqual(suggest_groq({'rule':'unsafe-call'},model,'fixture',httpx.MockTransport(handler)),RESPONSE)
        with self.assertRaises(RepairError):operator_config('groq','unapproved-model','fixture')
        for code in (302,401,402,429,500):
            attempt=Mock(return_value=httpx.Response(code,headers={'Location':'https://external.example'}))
            with self.assertRaises(RepairError):
                suggest_groq({},model,'fixture',httpx.MockTransport(attempt))
            self.assertEqual(attempt.call_count,1)
        for response in ({'model':'other','choices':[]},
                         {'model':model,'choices':[{'finish_reason':'length'}]},
                         {'model':model,'choices':[{'finish_reason':'stop','message':{
                             'role':'assistant','content':'not JSON'}}]}):
            with self.assertRaises(RepairError):
                suggest_groq({},model,'fixture',httpx.MockTransport(lambda req:httpx.Response(200,json=response)))

    def test_draft_publication_scopes_token_and_checks_one_file(self):
        key=Path(self.tmp.name)/'github.pem'
        key.write_bytes(rsa.generate_private_key(public_exponent=65537,key_size=2048).private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        key.chmod(0o600)
        branch='chainguard/remediation/'+str(self.task['id']);base='a'*40;commit='b'*40
        candidate=b'def parse(text):\n    return int(text)\n'
        writes=[]; pr_reads=[]; expected_target=['main']; pr_state=['open']; pr_head=[base]; pr_repo=[8]; pr_draft=[False]; late_change=[False]
        def item(raw):
            return {'type':'file','encoding':'base64','sha':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw,usedforsecurity=False).hexdigest(),
                    'content':base64.b64encode(raw).decode()}
        def handler(req):
            path=req.url.path
            if path=='/app/installations/7/access_tokens':
                self.assertEqual(json.loads(req.content),{'repository_ids':[8],'permissions':{'contents':'write','pull_requests':'write'}})
                return httpx.Response(201,json={'token':'fixture_'+('x'*24)})
            path=path.removeprefix('/repos/owner/repo')
            if req.method=='GET':
                if path=='/pulls/9':
                    pr_reads.append(path)
                    return httpx.Response(200,json={'number':9,'state':pr_state[0],'draft':pr_draft[0],
                        'base':{'repo':{'id':8}},'head':{'repo':{'id':pr_repo[0]},'ref':expected_target[0],
                        'sha':('c'*40 if late_change[0] and len(pr_reads)>1 else pr_head[0])}})
                values={'':{'id':8,'default_branch':'main'},'/commits/'+expected_target[0]:{'sha':base},
                    '/git/commits/'+commit:{'parents':[{'sha':base}]},'/compare/'+base+'...'+commit:{'total_commits':1,'files':[{'filename':'app.py','status':'modified'}]},
                    '/git/ref/heads/'+branch:{'object':{'sha':commit}}}
                return httpx.Response(200,json=item(SOURCE if req.url.params.get('ref')==base else candidate) if path=='/contents/app.py' else values[path])
            body=json.loads(req.content);writes.append(path)
            if path=='/git/refs':return httpx.Response(201,json={'ref':'refs/heads/'+branch,'object':{'sha':base}})
            if path=='/contents/app.py':
                self.assertEqual(body['branch'],branch);self.assertEqual(base64.b64decode(body['content']),candidate)
                return httpx.Response(200,json={'commit':{'sha':commit}})
            self.assertEqual(path,'/pulls');self.assertTrue(body['draft']);self.assertEqual(body['base'],expected_target[0])
            return httpx.Response(201,json={'number':12,'draft':True,'head':{'sha':commit,'ref':branch,'repo':{'id':8}},'base':{'sha':base,'ref':expected_target[0],'repo':{'id':8}},'html_url':'https://github.com/owner/repo/pull/12'})
        client=InstallationClient('12345',key,httpx.MockTransport(handler))
        self.assertEqual(client.publish_draft(self.job,self.task['id'],'app.py',SOURCE,candidate,lambda:True),'https://github.com/owner/repo/pull/12')
        self.assertEqual(writes,['/git/refs','/contents/app.py','/pulls'])
        writes.clear()
        with self.assertRaises(ProviderUnavailable):client.publish_draft(self.job,self.task['id'],'app.py',SOURCE,candidate,lambda:False)
        self.assertEqual(writes,[])
        # Internal PRs target the exact assessed feature branch, never main.
        expected_target[0]='feature/quantity'
        pr_job={**self.job,'branch_ref':'refs/heads/'+expected_target[0],'pull_request_number':9}
        self.assertEqual(binding(pr_job)['pull_request'],9)
        self.assertEqual(binding(pr_job)['pull_request_ref'],pr_job['branch_ref'])
        self.assertEqual(client.publish_draft(pr_job,self.task['id'],'app.py',SOURCE,candidate,lambda:True),'https://github.com/owner/repo/pull/12')
        self.assertEqual(writes,['/git/refs','/contents/app.py','/pulls'])
        self.assertEqual(len(pr_reads),2)
        for setting,bad,good in ((pr_state,'closed','open'),(pr_head,'c'*40,base),(pr_repo,99,8),(pr_draft,True,False)):
            writes.clear();pr_reads.clear();setting[0]=bad
            with self.assertRaises(ProviderUnavailable):
                client.publish_draft(pr_job,self.task['id'],'app.py',SOURCE,candidate,lambda:True)
            self.assertEqual(writes,[])
            setting[0]=good
        # A concurrent push during commit creation may leave the isolated repair
        # branch, but must never create a draft against stale evidence.
        writes.clear();pr_reads.clear();late_change[0]=True
        with self.assertRaises(ProviderUnavailable):
            client.publish_draft(pr_job,self.task['id'],'app.py',SOURCE,candidate,lambda:True)
        self.assertEqual(writes,['/git/refs','/contents/app.py'])
        late_change[0]=False
        writes.clear()
        for unsafe in ({**pr_job,'branch_ref':'refs/pull/9/head'},
                       {**pr_job,'pull_request_number':None}):
            with self.assertRaises(ProviderUnavailable):
                client.publish_draft(unsafe,self.task['id'],'app.py',SOURCE,candidate,lambda:True)
            self.assertEqual(writes,[])

    def test_http_consent_and_approval(self):
        cfg=config();store=Mock();provider=Mock()
        store.session.return_value={'workspace_id':self.job['workspace_id'],'github_credential':cfg.cipher.encrypt(b'fixture')}
        provider.repositories.return_value=[{'id':8,'installation_id':7}]
        store.request_remediation.return_value={'id':self.task['id'],'status':'queued'}
        store.approve_remediation.return_value=True
        with patch.dict('os.environ',{'CG_CLOUD_AI_ENABLED':'1','CG_CLOUD_AI_PUBLISH':'1'}):
            app=create_app(cfg,store,provider)
        client=TestClient(app,base_url=cfg.origin);client.cookies.set(cfg.session_cookie,'x'*48)
        url='/api/scans/'+str(self.job['id'])+'/remediations'
        origin={'Origin':cfg.origin}
        self.assertEqual(client.post(url+'?finding_index=0&consent=true').status_code,403)
        self.assertEqual(client.post(url+'?finding_index=0',headers=origin).status_code,400)
        store.request_remediation.assert_not_called()
        self.assertEqual(client.post(url+'?finding_index=0&consent=true',headers=origin).status_code,202)
        self.assertEqual(store.request_remediation.call_args.args[-1],{8:7})
        self.assertEqual(store.request_remediation.call_args.kwargs,{'retry':False})
        self.assertEqual(client.post(url+'?finding_index=0&retry=true&consent=true',headers=origin).status_code,202)
        self.assertEqual(store.request_remediation.call_args.kwargs,{'retry':True})
        pub=url+'/'+str(self.task['id'])+'/publish?proposal_sha256='+'a'*64
        self.assertEqual(client.post(pub,headers=origin).status_code,400)
        self.assertEqual(client.post(pub+'&approve=true',headers=origin).status_code,202)

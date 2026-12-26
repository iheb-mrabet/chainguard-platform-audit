"""Opt-in remediation worker. Original assessment and status are never changed."""
import os
from pathlib import Path
import signal
import time

from ..evidence import canonical,verify,sign
from ..worker import scan_source
from .risk import apply_repository_policy
from .config import private_file
from .heartbeat import Pulse
from .installation import InstallationClient
from .repair import (RepairError,PROPOSAL_SCHEMA,sha,verified_source,select,apply,
                     validate_response,validate_candidate,create_proposal,create_abstention)
from .repair_model import suggest,suggest_local,suggest_groq,operator_config
from .remediation_queue import RemediationStore
from .worker import binding
from .languages import runtime_image
from .runtime_validation import verify_runtime,runtime_passed,publishable_proposal


def publish(store,github,job,task,public,enabled,proposal_public=None):
    if not enabled:raise RepairError('GitHub draft publication is disabled')
    envelope=task.get('proposal')
    if not envelope or not verify(envelope,proposal_public or public,schema=PROPOSAL_SCHEMA):
        raise RepairError('Proposal signature invalid')
    digest=sha(canonical(envelope))
    p=envelope['payload']
    original=verified_source(job,public)
    if (digest!=task.get('proposal_sha256') or digest!=task.get('approved_sha256')
        or p.get('kind')!=PROPOSAL_SCHEMA or not publishable_proposal(p)
        or p.get('remediation_id')!=str(task['id']) or p.get('finding_index')!=task['finding_index']
        or any(p.get(k)!=v for k,v in binding(job).items())
        or p.get('source_sha256')!=job['source_sha256']
        or p.get('source_assessment_sha256')!=sha(canonical(job['result']['signed_evidence']))):
        raise RepairError('Proposal approval or source binding invalid')
    blob=github.archive(job)
    target=select(blob,job,task['finding_index'],public)
    related=target['related'] if 'targeted_findings' in p else None
    if related is not None and p['targeted_findings']!=related:
        raise RepairError('Approved repair target set differs')
    if not runtime_passed(p.get('runtime_validation'),target.get('language','python')):
        raise RepairError('Approved runtime validation evidence unavailable')
    candidate,raw,diff=apply(blob,target,p['replacement'])
    if (target['relative']!=p['file'] or target['file_sha256']!=p['file_sha256']
        or sha(raw)!=p['candidate_file_sha256'] or sha(candidate)!=p['candidate_source_sha256']
        or diff!=p['diff'] or not validate_candidate(original['assessment'],p['candidate_assessment'],target['finding'],related)[0]):
        raise RepairError('Approved patch or validation evidence differs')
    return github.publish_draft(job,task['id'],target['relative'],target['raw'],raw,lambda:store.active(task))


def process_one(store,github,private,public,model,provider,scanner=scan_source,publish_enabled=False,proposal_public=None,runtime_validator=None):
    item=store.claim()
    if not item:return False
    task,job=item['task'],item['scan']
    publishing=task['status']=='publishing'
    try:
        if not store.active(task):return True
        if publishing:
            url=publish(store,github,job,task,public,publish_enabled,proposal_public)
            store.finish(task,'published',pr_url=url)
        else:
            verified_source(job,public)
            blob=github.archive(job)
            target=select(blob,job,task['finding_index'],public)
            if not store.active(task):return True
            if target.get('language','python')!='python' and not runtime_image(target['language']):
                raise RepairError('An approved language runtime image is required before AI generation')
            response=validate_response(provider(target['context']))
            if not response['replacement'].strip():
                if not store.active(task):return True
                proposal=create_abstention(job,task,target,response,private,model)
                store.finish(task,'blocked',proposal=proposal,digest=sha(canonical(proposal)),
                             error='AI abstained; manual remediation required')
                return True
            candidate_blob,after,diff=apply(blob,target,response['replacement'])
            if not store.active(task):return True
            candidate=apply_repository_policy(scanner(candidate_blob,'production','integrated'),job)
            runtime=runtime_validator(blob,candidate_blob,target) if runtime_validator else None
            proposal=create_proposal(job,task,target,response,candidate_blob,after,diff,candidate,private,model,runtime)
            status='review' if proposal['payload']['validation_passed'] else 'blocked'
            store.finish(task,status,proposal=proposal,digest=sha(canonical(proposal)),error=proposal['payload']['reason'])
    except Exception as exc:
        # Never disclose provider/GitHub responses, credentials or arbitrary exception messages.
        error=str(exc) if isinstance(exc,RepairError) else (
            'Draft operation failed; check the remediation branch before any manual retry' if publishing
            else 'Source acquisition, AI proposal or independent validation failed')
        store.finish(task,'publish_failed' if publishing else 'failed',error=error[:200])
    return True


def run():
    store=RemediationStore(private_file('CG_CLOUD_REMEDIATOR_DSN_FILE'))
    github=InstallationClient(os.environ['CG_GITHUB_APP_ID'],os.environ['CG_GITHUB_PRIVATE_KEY_FILE'])
    private=Path(os.environ['CG_CLOUD_REMEDIATION_PRIVATE_KEY_FILE'])
    proposal_public=Path(os.environ['CG_CLOUD_REMEDIATION_PUBLIC_KEY_FILE'])
    public=Path(os.environ['CG_CLOUD_EVIDENCE_PUBLIC_KEY_FILE'])
    if private.stat().st_mode & 0o077 or not verify(sign({'release_authorized':False},private,schema=PROPOSAL_SCHEMA),proposal_public,schema=PROPOSAL_SCHEMA):
        raise RuntimeError('Remediation evidence keypair invalid')
    model=os.environ['CG_AI_MODEL']
    provider=os.environ.get('CG_AI_PROVIDER','openai')
    groq_key=os.environ.pop('GROQ_API_KEY',None)
    credential=(groq_key if provider=='groq' and groq_key else
                private_file('CG_AI_API_KEY_FILE') if provider in ('openai','groq') else None)
    operator_config(provider,model,credential)
    if provider=='ollama':inference=lambda ctx:suggest_local(ctx,model)
    elif provider=='groq':inference=lambda ctx:suggest_groq(ctx,model,credential)
    else:inference=lambda ctx:suggest(ctx,model,credential)
    with Pulse(store):
        while True:
            if not process_one(store,github,private,public,provider+':'+model,inference,
                               publish_enabled=os.environ.get('CG_CLOUD_AI_PUBLISH')=='1',proposal_public=proposal_public,runtime_validator=verify_runtime):
                time.sleep(2)


if __name__=='__main__':
    def stop(_signum,_frame):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,stop)
    try:run()
    except KeyboardInterrupt:pass

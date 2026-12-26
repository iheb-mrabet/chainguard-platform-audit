"""Cloud job worker: scoped GitHub acquisition, existing scanner, fenced evidence.

Run only on a trusted isolated worker host. OCI scanner containers have no
network and read-only input; the worker host itself is not a tenant sandbox.
"""
from pathlib import Path
import hashlib
import os
import signal
import time

from ..worker import scan_source,failure
from ..evidence import sign,verify,canonical
from .config import private_file
from .heartbeat import Pulse
from .queue import WorkerStore
from .installation import InstallationClient,ForkUnavailable
from .store import now
from .risk import apply_repository_policy,policy_snapshot

MAX_EVIDENCE=2*1024*1024


def binding(job):
    result={'job_id':str(job['id']),'workspace_id':str(job['workspace_id']),
        'repository_id':str(job['github_repository_id']),'installation_id':str(job['github_installation_id']),
        'enrollment_id':str(job['enrollment_id']),'commit':job['commit_sha']}
    if str(job.get('branch_ref','')).startswith('refs/pull/'):
        result.update(fork_pull_request=job.get('pull_request_number'),fork_ref=job['branch_ref'])
    elif job.get('pull_request_number') is not None:
        result.update(pull_request=job['pull_request_number'],pull_request_ref=job['branch_ref'])
    return result


def process_one(store,github,key,scanner=scan_source):
    job=store.claim()
    if not job:
        return False
    if not store.active(job):
        return True
    source_sha=None
    try:
        # Distinct Cloud check context; legacy CI gate remains untouched.
        try:
            github.report(job,'pending')
        except Exception:
            # Some fork heads cannot receive base-repository statuses. Still assess
            # their source; final delivery must be separately recorded, never assumed.
            if not str(job.get('branch_ref','')).startswith('refs/pull/'):raise
        blob=github.archive(job)
        if not store.active(job):
            return True
        source_sha=hashlib.sha256(blob).hexdigest()
        result=(scanner(blob,'production','integrated',resolve_python=True)
                if job.get('resolve_python') else scanner(blob,'production','integrated'))
        if result.get('outcome') not in ('ALLOW','DENY') or result.get('release_authorized') is not False:
            raise ValueError('Invalid scanner verdict')
        result=apply_repository_policy(result,job)
        if len(canonical(result))>MAX_EVIDENCE//2:
            result=apply_repository_policy(failure('Assessment exceeds evidence capacity'),job)
        payload={**binding(job),'project':job['full_name'],'profile':'integrated','environment':'production',
            'source_sha256':source_sha,'issued_at':now().isoformat(),'policy_version':result['policy_version'],
            'outcome':result['outcome'],'release_authorized':False,'assessment':result,
            'result_sha256':hashlib.sha256(canonical(result)).hexdigest()}
        result={**result,'signed_evidence':sign(payload,key)}
    except ForkUnavailable as exc:
        result=failure(str(exc));source_sha=None
    except Exception:
        result=failure('Cloud scan acquisition, execution or evidence signing failed')
        source_sha=None
    store.finish(job,result,source_sha)
    return True


def verified_assessment(job,public):
    result=job.get('result') or {}
    envelope=result.get('signed_evidence')
    if not isinstance(envelope,dict) or not verify(envelope,public):return None
    payload=envelope['payload']
    if (any(payload.get(k)!=v for k,v in binding(job).items())
        or payload.get('source_sha256')!=job['source_sha256']
        or payload.get('assessment')!={k:v for k,v in result.items() if k!='signed_evidence'}
        or payload.get('outcome')!=result.get('outcome')):return None
    assessment=payload['assessment']
    if assessment.get('repository_policy',{'profile':'standard','revision':1})!=policy_snapshot(job):return None
    return assessment


def status_for(job,public):
    result=verified_assessment(job,public)
    return 'success' if result and result.get('outcome')=='ALLOW' else 'failure'


def deliver_one(store,github,public,checks_enabled=False):
    job=store.claim_delivery()
    if not job:return False
    check_state='disabled'
    try:
        state=status_for(job,public)
        github.report(job,state)
        success=True
    except Exception:
        success=False
    if success and checks_enabled:
        try:
            github.report_check(job,state,verified_assessment(job,public))
            check_state='sent'
        except Exception:
            # Optional annotations never replace or falsely satisfy the required commit status.
            check_state='failed'
    if checks_enabled:store.delivered(job,success,check_state)
    else:store.delivered(job,success)
    return True


def run():
    store=WorkerStore(private_file('CG_CLOUD_WORKER_DSN_FILE'))
    github=InstallationClient(os.environ['CG_GITHUB_APP_ID'],os.environ['CG_GITHUB_PRIVATE_KEY_FILE'])
    private=Path(os.environ['CG_CLOUD_EVIDENCE_PRIVATE_KEY_FILE'])
    public=Path(os.environ['CG_CLOUD_EVIDENCE_PUBLIC_KEY_FILE'])
    if not private.is_file() or private.stat().st_mode & 0o077 or not public.is_file():
        raise RuntimeError('Cloud assessment key pair required')
    # Detect a mismatched key pair before consuming jobs.
    if not verify(sign({'release_authorized':False},private),public):
        raise RuntimeError('Cloud assessment keys do not match')
    with Pulse(store):
        while True:
            work=deliver_one(store,github,public,os.environ.get('CG_CLOUD_CHECKS_ENABLED')=='1')
            work=process_one(store,github,private) or work
            if not work:
                time.sleep(1)


if __name__=='__main__':
    def stop(_signum,_frame): raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,stop)
    try: run()
    except KeyboardInterrupt: pass

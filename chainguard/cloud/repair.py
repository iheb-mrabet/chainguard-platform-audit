"""Bounded source SAST repair against immutable signed source evidence.

The model proposes a statement replacement; it has no tools or repository
credentials. Full independent scanning and human review precede publication.
"""
import ast
import difflib
import hashlib
from collections import Counter
from io import BytesIO
from pathlib import Path,PurePosixPath
import re
import tempfile
import zipfile

from ..archive import extract_zip,MAX_UPLOAD
from ..evidence import sign,verify,canonical
from ..native import SECRET_RULES
from .worker import binding
from .risk import policy_snapshot
from .remediation_queue import eligible,complete_evidence,preview_evidence
from .queue import REQUIRED_SCANNERS
from .languages import language
from .runtime_validation import runtime_passed,VALIDATION_CONTRACT

PROPOSAL_SCHEMA='chainguard.remediation-proposal.v1'
ALL_SCANNERS=REQUIRED_SCANNERS
BLOCKED_PARTS={'tests','test','fixtures','rules','deploy','scripts','ci','policy','policies'}
MAX_CONTEXT=10000


class RepairError(ValueError):
    pass


def sha(value):return hashlib.sha256(value).hexdigest()


def verified_source(job,public):
    if str(job.get('branch_ref','')).startswith('refs/pull/'):
        raise RepairError('AI source sharing and draft publication are disabled for fork pull requests')
    result=job.get('result') or {}
    envelope=result.get('signed_evidence')
    if job.get('status')!='completed' or not envelope or not verify(envelope,public):
        raise RepairError('Verified signed source assessment required')
    payload=envelope['payload']
    if (any(payload.get(k)!=v for k,v in binding(job).items())
        or payload.get('source_sha256')!=job['source_sha256']
        or payload.get('assessment')!={k:v for k,v in result.items() if k!='signed_evidence'}):
        raise RepairError('Source assessment binding failed')
    if payload['assessment'].get('policy_version')!='0.3.0':
        raise RepairError('Historical scanner policy; perform a fresh assessment before AI remediation')
    if payload['assessment'].get('repository_policy',{'profile':'standard','revision':1})!=policy_snapshot(job):
        raise RepairError('Source policy snapshot differs')
    return payload


def safe_path(path):
    if not isinstance(path,str) or not re.fullmatch(r'[A-Za-z0-9_.\-/]{1,350}',path):
        raise RepairError('Unsupported file path')
    parts=PurePosixPath(path).parts
    if len(parts)<2 or path.startswith('/') or any(p in ('','.','..') for p in path.split('/')) or any(p.startswith('.') or p.lower() in BLOCKED_PARTS for p in parts[1:]) or parts[-1] in ('setup.py','conftest.py') or re.search(r'(?i)(^test_|_test\.|\.(?:test|spec|config)\.)',parts[-1]) or language(path) is None:
        raise RepairError('Only ordinary supported application source is supported')
    return '/'.join(parts[1:])


def single_statement(value):
    stripped=value.strip()
    return (len(value.splitlines())==1 and stripped.endswith(';') and stripped.count(';')==1
            and not any(token in stripped for token in ('{','}','//','/*','*/','#','\\'))
            and not re.match(r'^(?:return\s*;|break\s*;|continue\s*;|;)$',stripped))


def select(blob,job,index,public):
    payload=verified_source(job,public)
    if sha(blob)!=payload['source_sha256']:
        raise RepairError('Repository snapshot differs from signed source evidence')
    assessment=payload['assessment']
    scans=assessment.get('scans',[])
    if not preview_evidence(scans):
        raise RepairError('Source-sharing requires complete original source and secrets scanner evidence')
    findings=assessment.get('findings',[])
    if not 0<=index<len(findings) or not eligible(findings[index]):
        raise RepairError('Finding outside supported repair scope')
    f=findings[index];path=f['file'];relative=safe_path(path)
    if any((x.get('file') in (path,relative,None) or str(x.get('file')).endswith('/'+relative)) and (x.get('category')=='secret' or x.get('scanner') in ('gitleaks','baseline-secrets')) for x in findings):
        raise RepairError('Known secret evidence in target file; manual remediation required')
    with tempfile.TemporaryDirectory() as d:
        root=Path(d);snapshot=extract_zip(blob,root)
        target=root.joinpath(*PurePosixPath(path).parts)
        if target not in snapshot.files:
            raise RepairError('Finding source location not present in snapshot')
        if any(x.relative_to(root).parts[0]!=PurePosixPath(path).parts[0] for x in snapshot.files):
            raise RepairError('Archive does not have a single GitHub source root')
        raw=target.read_bytes()
    try:
        text=raw.decode('utf-8')
        if '\r' in text or '\x00' in text:raise ValueError('unsupported encoding')
        lang=language(path)
        tree=ast.parse(text) if lang=='python' else None
    except (UnicodeError,SyntaxError,ValueError,RecursionError) as exc:
        raise RepairError('Unsupported source representation') from exc
    if any(pattern.search(text) for _,pattern in SECRET_RULES):
        raise RepairError('Potential secret in target file; source will not be sent')
    lines=text.splitlines(keepends=True)
    if tree is not None:
        nodes=[n for n in ast.walk(tree) if isinstance(n,(ast.Expr,ast.Assign,ast.AnnAssign,ast.Return,ast.AugAssign))
               and n.lineno<=f['line']<=n.end_lineno]
        if not nodes:raise RepairError('No supported source statement at reported line')
        node=min(nodes,key=lambda n:(n.end_lineno-n.lineno,n.end_col_offset-n.col_offset))
        start,end=node.lineno-1,node.end_lineno
        # AST offsets count UTF-8 bytes; reject same-line statements and mixed edits.
        if lines[start][:node.col_offset].strip() or lines[end-1].encode()[node.end_col_offset:].strip():
            raise RepairError('Statement is not an isolated complete source region')
    else:
        start,end=f['line']-1,f['line']
        if not 0<=start<len(lines) or not single_statement(lines[start]):
            raise RepairError('Non-Python repair requires one isolated semicolon-terminated statement')
    statement=''.join(lines[start:end])
    if end-start>12 or len(statement)>3000 or not statement.strip():
        raise RepairError('Source statement exceeds bounded repair scope')
    context=''.join(lines[max(0,start-10):min(len(lines),end+10)])
    if len(context)>MAX_CONTEXT or re.search(r'(?i)\b(?:password|secret|api[_-]?key|access[_-]?token|authorization)\b\s*[:=]',context):
        raise RepairError('Source context exceeds limit or contains credential indicators')
    # Correlate all supported scanner findings on the selected AST statement.
    # Only bounded rule metadata goes to the provider, never other file contents.
    related=[x for x in findings if eligible(x) and x.get('file')==path and start<x['line']<=end]
    if len(related)>20:raise RepairError('Too many findings on one source statement; manual review required')
    prompt={'rule':f['rule'],'scanner':f['scanner'],'severity':f['severity'],
        'statement':statement,'context':context,'language':lang,
        'corroborating_findings':[{k:x[k] for k in ('scanner','rule','severity')} for x in related]}
    return {'path':path,'relative':relative,'start':start,'end':end,'file_sha256':sha(raw),
            'statement':statement,'context':prompt,'language':lang,'raw':raw,'finding':f,'related':related}


def validate_response(value):
    keys={'replacement','rationale','verification'}
    if not isinstance(value,dict) or set(value)!=keys:
        raise RepairError('Invalid structured AI response')
    if not isinstance(value['replacement'],str) or not 0<=len(value['replacement'])<=3000:
        raise RepairError('Invalid replacement size')
    for key in ('rationale','verification'):
        if not isinstance(value[key],str) or not 1<=len(value[key].strip())<=1000:
            raise RepairError('Invalid AI explanation')
    return value


def apply(blob,target,replacement):
    raw=target['raw']
    if sha(raw)!=target['file_sha256']:raise RepairError('Source file identity mismatch')
    if not isinstance(replacement,str) or '\r' in replacement or '\x00' in replacement or len(replacement)>3000:
        raise RepairError('Invalid replacement')
    if not replacement.endswith('\n'):replacement+='\n'
    if len(replacement.splitlines())>20 or re.search(r'(?i)(nosem|nosec|gitleaks:allow|type: ignore|noqa|pragma: no cover)',replacement):
        raise RepairError('Suppression directives or oversized patch rejected')
    if any(pattern.search(replacement) for _,pattern in SECRET_RULES):
        raise RepairError('Potential secret in proposed patch')
    old=raw.decode().splitlines(keepends=True)
    if ''.join(old[target['start']:target['end']])!=target['statement'] or replacement==target['statement']:
        raise RepairError('Patch is unchanged or source context differs')
    indent=re.match(r'[ \t]*',target['statement']).group()
    if not replacement.startswith(indent) or re.match(r'[ \t]*',replacement).group()!=indent:
        raise RepairError('Patch changed source statement indentation')
    if target.get('language','python')!='python':
        if not single_statement(replacement):
            raise RepairError('Non-Python replacement must be one isolated statement')
        if re.match(r'^return\s+',target['statement'].strip()) and not re.match(r'^return\s+.+;$',replacement.strip()):
            raise RepairError('Patch removes the original return statement')
        if re.fullmatch(r'return\s+(?:[-+]?\d+(?:\.\d+)?|true|false|null|nullptr|NULL|"[^"]*");',replacement.strip()):
            raise RepairError('Patch removes the original computed return value')
        candidate=''.join(old[:target['start']])+replacement+''.join(old[target['end']:])
    else:
        try:
            import textwrap
            replacement_ast=ast.parse(textwrap.dedent(replacement))
            # Reject obvious functionality-erasing substitutes for value-returning statements.
            original_ast=ast.parse(textwrap.dedent(target['statement']))
            if isinstance(original_ast.body[0],ast.Return) and not isinstance(original_ast.body[0].value,ast.Constant):
                returns=[n for n in ast.walk(replacement_ast) if isinstance(n,ast.Return)]
                if not any(n.value is not None and not isinstance(n.value,ast.Constant) for n in returns):
                    raise RepairError('Patch removes the original computed return value')
            if not replacement_ast.body or all(isinstance(n,(ast.Pass,ast.Expr)) and (
                isinstance(n,ast.Pass) or isinstance(n.value,ast.Constant)) for n in replacement_ast.body):
                raise RepairError('Empty or no-op patch rejected')
            candidate=''.join(old[:target['start']])+replacement+''.join(old[target['end']:])
            ast.parse(candidate)
        except (ValueError,SyntaxError,RecursionError) as exc:
            if isinstance(exc,RepairError):raise
            raise RepairError('Proposed patch is not valid Python') from exc
    after=candidate.encode()
    out=BytesIO()
    with zipfile.ZipFile(BytesIO(blob)) as before,zipfile.ZipFile(out,'w') as archive:
        for entry in before.infolist():
            archive.writestr(entry,after if entry.filename==target['path'] else before.read(entry))
    candidate_blob=out.getvalue()
    if len(candidate_blob)>MAX_UPLOAD:raise RepairError('Candidate source exceeds scan capacity')
    diff=''.join(difflib.unified_diff(raw.decode().splitlines(keepends=True),candidate.splitlines(keepends=True),
                fromfile='a/'+target['relative'],tofile='b/'+target['relative'],n=3))
    return candidate_blob,after,diff


def fingerprint(f):
    return tuple(f.get(k) for k in ('scanner','rule','severity','category','file','package','installed_version'))


def verify_target(original,candidate,finding,related=None):
    """Distinguish a verified targeted fix from overall policy approval."""
    if candidate.get('repository_policy',{'profile':'standard','revision':1})!=original.get('repository_policy',{'profile':'standard','revision':1}):
        return False,'Candidate policy snapshot differs'
    scans=candidate.get('scans',[])
    if (candidate.get('outcome') not in ('ALLOW','DENY') or candidate.get('release_authorized') is not False
        or len(scans)!=len(ALL_SCANNERS) or {s.get('scanner') for s in scans if s.get('status')=='complete'}!=ALL_SCANNERS):
        return False,'Candidate lacks complete independent scanner evidence'
    previous=Counter(fingerprint(f) for f in original.get('findings',[]))
    current=Counter(fingerprint(f) for f in candidate.get('findings',[]))
    if current-previous:return False,'Candidate introduced scanner findings'
    if set(candidate.get('reasons',[]))-set(original.get('reasons',[])):
        return False,'Candidate introduced policy blockers'
    targets=Counter(fingerprint(f) for f in (related if related is not None else [finding]))
    if not targets or any(previous[key]<count or previous[key]-current[key]<count for key,count in targets.items()):
        return False,'Target or corroborating finding not resolved by independent scanner'
    return True,None


def validate_candidate(original,candidate,finding,related=None):
    if not complete_evidence(original.get('scans',[])):
        return False,'Original dependency inventory incomplete; resolve coverage and reassess before publication'
    passed,reason=verify_target(original,candidate,finding,related)
    if not passed:return False,reason
    if candidate.get('outcome')!='ALLOW':return False,'Target verified; other security policy blockers remain'
    return True,None


def create_proposal(job,task,target,response,candidate_blob,after,diff,candidate,private,model,runtime=None):
    source=job['result']['signed_evidence']
    original=source['payload']['assessment']
    passed,reason=validate_candidate(original,candidate,target['finding'],target['related'])
    scanner_passed=passed
    target_passed,_=verify_target(original,candidate,target['finding'],target['related'])
    if passed and not runtime_passed(runtime,target.get('language','python')):
        passed=False;reason='Scanner checks passed; functional tests did not pass on both snapshots'
    record={'kind':'chainguard.remediation-proposal.v1',**binding(job),'remediation_id':str(task['id']),
        'finding_index':task['finding_index'],'source_assessment_sha256':sha(canonical(source)),
        'source_sha256':job['source_sha256'],'file':target['relative'],'file_sha256':target['file_sha256'],
        'candidate_file_sha256':sha(after),'candidate_source_sha256':sha(candidate_blob),
        'replacement':response['replacement'],'diff':diff,'rationale':response['rationale'],
        'verification':response['verification'],'model':model,'validation_passed':passed,
        'validation_contract':VALIDATION_CONTRACT,'scanner_validation_passed':scanner_passed,
        'candidate_assessment':candidate,'targeted_findings':target['related'],'target_resolution_passed':target_passed,'reason':reason,'release_authorized':False,
        'tests_executed':bool(runtime and runtime.get('tests_executed')),'runtime_validation':runtime}
    envelope=sign(record,private,schema=PROPOSAL_SCHEMA)
    if len(canonical(envelope))>1024*1024:raise RepairError('Proposal evidence exceeds storage limit')
    return envelope

def create_abstention(job,task,target,response,private,model):
    """Signed, non-publishable decision when the model cannot safely repair."""
    record={'kind':PROPOSAL_SCHEMA,**binding(job),'remediation_id':str(task['id']),
        'finding_index':task['finding_index'],'source_assessment_sha256':sha(canonical(job['result']['signed_evidence'])),
        'source_sha256':job['source_sha256'],'file':target['relative'],'file_sha256':target['file_sha256'],
        'model':model,'decision':'abstain','rationale':response['rationale'],'verification':response['verification'],
        'targeted_findings':target['related'],'validation_passed':False,'release_authorized':False,'tests_executed':False}
    envelope=sign(record,private,schema=PROPOSAL_SCHEMA)
    if len(canonical(envelope))>1024*1024:raise RepairError('Proposal evidence exceeds storage limit')
    return envelope

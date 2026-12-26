"""Deterministic, evidence-based prioritization; never infer exploitability or waive a finding."""
from collections import defaultdict

PROFILES=('standard','strict')
PRIORITY={'CRITICAL':0,'UNKNOWN':0,'HIGH':1,'MEDIUM':2,'LOW':3,'INFO':4}


def policy_snapshot(job):
    profile=job.get('policy_profile','standard')
    revision=job.get('policy_revision',1)
    if profile not in PROFILES or type(revision) is not int or not 1<=revision<=1000000:
        raise ValueError('Invalid repository policy')
    return {'profile':profile,'revision':revision}


def priority(f):
    return 0 if f.get('category')=='secret' else PRIORITY.get(f.get('severity'),0)


def group_findings(findings):
    """Group review locations, not presumed equivalent vulnerabilities. Preserve every index."""
    groups=defaultdict(list)
    for index,f in enumerate(findings):
        if f.get('category')=='dependency' and f.get('package'):
            key=('dependency',f.get('file'),f['package'],f.get('installed_version'),f.get('rule'))
        elif f.get('file') and f.get('line'):
            key=('location',f['file'],f['line'],f.get('category'))
        else:
            key=('individual',index)
        groups[key].append(index)
    rows=[]
    for indexes in groups.values():
        members=[findings[i] for i in indexes]
        highest=min(members,key=priority)
        scanners=sorted({f['scanner'] for f in members})
        rows.append({'finding_indexes':indexes,'severity':highest.get('severity','UNKNOWN'),
            'category':highest.get('category'),'priority':priority(highest),'file':highest.get('file'),
            'line':highest.get('line'),'package':highest.get('package'),
            'scanners':scanners,'rules':sorted({f['rule'] for f in members}),
            'reported_fix_available':any(bool(f.get('fixed_version')) for f in members)})
    rows.sort(key=lambda r:(r['priority'],not r['reported_fix_available'],-len(r['scanners']),r['finding_indexes'][0]))
    return rows


def apply_repository_policy(result,job):
    """The baseline is authoritative; strict may only add blocking rules."""
    policy=policy_snapshot(job)
    reasons=list(result.get('reasons',[]))
    findings=result.get('findings',[])
    if policy['profile']=='strict':
        reasons.extend('strict medium severity: '+f['scanner']+'/'+f['rule']
                       for f in findings if f.get('severity')=='MEDIUM')
    groups=group_findings(findings)
    return {**result,'repository_policy':policy,'reasons':sorted(set(reasons)),
            'outcome':'DENY' if reasons or result.get('outcome')!='ALLOW' else 'ALLOW',
            'risk_summary':{'groups_total':len(groups),'groups':groups[:200],
                            'truncated':len(groups)>200,'method':'evidence-location-priority-v1'}}

"""Read-only portfolio intelligence over persisted, immutable assessment evidence.

Observations are matched by scanner/rule/location/package, not inferred exploits.
Changes in line numbers and GitHub archive root names do not create a new finding.
Multiplicity is preserved. Missing/incomplete evidence never implies resolution.
"""
from collections import Counter, defaultdict
from pathlib import PurePosixPath

from .queue import REQUIRED_SCANNERS

SEVERITIES=('CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN')


def complete(row):
    stages=row.get('scans') or []
    return (row.get('status')=='completed' and bool(row.get('signed')) and
        len(stages)==len(REQUIRED_SCANNERS) and
        {s.get('scanner') for s in stages if s.get('status')=='complete'}==REQUIRED_SCANNERS)


def severity(value):
    return value if value in SEVERITIES else 'UNKNOWN'


def portfolio(rows,remediation_counts=None):
    repositories=[]
    totals=dict.fromkeys(SEVERITIES,0)
    for row in rows:
        counts=dict.fromkeys(SEVERITIES,0)
        for key,value in (row.get('severity_counts') or {}).items():
            counts[severity(key)]+=value
        for key,value in counts.items():totals[key]+=value
        state=('not_assessed' if not row.get('id') else row['status'] if row['status'] in ('queued','running')
               else 'complete' if complete(row) else 'incomplete')
        repositories.append({'repository_id':str(row['github_repository_id']),'full_name':row['full_name'],
            'branch':row['default_branch'],'assessment_id':str(row['id']) if row.get('id') else None,
            'commit':row.get('commit_sha'),'assessed_at':row.get('completed_at'),'status':state,
            'outcome':row.get('outcome') if state=='complete' else None,
            'severity_counts':counts,'findings':sum(counts.values()),'policy':row['policy_profile'],
            'policy_revision':row['policy_revision']})
    repositories.sort(key=lambda r:(-r['severity_counts']['CRITICAL']-r['severity_counts']['UNKNOWN'],
        -r['severity_counts']['HIGH'],-r['severity_counts']['MEDIUM'],-r['findings'],r['full_name'].lower()))
    return {'repositories':repositories,'severity_counts':totals,'repository_count':len(repositories),
            'complete':sum(r['status']=='complete' for r in repositories),
            'incomplete':sum(r['status']=='incomplete' for r in repositories),
            'unassessed':sum(r['status']=='not_assessed' for r in repositories),
            'active':sum(r['status'] in ('queued','running') for r in repositories),
            'remediation_counts':remediation_counts or {}}


def relative_file(value):
    # All cloud snapshots come from a GitHub ZIP archive, with one wrapper directory.
    if not isinstance(value,str) or not value:return None
    parts=PurePosixPath(value).parts
    return '/'.join(parts[1:]) if len(parts)>1 and not value.startswith('/') and '..' not in parts else value


def identity(finding):
    return (finding.get('scanner'),finding.get('rule'),finding.get('category'),relative_file(finding.get('file')),
            finding.get('package'),finding.get('installed_version'))


def observations(current,previous=None):
    if not current:
        return {'current':None,'previous':None,'comparable':False,'counts':{},'findings':[],'truncated':False}
    def meta(row):
        return {'id':str(row['id']),'commit':row['commit_sha'],'completed_at':row['completed_at'],'status':row['status'],
                'complete':complete(row)}
    latest=current.get('findings') or []
    comparable=bool(previous and complete(current) and complete(previous))
    old=(previous.get('findings') or []) if comparable else []
    previous_counts=Counter(identity(f) for f in old)
    latest_counts=Counter(identity(f) for f in latest)
    old_by_key=defaultdict(list)
    for f in old:old_by_key[identity(f)].append(f)
    counts={'new':0,'recurring':0,'no_longer_observed':0,'uncompared':0}
    findings=[]
    def add(f,state,index=None):
        counts[state]+=1
        findings.append({'state':state,'scanner':f.get('scanner'),'rule':f.get('rule'),'severity':severity(f.get('severity')),
            'category':f.get('category'),'file':relative_file(f.get('file')),'line':f.get('line'),
            'package':f.get('package'),'installed_version':f.get('installed_version'),'fixed_version':f.get('fixed_version'),
            'advisory_title':f.get('advisory_title'),'advisory_description':f.get('advisory_description'),
            'finding_index':index})
    used=Counter()
    for i,f in enumerate(latest):
        key=identity(f)
        state='uncompared' if not comparable else 'recurring' if used[key]<previous_counts[key] else 'new'
        used[key]+=1
        add(f,state,i)
    if comparable:
        for key,number in (previous_counts-latest_counts).items():
            for f in old_by_key[key][-number:]:add(f,'no_longer_observed')
    findings.sort(key=lambda f:(f['state']=='no_longer_observed',SEVERITIES.index(f['severity']),f['rule'] or ''))
    return {'current':meta(current),'previous':meta(previous) if previous else None,'comparable':comparable,
            'counts':counts,'findings':findings[:500],'truncated':len(findings)>500}

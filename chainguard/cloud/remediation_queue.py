"""One billable attempt per explicit consent; fenced leases and review digest."""
from uuid import uuid4

from .queue import ServiceStore,QueueUnavailable,REQUIRED_SCANNERS,dependency_inventory_gap
from .languages import language


def eligible(finding):
    # Only bounded source-code SAST; no secrets, SCA or config edits.
    return (isinstance(finding,dict) and finding.get('scanner') in ('baseline-code','semgrep')
        and language(finding.get('file')) is not None
        and type(finding.get('line')) is int and finding['line']>0
        and finding.get('severity') in ('HIGH','CRITICAL','MEDIUM'))


def complete_evidence(scans):
    return (len(scans)==len(REQUIRED_SCANNERS)
            and {s.get('scanner') for s in scans if s.get('status')=='complete'}==REQUIRED_SCANNERS)


def preview_evidence(scans):
    # A missing dependency inventory is not a SAST/secrets failure. Signed
    # source fixes may be generated for review, but cannot be published.
    return complete_evidence(scans) or dependency_inventory_gap(scans)


def request(conn,scan,index,retry=False):
    if str(scan.get('branch_ref','')).startswith('refs/pull/'):
        raise QueueUnavailable('AI remediation is disabled for external fork pull requests')
    findings=(scan['result'] or {}).get('findings',[])
    if scan['status']!='completed' or not scan['source_sha256'] or not (scan['result'] or {}).get('signed_evidence'):
        raise QueueUnavailable('Completed signed assessment required')
    scans=(scan['result'] or {}).get('scans') or []
    if not preview_evidence(scans):
        raise QueueUnavailable('Complete source and secrets scanner evidence required before AI remediation')
    if not 0<=index<min(len(findings),5000) or not eligible(findings[index]):
        raise QueueUnavailable('Finding is outside supported source remediation')
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",('remediation:'+str(scan['workspace_id']),))
    existing=conn.execute('SELECT id,status FROM cg.remediations WHERE scan_id=%s AND finding_index=%s ORDER BY created_at DESC,id DESC LIMIT 1',(scan['id'],index)).fetchone()
    if existing and (existing['status']!='failed' or not retry):return existing
    if retry and not existing:raise QueueUnavailable('No failed AI attempt to retry')
    count=conn.execute("""SELECT count(*) FILTER(WHERE created_at>now()-interval '24 hours') AS daily,
        count(*) FILTER(WHERE status IN ('queued','generating','publishing','publish_queued')) AS active,
        count(*) FILTER(WHERE scan_id=%s) AS per_scan
        FROM cg.remediations WHERE workspace_id=%s""",(scan['id'],scan['workspace_id'])).fetchone()
    if count['daily']>=5 or count['active']>=1 or count['per_scan']>=20:
        raise QueueUnavailable('AI quota reached (one active, five per 24 hours, twenty per scan)')
    return conn.execute('INSERT INTO cg.remediations(id,scan_id,workspace_id,finding_index) VALUES(%s,%s,%s,%s) RETURNING id,status',
                        (uuid4(),scan['id'],scan['workspace_id'],index)).fetchone()


class RemediationStore(ServiceStore):
    def __init__(self,dsn):super().__init__(dsn,'cg_remediator')

    def claim(self):
        with self.transaction() as conn:
            # Never auto-repeat a potentially billed provider request or ambiguous PR write.
            conn.execute("""UPDATE cg.remediations SET status=CASE WHEN status='publishing' THEN 'publish_failed' ELSE 'failed' END,
              lease_id=NULL,lease_until=NULL,error='Lease expired; no automatic retry'
              WHERE status IN ('generating','publishing') AND lease_until<=now()""")
            conn.execute("""UPDATE cg.remediations SET status='failed',error='Consent request expired'
              WHERE status='queued' AND created_at<now()-interval '30 minutes'""")
            conn.execute("""UPDATE cg.remediations SET status='publish_failed',error='Publication approval expired'
              WHERE status='publish_queued' AND publish_requested_at<now()-interval '30 minutes'""")
            row=conn.execute("""WITH candidate AS (
              SELECT id FROM cg.remediations WHERE status IN ('queued','publish_queued')
              ORDER BY created_at,id FOR UPDATE SKIP LOCKED LIMIT 1
              ) UPDATE cg.remediations r SET status=CASE WHEN r.status='queued' THEN 'generating' ELSE 'publishing' END,
                lease_id=%s,lease_until=now()+interval '20 minutes'
                FROM candidate c WHERE r.id=c.id RETURNING r.*""",(uuid4(),)).fetchone()
            if not row:return None
            scan=conn.execute("""SELECT j.*,r.full_name,r.default_branch FROM cg.scan_jobs j
                JOIN cg.repositories r ON r.enrollment_id=j.enrollment_id WHERE j.id=%s""",(row['scan_id'],)).fetchone()
            return {'task':row,'scan':scan} if scan else None

    def active(self,task):
        with self.transaction() as conn:
            return bool(conn.execute("""SELECT 1 FROM cg.remediations WHERE id=%s AND lease_id=%s
               AND status=%s AND lease_until>now()""",(task['id'],task['lease_id'],task['status'])).fetchone())

    def finish(self,task,status,proposal=None,digest=None,error=None,pr_url=None):
        from psycopg.types.json import Jsonb
        with self.transaction() as conn:
            row=conn.execute("""UPDATE cg.remediations SET status=%s,lease_id=NULL,lease_until=NULL,
                proposal=coalesce(%s,proposal),proposal_sha256=coalesce(%s,proposal_sha256),
                error=%s,pr_url=coalesce(%s,pr_url)
                WHERE id=%s AND status=%s AND lease_id=%s AND lease_until>now() RETURNING id""",
                (status,Jsonb(proposal) if proposal else None,digest,error,pr_url,task['id'],task['status'],task['lease_id'])).fetchone()
            return bool(row)

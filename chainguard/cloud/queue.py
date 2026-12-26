"""Transactional PostgreSQL scan queue and lease fencing.

Trusted ingress/worker roles are isolated from customer identity and sessions.
The database is the durable queue; no second queue introduces dual-write gaps.
"""
from contextlib import contextmanager
from uuid import uuid4


class QueueUnavailable(ValueError):
    pass


class DeliveryConflict(ValueError):
    pass


class ServiceStore:
    def __init__(self,dsn,role):
        import psycopg
        from psycopg.rows import dict_row
        if role not in ('cg_ingress','cg_worker','cg_remediator','cg_discovery'):
            raise RuntimeError('Invalid service role')
        self.dsn,self.driver,self.row_factory=dsn,psycopg,dict_row
        with self.transaction() as conn:
            row=conn.execute("""SELECT current_user AS role,rolsuper,rolbypassrls,
                EXISTS(SELECT 1 FROM pg_tables WHERE schemaname='cg' AND tableowner=current_user) AS owns_tables
                FROM pg_roles WHERE rolname=current_user""").fetchone()
            if row['role']!=role or row['rolsuper'] or row['rolbypassrls'] or row['owns_tables']:
                raise RuntimeError('Unsafe database service role')
            if not conn.execute("SELECT to_regclass('cg.scan_jobs') AS table_name").fetchone()['table_name']:
                raise RuntimeError('Scan schema migration required')

    @contextmanager
    def transaction(self):
        with self.driver.connect(self.dsn,connect_timeout=5,row_factory=self.row_factory) as conn:
            conn.execute("SET LOCAL statement_timeout = '5s'")
            yield conn


    def heartbeat(self):
        with self.transaction() as conn:
            conn.execute("""INSERT INTO cg.service_heartbeats(service,last_seen) VALUES(current_user,now())
                ON CONFLICT(service) DO UPDATE SET last_seen=excluded.last_seen""")

    def ready(self):
        try:
            with self.transaction() as conn:
                conn.execute("SELECT id FROM cg.scan_jobs LIMIT 1").fetchone()
            return True
        except self.driver.Error:return False


REQUIRED_SCANNERS=frozenset(('baseline-code','baseline-secrets','baseline-config','gitleaks','semgrep','trivy'))


def retry_count(row):
    # Pre-migration attempts were all explicit retries; retain their budget.
    value=row.get('retry_count')
    return row.get('assessment_attempt',1)-1 if value is None else value


def retryable_scan(row):
    """Retry infrastructure/coverage failures, never bypass a completed policy denial."""
    result=row.get('result') or {}
    stages=result.get('scans') or []
    complete=(bool(result.get('signed_evidence')) and len(stages)==len(REQUIRED_SCANNERS)
              and {stage.get('scanner') for stage in stages if stage.get('status')=='complete'}==REQUIRED_SCANNERS)
    if dependency_inventory_gap(stages):
        return False  # Retrying the identical commit cannot manufacture a lockfile.
    return (row.get('status') in ('completed','failed') and row.get('delivery_state')=='sent'
            and row.get('latest_attempt',True) and retry_count(row)<2
            and (row['status']=='failed' or not complete))


def dependency_inventory_gap(stages):
    """The sole non-complete stage is a valid zero-package Trivy assessment."""
    return (len(stages)==len(REQUIRED_SCANNERS)
            and {s.get('scanner') for s in stages if s.get('status')=='complete'}==REQUIRED_SCANNERS-{'trivy'}
            and any(s.get('scanner')=='trivy' and s.get('status')=='incomplete'
                    and s.get('diagnostic')=='dependency_inventory_missing' for s in stages))


def resolvable_scan(row):
    result=row.get("result") or {}
    stages=result.get("scans") or []
    return (row.get("status")=="completed" and row.get("delivery_state")=="sent"
            and row.get("latest_attempt",True) and row.get("policy_current",True)
            and not row.get("resolve_python") and bool(result.get("signed_evidence"))
            and dependency_inventory_gap(stages)
            and any(s.get("scanner")=="trivy" and "python" in s.get("manifest_families",[]) for s in stages)
            and not any(f.get("category")=="secret" for f in result.get("findings",[])))


def enqueue(conn,repo,commit,branch,trigger,retry_id=None,pull_request_number=None,*,fresh=False,monitor_default=False,resolve_python=False):
    if resolve_python and (trigger!="manual" or not fresh or retry_id is not None):
        raise QueueUnavailable("Dependency resolution requires an explicit manual assessment")
    # Per-workspace advisory key serializes ingress, UI admission and retries.
    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(repo["workspace_id"]),))
    policy=conn.execute('SELECT policy_profile,policy_revision FROM cg.repositories WHERE enrollment_id=%s',
                        (repo['enrollment_id'],)).fetchone()
    if not policy:raise QueueUnavailable('Repository enrollment unavailable')
    revision=policy['policy_revision']
    if retry_id is not None and repo.get('policy_revision',revision)!=revision:
        raise QueueUnavailable('Policy changed; scan the current commit under the new revision')
    # Never overlap assessments of the same commit, even across revisions.
    active=conn.execute("SELECT id,status FROM cg.scan_jobs WHERE enrollment_id=%s AND commit_sha=%s AND status IN ('queued','running') AND policy_revision<>%s",
                        (repo['enrollment_id'],commit,revision)).fetchone()
    if active:raise QueueUnavailable('A previous policy assessment is still active')
    if monitor_default:
        monitored=conn.execute("""SELECT id,status FROM cg.scan_jobs
            WHERE enrollment_id=%s AND commit_sha=%s AND policy_revision=%s
            AND branch_ref=%s AND pull_request_number IS NULL ORDER BY assessment_attempt DESC LIMIT 1""",
            (repo['enrollment_id'],commit,revision,branch)).fetchone()
        if monitored:return {'id':str(monitored['id']),'status':monitored['status'],'duplicate':True}
        existing=conn.execute("""SELECT id,status,delivery_state,assessment_attempt FROM cg.scan_jobs
            WHERE enrollment_id=%s AND commit_sha=%s AND policy_revision=%s ORDER BY assessment_attempt DESC LIMIT 1""",
            (repo['enrollment_id'],commit,revision)).fetchone()
    elif retry_id is None and fresh:
        existing=conn.execute("""SELECT id,status,delivery_state,assessment_attempt FROM cg.scan_jobs
            WHERE enrollment_id=%s AND commit_sha=%s AND policy_revision=%s ORDER BY assessment_attempt DESC LIMIT 1""",
            (repo['enrollment_id'],commit,revision)).fetchone()
    elif retry_id is None:
        # Discovery has only metadata access; never read result/delivery here.
        existing=conn.execute("""SELECT id,status,assessment_attempt FROM cg.scan_jobs
            WHERE enrollment_id=%s AND commit_sha=%s AND policy_revision=%s ORDER BY assessment_attempt DESC LIMIT 1""",
            (repo['enrollment_id'],commit,revision)).fetchone()
    else:
        existing=conn.execute("""SELECT id,status,result,delivery_state,assessment_attempt,retry_count FROM cg.scan_jobs
            WHERE enrollment_id=%s AND commit_sha=%s AND policy_revision=%s ORDER BY assessment_attempt DESC LIMIT 1""",
            (repo['enrollment_id'],commit,revision)).fetchone()
    attempt=1
    retries=0
    if retry_id is not None:
        if trigger!='manual' or not existing:
            raise QueueUnavailable('Only an existing incomplete assessment may be retried')
        if str(existing['id'])!=str(retry_id):
            # Repeated requests for a previous attempt resolve to the already-created retry.
            return {'id':str(existing['id']),'status':existing['status'],'duplicate':True}
        if not retryable_scan(existing):
            raise QueueUnavailable('Retry unavailable: complete evidence, dependency inventory gap, unsettled delivery, or attempt limit reached')
        attempt=existing['assessment_attempt']+1
        retries=retry_count(existing)+1
    elif existing:
        if not (fresh or monitor_default) or existing['status'] in ('queued','running'):
            return {'id':str(existing['id']),'status':existing['status'],'duplicate':True}
        # Do not let an older GitHub verdict overwrite the new assessment's
        # pending/final status. Explicit rescans are independent of retry budgets.
        if existing['delivery_state'] not in ('sent','abandoned'):
            raise QueueUnavailable('Previous assessment is still delivering its GitHub status. Try Scan again shortly.')
        attempt=existing['assessment_attempt']+1
    counts=conn.execute("""SELECT count(*) AS total,
      count(*) FILTER(WHERE status IN ('queued','running')) AS pending
      FROM cg.scan_jobs WHERE workspace_id=%s""",(repo['workspace_id'],)).fetchone()
    if counts['total']>=5000 or counts['pending']>=20:
        raise QueueUnavailable('Workspace scan quota reached')
    # Only the consent-bearing runtime role has INSERT(resolve_python).
    params=(uuid4(),repo['workspace_id'],repo['github_repository_id'],
        repo['github_installation_id'],repo['enrollment_id'],commit,branch,trigger,attempt,pull_request_number,
        policy['policy_profile'],revision,retries)
    if resolve_python:
        row=conn.execute("""INSERT INTO cg.scan_jobs(id,workspace_id,github_repository_id,github_installation_id,
          enrollment_id,commit_sha,branch_ref,trigger_type,assessment_attempt,pull_request_number,policy_profile,policy_revision,retry_count,resolve_python)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,true) RETURNING id,status""",params).fetchone()
    else:
        row=conn.execute("""INSERT INTO cg.scan_jobs(id,workspace_id,github_repository_id,github_installation_id,
          enrollment_id,commit_sha,branch_ref,trigger_type,assessment_attempt,pull_request_number,policy_profile,policy_revision,retry_count)
          VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id,status""",params).fetchone()
    return {'id':str(row['id']),'status':row['status'],'duplicate':False}


class IngressStore(ServiceStore):
    def __init__(self,dsn):
        super().__init__(dsn,'cg_ingress')

    def accept(self,delivery,digest,event):
        with self.transaction() as conn:
            conn.execute("DELETE FROM cg.webhook_deliveries WHERE received_at < now()-interval '30 days'")
            row=conn.execute("""INSERT INTO cg.webhook_deliveries(id,payload_sha256) VALUES(%s,%s)
                ON CONFLICT DO NOTHING RETURNING id""",(delivery,digest)).fetchone()
            if not row:
                previous=conn.execute('SELECT payload_sha256 FROM cg.webhook_deliveries WHERE id=%s',(delivery,)).fetchone()
                if previous['payload_sha256']!=digest:
                    raise DeliveryConflict('Conflicting delivery identifier')
                return 'duplicate'
            if event['action']=='revoke_installation':
                conn.execute('DELETE FROM cg.repositories WHERE github_installation_id=%s',(event['installation'],))
                return 'accepted'
            if event['action']=='revoke_repositories':
                conn.execute('DELETE FROM cg.repositories WHERE github_installation_id=%s AND github_repository_id=ANY(%s)',
                             (event['installation'],event['repositories']))
                return 'accepted'
            if event['action'] not in ('push','pull_request'):
                return 'ignored'
            repo=conn.execute("""SELECT workspace_id,github_repository_id,github_installation_id,enrollment_id,pr_checks_enabled
              FROM cg.repositories WHERE github_repository_id=%s AND github_installation_id=%s""",
              (event['repository'],event['installation'])).fetchone()
            if not repo:return 'ignored'
            if event['action']=='pull_request':
                conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(repo['workspace_id']),))
                current=conn.execute("SELECT pr_checks_enabled FROM cg.repositories WHERE enrollment_id=%s",(repo['enrollment_id'],)).fetchone()
                if not current or not current['pr_checks_enabled']:return 'ignored'
            enqueue(conn,repo,event['commit'],event['branch'],event['action'],pull_request_number=event.get('number'))
            return 'accepted'


class DiscoveryStore(ServiceStore):
    def __init__(self,dsn):super().__init__(dsn,'cg_discovery')

    def repositories(self,after=0,limit=20):
        with self.transaction() as conn:
            return conn.execute("""SELECT workspace_id,github_repository_id,github_installation_id,enrollment_id,full_name,default_branch,pr_checks_enabled,default_monitor_enabled
                FROM cg.repositories WHERE (pr_checks_enabled OR default_monitor_enabled) AND github_repository_id>%s
                ORDER BY github_repository_id LIMIT %s""",(after,limit)).fetchall()

    def schedule(self,repo,pr):
        try:
            with self.transaction() as conn:
                conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(repo['workspace_id']),))
                current=conn.execute("""SELECT workspace_id,github_repository_id,github_installation_id,enrollment_id
                    FROM cg.repositories WHERE enrollment_id=%s AND pr_checks_enabled""",(repo['enrollment_id'],)).fetchone()
                if not current:return None
                return enqueue(conn,current,pr['commit'],pr['branch'],'pull_request',pull_request_number=pr['number'])
        except self.driver.errors.ForeignKeyViolation:
            # Authorization may have been revoked concurrently.
            return None


    def schedule_default(self,repo,commit):
        try:
            with self.transaction() as conn:
                conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(repo['workspace_id']),))
                current=conn.execute("""SELECT workspace_id,github_repository_id,github_installation_id,enrollment_id,default_branch
                    FROM cg.repositories WHERE enrollment_id=%s AND default_monitor_enabled""",(repo['enrollment_id'],)).fetchone()
                if not current or current['default_branch']!=repo['default_branch']:return None
                return enqueue(conn,current,commit,'refs/heads/'+current['default_branch'],'push',monitor_default=True)
        except self.driver.errors.ForeignKeyViolation:return None


class WorkerStore(ServiceStore):
    def __init__(self,dsn):
        super().__init__(dsn,'cg_worker')

    def claim(self):
        lease=uuid4()
        with self.transaction() as conn:
            # Explicitly fail exhausted leases; don't leave a permanent running scan.
            conn.execute("""UPDATE cg.scan_jobs SET status='failed',lease_id=NULL,lease_until=NULL,
                completed_at=now(),result='{"outcome":"DENY","reasons":["Worker lease exhausted"],"release_authorized":false}'::jsonb,
                delivery_state='pending',delivery_after=now()
                WHERE status='running' AND lease_until<=now() AND attempts>=3""")
            row=conn.execute("""WITH candidate AS (
                SELECT id FROM cg.scan_jobs WHERE (status='queued' OR
                    (status='running' AND lease_until<=now())) AND attempts<3
                ORDER BY created_at,id FOR UPDATE SKIP LOCKED LIMIT 1
              ) UPDATE cg.scan_jobs j SET status='running',attempts=j.attempts+1,
                 lease_id=%s,lease_until=now()+interval '15 minutes'
              FROM candidate c WHERE j.id=c.id RETURNING j.*""",(lease,)).fetchone()
            if row:
                repo=conn.execute('SELECT full_name FROM cg.repositories WHERE enrollment_id=%s',(row['enrollment_id'],)).fetchone()
                if repo: return {**row,**repo}
            return None

    def active(self,job):
        with self.transaction() as conn:
            return bool(conn.execute("""SELECT 1 FROM cg.scan_jobs WHERE id=%s AND lease_id=%s
               AND status='running' AND lease_until>now()""",(job['id'],job['lease_id'])).fetchone())

    def finish(self,job,result,source_sha):
        from psycopg.types.json import Jsonb
        with self.transaction() as conn:
            row=conn.execute("""UPDATE cg.scan_jobs SET status=%s,completed_at=now(),lease_id=NULL,
                lease_until=NULL,result=%s,source_sha256=%s,delivery_state='pending',delivery_after=now()
                WHERE id=%s AND status='running' AND lease_id=%s AND lease_until>now() RETURNING id""",
                ('completed' if source_sha else 'failed',Jsonb(result),source_sha,job['id'],job['lease_id'])).fetchone()
            return bool(row)

    def claim_delivery(self):
        with self.transaction() as conn:
            conn.execute("""UPDATE cg.scan_jobs SET delivery_state='abandoned',delivery_lease=NULL
              WHERE delivery_state='pending' AND delivery_after<=now() AND delivery_attempts>=5""")
            row=conn.execute("""WITH candidate AS (
               SELECT id FROM cg.scan_jobs WHERE delivery_state='pending' AND delivery_after<=now()
                 AND delivery_attempts<5 ORDER BY delivery_after,id FOR UPDATE SKIP LOCKED LIMIT 1
              ) UPDATE cg.scan_jobs j SET delivery_lease=%s,delivery_attempts=j.delivery_attempts+1,
                 delivery_after=now()+interval '2 minutes' FROM candidate c WHERE j.id=c.id RETURNING j.*""",
                 (uuid4(),)).fetchone()
            if row:
                repo=conn.execute('SELECT full_name FROM cg.repositories WHERE enrollment_id=%s',(row['enrollment_id'],)).fetchone()
                if repo: return {**row,**repo}
            return None

    def delivered(self,job,success,check_state='disabled'):
        with self.transaction() as conn:
            conn.execute("""UPDATE cg.scan_jobs SET delivery_state=%s,check_delivery_state=%s,delivery_lease=NULL,
              delivery_after=now()+interval '2 minutes' WHERE id=%s AND delivery_lease=%s""",
              ('sent' if success else 'pending',check_state,job['id'],job['delivery_lease']))

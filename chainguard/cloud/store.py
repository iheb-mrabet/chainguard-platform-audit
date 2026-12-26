"""PostgreSQL control-plane persistence. Each tenant operation is transaction-scoped."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from uuid import uuid4
from .teams import permitted


class WorkspaceDenied(ValueError):
    pass


class EnrollmentConflict(ValueError):
    pass


def digest(value: str) -> bytes:
    return sha256(value.encode()).digest()


def now():
    return datetime.now(timezone.utc)


class CloudStore:
    def __init__(self, dsn: str):
        import psycopg
        from psycopg.rows import dict_row
        self.dsn = dsn
        self.driver = psycopg
        self.row_factory = dict_row
        # Never accept a migration-owner or RLS-bypassing connection as runtime.
        with self.transaction() as conn:
            row = conn.execute("""SELECT current_user AS role, rolsuper, rolbypassrls,
               EXISTS(SELECT 1 FROM pg_tables WHERE schemaname='cg' AND tableowner=current_user) AS owns_tables
               FROM pg_roles WHERE rolname=current_user""").fetchone()
            if row['role'] != 'cg_runtime' or row['rolsuper'] or row['rolbypassrls'] or row['owns_tables']:
                raise RuntimeError('Unsafe cloud database runtime role')
            schema = conn.execute("SELECT to_regclass('cg.service_heartbeats') AS table_name").fetchone()
            if not schema['table_name'] or not conn.execute("SELECT 1 FROM information_schema.columns WHERE table_schema='cg' AND table_name='workspaces' AND column_name='google_subject'").fetchone():
                raise RuntimeError('Cloud schema migrations required')

    @contextmanager
    def transaction(self, workspace=None, actor=None, capability='read'):
        with self.driver.connect(self.dsn, connect_timeout=5, row_factory=self.row_factory) as conn:
            conn.execute("SET LOCAL statement_timeout = '5s'")
            if workspace is not None:
                conn.execute("SELECT set_config('cg.workspace_id', %s, true)", (str(workspace),))
            if actor is not None:
                conn.execute("SELECT set_config('cg.actor_id', %s, true)", (str(actor),))
            if workspace is not None:
                row=conn.execute("SELECT kind FROM cg.workspaces WHERE id=%s",(workspace,)).fetchone()
                if not row:raise WorkspaceDenied('Workspace unavailable')
                if row['kind']=='team':
                    # Membership changes take the exclusive version of this advisory lock,
                    # so revocation cannot race a tenant data transaction.
                    if capability=='owner':
                        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("team:"+str(workspace),))
                    else:
                        conn.execute("SELECT pg_advisory_xact_lock_shared(hashtextextended(%s,0))",("team:"+str(workspace),))
                    member=conn.execute("SELECT role FROM cg.workspace_members WHERE workspace_id=%s AND member_id=%s",(workspace,actor)).fetchone()
                    if not member or not permitted(member['role'],capability):
                        raise WorkspaceDenied('Workspace access or role changed; refresh')
                elif actor is not None and actor!=workspace:
                    raise WorkspaceDenied('Workspace unavailable')
            yield conn

    def ready(self):
        try:
            with self.transaction() as conn:
                # Check the migrated schema and runtime role path, not just process liveness.
                conn.execute("SELECT id,retry_count FROM cg.scan_jobs LIMIT 1").fetchone()
                conn.execute("SELECT service FROM cg.service_heartbeats LIMIT 1").fetchone()
            return True
        except self.driver.Error:return False

    def create_attempt(self, state, browser, verifier, flow_kind="github-login", link_session=None):
        with self.transaction() as conn:
            # Bound persistent OAuth state and remove expired credentials.
            conn.execute("DELETE FROM cg.oauth_attempts WHERE expires_at <= now()")
            conn.execute("DELETE FROM cg.sessions WHERE expires_at <= now()")
            conn.execute("INSERT INTO cg.oauth_attempts(state_hash,browser_hash,verifier,expires_at,flow_kind,link_session_hash) VALUES (%s,%s,%s,%s,%s,%s)",
                         (digest(state),digest(browser),verifier,now()+timedelta(minutes=10),flow_kind,digest(link_session) if link_session else None))

    def consume_attempt(self, state, browser):
        with self.transaction() as conn:
            row = conn.execute("""DELETE FROM cg.oauth_attempts WHERE state_hash=%s AND browser_hash=%s
                        AND expires_at>now() AND flow_kind='github-login' RETURNING verifier""", (digest(state),digest(browser))).fetchone()
            return bytes(row['verifier']) if row else None

    def create_session(self, user_id, login, session, credential, expires_at, previous=None):
        with self.transaction() as conn:
            row = conn.execute("""INSERT INTO cg.workspaces(id,github_user_id,github_login) VALUES(%s,%s,%s)
                  ON CONFLICT(github_user_id) DO UPDATE SET github_login=excluded.github_login RETURNING id""",
                  (uuid4(),user_id,login)).fetchone()
            if previous:
                conn.execute("DELETE FROM cg.sessions WHERE token_hash=%s",(digest(previous),))
            conn.execute("INSERT INTO cg.sessions(token_hash,workspace_id,github_credential,expires_at) VALUES(%s,%s,%s,%s)",
                         (digest(session),row['id'],credential,expires_at))

    def session(self, value):
        with self.transaction() as conn:
            row=conn.execute("""SELECT w.id AS workspace_id,w.github_user_id,w.github_login,w.google_subject,w.google_email,s.github_credential
               FROM cg.sessions s JOIN cg.workspaces w ON w.id=s.workspace_id
               WHERE s.token_hash=%s AND s.expires_at>now() AND w.kind='personal'""",(digest(value),)).fetchone()
            return dict(row) if row else None

    def logout(self, value):
        with self.transaction() as conn:
            conn.execute("DELETE FROM cg.sessions WHERE token_hash=%s",(digest(value),))

    def list_repositories(self, workspace,actor=None):
        with self.transaction(workspace,actor,capability='read') as conn:
            return conn.execute("""SELECT github_repository_id,github_installation_id,full_name,default_branch,connected_at,pr_checks_enabled,default_monitor_enabled,policy_profile,policy_revision
                FROM cg.repositories WHERE workspace_id=%s ORDER BY full_name LIMIT 500""",(workspace,)).fetchall()

    def enroll(self,workspace,repo,actor=None):
        self.enroll_many(workspace,[repo],actor=actor)

    def enroll_many(self,workspace,repositories,pr_checks_enabled=None,actor=None):
        """Atomic selection with immutable repository and installation identities."""
        try:
            with self.transaction(workspace,actor,capability='manage') as conn:
                conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",(str(workspace),))
                conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(workspace),))
                current=conn.execute("SELECT github_repository_id,github_installation_id,pr_checks_enabled FROM cg.repositories WHERE workspace_id=%s",(workspace,)).fetchall()
                by_id={row['github_repository_id']:row for row in current}
                if len(by_id.keys()|{repo['id'] for repo in repositories})>500:
                    raise EnrollmentConflict('Workspace repository capacity reached')
                for repo in repositories:
                    existing=by_id.get(repo['id'])
                    if existing and existing['github_installation_id']!=repo['installation_id']:
                        conn.execute('DELETE FROM cg.repositories WHERE workspace_id=%s AND github_repository_id=%s',
                                     (workspace,repo['id']))
                        existing=None
                    enabled=bool(pr_checks_enabled) if pr_checks_enabled is not None else bool(existing and existing['pr_checks_enabled'])
                    conn.execute("""INSERT INTO cg.repositories(workspace_id,github_repository_id,github_installation_id,full_name,default_branch,pr_checks_enabled)
                        VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(workspace_id,github_repository_id) DO UPDATE SET
                        github_installation_id=excluded.github_installation_id,full_name=excluded.full_name,
                        default_branch=excluded.default_branch,pr_checks_enabled=excluded.pr_checks_enabled""",
                        (workspace,repo['id'],repo['installation_id'],repo['full_name'],repo['default_branch'],enabled))
                    if not existing:
                        conn.execute("INSERT INTO cg.audit_events(workspace_id,action,repository_id) VALUES(%s,%s,%s)",
                                     (workspace,'repository.connected',repo['id']))
                    if enabled!=bool(existing and existing['pr_checks_enabled']):
                        conn.execute("INSERT INTO cg.audit_events(workspace_id,action,repository_id) VALUES(%s,%s,%s)",
                                     (workspace,'repository.pr_checks_enabled' if enabled else 'repository.pr_checks_disabled',repo['id']))
        except self.driver.errors.UniqueViolation as exc:
            raise EnrollmentConflict('One or more repositories cannot be enrolled in this workspace') from exc

    def set_pr_checks(self,workspace,repo,enabled,actor=None):
        with self.transaction(workspace,actor,capability='manage') as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(workspace),))
            row=conn.execute("""SELECT pr_checks_enabled FROM cg.repositories
                WHERE workspace_id=%s AND github_repository_id=%s AND github_installation_id=%s""",
                (workspace,repo['id'],repo['installation_id'])).fetchone()
            if not row:return False
            if row['pr_checks_enabled']!=enabled:
                conn.execute("""UPDATE cg.repositories SET pr_checks_enabled=%s WHERE workspace_id=%s
                     AND github_repository_id=%s AND github_installation_id=%s""",
                     (enabled,workspace,repo['id'],repo['installation_id']))
                conn.execute("INSERT INTO cg.audit_events(workspace_id,action,repository_id) VALUES(%s,%s,%s)",
                    (workspace,'repository.pr_checks_enabled' if enabled else 'repository.pr_checks_disabled',repo['id']))
            return True

    def set_default_monitor(self,workspace,repo,enabled,actor=None):
        with self.transaction(workspace,actor,capability='manage') as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(workspace),))
            row=conn.execute("""SELECT default_monitor_enabled FROM cg.repositories
                WHERE workspace_id=%s AND github_repository_id=%s AND github_installation_id=%s""",
                (workspace,repo['id'],repo['installation_id'])).fetchone()
            if not row:return False
            if row['default_monitor_enabled']!=enabled:
                conn.execute("""UPDATE cg.repositories SET default_monitor_enabled=%s WHERE workspace_id=%s
                    AND github_repository_id=%s AND github_installation_id=%s""",
                    (enabled,workspace,repo['id'],repo['installation_id']))
                conn.execute("INSERT INTO cg.audit_events(workspace_id,action,repository_id) VALUES(%s,%s,%s)",
                    (workspace,'repository.default_monitor_enabled' if enabled else 'repository.default_monitor_disabled',repo['id']))
            return True

    def change_policy(self,workspace,repo,profile,expected_revision,commit,actor=None):
        from .queue import enqueue,QueueUnavailable
        from .risk import PROFILES
        from psycopg.types.json import Jsonb
        if profile not in PROFILES:raise QueueUnavailable('Unsupported policy profile')
        with self.transaction(workspace,actor,capability='manage') as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(workspace),))
            row=conn.execute("""SELECT workspace_id,github_repository_id,github_installation_id,enrollment_id,
                policy_profile,policy_revision,full_name FROM cg.repositories
                WHERE workspace_id=%s AND github_repository_id=%s AND github_installation_id=%s FOR UPDATE""",
                (workspace,repo['id'],repo['installation_id'])).fetchone()
            if not row or row['full_name']!=repo['full_name']:raise QueueUnavailable('Connected repository unavailable')
            if row['policy_revision']!=expected_revision:raise QueueUnavailable('Policy changed; refresh the workspace')
            if row['policy_profile']==profile:raise QueueUnavailable('Policy already selected')
            if conn.execute("""SELECT 1 FROM cg.scan_jobs WHERE enrollment_id=%s
                AND (status IN ('queued','running') OR delivery_state='pending') LIMIT 1""",
                (row['enrollment_id'],)).fetchone():
                raise QueueUnavailable('Wait for active assessments and GitHub delivery before changing policy')
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",('remediation:'+str(workspace),))
            if conn.execute("""SELECT 1 FROM cg.remediations m JOIN cg.scan_jobs j ON j.id=m.scan_id
                WHERE j.enrollment_id=%s AND m.status IN ('queued','generating','publishing','publish_queued') LIMIT 1""",
                (row['enrollment_id'],)).fetchone():
                raise QueueUnavailable('Wait for active AI remediation before changing policy')
            revision=expected_revision+1
            if revision>1000000:raise QueueUnavailable('Policy revision limit reached')
            conn.execute('UPDATE cg.repositories SET policy_profile=%s,policy_revision=%s WHERE enrollment_id=%s',
                         (profile,revision,row['enrollment_id']))
            conn.execute('INSERT INTO cg.audit_events(workspace_id,action,repository_id,details) VALUES(%s,%s,%s,%s)',
                (workspace,'repository.policy_changed',repo['id'],Jsonb({'from':row['policy_profile'],'to':profile,'revision':revision})))
            # The revision and a new default-branch assessment are committed atomically.
            job=enqueue(conn,row,commit,'refs/heads/'+repo['default_branch'],'manual')
            return {**job,'policy_profile':profile,'policy_revision':revision}

    def schedule_pr(self,workspace,repo,pr,actor=None):
        from .queue import enqueue,QueueUnavailable
        with self.transaction(workspace,actor,capability='scan') as conn:
            row=conn.execute("""SELECT workspace_id,github_repository_id,github_installation_id,enrollment_id,full_name
                FROM cg.repositories WHERE workspace_id=%s AND github_repository_id=%s AND github_installation_id=%s""",
                (workspace,repo['id'],repo['installation_id'])).fetchone()
            if not row or row['full_name']!=repo['full_name']:
                raise QueueUnavailable('Connect or reconnect this repository before scanning')
            result=enqueue(conn,row,pr['commit'],pr['branch'],'pull_request',pull_request_number=pr['number'],fresh=True)
            if actor is not None and not result['duplicate']:self._repo_event(conn,workspace,repo['id'],'repository.scan_requested')
            return result

    def disconnect(self, workspace, repo_id,actor=None):
        with self.transaction(workspace,actor,capability='manage') as conn:
            row=conn.execute("DELETE FROM cg.repositories WHERE workspace_id=%s AND github_repository_id=%s RETURNING github_repository_id",
                             (workspace,repo_id)).fetchone()
            if row:
                conn.execute("INSERT INTO cg.audit_events(workspace_id,action,repository_id) VALUES(%s,%s,%s)",
                             (workspace,'repository.disconnected',repo_id))
            return bool(row)

    def audit(self, workspace,actor=None):
        with self.transaction(workspace,actor,capability='read') as conn:
            return conn.execute("SELECT a.action,a.repository_id,a.occurred_at,a.details,w.github_login AS actor FROM cg.audit_events a LEFT JOIN cg.workspaces w ON w.id=a.actor_id WHERE a.workspace_id=%s ORDER BY a.id DESC LIMIT 100",
                                (workspace,)).fetchall()

    def schedule(self,workspace,repo,commit,actor=None):
        from .queue import enqueue,QueueUnavailable
        with self.transaction(workspace,actor,capability='scan') as conn:
            row=conn.execute("""SELECT workspace_id,github_repository_id,github_installation_id,enrollment_id,full_name
                FROM cg.repositories WHERE workspace_id=%s AND github_repository_id=%s AND github_installation_id=%s""",
                (workspace,repo['id'],repo['installation_id'])).fetchone()
            if not row or row['full_name']!=repo['full_name']:
                raise QueueUnavailable('Connect or reconnect this repository before scanning')
            result=enqueue(conn,row,commit,'refs/heads/'+repo['default_branch'],'manual',fresh=True)
            if actor is not None and not result['duplicate']:self._repo_event(conn,workspace,repo['id'],'repository.scan_requested')
            return result

    def retry_scan(self,workspace,identifier,accessible,actor=None):
        from .queue import enqueue
        with self.transaction(workspace,actor,capability='scan') as conn:
            row=conn.execute("""SELECT id,workspace_id,github_repository_id,github_installation_id,
                enrollment_id,commit_sha,branch_ref,pull_request_number,policy_revision FROM cg.scan_jobs WHERE id=%s AND workspace_id=%s""",
                (identifier,workspace)).fetchone()
            if not row or accessible.get(row['github_repository_id'])!=row['github_installation_id']:
                return None
            result=enqueue(conn,row,row['commit_sha'],row['branch_ref'],'manual',retry_id=identifier,pull_request_number=row['pull_request_number'])
            if actor is not None and not result['duplicate']:self._repo_event(conn,workspace,row['github_repository_id'],'repository.scan_requested')
            return result

    def resolve_scan(self,workspace,identifier,accessible,actor=None):
        from .queue import enqueue,QueueUnavailable,resolvable_scan
        with self.transaction(workspace,actor,capability='manage') as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("scan:"+str(workspace),))
            row=conn.execute("""SELECT j.*, (j.policy_revision=r.policy_revision) AS policy_current,
              NOT EXISTS(SELECT 1 FROM cg.scan_jobs newer WHERE newer.enrollment_id=j.enrollment_id
              AND newer.commit_sha=j.commit_sha AND newer.policy_revision=j.policy_revision
              AND newer.assessment_attempt>j.assessment_attempt) AS latest_attempt
              FROM cg.scan_jobs j JOIN cg.repositories r ON r.enrollment_id=j.enrollment_id
              WHERE j.id=%s AND j.workspace_id=%s""",(identifier,workspace)).fetchone()
            if not row or accessible.get(row['github_repository_id'])!=row['github_installation_id']:
                return None
            if not resolvable_scan(row):
                raise QueueUnavailable('Dependency resolution requires the latest eligible Python assessment')
            result=enqueue(conn,row,row['commit_sha'],row['branch_ref'],'manual',fresh=True,
                           pull_request_number=row['pull_request_number'],resolve_python=True)
            if not result['duplicate']:
                self._repo_event(conn,workspace,row['github_repository_id'],'dependency.resolution_requested')
            return result

    def list_scans(self,workspace,accessible,actor=None):
        if not accessible: return []
        with self.transaction(workspace,actor,capability='read') as conn:
            rows=conn.execute("""SELECT j.id,j.github_repository_id,j.github_installation_id,j.commit_sha,
                j.branch_ref,j.status,j.created_at,j.completed_at,j.delivery_state,j.assessment_attempt,j.pull_request_number,j.trigger_type,j.check_delivery_state,j.policy_profile,j.policy_revision,
                j.result->>'outcome' AS outcome,r.full_name,(j.policy_revision=r.policy_revision) AS policy_current
                FROM cg.scan_jobs j JOIN cg.repositories r ON r.enrollment_id=j.enrollment_id
                WHERE j.workspace_id=%s AND j.github_repository_id=ANY(%s)
                ORDER BY j.created_at DESC LIMIT 100""",(workspace,list(accessible))).fetchall()
            return [row for row in rows if accessible[row['github_repository_id']]==row['github_installation_id']]

    def posture(self,workspace,accessible,actor=None):
        from .posture import portfolio
        if not accessible:return portfolio([])
        with self.transaction(workspace,actor,capability='read') as conn:
            rows=conn.execute("""SELECT r.github_repository_id,r.github_installation_id,r.full_name,r.default_branch,
              r.policy_profile,r.policy_revision,j.id,j.status,j.commit_sha,j.completed_at,j.result->>'outcome' AS outcome,
              j.result->'scans' AS scans,COALESCE(j.result ? 'signed_evidence',false) AS signed,
              COALESCE((SELECT jsonb_object_agg(severity,n) FROM (
                SELECT COALESCE(f->>'severity','UNKNOWN') AS severity,count(*) AS n
                FROM jsonb_array_elements(COALESCE(j.result->'findings','[]'::jsonb)) f GROUP BY 1
              ) counts),'{}'::jsonb) AS severity_counts
              FROM cg.repositories r LEFT JOIN LATERAL (
                SELECT id,status,commit_sha,completed_at,result FROM cg.scan_jobs j
                WHERE j.enrollment_id=r.enrollment_id AND j.policy_revision=r.policy_revision
                AND j.branch_ref='refs/heads/'||r.default_branch AND j.pull_request_number IS NULL
                ORDER BY j.created_at DESC,j.id DESC LIMIT 1
              ) j ON true WHERE r.workspace_id=%s AND r.github_repository_id=ANY(%s)""",
              (workspace,list(accessible))).fetchall()
            visible=[r for r in rows if accessible.get(r['github_repository_id'])==r['github_installation_id']]
            counts={}
            if visible:
                counts={r['status']:r['n'] for r in conn.execute("""SELECT m.status,count(*) AS n FROM cg.remediations m
                    JOIN cg.scan_jobs j ON j.id=m.scan_id JOIN cg.repositories r ON r.enrollment_id=j.enrollment_id
                    WHERE m.workspace_id=%s AND r.github_repository_id=ANY(%s) GROUP BY m.status""",
                    (workspace,[r['github_repository_id'] for r in visible])).fetchall()}
            return portfolio(visible,counts)

    def vulnerability_history(self,workspace,repo_id,accessible,actor=None):
        from .posture import observations
        if repo_id not in accessible:return None
        with self.transaction(workspace,actor,capability='read') as conn:
            repo=conn.execute("""SELECT enrollment_id,full_name,default_branch,policy_revision FROM cg.repositories
                WHERE workspace_id=%s AND github_repository_id=%s AND github_installation_id=%s""",
                (workspace,repo_id,accessible[repo_id])).fetchone()
            if not repo:return None
            rows=conn.execute("""SELECT id,commit_sha,status,completed_at,result->'findings' AS findings,
                result->'scans' AS scans,COALESCE(result ? 'signed_evidence',false) AS signed
                FROM cg.scan_jobs WHERE enrollment_id=%s AND policy_revision=%s
                AND branch_ref=%s AND pull_request_number IS NULL
                AND status IN ('completed','failed') ORDER BY created_at DESC,id DESC LIMIT 2""",
                (repo['enrollment_id'],repo['policy_revision'],'refs/heads/'+repo['default_branch'])).fetchall()
            return {'repository_id':str(repo_id),'full_name':repo['full_name'],'branch':repo['default_branch'],
                    **observations(rows[0] if rows else None,rows[1] if len(rows)>1 else None)}

    def get_scan(self,workspace,identifier,accessible,actor=None):
        with self.transaction(workspace,actor,capability='read') as conn:
            row=conn.execute("""SELECT j.id,j.github_repository_id,j.github_installation_id,j.commit_sha,j.branch_ref,
              j.status,j.created_at,j.completed_at,j.result,j.delivery_state,j.source_sha256,j.assessment_attempt,j.retry_count,j.pull_request_number,j.trigger_type,j.check_delivery_state,j.policy_profile,j.policy_revision,j.resolve_python,r.full_name,(j.policy_revision=r.policy_revision) AS policy_current,
              NOT EXISTS(SELECT 1 FROM cg.scan_jobs newer WHERE newer.enrollment_id=j.enrollment_id
                AND newer.commit_sha=j.commit_sha AND newer.policy_revision=j.policy_revision AND newer.assessment_attempt>j.assessment_attempt) AND j.policy_revision=r.policy_revision AS latest_attempt
              FROM cg.scan_jobs j JOIN cg.repositories r ON r.enrollment_id=j.enrollment_id
              WHERE j.workspace_id=%s AND j.id=%s""",(workspace,identifier)).fetchone()
            return row if row and accessible.get(row['github_repository_id'])==row['github_installation_id'] else None

    def consume_flow(self,state,browser,provider,link_session=None):
        if provider not in ('github','google'):raise ValueError('Invalid OAuth provider')
        with self.transaction() as conn:
            row=conn.execute("""DELETE FROM cg.oauth_attempts WHERE state_hash=%s AND browser_hash=%s
                AND expires_at>now() AND flow_kind=ANY(%s)
                AND (link_session_hash IS NULL OR link_session_hash=%s)
                RETURNING flow_kind,verifier""",(digest(state),digest(browser),
                [provider+'-login',provider+'-link'],digest(link_session) if link_session else None)).fetchone()
            return dict(row) if row else None

    def google_session(self,subject,email,session,expires_at,previous=None):
        with self.transaction() as conn:
            row=conn.execute("""INSERT INTO cg.workspaces(id,google_subject,google_email) VALUES(%s,%s,%s)
                ON CONFLICT(google_subject) DO UPDATE SET google_email=excluded.google_email RETURNING id""",
                (uuid4(),subject,email)).fetchone()
            if previous:conn.execute('DELETE FROM cg.sessions WHERE token_hash=%s',(digest(previous),))
            conn.execute('INSERT INTO cg.sessions(token_hash,workspace_id,github_credential,expires_at) VALUES(%s,%s,NULL,%s)',
                         (digest(session),row['id'],expires_at))

    def link_identity(self,previous,provider,identity,login,session,credential,expires_at):
        """Link only from a still-active explicit session; never merge by email."""
        try:
            with self.transaction() as conn:
                active=conn.execute("""SELECT workspace_id,github_credential,expires_at FROM cg.sessions
                 WHERE token_hash=%s AND expires_at>now() FOR UPDATE""",(digest(previous),)).fetchone()
                if not active:raise EnrollmentConflict('Link session expired; sign in again')
                if provider=='github':
                    result=conn.execute("""UPDATE cg.workspaces SET github_user_id=%s,github_login=%s
                        WHERE id=%s AND (github_user_id IS NULL OR github_user_id=%s) RETURNING id""",
                        (identity,login,active['workspace_id'],identity)).fetchone()
                    encrypted=credential
                elif provider=='google':
                    result=conn.execute("""UPDATE cg.workspaces SET google_subject=%s,google_email=%s
                        WHERE id=%s AND (google_subject IS NULL OR google_subject=%s) RETURNING id""",
                        (identity,login,active['workspace_id'],identity)).fetchone()
                    encrypted=active['github_credential']
                    expires_at=min(expires_at,active['expires_at'])
                else:raise ValueError('Invalid identity provider')
                if not result:raise EnrollmentConflict('Different provider account already linked')
                conn.execute('DELETE FROM cg.sessions WHERE token_hash=%s',(digest(previous),))
                conn.execute('INSERT INTO cg.sessions(token_hash,workspace_id,github_credential,expires_at) VALUES(%s,%s,%s,%s)',
                             (digest(session),result['id'],encrypted,expires_at))
        except self.driver.errors.UniqueViolation as exc:
            raise EnrollmentConflict('Provider account already belongs to another workspace; sign in to that workspace') from exc

    def request_remediation(self,workspace,scan_id,index,accessible,retry=False,actor=None):
        from .remediation_queue import request
        with self.transaction(workspace,actor,capability='manage') as conn:
            from .queue import QueueUnavailable
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",('remediation:'+str(workspace),))
            scan=conn.execute("""SELECT j.*,r.policy_revision AS current_policy_revision FROM cg.scan_jobs j
                JOIN cg.repositories r ON r.enrollment_id=j.enrollment_id WHERE j.workspace_id=%s AND j.id=%s""",
                (workspace,scan_id)).fetchone()
            if not scan or accessible.get(scan['github_repository_id'])!=scan['github_installation_id']:
                return None
            if scan['policy_revision']!=scan['current_policy_revision']:
                raise QueueUnavailable('Policy changed; assess the current revision before requesting remediation')
            result=request(conn,scan,index,retry=retry)
            if actor is not None:self._repo_event(conn,workspace,scan["github_repository_id"],"remediation.requested")
            return result

    def remediations(self,workspace,scan_id,accessible,actor=None):
        with self.transaction(workspace,actor,capability='read') as conn:
            source=conn.execute('SELECT github_repository_id,github_installation_id FROM cg.scan_jobs WHERE workspace_id=%s AND id=%s',
                                (workspace,scan_id)).fetchone()
            if not source or accessible.get(source['github_repository_id'])!=source['github_installation_id']:return None
            return conn.execute("""SELECT id,finding_index,status,proposal,proposal_sha256,approved_sha256,pr_url,error,created_at
                FROM cg.remediations WHERE workspace_id=%s AND scan_id=%s ORDER BY created_at DESC""",(workspace,scan_id)).fetchall()

    def approve_remediation(self,workspace,scan_id,task_id,proposal_digest,accessible,actor=None):
        with self.transaction(workspace,actor,capability='manage') as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",('remediation:'+str(workspace),))
            scan=conn.execute("""SELECT j.github_repository_id,j.github_installation_id,j.policy_revision,r.policy_revision AS current_policy_revision
                FROM cg.scan_jobs j JOIN cg.repositories r ON r.enrollment_id=j.enrollment_id WHERE j.workspace_id=%s AND j.id=%s""",
                              (workspace,scan_id)).fetchone()
            if not scan or accessible.get(scan['github_repository_id'])!=scan['github_installation_id'] or scan['policy_revision']!=scan['current_policy_revision']:return False
            if conn.execute("SELECT 1 FROM cg.remediations WHERE workspace_id=%s AND status IN ('queued','generating','publishing','publish_queued')",(workspace,)).fetchone():
                return False
            row=conn.execute("""UPDATE cg.remediations SET status='publish_queued',approved_sha256=%s,publish_requested_at=now()
                WHERE workspace_id=%s AND scan_id=%s AND id=%s AND status='review' AND proposal_sha256=%s
                AND proposal->'payload'->>'validation_contract'='functional-v2'
                AND proposal->'payload'->'validation_passed'='true'::jsonb
                AND proposal->'payload'->'scanner_validation_passed'='true'::jsonb
                AND proposal->'payload'->'runtime_validation'->>'baseline_tests'='passed'
                AND proposal->'payload'->'runtime_validation'->>'candidate_tests'='passed'
                AND proposal->'payload'->'runtime_validation'->>'syntax'='passed'
                AND proposal->'payload'->'runtime_validation'->'tests_executed'='true'::jsonb RETURNING id""",
                (proposal_digest,workspace,scan_id,task_id,proposal_digest)).fetchone()
            if row and actor is not None:self._repo_event(conn,workspace,scan["github_repository_id"],"remediation.approved")
            return bool(row)

    @staticmethod
    def _repo_event(conn,workspace,repo,action):
        conn.execute("INSERT INTO cg.audit_events(workspace_id,action,repository_id) VALUES(%s,%s,%s)",(workspace,action,repo))

    def operations(self,workspace,accessible,actor=None):
        with self.transaction(workspace,actor) as conn:
            services=conn.execute("""SELECT service,last_seen, last_seen>now()-interval '2 minutes' AS online
                FROM cg.service_heartbeats ORDER BY service""").fetchall()
            counts=conn.execute("""SELECT count(*) FILTER(WHERE j.status='queued') AS queued,
                count(*) FILTER(WHERE j.status='running') AS running,
                count(*) FILTER(WHERE j.status='running' AND j.lease_until<=now()) AS expired_leases,
                count(*) FILTER(WHERE j.delivery_state='pending') AS pending_delivery,
                count(*) FILTER(WHERE j.delivery_state='abandoned') AS abandoned_delivery,
                min(j.created_at) FILTER(WHERE j.status='queued') AS oldest_queued
                FROM cg.scan_jobs j JOIN unnest(%s::bigint[],%s::bigint[]) AS a(repo,installation)
                    ON a.repo=j.github_repository_id AND a.installation=j.github_installation_id
                WHERE j.workspace_id=%s""",(list(accessible),list(accessible.values()),workspace)).fetchone()
            return {'services':services,'queue':counts}

    # Team tenancy is separate from authentication: session.workspace_id always
    # identifies the personal identity, not a mutable active tenant.
    def workspaces(self,actor):
        with self.transaction() as conn:
            conn.execute("SELECT set_config('cg.actor_id',%s,true)",(str(actor),))
            return conn.execute("""SELECT id,'Personal workspace' AS name,'personal' AS kind,'owner' AS role
                FROM cg.workspaces WHERE id=%s AND kind='personal'
                UNION ALL SELECT w.id,w.display_name,w.kind,m.role FROM cg.workspace_members m
                JOIN cg.workspaces w ON w.id=m.workspace_id
                WHERE m.member_id=%s AND w.kind='team' ORDER BY kind,name""",(actor,actor)).fetchall()

    def workspace_access(self,actor,workspace):
        if workspace==actor:return {'id':actor,'name':'Personal workspace','kind':'personal','role':'owner'}
        return next((w for w in self.workspaces(actor) if w['id']==workspace),None)

    @staticmethod
    def _team_event(conn,workspace,actor,action,target=None,details=None):
        from psycopg.types.json import Jsonb
        conn.execute("""INSERT INTO cg.team_events(workspace_id,actor_id,action,target,details)
            VALUES(%s,%s,%s,%s,%s)""",(workspace,actor,action,target,Jsonb(details or {})))

    def create_team(self,actor,name):
        with self.transaction() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("team-user:"+str(actor),))
            conn.execute("SELECT set_config('cg.actor_id',%s,true)",(str(actor),))
            identity=conn.execute("SELECT github_user_id FROM cg.workspaces WHERE id=%s AND kind='personal'",(actor,)).fetchone()
            if not identity or not identity['github_user_id']:raise WorkspaceDenied('Link GitHub before creating a team')
            if conn.execute("SELECT count(*) AS n FROM cg.workspace_members WHERE member_id=%s",(actor,)).fetchone()['n']>=20:
                raise EnrollmentConflict('Workspace membership limit reached')
            wid=uuid4()
            conn.execute("SELECT set_config('cg.workspace_id',%s,true)",(str(wid),))
            conn.execute("INSERT INTO cg.workspaces(id,kind,display_name,created_by) VALUES(%s,'team',%s,%s)",(wid,name,actor))
            conn.execute("INSERT INTO cg.workspace_members(workspace_id,member_id,role) VALUES(%s,%s,'owner')",(wid,actor))
            self._team_event(conn,wid,actor,'team.created')
            return {'id':wid,'name':name,'kind':'team','role':'owner'}

    def team_members(self,workspace,actor):
        with self.transaction(workspace,actor) as conn:
            return conn.execute("""SELECT m.member_id,m.role,m.joined_at,u.github_login
                FROM cg.workspace_members m JOIN cg.workspaces u ON u.id=m.member_id
                WHERE m.workspace_id=%s ORDER BY CASE m.role WHEN 'owner' THEN 0 ELSE 1 END,u.github_login""",
                (workspace,)).fetchall()

    def team_invites(self,workspace,actor):
        with self.transaction(workspace,actor,capability='owner') as conn:
            return conn.execute("""SELECT target_login,role,expires_at,created_at,target_github_id
                FROM cg.team_invites WHERE workspace_id=%s AND expires_at>now() ORDER BY created_at DESC""",(workspace,)).fetchall()

    def invite(self,workspace,actor,target,role,token):
        with self.transaction(workspace,actor,capability='owner') as conn:
            if conn.execute("""SELECT 1 FROM cg.workspace_members m JOIN cg.workspaces w ON w.id=m.member_id
                WHERE m.workspace_id=%s AND w.github_user_id=%s""",(workspace,target['id'])).fetchone():
                raise EnrollmentConflict('That GitHub account is already a member')
            conn.execute("DELETE FROM cg.team_invites WHERE workspace_id=%s AND (expires_at<=now() OR target_github_id=%s)",(workspace,target['id']))
            members=conn.execute("SELECT count(*) AS n FROM cg.workspace_members WHERE workspace_id=%s",(workspace,)).fetchone()['n']
            pending=conn.execute("SELECT count(*) AS n FROM cg.team_invites WHERE workspace_id=%s",(workspace,)).fetchone()['n']
            if members+pending>=50:raise EnrollmentConflict('Team membership and invitation limit reached')
            expiry=now()+timedelta(hours=24)
            conn.execute("""INSERT INTO cg.team_invites(token_hash,workspace_id,target_github_id,target_login,role,expires_at)
                VALUES(%s,%s,%s,%s,%s,%s)""",(digest(token),workspace,target['id'],target['login'],role,expiry))
            self._team_event(conn,workspace,actor,'member.invited',target['login'],{'role':role})
            return expiry

    def accept_invite(self,actor,token):
        with self.transaction() as conn:
            conn.execute("SELECT set_config('cg.actor_id',%s,true)",(str(actor),))
            # The RLS predicate and the explicit immutable GitHub identity check
            # both bind the code to its intended recipient.
            identity=conn.execute("SELECT github_user_id,github_login FROM cg.workspaces WHERE id=%s AND kind='personal'",(actor,)).fetchone()
            if not identity or not identity['github_user_id']:raise WorkspaceDenied('Link GitHub before accepting an invitation')
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("team-user:"+str(actor),))
            row=conn.execute("""SELECT workspace_id FROM cg.team_invites
                WHERE token_hash=%s AND target_github_id=%s AND expires_at>now()""",(digest(token),identity['github_user_id'])).fetchone()
            if not row:raise WorkspaceDenied('Invitation unavailable or expired')
            wid=row['workspace_id']
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",("team:"+str(wid),))
            conn.execute("SELECT set_config('cg.workspace_id',%s,true)",(str(wid),))
            invite=conn.execute("""SELECT role FROM cg.team_invites WHERE token_hash=%s AND workspace_id=%s
                AND target_github_id=%s AND expires_at>now()""",(digest(token),wid,identity['github_user_id'])).fetchone()
            if not invite:raise WorkspaceDenied('Invitation unavailable or expired')
            if conn.execute("SELECT count(*) AS n FROM cg.workspace_members WHERE member_id=%s",(actor,)).fetchone()['n']>=20:
                raise EnrollmentConflict('Workspace membership limit reached')
            if conn.execute("SELECT count(*) AS n FROM cg.workspace_members WHERE workspace_id=%s",(wid,)).fetchone()['n']>=50:
                raise EnrollmentConflict('Team membership limit reached')
            conn.execute("INSERT INTO cg.workspace_members(workspace_id,member_id,role) VALUES(%s,%s,%s)",(wid,actor,invite['role']))
            conn.execute("DELETE FROM cg.team_invites WHERE token_hash=%s",(digest(token),))
            self._team_event(conn,wid,actor,'member.joined',identity['github_login'],{'role':invite['role']})
            name=conn.execute("SELECT display_name FROM cg.workspaces WHERE id=%s",(wid,)).fetchone()['display_name']
            return {'id':wid,'name':name,'kind':'team','role':invite['role']}

    def revoke_invite(self,workspace,actor,target):
        with self.transaction(workspace,actor,capability='owner') as conn:
            result=conn.execute("""DELETE FROM cg.team_invites WHERE workspace_id=%s AND target_github_id=%s
                RETURNING target_login""",(workspace,target)).fetchone()
            if result:self._team_event(conn,workspace,actor,'invite.revoked',result['target_login'])
            return bool(result)

    def update_member(self,workspace,actor,member,role=None):
        with self.transaction(workspace,actor,capability='owner') as conn:
            current=conn.execute("""SELECT m.role,u.github_login FROM cg.workspace_members m
                JOIN cg.workspaces u ON u.id=m.member_id WHERE m.workspace_id=%s AND m.member_id=%s""",(workspace,member)).fetchone()
            if not current or current['role']=='owner':return False
            if role is None:
                conn.execute("DELETE FROM cg.workspace_members WHERE workspace_id=%s AND member_id=%s",(workspace,member))
                self._team_event(conn,workspace,actor,'member.removed',current['github_login'],{'role':current['role']})
            elif role!=current['role']:
                conn.execute("UPDATE cg.workspace_members SET role=%s WHERE workspace_id=%s AND member_id=%s",(role,workspace,member))
                self._team_event(conn,workspace,actor,'member.role_changed',current['github_login'],{'from':current['role'],'to':role})
            return True

    def team_activity(self,workspace,actor):
        with self.transaction(workspace,actor) as conn:
            return conn.execute("""SELECT e.action,e.target,e.details,e.occurred_at,w.github_login AS actor
                FROM cg.team_events e JOIN cg.workspaces w ON w.id=e.actor_id WHERE e.workspace_id=%s
                ORDER BY e.id DESC LIMIT 100""",(workspace,)).fetchall()

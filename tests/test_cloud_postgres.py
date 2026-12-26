"""Real PostgreSQL integration tests (dedicated disposable database only)."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
import secrets
import unittest
from uuid import uuid4

from chainguard.cloud.store import CloudStore,EnrollmentConflict,now
from chainguard.cloud.queue import IngressStore,WorkerStore,DiscoveryStore,DeliveryConflict,QueueUnavailable,REQUIRED_SCANNERS


@unittest.skipUnless(os.environ.get('CG_TEST_POSTGRES_DSN'),'requires disposable PostgreSQL')
class PostgresIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from psycopg.conninfo import make_conninfo
        from scripts.cloud_dev import migrate,ROLES
        cls.pg=psycopg
        admin=os.environ['CG_TEST_POSTGRES_DSN']
        credential=secrets.token_urlsafe(32)
        roles=dict.fromkeys(ROLES,credential)
        # Test the actual operator migration path and repeat it for idempotence.
        migrate(admin,roles)
        migrate(admin,roles)
        cls.dsn=make_conninfo(admin,user='cg_runtime',password=credential)
        cls.store=CloudStore(cls.dsn)
        cls.admin=admin
        cls.ingress=IngressStore(make_conninfo(admin,user='cg_ingress',password=credential))
        cls.worker=WorkerStore(make_conninfo(admin,user='cg_worker',password=credential))
        cls.discovery=DiscoveryStore(make_conninfo(admin,user='cg_discovery',password=credential))

    def identities(self):
        names=[secrets.token_urlsafe(32) for _ in range(2)]
        for idx,name in enumerate(names):
            # Valid immutable IDs; random to keep tests independent.
            self.store.create_session(secrets.randbelow(2**62)+1,'user'+str(idx),name,b'encrypted',
                                      now()+timedelta(minutes=30))
        return [self.store.session(x)['workspace_id'] for x in names],names

    def test_shared_workspace_membership_and_role_boundaries(self):
        from chainguard.cloud.store import WorkspaceDenied
        (owner,member),tokens=self.identities()
        third_token=secrets.token_urlsafe(32)
        self.store.create_session(secrets.randbelow(2**62)+1,'outsider',third_token,b'encrypted',now()+timedelta(minutes=30))
        outsider=self.store.session(third_token)['workspace_id']
        user=self.store.session(tokens[1])
        target={'id':user['github_user_id'],'login':user['github_login']}
        team=self.store.create_team(owner,'Engineering security')
        wid=team['id']
        repo={'id':secrets.randbelow(2**62)+1,'installation_id':7,'full_name':'owner/team-private','default_branch':'main'}
        self.assertEqual(self.store.workspace_access(owner,wid)['role'],'owner')
        self.assertIsNone(self.store.workspace_access(member,wid))
        self.assertIsNone(self.store.workspace_access(outsider,wid))
        self.store.enroll(wid,repo,actor=owner)
        self.assertEqual(self.store.list_repositories(owner),[])
        with self.assertRaises(WorkspaceDenied):self.store.list_repositories(wid)
        code=secrets.token_urlsafe(48)
        self.store.invite(wid,owner,target,'viewer',code)
        with self.assertRaises(WorkspaceDenied):self.store.accept_invite(outsider,code)
        self.assertEqual(self.store.accept_invite(member,code)['role'],'viewer')
        with self.assertRaises(WorkspaceDenied):self.store.accept_invite(member,code)
        self.assertEqual(self.store.workspace_access(member,wid)['role'],'viewer')
        self.assertEqual(len(self.store.list_repositories(wid,actor=member)),1)
        with self.assertRaises(WorkspaceDenied):self.store.schedule(wid,repo,'a'*40,actor=member)
        with self.assertRaises(WorkspaceDenied):self.store.disconnect(wid,repo['id'],actor=member)
        with self.assertRaises(WorkspaceDenied):self.store.team_invites(wid,member)
        with self.assertRaises(WorkspaceDenied):self.store.update_member(wid,member,member,'admin')
        # A query accidentally bypassing application mutation checks still cannot write as viewer.
        with self.store.transaction(wid,member) as conn:
            self.assertEqual(conn.execute("UPDATE cg.repositories SET pr_checks_enabled=true RETURNING github_repository_id").fetchall(),[])
        self.assertTrue(self.store.update_member(wid,owner,member,'analyst'))
        job=self.store.schedule(wid,repo,'a'*40,actor=member)
        self.assertEqual(job['status'],'queued')
        with self.assertRaises(WorkspaceDenied):self.store.set_pr_checks(wid,repo,True,actor=member)
        self.assertTrue(self.store.update_member(wid,owner,member,'admin'))
        self.assertTrue(self.store.set_pr_checks(wid,repo,True,actor=member))
        self.assertFalse(self.store.update_member(wid,owner,owner,'viewer'))
        self.assertTrue(self.store.update_member(wid,owner,member))
        self.assertIsNone(self.store.workspace_access(member,wid))
        with self.assertRaises(WorkspaceDenied):self.store.list_scans(wid,{repo['id']:7},actor=member)
        self.assertEqual(len(self.store.team_members(wid,owner)),1)
        self.assertIn('member.removed',[e['action'] for e in self.store.team_activity(wid,owner)])
        self.store.disconnect(wid,repo['id'],actor=owner)

    def test_invite_revocation_and_team_rls_without_actor(self):
        from chainguard.cloud.store import WorkspaceDenied
        (owner,member),tokens=self.identities()
        target=self.store.session(tokens[1])
        wid=self.store.create_team(owner,'Another team')['id']
        code=secrets.token_urlsafe(48)
        uid=target['github_user_id']
        self.store.invite(wid,owner,{'id':uid,'login':target['github_login']},'admin',code)
        self.assertTrue(self.store.revoke_invite(wid,owner,uid))
        with self.assertRaises(WorkspaceDenied):self.store.accept_invite(member,code)
        with self.store.transaction() as conn:
            conn.execute("SELECT set_config('cg.workspace_id',%s,true)",(str(wid),))
            self.assertFalse(conn.execute("SELECT cg.workspace_access(%s,'read') AS permitted",(wid,)).fetchone()['permitted'])
        # Unknown actor or forged workspace ID must fail closed even with a tenant GUC.
        with self.store.transaction() as conn:
            conn.execute("SELECT set_config('cg.workspace_id',%s,true)",(str(wid),))
            conn.execute("SELECT set_config('cg.actor_id',%s,true)",(str(member),))
            self.assertFalse(conn.execute("SELECT cg.workspace_access(%s,'manage') AS permitted",(wid,)).fetchone()['permitted'])

    def test_heartbeat_and_queue_metrics_are_scoped(self):
        (one,two),_=self.identities()
        repo={'id':secrets.randbelow(2**62)+1,'installation_id':7,'full_name':'owner/metrics','default_branch':'main'}
        self.store.enroll(one,repo)
        try:
            self.worker.heartbeat()
            self.discovery.heartbeat()
            self.store.schedule(one,repo,'d'*40)
            result=self.store.operations(one,{repo['id']:7})
            self.assertEqual(result['queue']['queued'],1)
            self.assertTrue(any(x['service']=='cg_worker' and x['online'] for x in result['services']))
            self.assertEqual(self.store.operations(one,{repo['id']:8})['queue']['queued'],0)
            self.assertEqual(self.store.operations(two,{repo['id']:7})['queue']['queued'],0)
            with self.assertRaises(self.pg.errors.InsufficientPrivilege):
                with self.worker.transaction() as conn:conn.execute("INSERT INTO cg.service_heartbeats(service) VALUES('cg_remediator')")
        finally:self.store.disconnect(one,repo['id'])

    def test_batch_and_opt_in_discovery_isolation(self):
        (one,two),_=self.identities()
        rid=secrets.randbelow(2**62)+1
        a={'id':rid,'installation_id':7,'full_name':'owner/selected','default_branch':'main'}
        b={**a,'id':rid+1,'full_name':'owner/second'}
        c={**a,'id':rid+2,'full_name':'owner/conflict'}
        self.store.enroll(two,c)
        try:
            with self.assertRaises(EnrollmentConflict):
                self.store.enroll_many(one,[b,c],True)
            self.assertEqual(self.store.list_repositories(one),[])
            self.store.enroll_many(one,[a,b],True)
            self.assertTrue(self.store.set_pr_checks(one,b,False))
            self.assertFalse(self.store.set_pr_checks(two,a,False))
            repos=self.discovery.repositories()
            selected=next(row for row in repos if row['github_repository_id']==rid)
            self.assertNotIn(rid+1,{row['github_repository_id'] for row in repos})
            self.assertNotIn(rid+2,{row['github_repository_id'] for row in repos})
            pr={'commit':'c'*40,'branch':'refs/heads/feature','number':42}
            first=self.discovery.schedule(selected,pr)
            self.assertEqual(self.discovery.schedule(selected,pr)['id'],first['id'])
            scans=self.store.list_scans(one,{rid:7})
            self.assertEqual(scans[0]['pull_request_number'],42)
            self.assertEqual(scans[0]['trigger_type'],'pull_request')
            with self.assertRaises(self.pg.errors.InsufficientPrivilege):
                with self.discovery.transaction() as conn:conn.execute('SELECT result FROM cg.scan_jobs')
            self.assertTrue(self.store.set_pr_checks(one,a,False))
            self.assertIsNone(self.discovery.schedule(selected,{**pr,'commit':'d'*40}))
            self.assertEqual(self.ingress.accept(secrets.token_urlsafe(12),'e'*64,
                {'action':'pull_request','repository':rid,'installation':7,'commit':'d'*40,'branch':pr['branch'],'number':43}),'ignored')
        finally:
            self.store.disconnect(one,rid)
            self.store.disconnect(one,rid+1)
            self.store.disconnect(two,rid+2)

    def test_isolation_and_append_only_audit(self):
        (one,two),_=self.identities()
        repo={'id':secrets.randbelow(2**62)+1,'installation_id':7,'full_name':'owner/private','default_branch':'main'}
        self.store.enroll(one,repo)
        self.store.enroll(one,repo)
        self.assertEqual(len(self.store.list_repositories(one)),1)
        self.assertEqual(self.store.list_repositories(two),[])
        self.assertEqual(len(self.store.audit(one)),1)
        self.assertEqual(self.store.audit(two),[])
        self.assertFalse(self.store.disconnect(two,repo['id']))
        with self.assertRaises(EnrollmentConflict):
            self.store.enroll(two,repo)
        with self.store.transaction(two) as conn:
            # Even a query that accidentally omits its tenant predicate cannot read A's rows.
            self.assertEqual(conn.execute('SELECT * FROM cg.repositories').fetchall(),[])
            self.assertEqual(conn.execute('SELECT * FROM cg.audit_events').fetchall(),[])
        with self.store.transaction() as conn:
            self.assertEqual(conn.execute('SELECT * FROM cg.repositories').fetchall(),[])
        with self.assertRaises(self.pg.errors.InsufficientPrivilege):
            with self.store.transaction(two) as conn:
                conn.execute('INSERT INTO cg.repositories(workspace_id,github_repository_id,github_installation_id,full_name,default_branch) VALUES(%s,%s,%s,%s,%s)',
                             (one,secrets.randbelow(2**62)+1,7,'owner/forbidden','main'))
        with self.assertRaises(self.pg.errors.InsufficientPrivilege):
            with self.store.transaction(one) as conn:
                conn.execute('DELETE FROM cg.audit_events')
        self.assertTrue(self.store.disconnect(one,repo['id']))
        self.assertEqual(len(self.store.audit(one)),2)

    def test_session_rotation_expiry_one_time_attempt_and_owner_rejection(self):
        with self.assertRaises(RuntimeError):
            CloudStore(self.admin)
        (one,_),tokens=self.identities()
        user=self.store.session(tokens[0])['github_user_id']
        next_token=secrets.token_urlsafe(32)
        self.store.create_session(user,'renamed',next_token,b'encrypted',now()+timedelta(minutes=5),previous=tokens[0])
        self.assertIsNone(self.store.session(tokens[0]))
        self.assertEqual(self.store.session(next_token)['workspace_id'],one)
        self.store.logout(next_token)
        self.assertIsNone(self.store.session(next_token))
        state,browser=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
        self.store.create_attempt(state,browser,b'encrypted-verifier')
        self.assertIsNone(self.store.consume_attempt(state,'wrong-browser'))
        self.assertEqual(self.store.consume_attempt(state,browser),b'encrypted-verifier')
        self.assertIsNone(self.store.consume_attempt(state,browser))
        expired=secrets.token_urlsafe(32)
        self.store.create_session(user,'renamed',expired,b'encrypted',now()-timedelta(seconds=1))
        self.assertIsNone(self.store.session(expired))

    def test_default_monitor_is_opt_in_and_deduplicates_distinct_branch_context(self):
        (one,two),_=self.identities()
        rid=secrets.randbelow(2**62)+1
        repo={'id':rid,'installation_id':7,'full_name':'owner/monitor','default_branch':'main'}
        self.store.enroll(one,repo)
        try:
            self.assertNotIn(rid,{r['github_repository_id'] for r in self.discovery.repositories()})
            self.assertFalse(self.store.set_default_monitor(two,repo,True))
            self.assertTrue(self.store.set_default_monitor(one,repo,True))
            selected=next(r for r in self.discovery.repositories() if r['github_repository_id']==rid)
            self.assertTrue(selected['default_monitor_enabled'])
            self.assertFalse(selected['pr_checks_enabled'])
            pr=self.store.schedule_pr(one,repo,{'number':7,'commit':'c'*40,'branch':'refs/heads/feature'})
            self.assertEqual(self.discovery.schedule_default(selected,'c'*40)['id'],pr['id'])
            job=self.worker.claim()
            self.assertEqual(str(job['id']),pr['id'])
            self.worker.finish(job,{'outcome':'DENY'},'a'*64)
            self.worker.delivered(self.worker.claim_delivery(),True)
            default=self.discovery.schedule_default(selected,'c'*40)
            self.assertNotEqual(default['id'],pr['id'])
            self.assertEqual(self.discovery.schedule_default(selected,'c'*40)['id'],default['id'])
            job=self.worker.claim()
            self.assertEqual(job['branch_ref'],'refs/heads/main')
            self.assertEqual(job['assessment_attempt'],2)
            self.assertIsNone(job['pull_request_number'])
            self.worker.finish(job,{'outcome':'DENY'},'a'*64)
            self.worker.delivered(self.worker.claim_delivery(),True)
            self.assertEqual(self.discovery.schedule_default(selected,'c'*40)['id'],default['id'])
            self.assertTrue(self.store.set_default_monitor(one,repo,False))
            self.assertIsNone(self.discovery.schedule_default(selected,'d'*40))
        finally:self.store.disconnect(one,rid)

    def test_dependency_candidate_resolution_requires_owner_and_new_job(self):
        (owner,outsider),_=self.identities()
        rid=secrets.randbelow(2**62)+1
        repo={'id':rid,'installation_id':7,'full_name':'owner/dependency-candidate','default_branch':'main'}
        self.store.enroll(owner,repo)
        accessible={rid:7}
        try:
            first=self.store.schedule(owner,repo,'a'*40)
            job=self.worker.claim()
            self.assertEqual(str(job['id']),first['id'])
            self.assertFalse(job['resolve_python'])
            stages=[{'scanner':s,'status':'complete'} for s in REQUIRED_SCANNERS-{'trivy'}]
            stages.append({'scanner':'trivy','status':'incomplete','diagnostic':'dependency_inventory_missing','manifest_families':['python']})
            result={'outcome':'DENY','signed_evidence':{'fixture':True},'scans':stages,'findings':[]}
            self.assertTrue(self.worker.finish(job,result,'b'*64))
            self.worker.delivered(self.worker.claim_delivery(),True)
            self.assertIsNone(self.store.resolve_scan(outsider,first['id'],accessible))
            self.assertIsNone(self.store.resolve_scan(owner,first['id'],{rid:99}))
            new=self.store.resolve_scan(owner,first['id'],accessible)
            self.assertNotEqual(first['id'],new['id'])
            with self.assertRaises(QueueUnavailable):
                self.store.resolve_scan(owner,first['id'],accessible)
            candidate=self.worker.claim()
            self.assertEqual(str(candidate['id']),new['id'])
            self.assertTrue(candidate['resolve_python'])
            self.assertEqual(candidate['commit_sha'],job['commit_sha'])
            self.assertEqual(candidate['assessment_attempt'],2)
            self.assertEqual(self.store.get_scan(owner,first['id'],accessible)['result'],result)
            self.assertIn('dependency.resolution_requested',[x['action'] for x in self.store.audit(owner)])
        finally:
            self.store.disconnect(owner,rid)

    def test_manual_rescans_create_new_history_and_deduplicate_live_work(self):
        (one,two),_=self.identities()
        rid=secrets.randbelow(2**62)+1
        repo={'id':rid,'installation_id':7,'full_name':'owner/rescan','default_branch':'main'}
        self.store.enroll_many(one,[repo],True)
        commit='a'*40
        pr={'commit':commit,'branch':'refs/heads/feature','number':42}
        complete={'outcome':'DENY','signed_evidence':{'fixture':True},
                  'scans':[{'scanner':x,'status':'complete'} for x in REQUIRED_SCANNERS]}
        incomplete={'outcome':'DENY','scans':[]}
        event={'action':'push','repository':rid,'installation':7,'commit':commit,'branch':'refs/heads/main'}
        def finish(expected,result=complete,deliver=True):
            job=self.worker.claim()
            self.assertEqual(str(job['id']),expected['id'])
            self.assertTrue(self.worker.finish(job,result,'b'*64))
            if deliver:
                delivery=self.worker.claim_delivery()
                self.assertEqual(delivery['id'],job['id'])
                self.worker.delivered(delivery,True)
            return job
        try:
            first=self.store.schedule(one,repo,commit)
            self.assertFalse(first['duplicate'])
            self.assertEqual(self.store.schedule(one,repo,commit)['id'],first['id'])
            finish(first,deliver=False)
            with self.assertRaisesRegex(QueueUnavailable,'still delivering'):
                self.store.schedule(one,repo,commit)
            self.worker.delivered(self.worker.claim_delivery(),True)
            with self.assertRaises(QueueUnavailable):
                self.store.schedule(two,repo,commit)
            with self.assertRaises(QueueUnavailable):
                self.store.retry_scan(one,first['id'],{rid:7})
            # Simultaneous clicks produce exactly one new job, not two.
            with ThreadPoolExecutor(max_workers=2) as pool:
                requests=list(pool.map(lambda _:self.store.schedule(one,repo,commit),range(2)))
            self.assertEqual(len({r['id'] for r in requests}),1)
            self.assertEqual(sum(not r['duplicate'] for r in requests),1)
            second=requests[0]
            self.assertNotEqual(second['id'],first['id'])
            finish(second)
            # Automated events/discovery still resolve to the latest job.
            self.ingress.accept(secrets.token_urlsafe(12),'e'*64,event)
            discovery_repo=next(r for r in self.discovery.repositories() if r['github_repository_id']==rid)
            self.assertEqual(self.discovery.schedule(discovery_repo,pr)['id'],second['id'])
            self.assertEqual(len(self.store.list_scans(one,{rid:7})),2)
            # Manual PR scanning also creates a new attempt of the same head.
            third=self.store.schedule_pr(one,repo,pr)
            self.assertNotEqual(third['id'],second['id'])
            job=finish(third,incomplete)
            self.assertEqual(job['pull_request_number'],42)
            self.assertEqual(job['assessment_attempt'],3)
            self.assertEqual(job['retry_count'],0)
            from chainguard.cloud.queue import retryable_scan
            self.assertTrue(retryable_scan(self.store.get_scan(one,third['id'],{rid:7})))
            current=third
            for number in (1,2):
                previous=current
                current=self.store.retry_scan(one,current['id'],{rid:7})
                self.assertNotEqual(current['id'],previous['id'])
                self.assertEqual(self.store.retry_scan(one,previous['id'],{rid:7})['id'],current['id'])
                job=finish(current,incomplete)
                self.assertEqual(job['retry_count'],number)
            with self.assertRaises(QueueUnavailable):
                self.store.retry_scan(one,current['id'],{rid:7})
            fresh=self.store.schedule(one,repo,commit)
            job=finish(fresh)
            self.assertEqual(job['assessment_attempt'],6)
            self.assertEqual(job['retry_count'],0)
            self.assertEqual(len(self.store.list_scans(one,{rid:7})),6)
            posture=self.store.posture(one,{rid:7})
            self.assertEqual(posture['complete'],1)
            self.assertEqual(posture['repositories'][0]['assessment_id'],fresh['id'])
            self.assertEqual(self.store.posture(two,{rid:7})['repository_count'],0)
            self.assertEqual(self.store.posture(one,{rid:99})['repository_count'],0)
            self.assertIsNone(self.store.vulnerability_history(two,rid,{rid:7}))
            history_view=self.store.vulnerability_history(one,rid,{rid:7})
            self.assertEqual(history_view['current']['id'],fresh['id'])
            self.assertTrue(history_view['comparable'])
            history=self.store.get_scan(one,first['id'],{rid:7})
            self.assertEqual(history['result'],complete)
            self.assertFalse(history['latest_attempt'])
            self.assertIsNone(self.store.get_scan(two,fresh['id'],{rid:7}))
        finally:self.store.disconnect(one,rid)

    def test_pipeline_delivery_dedup_fence_and_revocation(self):
        (one,two),_=self.identities()
        rid=secrets.randbelow(2**62)+1
        repo={'id':rid,'installation_id':7,'full_name':'owner/scan','default_branch':'main'}
        self.store.enroll(one,repo)
        uid=secrets.token_urlsafe(12);commit='d'*40
        event={'action':'push','installation':7,'repository':rid,'commit':commit,'branch':'refs/heads/main'}
        self.assertEqual(self.ingress.accept(uid,'a'*64,event),'accepted')
        self.assertEqual(self.ingress.accept(uid,'a'*64,event),'duplicate')
        with self.assertRaises(DeliveryConflict): self.ingress.accept(uid,'b'*64,event)
        self.assertEqual(self.ingress.accept(secrets.token_urlsafe(12),'b'*64,event),'accepted')
        scans=self.store.list_scans(one,{rid:7})
        self.assertEqual(len(scans),1)
        self.assertEqual(self.store.list_scans(two,{rid:7}),[])
        self.assertIsNone(self.store.get_scan(two,scans[0]['id'],{rid:7}))
        self.assertEqual(self.store.schedule(one,repo,commit)['id'],str(scans[0]['id']))
        first=self.worker.claim()
        self.assertEqual(first['id'],scans[0]['id'])
        self.assertIsNone(self.worker.claim())
        with self.worker.transaction() as conn:
            conn.execute("UPDATE cg.scan_jobs SET lease_until=now()-interval '1 second' WHERE id=%s",(first['id'],))
        next_job=self.worker.claim()
        self.assertNotEqual(first['lease_id'],next_job['lease_id'])
        result={'outcome':'DENY','release_authorized':False}
        self.assertFalse(self.worker.finish(first,result,None))
        self.assertTrue(self.worker.finish(next_job,result,None))
        delivery=self.worker.claim_delivery()
        self.assertEqual(delivery['id'],next_job['id'])
        self.assertIsNone(self.worker.claim_delivery())
        self.worker.delivered(delivery,True)
        self.assertEqual(self.store.get_scan(one,first['id'],{rid:7})['delivery_state'],'sent')
        # Retry failed/incomplete evidence without altering the historical job.
        self.assertIsNone(self.store.retry_scan(two,first['id'],{rid:7}))
        self.assertIsNone(self.store.retry_scan(one,first['id'],{}))
        retry=self.store.retry_scan(one,first['id'],{rid:7})
        self.assertNotEqual(retry['id'],str(first['id']))
        self.assertEqual(self.store.retry_scan(one,first['id'],{rid:7})['id'],retry['id'])
        self.assertEqual(self.store.schedule(one,repo,commit)['id'],retry['id'])
        self.assertEqual(self.store.get_scan(one,first['id'],{rid:7})['result'],result)
        retry_job=self.worker.claim()
        self.assertEqual(str(retry_job['id']),retry['id'])
        self.assertEqual(retry_job['assessment_attempt'],2)
        complete={'outcome':'DENY','signed_evidence':{'fixture':True},
                  'scans':[{'scanner':x,'status':'complete'} for x in REQUIRED_SCANNERS]}
        self.assertTrue(self.worker.finish(retry_job,complete,'a'*64))
        self.worker.delivered(self.worker.claim_delivery(),True)
        with self.assertRaises(QueueUnavailable):self.store.retry_scan(one,retry_job['id'],{rid:7})
        self.store.schedule(one,repo,'e'*40)
        revoked=self.worker.claim()
        self.ingress.accept(secrets.token_urlsafe(12),'c'*64,{'action':'revoke_repositories','installation':7,'repositories':[rid]})
        self.assertFalse(self.worker.active(revoked))
        self.assertFalse(self.worker.finish(revoked,result,None))
        self.assertEqual(self.store.list_scans(one,{rid:7}),[])
        self.assertEqual(self.store.list_repositories(one),[])
        for service in (self.ingress,self.worker):
            with self.assertRaises(self.pg.errors.InsufficientPrivilege):
                with service.transaction() as conn:
                    conn.execute('SELECT * FROM cg.sessions')

    def test_policy_revision_creates_new_immutable_assessment(self):
        (one,two),_=self.identities()
        rid=secrets.randbelow(2**62)+1
        repo={'id':rid,'installation_id':7,'full_name':'owner/policy','default_branch':'main'}
        self.store.enroll(one,repo)
        try:
            old=self.store.schedule(one,repo,'a'*40)
            with self.assertRaises(QueueUnavailable):self.store.change_policy(one,repo,'strict',1,'a'*40)
            with self.assertRaises(QueueUnavailable):self.store.change_policy(two,repo,'strict',1,'a'*40)
            job=self.worker.claim()
            self.assertEqual(str(job['id']),old['id'])
            self.assertEqual(job['policy_profile'],'standard')
            self.worker.finish(job,{'outcome':'ALLOW'},'b'*64)
            self.worker.delivered(self.worker.claim_delivery(),True)
            new=self.store.change_policy(one,repo,'strict',1,'a'*40)
            self.assertNotEqual(new['id'],old['id'])
            self.assertEqual(new['policy_revision'],2)
            self.assertEqual(self.store.schedule(one,repo,'a'*40)['id'],new['id'])
            history=self.store.list_scans(one,{rid:7})
            self.assertEqual({row['policy_revision'] for row in history},{1,2})
            previous=next(row for row in history if str(row['id'])==old['id'])
            self.assertFalse(previous['policy_current'])
            self.assertEqual(previous['outcome'],'ALLOW')
            self.assertEqual(self.store.audit(one)[0]['details'],{'from':'standard','to':'strict','revision':2})
            with self.assertRaises(QueueUnavailable):self.store.retry_scan(one,previous['id'],{rid:7})
            with self.assertRaises(QueueUnavailable):self.store.request_remediation(one,previous['id'],0,{rid:7})
        finally:self.store.disconnect(one,rid)

    def test_google_identity_link_does_not_merge_workspaces(self):
        google=secrets.token_urlsafe(20);old=secrets.token_urlsafe(32)
        self.store.google_session(google,'same@example.org',old,now()+timedelta(minutes=30))
        principal=self.store.session(old);self.assertIsNone(principal['github_credential'])
        (one,_),tokens=self.identities()
        uid=self.store.session(tokens[0])['github_user_id']
        with self.assertRaises(EnrollmentConflict):
            self.store.link_identity(old,'github',uid,'already-linked',secrets.token_urlsafe(32),b'encrypted',now()+timedelta(minutes=30))
        self.assertIsNotNone(self.store.session(old))
        fresh=secrets.token_urlsafe(32);uid=secrets.randbelow(2**62)+1
        self.store.link_identity(old,'github',uid,'new-link',fresh,b'encrypted',now()+timedelta(minutes=30))
        self.assertIsNone(self.store.session(old))
        linked=self.store.session(fresh)
        self.assertEqual(linked['workspace_id'],principal['workspace_id'])
        self.assertEqual(linked['github_user_id'],uid)
        second=secrets.token_urlsafe(32)
        self.store.google_session(google,'same@example.org',second,now()+timedelta(minutes=30))
        self.assertEqual(self.store.session(second)['workspace_id'],principal['workspace_id'])
        self.assertIsNone(self.store.session(second)['github_credential'])
        state,browser=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
        self.store.create_attempt(state,browser,b'ciphertext','github-link',second)
        self.assertIsNone(self.store.consume_flow(state,browser,'github',tokens[0]))
        self.assertEqual(self.store.consume_flow(state,browser,'github',second)['flow_kind'],'github-link')

    def test_remediation_isolation_consent_fence_and_approval(self):
        from chainguard.cloud.remediation_queue import RemediationStore
        from psycopg.conninfo import make_conninfo,conninfo_to_dict
        credentials=conninfo_to_dict(self.dsn)
        service=RemediationStore(make_conninfo(self.dsn,user='cg_remediator',password=credentials['password']))
        (one,two),_=self.identities()
        rid=secrets.randbelow(2**62)+1
        repo={'id':rid,'installation_id':7,'full_name':'owner/repair','default_branch':'main'}
        self.store.enroll(one,repo)
        scheduled=self.store.schedule(one,repo,'f'*40)
        scan_id=scheduled['id']
        # Existing tests can leave other outcomes; consume until our exact job.
        for _ in range(50):
            job=self.worker.claim()
            if job and str(job['id'])==scan_id:break
            if job:self.worker.finish(job,{'outcome':'DENY'},None)
        self.assertEqual(str(job['id']),scan_id)
        finding={'scanner':'baseline-code','rule':'unsafe-call','severity':'HIGH','file':'root/app.py','line':1}
        self.worker.finish(job,{'outcome':'DENY','findings':[finding],'signed_evidence':{'fixture':True},'scans':[{'scanner':s,'status':'complete'} for s in REQUIRED_SCANNERS]},'a'*64)
        self.assertIsNone(self.store.request_remediation(two,scan_id,0,{rid:7}))
        self.assertIsNone(self.store.request_remediation(one,scan_id,0,{}))
        task=self.store.request_remediation(one,scan_id,0,{rid:7})
        self.assertEqual(self.store.request_remediation(one,scan_id,0,{rid:7})['id'],task['id'])
        with self.store.transaction(two) as conn:self.assertEqual(conn.execute('SELECT * FROM cg.remediations').fetchall(),[])
        with self.assertRaises(self.pg.errors.InsufficientPrivilege):
            with service.transaction() as conn:conn.execute('SELECT * FROM cg.sessions')
        with self.assertRaises(self.pg.errors.InsufficientPrivilege):
            with service.transaction() as conn:conn.execute("UPDATE cg.scan_jobs SET status='completed'")
        claimed=service.claim()['task']
        self.assertEqual(claimed['id'],task['id'])
        self.assertTrue(service.active(claimed))
        self.assertFalse(service.finish({**claimed,'lease_id':uuid4()},'review'))
        self.assertTrue(service.finish(claimed,'failed',error='Provider unavailable'))
        self.assertEqual(self.store.request_remediation(one,scan_id,0,{rid:7})['id'],task['id'])
        old=task
        task=self.store.request_remediation(one,scan_id,0,{rid:7},retry=True)
        self.assertNotEqual(task['id'],old['id'])
        self.assertEqual(self.store.request_remediation(one,scan_id,0,{rid:7},retry=True)['id'],task['id'])
        attempts=self.store.remediations(one,scan_id,{rid:7})
        self.assertEqual(len(attempts),2)
        self.assertEqual(next(x for x in attempts if x['id']==old['id'])['status'],'failed')
        claimed=service.claim()['task']
        self.assertEqual(claimed['id'],task['id'])
        self.assertTrue(service.finish(claimed,'review',proposal={'payload':{'validation_contract':'functional-v2','validation_passed':True,'scanner_validation_passed':True,'runtime_validation':{'language':'python','syntax':'passed','baseline_tests':'passed','candidate_tests':'passed','tests_executed':True}}},digest='b'*64))
        self.assertFalse(self.store.approve_remediation(one,scan_id,task['id'],'c'*64,{rid:7}))
        self.assertFalse(self.store.approve_remediation(two,scan_id,task['id'],'b'*64,{rid:7}))
        self.assertTrue(self.store.approve_remediation(one,scan_id,task['id'],'b'*64,{rid:7}))
        publish=service.claim()['task'];self.assertEqual(publish['status'],'publishing')
        self.assertTrue(self.store.disconnect(one,rid))
        self.assertFalse(service.active(publish))
        self.assertFalse(service.finish(publish,'published'))

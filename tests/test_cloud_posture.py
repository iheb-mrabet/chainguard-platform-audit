"""Portfolio intelligence never treats missing evidence as remediation."""
import unittest
from chainguard.cloud.posture import observations,portfolio
from chainguard.cloud.queue import REQUIRED_SCANNERS

FINDING={'scanner':'semgrep','rule':'unsafe-call','severity':'HIGH','category':'code','file':'owner-repo-first/src/main.py','line':5}
def row(key,findings,complete=True):
    return {'id':key,'commit_sha':key*40,'completed_at':'2026-01-01','status':'completed',
        'signed':True,'scans':[{'scanner':s,'status':'complete' if complete else 'error'} for s in REQUIRED_SCANNERS],
        'findings':findings}

class PostureTests(unittest.TestCase):
    def test_comparison_ignores_archive_root_line_movement_preserves_multiplicity(self):
        old=row('a',[FINDING,FINDING,{**FINDING,'rule':'previous'}])
        current=row('b',[{**FINDING,'file':'owner-repo-second/src/main.py','line':10},
                         {**FINDING,'rule':'new-rule'}])
        result=observations(current,old)
        self.assertTrue(result['comparable'])
        self.assertEqual(result['counts'],{'new':1,'recurring':1,'no_longer_observed':2,'uncompared':0})
        self.assertEqual(result['findings'][0]['file'],'src/main.py')
    def test_incomplete_or_first_assessment_never_resolves_findings(self):
        previous=row('a',[FINDING])
        for current,old in [(row('b',[],False),previous),(row('b',[FINDING]),None),(row('b',[]),row('a',[FINDING],False))]:
            result=observations(current,old)
            self.assertFalse(result['comparable'])
            self.assertEqual(result['counts']['no_longer_observed'],0)
    def test_portfolio_exposes_unassessed_and_incomplete_instead_of_clean(self):
        base={'github_repository_id':1,'full_name':'owner/project','default_branch':'main','policy_profile':'standard','policy_revision':1}
        result=portfolio([{**base,**row('a',[]),'outcome':'ALLOW','severity_counts':{'HIGH':2}},
            {**base,'github_repository_id':2,**row('b',[],False),'outcome':'ALLOW','severity_counts':{}},
            {**base,'github_repository_id':3}])
        self.assertEqual((result['complete'],result['incomplete'],result['unassessed']),(1,1,1))
        self.assertEqual(result['severity_counts']['HIGH'],2)
        self.assertIsNone(result['repositories'][1]['outcome'])

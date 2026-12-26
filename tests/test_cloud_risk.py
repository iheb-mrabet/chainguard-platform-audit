import unittest
from chainguard.cloud.risk import apply_repository_policy,group_findings,policy_snapshot

class RepositoryRiskTests(unittest.TestCase):
    def finding(self,severity='MEDIUM',**kw):
        return {'scanner':'semgrep','rule':'unsafe-source','severity':severity,'category':'code','file':'archive/src/a.py','line':5,**kw}

    def test_strict_adds_only_blocking_rules_and_preserves_original(self):
        result={'outcome':'ALLOW','reasons':[],'findings':[self.finding()],'release_authorized':False}
        standard=apply_repository_policy(result,{})
        strict=apply_repository_policy(result,{'policy_profile':'strict','policy_revision':2})
        self.assertEqual(standard['outcome'],'ALLOW')
        self.assertEqual(strict['outcome'],'DENY')
        self.assertEqual(strict['repository_policy'],{'profile':'strict','revision':2})
        self.assertEqual(strict['findings'],result['findings'])
        self.assertFalse(strict['release_authorized'])
        self.assertEqual(result['reasons'],[])
        result={'outcome':'DENY','reasons':['scanner incomplete: trivy'],'findings':[],'release_authorized':False}
        self.assertEqual(apply_repository_policy(result,{})['outcome'],'DENY')
        self.assertEqual(apply_repository_policy(result,{'policy_profile':'strict'})['outcome'],'DENY')
        with self.assertRaises(ValueError):policy_snapshot({'policy_profile':'relaxed'})

    def test_prioritization_groups_locations_without_discarding_findings(self):
        findings=[self.finding('HIGH'),self.finding('HIGH',scanner='baseline-code',rule='unsafe-call'),
            self.finding('LOW',category='secret',scanner='gitleaks',rule='credential',line=10),
            self.finding('HIGH',category='dependency',package='example',installed_version='1',fixed_version='2',scanner='trivy',line=None),
            self.finding('HIGH',line=9)]
        groups=group_findings(findings)
        self.assertEqual(groups[0]['finding_indexes'],[2])
        self.assertEqual(groups[1]['finding_indexes'],[3])
        self.assertTrue(groups[1]['reported_fix_available'])
        self.assertEqual(groups[2]['finding_indexes'],[0,1])
        self.assertEqual(groups[2]['scanners'],['baseline-code','semgrep'])
        self.assertEqual(sorted(i for row in groups for i in row['finding_indexes']),list(range(len(findings))))

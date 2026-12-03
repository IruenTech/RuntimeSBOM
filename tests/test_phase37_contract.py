"""Offline fail-closed tests; do not emulate a 30-minute live run as PASS."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('phase37_review', ROOT / 'scripts/phase37-review.py')
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


def sample(app):
    checks = {x: 'PASS' for x in review.REQUIRED_PHASE36}
    profiles = {}
    for key, rps in (('outage50', 50), ('outage200', 200), ('recovered50', 50), ('recovered200', 200)):
        profiles[key] = {'targetRps': rps, 'durationSeconds': 30,
                         'elapsedSeconds': 30, 'offered': 30*rps,
                         'completed': 30*rps, 'success': 30*rps, 'errors': 0,
                         'achievedRps': rps, 'p95Ms': 40, 'peakRssBytes': 210*1024*1024}
    return {'phase': 37, 'app': app, 'status': 'PASS', 'productionDeployment': 'HOLD',
            'qualificationVerdict': 'PENDING_REVIEW', 'checks': checks, 'errors': [],
            'agentSha256': 'a'*64, 'dependencySha256': 'b'*64, 'syftSbomSha256': 'c'*64,
            'cacheEntries': 1, 'acceptedDeliveryCount': 1,
            'enterpriseQualification': {
                'outage': {'collectorUnavailableSecondsTarget': 1800, 'elapsedSeconds': 1800.1,
                           'spoolStillPresent': True}, 'profiles': profiles}}


class Phase37Contract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.data = {app: sample(app) for app in ('tomcat9', 'tomcat10')}

    def run_review(self):
        for app, doc in self.data.items():
            d = self.path / app
            d.mkdir(exist_ok=True)
            (d / 'review.json').write_text(json.dumps(doc))
        return review.evaluate(self.path)

    def test_valid_diagnostic_never_approves_production(self):
        result = self.run_review()
        self.assertEqual(result['diagnosticVerdict'], 'PASS')
        self.assertEqual(result['productionDeployment'], 'HOLD')

    def test_missing_was_fails_closed(self):
        del self.data['tomcat10']
        self.assertEqual(self.run_review()['qualificationVerdict'], 'HOLD')

    def test_outage_shortened_fails(self):
        self.data['tomcat9']['enterpriseQualification']['outage']['elapsedSeconds'] = 1799.99
        self.assertIn('tomcat9_OUTAGE_30M_INCOMPLETE', self.run_review()['failures'])

    def test_lagging_throughput_fails(self):
        self.data['tomcat9']['enterpriseQualification']['profiles']['outage200']['achievedRps'] = 150
        self.assertIn('tomcat9_outage200_RPS_OR_ERRORS', self.run_review()['failures'])

    def test_missing_spool_fails(self):
        self.data['tomcat9']['enterpriseQualification']['outage']['spoolStillPresent'] = False
        self.assertEqual(self.run_review()['diagnosticVerdict'], 'HOLD')

    def test_redeployment_regression_fails(self):
        self.data['tomcat10']['checks']['unchangedRedeployNoRescan'] = 'FAIL'
        self.assertEqual(self.run_review()['diagnosticVerdict'], 'HOLD')

    def test_cross_binary_fails(self):
        self.data['tomcat10']['agentSha256'] = 'f'*64
        self.assertIn('CROSS_WAS_AGENT_MISMATCH', self.run_review()['failures'])

    def test_cannot_self_approve(self):
        self.data['tomcat10']['productionDeployment'] = 'APPROVED'
        self.assertEqual(self.run_review()['qualificationVerdict'], 'HOLD')

    def test_missing_p95_fails(self):
        self.data['tomcat9']['enterpriseQualification']['profiles']['recovered200']['p95Ms'] = None
        self.assertEqual(self.run_review()['diagnosticVerdict'], 'HOLD')


if __name__ == '__main__':
    unittest.main()

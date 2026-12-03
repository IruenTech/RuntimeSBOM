"""Offline no-network contract tests for Phase36 review and secure provenance."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('phase36_review', ROOT / 'scripts/phase36-review.py')
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)

SHA = 'a' * 64


def passed(app):
    return {'phase': 36, 'app': app, 'status': 'PASS', 'productionDeployment': 'HOLD',
            'qualificationVerdict': 'NOT_RUN', 'agentSha256': SHA,
            'dependencySha256': 'b'*64, 'syftSbomSha256': 'c'*64,
            'syftComponents': 1, 'cacheEntries': 1, 'acceptedDeliveryCount': 1, 'errors': [],
            'checks': {name: 'PASS' for name in review.REQUIRED},
            'security': {'withoutBearer': 401, 'badBearer': 401,
                         'otherTenantAssetCount': 0, 'otherTenantSbomStatus': 404}}


class Phase36Review(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for app in ('tomcat9', 'tomcat10'):
            (self.root / app).mkdir()
            self.write(app, passed(app))
    def tearDown(self):
        self.tmp.cleanup()
    def write(self, app, doc):
        (self.root / app / 'review.json').write_text(json.dumps(doc))
    def test_pass_diagnostic_never_deploy(self):
        result = review.evaluate(self.root)
        self.assertEqual(result['diagnosticVerdict'], 'PASS')
        self.assertEqual(result['productionDeployment'], 'HOLD')
        self.assertEqual(result['qualificationVerdict'], 'NOT_RUN')
    def test_missing_app_fail_closed(self):
        (self.root / 'tomcat9' / 'review.json').unlink()
        self.assertIn('TOMCAT9_MISSING_REPORT', review.evaluate(self.root)['failures'])
    def test_missing_security_check_fail_closed(self):
        doc = passed('tomcat10');doc['checks'].pop('bearerAndTenantIsolation')
        self.write('tomcat10', doc)
        self.assertIn('TOMCAT10_MISSING_bearerAndTenantIsolation', review.evaluate(self.root)['failures'])
    def test_production_pass_must_fail(self):
        doc = passed('tomcat9');doc['productionDeployment'] = 'PASS'
        self.write('tomcat9', doc)
        self.assertIn('TOMCAT9_UNSAFE_APPROVAL_STATUS', review.evaluate(self.root)['failures'])
    def test_cross_was_binary_mismatch(self):
        doc = passed('tomcat10');doc['agentSha256'] = 'd'*64
        self.write('tomcat10', doc)
        self.assertIn('CROSS_WAS_AGENT_BINARY_MISMATCH', review.evaluate(self.root)['failures'])
    def test_auth_bypass_fail_closed(self):
        doc = passed('tomcat10');doc['security']['otherTenantAssetCount'] = 1
        self.write('tomcat10', doc)
        self.assertIn('TOMCAT10_SECURITY', review.evaluate(self.root)['failures'])
    def test_syft_missing_components_fail(self):
        doc = passed('tomcat9');doc['syftComponents'] = 0
        self.write('tomcat9', doc)
        self.assertIn('TOMCAT9_SYFT_COMPONENTS_MISSING', review.evaluate(self.root)['failures'])
    def test_no_redeploy_proof_is_not_approval(self):
        doc = passed('tomcat10');doc['checks']['newClassloaderOnRedeploy'] = 'SKIP'
        self.write('tomcat10', doc)
        self.assertIn('TOMCAT10_MISSING_newClassloaderOnRedeploy', review.evaluate(self.root)['failures'])


if __name__ == '__main__':
    unittest.main()

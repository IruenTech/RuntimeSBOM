"""Regression contracts for Phase37 redeployment under delayed collector drain."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

class Phase37HotfixTests(unittest.TestCase):
    def test_phase36_diagnostics_preserved_on_redeploy_timeout(self):
        source = (ROOT / 'scripts/phase36-live-was.py').read_text()
        ast.parse(source)
        self.assertIn("report['redeployDiagnostics']", source)
        self.assertIn("observedOriginKeys", source)
        self.assertIn('seconds=redeploy_wait_seconds', source)
        self.assertIn("report['checks']['newClassloaderOnRedeploy'] = 'PASS'", source)

    def test_phase37_requests_longer_evidence_window(self):
        source = (ROOT / 'scripts/phase37-live-was.py').read_text()
        ast.parse(source)
        self.assertIn('redeploy_wait_seconds=240', source)

    def test_completed_requests_included_in_elapsed_duration(self):
        source = (ROOT / 'scripts/phase37-live-was.py').read_text()
        begin = source.index('def measured_profile(')
        end = source.index('\ndef perform(', begin)
        part = source[begin:end]
        self.assertLess(part.index('results = [f.result()'), part.index('elapsed = time.monotonic() - start'))

if __name__ == '__main__':
    unittest.main()

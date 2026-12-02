"""CPU interval isolation checks; synthetic tests, NOT Tomcat qualification."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name):
    spec=importlib.util.spec_from_file_location('m_'+name.replace('-','_'), ROOT/'scripts'/name)
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

class IntervalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner=load('phase33-was-performance.py')
        cls.review=load('phase33-review-gate.py')

    def test_loaded_1s(self):
        s=self.runner.agent_arguments('/tmp/agent-sbom.json','loaded-only',1)
        self.assertIn('interval=1,',s)
        self.assertNotIn('engine=asm',s)

    def test_asm_30s(self):
        s=self.runner.agent_arguments('/tmp/agent-sbom.json','asm-traced',30)
        self.assertIn('interval=30,',s)
        self.assertIn('engine=asm',s)

    def test_interval_validation(self):
        for interval in (0,2,-1,60,999):
            with self.assertRaises(ValueError):
                self.runner.agent_arguments('x','asm-traced',interval)

    def test_baseline_agent_args_not_allowed(self):
        with self.assertRaises(ValueError):
            self.runner.agent_arguments('x','baseline',1)

    def test_report_interval_mismatch_is_hold(self):
        report=dict(phase=33,app='tomcat9',status='PASS',agentSha256='a'*64,
                    profile='smoke',failures=[],sbomIntervalSeconds=30,runs=[])
        result=self.review.verify_performance('tomcat9',report,Path('/tmp/no-files'),'a'*64,'smoke',1)
        self.assertEqual(result['status'],'HOLD')
        self.assertIn('SBOM_INTERVAL_CONFIG_MISMATCH',result['failures'])

    def test_profile_smoke_remains_hold(self):
        report=self.review.evaluate(None,None,{}, {'tomcat9':Path('.'),'tomcat10':Path('.')},Path('.'),'a'*64,'smoke','failed',30)
        self.assertEqual(report['productionDeployment'],'HOLD')
        self.assertEqual(report['stagingReview'],'HOLD')
        self.assertIn('SMOKE_ONLY_NOT_QUALIFICATION',report['failures'])
        self.assertEqual(report['sbomIntervalSeconds'],30)

if __name__=='__main__':unittest.main()

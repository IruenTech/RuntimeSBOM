import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('phase33_cpu_triage', ROOT/'scripts'/'phase33-cpu-triage.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def fixture(app='tomcat9'):
    perf = {'phase':33, 'app':app, 'profile':'smoke', 'status':'PASS', 'runs':[]}
    for mode, cpu in (('baseline', .5),('loaded-only',1.5),('asm-traced',1.6)):
        perf['runs'].append({'round':1,'mode':mode,'windows':[{'offeredRps':20,
            'http':{'success':300,'p95Ms':1.5,'successTps':20},
            'resources':{'cpuSeconds':cpu}}]})
    return perf

class TestCpuTriage(unittest.TestCase):
    def test_three_mode_pair_shows_loaded_only(self):
        obj = mod.evaluate(fixture(), 'tomcat9')
        self.assertEqual(obj['status'],'DIAGNOSTIC_COMPLETE')
        comparison=obj['comparisons'][0]
        self.assertAlmostEqual(comparison['cpuRatios']['loadedVsBaseline'],3.0,places=3)
        self.assertAlmostEqual(comparison['cpuRatios']['asmVsLoaded'],1.0667,places=3)
        self.assertTrue(comparison['cpuOver2x'])
    def test_missing_mode_is_not_pass(self):
        p=fixture();p['runs'].pop()
        obj=mod.evaluate(p,'tomcat9')
        self.assertEqual(obj['status'],'INSUFFICIENT_EVIDENCE')
        self.assertIn('MISSING_PAIRED_MODE_R1_L20',obj['failures'])
    def test_no_cpu_data_is_not_pass(self):
        p=fixture();p['runs'][0]['windows'][0]['resources'].pop('cpuSeconds')
        obj=mod.evaluate(p,'tomcat9')
        self.assertEqual(obj['status'],'INSUFFICIENT_EVIDENCE')
    def test_missing_source_keeps_hold_and_diagnostic_does_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            result=mod.run(d/'absent-t9.zip', d/'absent-t10.zip', d/'absent-review.zip')
            self.assertEqual(result['productionDeployment'],'HOLD')
            self.assertEqual(result['apps']['tomcat9']['status'],'INSUFFICIENT_EVIDENCE')
            self.assertTrue(result['diagnosticFailures'])
    def test_source_zip_and_review(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            for app in ('tomcat9','tomcat10'):
                with zipfile.ZipFile(d/(app+'.zip'),'w') as z:
                    z.writestr('performance.json',json.dumps(fixture(app)))
                    z.writestr('run-01-loaded-only/tomcat.log','[RuntimeSBOM] wrote one\n[RuntimeSBOM] wrote two\n')
            review={'stagingReview':'HOLD','apps':{
                'tomcat9':{'status':'HOLD','failures':['CPU_PER_REQUEST_GT_2X_R1_L20']},
                'tomcat10':{'status':'HOLD','failures':['CPU_PER_REQUEST_GT_2X_R1_L20']}}}
            (d/'review.json').write_text(json.dumps(review))
            obj=mod.run(d/'tomcat9.zip',d/'tomcat10.zip',d/'review.json')
            self.assertEqual(obj['finalReviewStatus'],'HOLD')
            self.assertEqual(obj['apps']['tomcat9']['comparisons'][0]['modes']['loaded-only']['sbomWriteLogCount'],2)
            self.assertEqual(obj['apps']['tomcat10']['reviewStatus'],'HOLD')
            self.assertEqual(obj['productionDeployment'],'HOLD')

if __name__=='__main__':unittest.main()

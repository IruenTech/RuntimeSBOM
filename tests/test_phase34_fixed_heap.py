"""Phase34 controlled-heap experiment safety/diagnostic unit tests.

These are NOT a substitute for real Tomcat Phase34 CI executions.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
SHA='f3bf7b98591e5838cbe52f70ef97e5b8184d021ba1297b1d35b4789067a466ed'

def load(filename):
    spec=importlib.util.spec_from_file_location('t_'+filename.replace('-','_').replace('.','_'),ROOT/'scripts'/filename)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

class Phase34Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.experiment=load('phase34-fixed-heap.py')
        cls.audit=load('phase34-heap-audit.py')
        cls.runner=load('phase33-was-performance.py')

    def test_experiment_fixed_profile(self):
        o=self.experiment.controlled_options()
        self.assertEqual(o['jvmHeapProfile'],'fixed-256m-g1')
        self.assertEqual(o['sbomIntervalSeconds'],30)
        self.assertEqual(o['profile'],'qualification')
        self.assertEqual(o['rounds'],2)
        self.assertEqual(o['levels'],[50,200])

    def test_effective_flags_valid(self):
        s='1234:\n-XX:InitialHeapSize=268435456 -XX:MaxHeapSize=268435456 -XX:+UseG1GC -XX:NativeMemoryTracking=summary\n'
        self.assertTrue(self.runner.verify_fixed_heap_flags(s))

    def test_effective_flags_mismatched(self):
        s='-XX:InitialHeapSize=134217728 -XX:MaxHeapSize=268435456 -XX:+UseG1GC'
        with self.assertRaisesRegex(RuntimeError,'InitialHeapSize'):
            self.runner.verify_fixed_heap_flags(s)

    def test_effective_flags_missing_gc(self):
        s='-XX:InitialHeapSize=268435456 -XX:MaxHeapSize=268435456'
        with self.assertRaisesRegex(RuntimeError,'G1GC'):
            self.runner.verify_fixed_heap_flags(s)

    def test_heap_committed_parse(self):
        s='1234:\nNative Memory Tracking:\n- Java Heap (reserved=262144KB, committed=262144KB)\n'
        self.assertEqual(self.audit.nmt_heap_committed(s),262144)

    def test_heap_committed_parse_malformed(self):
        self.assertIsNone(self.audit.nmt_heap_committed('Java Heap 262144'))

    def test_missing_report_blocks(self):
        with tempfile.TemporaryDirectory() as temp:
            result=self.audit.audit_one('tomcat9',Path(temp),SHA)
            self.assertEqual(result['measurementAudit'],'HOLD')
            self.assertIn('INVALID_PHASE34_EXPERIMENT_REPORT',result['failures'])

    def test_existing_phase33_report_not_phase34(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)
            (p/'performance.json').write_text(json.dumps({'phase':33,'app':'tomcat9','status':'PASS'}))
            result=self.audit.audit_one('tomcat9',p,SHA)
            self.assertEqual(result['measurementAudit'],'HOLD')

    @staticmethod
    def phase32_source():
        return {'phase':32,'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW',
                'productionDeployment':'HOLD','agentSha256':SHA,'failures':[],
                'apps':{app:{'status':'PASS','cyclesVerified':30,'totalHttpErrors':0,
                             'totalHttpRequests':18000} for app in ('tomcat9','tomcat10')}}

    def test_no_production_approval_even_if_measurement_complete(self):
        ok={'measurementAudit':'COMPLETE','performanceVerdict':'PASS',
            'failures':[],'performanceFailures':[],'comparisons':[]}
        with patch.object(self.audit,'audit_one',return_value=ok):
            result=self.audit.evaluate(Path('/tmp/nonexistent'),SHA,self.phase32_source())
        self.assertEqual(result['diagnosticStatus'],'COMPLETE')
        self.assertEqual(result['stagingReview'],'HOLD')
        self.assertEqual(result['productionDeployment'],'HOLD')
        self.assertEqual(result['qualificationVerdict'],'PASS')

    def test_detect_mismatched_source_sha(self):
        ok={'measurementAudit':'COMPLETE','performanceVerdict':'PASS','failures':[]}
        with patch.object(self.audit,'audit_one',return_value=ok):
            result=self.audit.evaluate(Path('/tmp/nonexistent'),'0'*64,self.phase32_source())
        self.assertEqual(result['diagnosticStatus'],'HOLD')
        self.assertEqual(result['qualificationVerdict'],'HOLD')

    def test_bad_upstream_holds(self):
        ok={'measurementAudit':'COMPLETE','performanceVerdict':'PASS','failures':[]}
        with patch.object(self.audit,'audit_one',return_value=ok):
            result=self.audit.evaluate(Path('/tmp/nonexistent'),SHA,self.phase32_source(),'failed')
        self.assertIn('UPSTREAM_JOB_FAILED_OR_SKIPPED',result['failures'])

    def test_perf_failure_keeps_diagnostic_complete(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            report={'phase':33,'app':'tomcat9','status':'PASS','profile':'qualification',
                    'sbomIntervalSeconds':30,'jvmHeapProfile':'fixed-256m-g1',
                    'options':{'jvmHeapProfile':'fixed-256m-g1'},
                    'phase34DiagnosticOnly':True,'phase34FixedHeapProfile':'fixed-256m-g1',
                    'runs':[]}
            flags=b'-XX:InitialHeapSize=268435456 -XX:MaxHeapSize=268435456 -XX:+UseG1GC'
            for rnd in (1,2):
                for mode in ('baseline','loaded-only','asm-traced'):
                    folder=root/('run-%02d-%s'%(rnd,mode));folder.mkdir()
                    (folder/'jvm-flags.txt').write_bytes(flags)
                    windows=[]
                    for rps in (50,200):
                        (folder/('nmt-r%d-%s-%d-after.txt'%(rnd,mode,rps))).write_text(
                            'Native Memory Tracking:\n- Java Heap (reserved=262144KB, committed=262144KB)\n')
                        windows.append({'offeredRps':rps,'resources':{'rssKiBEnd':100000,'heapUsedKiBEnd':20000,'cpuSeconds':1},'http':{'success':100}})
                    report['runs'].append({'round':rnd,'mode':mode,'status':'PASS','jvmHeapProfile':'fixed-256m-g1',
                         'jvmFlagsSha256':hashlib.sha256(flags).hexdigest(),'windows':windows})
            (root/'performance.json').write_text(json.dumps(report))
            gate_real=self.audit.load
            class Stub:
                @staticmethod
                def verify_performance(*args):
                    return {'status':'HOLD','failures':['RSS_EXTRA_OVER_64MIB_R1_L200']}
            def stub_load(name,filename):
                return Stub() if filename=='phase33-review-gate.py' else gate_real(name,filename)
            with patch.object(self.audit,'load',side_effect=stub_load):
                result=self.audit.audit_one('tomcat9',root,SHA)
            self.assertEqual(result['measurementAudit'],'COMPLETE',result['failures'])
            self.assertEqual(result['performanceVerdict'],'HOLD')
            self.assertEqual(len(result['comparisons']),4)

    def test_wrong_heap_commit_produces_hold(self):
        self.assertNotEqual(self.audit.nmt_heap_committed('- Java Heap (reserved=262144KB, committed=260000KB)'),262144)

if __name__=='__main__':
    unittest.main()

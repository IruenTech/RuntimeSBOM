import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def import_script(name):
    s=importlib.util.spec_from_file_location(name.replace('-','_'),ROOT/'scripts'/name)
    m=importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m

audit=import_script('phase31-retention-audit.py')
preflight=import_script('phase31-run-preflight.py')
SHA='a'*64

def fixture(root):
    p29={'stage':29,'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW','productionDeployment':'HOLD',
         'agentSha256':SHA,'failures':[]}
    p30={'phase':30,'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW','productionDeployment':'HOLD',
         'agentSha256':SHA,'failures':[]}
    reports={}
    folders={}
    for app in audit.APPS:
        folder=root/app
        folder.mkdir(parents=True)
        folders[app]=folder
        snaps=[]
        values=[1000,1200,1250,1260,1300,1320]
        for i,v in enumerate(values,1):
            (folder/f'nmt-{i:02d}.txt').write_text(
                f'Native Memory Tracking:\n - Metaspace (reserved=20000KB, committed={v}KB)\n',encoding='utf-8')
            (folder/f'histogram-{i:02d}.txt').write_text(
                ' num  #instances #bytes class name\n 1: 1 2048 org.apache.catalina.loader.ParallelWebappClassLoader\n',encoding='utf-8')
            snaps.append({'cycle':i,'newLoaderIds':[f'{app}#loader{i}'],
                          'methodEntriesForNewLoader':41,'gcCommandSucceeded':True,
                          'reachableWebappClassLoaderInstances':1,
                          'metaspaceCommittedKiB':v,'metaspaceMetricSource':'NMT_METASPACE_CATEGORY'})
        reports[app]={'phase':30,'app':app,'status':'PASS','productionDeployment':'HOLD',
                      'agentSha256':SHA,'failures':[], 'cyclesRequested':6,'cyclesCompleted':6,
                      'snapshots':snaps,'metaspaceGrowthKiBFromSecondCycle':120,
                      'stagingGrowthThresholdKiB':16384}
    return p29,p30,reports,folders

class AuditTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.a,self.b,self.r,self.f=fixture(Path(self.temp.name))
    def run_audit(self,**kwargs):
        return audit.audit(self.a,self.b,self.r,self.f,**kwargs)
    def test_pass_for_consistent_raw_evidence(self):
        o=self.run_audit()
        self.assertEqual(o['stagingReview'],'ELIGIBLE_FOR_HUMAN_REVIEW')
        self.assertEqual(o['productionDeployment'],'HOLD')
        self.assertEqual(o['apps']['tomcat9']['metaspacePeakGrowthKiBFromSecondCycle'],120)
        self.assertEqual(len(o['apps']['tomcat9']['samples']),6)
    def test_source_review_hold_blocks(self):
        self.b['stagingReview']='HOLD'
        self.assertIn('PHASE30_REVIEW_UNVERIFIED_OR_SHA_MISMATCH',self.run_audit()['failures'])
    def test_phase29_other_jar_blocks(self):
        self.a['agentSha256']='b'*64
        self.assertEqual(self.run_audit()['stagingReview'],'HOLD')
    def test_tamper_nmt_report_blocks(self):
        self.r['tomcat9']['snapshots'][0]['metaspaceCommittedKiB']=9999
        errors=self.run_audit()['apps']['tomcat9']['failures']
        self.assertIn('NMT_RAW_REPORT_MISMATCH_01',errors)
    def test_missing_nmt_blocks(self):
        (self.f['tomcat10']/'nmt-04.txt').unlink()
        self.assertEqual(self.run_audit()['stagingReview'],'HOLD')
    def test_histogram_mismatch_blocks(self):
        (self.f['tomcat10']/'histogram-03.txt').write_text(
            ' 1: 2 2048 org.apache.catalina.loader.ParallelWebappClassLoader\n')
        self.assertIn('LIVE_LOADER_MISMATCH_03',self.run_audit()['apps']['tomcat10']['failures'])
    def test_loader_reused_blocks(self):
        ss=self.r['tomcat9']['snapshots']
        ss[2]['newLoaderIds']=ss[1]['newLoaderIds']
        self.assertIn('REUSED_CLASSLOADER_ID_03',self.run_audit()['apps']['tomcat9']['failures'])
    def test_no_execution_blocks(self):
        self.r['tomcat9']['snapshots'][1]['methodEntriesForNewLoader']=0
        self.assertEqual(self.run_audit()['stagingReview'],'HOLD')
    def test_higher_threshold_than_phase30_blocks(self):
        self.assertIn('RELAXED_OR_MISSING_PHASE30_THRESHOLD',
          self.run_audit(max_growth_kib=16385)['apps']['tomcat9']['failures'])
    def test_growth_above_threshold_blocks(self):
        self.assertIn('METASPACE_END_GROWTH_OVER_LIMIT',
          self.run_audit(max_growth_kib=100)['apps']['tomcat9']['failures'])
    def test_spike_over_threshold_blocks_even_if_final_is_ok(self):
        for app in audit.APPS:
            f=self.f[app]/'nmt-03.txt'
            f.write_text(' - Metaspace (reserved=20000KB, committed=20000KB)\n')
            self.r[app]['snapshots'][2]['metaspaceCommittedKiB']=20000
        self.assertIn('METASPACE_PEAK_GROWTH_OVER_LIMIT',
          self.run_audit()['apps']['tomcat9']['failures'])
    def test_nmt_format_missing_blocks(self):
        (self.f['tomcat9']/'nmt-02.txt').write_text('Native memory tracking is not enabled')
        self.assertIn('NMT_NOT_MEASURABLE_02',self.run_audit()['apps']['tomcat9']['failures'])
    def test_bool_count_not_treated_as_number(self):
        self.r['tomcat9']['snapshots'][0]['methodEntriesForNewLoader']=True
        self.assertIn('MISSING_EXECUTION_EVIDENCE_01',self.run_audit()['apps']['tomcat9']['failures'])
    def test_only_six_cycles_allowed(self):
        self.assertEqual(audit.rate_slope([1,2,3,4]),1.0)

class PreflightTests(unittest.TestCase):
    def _data(self,stage):
        return {'run':{'id':111111,'name':preflight.EXPECTED_WORKFLOW[stage],
                       'status':'completed','conclusion':'success'},
                'artifacts':[{'name':x,'expired':False} for x in preflight.REQUIRED[stage]]}
    def test_success(self):
        self.assertEqual(preflight.validate(self._data('phase30'),'phase30')['failures'],[])
    def test_missing_report_blocks(self):
        d=self._data('phase30');d['artifacts']=d['artifacts'][1:]
        self.assertTrue(preflight.validate(d,'phase30')['failures'])
    def test_expired_artifact_blocks(self):
        d=self._data('phase30');d['artifacts'][0]['expired']=True
        self.assertTrue(preflight.validate(d,'phase30')['failures'])
    def test_wrong_workflow_blocks(self):
        d=self._data('phase29');d['run']['name']='other'
        self.assertIn('WRONG_WORKFLOW_NAME',preflight.validate(d,'phase29')['failures'])
    def test_failed_workflow_blocks(self):
        d=self._data('phase30');d['run']['conclusion']='failure'
        self.assertIn('SOURCE_RUN_NOT_SUCCESSFUL',preflight.validate(d,'phase30')['failures'])

if __name__=='__main__':unittest.main()

class WorkflowNameTests(unittest.TestCase):
    def test_phase29_name_matches_current_workflow(self):
        text=(ROOT/'.github/workflows/phase29-was-lifecycle.yml').read_text(encoding='utf-8')
        self.assertEqual(text.splitlines()[0], 'name: '+preflight.EXPECTED_WORKFLOW['phase29'])
    def test_phase30_name_matches_current_workflow(self):
        text=(ROOT/'.github/workflows/phase30-retention-staging.yml').read_text(encoding='utf-8')
        self.assertEqual(text.splitlines()[0], 'name: '+preflight.EXPECTED_WORKFLOW['phase30'])

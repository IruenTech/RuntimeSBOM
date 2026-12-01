import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]

def load(name):
    spec=importlib.util.spec_from_file_location(name.replace('-','_'),ROOT/'scripts'/name)
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj)
    return obj

e=load('phase32-evidence.py')
r=load('phase32-review-gate.py')
runner=load('phase32-sustained-tomcat.py')

class ProbeTests(unittest.TestCase):
    def good(self,cycle=3):
        return {'probe':'WEAK_REFERENCE_QUEUE','uniqueLoadersSeen':cycle,'reclaimedCount':cycle-1,
                'activeCount':1,'activeIdentityHashes':['aa'+str(cycle)]}
    def test_good(self):self.assertEqual(e.probe_evidence(self.good(),3),[])
    def test_uncaptured(self):self.assertIn('WEAK_PROBE_LOADER_NOT_SEEN',e.probe_evidence(self.good(1),3))
    def test_leaked(self):
        s=self.good();s['reclaimedCount']=0;s['activeCount']=3;s['activeIdentityHashes']=['a','b','c']
        self.assertIn('PREVIOUS_LOADER_NOT_COLLECTED',e.probe_evidence(s,3))
    def test_wrong_active(self):
        s=self.good();s['activeCount']=2
        self.assertIn('ACTIVE_LOADER_COUNT_UNEXPECTED',e.probe_evidence(s,3))
    def test_invalid(self):self.assertEqual(e.probe_evidence(None,1),['WEAK_PROBE_MISSING_OR_INVALID'])
    def test_negative_invalid(self):
        s=self.good();s['reclaimedCount']=-1
        self.assertEqual(e.probe_evidence(s,3),['WEAK_PROBE_COUNTERS_INVALID'])
    def test_missing_file(self):self.assertIsNone(runner.read_probe('/nonexistent/phase32-no.json'))
    def test_parse_jstat(self):
        raw=ReviewTests.JSTAT
        self.assertEqual(e.parse_jstat_gc(raw)['gcCount'],13)
        self.assertEqual(e.parse_jstat_gc(raw)['heapUsedKiB'],31.0)
    def test_parse_jstat_bad(self):self.assertIsNone(e.parse_jstat_gc('garbled'))
    def test_percentile(self):self.assertEqual(e.percentiles(list(range(1,101)),.95),95)

class ReviewTests(unittest.TestCase):
    SHA='a'*64
    NMT=' - Metaspace (reserved=65536KB, committed=1000KB)\n'
    HIST='1: 1 2048 org.apache.catalina.loader.ParallelWebappClassLoader\n'
    JSTAT='S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT CGC CGCT GCT\n0 0 0 1 100 10 100 20 100 50 100 50 10 0.100 1 0.100 2 0.100 0.500\n'
    def setUp(self):
        self.ctx=tempfile.TemporaryDirectory();self.addCleanup(self.ctx.cleanup)
        self.dir=Path(self.ctx.name)
        self.samples=[]
        for i in range(1,4):
            probe={'probe':'WEAK_REFERENCE_QUEUE','uniqueLoadersSeen':i,
                   'reclaimedCount':i-1,'activeCount':1,
                   'activeIdentityHashes':['id'+str(i)]}
            raw={'nmt':self.NMT.encode(),'histogram':self.HIST.encode(),
                 'probe':(json.dumps(probe,sort_keys=True,indent=2)+'\n').encode(),
                 'jstat':self.JSTAT.encode()}
            for kind,data in raw.items():
                ext='json' if kind=='probe' else 'txt'
                (self.dir/('%s-%02d.%s'%(kind,i,ext))).write_bytes(data)
            self.samples.append({'cycle':i,'gcCommandSucceeded':True,
                'newLoaderIds':['org.apache.catalina.loader.ParallelWebappClassLoader@id%d'%i],'methodEntriesForNewLoader':100,
                'metaspaceCommittedKiB':1000,'metaspaceMetricSource':'NMT_METASPACE_CATEGORY',
                'reachableWebappClassLoaderInstances':1,'weakReferenceProbe':probe,
                'rawSha256':{kind:hashlib.sha256(v).hexdigest() for kind,v in raw.items()},
                'processUsage':{'rssKiB':50000+i*10},
                'jvmGcHeap':{'heapUsedKiB':31.0,'gcCount':13,'gcTimeSeconds':0.5},
                'httpWindow':{'requests':50,'errors':0}})
    def report(self):
        return {'phase':32,'app':'tomcat9','status':'PASS','productionDeployment':'HOLD',
                'agentSha256':self.SHA,'cyclesRequested':3,'cyclesCompleted':3,
                'trafficDurationSeconds':30,'snapshots':self.samples,'failures':[]}
    def audit(self,rep=None):
        return e.review_app(rep or self.report(),self.dir,self.SHA,3,30,16384,16384,262144,0.0)
    def test_full_valid(self):self.assertEqual(self.audit()['status'],'PASS')
    def test_duration_holds(self):
        s=self.report();s['trafficDurationSeconds']=10
        self.assertIn('INSUFFICIENT_DURATION',self.audit(s)['failures'])
    def test_weakref_loss_holds(self):
        self.samples[2]['weakReferenceProbe']['reclaimedCount']=0
        self.assertEqual(self.audit()['status'],'HOLD')
    def test_weak_loader_identity_mismatch_holds(self):
        self.samples[2]['newLoaderIds']=['org.apache.catalina.loader.ParallelWebappClassLoader@unrelated']
        self.assertIn('WEAK_PROBE_SBOM_LOADER_MISMATCH_03',self.audit()['failures'])
    def test_raw_sha_holds(self):
        self.samples[2]['rawSha256']['probe']='b'*64
        self.assertIn('RAW_SHA_MISMATCH_PROBE_03',self.audit()['failures'])
    def test_jstat_wrong_holds(self):
        self.samples[1]['jvmGcHeap']['gcCount']=999
        self.assertIn('JSTAT_RAW_REPORT_MISMATCH_02',self.audit()['failures'])
    def test_nmt_wrong_holds(self):
        self.samples[1]['metaspaceCommittedKiB']=900
        self.assertIn('NMT_INVALID_02',self.audit()['failures'])
    def test_histogram_two_holds(self):
        (self.dir/'histogram-02.txt').write_text('1: 2 2048 org.apache.catalina.loader.ParallelWebappClassLoader')
        self.assertEqual(self.audit()['status'],'HOLD')
    def test_http_error_holds(self):
        self.samples[2]['httpWindow']['errors']=1
        self.assertIn('HTTP_ERROR_RATE_EXCEEDED',self.audit()['failures'])
    def test_gc_missing_holds(self):
        self.samples[0]['gcCommandSucceeded']=False
        self.assertIn('GC_COMMAND_MISSING_01',self.audit()['failures'])
    def test_missing_raw_holds(self):
        (self.dir/'nmt-03.txt').unlink()
        self.assertEqual(self.audit()['status'],'HOLD')
    def test_sha_mismatch_holds(self):
        s=self.report();s['agentSha256']='b'*64
        self.assertEqual(self.audit(s)['status'],'HOLD')
    def test_review_source_sha_mismatch(self):
        source={'phase':31,'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW','productionDeployment':'HOLD',
                'agentSha256':'b'*64,'failures':[],'apps':{'tomcat9':{'status':'PASS'},'tomcat10':{'status':'PASS'}}}
        fake={'tomcat9':self.report(),'tomcat10':dict(self.report(),app='tomcat10')}
        output=r.review(source,fake,{'tomcat9':self.dir,'tomcat10':self.dir},self.SHA,3,30)
        self.assertEqual(output['stagingReview'],'HOLD')
        self.assertIn('PHASE31_SOURCE_NOT_ELIGIBLE_OR_SHA_MISMATCH',output['failures'])
    def test_review_success_never_production(self):
        source={'phase':31,'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW','productionDeployment':'HOLD',
                'agentSha256':self.SHA,'failures':[],'apps':{'tomcat9':{'status':'PASS'},'tomcat10':{'status':'PASS'}}}
        fake={'tomcat9':self.report(),'tomcat10':dict(self.report(),app='tomcat10')}
        output=r.review(source,fake,{'tomcat9':self.dir,'tomcat10':self.dir},self.SHA,3,30)
        self.assertEqual(output['stagingReview'],'ELIGIBLE_FOR_HUMAN_REVIEW')
        self.assertEqual(output['productionDeployment'],'HOLD')

if __name__=='__main__':unittest.main()

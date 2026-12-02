"""Phase33 tests. Synthetic evidence is for testing gate logic, not CI performance claims."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

ROOT=Path(__file__).resolve().parents[1]
# Preserve surrounding source scripts in cloned test repo; tests run from repo root.

def load(filename, name):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

p33=load('phase33-review-gate.py','p33review')
loadgen=load('phase33-http-load.py','p33http')
outage=load('phase33-collector-outage.py','p33outage')
preflight=load('phase33-run-preflight.py','p33preflight')
sha='f3bf7b98591e5838cbe52f70ef97e5b8184d021ba1297b1d35b4789067a466ed'

# Representative JDK11 Class/Metadata NMT and jstat fixture, no real measured values.
JSTAT='S0C S1C S0U S1U EC EU OC OU MC MU CCSC CCSU YGC YGCT FGC FGCT GCT\n512 512 0 0 2048 400 4096 1000 10000 9000 1500 1200 1 0.2 0 0.0 0.2\n'
NMT='- Metaspace (reserved=65536KB, committed=14848KB)\n'


def write_and_hash(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    if isinstance(data,dict):data=json.dumps(data,indent=2)+'\n'
    path.write_text(data,encoding='utf-8')
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_fixture(root, profile='qualification', app='tomcat9'):
    specs=p33.PROFILES[profile]
    base=Path(root)/('phase33-%s-performance'%app)
    report={'phase':33,'app':app,'status':'PASS','productionDeployment':'HOLD',
            'agentSha256':sha,'dependencySha256':'a'*64,'profile':profile,'runs':[],
            'failures':[]}
    for rnd in range(1,specs['rounds']+1):
        for mode in p33.MODES:
            folder=base/('run-%02d-%s'%(rnd,mode))
            sbom={'bomFormat':'CycloneDX'}
            sbom_sha=write_and_hash(folder/'sbom.json',sbom) if mode!='baseline' else None
            run={'round':rnd,'mode':mode,'status':'PASS','windows':[],
                 'methodEntries':12 if mode=='asm-traced' else 0,'sbomSha256':sbom_sha}
            if mode=='asm-traced':run['dependencySha256']='a'*64
            for level in specs['levels']:
                samples=level*specs['secondsPerLevel']
                metrics={'offeredRps':level,'errors':0,'scheduledRequests':samples,
                         'success':samples,'successTps':level,'p95Ms':12.0,'p99Ms':20.0,
                         'generatorCompletionRatio':1.0}
                http_sha=write_and_hash(folder/('http-%d.json'%level),metrics)
                hashes={}
                for moment in ('before','after'):
                    stamp='r%d-%s-%d-%s'%(rnd,mode,level,moment)
                    hashes[moment]={
                        'jstat':write_and_hash(folder/('jstat-%s.txt'%stamp),JSTAT),
                        'nmt':write_and_hash(folder/('nmt-%s.txt'%stamp),NMT)}
                resource={'cpuSeconds':1.5,'rssKiBStart':10000,'rssKiBEnd':11000,
                          'heapUsedKiBEnd':1400,'metaspaceKiBStart':14848,
                          'metaspaceKiBEnd':14848,'nmtSource':'NMT_METASPACE_CATEGORY',
                          'gcTimeSecondsDelta':0.0}
                run['windows'].append({'offeredRps':level,'resources':resource,'http':metrics,
                                       'rawSha256':{'http':http_sha,**hashes}})
            report['runs'].append(run)
    write_and_hash(base/'performance.json',report)
    return base,report


def make_outage(root,profile='qualification'):
    folder=Path(root)/'phase33-collector-reliability'
    upstream={'phase':29,'status':'PASS','agentSha256':sha,'offlineJvmCount':4,
              'pendingWhileOffline':4,'queueFilesAfterRecovery':0,'expectedSnapshots':5,
              'assetsAfterRecovery':{'a':1},'assetsAfterCollectorRestart':{'a':1}}
    raw_hash=write_and_hash(folder/'phase29-outage.json',upstream)
    log_hash=write_and_hash(folder/'test.log','PHASE29_OUTAGE PASS\n')
    wrapper={'phase':33,'status':'PASS','agentSha256':sha,
             'elapsedSeconds':p33.PROFILES[profile]['minOutage']+40,
             'upstreamReportSha256':raw_hash,'testLogSha256':log_hash}
    write_and_hash(folder/'reliability.json',wrapper)
    return folder


class LoadGeneratorTests(unittest.TestCase):
    def test_percentiles(self):
        self.assertIsNone(loadgen.percentile([],.95))
        self.assertEqual(loadgen.percentile([1,2,3,4],.5),2.5)
        self.assertEqual(loadgen.percentile([1,2,3],1),3)

    def test_refuse_remote_and_invalid_budgets(self):
        for url in ('https://localhost:2000/x','http://example.com:8888/','http://127.0.0.1/x'):
            with self.assertRaises(ValueError):loadgen.run_load(url,10,1)
        with self.assertRaises(ValueError):loadgen.run_load('http://localhost:1234/x',9999,1)

    def test_real_local_http_smoke(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200);self.end_headers();self.wfile.write(b'mobs-emitnur')
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            result=loadgen.run_load('http://127.0.0.1:%d/test'%server.server_port,8,1,workers=4)
            self.assertEqual(result['scheduledRequests'],8)
            self.assertEqual(result['errors'],0)
            self.assertEqual(result['success'],8)
        finally:server.shutdown();server.server_close();thread.join(timeout=3)

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory();self.root=Path(self.dir.name)
    def tearDown(self):self.dir.cleanup()

    def test_phase32_source(self):
        source={'phase':32,'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW',
                'productionDeployment':'HOLD','agentSha256':sha,'failures':[],
                'apps':{a:{'status':'PASS','cyclesVerified':30,
                           'totalHttpErrors':0,'totalHttpRequests':18000} for a in p33.APPS}}
        self.assertEqual(p33.verify_source(source,sha),[])
        source['apps']['tomcat9']['cyclesVerified']=6
        self.assertIn('PHASE32_60MIN_SOURCE_MISSING_TOMCAT9',p33.verify_source(source,sha))
        source['apps']['tomcat9']['cyclesVerified']=30
        self.assertIn('PHASE32_REVIEW_INVALID_OR_SHA_MISMATCH',p33.verify_source(source,'0'*64))

    def test_valid_raw_paired_evidence(self):
        base,report=make_fixture(self.root)
        result=p33.verify_performance('tomcat9',report,base,sha,'qualification')
        self.assertEqual(result['status'],'PASS',result['failures'])
        self.assertEqual(len(result['comparisons']),4)

    def test_lost_http_raw_is_hold(self):
        base,report=make_fixture(self.root)
        (base/'run-01-baseline/http-50.json').unlink()
        self.assertEqual(p33.verify_performance('tomcat9',report,base,sha,'qualification')['status'],'HOLD')

    def test_corrupt_http_raw_is_hold(self):
        base,report=make_fixture(self.root)
        (base/'run-01-baseline/http-50.json').write_text('{}')
        self.assertEqual(p33.verify_performance('tomcat9',report,base,sha,'qualification')['status'],'HOLD')

    def test_asm_missing_evidence_is_hold(self):
        base,report=make_fixture(self.root)
        next(r for r in report['runs'] if r['mode']=='asm-traced')['methodEntries']=0
        self.assertIn('ASM_PROVENANCE_MISSING',str(p33.verify_performance('tomcat9',report,base,sha,'qualification')['failures']))

    def test_missing_nmt_is_hold(self):
        base,report=make_fixture(self.root)
        (base/'run-01-asm-traced/nmt-r1-asm-traced-50-after.txt').unlink()
        self.assertEqual(p33.verify_performance('tomcat9',report,base,sha,'qualification')['status'],'HOLD')

    def test_tps_degradation_is_hold(self):
        base,report=make_fixture(self.root)
        for run in report['runs']:
            if run['mode']=='asm-traced':
                for window in run['windows']:
                    window['http']['successTps']*=.7
                    folder=base/('run-%02d-asm-traced'%run['round'])
                    path=folder/('http-%d.json'%window['offeredRps'])
                    window['rawSha256']['http']=write_and_hash(path,window['http'])
        out=p33.verify_performance('tomcat9',report,base,sha,'qualification')
        self.assertTrue(any('TPS_DROP' in f or 'HTTP_SLO_OR_LOAD' in f for f in out['failures']))

    def test_p95_regression_is_hold(self):
        base,report=make_fixture(self.root)
        for run in report['runs']:
            if run['mode']=='asm-traced':
                for window in run['windows']:
                    window['http']['p95Ms']=50
                    folder=base/('run-%02d-asm-traced'%run['round'])
                    path=folder/('http-%d.json'%window['offeredRps'])
                    window['rawSha256']['http']=write_and_hash(path,window['http'])
        out=p33.verify_performance('tomcat9',report,base,sha,'qualification')
        self.assertTrue(any('P95_REGRESSION' in f for f in out['failures']))

    def test_no_traffic_and_omitted_run_are_hold(self):
        base,report=make_fixture(self.root)
        report['runs'].pop()
        self.assertIn('INCOMPLETE_PAIRED_RUNS',p33.verify_performance('tomcat9',report,base,sha,'qualification')['failures'])

    def test_outage_recovery_and_tamper(self):
        folder=make_outage(self.root)
        self.assertEqual(p33.verify_reliability(folder,sha,'qualification'),[])
        (folder/'phase29-outage.json').write_text('{}')
        self.assertIn('RELIABILITY_RAW_REPORT_HASH_MISMATCH',p33.verify_reliability(folder,sha,'qualification'))

    def test_outage_not_long_enough(self):
        folder=make_outage(self.root)
        wrapper=json.loads((folder/'reliability.json').read_text());wrapper['elapsedSeconds']=1
        write_and_hash(folder/'reliability.json',wrapper)
        self.assertIn('OUTAGE_DURATION_NOT_MET',p33.verify_reliability(folder,sha,'qualification'))

    def test_full_review_success_and_smoke_hold(self):
        dirs={};perfs={}
        for app in p33.APPS:
            dirs[app],perfs[app]=make_fixture(self.root,app=app)
        outage_folder=make_outage(self.root)
        source={'phase':32,'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW','agentSha256':sha,
                'productionDeployment':'HOLD','failures':[],
                'apps':{a:{'status':'PASS','cyclesVerified':30,'totalHttpErrors':0,
                           'totalHttpRequests':18000} for a in p33.APPS}}
        checks={'phase':33,'status':'PASS','failures':[],
                'checks':[{'stage':'phase26','failures':[]},{'stage':'phase32','failures':[]}]}
        good=p33.evaluate(source,checks,perfs,dirs,outage_folder,sha,'qualification','success')
        self.assertEqual(good['stagingReview'],'ELIGIBLE_FOR_HUMAN_REVIEW',good['failures'])
        failure=p33.evaluate(source,checks,perfs,dirs,outage_folder,sha,'qualification','failed')
        self.assertIn('UPSTREAM_JOB_FAILED_OR_SKIPPED',failure['failures'])
        dirs={};perfs={}
        for app in p33.APPS:
            dirs[app],perfs[app]=make_fixture(self.root,profile='smoke',app=app)
        make_outage(self.root,profile='smoke')
        smoke=p33.evaluate(source,checks,perfs,dirs,outage_folder,sha,'smoke','success')
        self.assertEqual(smoke['stagingReview'],'HOLD')
        self.assertIn('SMOKE_ONLY_NOT_QUALIFICATION',smoke['failures'])

    def test_outage_validation_rejects_missing_snapshots(self):
        original={'phase':29,'status':'PASS','agentSha256':sha,'offlineJvmCount':4,'pendingWhileOffline':4,
                  'queueFilesAfterRecovery':0,'assetsAfterRecovery':{},'assetsAfterCollectorRestart':{},'expectedSnapshots':4}
        self.assertIn('MISSING_RECOVERED_SNAPSHOTS',outage.audit_outage(original,1840,sha,1800))

    def test_preflight_wrong_workflow(self):
        def fake(label,rid,workflow,artifact,repo,token):
            return {'stage':label,'runId':int(rid),'failures':['WRONG_WORKFLOW']}
        env={'GITHUB_REPOSITORY':'IruenTech/RuntimeSBOM','GITHUB_TOKEN':'test',
             'PHASE26_RUN_ID':'45917978264','PHASE32_RUN_ID':'46000000000'}
        out=preflight.preflight(env,fake)
        self.assertEqual(out['status'],'HOLD')
        self.assertIn('INVALID_SOURCE_PHASE26',out['failures'])

    def test_preflight_good(self):
        def fake(label,rid,workflow,artifact,repo,token):
            return {'stage':label,'runId':int(rid),'failures':[]}
        env={'GITHUB_REPOSITORY':'IruenTech/RuntimeSBOM','GITHUB_TOKEN':'test',
             'PHASE26_RUN_ID':'45917978264','PHASE32_RUN_ID':'46000000000'}
        self.assertEqual(preflight.preflight(env,fake)['status'],'PASS')

if __name__=='__main__':unittest.main()

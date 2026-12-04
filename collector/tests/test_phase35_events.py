import hashlib
import importlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

HERE=Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:sys.path.insert(0,str(HERE))
import phase35_events as events
import phase35_register_artifact as registration
import phase35_syft_worker as worker

TOKEN='phase35-test-token-with-32-bytes'
INSTANCE='12345678-1234-1234-1234-123456789abc'

def body(extra=None, instance=INSTANCE):
    base={'schemaVersion':1,'instanceId':instance,'assetId':'tomcat9','deploymentId':'deploy-001',
          'events':[{'type':'DEPLOYMENT_STARTED'}]}
    if extra:base['events'].extend(extra)
    return json.dumps(base,separators=(',',':')).encode()

def artifact_event(digest):
    return {'type':'ARTIFACT_DISCOVERED','source':'file:/opt/app/foo.jar','originKey':'file:/opt/app/foo.jar|loader=aa',
            'classLoader':'loader@aa','loadedClasses':3,'preloadedClasses':0,'sha256':digest,'name':'foo'}

def method_event(n=42):
    return {'type':'METHOD_ACTIVITY','originKey':'file:/opt/app/foo.jar|loader=aa',
            'signature':'file:/opt/app/foo.jar|loader=aa|demo.Foo#bar()V','cumulativeCount':n}

class EventDbTests(unittest.TestCase):
    def setUp(self):
        self.conn=sqlite3.connect(':memory:')
        events.initialize(self.conn)
    def tearDown(self):self.conn.close()
    def post(self, payload, delivery='a'*32, tenant='t1', asset='tomcat9'):
        return events.ingest(self.conn,tenant,asset,delivery,payload)
    def test_ingest_and_no_immediate_sbom(self):
        digest='a'*64
        code,result=self.post(body([artifact_event(digest)]))
        self.assertEqual(code,202)
        statuses=events.asset_status(self.conn,'t1','tomcat9')['artifacts']
        self.assertEqual(statuses[0]['status'],'PENDING_ARTIFACT')
        self.assertEqual(self.conn.execute('SELECT count(*) FROM phase35_sbom_cache').fetchone()[0],0)
    def test_idempotent_delivery_and_digest_conflict(self):
        raw=body([artifact_event('b'*64)])
        self.assertEqual(self.post(raw)[0],202)
        self.assertEqual(self.post(raw)[0],200)
        self.assertEqual(self.post(body([artifact_event('c'*64)]))[0],409)
    def test_monotonic_method_and_tenant_isolation(self):
        self.post(body([artifact_event('a'*64),method_event(42)]))
        self.post(body([method_event(10)]),'b'*32)
        self.assertEqual(events.evidence(self.conn,'t1','tomcat9')['methods'][0]['cumulativeCount'],42)
        self.assertEqual(events.asset_status(self.conn,'t1','tomcat9')['artifacts'][0]['runtimeEvidenceState'],'METHOD_EXECUTED')
        self.assertEqual(events.evidence(self.conn,'t2','tomcat9')['methods'],[])
        self.assertEqual(events.asset_status(self.conn,'t2','tomcat9')['artifacts'],[])
        self.assertEqual(self.conn.execute('SELECT count(*) FROM phase35_sbom_cache').fetchone()[0],0)
    def test_schema_guards(self):
        sample=json.loads(body())
        sample['events']=[{'type':'METHOD_ACTIVITY','originKey':'a','signature':'different','cumulativeCount':1}]
        self.assertEqual(self.post(json.dumps(sample).encode())[0],422)
        self.assertEqual(self.post(body(),asset='wrong')[0],422)
    def test_replaced_artifact_revision_and_out_of_order_replay(self):
        first=artifact_event('a'*64)
        first['revision']=1
        self.assertEqual(self.post(body([first]))[0],202)
        replacement=artifact_event('b'*64)
        replacement['revision']=2
        self.assertEqual(self.post(body([replacement]),'b'*32)[0],202)
        self.assertEqual(self.post(body([first]),'c'*32)[0],202)
        records=events.asset_status(self.conn,'t1','tomcat9')['artifacts']
        self.assertEqual(len(records),1)
        self.assertEqual(records[0]['sha256'],'b'*64)

    def test_method_does_not_change_artifact_cardinality(self):
        self.post(body([artifact_event('f'*64)]))
        for i in range(1,9):self.post(body([method_event(i)]),('%032x'%i))
        self.assertEqual(self.conn.execute('SELECT count(*) FROM phase35_artifacts').fetchone()[0],1)
        self.assertEqual(self.conn.execute('SELECT count(*) FROM phase35_sbom_cache').fetchone()[0],0)

class SyftWorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.conn=sqlite3.connect(str(self.root/'history.sqlite3'))
        events.initialize(self.conn)
    def tearDown(self):self.conn.close();self.tmp.cleanup()
    def make_jar(self):
        archive=self.root/'test.jar'
        with zipfile.ZipFile(archive,'w') as z:
            z.writestr('META-INF/maven/demo/foo/pom.properties','groupId=demo\nartifactId=foo\nversion=1.0\n')
        return archive
    def fake_syft(self):
        binary=self.root/'syft-mock.py'
        binary.write_text('''#!/usr/bin/env python3
import json,sys
if len(sys.argv)>1 and sys.argv[1]=='version':
 print('mock-syft-test-only');sys.exit(0)
assert sys.argv[1]=='scan' and sys.argv[2].startswith('file:') and sys.argv[3]=='-o'
out=sys.argv[4].split('=',1)[1]
with open(out,'w') as f:json.dump({'bomFormat':'CycloneDX','specVersion':'1.6','version':1,'components':[{'type':'library','name':'foo','version':'1.0'}]},f)
''')
        # Execute the script through Python explicitly; Unix shebangs are not
        # native Windows executables and may raise WinError 193.
        return [sys.executable, str(binary)]
    def test_register_and_scan_only_once(self):
        jar=self.make_jar()
        registered=registration.register(self.root,filename=jar)
        digest=registered['sha256']
        code,_=events.ingest(self.conn,'t1','tomcat9','a'*32,body([artifact_event(digest)]))
        self.assertEqual(code,202)
        mock=self.fake_syft()
        result=worker.run_once(self.root,mock)
        self.assertEqual(result['scanned'],[digest])
        self.assertEqual(worker.run_once(self.root,mock)['scanned'],[])
        self.assertEqual(events.asset_status(self.conn,'t1','tomcat9')['artifacts'][0]['status'],'SBOM_READY')
        self.assertIsNotNone(events.permitted_sbom(self.conn,'t1','tomcat9',digest))
        self.assertIsNone(events.permitted_sbom(self.conn,'t2','tomcat9',digest))
        events.ingest(self.conn,'t1','tomcat9','b'*32,body([method_event(150)]))
        self.assertEqual(worker.run_once(self.root,mock)['scanned'],[])
    def test_missing_artifact_never_scanned(self):
        events.ingest(self.conn,'t1','tomcat9','a'*32,body([artifact_event('f'*64)]))
        result=worker.run_once(self.root,self.fake_syft())
        self.assertEqual(result['pendingArtifacts'],['f'*64])
        self.assertEqual(result['scanned'],[])
    def test_hash_mismatch_rejected(self):
        jar=self.make_jar()
        with self.assertRaisesRegex(ValueError,'sha256_mismatch'):
            registration.register(self.root,filename=jar,expected='b'*64)
    def test_operator_deployment_scans_without_agent(self):
        jar=self.make_jar()
        record=registration.register(self.root,filename=jar,tenant='t1',asset='tomcat9',deployment='deploy-002')
        found=events.asset_status(self.conn,'t1','tomcat9')['artifacts']
        self.assertEqual(found[0]['runtimeEvidenceState'],'DEPLOYED_ONLY')
        self.assertEqual(found[0]['status'],'PENDING_ARTIFACT')
        mock=self.fake_syft()
        self.assertEqual(worker.run_once(self.root,mock)['scanned'],[record['sha256']])
        self.assertEqual(events.asset_status(self.conn,'t1','tomcat9')['artifacts'][0]['status'],'SBOM_READY')

    def test_nested_archive_registration(self):
        jar=self.make_jar()
        root=self.root/'spring-boot.jar'
        with zipfile.ZipFile(root,'w') as z:z.writestr('BOOT-INF/lib/foo.jar',jar.read_bytes())
        result=registration.register(self.root,archive=root,entry='BOOT-INF/lib/foo.jar')
        self.assertEqual(result['sha256'],hashlib.sha256(jar.read_bytes()).hexdigest())
        with self.assertRaises(ValueError):
            registration.register(self.root,archive=root,entry='../evil')

class HttpIntegrationTest(unittest.TestCase):
    def setUp(self):
        import server
        self.tmp=tempfile.TemporaryDirectory()
        self.server=server.Server(('127.0.0.1',0),server.Handler,self.tmp.name,{TOKEN:'t1'})
        self.t=threading.Thread(target=self.server.serve_forever,daemon=True);self.t.start()
        self.url='http://127.0.0.1:%d'%self.server.server_port
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.t.join(timeout=5);self.tmp.cleanup()
    def request(self,path,data=None,token=TOKEN,delivery='c'*32,method=None):
        headers={'Authorization':'Bearer '+token,'X-RuntimeSBOM-Asset':'tomcat9',
                 'X-RuntimeSBOM-Delivery-ID':delivery,'Content-Type':'application/json'}
        request=urllib.request.Request(self.url+path,data=data,headers=headers,method=method)
        try:
            with urllib.request.urlopen(request,timeout=3) as r:return r.status,json.loads(r.read())
        except urllib.error.HTTPError as e:return e.code,json.loads(e.read())
    def test_authenticated_http_ingest_and_status(self):
        code,payload=self.request('/api/v1/runtime/events',body([artifact_event('e'*64)]))
        self.assertEqual(code,202)
        self.assertEqual(self.request('/api/v1/runtime/events',body([artifact_event('e'*64)]))[0],200)
        status,res=self.request('/api/v1/runtime/assets?asset=tomcat9')
        self.assertEqual(status,200)
        self.assertEqual(res['artifacts'][0]['status'],'PENDING_ARTIFACT')
        self.assertEqual(self.request('/api/v1/runtime/evidence?asset=tomcat9')[1]['methods'],[])
        self.assertEqual(self.request('/api/v1/runtime/assets?asset=tomcat9',token='wrong')[0],401)
        self.assertEqual(self.request('/api/v1/runtime/sbom?asset=tomcat9&sha256='+'e'*64)[0],404)

if __name__=='__main__':unittest.main()

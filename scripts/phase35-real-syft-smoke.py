#!/usr/bin/env python3
"""Real Syft integration on a synthetic Java archive. Not production deployment proof."""
import argparse
import json
import sqlite3
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'collector'))
import phase35_events
from phase35_register_artifact import register
from phase35_syft_worker import run_once


def main():
    p=argparse.ArgumentParser();p.add_argument('--syft',default='syft');a=p.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        store=Path(temp);jar=store/'demo-foo.jar'
        with zipfile.ZipFile(jar,'w') as z:
            z.writestr('META-INF/maven/example/demo-foo/pom.properties',
                'groupId=example\nartifactId=demo-foo\nversion=1.0.0\n')
            z.writestr('META-INF/MANIFEST.MF','Manifest-Version: 1.0\nImplementation-Version: 1.0.0\n\n')
        item=register(store,filename=jar)
        conn=sqlite3.connect(str(store/'history.sqlite3'))
        phase35_events.initialize(conn)
        instance=str(uuid.uuid4());origin='file:/demo-foo.jar|loader=smoke'
        payload={'schemaVersion':1,'instanceId':instance,'assetId':'tomcat9','deploymentId':'phase35-smoke',
                 'events':[{'type':'DEPLOYMENT_STARTED'},
                           {'type':'ARTIFACT_DISCOVERED','source':'file:/demo-foo.jar','originKey':origin,
                            'classLoader':'smoke','name':'demo-foo','loadedClasses':1,'preloadedClasses':0,
                            'sha256':item['sha256'],'revision':1}]}
        code,_=phase35_events.ingest(conn,'tenant','tomcat9','a'*32,json.dumps(payload).encode())
        if code!=202:raise AssertionError('event ingest failed')
        first=run_once(store,a.syft)
        if first['scanned']!=[item['sha256']]:raise AssertionError('Syft scan failed: '+repr(first))
        if run_once(store,a.syft)['scanned']:raise AssertionError('duplicate scan executed')
        path=phase35_events.permitted_sbom(conn,'tenant','tomcat9',item['sha256'])
        if path is None:raise AssertionError('asset SBOM missing')
        doc=json.loads(Path(path[0]).read_text())
        if doc.get('bomFormat')!='CycloneDX' or not isinstance(doc.get('components'),list) or not doc['components']:
            raise AssertionError('invalid CycloneDX document')
        # This event MUST NOT cause a new Syft scan.
        payload['events']=[{'type':'METHOD_ACTIVITY','originKey':origin,
                             'signature':origin+'|demo.Foo#run()V','cumulativeCount':10}]
        code,_=phase35_events.ingest(conn,'tenant','tomcat9','b'*32,json.dumps(payload).encode())
        if code!=202 or run_once(store,a.syft)['scanned']:
            raise AssertionError('method execution caused SBOM rescan')
        print('PHASE35 REAL SYFT PASS: sha='+item['sha256']+' components='+str(len(doc['components'])))
        conn.close()

if __name__=='__main__':main()

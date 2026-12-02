#!/usr/bin/env python3
"""Run existing official-JAR multi-JVM outage replay with a real elapsed-time audit.

Reference Collector is loopback-only. Outage duration includes the bounded
offline wait; this is not a production network/HA/S3 failure test.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
JAR=ROOT/'target/runtime-sbom-agent-1.0.0-rc16.jar'


def audit_outage(upstream, actual_elapsed, expected_sha, minimum):
    errors=[]
    if upstream.get('phase')!=29 or upstream.get('status')!='PASS':errors.append('OUTAGE_TEST_NOT_PASS')
    if upstream.get('agentSha256')!=expected_sha:errors.append('OUTAGE_AGENT_SHA_MISMATCH')
    if upstream.get('offlineJvmCount')!=4 or upstream.get('pendingWhileOffline')!=4:
        errors.append('OFFLINE_QUEUE_COUNT_INVALID')
    if upstream.get('queueFilesAfterRecovery')!=0:errors.append('BACKLOG_NOT_DRAINED')
    if upstream.get('assetsAfterRecovery')!=upstream.get('assetsAfterCollectorRestart'):
        errors.append('IDEMPOTENT_REPLAY_INVALID')
    if upstream.get('expectedSnapshots')!=5:errors.append('MISSING_RECOVERED_SNAPSHOTS')
    if not isinstance(actual_elapsed,(int,float)) or actual_elapsed<minimum:
        errors.append('OUTAGE_DURATION_NOT_MET')
    return errors


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--outage-seconds',type=int,default=2)
    ap.add_argument('--out-root',type=Path,default=ROOT/'results/phase33/collector')
    a=ap.parse_args()
    if not 1<=a.outage_seconds<=3600:
        ap.error('outage-seconds 1..3600')
    out=a.out_root;out.mkdir(parents=True,exist_ok=True)
    sha=os.environ.get('RUNTIMESBOM_EXPECTED_SHA256','')
    report={'phase':33,'status':'HOLD','agentSha256':sha,'productionDeployment':'HOLD',
            'outageTargetSeconds':a.outage_seconds,'failures':[]}
    try:
        if not JAR.is_file() or hashlib.sha256(JAR.read_bytes()).hexdigest()!=sha or len(sha)!=64:
            raise RuntimeError('Exact Phase26 official JAR hash mismatch')
        original=out/'phase29-outage.json'
        cmd=[sys.executable,str(ROOT/'scripts/phase29-outage-replay.py'),
             '--offline-jvms','4','--outage-seconds',str(a.outage_seconds),'--out',str(original)]
        began=time.monotonic()
        result=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                              text=True,cwd=ROOT,timeout=a.outage_seconds+220)
        elapsed=time.monotonic()-began
        (out/'test.log').write_text(result.stdout,encoding='utf-8')
        if not original.is_file():raise RuntimeError('Outage runner did not write a report')
        upstream=json.loads(original.read_text(encoding='utf-8'))
        errors=audit_outage(upstream,elapsed,sha,a.outage_seconds)
        if result.returncode:errors.append('OUTAGE_RUNNER_EXIT_NONZERO')
        report.update(elapsedSeconds=round(elapsed,3),upstreamReportSha256=hashlib.sha256(original.read_bytes()).hexdigest(),
                      testLogSha256=hashlib.sha256((out/'test.log').read_bytes()).hexdigest(),failures=errors,
                      status='PASS' if not errors else 'HOLD')
    except Exception as exc:
        report['failures'].append('OUTAGE_EXCEPTION')
        report['error']=repr(exc)
    (out/'reliability.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print('PHASE33_COLLECTOR_OUTAGE',report['status'],report['failures'],'PRODUCTION HOLD',flush=True)
    return 0 if report['status']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())

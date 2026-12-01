#!/usr/bin/env python3
"""Phase32 isolated staging Tomcat: sustained traffic, redeploy, weak loader GC, NMT.

No production changes, no privileged attach and no evidence bypass. Requires
an independently verified official Agent and a locally provisioned Tomcat.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]

def module(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj)
    return obj


def read_probe(path):
    try:
        obj=json.loads(Path(path).read_text(encoding='utf-8'))
        if obj.get('probe')!='WEAK_REFERENCE_QUEUE':return None
        return obj
    except (OSError,ValueError,AttributeError):return None


def compile_probe(out):
    source=ROOT/'integration/phase32/LoaderGcProbe.java'
    classes=out/'probe-classes';classes.mkdir(parents=True,exist_ok=True)
    subprocess.run(['javac','--release','8','-d',str(classes),str(source)],check=True,timeout=45)
    manifest=out/'probe-manifest.mf'
    manifest.write_text('Manifest-Version: 1.0\nPremain-Class: com.iruen.phase32.LoaderGcProbe\nCan-Retransform-Classes: false\n\n',encoding='ascii')
    jar=out/'phase32-loader-probe.jar'
    subprocess.run(['jar','cfm',str(jar),str(manifest),'-C',str(classes),'.'],check=True,timeout=45)
    return jar


def pump_http(url,rps,seconds,p29,process):
    evidence=module('phase32_evidence','phase32-evidence.py')
    import urllib.request
    start=time.monotonic();end=start+seconds;next_request=start
    errors=[];latencies=[]
    cpu_before=evidence.proc_usage(process.pid)
    while time.monotonic()<end:
        if process.poll() is not None:raise RuntimeError('Tomcat exited during traffic')
        now=time.monotonic()
        if now<next_request:
            time.sleep(min(.15,next_request-now,end-now));continue
        t0=time.monotonic()
        try:
            with urllib.request.urlopen(url,timeout=5) as resp:
                if resp.status!=200 or resp.read(128).decode('utf-8').strip()!='mobs-emitnur':
                    raise RuntimeError('HTTP response did not match expected body')
        except Exception as e:
            if len(errors)<10:errors.append(repr(e))
            latencies.append(None)
        else:
            latencies.append((time.monotonic()-t0)*1000)
        next_request=max(next_request+1/rps,time.monotonic())
    after=evidence.proc_usage(process.pid)
    good=[v for v in latencies if v is not None]
    elapsed=time.monotonic()-start
    return {'requests':len(latencies),'errors':len(latencies)-len(good),
            'tps':round(len(good)/elapsed,3) if elapsed>0 else None,
            'errorSamples':errors,'p95Ms':evidence.percentiles(good,.95),
            'p99Ms':evidence.percentiles(good,.99),'trafficSeconds':elapsed,
            'cpuSecondsDelta':round(after['cpuSeconds']-cpu_before['cpuSeconds'],3),
            'rssKiBBefore':cpu_before['rssKiB'],'rssKiBAfter':after['rssKiB']}


def jvm_gc_heap(pid,out,cycle):
    """Capture JVM heap-used and GC counters as raw jstat evidence."""
    p32=module('p32_jstat','phase32-evidence.py')
    result=subprocess.run(['jstat','-gc',str(pid),'1','1'],capture_output=True,text=True,timeout=20)
    if result.returncode:raise RuntimeError('jstat GC failed: '+result.stderr[-700:])
    raw=result.stdout
    metrics=p32.parse_jstat_gc(raw)
    if metrics is None:raise RuntimeError('jstat GC output unsupported')
    (out/('jstat-%02d.txt'%cycle)).write_text(raw,encoding='utf-8')
    return metrics

def gc_reclaim(pid,probefile,cycle,timeout=16):
    """Observe Java WeakReference queue after forced GC; do not infer from IDs alone."""
    p30=module('p30','phase30-tomcat-retention.py')
    deadline=time.monotonic()+timeout;observed=None
    while time.monotonic()<deadline:
        observed=read_probe(probefile)
        if observed and observed.get('uniqueLoadersSeen',0)>=cycle and \
           observed.get('reclaimedCount',0)>=cycle-1 and observed.get('activeCount')==1:
            return observed
        p30.jcmd(pid,['GC.run'])
        time.sleep(.8)
    return observed


def run(a):
    p29=module('p29','phase29-was-lifecycle.py')
    p30=module('p30','phase30-tomcat-retention.py')
    e=module('p32_e','phase32-evidence.py')
    official=os.environ.get('RUNTIMESBOM_EXPECTED_SHA256','')
    if not official or len(official)!=64 or official!=p29.SHA:
        raise RuntimeError('RUNTIMESBOM_EXPECTED_SHA256 must be bound from verified Phase26 official JAR')
    p29.exact_binary()
    for binary in ('mvn','javac','jar','jcmd','jstat'):
        if not shutil.which(binary):raise RuntimeError(binary+' is required')
    out=a.out_dir/a.app;out.mkdir(parents=True,exist_ok=True)
    archive=p29.compile_app(a.app,out)
    dependency_sha=p29.archive_utils.expected_from_archive(archive)['dependencySha256']
    probejar=compile_probe(out)
    home=a.tomcat_home.resolve()
    port=p29.phase14.free_port()
    base=out/'isolated-catalina-base'
    war=p29.phase14.prepare_tomcat(home,base,archive,port)
    url='http://127.0.0.1:%d/sbom-demo/health/sbom'%port
    sbom=out/'tomcat-sbom.json';log=out/'tomcat-server.log';probe=out/'loader-probe-current.json'
    opts=('output=%s,interval=1,resourceProbe=true,engine=asm,sampleEvery=1,'
          'tracePackages=org.apache.commons.lang3'%sbom)
    env=dict(os.environ,CATALINA_HOME=str(home),CATALINA_BASE=str(base),
             CATALINA_OPTS='-XX:NativeMemoryTracking=summary -javaagent:%s=output=%s -javaagent:%s=%s'%
                           (probejar,probe,p29.JAR,opts))
    report={'phase':32,'app':a.app,'agentSha256':official,'dependencySha256':dependency_sha,
            'status':'HOLD','productionDeployment':'HOLD','cyclesRequested':a.cycles,
            'cyclesCompleted':0,'snapshots':[],'trafficDurationSeconds':0.0,
            'failures':[],'scope':'isolated localhost staging only'}
    with log.open('wb') as f:
        proc=subprocess.Popen(['sh',str(home/'bin/catalina.sh'),'run'],cwd=ROOT,
                              stdout=f,stderr=subprocess.STDOUT,env=env,start_new_session=True)
        try:
            p29.phase14.until_ready(url,proc,deadline_seconds=100)
            previous=set()
            for i in range(1,a.cycles+1):
                if i>1:
                    war.unlink()
                    expanded=base/'webapps/sbom-demo'; deadline=time.monotonic()+65
                    while expanded.exists() and time.monotonic()<deadline:
                        if proc.poll() is not None:raise RuntimeError('Tomcat stopped during undeploy')
                        time.sleep(.4)
                    if expanded.exists():raise RuntimeError('undeploy timed out')
                    shutil.copy2(archive,war)
                    p29.phase14.until_ready(url,proc,deadline_seconds=100)
                p29.request(url,a.seed_requests)
                entries=p29.wait_evidence(sbom,previous=previous or None,timeout=65)
                p29.assert_exact_dependency_evidence(entries,dependency_sha)
                new_loaders=sorted({v['loader'] for v in entries}-previous)
                if not new_loaders:raise RuntimeError('new classloader missing for cycle %d'%i)
                previous={v['loader'] for v in entries}
                window=pump_http(url,a.rps,a.duration_seconds/a.cycles,p29,proc)
                report['trafficDurationSeconds']+=window['trafficSeconds']
                if window['errors']:
                    report['failures'].append('HTTP_ERRORS_CYCLE_%02d'%i)
                reading=p30.sample(proc.pid,out,i)
                weak=gc_reclaim(proc.pid,probe,i)
                jstat_metrics=jvm_gc_heap(proc.pid,out,i)
                if weak is None:raise RuntimeError('Missing probe file at cycle '+str(i))
                # A pre-existing, still-alive loader is not a successful GC check.
                evidence_errors=e.probe_evidence(weak,i)
                if evidence_errors:report['failures']+=['%s_%02d'%(v,i) for v in evidence_errors]
                prfile=out/('probe-%02d.json'%i)
                prfile.write_text(json.dumps(weak,sort_keys=True,indent=2)+'\n',encoding='utf-8')
                readings={kind:hashlib.sha256((out/('%s-%02d.%s'%
                           (kind,i,'json' if kind=='probe' else 'txt'))).read_bytes()).hexdigest()
                          for kind in ('nmt','histogram','probe','jstat')}
                reading.update(newLoaderIds=new_loaders,
                               methodEntriesForNewLoader=sum(v['observedMethodEntries'] for v in entries
                                                             if v['loader'] in new_loaders),
                               weakReferenceProbe=weak,rawSha256=readings,
                               processUsage=e.proc_usage(proc.pid),jvmGcHeap=jstat_metrics,httpWindow=window)
                report['snapshots'].append(reading)
                report['cyclesCompleted']=len(report['snapshots'])
                (out/'intermediate.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
                print('PHASE32_CYCLE app=%s cycle=%d/%d reclaimed=%s live=%s nmtKiB=%s http=%d/%d'%
                      (a.app,i,a.cycles,weak.get('reclaimedCount'),weak.get('activeCount'),
                       reading['metaspaceCommittedKiB'],window['requests']-window['errors'],
                       window['requests']),flush=True)
            report['status']='PASS' if not report['failures'] else 'HOLD'
        finally:
            p29.stop_process(proc)
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--app',choices=('tomcat9','tomcat10'),required=True)
    ap.add_argument('--tomcat-home',type=Path,required=True)
    ap.add_argument('--cycles',type=int,default=30)
    ap.add_argument('--duration-seconds',type=int,default=3600)
    ap.add_argument('--rps',type=int,default=5)
    ap.add_argument('--seed-requests',type=int,default=25)
    ap.add_argument('--out-dir',type=Path,default=ROOT/'results/phase32/tomcat')
    a=ap.parse_args()
    if not 3<=a.cycles<=100 or not 1<=a.rps<=50 or not 1<=a.seed_requests<=1000 or \
       not 10*a.cycles<=a.duration_seconds<=10800:
        ap.error('cycles 3..100; >=10 traffic seconds/cycle, <=3h total; RPS 1..50')
    out=a.out_dir/a.app;out.mkdir(parents=True,exist_ok=True)
    try:
        report=run(a)
    except Exception as exc:
        report={'phase':32,'app':a.app,'status':'HOLD','productionDeployment':'HOLD',
                'cyclesRequested':a.cycles,'failures':['RUN_FAILED'], 'error':repr(exc)}
    (out/'retention.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('PHASE32',a.app,report['status'],'PRODUCTION HOLD',flush=True)
    if report.get('failures'):print(report['failures'],report.get('error',''),file=sys.stderr)
    return 0 if report['status']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())

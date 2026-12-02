#!/usr/bin/env python3
"""Independently recheck Phase33 source, HTTP, NMT, jstat and outage evidence.

A successful smoke test is never eligible for enterprise qualification.
Missing reports or failed upstream jobs always produce a HOLD report.
"""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
APPS=('tomcat9','tomcat10')
MODES=('baseline','loaded-only','asm-traced')
PROFILES={'smoke':{'levels':[20],'rounds':1,'secondsPerLevel':15,'minOutage':2},
          'qualification':{'levels':[50,200],'rounds':2,'secondsPerLevel':60,'minOutage':1800},
          'extended':{'levels':[50,200,500],'rounds':2,'secondsPerLevel':120,'minOutage':3600}}

def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


def read(path):
    try:
        obj=json.loads(Path(path).read_text(encoding='utf-8'))
        return obj if isinstance(obj,dict) else None
    except (OSError,ValueError):return None


def raw_json(base,relative,expected_sha):
    candidate=(base/relative).resolve()
    if not candidate.is_relative_to(base.resolve()) or not candidate.is_file():
        raise ValueError('RAW_FILE_MISSING_OR_UNSAFE')
    data=candidate.read_bytes()
    if hashlib.sha256(data).hexdigest()!=expected_sha:
        raise ValueError('RAW_SHA256_MISMATCH')
    return data


def isnum(x):return type(x) in (int,float) and math.isfinite(x)


def verify_source(source,sha):
    f=[]
    if not isinstance(source,dict) or source.get('phase')!=32 or \
       source.get('stagingReview')!='ELIGIBLE_FOR_HUMAN_REVIEW' or \
       source.get('productionDeployment')!='HOLD' or source.get('agentSha256')!=sha or source.get('failures'):
        return ['PHASE32_REVIEW_INVALID_OR_SHA_MISMATCH']
    apps=source.get('apps') or {}
    for app in APPS:
        x=apps.get(app) or {}
        if x.get('status')!='PASS' or x.get('cyclesVerified',0)<30 or \
           x.get('totalHttpErrors')!=0 or x.get('totalHttpRequests',0)<18000:
            f.append('PHASE32_60MIN_SOURCE_MISSING_'+app.upper())
    return f


def verify_performance(app,report,folder,sha,profile,expected_interval=1):
    errors=[];rows={};observed=[]
    expected=PROFILES[profile]
    if not isinstance(report,dict) or report.get('phase')!=33 or report.get('app')!=app or \
       report.get('status')!='PASS' or report.get('agentSha256')!=sha or \
       report.get('profile')!=profile or report.get('failures'):
        return {'status':'HOLD','failures':['PERFORMANCE_REPORT_INVALID']}
    if report.get('sbomIntervalSeconds', 1) != expected_interval:
        return {'status':'HOLD','failures':['SBOM_INTERVAL_CONFIG_MISMATCH']}
    runs=report.get('runs',[])
    if not isinstance(runs,list) or len(runs)!=expected['rounds']*len(MODES):
        return {'status':'HOLD','failures':['INCOMPLETE_PAIRED_RUNS']}
    p32=load('p32_evidence','phase32-evidence.py')
    p30=load('p30_evidence','phase30-tomcat-retention.py')
    for run in runs:
        rnd,mode=run.get('round'),run.get('mode')
        if type(rnd) is not int or rnd<1 or rnd>expected['rounds'] or mode not in MODES:
            errors.append('INVALID_RUN_ID_OR_MODE');continue
        if mode == 'baseline' and run.get('sbomIntervalSeconds') not in (None,):
            errors.append('BASELINE_SHOULD_HAVE_NO_AGENT')
        if mode != 'baseline' and run.get('sbomIntervalSeconds',1) != expected_interval:
            errors.append('SBOM_INTERVAL_RUN_MISMATCH_'+mode)
        key=(rnd,mode)
        if key in rows:errors.append('DUPLICATE_RUN');continue
        foldername='run-%02d-%s'%(rnd,mode)
        runpath=folder/foldername
        windows=run.get('windows')
        if run.get('status')!='PASS' or not isinstance(windows,list) or len(windows)!=len(expected['levels']):
            errors.append('INVALID_WINDOWS_'+foldername);continue
        if mode=='asm-traced' and (not isnum(run.get('methodEntries')) or run['methodEntries']<=0 or \
                                    run.get('dependencySha256')!=report.get('dependencySha256')):
            errors.append('ASM_PROVENANCE_MISSING_'+foldername)
        if mode=='loaded-only' and run.get('methodEntries')!=0:
            errors.append('LOADING_MODE_HAS_EXECUTION_EVIDENCE')
        if mode!='baseline':
            sbom=runpath/'sbom.json'
            if not sbom.is_file() or hashlib.sha256(sbom.read_bytes()).hexdigest()!=run.get('sbomSha256'):
                errors.append('SBOM_RAW_INVALID_'+foldername)
        levelmap={}
        for window in windows:
            level=window.get('offeredRps');raw=window.get('rawSha256',{})
            if level not in expected['levels'] or level in levelmap:
                errors.append('INVALID_LEVEL_'+foldername);continue
            try:
                raw_http=raw_json(runpath,'http-%d.json'%level,raw['http'])
                http=json.loads(raw_http)
                if http!=window.get('http'):
                    raise ValueError('HTTP_RAW_REPORT_MISMATCH')
                for moment in ('before','after'):
                    stamp='r%d-%s-%d-%s'%(rnd,mode,level,moment)
                    jstat=raw_json(runpath,'jstat-%s.txt'%stamp,raw[moment]['jstat'])
                    nmt=raw_json(runpath,'nmt-%s.txt'%stamp,raw[moment]['nmt'])
                    gc_raw=p32.parse_jstat_gc(jstat.decode('utf-8'))
                    if gc_raw is None:
                        raise ValueError('JSTAT_UNPARSABLE')
                    resource=window.get('resources') or {}
                    if moment=='after' and gc_raw['heapUsedKiB']!=resource.get('heapUsedKiBEnd'):
                        raise ValueError('HEAP_RAW_REPORT_MISMATCH')
                    nmt_kib,source=p30.metaspace_metric(nmt.decode('utf-8'))
                    resource=window.get('resources') or {}
                    if nmt_kib!=resource.get('metaspaceKiB'+('Start' if moment=='before' else 'End')) or (moment=='after' and source!=resource.get('nmtSource')):
                        raise ValueError('NMT_RAW_REPORT_MISMATCH')
            except (OSError,ValueError,TypeError,KeyError,UnicodeError) as exc:
                errors.append('RAW_EVIDENCE_INVALID_%s_%s_%s'%(foldername,level,type(exc).__name__))
                continue
            if http.get('offeredRps')!=level or http.get('errors')!=0 or \
               not isnum(http.get('generatorCompletionRatio')) or http['generatorCompletionRatio']<.95 or \
               not isnum(http.get('p95Ms')) or not isnum(http.get('p99Ms')) or \
               not isnum(http.get('successTps')) or http['successTps']<=0 or \
               http.get('success',0)<=0 or http.get('scheduledRequests')!=level*expected['secondsPerLevel'] or \
               http['successTps']<.9*level:
                errors.append('HTTP_SLO_OR_LOAD_NOT_MET_'+foldername)
            metrics=window.get('resources',{})
            for item in ('cpuSeconds','rssKiBStart','rssKiBEnd','heapUsedKiBEnd',
                         'metaspaceKiBEnd','gcTimeSecondsDelta'):
                if not isnum(metrics.get(item)) or metrics[item]<0:
                    errors.append('MISSING_RESOURCE_'+item+'_'+foldername)
            levelmap[level]=window
        rows[key]=levelmap
    for rnd in range(1,expected['rounds']+1):
        for mode in MODES:
            if (rnd,mode) not in rows or set(rows[rnd,mode])!=set(expected['levels']):
                errors.append('MISSING_PAIRED_LEVELS_%d_%s'%(rnd,mode))
    if not errors:
        for rnd in range(1,expected['rounds']+1):
            for level in expected['levels']:
                b=rows[rnd,'baseline'][level];tr=rows[rnd,'asm-traced'][level]
                loaded_window=rows[rnd,'loaded-only'][level]
                base_http=b['http'];asm=tr['http']
                base_tps=base_http['successTps']; asm_tps=asm['successTps']
                drop=(base_tps-asm_tps)/base_tps
                p95excess=asm['p95Ms']-base_http['p95Ms']
                cpu_b=b['resources']['cpuSeconds']/base_http['success']
                cpu_a=tr['resources']['cpuSeconds']/asm['success']
                rss=tr['resources']['rssKiBEnd']-b['resources']['rssKiBEnd']
                observed.append({'round':rnd,'offeredRps':level,'baselineTps':base_tps,'asmTps':asm_tps,
                                 'tpsDropRatio':round(drop,4),'baselineP95Ms':base_http['p95Ms'],
                                 'asmP95Ms':asm['p95Ms'],'p95ExtraMs':round(p95excess,3),
                                 'cpuSecondsPerRequestBaseline':round(cpu_b,7),
                                 'cpuSecondsPerRequestAsm':round(cpu_a,7),
                                 'rssKiBExtraAsm':rss,'loadedOnlyTps':loaded_window['http']['successTps']})
                if drop>.15:errors.append('TPS_DROP_OVER_15PCT_R%d_L%d'%(rnd,level))
                if p95excess>max(5.0,.25*base_http['p95Ms']):
                    errors.append('P95_REGRESSION_R%d_L%d'%(rnd,level))
                if cpu_b>=1e-6 and cpu_a>2*cpu_b:
                    errors.append('CPU_PER_REQUEST_GT_2X_R%d_L%d'%(rnd,level))
                if rss>65536:errors.append('RSS_EXTRA_OVER_64MIB_R%d_L%d'%(rnd,level))
    return {'status':'PASS' if not errors else 'HOLD','failures':errors,'comparisons':observed,
            'totalRuns':len(runs),'criteria':{'tpsDropMax':0.15,'p95ExtraMax':'max(5 ms, 25% of baseline)',
                'cpuPerRequestRatioMax':2.0,'rssOverBaselineKiBMax':65536,'httpErrorsMax':0,
                'loadGeneratorCompletionMin':0.95}}


def verify_reliability(folder,sha,profile):
    info=read(folder/'reliability.json');original=folder/'phase29-outage.json';log=folder/'test.log'
    if not info or info.get('phase')!=33 or info.get('status')!='PASS' or info.get('agentSha256')!=sha:
        return ['RELIABILITY_REPORT_INVALID']
    if not original.is_file() or hashlib.sha256(original.read_bytes()).hexdigest()!=info.get('upstreamReportSha256'):
        return ['RELIABILITY_RAW_REPORT_HASH_MISMATCH']
    if not log.is_file() or hashlib.sha256(log.read_bytes()).hexdigest()!=info.get('testLogSha256'):
        return ['RELIABILITY_TEST_LOG_HASH_MISMATCH']
    upstream=read(original)
    p33=load('p33_outage','phase33-collector-outage.py')
    minimum=PROFILES[profile]['minOutage']
    return p33.audit_outage(upstream or {},info.get('elapsedSeconds'),sha,minimum)


def evaluate(source,preflight,performance,dirs,reliability_dir,sha,profile,upstream,sbom_interval_seconds=1):
    failures=[];apps={}
    if not isinstance(preflight,dict) or preflight.get('phase')!=33 or preflight.get('status')!='PASS' or \
       preflight.get('failures') or len(preflight.get('checks',[]))!=2 or \
       any(item.get('failures') for item in preflight['checks']):
        failures.append('SOURCE_PREFLIGHT_INVALID')
    failures+=verify_source(source,sha)
    if upstream!='success':failures.append('UPSTREAM_JOB_FAILED_OR_SKIPPED')
    for app in APPS:
        try:
            result=verify_performance(app,performance.get(app),dirs[app],sha,profile,sbom_interval_seconds)
        except Exception as exc:
            result={'status':'HOLD','failures':['REVIEW_EXCEPTION_'+type(exc).__name__]}
        apps[app]=result
        if result['status']!='PASS':failures.append('PERFORMANCE_'+app.upper()+'_NOT_PASSED')
    try:
        outage=verify_reliability(reliability_dir,sha,profile)
    except Exception as exc:
        outage=['RELIABILITY_REVIEW_EXCEPTION_'+type(exc).__name__]
    if outage:failures+=outage
    if profile=='smoke':failures.append('SMOKE_ONLY_NOT_QUALIFICATION')
    return {'phase':33,'profile':profile,'agentSha256':sha,
            'sbomIntervalSeconds':sbom_interval_seconds,
            'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW' if not failures else 'HOLD',
            'productionDeployment':'HOLD','failures':failures,'apps':apps,
            'outageValidation': 'PASS' if not outage else 'HOLD',
            'limitations':['Synthetic fixed-arrival localhost workload; not production load profile',
                           'Reference Collector outage; not production HA or network partition',
                           'CI runner hardware is shared; repeat on dedicated, monitored staging servers',
                           'JEUS/WebLogic/AIX and site-specific rollout remain untested']}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--phase32-review',type=Path,required=True)
    ap.add_argument('--preflight',type=Path,required=True)
    ap.add_argument('--input-root',type=Path,required=True)
    ap.add_argument('--expected-sha',required=True)
    ap.add_argument('--profile',choices=PROFILES,required=True)
    ap.add_argument('--sbom-interval-seconds',type=int,choices=(1,30),default=1)
    ap.add_argument('--upstream-result',required=True)
    ap.add_argument('--out',type=Path,required=True)
    a=ap.parse_args()
    dirs={app:a.input_root/('phase33-%s-performance'%app) for app in APPS}
    reports={app:read(dirs[app]/'performance.json') for app in APPS}
    reliability=a.input_root/'phase33-collector-reliability'
    try:
        result=evaluate(read(a.phase32_review),read(a.preflight),reports,dirs,reliability,
                        a.expected_sha,a.profile,a.upstream_result,a.sbom_interval_seconds)
    except Exception as exc:
        result={'phase':33,'stagingReview':'HOLD','productionDeployment':'HOLD',
                'failures':['REVIEW_EXCEPTION_'+type(exc).__name__]}
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('PHASE33 REVIEW',result['stagingReview'],result['failures'],'PRODUCTION HOLD',flush=True)
    return 0 if result['stagingReview']=='ELIGIBLE_FOR_HUMAN_REVIEW' else 1

if __name__=='__main__':raise SystemExit(main())

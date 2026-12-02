#!/usr/bin/env python3
"""Independently audit Phase34 controlled-heap JVM evidence (never auto-approve).

A successful diagnostic means raw evidence was valid, NOT that memory SLOs passed.
All original Phase33 CPU/TPS/P95/RSS criteria remain unchanged.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
APPS = ('tomcat9', 'tomcat10')
MODES = ('baseline', 'loaded-only', 'asm-traced')
SLO_PREFIXES = ('TPS_DROP_OVER_15PCT', 'P95_REGRESSION',
                'CPU_PER_REQUEST_GT_2X', 'RSS_EXTRA_OVER_64MIB')
JVM_HEAP_COMMITTED_KIB = 262144


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_json(p):
    try:
        return json.loads(Path(p).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def nmt_heap_committed(text):
    m = re.search(r'^-\s+Java Heap\s+\(reserved=\d+KB,\s*committed=(\d+)KB\)', text, re.M)
    return int(m.group(1)) if m else None


def verify_flags(text):
    return load('phase34_runner', 'phase33-was-performance.py').verify_fixed_heap_flags(text)


def audit_one(app, folder, sha):
    gate = load('phase34_gate', 'phase33-review-gate.py')
    report = read_json(folder/'performance.json')
    errors = []
    if not isinstance(report, dict) or report.get('phase')!=33 or report.get('app')!=app or \
            not report.get('phase34DiagnosticOnly') or report.get('phase34FixedHeapProfile') != 'fixed-256m-g1' or \
            report.get('jvmHeapProfile') != 'fixed-256m-g1' or \
            (report.get('options') or {}).get('jvmHeapProfile') != 'fixed-256m-g1':
        return {'measurementAudit':'HOLD', 'failures':['INVALID_PHASE34_EXPERIMENT_REPORT'], 'performanceVerdict':'HOLD'}
    verdict = gate.verify_performance(app, report, folder, sha, 'qualification', 30)
    performance_failures = [s for s in verdict['failures'] if s.startswith(SLO_PREFIXES)]
    errors.extend(s for s in verdict['failures'] if s not in performance_failures)
    by_key = {}
    for run in report.get('runs', []):
        if not isinstance(run, dict):
            errors.append('INVALID_RUN_RECORD'); continue
        rnd, mode = run.get('round'), run.get('mode')
        if type(rnd) is not int or not 1<=rnd<=2 or mode not in MODES:
            errors.append('INVALID_ROUND_MODE'); continue
        key=(rnd, mode)
        if key in by_key:
            errors.append('DUPLICATE_ROUND_MODE'); continue
        by_key[key]=run
        if run.get('jvmHeapProfile')!='fixed-256m-g1':
            errors.append('MIXED_HEAP_PROFILE_%s_%s' %(rnd,mode))
        flag_file = folder/('run-%02d-%s'%(rnd,mode))/'jvm-flags.txt'
        if not flag_file.is_file():
            errors.append('JVM_FLAG_PROOF_MISSING_%s_%s'%(rnd,mode)); continue
        contents=flag_file.read_bytes()
        if hashlib.sha256(contents).hexdigest()!=run.get('jvmFlagsSha256'):
            errors.append('JVM_FLAG_PROOF_SHA_MISMATCH_%s_%s'%(rnd,mode)); continue
        try:
            verify_flags(contents.decode('utf-8'))
        except (UnicodeError, RuntimeError):
            errors.append('EFFECTIVE_HEAP_FLAGS_INVALID_%s_%s'%(rnd,mode))
    if len(by_key)!=6:
        errors.append('INCOMPLETE_ROUNDS_OR_MODES')
    comparisons = []
    for rnd in (1, 2):
        for rps in (50, 200):
            metrics={}
            for mode in MODES:
                record=by_key.get((rnd,mode))
                if not record:
                    continue
                windows = [x for x in record.get('windows',[]) if x.get('offeredRps')==rps]
                if len(windows)!=1:
                    errors.append('MISSING_WINDOW_%d_%s_%d'%(rnd,mode,rps));continue
                w=windows[0]
                nmt_file=folder/('run-%02d-%s'%(rnd,mode))/('nmt-r%d-%s-%d-after.txt'%(rnd,mode,rps))
                if not nmt_file.is_file():
                    errors.append('NMT_FILE_MISSING_%d_%s_%d'%(rnd,mode,rps));continue
                nmt_committed=nmt_heap_committed(nmt_file.read_text(encoding='utf-8'))
                if nmt_committed!=JVM_HEAP_COMMITTED_KIB:
                    errors.append('HEAP_COMMIT_NOT_FIXED_%d_%s_%d'%(rnd,mode,rps))
                resource=w.get('resources') or {}
                metrics[mode]={'rssKiB':resource.get('rssKiBEnd'),
                               'heapUsedKiB':resource.get('heapUsedKiBEnd'),
                               'heapCommittedKiB':nmt_committed,
                               'cpuSeconds':resource.get('cpuSeconds'),
                               'requests':(w.get('http') or {}).get('success')}
            if set(metrics)==set(MODES):
                b,l,a=(metrics[m] for m in MODES)
                comparisons.append({'round':rnd,'rps':rps,'modes':metrics,
                                    'asmMinusBaselineRssKiB':a['rssKiB']-b['rssKiB'],
                                    'loadedMinusBaselineRssKiB':l['rssKiB']-b['rssKiB'],
                                    'asmMinusLoadedRssKiB':a['rssKiB']-l['rssKiB'],
                                    'asmMinusBaselineHeapUsedKiB':a['heapUsedKiB']-b['heapUsedKiB'],
                                    'asmMinusBaselineHeapCommittedKiB':a['heapCommittedKiB']-b['heapCommittedKiB']})
    return {'measurementAudit':'COMPLETE' if not errors else 'HOLD',
            'failures':sorted(set(errors)),
            'performanceVerdict':'PASS' if not performance_failures and not errors else 'HOLD',
            'performanceFailures':performance_failures,
            'phase33IndependentAudit':verdict,
            'comparisons':comparisons}


def evaluate(root, expected_sha, phase32_report, upstream_state='success'):
    gate=load('phase34_gate', 'phase33-review-gate.py')
    source_errors=gate.verify_source(phase32_report, expected_sha)
    apps={}
    failures=list(source_errors)
    if upstream_state!='success':
        failures.append('UPSTREAM_JOB_FAILED_OR_SKIPPED')
    for app in APPS:
        folder=root/('phase34-%s-fixed-heap'%app)
        try:
            entry=audit_one(app,folder,expected_sha)
        except (OSError,ValueError,TypeError,KeyError,RuntimeError) as exc:
            entry={'measurementAudit':'HOLD','failures':['AUDIT_EXCEPTION_'+type(exc).__name__],
                   'performanceVerdict':'HOLD'}
        apps[app]=entry
        if entry['measurementAudit']!='COMPLETE':
            failures.append('%s_EVIDENCE_INVALID'%app.upper())
    return {'phase':34, 'experiment':'controlled-256MiB-G1','agentSha256':expected_sha,
            'diagnosticStatus':'COMPLETE' if not failures else 'HOLD',
            'stagingReview':'HOLD', 'productionDeployment':'HOLD',
            'qualificationVerdict':'PASS' if not failures and all(x['performanceVerdict']=='PASS' for x in apps.values()) else 'HOLD',
            'failures':failures,'apps':apps,
            'limitations':['Fixed 256 MiB heap is an experiment, not a deployment recommendation',
                           'NMT committed is not resident memory (RSS)',
                           'Shared GitHub-hosted runners are noisy; repeat on dedicated hardware',
                           'Passing diagnostic does not approve production deployment']}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--incoming-root',type=Path,required=True)
    ap.add_argument('--phase32-review',type=Path,required=True)
    ap.add_argument('--expected-sha',required=True)
    ap.add_argument('--upstream-state',choices=('success','failed'),default='failed')
    ap.add_argument('--out',type=Path,default=ROOT/'results/phase34/review.json')
    args=ap.parse_args()
    result=evaluate(args.incoming_root,args.expected_sha,read_json(args.phase32_review),args.upstream_state)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('PHASE34 DIAGNOSTIC',result['diagnosticStatus'],
          'QUALIFICATION',result['qualificationVerdict'], 'PRODUCTION HOLD',result['failures'], flush=True)
    return 0 if result['diagnosticStatus']=='COMPLETE' else 1


if __name__=='__main__':
    raise SystemExit(main())

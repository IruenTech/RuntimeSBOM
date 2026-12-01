#!/usr/bin/env python3
"""Phase31: independently re-read Phase30 *raw* NMT/histogram evidence.

Fail-closed, evidence-only staging check. It neither executes Tomcat nor approves
production. Phase30 and Phase29 must already have eligible HUMAN REVIEW records.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SHA=re.compile(r'^[0-9a-f]{64}$')
APPS=('tomcat9','tomcat10')


def _phase30():
    spec=importlib.util.spec_from_file_location('phase30_retention',ROOT/'scripts/phase30-tomcat-retention.py')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_json(path):
    try:
        value=json.loads(Path(path).read_text(encoding='utf-8'))
        return value if isinstance(value,dict) else None
    except (OSError,ValueError):
        return None


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def is_nonnegative_integer(x):
    return type(x) is int and x>=0


def rate_slope(values):
    """Simple linear trend KiB/redeploy, for diagnosis (not a leak proof)."""
    if len(values)<2:return None
    n=len(values)
    mean_x=(n-1)/2
    mean_y=sum(values)/n
    denominator=sum((i-mean_x)**2 for i in range(n))
    return sum((i-mean_x)*(y-mean_y) for i,y in enumerate(values))/denominator


def audit_app(app,report,folder,expected_sha,min_cycles,max_growth_kib,max_peak_kib,parser):
    problems=[]
    proofs=[]
    result={'app':app,'status':'HOLD','failures':problems,'cyclesVerified':0,'samples':proofs,
            'metaspaceGrowthKiBFromSecondCycle':None,'metaspacePeakGrowthKiBFromSecondCycle':None,
            'metaspaceTrendKiBPerCycle':None}
    if not isinstance(report,dict):
        problems.append('MISSING_RETENTION_REPORT');return result
    if report.get('phase')!=30 or report.get('app')!=app:
        problems.append('INVALID_REPORT_IDENTITY')
    if report.get('status')!='PASS' or report.get('failures') or report.get('productionDeployment')!='HOLD':
        problems.append('PHASE30_APP_NOT_PASSED')
    if report.get('agentSha256')!=expected_sha:
        problems.append('AGENT_SHA_MISMATCH')
    cycles=report.get('cyclesRequested')
    completed=report.get('cyclesCompleted')
    samples=report.get('snapshots')
    if (not is_nonnegative_integer(cycles) or cycles<min_cycles
        or completed!=cycles or not isinstance(samples,list) or len(samples)!=cycles):
        problems.append('INCOMPLETE_CYCLES');return result
    registered=report.get('stagingGrowthThresholdKiB')
    if not is_nonnegative_integer(registered) or max_growth_kib>registered:
        problems.append('RELAXED_OR_MISSING_PHASE30_THRESHOLD')
    all_loaders=set()
    values=[]
    sources=[]
    for i,s in enumerate(samples,1):
        if not isinstance(s,dict):
            problems.append(f'INVALID_SAMPLE_{i:02d}');continue
        if s.get('cycle')!=i:
            problems.append(f'SAMPLE_SEQUENCE_MISMATCH_{i:02d}')
        ids=s.get('newLoaderIds')
        if not isinstance(ids,list) or not ids or not all(isinstance(x,str) and x.strip() for x in ids):
            problems.append(f'MISSING_NEW_CLASSLOADER_{i:02d}')
        else:
            if len(ids)!=len(set(ids)) or all_loaders.intersection(ids):
                problems.append(f'REUSED_CLASSLOADER_ID_{i:02d}')
            all_loaders.update(ids)
        if not is_nonnegative_integer(s.get('methodEntriesForNewLoader')) or s['methodEntriesForNewLoader']<1:
            problems.append(f'MISSING_EXECUTION_EVIDENCE_{i:02d}')
        if s.get('gcCommandSucceeded') is not True:
            problems.append(f'MISSING_GC_COMMAND_{i:02d}')
        nmt_path=folder/f'nmt-{i:02d}.txt'
        hist_path=folder/f'histogram-{i:02d}.txt'
        if not nmt_path.is_file() or not hist_path.is_file():
            problems.append(f'RAW_EVIDENCE_MISSING_{i:02d}');continue
        try:
            nmt=nmt_path.read_bytes()
            hist=hist_path.read_bytes()
            if len(nmt)>5_000_000 or len(hist)>10_000_000:
                raise ValueError('oversized evidence')
            raw_nmt=nmt.decode('utf-8')
            raw_hist=hist.decode('utf-8')
        except (OSError,UnicodeError,ValueError):
            problems.append(f'RAW_EVIDENCE_UNREADABLE_{i:02d}');continue
        committed,source=parser.metaspace_metric(raw_nmt)
        reachable=parser.count_webapp_loaders(raw_hist)
        if committed is None or source not in ('NMT_CLASS_METADATA','NMT_METASPACE_CATEGORY'):
            problems.append(f'NMT_NOT_MEASURABLE_{i:02d}')
        if s.get('metaspaceCommittedKiB')!=committed or s.get('metaspaceMetricSource')!=source:
            problems.append(f'NMT_RAW_REPORT_MISMATCH_{i:02d}')
        if s.get('reachableWebappClassLoaderInstances')!=reachable or reachable!=1:
            problems.append(f'LIVE_LOADER_MISMATCH_{i:02d}')
        if committed is not None:
            values.append(committed)
            sources.append(source)
        proofs.append({'cycle':i,'nmtSha256':digest(nmt),'histogramSha256':digest(hist),
                       'rawMetaspaceKiB':committed,'rawMetricSource':source,
                       'rawReachableWebappClassLoaderInstances':reachable})
    result['cyclesVerified']=len(proofs)
    if len(proofs)!=cycles or len(values)!=cycles:
        problems.append('INCOMPLETE_RAW_EVIDENCE')
    if len(set(sources))>1:
        problems.append('NMT_METRIC_SOURCE_CHANGED')
    if len(values)==cycles and cycles>=3:
        growth=values[-1]-values[1]
        peak=max(values[1:])-values[1]
        result['metaspaceGrowthKiBFromSecondCycle']=growth
        result['metaspacePeakGrowthKiBFromSecondCycle']=peak
        result['metaspaceTrendKiBPerCycle']=round(rate_slope(values[1:]),3)
        if report.get('metaspaceGrowthKiBFromSecondCycle')!=growth:
            problems.append('PHASE30_GROWTH_MISMATCH')
        if growth>max_growth_kib:
            problems.append('METASPACE_END_GROWTH_OVER_LIMIT')
        if peak>max_peak_kib:
            problems.append('METASPACE_PEAK_GROWTH_OVER_LIMIT')
    result['status']='PASS' if not problems else 'HOLD'
    return result


def audit(phase29,phase30,app_reports,folders,min_cycles=6,max_growth_kib=16384,max_peak_kib=16384):
    failures=[]
    digest_val=phase29.get('agentSha256') if isinstance(phase29,dict) else None
    if not isinstance(digest_val,str) or not SHA.fullmatch(digest_val):
        failures.append('PHASE29_AGENT_SHA_INVALID')
    if (not isinstance(phase29,dict) or phase29.get('stage')!=29
        or phase29.get('stagingReview')!='ELIGIBLE_FOR_HUMAN_REVIEW'
        or phase29.get('productionDeployment')!='HOLD' or phase29.get('failures')):
        failures.append('PHASE29_REVIEW_UNVERIFIED')
    if (not isinstance(phase30,dict) or phase30.get('phase')!=30
        or phase30.get('stagingReview')!='ELIGIBLE_FOR_HUMAN_REVIEW'
        or phase30.get('productionDeployment')!='HOLD' or phase30.get('failures')
        or phase30.get('agentSha256')!=digest_val):
        failures.append('PHASE30_REVIEW_UNVERIFIED_OR_SHA_MISMATCH')
    parser=_phase30()
    apps={}
    for app in APPS:
        result=audit_app(app,app_reports.get(app),Path(folders[app]),digest_val,min_cycles,
                         max_growth_kib,max_peak_kib,parser)
        apps[app]=result
        if result['failures']:
            failures.append('INVALID_'+app.upper())
    return {'phase':31,'stagingReview':'HOLD' if failures else 'ELIGIBLE_FOR_HUMAN_REVIEW',
            'productionDeployment':'HOLD','agentSha256':digest_val,
            'failures':failures,'apps':apps,
            'thresholds':{'minRedeployCycles':min_cycles,'maxEndGrowthKiB':max_growth_kib,
                          'maxPeakGrowthKiB':max_peak_kib},
            'limitations':['Raw-data reconciliation is not a cryptographic provenance attestation',
                           'A single live histogram snapshot cannot prove the absence of retained objects over time',
                           'GC.run success is based on Phase30 report; raw GC output was not preserved',
                           'Operational performance and JEUS/WebLogic/AIX remain unverified']}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--phase29-review',type=Path,required=True)
    ap.add_argument('--phase30-review',type=Path,required=True)
    ap.add_argument('--tomcat9-dir',type=Path,required=True)
    ap.add_argument('--tomcat10-dir',type=Path,required=True)
    ap.add_argument('--min-cycles',type=int,default=6)
    ap.add_argument('--max-growth-kib',type=int,default=16384)
    ap.add_argument('--max-peak-kib',type=int,default=16384)
    ap.add_argument('--out',type=Path,default=ROOT/'results/phase31/retention-audit.json')
    args=ap.parse_args()
    if args.min_cycles<6 or args.max_growth_kib<0 or args.max_peak_kib<0:
        ap.error('min cycles must be >=6, memory thresholds must be nonnegative')
    folders={'tomcat9':args.tomcat9_dir,'tomcat10':args.tomcat10_dir}
    reports={app:read_json(folder/'retention.json') for app,folder in folders.items()}
    try:
        result=audit(read_json(args.phase29_review),read_json(args.phase30_review),reports,
                     folders,args.min_cycles,args.max_growth_kib,args.max_peak_kib)
    except Exception as exc:
        result={'phase':31,'stagingReview':'HOLD','productionDeployment':'HOLD',
                'failures':['AUDIT_RUNTIME_FAILURE'],'error':f'{type(exc).__name__}: {exc}'}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('PHASE31 RETENTION AUDIT:',result['stagingReview'],'PRODUCTION HOLD',flush=True)
    for app,item in result.get('apps',{}).items():
        print(app,'status=',item['status'],'cycles=',item['cyclesVerified'],
              'end_growth_kib=',item['metaspaceGrowthKiBFromSecondCycle'],
              'peak_growth_kib=',item['metaspacePeakGrowthKiBFromSecondCycle'],
              'errors=',item['failures'],flush=True)
    if result['failures']:
        print('BLOCKERS:',result['failures'],file=sys.stderr)
        return 1
    return 0

if __name__=='__main__':sys.exit(main())

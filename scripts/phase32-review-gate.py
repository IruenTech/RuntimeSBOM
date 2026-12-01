#!/usr/bin/env python3
"""Phase32 evidence-only, fail-closed final review. No production deploy action."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def load_evidence():
    spec=importlib.util.spec_from_file_location('p32_evidence',ROOT/'scripts/phase32-evidence.py')
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj)
    return obj

def read(path):
    try:
        value=json.loads(Path(path).read_text(encoding='utf-8'))
        return value if isinstance(value,dict) else None
    except (OSError,ValueError):return None

def review(source,apps,folders,expected,min_cycles,min_seconds):
    fails=[];results={}
    if not isinstance(source,dict) or source.get('phase')!=31 or \
       source.get('stagingReview')!='ELIGIBLE_FOR_HUMAN_REVIEW' or \
       source.get('productionDeployment')!='HOLD' or source.get('failures') or \
       source.get('agentSha256')!=expected or \
       not isinstance(source.get('apps'),dict) or \
       any(source['apps'].get(x,{}).get('status')!='PASS' for x in ('tomcat9','tomcat10')):
        fails.append('PHASE31_SOURCE_NOT_ELIGIBLE_OR_SHA_MISMATCH')
    ev=load_evidence()
    for app in ('tomcat9','tomcat10'):
        if not isinstance(apps.get(app),dict):
            fails.append('MISSING_PHASE32_%s'%app.upper());continue
        result=ev.review_app(apps[app],folders[app],expected,min_cycles,min_seconds,
                             max_growth_kib=16384,max_peak_growth_kib=16384,
                             max_rss_growth_kib=262144,max_http_error_ratio=0.0)
        results[app]=result
        if result['status']!='PASS':fails.append('PHASE32_%s_NOT_PASSED'%app.upper())
    return {'phase':32,'stagingReview':'ELIGIBLE_FOR_HUMAN_REVIEW' if not fails else 'HOLD',
            'productionDeployment':'HOLD','agentSha256':expected,'failures':fails,
            'apps':results,'criteria':{'minimumCycles':min_cycles,'minimumTrafficSeconds':min_seconds,
            'metaspaceGrowthFromCycle2KiB':16384,'metaspacePeakGrowthFromCycle2KiB':16384,
            'rssGrowthFromCycle2KiB':262144,'maxHttpErrorRatio':0.0},
            'limitations':['WeakReference queue observation detects collections, not a guarantee of zero future leaks',
                           'Short or synthetic traffic does not constitute production stress qualification',
                           'JEUS, WebLogic, AIX and production deploy remain unverified']}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--phase31-review',type=Path,required=True)
    ap.add_argument('--input-root',type=Path,required=True)
    ap.add_argument('--expected-sha',required=True)
    ap.add_argument('--min-cycles',type=int,default=30)
    ap.add_argument('--min-seconds',type=int,default=3600)
    ap.add_argument('--out',type=Path,required=True)
    ap.add_argument('--upstream-result',default='unknown',help='needs.tomcat-sustained.result; must equal success')
    a=ap.parse_args()
    reports={};dirs={}
    for app in ('tomcat9','tomcat10'):
        dirs[app]=a.input_root/('phase32-%s-stability'%app)
        reports[app]=read(dirs[app]/'retention.json')
    try:
        data=review(read(a.phase31_review),reports,dirs,a.expected_sha,a.min_cycles,a.min_seconds)
    except Exception as exc:
        data={'phase':32,'stagingReview':'HOLD','productionDeployment':'HOLD',
              'agentSha256':a.expected_sha,'failures':['REVIEW_EXCEPTION'],
              'exceptionType':type(exc).__name__}
    if a.upstream_result!='success':
        data.setdefault('failures',[]).append('UPSTREAM_WAS_JOB_NOT_SUCCESSFUL')
        data['stagingReview']='HOLD'
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('PHASE32 REVIEW',data['stagingReview'],'PRODUCTION HOLD',flush=True)
    if data['failures']:
        print('PHASE32 FAILURES',data['failures'],flush=True)
        for app,info in data['apps'].items():
            if info.get('failures'):print(app,info['failures'][:25],flush=True)
    return 0 if data['stagingReview']=='ELIGIBLE_FOR_HUMAN_REVIEW' else 1

if __name__=='__main__':raise SystemExit(main())

#!/usr/bin/env python3
"""Check GitHub Actions sources before downloading; fail closed."""
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

REPO=os.environ.get('GITHUB_REPOSITORY','')
TOKEN=os.environ.get('GITHUB_TOKEN','')
EXPECT=[('phase26','PHASE26_RUN_ID','Phase26 official ASM exact-binary WAS diagnostics',
         'phase26-official-exact-binary'),
        ('phase31','PHASE31_RUN_ID','Phase31 exact-agent retention evidence and NMT trend audit',
         'phase31-retention-evidence-review')]

def fetch(path):
    req=urllib.request.Request('https://api.github.com/repos/%s/%s'%(REPO,path),
          headers={'Accept':'application/vnd.github+json','Authorization':'Bearer '+TOKEN,
                   'X-GitHub-Api-Version':'2022-11-28'},method='GET')
    with urllib.request.urlopen(req,timeout=18) as reply:return json.load(reply)

def check(label,run_id,workflow_fragment,artifact):
    errors=[];evidence={'stage':label,'runId':int(run_id),'failures':errors}
    info=fetch('actions/runs/%s'%run_id)
    evidence['workflow']=info.get('name');evidence['conclusion']=info.get('conclusion')
    if info.get('conclusion')!='success':errors.append('RUN_NOT_SUCCESSFUL')
    if workflow_fragment not in info.get('name',''):errors.append('WRONG_WORKFLOW')
    if (info.get('head_repository') or {}).get('full_name')!=REPO:errors.append('DIFFERENT_REPOSITORY')
    artifacts=fetch('actions/runs/%s/artifacts?per_page=100'%run_id)
    relevant=[x for x in artifacts.get('artifacts',[]) if x.get('name')==artifact]
    if not relevant:errors.append('ARTIFACT_NOT_FOUND')
    elif not any(not x.get('expired',True) for x in relevant):errors.append('ARTIFACT_EXPIRED')
    evidence['availableArtifacts']=[x.get('name') for x in artifacts.get('artifacts',[])]
    return evidence

def main():
    out=Path('results/phase32/preflight.json');out.parent.mkdir(parents=True,exist_ok=True)
    results=[];failures=[]
    if not REPO or not TOKEN:
        failures.append('GITHUB_ENV_MISSING')
    else:
        for label,env,work,artifact in EXPECT:
            run=os.environ.get(env,'')
            if not re.fullmatch(r'[1-9][0-9]{5,19}',run):
                failures.append('INVALID_%s'%env);continue
            try:results.append(check(label,run,work,artifact))
            except Exception as exc:failures.append(label+'_FETCH_ERROR:'+type(exc).__name__)
    if any(x.get('failures') for x in results):failures.append('MISSING_OR_INVALID_SOURCE')
    data={'phase':32,'status':'PASS' if not failures else 'HOLD',
          'productionDeployment':'HOLD','checks':results,'failures':failures}
    out.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('PHASE32 PREFLIGHT',data['status'],failures,flush=True)
    return 0 if not failures else 1

if __name__=='__main__':raise SystemExit(main())

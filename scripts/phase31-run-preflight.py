#!/usr/bin/env python3
"""GitHub Actions Phase31 input validation, before artifact downloads.

Uses the repository's Actions API; never guesses or searches for a substitute run.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

REQUIRED={
 'phase29': {'phase29-staging-review-report'},
 'phase30': {'phase30-classloader-review','phase30-tomcat9-retention','phase30-tomcat10-retention'},
}
EXPECTED_WORKFLOW={'phase29':'Phase29 official rc16 WAS lifecycle and outage rehearsal (manual, never deploy)',
                   'phase30':'Phase30 exact ASM Tomcat classloader GC and Metaspace staging (manual, no deploy)'}


def validate(data,stage):
    errors=[]
    run=data.get('run',{})
    if run.get('name')!=EXPECTED_WORKFLOW[stage]:
        errors.append('WRONG_WORKFLOW_NAME')
    if run.get('status')!='completed' or run.get('conclusion')!='success':
        errors.append('SOURCE_RUN_NOT_SUCCESSFUL')
    artifacts=data.get('artifacts',[])
    names={a.get('name') for a in artifacts if not a.get('expired',True)}
    missing=sorted(REQUIRED[stage]-names)
    if missing:errors.append('MISSING_OR_EXPIRED_ARTIFACT:'+','.join(missing))
    return {'stage':stage,'runId':run.get('id'),'workflow':run.get('name'),
            'conclusion':run.get('conclusion'),'availableArtifacts':sorted(x for x in names if isinstance(x,str)),
            'missing':missing,'failures':errors}


def fetch(url,token):
    req=urllib.request.Request(url,headers={
        'Authorization':'Bearer '+token,
        'Accept':'application/vnd.github+json',
        'X-GitHub-Api-Version':'2022-11-28',
        'User-Agent':'RuntimeSBOM-Phase31-preflight'})
    with urllib.request.urlopen(req,timeout=25) as res:
        return json.load(res)


def check_stage(stage,run_id,repo,token):
    if not re.fullmatch(r'[1-9][0-9]{4,19}',run_id or ''):
        return {'stage':stage,'failures':['INVALID_RUN_ID'],'missing':[]}
    base=f'https://api.github.com/repos/{repo}/actions/runs/{run_id}'
    try:
        run=fetch(base,token)
        artifacts=fetch(base+'/artifacts?per_page=100',token)
        if artifacts.get('total_count',0)>len(artifacts.get('artifacts',[])):
            return {'stage':stage,'runId':run_id,'failures':['ARTIFACT_LIST_PAGINATION_REQUIRED'],'missing':[]}
        if run.get('repository',{}).get('full_name','').lower()!=repo.lower():
            return {'stage':stage,'runId':run_id,'failures':['WRONG_REPOSITORY'],'missing':[]}
        return validate({'run':run,'artifacts':artifacts.get('artifacts',[])},stage)
    except (urllib.error.URLError,TimeoutError,ValueError) as exc:
        return {'stage':stage,'runId':run_id,'failures':['GITHUB_API_UNAVAILABLE:'+type(exc).__name__], 'missing':[]}


def main():
    repo=os.environ.get('GITHUB_REPOSITORY','')
    token=os.environ.get('GITHUB_TOKEN','')
    a=os.environ.get('PHASE29_RUN_ID','')
    b=os.environ.get('PHASE30_RUN_ID','')
    results=[]
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo) or not token:
        results=[{'failures':['MISSING_GITHUB_REPOSITORY_OR_TOKEN']}]
    elif a==b:
        results=[{'failures':['PHASE29_AND_PHASE30_RUN_IDS_MUST_DIFFER']}]
    else:
        results=[check_stage('phase29',a,repo,token),check_stage('phase30',b,repo,token)]
    output={'phase':31,'preflight':'PASS' if all(not x['failures'] for x in results) else 'HOLD',
            'productionDeployment':'HOLD','checks':results}
    path=Path('results/phase31/preflight.json')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(output,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(output,indent=2))
    return 0 if output['preflight']=='PASS' else 1

if __name__=='__main__':sys.exit(main())

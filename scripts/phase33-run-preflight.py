#!/usr/bin/env python3
"""Fail closed when Phase26 and Phase32 source runs are absent or expired.

Read-only GitHub API. This file never triggers a deployment or edits a repository.
"""
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

EXPECT = (
    ('phase26', 'PHASE26_RUN_ID', 'Phase26 official ASM exact-binary WAS diagnostics', 'phase26-official-exact-binary'),
    ('phase32', 'PHASE32_RUN_ID', 'Phase32 exact-agent sustained Tomcat and weak-loader GC validation', 'phase32-stability-review'),
)


def fetch(repo, token, endpoint):
    req = urllib.request.Request(
        'https://api.github.com/repos/%s/%s' % (repo, endpoint),
        headers={'Accept': 'application/vnd.github+json',
                 'Authorization': 'Bearer ' + token,
                 'X-GitHub-Api-Version': '2022-11-28'},
        method='GET')
    with urllib.request.urlopen(req, timeout=25) as response:
        return json.load(response)


def check_source(label, run_id, expected_workflow, expected_artifact, repo, token):
    result = {'stage': label, 'runId': int(run_id), 'failures': []}
    record = fetch(repo, token, 'actions/runs/%s' % run_id)
    result.update(workflow=record.get('name'), conclusion=record.get('conclusion'),
                  commit=record.get('head_sha'))
    if record.get('conclusion') != 'success':
        result['failures'].append('RUN_NOT_SUCCESSFUL')
    if expected_workflow not in (record.get('name') or ''):
        result['failures'].append('WRONG_WORKFLOW')
    if (record.get('head_repository') or {}).get('full_name') != repo:
        result['failures'].append('DIFFERENT_REPOSITORY')
    data = fetch(repo, token, 'actions/runs/%s/artifacts?per_page=100' % run_id)
    found = [x for x in data.get('artifacts', []) if x.get('name') == expected_artifact]
    result['availableArtifacts'] = [x.get('name') for x in data.get('artifacts', [])]
    if not found:
        result['failures'].append('ARTIFACT_NOT_FOUND')
    elif not any(x.get('expired') is False for x in found):
        result['failures'].append('ARTIFACT_EXPIRED')
    return result


def preflight(env, fetcher=check_source):
    repo, token = env.get('GITHUB_REPOSITORY', ''), env.get('GITHUB_TOKEN', '')
    report = {'phase': 33, 'status': 'HOLD', 'productionDeployment': 'HOLD', 'checks': [], 'failures': []}
    if not repo or not token:
        report['failures'].append('GITHUB_AUTH_OR_REPOSITORY_MISSING')
    for label, key, workflow, artifact in EXPECT:
        rid = env.get(key, '')
        if not re.fullmatch(r'[1-9]\d{5,19}', rid):
            report['failures'].append('INVALID_' + key)
            continue
        if not repo or not token:
            continue
        try:
            result = fetcher(label, rid, workflow, artifact, repo, token)
            report['checks'].append(result)
            if result['failures']:
                report['failures'].append('INVALID_SOURCE_' + label.upper())
        except Exception as exc:
            report['failures'].append('SOURCE_FETCH_FAILED_%s_%s' % (label.upper(), type(exc).__name__))
    if not report['failures']:
        report['status'] = 'PASS'
    return report


def main():
    result = preflight(os.environ)
    out = Path('results/phase33/preflight.json')
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print('PHASE33 PREFLIGHT', result['status'], result['failures'], flush=True)
    for x in result['checks']:
        print('SOURCE', x['stage'], x['runId'], x['workflow'], x['failures'], flush=True)
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())

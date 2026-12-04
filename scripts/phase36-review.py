#!/usr/bin/env python3
"""Fail-closed Phase36 live Tomcat integration gate. Never approves production."""
import argparse
import hashlib
import json
from pathlib import Path

REQUIRED = (
    'realTomcatHttp', 'outageSpoolPersisted', 'agentNoLocalSbom',
    'artifactEventDeliveredAfterOutage', 'methodExecutedEvidence',
    'realSyftArtifactScan', 'digestCacheNoRescan', 'syftSbomEvidenceJoined',
    'syftExpectedPurl', 'artifactHashMismatchRejected', 'authorizedSbomRead',
    'bearerAndTenantIsolation', 'methodUpdatesNoRescan',
    'newClassloaderOnRedeploy', 'unchangedRedeployNoRescan',
)


def evaluate(folder):
    base = Path(folder)
    failures = []
    apps = {}
    for app in ('tomcat9', 'tomcat10'):
        path = base / app / 'review.json'
        if not path.is_file():
            failures.append(app.upper() + '_MISSING_REPORT')
            apps[app] = {'status': 'MISSING'}
            continue
        try:
            raw = path.read_bytes()
            r = json.loads(raw)
            apps[app] = {'status': r.get('status'), 'reportSha256': hashlib.sha256(raw).hexdigest(),
                         'agentSha256': r.get('agentSha256'), 'syftSbomSha256': r.get('syftSbomSha256'),
                         'checks': r.get('checks'), 'errors': r.get('errors')}
            if r.get('phase') != 36 or r.get('app') != app or r.get('status') != 'PASS':
                failures.append(app.upper() + '_STATUS_NOT_PASS')
            if r.get('productionDeployment') != 'HOLD' or r.get('qualificationVerdict') != 'NOT_RUN':
                failures.append(app.upper() + '_UNSAFE_APPROVAL_STATUS')
            checks = r.get('checks') or {}
            for check in REQUIRED:
                if checks.get(check) != 'PASS':
                    failures.append(app.upper() + '_MISSING_' + check)
            if r.get('errors'):
                failures.append(app.upper() + '_ERRORS_REPORTED')
            if not isinstance(r.get('syftComponents'), int) or r['syftComponents'] < 1:
                failures.append(app.upper() + '_SYFT_COMPONENTS_MISSING')
            for field in ('agentSha256', 'dependencySha256', 'syftSbomSha256'):
                val = r.get(field)
                if not isinstance(val, str) or len(val) != 64 or not all(c in '0123456789abcdef' for c in val):
                    failures.append(app.upper() + '_INVALID_' + field)
            if r.get('cacheEntries', 0) < 1 or r.get('acceptedDeliveryCount', 0) < 1:
                failures.append(app.upper() + '_NO_PERSISTED_EVIDENCE')
            security = r.get('security') or {}
            if (security.get('withoutBearer') != 401 or security.get('badBearer') != 401 or
                    security.get('otherTenantAssetCount') != 0 or security.get('otherTenantSbomStatus') != 404):
                failures.append(app.upper() + '_SECURITY')
        except (ValueError, TypeError, OSError, AttributeError) as exc:
            failures.append(app.upper() + '_INVALID_REPORT_' + type(exc).__name__)
            apps[app] = {'status': 'INVALID'}
    if all(app in apps and apps[app].get('status') == 'PASS' for app in ('tomcat9', 'tomcat10')):
        if apps['tomcat9'].get('agentSha256') != apps['tomcat10'].get('agentSha256'):
            failures.append('CROSS_WAS_AGENT_BINARY_MISMATCH')
    failures = sorted(set(failures))
    return {'phase': 36, 'diagnosticVerdict': 'PASS' if not failures else 'HOLD',
            'stagingReview': 'HOLD', 'productionDeployment': 'HOLD',
            'qualificationVerdict': 'NOT_RUN', 'failures': failures, 'apps': apps,
            'limits': ['Short outage smoke only; not 30-minute resilience qualification',
                       'No 50/200 RPS performance qualification',
                       'No production TLS/mTLS or enterprise identity integration',
                       'Syft performed per digest, no deployment-level aggregate SBOM']}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--reports-root', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    r = evaluate(a.reports_root)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(r, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('PHASE36', r['diagnosticVerdict'], r['failures'], 'PRODUCTION', r['productionDeployment'], flush=True)
    if r['failures']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()

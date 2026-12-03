#!/usr/bin/env python3
"""Fail-closed review of Phase37 load/outage evidence; production always HOLD."""
import argparse
import hashlib
import json
from pathlib import Path

REQUIRED_PHASE36 = ('realTomcatHttp', 'outageSpoolPersisted', 'agentNoLocalSbom',
                    'artifactEventDeliveredAfterOutage', 'methodExecutedEvidence',
                    'realSyftArtifactScan', 'digestCacheNoRescan', 'syftSbomEvidenceJoined',
                    'syftExpectedPurl', 'artifactHashMismatchRejected', 'authorizedSbomRead',
                    'bearerAndTenantIsolation', 'methodUpdatesNoRescan',
                    'newClassloaderOnRedeploy', 'unchangedRedeployNoRescan')


def valid_sha(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def evaluate(root, min_ratio=.95, max_p95_ms=1000, max_rss_mb=512):
    failures = []
    apps = {}
    for app in ('tomcat9', 'tomcat10'):
        path = Path(root) / app / 'review.json'
        if not path.is_file():
            failures.append(app + '_MISSING_REPORT')
            continue
        try:
            raw = path.read_bytes()
            evidence = json.loads(raw)
            apps[app] = {'reportSha256': hashlib.sha256(raw).hexdigest(),
                         'agentSha256': evidence.get('agentSha256'),
                         'status': evidence.get('status')}
            if evidence.get('app') != app or evidence.get('phase') != 37 or evidence.get('status') != 'PASS':
                failures.append(app + '_PHASE_OR_STATUS')
            if evidence.get('productionDeployment') != 'HOLD' or evidence.get('qualificationVerdict') != 'PENDING_REVIEW':
                failures.append(app + '_UNSAFE_APPROVAL')
            if evidence.get('errors') or any(evidence.get('checks', {}).get(c) != 'PASS' for c in REQUIRED_PHASE36):
                failures.append(app + '_PHASE36_REGRESSION')
            if any(not valid_sha(evidence.get(c)) for c in ('agentSha256', 'dependencySha256', 'syftSbomSha256')):
                failures.append(app + '_MISSING_DIGEST')
            if evidence.get('cacheEntries', 0) < 1 or evidence.get('acceptedDeliveryCount', 0) < 1:
                failures.append(app + '_MISSING_CACHE_OR_DELIVERY')
            q = evidence.get('enterpriseQualification') or {}
            outage = q.get('outage') or {}
            if (outage.get('collectorUnavailableSecondsTarget', 0) < 1800 or
                    outage.get('elapsedSeconds', 0) < 1800 or outage.get('spoolStillPresent') is not True):
                failures.append(app + '_OUTAGE_30M_INCOMPLETE')
            for label, target in (('outage50', 50), ('outage200', 200),
                                  ('recovered50', 50), ('recovered200', 200)):
                p = (q.get('profiles') or {}).get(label) or {}
                if p.get('targetRps') != target or p.get('durationSeconds', 0) < 15:
                    failures.append(app + '_' + label + '_MISSING_PROFILE')
                    continue
                completed = p.get('completed', 0)
                offered = p.get('offered', 0)
                succeeded = p.get('success', 0)
                if (offered < target * 15 * .9 or completed > offered or succeeded > completed or
                        p.get('errors') != offered - succeeded or
                        succeeded < offered * min_ratio or
                        p.get('achievedRps', 0) < target * min_ratio):
                    failures.append(app + '_' + label + '_RPS_OR_ERRORS')
                if (not isinstance(p.get('p95Ms'), (float, int)) or
                        p['p95Ms'] > max_p95_ms):
                    failures.append(app + '_' + label + '_P95')
                if (not isinstance(p.get('peakRssBytes'), int) or
                        p['peakRssBytes'] <= 0 or p['peakRssBytes'] > max_rss_mb * 1024 * 1024):
                    failures.append(app + '_' + label + '_RSS')
        except (ValueError, TypeError, OSError, AttributeError) as exc:
            failures.append(app + '_MALFORMED_' + type(exc).__name__)
    if len(apps) == 2 and apps['tomcat9'].get('agentSha256') != apps['tomcat10'].get('agentSha256'):
        failures.append('CROSS_WAS_AGENT_MISMATCH')
    failures = sorted(set(failures))
    return {'phase': 37, 'diagnosticVerdict': 'PASS' if not failures else 'HOLD',
            'qualificationVerdict': 'PASS' if not failures else 'HOLD',
            'productionDeployment': 'HOLD', 'stagingReview': 'HOLD',
            'thresholds': {'minDeliveryRatio': min_ratio, 'maxP95Ms': max_p95_ms,
                           'maxProcessRssMiB': max_rss_mb},
            'limitations': ['HTTP latency is client-observed; not a full server CPU overhead baseline',
                            '30m outage with healthy JVM; not a chaos-engineering HA certification',
                            'No mTLS, token rotation, deployment-level aggregate SBOM or penetration test'],
            'failures': failures, 'apps': apps}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--reports-root', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    result = evaluate(args.reports_root)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('PHASE37', result['diagnosticVerdict'], result['failures'], 'PRODUCTION HOLD')
    if result['failures']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Non-approving Phase33 CPU triage from published artifacts.

Read performance.zip/performance.json and final review.zip/review.json; never
changes an acceptance threshold or authorizes deployment.
"""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

MODES = ('baseline', 'loaded-only', 'asm-traced')


def _read_artifact(source, filename):
    source = Path(source)
    if source.is_dir():
        target = source / filename
        data = target.read_bytes()
        return json.loads(data), hashlib.sha256(data).hexdigest()
    if source.suffix.lower() == '.zip':
        with zipfile.ZipFile(source) as archive:
            data = archive.read(filename)
            return json.loads(data), hashlib.sha256(data).hexdigest()
    data = source.read_bytes()
    if source.name != filename:
        raise ValueError('expected %s, got %s' % (filename, source.name))
    return json.loads(data), hashlib.sha256(data).hexdigest()


def _snapshot_counts(source, run):
    label = 'run-%02d-%s/tomcat.log' % (run['round'], run['mode'])
    p = Path(source)
    try:
        if p.is_dir():
            logs = (p / label).read_text(encoding='utf-8', errors='replace')
        elif p.suffix.lower() == '.zip':
            with zipfile.ZipFile(p) as z:
                logs = z.read(label).decode('utf-8', errors='replace')
        else:
            return None
        return logs.count('[RuntimeSBOM] wrote ')
    except (OSError, KeyError, zipfile.BadZipFile):
        return None


def _round(value, n=4):
    return round(value, n) if value is not None else None


def _ratio(a, b):
    return a / b if b > 0 else None


def evaluate(perf, app, snapshot_counts=None):
    failures = []
    if not isinstance(perf, dict) or perf.get('app') != app or perf.get('phase') != 33:
        return {'app': app, 'status': 'INSUFFICIENT_EVIDENCE', 'failures': ['INVALID_PERFORMANCE_REPORT']}
    runs = perf.get('runs')
    if not isinstance(runs, list):
        return {'app': app, 'status': 'INSUFFICIENT_EVIDENCE', 'failures': ['MISSING_RUNS']}
    bykey = {}
    for run in runs:
        if not isinstance(run, dict):
            failures.append('INVALID_RUN'); continue
        rid, mode = run.get('round'), run.get('mode')
        if type(rid) is not int or mode not in MODES:
            failures.append('INVALID_RUN_KEY'); continue
        for window in run.get('windows', []):
            if not isinstance(window, dict):
                failures.append('INVALID_WINDOW'); continue
            level = window.get('offeredRps')
            key = (rid, level, mode)
            if key in bykey:
                failures.append('DUPLICATE_WINDOW');continue
            bykey[key] = (window, run)
    comparisons = []
    pairs = set((rnd, level) for rnd, level, mode in bykey)
    for rid, level in sorted(pairs):
        triplet = [bykey.get((rid, level, mode)) for mode in MODES]
        if any(x is None for x in triplet):
            failures.append('MISSING_PAIRED_MODE_R%d_L%s' % (rid, level)); continue
        modes = {}
        try:
            for (w, run), mode in zip(triplet, MODES):
                requests = w['http']['success']
                cpu = w['resources']['cpuSeconds']
                if type(requests) is not int or requests <= 0 or type(cpu) not in (int, float) or cpu < 0:
                    raise ValueError('invalid success or CPU value')
                modes[mode] = {
                    'successfulRequests': requests,
                    'cpuSeconds': cpu,
                    'cpuMsPerRequest': _round(1000.0 * cpu / requests, 4),
                    'p95Ms': w['http'].get('p95Ms'),
                    'tps': w['http'].get('successTps'),
                    'sbomWriteLogCount': (snapshot_counts or {}).get((rid, mode))
                }
            baseline = modes['baseline']['cpuMsPerRequest']
            loaded = modes['loaded-only']['cpuMsPerRequest']
            asm = modes['asm-traced']['cpuMsPerRequest']
            ratios = {
                'loadedVsBaseline': _round(_ratio(loaded, baseline)),
                'asmVsBaseline': _round(_ratio(asm, baseline)),
                'asmVsLoaded': _round(_ratio(asm, loaded))
            }
            comparisons.append({'round': rid, 'offeredRps': level, 'modes': modes,
                                'cpuRatios': ratios,
                                'cpuOver2x': bool(asm > 2 * baseline),
                                'note': 'One short fixed-rate run is not a steady-state CPU overhead estimate.'})
        except (KeyError, TypeError, ValueError, ZeroDivisionError):
            failures.append('INVALID_CPU_WINDOW_R%d_L%s' % (rid, level))
    if not comparisons:
        failures.append('NO_VALID_PAIRED_COMPARISONS')
    return {'app': app, 'status': 'DIAGNOSTIC_COMPLETE' if not failures else 'INSUFFICIENT_EVIDENCE',
            'runnerStatus': perf.get('status'), 'profile': perf.get('profile'),
            'failures': failures, 'comparisons': comparisons}


def run(tomcat9, tomcat10, review=None):
    review_data, review_hash = (None, None)
    diagnostic_failures = []
    if review:
        try:
            review_data, review_hash = _read_artifact(review, 'review.json')
        except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
            diagnostic_failures.append('REVIEW_UNAVAILABLE_' + type(exc).__name__)
    outputs = {}
    for app, source in [('tomcat9', tomcat9), ('tomcat10', tomcat10)]:
        try:
            p, digest = _read_artifact(source, 'performance.json')
            if not isinstance(p, dict):
                raise ValueError('performance JSON must be an object')
            counts = {}
            for r in p.get('runs', []):
                if isinstance(r, dict) and type(r.get('round')) is int and r.get('mode') in MODES:
                    counts[r['round'], r['mode']] = _snapshot_counts(source, r)
            outputs[app] = evaluate(p, app, counts)
            outputs[app]['performanceReportSha256'] = digest
        except (OSError, KeyError, ValueError, zipfile.BadZipFile, TypeError) as exc:
            outputs[app] = {'app': app, 'status': 'INSUFFICIENT_EVIDENCE',
                            'failures': ['PERFORMANCE_UNAVAILABLE_' + type(exc).__name__],
                            'comparisons': []}
        if review_data and isinstance(review_data.get('apps'), dict):
            verdict = review_data['apps'].get(app, {})
            outputs[app]['reviewStatus'] = verdict.get('status')
            outputs[app]['reviewFailures'] = verdict.get('failures', [])
    return {'phase': 33, 'kind': 'CPU_TRIAGE_ONLY_NOT_A_QUALIFICATION',
            'approvalPolicyUnchanged': True,
            'productionDeployment': 'HOLD',
            'finalReviewStatus': review_data.get('stagingReview') if review_data else 'NOT_PROVIDED',
            'finalReviewSha256': review_hash,
            'diagnosticFailures': diagnostic_failures,
            'apps': outputs,
            'interpretation': [
                'Runner PASS means the JVM ran and telemetry was collected; final review separately enforces CPU SLO.',
                'Compare loaded-only to ASM before attributing total CPU overhead to bytecode instrumentation.',
                'The Agent uses interval=1 in this benchmark: frequent SBOM writes are a hypothesis, not a proven cause.',
                'SBOM write counts cover the entire JVM log, not just the measured 15-second window.',
                'Retest with sustained load and paired repetitions; do not weaken the 2x CPU acceptance threshold.'
            ]}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--tomcat9', type=Path, required=True)
    ap.add_argument('--tomcat10', type=Path, required=True)
    ap.add_argument('--review', type=Path)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    result = run(args.tomcat9, args.tomcat10, args.review)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    for app, value in result['apps'].items():
        for c in value['comparisons']:
            print('PHASE33_CPU_TRIAGE', app, 'R%d' % c['round'], 'L%d' % c['offeredRps'],
                  'loaded/base',c['cpuRatios']['loadedVsBaseline'],
                  'asm/base',c['cpuRatios']['asmVsBaseline'],
                  'asm/loaded',c['cpuRatios']['asmVsLoaded'],
                  'review',value.get('reviewFailures',[]),flush=True)
    print('PHASE33_CPU_TRIAGE_NO_APPROVAL production=HOLD',flush=True)
    return 0  # Diagnostic must not overwrite the review job's independent verdict.


if __name__ == '__main__':
    raise SystemExit(main())

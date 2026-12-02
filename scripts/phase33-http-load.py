#!/usr/bin/env python3
"""Bounded open-loop localhost-only HTTP offered-load benchmark (stdlib).

Fixed arrival schedules approximate offered RPS. A failure to generate the
requested load is reported as a shortfall, never mistaken for good performance.
"""
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import time
import urllib.request
from urllib.parse import urlparse


def percentile(samples, q):
    if not samples:
        return None
    s = sorted(samples)
    pos = (len(s) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return round(s[lo] * (hi-pos) + s[hi] * (pos-lo), 3) if lo != hi else round(s[lo], 3)


def single_request(url, expected, timeout):
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            body = response.read(256).decode('utf-8', errors='replace').strip()
            if response.status != 200 or body != expected:
                return False, (time.perf_counter()-start)*1000, 'UNEXPECTED_HTTP_RESPONSE'
    except Exception as exc:
        return False, (time.perf_counter()-start)*1000, type(exc).__name__
    return True, (time.perf_counter()-start)*1000, None


def run_load(url, rps, seconds, workers=32, timeout=3, expected='mobs-emitnur'):
    parsed = urlparse(url)
    if (parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost') or
            not parsed.port or parsed.username or parsed.password):
        raise ValueError('Only loopback HTTP URLs are allowed')
    if not (1 <= rps <= 500 and 1 <= seconds <= 1800 and 1 <= workers <= 64 and 0.1 <= timeout <= 30):
        raise ValueError('Invalid load bounds')
    count = int(round(rps*seconds))
    due = time.monotonic()
    accepted = skipped = 0
    pending = deque()
    good_ms, errors = [], []
    start = due

    def harvest(fut):
        ok, latency, error = fut.result()
        if ok:
            good_ms.append(latency)
        else:
            errors.append(error or 'UNKNOWN_HTTP_FAILURE')

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for i in range(count):
            target = due + i / rps
            now = time.monotonic()
            if now < target:
                time.sleep(target-now)
            elif now-target > 0.2:
                skipped += 1
                continue  # late generator must not manufacture a burst of catch-up traffic
            while len(pending) >= workers*4:
                harvest(pending.popleft())
            pending.append(pool.submit(single_request, url, expected, timeout))
            accepted += 1
        while pending:
            harvest(pending.popleft())
    elapsed = time.monotonic()-start
    return {
        'offeredRps': rps, 'requestedDurationSeconds': seconds,
        'elapsedSeconds': round(elapsed, 3), 'scheduledRequests': count,
        'submittedRequests': accepted, 'generatorSkippedRequests': skipped,
        'requests': accepted, 'success': len(good_ms), 'errors': len(errors),
        'successTps': round(len(good_ms)/elapsed, 3) if elapsed > 0 else None,
        'p50Ms': percentile(good_ms, .50), 'p95Ms': percentile(good_ms, .95),
        'p99Ms': percentile(good_ms, .99), 'errorTypes': errors[:10],
        'generatorCompletionRatio': round(accepted/count, 6) if count else 0,
        'validation': 'isolated staging Tomcat, localhost offered load; not a production traffic emulator'
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--url', required=True)
    ap.add_argument('--rps', type=int, default=50)
    ap.add_argument('--seconds', type=int, default=60)
    ap.add_argument('--workers', type=int, default=32)
    ap.add_argument('--out', type=Path, required=True)
    a = ap.parse_args()
    result = run_load(a.url, a.rps, a.seconds, a.workers)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    print('PHASE33_HTTP_LOAD', result['offeredRps'], 'RPS', result['success'], '/', result['scheduledRequests'],
          'P95', result['p95Ms'], 'errors', result['errors'], flush=True)
    return 0 if result['errors'] == 0 and result['generatorCompletionRatio'] >= .95 else 1

if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Phase37 qualification: isolated Tomcat, metered HTTP load and 30-min Collector outage.

This invokes the unchanged Phase36 security assertions with two opt-in observation hooks.
No production connections, no automated production approval.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, wait
import importlib.util
import json
import math
from pathlib import Path
import shutil
import statistics
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sp = importlib.util.spec_from_file_location('phase36_live', ROOT / 'scripts/phase36-live-was.py')
phase36 = importlib.util.module_from_spec(sp)
sp.loader.exec_module(phase36)


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def proc_rss_bytes(pid):
    try:
        for line in Path('/proc/%d/status' % pid).read_text().splitlines():
            if line.startswith('VmRSS:'):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def hit(url):
    start = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            ok = response.status == 200 and response.read().decode().strip() == 'mobs-emitnur'
        return (time.monotonic() - start) * 1000, bool(ok)
    except Exception:
        return (time.monotonic() - start) * 1000, False


def measured_profile(url, pid, target_rps, duration_seconds, max_inflight=256):
    """Bounded open-loop load with complete per-request accounting."""
    if target_rps <= 0 or duration_seconds <= 0 or max_inflight <= 0:
        raise ValueError('invalid profile parameters')
    start = time.monotonic()
    future_list = []
    inflight = []
    next_slot = 0
    peak_rss = proc_rss_bytes(pid) or 0
    with ThreadPoolExecutor(max_workers=min(max_inflight, 256)) as executor:
        while time.monotonic() - start < duration_seconds:
            now = time.monotonic()
            slot_time = start + next_slot / target_rps
            if now < slot_time:
                time.sleep(min(slot_time - now, 0.005))
                continue
            inflight = [f for f in inflight if not f.done()]
            if len(inflight) >= max_inflight:
                # Saturation is measurable as a missed offered request.
                next_slot += 1
                continue
            f = executor.submit(hit, url)
            future_list.append(f)
            inflight.append(f)
            next_slot += 1
            peak_rss = max(peak_rss, proc_rss_bytes(pid) or 0)
    # Include completion time for all accepted requests in throughput denominator.
    results = [f.result() for f in future_list]
    elapsed = time.monotonic() - start
    latencies = [v for v, _ in results]
    successes = sum(1 for _, ok in results if ok)
    return {'targetRps': target_rps, 'durationSeconds': duration_seconds,
            'elapsedSeconds': round(elapsed, 3), 'offered': next_slot,
            'completed': len(results), 'success': successes, 'errors': next_slot - successes,
            'achievedRps': round(successes / elapsed, 3),
            'p95Ms': round(percentile(latencies, .95), 3) if latencies else None,
            'peakRssBytes': peak_rss}


def perform(app, home, agent_jar, syft, out, outage_seconds=1800, profile_seconds=30):
    def hook(stage, url, child, report):
        q = report.setdefault('enterpriseQualification', {'outage': {}, 'profiles': {}})
        if stage == 'outage':
            # Phase36 already verified durable spool before this hook. The Collector
            # remains unstarted throughout the entire measured interval.
            start = time.monotonic()
            q['outage']['collectorUnavailableSecondsTarget'] = outage_seconds
            q['profiles']['outage50'] = measured_profile(url, child.pid, 50, profile_seconds)
            q['profiles']['outage200'] = measured_profile(url, child.pid, 200, profile_seconds)
            remaining = outage_seconds - (time.monotonic() - start)
            if remaining > 0:
                time.sleep(remaining)
            q['outage']['elapsedSeconds'] = round(time.monotonic() - start, 3)
            q['outage']['spoolStillPresent'] = (Path(out) / 'event-spool').is_dir() and any((Path(out) / 'event-spool').iterdir())
        elif stage == 'recovered':
            q['profiles']['recovered50'] = measured_profile(url, child.pid, 50, profile_seconds)
            q['profiles']['recovered200'] = measured_profile(url, child.pid, 200, profile_seconds)
    try:
        result = phase36.do_live(app, home, agent_jar, syft, out,
                                 outage_seconds=0, qualification_hook=hook,
                                 redeploy_wait_seconds=240)
    finally:
        review_path = out / 'review.json'
        if review_path.is_file():
            data = json.loads(review_path.read_text(encoding='utf-8'))
            data['phase'] = 37
            data['qualificationVerdict'] = 'PENDING_REVIEW'
            data['productionDeployment'] = 'HOLD'
            review_path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', choices=('tomcat9', 'tomcat10'), required=True)
    parser.add_argument('--tomcat-home', type=Path, required=True)
    parser.add_argument('--agent-jar', type=Path, required=True)
    parser.add_argument('--syft', required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--outage-seconds', type=int, default=1800)
    parser.add_argument('--profile-seconds', type=int, default=30)
    args = parser.parse_args()
    if not sys.platform.startswith('linux'):
        parser.error('Linux-only isolated WAS test')
    if args.outage_seconds < 1800 or args.profile_seconds < 15:
        parser.error('Full qualification requires >=1800s outage and >=15s per profile')
    if not args.tomcat_home.is_absolute() or not args.tomcat_home.is_dir():
        parser.error('Tomcat home must be an existing absolute directory')
    if not args.agent_jar.is_file() or args.out.exists() or shutil.which('mvn') is None:
        parser.error('Agent JAR, clean output directory and Maven required')
    perform(args.app, args.tomcat_home, args.agent_jar, args.syft, args.out,
            args.outage_seconds, args.profile_seconds)


if __name__ == '__main__':
    main()

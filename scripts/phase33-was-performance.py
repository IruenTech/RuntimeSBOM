#!/usr/bin/env python3
"""Isolated Tomcat 9/10 paired three-mode performance qualification.

A fresh localhost-only Tomcat JVM is started per (repeat, mode) to avoid
cross-mode classloader and GC contamination. The same packaged WAR and exact
Phase26 official ASM JAR are used throughout. No production endpoint allowed.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
MODES = ('baseline', 'loaded-only', 'asm-traced')
ALLOWED_SBOM_INTERVALS = (1, 30)

# Phase34 diagnostic only; this is NOT enabled by ordinary Phase33 runs.
FIXED_HEAP_PROFILE = 'fixed-256m-g1'
FIXED_HEAP_FLAGS = '-Xms256m -Xmx256m -XX:+UseG1GC'


def verify_fixed_heap_flags(text):
    """Require effective JVM flags, not merely requested startup arguments."""
    import re
    expected = {'InitialHeapSize': 268435456, 'MaxHeapSize': 268435456}
    for name, value in expected.items():
        match = re.search(r'-XX:%s=(\d+)(?:\s|$)' % name, text)
        if not match or int(match.group(1)) != value:
            raise RuntimeError('Incorrect effective fixed heap flag: '+name)
    if '-XX:+UseG1GC' not in text:
        raise RuntimeError('Effective G1GC flag missing')
    return True


def agent_arguments(sbom, mode, interval_seconds):
    """Create an auditable sampling configuration, identical for both agent modes."""
    if interval_seconds not in ALLOWED_SBOM_INTERVALS:
        raise ValueError('Unsupported SBOM interval: %r' % (interval_seconds,))
    if mode not in MODES or mode == 'baseline':
        raise ValueError('Agent arguments requested for non-agent mode')
    args = 'output=%s,interval=%d,resourceProbe=true,sampleEvery=1' % (sbom, interval_seconds)
    if mode == 'asm-traced':
        args += ',engine=asm,tracePackages=org.apache.commons.lang3'
    return args


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def hash_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sample_jvm(pid, folder, marker):
    """Independent JVM resource readings without forcing a GC during traffic."""
    ev = load('phase32_metrics', 'phase32-evidence.py')
    p30 = load('phase30_metrics', 'phase30-tomcat-retention.py')
    usage = ev.proc_usage(pid)
    result = subprocess.run(['jstat', '-gc', str(pid), '1', '1'], capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise RuntimeError('jstat failed: '+result.stderr[-500:])
    gc = ev.parse_jstat_gc(result.stdout)
    if gc is None:
        raise RuntimeError('Unsupported jstat -gc output')
    jstat_path = folder/('jstat-%s.txt' % marker)
    jstat_path.write_text(result.stdout, encoding='utf-8')
    nmt_result = subprocess.run(['jcmd', str(pid), 'VM.native_memory', 'summary', 'scale=KB'],
                                capture_output=True, text=True, timeout=20)
    if nmt_result.returncode:
        raise RuntimeError('jcmd NMT failed: '+nmt_result.stderr[-500:])
    nmt_path = folder/('nmt-%s.txt' % marker)
    nmt_path.write_text(nmt_result.stdout, encoding='utf-8')
    nmt_value, nmt_source = p30.metaspace_metric(nmt_result.stdout)
    if nmt_value is None:
        raise RuntimeError('NMT Metaspace unavailable: '+nmt_source)
    return {'cpuSeconds': usage['cpuSeconds'], 'rssKiB': usage['rssKiB'],
            'jstat': gc, 'metaspaceKiB': nmt_value, 'nmtSource': nmt_source,
            'rawSha256': {'jstat': hash_file(jstat_path), 'nmt': hash_file(nmt_path)}}


def compare_samples(start, end):
    gc_start, gc_end = start['jstat'], end['jstat']
    cpu = end['cpuSeconds']-start['cpuSeconds']
    gc_count = gc_end['gcCount']-gc_start['gcCount']
    gc_time = gc_end['gcTimeSeconds']-gc_start['gcTimeSeconds']
    if min(cpu, gc_count, gc_time) < -0.01:
        raise RuntimeError('JVM cumulative CPU/GC counters decreased')
    return {'cpuSeconds': round(max(0, cpu), 4), 'gcCountDelta': gc_count,
            'gcTimeSecondsDelta': round(max(0, gc_time), 4),
            'rssKiBStart': start['rssKiB'], 'rssKiBEnd': end['rssKiB'],
            'heapUsedKiBStart': gc_start['heapUsedKiB'],
            'heapUsedKiBEnd': gc_end['heapUsedKiB'],
            'metaspaceKiBStart': start['metaspaceKiB'],
            'metaspaceKiBEnd': end['metaspaceKiB'],
            'nmtSource': end['nmtSource']}


def run_mode(app, archive, home, round_id, mode, opts, dependency_sha, folder):
    p29 = load('phase29_lifecycle', 'phase29-was-lifecycle.py')
    loadgen = load('phase33_loadgen', 'phase33-http-load.py')
    port = p29.phase14.free_port()
    folder.mkdir(parents=True, exist_ok=False)  # prohibit reusing stale measurements
    base = folder/'catalina-base'
    p29.phase14.prepare_tomcat(home, base, archive, port)
    url = 'http://127.0.0.1:%d/sbom-demo/health/sbom' % port
    sbom = folder/'sbom.json'
    agent_opt = '' if mode == 'baseline' else ('-javaagent:%s=%s' % (
        p29.JAR, agent_arguments(sbom, mode, opts['sbomIntervalSeconds'])))
    heap_profile = opts.get('jvmHeapProfile')
    if heap_profile not in (None, FIXED_HEAP_PROFILE):
        raise ValueError('Unsupported fixed heap profile')
    heap_flags = (FIXED_HEAP_FLAGS + ' ') if heap_profile else ''
    env = dict(os.environ, CATALINA_HOME=str(home.resolve()), CATALINA_BASE=str(base),
               CATALINA_OPTS='-XX:NativeMemoryTracking=summary ' + heap_flags + agent_opt,
               JAVA_TOOL_OPTIONS='')  # cannot inherit unrelated Java agents from runner
    output = {'round': round_id, 'mode': mode, 'windows': [], 'status': 'HOLD',
              'jvmHeapProfile': heap_profile,
              'sbomIntervalSeconds': (None if mode == 'baseline' else opts['sbomIntervalSeconds'])}
    with (folder/'tomcat.log').open('wb') as handle:
        process = subprocess.Popen(['sh', str(home/'bin/catalina.sh'), 'run'], cwd=ROOT, env=env,
                                   stdout=handle, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            p29.phase14.until_ready(url, process, deadline_seconds=100)
            if heap_profile:
                actual = subprocess.run(['jcmd', str(process.pid), 'VM.flags'],
                                        capture_output=True, text=True, timeout=20)
                if actual.returncode:
                    raise RuntimeError('jcmd VM.flags failed: '+actual.stderr[-500:])
                verify_fixed_heap_flags(actual.stdout)
                flags_file = folder/'jvm-flags.txt'
                flags_file.write_text(actual.stdout, encoding='utf-8')
                output['jvmFlagsSha256'] = hash_file(flags_file)
            warm = loadgen.run_load(url, opts['warmupRps'], opts['warmupSeconds'], opts['workers'])
            (folder/'warmup.json').write_text(json.dumps(warm, indent=2)+'\n', encoding='utf-8')
            if warm['errors'] or warm['generatorCompletionRatio'] < .95:
                raise RuntimeError('Warmup failed or client could not deliver requested load')
            for level in opts['levels']:
                marker = 'r%d-%s-%d' % (round_id, mode, level)
                before = sample_jvm(process.pid, folder, marker+'-before')
                metrics = loadgen.run_load(url, level, opts['secondsPerLevel'], opts['workers'])
                after = sample_jvm(process.pid, folder, marker+'-after')
                raw = folder/('http-%d.json' % level)
                raw.write_text(json.dumps(metrics, indent=2)+'\n', encoding='utf-8')
                resource = compare_samples(before, after)
                output['windows'].append({'offeredRps': level, 'http': metrics, 'resources': resource,
                                          'rawSha256': {'http': hash_file(raw),
                                                        'before': before['rawSha256'],
                                                        'after': after['rawSha256']}})
                print('PHASE33_WINDOW',app,mode,'round',round_id,'RPS',level,
                      'ok', metrics['success'],'errors',metrics['errors'],'p95',metrics['p95Ms'],flush=True)
                if metrics['errors'] or metrics['generatorCompletionRatio'] < .95:
                    raise RuntimeError('HTTP error or generator shortfall for '+marker)
            output['status'] = 'PASS'
        finally:
            p29.stop_process(process)
    if mode == 'asm-traced':
        matches = p29.evidence(sbom)
        p29.assert_exact_dependency_evidence(matches, dependency_sha)
        if not any(v['observedMethodEntries'] > 0 for v in matches):
            raise RuntimeError('ASM method entry evidence missing')
        output['methodEntries'] = sum(v['observedMethodEntries'] for v in matches)
        output['dependencySha256'] = dependency_sha
    elif mode == 'loaded-only':
        if not sbom.is_file():
            raise RuntimeError('Loaded-only SBOM missing')
        metadata = p29.phase14.evidence_from_sbom(sbom)
        if metadata['methodExecuted']:
            raise RuntimeError('Loaded-only incorrectly claims METHOD_EXECUTED')
        output['methodEntries'] = 0
    output['sbomSha256'] = hash_file(sbom) if sbom.is_file() else None
    return output


def run(app, home, options, out):
    p29 = load('phase29_lifecycle', 'phase29-was-lifecycle.py')
    digest = os.environ.get('RUNTIMESBOM_EXPECTED_SHA256', '')
    if len(digest) != 64 or digest != p29.SHA:
        raise RuntimeError('Bound official SHA missing, use phase29-bind-agent-proof.py')
    p29.exact_binary()
    for program in ('mvn','jstat','jcmd'):
        if not shutil.which(program):
            raise RuntimeError('Required tool unavailable: '+program)
    archive = p29.compile_app(app, out)
    dependency = p29.archive_utils.expected_from_archive(archive)['dependencySha256']
    report = {'phase':33, 'app':app, 'status':'HOLD', 'productionDeployment':'HOLD',
              'agentSha256':digest, 'dependencySha256':dependency,
              'scope':'isolated localhost staging Tomcat; separate JVM per mode and round',
              'profile':options['profile'], 'sbomIntervalSeconds':options['sbomIntervalSeconds'],
              'jvmHeapProfile':options.get('jvmHeapProfile'),
              'options':options, 'runs':[], 'failures':[]}
    (out/'intermediate.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    for repeat in range(1, options['rounds']+1):
        modes = list(MODES)
        random.Random(3300+repeat).shuffle(modes)
        for mode in modes:
            folder = out/('run-%02d-%s' % (repeat,mode))
            try:
                result = run_mode(app, archive, home, repeat, mode, options, dependency, folder)
                report['runs'].append(result)
            except Exception as exc:
                report['failures'].append('%s_round%d_%s' % (mode,repeat,type(exc).__name__))
                report['error'] = repr(exc)
                if folder.exists():
                    report['errorLogTail'] = (folder/'tomcat.log').read_text(errors='replace')[-2000:] if (folder/'tomcat.log').exists() else ''
                (out/'intermediate.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
                return report
            (out/'intermediate.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    report['status']='PASS'
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--app', required=True, choices=('tomcat9','tomcat10'))
    ap.add_argument('--tomcat-home', required=True, type=Path)
    ap.add_argument('--profile', choices=('smoke','qualification','extended'), default='smoke')
    ap.add_argument('--sbom-interval-seconds', type=int, choices=ALLOWED_SBOM_INTERVALS, default=1,
                    help='A/B experiment: retain 1s baseline or use 30s SBOM snapshots')
    ap.add_argument('--out-root', type=Path, default=ROOT/'results/phase33/tomcat')
    args=ap.parse_args()
    profiles={
        'smoke': {'levels':[20], 'warmupRps':20, 'warmupSeconds':5, 'secondsPerLevel':15, 'rounds':1, 'workers':16},
        'qualification': {'levels':[50,200], 'warmupRps':20, 'warmupSeconds':20, 'secondsPerLevel':60, 'rounds':2, 'workers':32},
        'extended': {'levels':[50,200,500], 'warmupRps':20, 'warmupSeconds':30, 'secondsPerLevel':120, 'rounds':2, 'workers':48},
    }
    opts=dict(profiles[args.profile],profile=args.profile,sbomIntervalSeconds=args.sbom_interval_seconds)
    out=args.out_root/args.app
    out.mkdir(parents=True, exist_ok=True)
    try:
        report=run(args.app,args.tomcat_home.resolve(),opts,out)
    except Exception as exc:
        report={'phase':33,'app':args.app,'profile':args.profile,
                'sbomIntervalSeconds':args.sbom_interval_seconds, 'status':'HOLD',
                'productionDeployment':'HOLD','failures':['RUN_EXCEPTION'],
                'error':repr(exc)}
    (out/'performance.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    print('PHASE33_TOMCAT',args.app,report['status'],report.get('failures',[]),'PRODUCTION HOLD',flush=True)
    return 0 if report['status']=='PASS' else 1

if __name__=='__main__':
    raise SystemExit(main())

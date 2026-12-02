#!/usr/bin/env python3
"""Phase34 controlled-heap diagnostic, using the Phase33 official-binary runner.

This is an isolation experiment, NOT a production benchmark or approval gate.
It uses fresh Tomcat JVMs, exact Phase26 Agent SHA, identical -Xms/-Xmx/G1
for baseline, loaded-only, and ASM modes; uses a 30-second SBOM interval.
"""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_runner():
    spec = importlib.util.spec_from_file_location('phase33_fixed_heap_runner', ROOT/'scripts/phase33-was-performance.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def controlled_options():
    return {'levels': [50, 200], 'warmupRps': 20, 'warmupSeconds': 20,
            'secondsPerLevel': 60, 'rounds': 2, 'workers': 32,
            'profile': 'qualification', 'sbomIntervalSeconds': 30,
            'jvmHeapProfile': 'fixed-256m-g1'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', required=True, choices=['tomcat9', 'tomcat10'])
    parser.add_argument('--tomcat-home', required=True, type=Path)
    parser.add_argument('--out-root', type=Path, default=ROOT/'results/phase34')
    args = parser.parse_args()
    output_dir = args.out_root/args.app
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        result = load_runner().run(args.app, args.tomcat_home.resolve(), controlled_options(), output_dir)
        result['phase34DiagnosticOnly'] = True
        result['phase34FixedHeapProfile'] = 'fixed-256m-g1'
    except Exception as exc:
        result = {'phase': 33, 'app': args.app, 'status': 'HOLD', 'productionDeployment': 'HOLD',
                  'phase34DiagnosticOnly': True, 'failures': ['PHASE34_RUN_EXCEPTION'], 'error': repr(exc)}
    (output_dir/'performance.json').write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    print('PHASE34 FIXED HEAP', args.app, result['status'], result.get('failures', []), 'PRODUCTION HOLD', flush=True)
    return 0 if result['status']=='PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())

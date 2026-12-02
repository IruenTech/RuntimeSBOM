#!/usr/bin/env python3
"""Require successful Phase32 60min/30-redeploy evidence for this exact JAR."""
import argparse
import importlib.util
import json
import os
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def verify(path,sha):
    spec=importlib.util.spec_from_file_location('phase33_gate',ROOT/'scripts/phase33-review-gate.py')
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj)
    try:
        source=json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return ['MISSING_OR_INVALID_PHASE32_REVIEW']
    return obj.verify_source(source,sha)


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--source',type=Path,required=True)
    a=ap.parse_args()
    digest=os.environ.get('RUNTIMESBOM_EXPECTED_SHA256','')
    errors=verify(a.source,digest)
    out=ROOT/'results/phase33/source-verification.json'
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps({'phase':33,'status':'PASS' if not errors else 'HOLD',
                               'agentSha256':digest,'failures':errors,'productionDeployment':'HOLD'},indent=2)+'\n')
    print('PHASE33 SOURCE',('PASS' if not errors else 'HOLD'),errors,flush=True)
    return 0 if not errors else 1

if __name__=='__main__':raise SystemExit(main())

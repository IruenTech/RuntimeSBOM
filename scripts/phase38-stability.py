#!/usr/bin/env python3
"""Fail-closed runtime stability review for independently collected time-series samples."""
import argparse
import json
from pathlib import Path

def evaluate(doc,minimum_seconds=3600,minimum_samples=13):
    # Samples must come from the same PID, be chronological, and include queue depth.
    samples=doc.get('samples')
    problems=[]
    if not isinstance(samples,list) or len(samples)<minimum_samples:
        return {'verdict':'HOLD','reasons':['INSUFFICIENT_SAMPLES']}
    try:
        for s in samples:
            assert type(s['timestampSeconds']) in (int,float)
            assert type(s['rssBytes']) is int and s['rssBytes']>0
            assert type(s['queueDepth']) is int and s['queueDepth']>=0
            assert isinstance(s['pid'],str) and s['pid']
        timestamps=[s['timestampSeconds'] for s in samples]
        if any(b<=a for a,b in zip(timestamps,timestamps[1:])):problems.append('NON_MONOTONIC_TIME')
        if len({s['pid'] for s in samples})!=1:problems.append('PROCESS_RESTARTED')
        if timestamps[-1]-timestamps[0]<minimum_seconds:problems.append('INSUFFICIENT_DURATION')
        if max(b-a for a,b in zip(timestamps,timestamps[1:]))>600:problems.append('SAMPLE_GAP_OVER_600S')
        # A persistent positive queue trend is a warning, not a verified data-loss diagnosis.
        final=[s['queueDepth'] for s in samples[-5:]]
        if final[-1]>final[0] and all(b>=a for a,b in zip(final,final[1:])):
            problems.append('QUEUE_NON_DECREASING_LAST_5')
        # No memory-leak PASS claim without baseline/heap attribution.
        return {'verdict':'HOLD' if problems else 'OBSERVATION_ONLY',
                'reasons':problems,'durationSeconds':timestamps[-1]-timestamps[0],
                'peakRssBytes':max(s['rssBytes'] for s in samples),
                'endQueueDepth':samples[-1]['queueDepth'],
                'memoryLeakVerdict':'NOT_ESTABLISHED','productionDeployment':'HOLD'}
    except (KeyError,TypeError,AssertionError,ValueError):
        return {'verdict':'HOLD','reasons':['INVALID_SAMPLE_SCHEMA']}

def main():
    p=argparse.ArgumentParser();p.add_argument('--input',required=True,type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args()
    result=evaluate(json.loads(a.input.read_text(encoding='utf-8')))
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(result['verdict'],result['reasons'])
    if result['verdict']=='HOLD':raise SystemExit(1)
if __name__=='__main__':main()

#!/usr/bin/env python3
"""Phase33 RSS/NMT attribution diagnostics. Never changes or overrides qualification verdict."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

CATEGORIES = ('Java Heap', 'Class', 'Thread', 'Code', 'GC', 'Compiler',
              'Internal', 'Other', 'Symbol', 'Native Memory Tracking',
              'Arena Chunk', 'Logging', 'Arguments', 'Module', 'Synchronizer', 'Safepoint')

class EvidenceError(RuntimeError):
    pass

class Artifact:
    def __init__(self, path):
        self.path = Path(path)
        if not self.path.exists():
            raise EvidenceError('Artifact path not found: ' + str(self.path))

    def read(self, relative):
        if not relative or relative.startswith('/') or '..' in Path(relative).parts:
            raise EvidenceError('Unsafe artifact path: ' + str(relative))
        if self.path.is_file() and zipfile.is_zipfile(self.path):
            with zipfile.ZipFile(self.path) as z:
                try:
                    return z.read(relative)
                except KeyError as exc:
                    raise EvidenceError('Missing artifact file: '+relative) from exc
        if self.path.is_dir():
            f = (self.path / relative).resolve()
            if not f.is_relative_to(self.path.resolve()):
                raise EvidenceError('Artifact traversal')
            try:
                return f.read_bytes()
            except OSError as exc:
                raise EvidenceError('Missing artifact file: '+relative) from exc
        raise EvidenceError('Not an artifact folder or ZIP: '+str(self.path))

def parse_nmt(text):
    total = re.search(r'^Total:\s*reserved=(\d+)KB,\s*committed=(\d+)KB', text, re.M)
    if not total:
        raise EvidenceError('NMT summary total committed unavailable')
    data = {'Total': int(total.group(2))}
    for label, committed in re.findall(r'^-\s+([^\n(]+?)\s+\(reserved=\d+KB,\s*committed=(\d+)KB\)',text,re.M):
        name = label.strip()
        if name in CATEGORIES:
            data[name] = int(committed)
    if 'Java Heap' not in data or 'Class' not in data:
        raise EvidenceError('Incomplete NMT categories')
    metadata = re.search(r'^\s+\(\s*Metadata:\s*\)\s*\n\s*\(\s*reserved=\d+KB,\s*committed=(\d+)KB\)', text, re.M)
    if metadata:
        data['Metadata'] = int(metadata.group(1))
    return data

def nmt_after(artifact, run, level):
    rnd = run['round']; mode = run['mode']
    folder = 'run-%02d-%s' % (rnd, mode)
    rel = '%s/nmt-r%d-%s-%d-after.txt' % (folder, rnd, mode, level)
    window = next((w for w in run['windows'] if w['offeredRps'] == level),None)
    if window is None:
        raise EvidenceError('Missing RPS level '+str(level)+' in '+folder)
    raw = artifact.read(rel)
    expected = window['rawSha256']['after']['nmt']
    if hashlib.sha256(raw).hexdigest() != expected:
        raise EvidenceError('NMT SHA256 mismatch: '+rel)
    return parse_nmt(raw.decode('utf-8', 'replace'))

def analyze(performance_path, review_path):
    perf_art = Artifact(performance_path); review_art = Artifact(review_path)
    p = json.loads(perf_art.read('performance.json'))
    review = json.loads(review_art.read('review.json'))
    app=p['app']
    if app != 'tomcat9' or review.get('profile') != 'qualification':
        raise EvidenceError('Expected Tomcat 9 qualification artifacts')
    if p.get('agentSha256') != review.get('agentSha256'):
        raise EvidenceError('Agent SHA256 mismatch')
    comparisons=review['apps'][app]['comparisons']
    limit = int(review['apps'][app]['criteria']['rssOverBaselineKiBMax'])
    runs={(r['round'],r['mode']):r for r in p['runs']}
    out=[]
    for item in comparisons:
        rnd=int(item['round']);level=int(item['offeredRps'])
        baseline=runs.get((rnd,'baseline')); asm=runs.get((rnd,'asm-traced'))
        if not baseline or not asm:
            raise EvidenceError('Missing baseline/asm for r%d L%d'%(rnd,level))
        bw=next(w for w in baseline['windows'] if w['offeredRps']==level)
        aw=next(w for w in asm['windows'] if w['offeredRps']==level)
        rss=aw['resources']['rssKiBEnd']-bw['resources']['rssKiBEnd']
        if rss != item['rssKiBExtraAsm']:
            raise EvidenceError('Review/performance RSS mismatch at r%d L%d'%(rnd,level))
        b = nmt_after(perf_art,baseline,level)
        a = nmt_after(perf_art,asm,level)
        diff={k:a[k]-b[k] for k in sorted(set(a)&set(b))}
        out.append({'round':rnd,'rps':level,'rssBaselineKiB':bw['resources']['rssKiBEnd'],
                    'rssAsmKiB':aw['resources']['rssKiBEnd'],'rssExtraKiB':rss,
                    'rssLimitKiB':limit,'rssPass':rss<=limit,
                    'nmtBaseline':b,'nmtAsm':a,'nmtCommittedDiffKiB':diff,
                    'deltaRssMinusNmtTotalKiB':rss-diff['Total'],
                    'heapUsedBaselineKiB':bw['resources']['heapUsedKiBEnd'],
                    'heapUsedAsmKiB':aw['resources']['heapUsedKiBEnd']})
    verdict=review['apps'][app]['status']
    return {'kind':'PHASE33_RSS_DIAGNOSTIC_ONLY', 'app':app,'profile':review['profile'],
            'sbomIntervalSeconds':review.get('sbomIntervalSeconds'),
            'agentSha256':p['agentSha256'],'diagnosticStatus':'COMPLETE',
            'reportedQualificationVerdict':verdict,
            'reportedQualificationFailures':review['apps'][app]['failures'],
            'productionDeployment':'HOLD',
            'note':'NMT committed is NOT RSS; deltas cannot alone prove memory leak. No approval criteria modified.',
            'comparisons':out}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--performance',required=True,help='Tomcat9 performance artifact ZIP or extracted directory')
    ap.add_argument('--review',required=True,help='Phase33 review artifact ZIP or extracted directory')
    ap.add_argument('--out',required=True)
    args=ap.parse_args()
    result=analyze(args.performance,args.review)
    dst=Path(args.out);dst.parent.mkdir(parents=True,exist_ok=True)
    dst.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    for row in result['comparisons']:
        print('RSS_NMT_TRIAGE','round',row['round'],'rps',row['rps'],
            'rssExtraMiB',round(row['rssExtraKiB']/1024,2),
            'nmtHeapCommittedMiB',round(row['nmtCommittedDiffKiB']['Java Heap']/1024,2),
            'nmtTotalCommittedMiB',round(row['nmtCommittedDiffKiB']['Total']/1024,2),
            'rssPass',row['rssPass'])
    print('PHASE33_RSS_DIAGNOSTIC_COMPLETE qualification=',result['reportedQualificationVerdict'],'deployment=HOLD')

if __name__=='__main__':
    main()

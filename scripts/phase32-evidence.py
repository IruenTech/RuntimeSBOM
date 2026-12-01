#!/usr/bin/env python3
"""Phase32 strict local review helpers. No deployment authorization."""
import hashlib
import importlib.util
import json
import math
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def load_phase30():
    spec=importlib.util.spec_from_file_location('phase30',ROOT/'scripts/phase30-tomcat-retention.py')
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def percentiles(values, percent):
    if not values: return None
    seq=sorted(values)
    idx=max(0, math.ceil(percent*len(seq))-1)
    return round(seq[idx],3)

def proc_usage(pid):
    """Linux-only cumulative process user+system CPU seconds and RSS KiB."""
    stat=Path('/proc/%d/stat'%pid).read_text().split(') ',1)[1].split()
    hz=__import__('os').sysconf('SC_CLK_TCK')
    cpu=(int(stat[11])+int(stat[12]))/hz
    lines=Path('/proc/%d/status'%pid).read_text().splitlines()
    rss=next((int(line.split()[1]) for line in lines if line.startswith('VmRSS:')),None)
    if rss is None:raise ValueError('VmRSS not exposed')
    return {'cpuSeconds':round(cpu,3),'rssKiB':rss}

def parse_jstat_gc(raw):
    """Read 'jstat -gc <pid> 1 1' stdout; counts and heap KiB, no invented values."""
    rows=[r.split() for r in raw.splitlines() if r.strip()]
    if len(rows)<2:return None
    headers=rows[-2]; values=rows[-1]
    if len(headers)!=len(values):return None
    try:
        parts=dict(zip(headers,values))
        for key in ('S0U','S1U','EU','OU','YGC','FGC','GCT'):
            if key not in parts:return None
        used=sum(float(parts[k]) for k in ('S0U','S1U','EU','OU'))
        count=int(parts['YGC'])+int(parts['FGC'])+int(parts.get('CGC','0'))
        gc_seconds=float(parts['GCT'])
        if used<0 or count<0 or gc_seconds<0 or not math.isfinite(used) or not math.isfinite(gc_seconds):
            return None
        return {'heapUsedKiB':round(used,3),'gcCount':count,'gcTimeSeconds':round(gc_seconds,3)}
    except (ValueError,OverflowError):return None

def probe_evidence(obj,cycle):
    failures=[]
    if not isinstance(obj,dict) or obj.get('probe')!='WEAK_REFERENCE_QUEUE':
        return ['WEAK_PROBE_MISSING_OR_INVALID']
    seen=obj.get('uniqueLoadersSeen')
    reclaimed=obj.get('reclaimedCount')
    active=obj.get('activeCount')
    hashes=obj.get('activeIdentityHashes')
    if any(type(v) is not int or v<0 for v in (seen,reclaimed,active)) or not isinstance(hashes,list):
        return ['WEAK_PROBE_COUNTERS_INVALID']
    if seen<cycle:failures.append('WEAK_PROBE_LOADER_NOT_SEEN')
    if reclaimed<cycle-1:failures.append('PREVIOUS_LOADER_NOT_COLLECTED')
    if active!=1 or len(hashes)!=1:failures.append('ACTIVE_LOADER_COUNT_UNEXPECTED')
    if seen<reclaimed+active:failures.append('WEAK_PROBE_INCONSISTENT_COUNTERS')
    return failures

def review_app(report,folder,expected_sha,min_cycles,min_duration_seconds,max_growth_kib,max_peak_growth_kib,
               max_rss_growth_kib,max_http_error_ratio,max_heap_growth_kib=131072):
    fails=[]; out={'status':'HOLD','failures':fails,'app':report.get('app') if isinstance(report,dict) else None}
    if not isinstance(report,dict) or report.get('phase')!=32 or report.get('app') not in ('tomcat9','tomcat10'):
        fails.append('INVALID_PHASE32_REPORT');return out
    if report.get('status')!='PASS' or report.get('failures') or report.get('productionDeployment')!='HOLD':
        fails.append('SOURCE_WAS_NOT_PASSED')
    if report.get('agentSha256')!=expected_sha:
        fails.append('OFFICIAL_AGENT_SHA_MISMATCH')
    cycles=report.get('cyclesCompleted'); requested=report.get('cyclesRequested')
    if type(cycles) is not int or cycles<min_cycles or cycles!=requested:
        fails.append('CYCLES_MISSING');return out
    duration=report.get('trafficDurationSeconds')
    if not isinstance(duration,(float,int)) or isinstance(duration,bool) or duration<min_duration_seconds:
        fails.append('INSUFFICIENT_DURATION')
    samples=report.get('snapshots')
    if not isinstance(samples,list) or len(samples)!=cycles:
        fails.append('SAMPLES_MISSING');return out
    parser=load_phase30()
    metas=[]; rss=[]; heap=[]; sources=set(); totalreq=0; totalerrors=0
    loader_ids=set(); proofs=[]
    for i,s in enumerate(samples,1):
        if not isinstance(s,dict) or s.get('cycle')!=i:
            fails.append('INVALID_CYCLE_%02d'%i);continue
        ids=s.get('newLoaderIds',[])
        if not isinstance(ids,list) or not ids or len(ids)!=len(set(ids)) or loader_ids.intersection(ids):
            fails.append('DUPLICATE_OR_MISSING_LOADER_%02d'%i)
        else:loader_ids.update(ids)
        if type(s.get('methodEntriesForNewLoader')) is not int or s['methodEntriesForNewLoader']<1:
            fails.append('NO_METHOD_EXECUTION_%02d'%i)
        if s.get('gcCommandSucceeded') is not True:
            fails.append('GC_COMMAND_MISSING_%02d'%i)
        proof=s.get('rawSha256',{})
        rawfiles={'nmt':'nmt-%02d.txt'%i, 'histogram':'histogram-%02d.txt'%i,
                  'probe':'probe-%02d.json'%i, 'jstat':'jstat-%02d.txt'%i}
        raw={}
        for typ,name in rawfiles.items():
            path=folder/name
            if not path.is_file():fails.append('MISSING_%s_%02d'%(typ.upper(),i));continue
            b=path.read_bytes()
            if len(b)>10_000_000: fails.append('OVERSIZED_RAW_%02d'%i); continue
            if hashlib.sha256(b).hexdigest()!=proof.get(typ):
                fails.append('RAW_SHA_MISMATCH_%s_%02d'%(typ.upper(),i))
            raw[typ]=b
        if len(raw)!=4:continue
        try:
            nmt,source=parser.metaspace_metric(raw['nmt'].decode('utf-8'))
            reachable=parser.count_webapp_loaders(raw['histogram'].decode('utf-8'))
        except UnicodeError:
            fails.append('RAW_TEXT_UNREADABLE_%02d'%i);continue
        if nmt is None or s.get('metaspaceCommittedKiB')!=nmt or s.get('metaspaceMetricSource')!=source:
            fails.append('NMT_INVALID_%02d'%i)
        if reachable!=1 or s.get('reachableWebappClassLoaderInstances')!=reachable:
            fails.append('HISTOGRAM_INVALID_%02d'%i)
        try:pr=json.loads(raw['probe'])
        except (ValueError,UnicodeError):
            fails.append('WEAK_PROBE_UNREADABLE_%02d'%i);continue
        if pr!=s.get('weakReferenceProbe'):
            fails.append('WEAK_PROBE_RAW_MISMATCH_%02d'%i)
        fails.extend('%s_%02d'%(f,i) for f in probe_evidence(pr,i))
        # Correlate the weak-reference probe with the same classloader that
        # emitted the Maven PURL + METHOD_EXECUTED evidence.
        alive=pr.get('activeIdentityHashes') if isinstance(pr,dict) else None
        observed_ids={str(x).rsplit('@',1)[-1].lower() for x in ids if isinstance(x,str) and '@' in x}
        if not isinstance(alive,list) or len(alive)!=1 or str(alive[0]).lower() not in observed_ids:
            fails.append('WEAK_PROBE_SBOM_LOADER_MISMATCH_%02d'%i)
        jstat=parse_jstat_gc(raw['jstat'].decode('utf-8',errors='replace'))
        if not jstat or s.get('jvmGcHeap')!=jstat:
            fails.append('JSTAT_RAW_REPORT_MISMATCH_%02d'%i)
        else: heap.append(jstat['heapUsedKiB'])
        if nmt is not None: metas.append(nmt);sources.add(source)
        res=s.get('processUsage',{}).get('rssKiB')
        if type(res) is int and res>0:rss.append(res)
        else:fails.append('RSS_UNAVAILABLE_%02d'%i)
        win=s.get('httpWindow',{})
        if type(win.get('requests')) is not int or type(win.get('errors')) is not int or win['requests']<=0:
            fails.append('HTTP_WINDOW_INVALID_%02d'%i)
        else:
            totalreq+=win['requests'];totalerrors+=win['errors']
        proofs.append({'cycle':i,'rawSha256':proof})
    if len(sources)!=1 or len(metas)!=cycles or len(rss)!=cycles or len(heap)!=cycles:
        fails.append('METRIC_COVERAGE_INCOMPLETE')
    if len(metas)==cycles and cycles>=3:
        growth=metas[-1]-metas[1];peak=max(metas[1:])-metas[1]
        if growth>max_growth_kib:fails.append('METASPACE_GROWTH_EXCEEDED')
        if peak>max_peak_growth_kib:fails.append('METASPACE_PEAK_EXCEEDED')
        out['metaspaceGrowthKiB']=growth;out['metaspacePeakGrowthKiB']=peak
    if len(rss)==cycles and cycles>=3:
        growth=rss[-1]-rss[1]
        if growth>max_rss_growth_kib:fails.append('RSS_GROWTH_EXCEEDED')
        out['rssGrowthKiB']=growth
    if len(heap)==cycles and cycles>=3:
        heapgrowth=heap[-1]-heap[1]
        if heapgrowth>max_heap_growth_kib:fails.append('HEAP_GROWTH_EXCEEDED')
        out['heapGrowthKiB']=heapgrowth
    if totalreq<=0 or totalerrors/totalreq>max_http_error_ratio:
        fails.append('HTTP_ERROR_RATE_EXCEEDED')
    out.update(status='PASS' if not fails else 'HOLD',cyclesVerified=len(proofs),
               totalHttpRequests=totalreq,totalHttpErrors=totalerrors,rawProofs=proofs)
    return out

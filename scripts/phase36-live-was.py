#!/usr/bin/env python3
"""Phase36: loopback-only live Tomcat 9/10, Phase35 event Agent, Collector, real Syft.

No production endpoints. This is a diagnostic integration test, NOT production approval.
The server begins in outage state; the Agent must spool events before it is started.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'collector'))
import server  # noqa: E402
import phase35_events as events  # noqa: E402
import phase35_register_artifact as registration  # noqa: E402
import phase35_syft_worker as worker  # noqa: E402

spec = importlib.util.spec_from_file_location('phase14_live', ROOT / 'scripts/phase14-live-was.py')
phase14 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(phase14)

TOKEN = 'phase36-local-test-token-' + uuid.uuid4().hex
OTHER_TOKEN = 'phase36-other-tenant-' + uuid.uuid4().hex
ASSET = 'phase36-tomcat'
DEPLOYMENT = 'phase36-redeploy-001'
ENDPOINT = '/api/v1/runtime/events'
PURL = 'pkg:maven/org.apache.commons/commons-lang3@3.14.0'


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def dependency_from_war(war):
    with zipfile.ZipFile(war) as archive:
        matches = [n for n in archive.namelist() if n.startswith('WEB-INF/lib/commons-lang3-') and n.endswith('.jar')]
        if len(matches) != 1:
            raise RuntimeError('Expected exactly one commons-lang3 JAR in WAR')
        return matches[0], sha256_bytes(archive.read(matches[0]))


def request(url, token=TOKEN):
    req = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def eventually(predicate, seconds=45, interval=0.35):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            result = predicate()
            if result:
                return result
        except (OSError, ValueError, sqlite3.OperationalError) as exc:
            last = str(exc)
        time.sleep(interval)
    raise RuntimeError('Timed out waiting for expected evidence; last=' + str(last))


def artifact_rows(collector, asset=ASSET, tenant='tenantA'):
    with collector.lock:
        return events.asset_status(collector.conn, tenant, asset)['artifacts']


def method_rows(collector, asset=ASSET, tenant='tenantA'):
    with collector.lock:
        return events.evidence(collector.conn, tenant, asset)['methods']


def evidence_for(rows, digest):
    return [r for r in rows if r['sha256'] == digest and r['runtimeEvidenceState'] == 'METHOD_EXECUTED']


def must(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def build_war(app, out):
    subdir = ROOT / 'integration' / 'apps' / ('tomcat9-war' if app == 'tomcat9' else 'tomcat10-war')
    result = subprocess.run(['mvn', '-B', '-ntp', '-DskipTests', 'clean', 'package'], cwd=str(subdir),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
    (out / 'war-build.log').write_text(result.stdout, encoding='utf-8')
    must(result.returncode == 0, 'WAR build failed; check war-build.log')
    war = subdir / 'target' / 'sbom-demo.war'
    must(war.is_file(), 'WAR missing')
    return war


def validate_response_security(base_url, digest):
    results = {}
    results['withoutBearer'] = request(base_url + '/api/v1/runtime/assets?asset=' + ASSET, token='')[0]
    results['badBearer'] = request(base_url + '/api/v1/runtime/assets?asset=' + ASSET, token='incorrect')[0]
    results['otherTenantAssetCount'] = len(request(base_url + '/api/v1/runtime/assets?asset=' + ASSET, token=OTHER_TOKEN)[1]['artifacts'])
    results['otherTenantSbomStatus'] = request(base_url + '/api/v1/runtime/sbom?asset=' + ASSET + '&sha256=' + digest, token=OTHER_TOKEN)[0]
    must(results['withoutBearer'] == 401 and results['badBearer'] == 401, 'Bearer authorization bypass')
    must(results['otherTenantAssetCount'] == 0 and results['otherTenantSbomStatus'] == 404, 'Cross-tenant data leak')
    return results


def do_live(app, home, agent_jar, syft, work, redeploy=True, outage_seconds=4, qualification_hook=None, redeploy_wait_seconds=70):
    work.mkdir(parents=True, exist_ok=False)
    report = {'phase': 36, 'app': app, 'scope': 'localhost isolated Tomcat live WAS; nonproduction',
              'agentSha256': sha256_bytes(agent_jar.read_bytes()), 'status': 'HOLD',
              'productionDeployment': 'HOLD', 'qualificationVerdict': 'NOT_RUN', 'checks': {}, 'errors': []}
    (work / 'intermediate.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    war = build_war(app, work)
    inner, expected = dependency_from_war(war)
    report['dependencySha256'] = expected
    report['warSha256'] = sha256_bytes(war.read_bytes())
    base = work / 'catalina-base'
    port = phase14.free_port()
    deployment_file = phase14.prepare_tomcat(home, base, war, port)
    url = 'http://127.0.0.1:%d/sbom-demo/health/sbom' % port
    collector_port = phase14.free_port()
    store = work / 'server-data'
    spool = work / 'event-spool'
    no_sbom = work / 'agent-must-not-write-sbom.json'
    env = dict(os.environ, CATALINA_HOME=str(home), CATALINA_BASE=str(base), JAVA_TOOL_OPTIONS='',
               RUNTIMESBOM_TOKEN=TOKEN)
    # A collector endpoint on loopback. Start server only AFTER Agent has spooled evidence.
    opts = ('pipeline=events,collectorUrl=http://127.0.0.1:%d%s,assetId=%s,deploymentId=%s,'
            'eventFlushSeconds=1,queueDrainInterval=5,resourceProbe=true,engine=asm,'
            'tracePackages=org.apache.commons.lang3,sampleEvery=1,queueDir=%s,output=%s,interval=1') % (
                collector_port, ENDPOINT, ASSET, DEPLOYMENT, spool, no_sbom)
    env['CATALINA_OPTS'] = '-Xms256m -Xmx256m -XX:+UseG1GC -javaagent:%s=%s' % (agent_jar, opts)
    child = None
    collector = None
    server_thread = None
    log = work / 'tomcat.log'
    try:
        with log.open('wb') as handle:
            child = subprocess.Popen(['sh', str(home / 'bin' / 'catalina.sh'), 'run'], cwd=ROOT,
                                     stdout=handle, stderr=subprocess.STDOUT, env=env, start_new_session=True)
            phase14.until_ready(url, child, deadline_seconds=100)
            for _ in range(80):
                with urllib.request.urlopen(url, timeout=3) as response:
                    must(response.status == 200 and response.read().decode().strip() == 'mobs-emitnur', 'HTTP fixture broken')
            report['checks']['realTomcatHttp'] = 'PASS'
            # Proven outage: Collector is not listening, yet durable queue must contain data.
            eventually(lambda: spool.is_dir() and any(f.is_file() for f in spool.iterdir()), seconds=20)
            time.sleep(outage_seconds)
            report['checks']['outageSpoolPersisted'] = 'PASS'
            if qualification_hook is not None:
                qualification_hook('outage', url, child, report)
            must(not no_sbom.exists(), 'Agent incorrectly generated a local CycloneDX file in event mode')
            report['checks']['agentNoLocalSbom'] = 'PASS'
            collector = server.Server(('127.0.0.1', collector_port), server.Handler, store,
                                      {TOKEN: 'tenantA', OTHER_TOKEN: 'tenantB'})
            server_thread = threading.Thread(target=collector.serve_forever, daemon=True)
            server_thread.start()
            # Agent initial queue drain may be up to 5s later.
            selected = eventually(lambda: evidence_for(artifact_rows(collector), expected), seconds=75)
            report['checks']['artifactEventDeliveredAfterOutage'] = 'PASS'
            if qualification_hook is not None:
                qualification_hook('recovered', url, child, report)
            report['checks']['methodExecutedEvidence'] = 'PASS'
            report['matchedOriginKeys'] = sorted({item['originKey'] for item in selected})
            before = method_rows(collector)
            must(any(m['cumulativeCount'] > 0 and m['originKey'] in report['matchedOriginKeys'] for m in before),
                 'METHOD_ACTIVITY origin association absent')
            pending = [r for r in artifact_rows(collector) if r['sha256'] == expected]
            must(all(r['status'] == 'PENDING_ARTIFACT' for r in pending), 'Unexpected pre-Syft SBOM')
            # Never trust Agent filesystem paths: register exact nested JAR from known WAR.
            try:
                registration.register(store, archive=war, entry=inner, expected='0' * 64)
                raise RuntimeError('Hash-mismatched operator artifact was accepted')
            except ValueError as mismatch:
                must(str(mismatch) == 'sha256_mismatch', 'Unexpected artifact rejection reason')
            report['checks']['artifactHashMismatchRejected'] = 'PASS'
            registration.register(store, archive=war, entry=inner, expected=expected)
            syft_first = worker.run_once(store, syft)
            must(expected in syft_first['scanned'] and not syft_first['failures'], 'Real Syft did not scan expected dependency: ' + repr(syft_first))
            report['checks']['realSyftArtifactScan'] = 'PASS'
            syft_second = worker.run_once(store, syft)
            must(not syft_second['scanned'], 'Unchanged artifact re-scanned')
            report['checks']['digestCacheNoRescan'] = 'PASS'
            with collector.lock:
                allowed = events.permitted_sbom(collector.conn, 'tenantA', ASSET, expected)
            must(bool(allowed), 'Tenant-authorized Syft SBOM missing')
            sbom_path, sbom_sha = allowed
            document = json.loads(Path(sbom_path).read_text(encoding='utf-8'))
            must(document.get('bomFormat') == 'CycloneDX' and isinstance(document.get('components'), list), 'Invalid CycloneDX')
            must(sha256_bytes(Path(sbom_path).read_bytes()) == sbom_sha, 'Syft SBOM hash mismatch')
            report['syftSbomSha256'] = sbom_sha
            report['syftComponents'] = len(document['components'])
            must(any(c.get('purl') == PURL for c in document['components'] if isinstance(c, dict)),
                 'Real Syft output missing the expected commons-lang3 PURL')
            report['checks']['syftExpectedPurl'] = 'PASS'
            report['checks']['syftSbomEvidenceJoined'] = 'PASS'
            ok_status, served = request('http://127.0.0.1:%d/api/v1/runtime/sbom?asset=%s&sha256=%s' %
                                        (collector_port, ASSET, expected))
            must(ok_status == 200 and served.get('bomFormat') == 'CycloneDX', 'Authorized SBOM GET failed')
            report['checks']['authorizedSbomRead'] = 'PASS'
            report['security'] = validate_response_security('http://127.0.0.1:%d' % collector_port, expected)
            report['checks']['bearerAndTenantIsolation'] = 'PASS'
            # Invoke more methods, then ensure the cache remains exactly one entry.
            for _ in range(10):
                with urllib.request.urlopen(url, timeout=3) as response:response.read()
            eventually(lambda: sum(r['cumulativeCount'] for r in method_rows(collector)) >
                       sum(r['cumulativeCount'] for r in before), seconds=30)
            must(not worker.run_once(store, syft)['scanned'], 'Method-only update caused a Syft scan')
            report['checks']['methodUpdatesNoRescan'] = 'PASS'
            if redeploy:
                first_keys = set(report['matchedOriginKeys'])
                deployment_file.unlink()
                exploded = base / 'webapps' / 'sbom-demo'
                eventually(lambda: not exploded.exists(), seconds=35)
                shutil.copy2(war, deployment_file)
                phase14.until_ready(url, child, deadline_seconds=100)
                for _ in range(20):
                    with urllib.request.urlopen(url, timeout=4) as response:response.read()
                # A 30-minute outage/load run can leave a large durable event backlog.
                # Never silently waive classloader isolation: wait longer when explicitly
                # requested by Phase37, and persist actionable diagnostics on failure.
                def redeploy_evidence():
                    rows = evidence_for(artifact_rows(collector), expected)
                    return {r['originKey'] for r in rows} - first_keys

                try:
                    next_keys = eventually(redeploy_evidence, seconds=redeploy_wait_seconds)
                except RuntimeError as exc:
                    evidence_rows = evidence_for(artifact_rows(collector), expected)
                    report['redeployDiagnostics'] = {
                        'waitSeconds': redeploy_wait_seconds,
                        'firstOriginKeys': sorted(first_keys),
                        'observedOriginKeys': sorted({r['originKey'] for r in evidence_rows}),
                        'newOriginKeys': sorted({r['originKey'] for r in evidence_rows} - first_keys),
                        'artifactRowsForDigest': len(evidence_rows),
                        'tomcatAlive': child.poll() is None,
                        'spoolFiles': sorted(str(f.relative_to(spool)) for f in spool.rglob('*') if f.is_file())[:60]
                            if spool.exists() else [],
                    }
                    raise RuntimeError('Redeploy classloader evidence missing after %ss; '
                                       'see review.json redeployDiagnostics and tomcat.log' % redeploy_wait_seconds) from exc
                report['newRedeployOriginKeys'] = sorted(next_keys)
                must(not worker.run_once(store, syft)['scanned'], 'Redeploy of unchanged bytes caused rescan')
                report['checks']['newClassloaderOnRedeploy'] = 'PASS'
                report['checks']['unchangedRedeployNoRescan'] = 'PASS'
            must(not no_sbom.exists(), 'Periodic Agent-side SBOM generated')
            with collector.lock:
                cache_count = collector.conn.execute('SELECT COUNT(*) FROM phase35_sbom_cache').fetchone()[0]
                delivery_count = collector.conn.execute('SELECT COUNT(*) FROM phase35_deliveries WHERE asset=?', (ASSET,)).fetchone()[0]
            report['cacheEntries'] = cache_count
            report['acceptedDeliveryCount'] = delivery_count
            must(cache_count >= 1 and delivery_count >= 1, 'Missing durable evidence')
            report['status'] = 'PASS'
            report['diagnosticStatus'] = 'COMPLETE'
    except Exception as exc:
        report['errors'].append(str(exc))
        report['tomcatLogTail'] = log.read_text(encoding='utf-8', errors='replace')[-3000:] if log.exists() else ''
        raise
    finally:
        if child is not None:
            # Stop only this isolated process group, NOT any existing Tomcat service.
            try:
                import signal
                os.killpg(child.pid, signal.SIGTERM)
                child.wait(timeout=18)
            except (OSError, subprocess.TimeoutExpired):
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=8)
        if collector is not None:
            collector.shutdown()
            if server_thread is not None:server_thread.join(timeout=10)
            collector.server_close()
        report['productionDeployment'] = 'HOLD'
        report['qualificationVerdict'] = 'NOT_RUN'
        (work / 'review.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--app', choices=('tomcat9', 'tomcat10'), required=True)
    p.add_argument('--tomcat-home', type=Path, required=True)
    p.add_argument('--agent-jar', type=Path, required=True)
    p.add_argument('--syft', default='syft')
    p.add_argument('--out', type=Path, default=ROOT / 'results' / 'phase36' / 'was')
    p.add_argument('--no-redeploy', action='store_true')
    args = p.parse_args()
    if not sys.platform.startswith('linux'):
        p.error('Phase36 isolated live WAS test only supports Linux; run GitHub Actions')
    must(args.tomcat_home.is_absolute() and args.tomcat_home.is_dir(), 'Tomcat home must be an absolute local directory')
    must(args.agent_jar.is_file() and args.agent_jar.suffix == '.jar', 'Built Phase35 agent required')
    must(not args.out.exists(), 'Output directory already exists; refusing stale evidence')
    must(shutil.which('mvn') is not None, 'Maven required')
    try:
        result = do_live(args.app, args.tomcat_home.resolve(), args.agent_jar.resolve(), args.syft, args.out,
                         redeploy=not args.no_redeploy)
        print('PHASE36 LIVE', args.app, result['status'], 'checks', sorted(result['checks']), flush=True)
    except Exception as exc:
        print('PHASE36 LIVE', args.app, 'FAIL:', str(exc), file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()

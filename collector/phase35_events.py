"""Phase35 runtime event persistence. No untrusted source path is opened.

The runtime evidence ledger is separate from the Syft SBOM cache. METHOD_ACTIVITY
is never a trigger for a Syft scan; only new content digests are candidates.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

IDENT = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')
SHA = re.compile(r'^[0-9a-f]{64}$')
UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')


def now():
    return datetime.now(timezone.utc).isoformat()


def initialize(conn):
    conn.executescript('''
    CREATE TABLE IF NOT EXISTS phase35_deliveries (
      tenant TEXT NOT NULL, asset TEXT NOT NULL, delivery_id TEXT NOT NULL,
      payload_sha256 TEXT NOT NULL, received_at TEXT NOT NULL,
      PRIMARY KEY(tenant,asset,delivery_id));
    CREATE TABLE IF NOT EXISTS phase35_instances (
      tenant TEXT NOT NULL, asset TEXT NOT NULL, instance_id TEXT NOT NULL,
      deployment_id TEXT NOT NULL, started_at TEXT NOT NULL,
      PRIMARY KEY(tenant,asset,instance_id));
    CREATE TABLE IF NOT EXISTS phase35_artifacts (
      tenant TEXT NOT NULL, asset TEXT NOT NULL, instance_id TEXT NOT NULL,
      origin_key TEXT NOT NULL, deployment_id TEXT NOT NULL, source TEXT NOT NULL,
      revision INTEGER NOT NULL DEFAULT 1, class_loader TEXT NOT NULL, sha256 TEXT, name TEXT NOT NULL,
      purl TEXT, loaded_classes INTEGER NOT NULL, preloaded_classes INTEGER NOT NULL,
      discovered_at TEXT NOT NULL,
      PRIMARY KEY(tenant,asset,instance_id,origin_key));
    CREATE INDEX IF NOT EXISTS phase35_sha_lookup ON phase35_artifacts(sha256);
    CREATE TABLE IF NOT EXISTS phase35_methods (
      tenant TEXT NOT NULL, asset TEXT NOT NULL, instance_id TEXT NOT NULL,
      origin_key TEXT NOT NULL, signature TEXT NOT NULL, cumulative_count INTEGER NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY(tenant,asset,instance_id,signature));
    CREATE TABLE IF NOT EXISTS phase35_sbom_cache (
      sha256 TEXT PRIMARY KEY, output_sha256 TEXT NOT NULL, sbom_path TEXT NOT NULL,
      syft_version TEXT NOT NULL, created_at TEXT NOT NULL);
    ''')
    conn.commit()


def validate(payload, asset):
    if not isinstance(payload, dict) or payload.get('schemaVersion') != 1:
        raise ValueError('invalid_schema')
    if payload.get('assetId') != asset:
        raise ValueError('asset_mismatch')
    instance = payload.get('instanceId')
    dep = payload.get('deploymentId')
    if not isinstance(instance, str) or not UUID.fullmatch(instance):
        raise ValueError('invalid_instance')
    if not isinstance(dep, str) or not IDENT.fullmatch(dep):
        raise ValueError('invalid_deployment')
    events = payload.get('events')
    if not isinstance(events, list) or not 1 <= len(events) <= 100:
        raise ValueError('invalid_events')
    for e in events:
        if not isinstance(e, dict):
            raise ValueError('invalid_event')
        kind = e.get('type')
        if kind == 'DEPLOYMENT_STARTED':
            if set(e) != {'type'}:
                raise ValueError('invalid_deployment_event')
        elif kind == 'ARTIFACT_DISCOVERED':
            for k, cap in (('source', 4096), ('originKey', 5000), ('classLoader', 2048), ('name', 512)):
                if not isinstance(e.get(k), str) or not 1 <= len(e[k]) <= cap:
                    raise ValueError('invalid_' + k)
            if type(e.get('revision', 1)) is not int or not 1 <= e.get('revision', 1) <= 2147483647:
                raise ValueError('invalid_revision')
            for k in ('loadedClasses', 'preloadedClasses'):
                if type(e.get(k)) is not int or not 0 <= e[k] <= 2**63 - 1:
                    raise ValueError('invalid_' + k)
            digest = e.get('sha256')
            if digest is not None and (not isinstance(digest, str) or not SHA.fullmatch(digest)):
                raise ValueError('invalid_sha256')
            purl = e.get('purl')
            if purl is not None and (not isinstance(purl, str) or not purl.startswith('pkg:') or len(purl) > 1024):
                raise ValueError('invalid_purl')
        elif kind == 'METHOD_ACTIVITY':
            if not isinstance(e.get('originKey'), str) or not 1 <= len(e['originKey']) <= 5000:
                raise ValueError('invalid_origin')
            if not isinstance(e.get('signature'), str) or not 1 <= len(e['signature']) <= 8192:
                raise ValueError('invalid_signature')
            if not e['signature'].startswith(e['originKey'] + '|'):
                raise ValueError('origin_signature_mismatch')
            if type(e.get('cumulativeCount')) is not int or not 0 < e['cumulativeCount'] <= 2**63 - 1:
                raise ValueError('invalid_count')
        else:
            raise ValueError('unknown_event_type')
    return instance, dep, events


def ingest(conn, tenant, asset, delivery_id, raw):
    """Must be called under the collector's shared DB mutex.
    Returns (code, response); idempotent by delivery id AND payload hash.
    """
    try:
        payload = json.loads(raw)
        instance, dep, events = validate(payload, asset)
    except (ValueError, UnicodeDecodeError) as ex:
        return 422, {'error': str(ex)[:128]}
    digest = hashlib.sha256(raw).hexdigest()
    row = conn.execute('SELECT payload_sha256 FROM phase35_deliveries WHERE tenant=? AND asset=? AND delivery_id=?',
                       (tenant, asset, delivery_id)).fetchone()
    if row:
        if row[0] != digest:
            return 409, {'error': 'delivery_id_payload_conflict'}
        return 200, {'duplicate': True, 'instanceId': instance, 'accepted': 0}
    created = now()
    try:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('INSERT OR IGNORE INTO phase35_instances VALUES (?,?,?,?,?)',
                     (tenant, asset, instance, dep, created))
        # Instance ID permanently binds a deployment; no silent cross-deployment mixing.
        expected = conn.execute('SELECT deployment_id FROM phase35_instances WHERE tenant=? AND asset=? AND instance_id=?',
                                (tenant, asset, instance)).fetchone()
        if expected[0] != dep:
            conn.rollback()
            return 409, {'error': 'instance_deployment_conflict'}
        for e in events:
            kind = e['type']
            if kind == 'ARTIFACT_DISCOVERED':
                conn.execute("""INSERT INTO phase35_artifacts
                    (tenant,asset,instance_id,origin_key,deployment_id,source,revision,class_loader,sha256,name,purl,loaded_classes,preloaded_classes,discovered_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(tenant,asset,instance_id,origin_key) DO UPDATE SET
                        revision=excluded.revision,
                        source=excluded.source,
                        sha256=excluded.sha256,
                        name=excluded.name,
                        purl=excluded.purl,
                        loaded_classes=MAX(loaded_classes,excluded.loaded_classes),
                        preloaded_classes=MAX(preloaded_classes,excluded.preloaded_classes)
                    WHERE excluded.revision>revision""",
                    (tenant, asset, instance, e['originKey'], dep, e['source'], e.get('revision',1), e['classLoader'],
                     e.get('sha256'), e['name'], e.get('purl'), e['loadedClasses'], e['preloadedClasses'], created))
            elif kind == 'METHOD_ACTIVITY':
                conn.execute('''INSERT INTO phase35_methods
                    (tenant,asset,instance_id,origin_key,signature,cumulative_count,updated_at)
                    VALUES (?,?,?,?,?,?,?)
                    ON CONFLICT(tenant,asset,instance_id,signature) DO UPDATE SET
                        cumulative_count=MAX(cumulative_count,excluded.cumulative_count),
                        updated_at=excluded.updated_at''',
                    (tenant, asset, instance, e['originKey'], e['signature'], e['cumulativeCount'], created))
        conn.execute('INSERT INTO phase35_deliveries VALUES (?,?,?,?,?)', (tenant, asset, delivery_id, digest, created))
        conn.commit()
        return 202, {'duplicate': False, 'instanceId': instance, 'accepted': len(events)}
    except Exception:
        conn.rollback()
        raise


def asset_status(conn, tenant, asset):
    rows = conn.execute('''SELECT a.instance_id,a.deployment_id,a.origin_key,a.source,a.sha256,a.name,a.purl,
        CASE WHEN a.sha256 IS NULL THEN 'PENDING_HASH'
             WHEN c.sha256 IS NOT NULL THEN 'SBOM_READY'
             ELSE 'PENDING_ARTIFACT' END AS status,
        COALESCE(m.entry_count,0) AS observed_entries,
        CASE WHEN COALESCE(m.entry_count,0)>0 THEN 'METHOD_EXECUTED'
             WHEN a.loaded_classes>0 THEN 'CLASS_LOADED'
             WHEN a.preloaded_classes>0 THEN 'PRELOADED'
             ELSE 'DEPLOYED_ONLY' END AS runtime_state
        FROM phase35_artifacts a
        LEFT JOIN phase35_sbom_cache c ON c.sha256=a.sha256
        LEFT JOIN (SELECT tenant,asset,instance_id,origin_key,SUM(cumulative_count) AS entry_count
            FROM phase35_methods GROUP BY tenant,asset,instance_id,origin_key) m
          ON m.tenant=a.tenant AND m.asset=a.asset AND m.instance_id=a.instance_id AND m.origin_key=a.origin_key
        WHERE a.tenant=? AND a.asset=? ORDER BY a.instance_id,a.origin_key LIMIT 2000''',
        (tenant,asset)).fetchall()
    return {'asset': asset, 'artifacts': [dict(zip(('instanceId','deploymentId','originKey','source','sha256','name','purl','status','observedMethodEntries','runtimeEvidenceState'), row)) for row in rows]}


def evidence(conn, tenant, asset):
    rows = conn.execute('''SELECT instance_id,origin_key,signature,cumulative_count FROM phase35_methods
                           WHERE tenant=? AND asset=? ORDER BY instance_id,signature LIMIT 5000''', (tenant,asset)).fetchall()
    return {'asset': asset, 'methods': [dict(zip(('instanceId','originKey','signature','cumulativeCount'),r)) for r in rows]}


def permitted_sbom(conn, tenant, asset, sha):
    return conn.execute('''SELECT c.sbom_path,c.output_sha256 FROM phase35_sbom_cache c
        WHERE c.sha256=? AND EXISTS(SELECT 1 FROM phase35_artifacts a
        WHERE a.sha256=c.sha256 AND a.tenant=? AND a.asset=?)''', (sha, tenant,asset)).fetchone()

#!/usr/bin/env python3
"""In-place additive Phase35 endpoints for existing Phase16-34 collector server."""
from pathlib import Path
import argparse

PATH=Path('collector/server.py')


def apply(src):
    if 'phase35_events.initialize(conn)' in src:
        return src
    pairs=[
      ('import argparse\n', 'import argparse\nimport phase35_events\n'),
      ('    conn.commit()\n    return conn\n', '    conn.commit()\n    phase35_events.initialize(conn)\n    return conn\n'),
      ("        if route == '/api/v1/findings/import':\n", "        if route == '/api/v1/runtime/events':\n            return self.runtime_events()\n        if route == '/api/v1/findings/import':\n"),
      ('    def import_findings(self):\n', '''    def runtime_events(self):
        tenant = self.tenant()
        if tenant is None: return
        asset = self.headers.get('X-RuntimeSBOM-Asset', 'default')
        if not ASSET_RE.fullmatch(asset): return self.respond(400, {'error':'invalid_asset'})
        delivery = self.headers.get('X-RuntimeSBOM-Delivery-ID', '')
        if not DELIVERY_RE.fullmatch(delivery): return self.respond(400, {'error':'delivery_id_required'})
        if self.headers.get('Content-Type','').split(';')[0].strip() != 'application/json':
            return self.respond(415, {'error':'expected_application_json'})
        try: size = int(self.headers.get('Content-Length', '-1'))
        except ValueError: return self.respond(411, {'error':'content_length_required'})
        if not 2 <= size <= MAX_BYTES: return self.respond(413, {'error':'payload_limit'})
        raw = self.rfile.read(size)
        with self.server.lock:
            try: code, response = phase35_events.ingest(self.server.conn, tenant, asset, delivery, raw)
            except Exception: return self.respond(500, {'error':'storage_failure'})
        return self.respond(code, response)

    def import_findings(self):
'''),
      ("            if parsed.path == '/api/v1/dashboard':\n", '''            if parsed.path == '/api/v1/runtime/assets':
                return self.respond(200, phase35_events.asset_status(self.server.conn,tenant,asset))
            if parsed.path == '/api/v1/runtime/evidence':
                return self.respond(200, phase35_events.evidence(self.server.conn,tenant,asset))
            if parsed.path == '/api/v1/runtime/sbom':
                digest=(params.get('sha256') or [''])[0]
                if not phase35_events.SHA.fullmatch(digest): return self.respond(400, {'error':'invalid_sha256'})
                row=phase35_events.permitted_sbom(self.server.conn,tenant,asset,digest)
                if row is None: return self.respond(404, {'error':'sbom_not_found_or_not_authorized'})
                location=Path(row[0])
                try:
                    raw=location.read_bytes()
                    if len(raw)>MAX_BYTES or hashlib.sha256(raw).hexdigest()!=row[1]:
                        return self.respond(503, {'error':'sbom_integrity_failure'})
                    return self.respond(200,json.loads(raw))
                except (OSError, ValueError): return self.respond(503, {'error':'sbom_unavailable'})
            if parsed.path == '/api/v1/dashboard':
'''),
    ]
    for old,new in pairs:
      if src.count(old)!=1: raise ValueError('collector patch anchor mismatch: '+old[:80])
      src=src.replace(old,new,1)
    return src


def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path('.'));p.add_argument('--check',action='store_true');a=p.parse_args()
    path=a.root/PATH
    src=path.read_text(encoding='utf-8'); result=apply(src)
    if a.check:print('Patch compatible, changes:',src!=result);return
    if src!=result:
        backup=path.with_suffix('.py.phase34.bak')
        if backup.exists():raise ValueError('Existing backup; refusing overwrite: '+str(backup))
        backup.write_text(src,encoding='utf-8');path.write_text(result,encoding='utf-8')
    print('Phase35 collector', 'applied' if src!=result else 'already present')
if __name__=='__main__':main()

#!/usr/bin/env python3
"""Explicit operator registration of Syft input bytes into a SHA-256 CAS.

No arbitrary file access is offered to remote Agents or over HTTP.
For nested Spring Boot JARs, --archive/--entry extracts the exact inner JAR.
"""
import argparse
import hashlib
import os
import re
import sqlite3
import uuid
import shutil
import tempfile
import zipfile
from pathlib import Path

SHA = re.compile(r'^[a-f0-9]{64}$')
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024  # PoC cap; use storage policy in production


def digest_stream(source, output=None):
    h = hashlib.sha256(); total = 0
    while True:
        chunk = source.read(128 * 1024)
        if not chunk:break
        total += len(chunk)
        if total > MAX_ARTIFACT_BYTES: raise ValueError('artifact_too_large')
        h.update(chunk)
        if output: output.write(chunk)
    if total == 0:raise ValueError('empty_artifact')
    return h.hexdigest(), total


def register(storage, filename=None, archive=None, entry=None, expected=None, tenant=None, asset=None, deployment=None):
    if (filename is None) == (archive is None): raise ValueError('specify exactly one of --file and --archive')
    if archive is not None:
        if not entry or entry.startswith('/') or '\\' in entry or '..' in entry.split('/'):
            raise ValueError('unsafe_archive_entry')
    suffix = Path(entry if archive is not None else filename).suffix.lower()
    if suffix not in ('.jar', '.war', '.ear'):
        raise ValueError('unsupported_java_artifact_extension')
    root = Path(storage).resolve() / 'phase35_artifacts' / 'sha256'
    root.mkdir(parents=True, exist_ok=True)
    temp_fd, temp_name = tempfile.mkstemp(prefix='.staged-', dir=str(root))
    try:
        with os.fdopen(temp_fd, 'wb') as out:
            if archive is not None:
                with zipfile.ZipFile(archive, 'r') as z:
                    info = z.getinfo(entry)
                    if info.is_dir() or info.file_size > MAX_ARTIFACT_BYTES:
                        raise ValueError('invalid_archive_entry')
                    with z.open(info) as source: digest, total = digest_stream(source, out)
            else:
                path = Path(filename)
                if path.is_symlink() or not path.is_file():raise ValueError('source_must_be_regular_file')
                with open(path, 'rb') as source: digest, total = digest_stream(source, out)
            out.flush(); os.fsync(out.fileno())
        if expected is not None and (not SHA.fullmatch(expected) or digest != expected):
            raise ValueError('sha256_mismatch')
        target_dir = root / digest[:2]
        target_dir.mkdir(exist_ok=True)
        target = target_dir / (digest + suffix)
        if target.is_symlink(): raise ValueError('symlink_not_allowed')
        if target.exists():
            with target.open('rb') as existing:
                verify, _ = digest_stream(existing)
            if verify != digest: raise ValueError('corrupt_existing_artifact')
        else:
            os.replace(temp_name, target)
            os.chmod(target, 0o600)
            temp_name = None
        if asset is not None:
            from phase35_events import initialize, now, IDENT
            if not all(isinstance(x,str) and IDENT.fullmatch(x) for x in (tenant,asset,deployment)):
                raise ValueError('invalid_deployment_registration')
            conn=sqlite3.connect(str(Path(storage).resolve()/'history.sqlite3'),timeout=15)
            try:
                initialize(conn)
                instance=str(uuid.uuid5(uuid.NAMESPACE_URL, 'phase35-deploy:'+tenant+':'+asset+':'+deployment))
                timestamp=now()
                conn.execute('INSERT OR IGNORE INTO phase35_instances VALUES (?,?,?,?,?)',
                             (tenant,asset,instance,deployment,timestamp))
                # Trust is operator-controlled (not remote Agent input).
                source='registered:sha256:'+digest
                name=Path(entry if entry else filename).name[:512]
                conn.execute("""INSERT OR IGNORE INTO phase35_artifacts
                    (tenant,asset,instance_id,origin_key,deployment_id,source,revision,class_loader,sha256,name,purl,loaded_classes,preloaded_classes,discovered_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (tenant,asset,instance,'deployment:'+digest,deployment,source,1,'deployment',digest,name,None,0,0,timestamp))
                conn.commit()
            finally:conn.close()
        return {'sha256':digest,'bytes':total,'path':str(target)}
    finally:
        if temp_name and os.path.exists(temp_name):os.unlink(temp_name)


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--storage',default='collected')
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument('--file');group.add_argument('--archive')
    p.add_argument('--entry',help='Exact nested ZIP entry, e.g. BOOT-INF/lib/foo.jar')
    p.add_argument('--expected-sha256')
    p.add_argument('--tenant',help='Optional explicit deployment source tenant')
    p.add_argument('--asset-id',help='Optional explicit deployment asset')
    p.add_argument('--deployment-id',help='Optional explicit deployment revision')
    a=p.parse_args()
    if a.archive and not a.entry:p.error('--entry is required with --archive')
    if a.file and a.entry:p.error('--entry only permitted with --archive')
    if any(x is not None for x in (a.tenant,a.asset_id,a.deployment_id)) and not all(x is not None for x in (a.tenant,a.asset_id,a.deployment_id)):
        p.error('--tenant, --asset-id and --deployment-id must be supplied together')
    result=register(a.storage,filename=a.file,archive=a.archive,entry=a.entry,expected=a.expected_sha256,
                    tenant=a.tenant,asset=a.asset_id,deployment=a.deployment_id)
    print('Registered',result['sha256'],result['bytes'],'bytes')

if __name__=='__main__':main()

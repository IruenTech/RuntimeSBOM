#!/usr/bin/env python3
"""Phase35: scan registered content-addressed JAR/WAR bytes with Syft on server.

No syft call occurs in Agent or HTTP handler. One immutable SBOM per digest,
shared among authorized asset references. Each Syft invocation has bounded time.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

try:
    from phase35_events import initialize, now
except ImportError:
    from collector.phase35_events import initialize, now

MAX_SBOM_BYTES = 8 * 1024 * 1024


def syft_argv(syft):
    """Normalize an executable or explicit argument vector without invoking a shell.

    Production: ``syft`` or a path to ``syft.exe``.
    Unit tests: ``[sys.executable, 'syft-mock.py']`` on Windows and Linux.
    """
    if isinstance(syft, (str, os.PathLike)):
        prefix = [os.fspath(syft)]
    elif isinstance(syft, (list, tuple)):
        prefix = [os.fspath(arg) if isinstance(arg, (str, os.PathLike)) else '' for arg in syft]
    else:
        prefix = []
    if not prefix or any(not arg for arg in prefix):
        raise ValueError('invalid_syft_command')
    return prefix


def file_sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for block in iter(lambda:f.read(128*1024),b''):h.update(block)
    return h.hexdigest()


def run_once(storage, syft='syft', timeout=180):
    syft_command = syft_argv(syft)
    root=Path(storage).resolve()
    conn=sqlite3.connect(str(root/'history.sqlite3'), timeout=15)
    conn.execute('PRAGMA busy_timeout=15000')
    initialize(conn)
    artifacts=root/'phase35_artifacts'/'sha256'
    results=root/'phase35_sboms'
    results.mkdir(parents=True,exist_ok=True)
    # Scans only recorded digests, never submitted paths or arbitrary URLs.
    digests=[r[0] for r in conn.execute('''SELECT DISTINCT a.sha256 FROM phase35_artifacts a
         LEFT JOIN phase35_sbom_cache c ON c.sha256=a.sha256
         WHERE a.sha256 IS NOT NULL AND c.sha256 IS NULL ORDER BY a.sha256''')]
    successful=[]; pending=[]; failures=[]
    for digest in digests:
        base=artifacts/digest[:2]
        artifact=next((base/(digest+ext) for ext in ('.jar','.war','.ear') if (base/(digest+ext)).is_file()),None)
        if artifact is None or artifact.is_symlink():
            pending.append(digest);continue
        if artifact.stat().st_size > 128*1024*1024 or file_sha(artifact)!=digest:
            failures.append({'sha256':digest,'reason':'artifact_integrity_failure'});continue
        fd,tmp=tempfile.mkstemp(prefix='.sbom-',suffix='.json',dir=str(results))
        os.close(fd)
        try:
            # Syft current CLI: syft scan file:/abs/path -o cyclonedx-json=/abs/path
            command=syft_command+['scan','file:'+str(artifact),'-o','cyclonedx-json='+tmp]
            env=os.environ.copy()
            # Best-effort offline cataloging; network must also be restricted by deployment policy.
            env['SYFT_JAVA_USE_NETWORK']='false'
            env['SYFT_CHECK_FOR_APP_UPDATE']='false'
            run=subprocess.run(command,timeout=timeout,capture_output=True,check=False,env=env)
            if run.returncode!=0:
                failures.append({'sha256':digest,'reason':'syft_exit_'+str(run.returncode)});continue
            size=os.path.getsize(tmp)
            if not 2 <= size <= MAX_SBOM_BYTES:
                failures.append({'sha256':digest,'reason':'sbom_size_invalid'});continue
            with open(tmp,'rb') as f:raw=f.read()
            doc=json.loads(raw)
            if not isinstance(doc,dict) or doc.get('bomFormat')!='CycloneDX' or not isinstance(doc.get('components'),list):
                failures.append({'sha256':digest,'reason':'invalid_syft_cyclonedx'});continue
            if file_sha(artifact)!=digest:
                failures.append({'sha256':digest,'reason':'artifact_changed_during_scan'});continue
            output=results/(digest+'.cdx.json')
            if output.is_symlink():raise ValueError('symlink_sbom_not_allowed')
            if not output.exists():os.replace(tmp,output)
            syft_version=subprocess.run(syft_command+['version'],timeout=10,capture_output=True,check=False)
            version=syft_version.stdout.decode('utf-8',errors='replace').strip()[:512] if syft_version.returncode==0 else 'unavailable'
            output_hash=file_sha(output)
            conn.execute('INSERT OR IGNORE INTO phase35_sbom_cache VALUES (?,?,?,?,?)',
                         (digest,output_hash,str(output),version,now()))
            conn.commit()
            successful.append(digest)
        except (OSError,ValueError,subprocess.TimeoutExpired) as ex:
            failures.append({'sha256':digest,'reason':type(ex).__name__})
        finally:
            if os.path.exists(tmp):os.unlink(tmp)
    conn.close()
    return {'scanned':successful,'pendingArtifacts':pending,'failures':failures}


def main():
    p=argparse.ArgumentParser();p.add_argument('--storage',default='collected');p.add_argument('--syft',default='syft');p.add_argument('--timeout',type=int,default=180);p.add_argument('--watch',action='store_true');p.add_argument('--poll-seconds',type=int,default=10)
    a=p.parse_args()
    if a.watch and a.poll_seconds<1:p.error('--poll-seconds must be positive')
    while True:
        result=run_once(a.storage,a.syft,a.timeout)
        if result['scanned'] or result['pendingArtifacts'] or result['failures'] or not a.watch:
            print(json.dumps(result,ensure_ascii=False),flush=True)
        if not a.watch:
            if result['failures']:raise SystemExit(1)
            break
        time.sleep(a.poll_seconds)

if __name__=='__main__':main()

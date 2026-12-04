#!/usr/bin/env python3
"""Retain Phase29 durable queue and HTTPS safeguards; change event Content-Type only."""
from pathlib import Path
import argparse

PATH=Path('src/main/java/com/iruen/runtimesbom/CollectorClient.java')

def apply(s):
    if 'u.getPath().equals("/api/v1/runtime/events")' in s:return s
    old='c.setRequestProperty("Content-Type", "application/vnd.cyclonedx+json; version=1.6");'
    new='c.setRequestProperty("Content-Type", u.getPath().equals("/api/v1/runtime/events") ? "application/json" : "application/vnd.cyclonedx+json; version=1.6");'
    if s.count(old)!=1:raise ValueError('Transport anchor mismatch')
    return s.replace(old,new,1)

def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path('.'));p.add_argument('--check',action='store_true');a=p.parse_args()
    path=a.root/PATH;old=path.read_text(encoding='utf-8');new=apply(old)
    if a.check:print('Patch compatible, changes:',old!=new);return
    if new!=old:
        backup=path.with_suffix('.java.phase34.bak')
        if backup.exists():raise ValueError('Existing backup, abort: '+str(backup))
        backup.write_text(old,encoding='utf-8');path.write_text(new,encoding='utf-8')
    print('Phase35 transport', 'applied' if old!=new else 'already present')
if __name__=='__main__':main()

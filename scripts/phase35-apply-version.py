#!/usr/bin/env python3
"""Version-phase separation: never label changed Phase35 Agent as the approved rc16 binary."""
from pathlib import Path
import argparse
PATH=Path('pom.xml')
OLD='<groupId>com.iruen</groupId><artifactId>runtime-sbom-agent</artifactId><version>1.0.0-rc16</version>'
NEW='<groupId>com.iruen</groupId><artifactId>runtime-sbom-agent</artifactId><version>1.0.0-phase35-SNAPSHOT</version>'

def apply(src):
    if NEW in src:return src
    if src.count(OLD)!=1:raise ValueError('Maven project version anchor mismatch')
    return src.replace(OLD,NEW,1)

def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path('.'));p.add_argument('--check',action='store_true');a=p.parse_args()
    path=a.root/PATH;old=path.read_text(encoding='utf-8');new=apply(old)
    if a.check:print('Version patch compatible, changes:',new!=old);return
    if new!=old:
        path.write_text(new,encoding='utf-8')
    print('Phase35 Maven version', 'applied' if old!=new else 'already present')
if __name__=='__main__':main()

#!/usr/bin/env python3
"""Reproducible JDK 11+/Java-8-bytecode WeakReference probe smoke test.

Starts a standalone fixture, not a real Tomcat server; fail if it cannot
observe and reclaim four isolated simulated webapp classloaders.
"""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
LIB='''package org.apache.commons.lang3;
public class StringUtils {
  public static String reverse(String s) {return new StringBuilder(s).reverse().toString();}
}
'''
HARNESS='''import java.net.URL;
import java.net.URLClassLoader;
import java.io.File;
public class LoaderGcSmoke {
 public static class FakeWebappClassLoader extends URLClassLoader {
   FakeWebappClassLoader(URL[] urls) { super(urls, null); }
 }
 public static void main(String[] args) throws Exception {
   URL lib = new File(args[0]).toURI().toURL();
   for (int i=0; i<4; i++) {
     FakeWebappClassLoader loader = new FakeWebappClassLoader(new URL[]{lib});
     Class<?> c=Class.forName("org.apache.commons.lang3.StringUtils",true,loader);
     if (!"cba".equals(c.getMethod("reverse",String.class).invoke(null,"abc")))
       throw new RuntimeException("method failed");
     c=null;
     loader.close();loader=null;
     for(int j=0;j<8;j++){System.gc();Thread.sleep(150);}
   }
   for(int j=0;j<12;j++){System.gc();Thread.sleep(150);}
 }
}
'''

def main():
    with tempfile.TemporaryDirectory(prefix='phase32-probe-') as d:
        root=Path(d);agentclasses=root/'agentclasses';agentclasses.mkdir()
        libsrc=root/'libsrc/org/apache/commons/lang3/StringUtils.java'
        libsrc.parent.mkdir(parents=True)
        libsrc.write_text(LIB)
        libclasses=root/'libclasses';libclasses.mkdir()
        harness=root/'LoaderGcSmoke.java';harness.write_text(HARNESS)
        subprocess.run(['javac','--release','8','-d',str(agentclasses),
                        str(ROOT/'integration/phase32/LoaderGcProbe.java')],check=True,timeout=50)
        subprocess.run(['javac','--release','8','-d',str(libclasses),str(libsrc)],check=True,timeout=50)
        subprocess.run(['javac','--release','8','-d',str(agentclasses),str(harness)],check=True,timeout=50)
        manifest=root/'MANIFEST.MF';manifest.write_text('Manifest-Version: 1.0\nPremain-Class: com.iruen.phase32.LoaderGcProbe\n\n')
        agent=root/'probe.jar'
        subprocess.run(['jar','cfm',str(agent),str(manifest),'-C',str(agentclasses),'.'],check=True,timeout=50)
        proof=root/'probe.json'
        subprocess.run(['java','-javaagent:%s=output=%s'%(agent,proof),
                        '-cp',str(agentclasses),'LoaderGcSmoke',str(libclasses)],check=True,timeout=65)
        state=json.loads(proof.read_text())
        assert state['uniqueLoadersSeen']==4 and state['reclaimedCount']==4 and state['activeCount']==0,state
        print('PHASE32 JAVA PROBE SMOKE PASS: 4 loaders seen, 4 reclaimed, active 0')

if __name__=='__main__':main()

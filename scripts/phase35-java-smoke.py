#!/usr/bin/env python3
"""Compile Phase35 Java Agent with Java-8 bytecode; synthetic ASM stub only for offline test.
Real release MUST be built using the existing Maven ASM 9.7.1 shaded project.
"""
from pathlib import Path
import subprocess
import tempfile
import zipfile
import json
import textwrap

ROOT=Path(__file__).resolve().parents[1]
CORE=ROOT/'src/main/java/com/iruen/runtimesbom'
NAMES=['RuntimeSbomAgent','RuntimeEventReporter','JarMetadata','ResourceResolver','DurableDeliveryQueue',
       'CollectorClient','ObservationQuality','AttributionIndex','Recorder']
STUB='''package com.iruen.runtimesbom;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
final class AsmTransformer implements ClassFileTransformer {
 public byte[] transform(ClassLoader loader,String name,Class<?> type,ProtectionDomain pd,byte[] bytes){return null;}
}
'''
HARNESS='''package com.iruen.runtimesbom;
import java.io.*;
import java.nio.file.*;
import java.util.*;
public final class Phase35Harness {
  public static void main(String[] args) throws Exception {
    File dir = new File(args[0]); File jar = new File(args[1]);
    DurableDeliveryQueue queue = new DurableDeliveryQueue(dir,40,16L*1024*1024);
    String source=jar.toURI().toURL().toExternalForm();
    RuntimeSbomAgent.Origin origin=new RuntimeSbomAgent.Origin(source,null);
    origin.loaded.incrementAndGet();
    RuntimeSbomAgent.origins.put(origin.loaderKey,origin);
    RuntimeEventReporter reporter=new RuntimeEventReporter("tomcat9","deploy-001",queue);
    reporter.flush();
    if(queue.pendingFiles()!=1)throw new AssertionError("initial discovery");
    reporter.flush();
    if(queue.pendingFiles()!=1)throw new AssertionError("unchanged batch must not be emitted");
    RuntimeSbomAgent.hit(origin.loaderKey+"|example.Foo#bar()V");
    reporter.flush();
    if(queue.pendingFiles()!=2)throw new AssertionError("new method event");
    reporter.flush();
    if(queue.pendingFiles()!=2)throw new AssertionError("duplicate event");
    Files.setLastModifiedTime(jar.toPath(),java.nio.file.attribute.FileTime.fromMillis(jar.lastModified()+5000L));
    reporter.flush();
    if(queue.pendingFiles()!=3)throw new AssertionError("artifact file changed");
    int found=0;
    for(File f:dir.listFiles()) {
      String s=new String(Files.readAllBytes(f.toPath()),"UTF-8");
      if(s.contains("\\\"bomFormat\\\""))throw new AssertionError("Agent must not generate SBOM");
      if(s.contains("ARTIFACT_DISCOVERED") && s.contains("METHOD_ACTIVITY"))found++;
    }
    System.out.println("PHASE35 JAVA8 EVENT SMOKE PASS; batches="+reporter.batchesEnqueued());
  }
}
'''

def main():
    with tempfile.TemporaryDirectory() as d:
        d=Path(d); src=d/'src'; src.mkdir(); classes=d/'classes';classes.mkdir()
        (src/'AsmTransformer.java').write_text(STUB)
        (src/'Phase35Harness.java').write_text(HARNESS)
        files=[str(CORE/(n+'.java')) for n in NAMES]+[str(src/'AsmTransformer.java'),str(src/'Phase35Harness.java')]
        subprocess.run(['javac','--release','8','-d',str(classes)]+files,check=True)
        jar=d/'foo.jar'
        with zipfile.ZipFile(jar,'w') as z:
            z.writestr('META-INF/maven/example/foo/pom.properties','groupId=example\nartifactId=foo\nversion=1.0\n')
        spool=d/'spool';subprocess.run(['java','-cp',str(classes),'com.iruen.runtimesbom.Phase35Harness',str(spool),str(jar)],check=True)

if __name__=='__main__':main()

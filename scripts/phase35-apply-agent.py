#!/usr/bin/env python3
"""Generate Phase35 source change from an existing Phase29+ RuntimeSbomAgent.java.
Always save backup before applying. Idempotent. Fails closed if anchors differ.
"""
from pathlib import Path
import argparse

PATH = Path('src/main/java/com/iruen/runtimesbom/RuntimeSbomAgent.java')


def apply(source):
    if 'static volatile String pipeline="events";' in source:
        return source
    anchors = [
        ('static volatile int interval=30;', 'static volatile int interval=30;\n  static volatile String pipeline="events"; // Phase35 default; use pipeline=legacy for pre-35 behavior\n  static volatile int eventFlushSeconds=5;\n  static volatile String deploymentId="default";\n  static volatile RuntimeEventReporter eventReporter;'),
        ('if("interval".equals(key))try{interval=Math.max(0,Integer.parseInt(value));}catch(NumberFormatException ignored){}',
         'if("interval".equals(key))try{interval=Math.max(0,Integer.parseInt(value));}catch(NumberFormatException ignored){}\n      if("pipeline".equals(key) && ("events".equals(value)||"legacy".equals(value)))pipeline=value;\n      if("deploymentId".equals(key) && value.matches("[a-zA-Z0-9._:-]{1,128}"))deploymentId=value;\n      if("eventFlushSeconds".equals(key))try{eventFlushSeconds=Math.max(1,Math.min(300,Integer.parseInt(value)));}catch(NumberFormatException ignored){}'),
        ('    if(!collectorUrl.isEmpty()){\n      try{deliveryQueue=',
         '    if("events".equals(pipeline) && collectorUrl.isEmpty())\n      System.err.println("[RuntimeSBOM] events pipeline needs collectorUrl; no event spool available");\n    if(!collectorUrl.isEmpty()){\n      try{deliveryQueue='),
        ('new File(queueDir.isEmpty()?output+".spool":queueDir)',
         'new File(queueDir.isEmpty()?("events".equals(pipeline)?"runtime-sbom-events.spool":output+".spool"):queueDir)'),
        ('Runtime.getRuntime().addShutdownHook(new Thread(new Runnable(){public void run(){write();drainDeliveryQueue(true);}},"runtime-sbom-shutdown"));',
         'if("events".equals(pipeline)){\n      eventReporter=new RuntimeEventReporter(assetId,deploymentId,deliveryQueue);\n      Runtime.getRuntime().addShutdownHook(new Thread(new Runnable(){public void run(){eventReporter.flush();drainDeliveryQueue(true);}},"runtime-sbom-shutdown"));\n      ScheduledExecutorService events=Executors.newSingleThreadScheduledExecutor(new ThreadFactory(){\n        public Thread newThread(Runnable r){Thread t=new Thread(r,"runtime-sbom-event-worker");t.setDaemon(true);return t;}\n      });\n      events.scheduleWithFixedDelay(new Runnable(){public void run(){eventReporter.flush();}},0,eventFlushSeconds,TimeUnit.SECONDS);\n    }else{\n      Runtime.getRuntime().addShutdownHook(new Thread(new Runnable(){public void run(){write();drainDeliveryQueue(true);}},"runtime-sbom-shutdown"));\n    }'),
        ('if(interval>0){ScheduledExecutorService ex=', 'if("legacy".equals(pipeline) && interval>0){ScheduledExecutorService ex='),
        ('System.err.println("[RuntimeSBOM] Phase23 ASM configured, methodTrace="+trackMethods+", output="+output);',
         'System.err.println("[RuntimeSBOM] Phase35 pipeline="+pipeline+", methodTrace="+trackMethods+", output="+output);'),
    ]
    for old, new in anchors:
        if source.count(old) != 1:
            raise ValueError('Anchor mismatch; refuse to overwrite existing source: ' + old[:80])
        source = source.replace(old, new, 1)
    return source


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--root',type=Path,default=Path('.'))
    p.add_argument('--check',action='store_true')
    a=p.parse_args()
    path=a.root/PATH
    original=path.read_text(encoding='utf-8')
    modified=apply(original)
    if a.check:
        print('Patch compatible, changes:', modified!=original)
        return
    if modified!=original:
        backup=path.with_suffix('.java.phase34.bak')
        if backup.exists(): raise ValueError('Existing backup, abort to avoid overwriting: '+str(backup))
        backup.write_text(original,encoding='utf-8')
        path.write_text(modified,encoding='utf-8')
    print('Phase35 event pipeline', 'applied' if modified!=original else 'already present')

if __name__=='__main__': main()

package com.iruen.phase32;

import java.io.IOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.AtomicMoveNotSupportedException;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/** Staging-only, read-only classloader GC observer. Does NOT hold a strong ClassLoader reference. */
public final class LoaderGcProbe {
    private static final ReferenceQueue<ClassLoader> QUEUE = new ReferenceQueue<ClassLoader>();
    private static final List<LoaderRef> REFS = new ArrayList<LoaderRef>();
    private static final AtomicLong SEQ = new AtomicLong();
    private static volatile Path output;
    private static volatile long observed;
    private static volatile long reclaimed;
    private static final String TARGET = "org/apache/commons/lang3/StringUtils";

    private LoaderGcProbe() {}

    private static final class LoaderRef extends WeakReference<ClassLoader> {
        final long id;
        final String identityHex;
        LoaderRef(ClassLoader loader) {
            super(loader, QUEUE);
            this.id = SEQ.incrementAndGet();
            this.identityHex = Integer.toHexString(System.identityHashCode(loader));
        }
    }

    public static void premain(String agentArgs, Instrumentation inst) {
        if (agentArgs == null || !agentArgs.startsWith("output=")) {
            throw new IllegalArgumentException("Phase32 probe requires output=/absolute/path/probe.json");
        }
        Path parsed = Paths.get(agentArgs.substring("output=".length())).toAbsolutePath();
        output = parsed;
        inst.addTransformer(new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader, String name, Class<?> redefinedClass,
                                    ProtectionDomain domain, byte[] bytes) {
                if (TARGET.equals(name) && loader != null &&
                    loader.getClass().getName().contains("WebappClassLoader")) {
                    observe(loader);
                }
                return null;
            }
        }, false);
        Thread writer = new Thread(new Runnable() {
            @Override public void run() {
                while (true) {
                    try { flush(); } catch (Exception e) {
                        System.err.println("[Phase32Probe] output error: " + e);
                    }
                    try { Thread.sleep(500L); } catch (InterruptedException e) { return; }
                }
            }
        }, "phase32-weak-classloader-probe");
        writer.setDaemon(true);
        writer.start();
    }

    private static synchronized void observe(ClassLoader loader) {
        observed++;
        collect();
        for (LoaderRef ref : REFS) {
            if (ref.get() == loader) return;
        }
        REFS.add(new LoaderRef(loader));
    }

    private static void collect() {
        Reference<? extends ClassLoader> ref;
        while ((ref = QUEUE.poll()) != null) reclaimed++;
    }

    private static synchronized void flush() throws IOException {
        collect();
        if (output == null) return;
        List<String> activeHashes = new ArrayList<String>();
        long active = 0;
        for (LoaderRef ref : REFS) {
            if (ref.get() != null) {
                active++;
                activeHashes.add("\"" + ref.identityHex + "\"");
            }
        }
        String json = "{\"phase\":32,\"probe\":\"WEAK_REFERENCE_QUEUE\"," +
                "\"targetClass\":\"" + TARGET.replace('/', '.') + "\"," +
                "\"uniqueLoadersSeen\":" + REFS.size() + "," +
                "\"targetClassEvents\":" + observed + "," +
                "\"reclaimedCount\":" + reclaimed + "," +
                "\"activeCount\":" + active + "," +
                "\"activeIdentityHashes\":[" + String.join(",", activeHashes) + "]}\n";
        Path parent = output.getParent();
        if (parent != null) Files.createDirectories(parent);
        Path temp = output.resolveSibling(output.getFileName().toString() + ".tmp");
        Files.write(temp, json.getBytes(StandardCharsets.UTF_8));
        try { Files.move(temp, output, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
        catch (AtomicMoveNotSupportedException e) {
            Files.move(temp, output, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}

package com.iruen.runtimesbom;

import java.io.*;
import java.nio.file.*;
import java.net.URI;
import java.util.*;

/** Phase35: bounded, change-only evidence batches. NEVER writes a CycloneDX SBOM.
 * Runs only on the observation worker, never on an instrumented application thread.
 * Delivery is at-least-once; counters are cumulative for idempotent replay.
 */
final class RuntimeEventReporter {
  static final int MAX_BATCH_EVENTS = 100;
  final String instanceId = UUID.randomUUID().toString();
  final String assetId, deploymentId;
  final DurableDeliveryQueue queue;
  private final Map<String, String> sentOriginStamps = new HashMap<String, String>();
  private final Map<String, Integer> sentOriginRevisions = new HashMap<String, Integer>();
  private final Map<String, Long> sentMethodCounts = new HashMap<String, Long>();
  private final Map<String, JarMetadata> metadataBySource = new HashMap<String, JarMetadata>();
  private boolean started = false;
  private long batches = 0;

  RuntimeEventReporter(String asset, String deployment, DurableDeliveryQueue queue) {
    this.assetId = asset;
    this.deploymentId = deployment;
    this.queue = queue;
  }

  synchronized void flush() {
    if (queue == null) return; // fail open: never pretend delivery succeeded
    try {
      List<String> payload = new ArrayList<String>();
      Map<String, String> newOriginStamps = new LinkedHashMap<String, String>();
      Map<String, Integer> newOriginRevisions = new LinkedHashMap<String, Integer>();
      Map<String, Long> changedMethods = new LinkedHashMap<String, Long>();
      if (!started) payload.add("{\"type\":\"DEPLOYMENT_STARTED\"}");
      List<RuntimeSbomAgent.Origin> origins = new ArrayList<RuntimeSbomAgent.Origin>(RuntimeSbomAgent.origins.values());
      Collections.sort(origins, new Comparator<RuntimeSbomAgent.Origin>() {
        public int compare(RuntimeSbomAgent.Origin a, RuntimeSbomAgent.Origin b) {
          return a.loaderKey.compareTo(b.loaderKey);
        }
      });
      for (RuntimeSbomAgent.Origin origin : origins) {
        if (payload.size() >= MAX_BATCH_EVENTS) break;
        if (origin.loaded.get() == 0 && origin.preloaded.get() == 0) continue;
        String currentStamp = sourceStamp(origin.source);
        if (currentStamp.equals(sentOriginStamps.get(origin.loaderKey))) continue;
        if (sentOriginStamps.containsKey(origin.loaderKey)) metadataBySource.remove(origin.source);
        int revision = sentOriginRevisions.containsKey(origin.loaderKey) ? sentOriginRevisions.get(origin.loaderKey) + 1 : 1;
        if (!valid(origin.source, 4096) || !valid(origin.loaderKey, 5000)) continue;
        JarMetadata m = metadataBySource.get(origin.source);
        if (m == null) {
          m = JarMetadata.resolve(origin.source); // only on worker, cached once per source
          metadataBySource.put(origin.source, m);
        }
        StringBuilder e = new StringBuilder(600);
        e.append("{\"type\":\"ARTIFACT_DISCOVERED\",\"source\":"); quote(e, origin.source);
        e.append(",\"originKey\":"); quote(e, origin.loaderKey);
        e.append(",\"classLoader\":"); quote(e, origin.loader);
        e.append(",\"revision\":").append(revision);
        e.append(",\"loadedClasses\":").append(origin.loaded.get());
        e.append(",\"preloadedClasses\":").append(origin.preloaded.get());
        e.append(",\"name\":"); quote(e, m.name);
        if (m.sha256 != null && m.sha256.matches("[a-f0-9]{64}")) {
          e.append(",\"sha256\":"); quote(e, m.sha256);
        }
        if (m.group != null && m.version != null) {
          e.append(",\"purl\":"); quote(e, "pkg:maven/" + m.group + "/" + m.name + "@" + m.version);
        }
        e.append('}');
        payload.add(e.toString()); newOriginStamps.put(origin.loaderKey, currentStamp);
        newOriginRevisions.put(origin.loaderKey, Integer.valueOf(revision));
      }
      Map<String, Long> observed = RuntimeSbomAgent.eventSnapshot();
      for (Map.Entry<String, Long> entry : observed.entrySet()) {
        if (payload.size() >= MAX_BATCH_EVENTS) break;
        String signature = entry.getKey();
        long total = entry.getValue().longValue();
        if (total <= 0L || (sentMethodCounts.containsKey(signature) && total <= sentMethodCounts.get(signature).longValue())) continue;
        int separator = signature.lastIndexOf('|');
        if (separator <= 0 || !valid(signature, 8192)) continue;
        String originKey = signature.substring(0, separator);
        StringBuilder e = new StringBuilder(400);
        e.append("{\"type\":\"METHOD_ACTIVITY\",\"originKey\":"); quote(e, originKey);
        e.append(",\"signature\":"); quote(e, signature);
        e.append(",\"cumulativeCount\":").append(total).append('}');
        payload.add(e.toString()); changedMethods.put(signature, Long.valueOf(total));
      }
      if (payload.size() == 0) return;
      StringBuilder b = new StringBuilder(32768);
      b.append("{\"schemaVersion\":1,\"instanceId\":"); quote(b, instanceId);
      b.append(",\"agentVersion\":\"phase35-dev\"");
      b.append(",\"assetId\":"); quote(b, assetId);
      b.append(",\"deploymentId\":"); quote(b, deploymentId);
      b.append(",\"events\":[");
      for (int i = 0; i < payload.size(); i++) { if (i > 0) b.append(','); b.append(payload.get(i)); }
      b.append("]}");
      File temp = null;
      try {
        temp = File.createTempFile("runtimesbom-event-", ".json");
        try (Writer writer = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(temp), "UTF-8"))) {
          writer.write(b.toString());
        }
        // Do not mark events sent until durable queue has acknowledged the batch.
        if (queue.enqueue(temp, assetId)) {
          started = true;
          sentOriginStamps.putAll(newOriginStamps);
          sentOriginRevisions.putAll(newOriginRevisions);
          sentMethodCounts.putAll(changedMethods);
          batches++;
        }
      } finally { if (temp != null && !temp.delete()) temp.deleteOnExit(); }
    } catch (Throwable ex) { // never break application execution
      System.err.println("[RuntimeSBOM] event flush failed: " + ex.getClass().getSimpleName());
    }
  }

  /** Metadata stat only; expensive SHA-256 hashing remains on first discovery/change. */
  static String sourceStamp(String source) {
    try {
      String location = source;
      while (location.startsWith("jar:")) location = location.substring(4);
      if (location.startsWith("nested:")) {
        String nested = location.substring(7);
        int boundary = nested.indexOf("/!");
        if (boundary < 0) return "unknown";
        location = "file:" + nested.substring(0, boundary);
      }
      int bang = location.indexOf("!/");
      if (bang >= 0) location = location.substring(0, bang);
      if (!location.startsWith("file:")) return "unknown";
      File target = new File(new URI(location));
      if (!target.isFile()) return "unknown";
      return target.length() + ":" + target.lastModified();
    } catch (Exception ignored) { return "unknown"; }
  }

  long batchesEnqueued() { return batches; }
  static boolean valid(String s, int max) { return s != null && !s.isEmpty() && s.length() <= max; }
  static void quote(StringBuilder s, String v) {
    s.append('"');
    if (v != null) for (int i = 0; i < v.length(); i++) {
      char c = v.charAt(i);
      if (c == '"' || c == '\\') s.append('\\').append(c);
      else if (c == '\n') s.append("\\n");
      else if (c == '\r') s.append("\\r");
      else if (c == '\t') s.append("\\t");
      else if (c < 32) { String h = Integer.toHexString(c); s.append("\\u"); for (int j = h.length(); j < 4; j++) s.append('0'); s.append(h); }
      else s.append(c);
    }
    s.append('"');
  }
}

package zombie4j.agent;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.net.InetAddress;
import java.net.URL;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.stream.Collectors;
import zombie4j.Inventory;
import zombie4j.Inventory.JarInfo;

/**
 * Records which classes your application actually loads, and what every JAR on the class path
 * ships, so the difference (the zombies) can be computed later.
 *
 * <p>Usage: {@code -javaagent:zombie4j.jar=out=zombie.ndjson,service=orders}
 *
 * <p>Arguments, comma separated, all optional:
 * <ul>
 *   <li>{@code out} NDJSON file to append to (default {@code zombie4j-<pid>.ndjson}; "none" to disable)</li>
 *   <li>{@code otlp} OTLP/HTTP base endpoint, e.g. {@code http://localhost:4318}
 *       (default: {@code OTEL_EXPORTER_OTLP_ENDPOINT})</li>
 *   <li>{@code headers} OTLP headers as {@code k=v;k=v} (default: {@code OTEL_EXPORTER_OTLP_HEADERS})</li>
 *   <li>{@code service} service name (default: {@code OTEL_SERVICE_NAME}, else "unknown")</li>
 *   <li>{@code instance} instance id (default: host:pid)</li>
 *   <li>{@code flush} seconds between flushes (default 30)</li>
 *   <li>{@code shipped} emit one event per shipped class (default true for files, false for OTLP-only)</li>
 *   <li>{@code jit} watch JFR compilation events for watched JDK code such as the Java4Shell decoder (default true)</li>
 * </ul>
 *
 * <p>The transformer never changes bytecode: it returns null, so the JIT sees the same code it
 * would without the agent. The only cost is one hash-set lookup per class load.
 */
public final class ZombieAgent {

    public static final String VERSION = "0.1.0";

    private ZombieAgent() {
    }

    public static void premain(String args, Instrumentation inst) {
        start(args, inst);
    }

    public static void agentmain(String args, Instrumentation inst) {
        start(args, inst);
    }

    private static void start(String args, Instrumentation inst) {
        try {
            Recorder recorder = new Recorder(parse(args));
            inst.addTransformer(new Transformer(recorder), false);
            for (Class<?> c : inst.getAllLoadedClasses()) {
                if (!c.isArray() && !c.isPrimitive() && !c.isHidden()) {
                    recorder.onLoad(c.getName().replace('.', '/'), location(c.getProtectionDomain()));
                }
            }
            recorder.start();
            if (!"false".equals(parse(args).get("jit"))) {
                JitWatch.start(recorder);
            }
        } catch (Throwable t) {
            System.err.println("[zombie4j] failed to start, application continues: " + t);
        }
    }

    static Map<String, String> parse(String args) {
        Map<String, String> cfg = new LinkedHashMap<>();
        if (args != null) {
            for (String part : args.split(",")) {
                int eq = part.indexOf('=');
                if (eq > 0) {
                    cfg.put(part.substring(0, eq).trim(), part.substring(eq + 1).trim());
                }
            }
        }
        return cfg;
    }

    static String location(ProtectionDomain pd) {
        if (pd == null) {
            return null;
        }
        CodeSource cs = pd.getCodeSource();
        if (cs == null) {
            return null;
        }
        URL url = cs.getLocation();
        return url == null ? null : url.toString();
    }

    /** Observes class loading without touching bytecode. */
    private static final class Transformer implements ClassFileTransformer {
        private final Recorder recorder;

        Transformer(Recorder recorder) {
            this.recorder = recorder;
        }

        @Override
        public byte[] transform(ClassLoader loader, String className, Class<?> redefined,
                ProtectionDomain pd, byte[] bytes) {
            if (className != null && redefined == null) {
                try {
                    recorder.onLoad(className, location(pd), true);
                } catch (Throwable ignored) {
                    // Never break class loading.
                }
            }
            return null;
        }
    }

    /** Buffers load events and turns them into inventory and usage events in the background. */
    static final class Recorder implements Runnable {
        private final Set<String> seen = ConcurrentHashMap.newKeySet();
        private final ConcurrentLinkedQueue<String[]> pending = new ConcurrentLinkedQueue<>();
        private final Map<String, JarInfo> jars = new ConcurrentHashMap<>();
        private final List<Sink> sinks = new ArrayList<>();
        private final String service;
        private final String instance;
        private final long flushMillis;
        private final boolean shipped;
        private boolean runtimeSent;

        Recorder(Map<String, String> cfg) throws Exception {
            String pid = String.valueOf(ProcessHandle.current().pid());
            String host;
            try {
                host = InetAddress.getLocalHost().getHostName();
            } catch (Exception e) {
                host = "localhost";
            }
            service = cfg.getOrDefault("service",
                    envOr("OTEL_SERVICE_NAME", "unknown"));
            instance = cfg.getOrDefault("instance", host + ":" + pid);
            flushMillis = Long.parseLong(cfg.getOrDefault("flush", "30")) * 1000L;

            String out = cfg.getOrDefault("out", "zombie4j-" + pid + ".ndjson");
            if (!"none".equals(out)) {
                sinks.add(new Sink.Ndjson(Path.of(out)));
            }
            String otlp = cfg.getOrDefault("otlp", System.getenv("OTEL_EXPORTER_OTLP_ENDPOINT"));
            if (otlp != null && !otlp.isBlank()) {
                Map<String, String> res = new LinkedHashMap<>();
                res.put("service.name", service);
                res.put("service.instance.id", instance);
                res.put("host.name", host);
                res.put("telemetry.sdk.name", "zombie4j");
                res.put("telemetry.sdk.version", VERSION);
                sinks.add(new Sink.Otlp(otlp,
                        cfg.getOrDefault("headers", System.getenv("OTEL_EXPORTER_OTLP_HEADERS")),
                        res));
            }
            boolean fileSink = sinks.stream().anyMatch(s -> s instanceof Sink.Ndjson);
            shipped = Boolean.parseBoolean(cfg.getOrDefault("shipped", String.valueOf(fileSink)));
        }

        private static String envOr(String key, String fallback) {
            String v = System.getenv(key);
            return v == null || v.isBlank() ? fallback : v;
        }

        void onLoad(String className, String location) {
            onLoad(className, location, false);
        }

        /**
         * Records a class load. JDK classes are ignored unless they are on the watch list
         * (code paths with known runtime CVEs, such as Java4Shell's Base64 decoder); for those,
         * the first application or library frame that triggered the load is kept as the caller.
         */
        void onLoad(String className, String location, boolean fromTransformer) {
            if (className.startsWith("zombie4j/")) {
                return;
            }
            if (location == null) {
                if (!JitWatch.WATCHED.contains(className) || !seen.add("jdk!" + className)) {
                    return;
                }
                String caller = fromTransformer ? caller() : "loaded before the agent started";
                pending.add(new String[] {className, "jdk", Long.toString(System.currentTimeMillis()), caller});
                return;
            }
            if (seen.add(location + '!' + className)) {
                pending.add(new String[] {className, location, Long.toString(System.currentTimeMillis()), null});
            }
        }

        /** The first frames outside the JDK on the current stack: who triggered the load. */
        private static String caller() {
            return StackWalker.getInstance().walk(s -> s
                    .map(f -> f.getClassName() + "." + f.getMethodName())
                    .filter(n -> !n.startsWith("java.") && !n.startsWith("jdk.")
                            && !n.startsWith("sun.") && !n.startsWith("zombie4j."))
                    .limit(3)
                    .collect(Collectors.joining(" < ")));
        }

        private final ConcurrentLinkedQueue<Map<String, Object>> jit = new ConcurrentLinkedQueue<>();

        /** Called by JitWatch when C2 compiles a watched method. */
        void onJit(String className, String method, int level) {
            if (seen.add("jit!" + className + "." + method + "@" + level)) {
                Map<String, Object> e = base("jit", System.currentTimeMillis());
                e.put("class", className);
                e.put("method", method);
                e.put("compileLevel", level);
                jit.add(e);
            }
        }

        void start() {
            Thread t = new Thread(this, "zombie4j-flusher");
            t.setDaemon(true);
            t.start();
            Runtime.getRuntime().addShutdownHook(new Thread(this::flush, "zombie4j-shutdown"));
        }

        @Override
        public void run() {
            while (true) {
                try {
                    Thread.sleep(flushMillis);
                } catch (InterruptedException e) {
                    return;
                }
                flush();
            }
        }

        synchronized void flush() {
            List<Map<String, Object>> events = new ArrayList<>();
            if (!runtimeSent) {
                events.add(runtimeEvent());
                runtimeSent = true;
            }
            Map<String, Object> j;
            while ((j = jit.poll()) != null) {
                events.add(j);
            }
            String[] p;
            while ((p = pending.poll()) != null) {
                if ("jdk".equals(p[1])) {
                    Map<String, Object> e = base("loaded", Long.parseLong(p[2]));
                    e.put("sha1", "jdk");
                    e.put("artifactId", "java.base");
                    e.put("class", p[0]);
                    e.put("caller", p[3]);
                    events.add(e);
                    continue;
                }
                JarInfo jar = jar(p[1], events);
                Map<String, Object> e = base("loaded", Long.parseLong(p[2]));
                e.put("sha1", jar == null ? null : jar.sha1());
                e.put("artifactId", jar == null ? null : jar.artifactId());
                e.put("class", p[0]);
                events.add(e);
            }
            if (events.isEmpty()) {
                return;
            }
            for (Sink s : sinks) {
                try {
                    s.write(events);
                } catch (Exception ex) {
                    System.err.println("[zombie4j] sink failed: " + ex);
                }
            }
        }

        /** Inventories a code source the first time it is seen, adding JAR and shipped events. */
        private JarInfo jar(String location, List<Map<String, Object>> events) {
            JarInfo known = jars.get(location);
            if (known != null) {
                return known;
            }
            try {
                JarInfo info = Inventory.scan(location);
                jars.put(location, info);
                Map<String, Object> e = base("jar", System.currentTimeMillis());
                e.put("sha1", info.sha1());
                e.put("location", info.location());
                e.put("groupId", info.groupId());
                e.put("artifactId", info.artifactId());
                e.put("version", info.version());
                e.put("classCount", info.classes().size());
                events.add(e);
                if (shipped) {
                    for (String c : info.classes()) {
                        Map<String, Object> s = new LinkedHashMap<>();
                        s.put("type", "shipped");
                        s.put("sha1", info.sha1());
                        s.put("class", c);
                        events.add(s);
                    }
                }
                return info;
            } catch (Exception ex) {
                System.err.println("[zombie4j] cannot inventory " + location + ": " + ex);
                jars.put(location, new JarInfo("unknown", location, null, location, null, List.of()));
                return jars.get(location);
            }
        }

        private Map<String, Object> runtimeEvent() {
            Map<String, Object> e = base("runtime", System.currentTimeMillis());
            e.put("javaVersion", System.getProperty("java.version"));
            e.put("javaVendor", System.getProperty("java.vendor"));
            e.put("vmName", System.getProperty("java.vm.name"));
            e.put("vmVendor", System.getProperty("java.vm.vendor"));
            e.put("vendorVersion", System.getProperty("java.vendor.version"));
            Runtime.Version v = Runtime.version();
            e.put("runtimeVersion", v.toString());
            e.put("javaFeature", v.feature());
            e.put("javaUpdate", v.update());
            e.put("javaPatch", v.patch());
            e.put("osArch", System.getProperty("os.arch"));
            // Java4Shell (CVE-2026-114938) needs all four CPU features below and the
            // Base64 intrinsic switched on; read both from where the JVM itself sees them.
            e.put("cpuAvx512Vbmi", JitWatch.cpuHasAvx512Vbmi());
            e.put("useAVX", JitWatch.vmOption("UseAVX"));
            e.put("useBase64Intrinsics", JitWatch.vmOption("UseBASE64Intrinsics"));
            e.put("gc", ManagementFactory.getGarbageCollectorMXBeans().stream()
                    .map(GarbageCollectorMXBean::getName).collect(Collectors.joining(" + ")));
            // Only flag names, never values: JVM arguments often carry secrets.
            e.put("jvmFlags", ManagementFactory.getRuntimeMXBean().getInputArguments().stream()
                    .filter(a -> a.startsWith("-XX:"))
                    .map(a -> a.split("=", 2)[0])
                    .collect(Collectors.joining(" ")));
            return e;
        }

        private Map<String, Object> base(String type, long ts) {
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("type", type);
            e.put("ts", ts);
            e.put("service", service);
            e.put("instance", instance);
            return e;
        }
    }
}

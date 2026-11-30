package zombie4j.agent;

import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Watches JDK code paths that carry runtime CVEs.
 *
 * <p>Java4Shell (CVE-2026-114938) is a heap out-of-bounds write in HotSpot's AVX-512 Base64
 * decoder. It is only reachable when four things hold at once: a vulnerable JDK build, an x86-64
 * CPU with AVX-512 VBMI, the Base64 intrinsic switched on, and attacker input reaching
 * {@code java.util.Base64.Decoder} after C2 has compiled it. A scanner reading files sees the
 * first; this class reports the other three from inside the running JVM.
 */
final class JitWatch {

    /** JDK classes recorded when they load, with the first non-JDK caller. */
    static final Set<String> WATCHED = Set.of(
            "java/util/Base64$Decoder",
            "java/util/Base64$DecInputStream");

    private static final String WATCHED_TYPE = "java.util.Base64$Decoder";

    private JitWatch() {
    }

    /**
     * Streams JFR compilation events and reports C2 (level 4) compilations of watched methods:
     * the moment the vulnerable intrinsic can be in play. Needs the jdk.jfr module; without it
     * the agent carries on without JIT evidence.
     */
    static void start(ZombieAgent.Recorder recorder) {
        try {
            // In its own class, so a runtime without the jdk.jfr module only loses JIT evidence.
            JfrCompilations.start(recorder, WATCHED_TYPE);
        } catch (Throwable t) {
            System.err.println("[zombie4j] JIT watch unavailable: " + t);
        }
    }

    /** Reads a HotSpot flag's effective value, or null if this JVM doesn't have it. */
    static String vmOption(String name) {
        try {
            return ManagementFactory.getPlatformMXBean(
                    com.sun.management.HotSpotDiagnosticMXBean.class).getVMOption(name).getValue();
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * True if the CPU reports avx512f, avx512bw, avx512vbmi and bmi2; false if it lacks any;
     * null where it can't be read (non-Linux), so the report says "unknown" instead of guessing.
     */
    static Boolean cpuHasAvx512Vbmi() {
        String arch = System.getProperty("os.arch", "");
        if (!arch.equals("amd64") && !arch.equals("x86_64")) {
            return Boolean.FALSE; // ARM64 and others are not affected
        }
        try {
            Path cpuinfo = Path.of("/proc/cpuinfo");
            if (!Files.isReadable(cpuinfo)) {
                return null;
            }
            for (String line : Files.readAllLines(cpuinfo)) {
                if (line.startsWith("flags")) {
                    Set<String> flags = new HashSet<>(Arrays.asList(
                            line.substring(line.indexOf(':') + 1).trim().split("\\s+")));
                    return flags.containsAll(List.of("avx512f", "avx512bw", "avx512vbmi", "bmi2"));
                }
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }
}

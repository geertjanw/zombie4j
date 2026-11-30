package zombie4j.agent;

import java.time.Duration;
import jdk.jfr.consumer.RecordedMethod;
import jdk.jfr.consumer.RecordingStream;

/** Streams JFR compilation events; reports C2 compilations of one watched type. */
final class JfrCompilations {

    private JfrCompilations() {
    }

    static void start(ZombieAgent.Recorder recorder, String watchedType) {
        RecordingStream rs = new RecordingStream();
        rs.enable("jdk.Compilation").withThreshold(Duration.ZERO);
        rs.onEvent("jdk.Compilation", e -> {
            RecordedMethod m = e.getValue("method");
            if (m != null && watchedType.equals(m.getType().getName())) {
                int level = ((Number) e.getValue("compileLevel")).intValue();
                if (level == 4) {
                    recorder.onJit(m.getType().getName(), m.getName(), level);
                }
            }
        });
        // startAsync() would run on a non-daemon thread and keep the JVM alive after main
        // returns; a daemon thread of our own lets the application exit normally.
        Thread t = new Thread(rs::start, "zombie4j-jit-watch");
        t.setDaemon(true);
        t.start();
    }
}

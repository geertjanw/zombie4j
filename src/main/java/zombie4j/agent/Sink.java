package zombie4j.agent;

import java.io.BufferedWriter;
import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import zombie4j.Json;

/** Where events go: a local NDJSON file, an OTLP/HTTP endpoint, or both. */
interface Sink {

    void write(List<Map<String, Object>> events) throws IOException;

    /** One JSON object per line; the format the DuckDB queries read. */
    final class Ndjson implements Sink {
        private final Path file;

        Ndjson(Path file) throws IOException {
            this.file = file;
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
        }

        @Override
        public synchronized void write(List<Map<String, Object>> events) throws IOException {
            try (BufferedWriter w = Files.newBufferedWriter(file, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                for (Map<String, Object> e : events) {
                    w.write(Json.write(e));
                    w.newLine();
                }
            }
        }
    }

    /** OTLP/HTTP with JSON encoding, sent with the JDK's own HttpClient. */
    final class Otlp implements Sink {
        private static final int BATCH = 1000;
        private final URI endpoint;
        private final Map<String, String> headers;
        private final List<Map<String, Object>> resource;
        private final HttpClient http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5)).build();
        private boolean warned;

        Otlp(String endpoint, String headerSpec, Map<String, String> resourceAttrs) {
            String url = endpoint.endsWith("/v1/logs") ? endpoint
                    : endpoint.replaceAll("/+$", "") + "/v1/logs";
            this.endpoint = URI.create(url);
            this.headers = parseHeaders(headerSpec);
            this.resource = attributes(resourceAttrs);
        }

        /** Accepts "k=v;k=v" (agent arguments) or "k=v,k=v" (OTEL_EXPORTER_OTLP_HEADERS). */
        static Map<String, String> parseHeaders(String spec) {
            Map<String, String> h = new LinkedHashMap<>();
            if (spec == null || spec.isBlank()) {
                return h;
            }
            for (String part : spec.split("[;,]")) {
                int eq = part.indexOf('=');
                if (eq > 0) {
                    h.put(part.substring(0, eq).trim(),
                            URLDecoder.decode(part.substring(eq + 1).trim(),
                                    StandardCharsets.UTF_8));
                }
            }
            return h;
        }

        @Override
        public void write(List<Map<String, Object>> events) {
            for (int i = 0; i < events.size(); i += BATCH) {
                send(events.subList(i, Math.min(events.size(), i + BATCH)));
            }
        }

        private void send(List<Map<String, Object>> events) {
            List<Object> records = new ArrayList<>();
            for (Map<String, Object> e : events) {
                Map<String, Object> rec = new LinkedHashMap<>();
                long ms = e.get("ts") instanceof Number n ? n.longValue()
                        : System.currentTimeMillis();
                rec.put("timeUnixNano", String.valueOf(ms * 1_000_000L));
                rec.put("severityNumber", 9);
                rec.put("severityText", "INFO");
                rec.put("body", Map.of("stringValue", "zombie4j." + e.get("type")));
                Map<String, Object> attrs = new LinkedHashMap<>();
                e.forEach((k, v) -> {
                    if (v != null && !"ts".equals(k)) {
                        attrs.put("zombie4j." + k, v);
                    }
                });
                rec.put("attributes", attributes(attrs));
                records.add(rec);
            }
            Map<String, Object> body = Map.of("resourceLogs", List.of(Map.of(
                    "resource", Map.of("attributes", resource),
                    "scopeLogs", List.of(Map.of(
                            "scope", Map.of("name", "zombie4j", "version", ZombieAgent.VERSION),
                            "logRecords", records)))));
            HttpRequest.Builder req = HttpRequest.newBuilder(endpoint)
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Json.write(body)));
            headers.forEach(req::header);
            try {
                HttpResponse<String> res = http.send(req.build(),
                        HttpResponse.BodyHandlers.ofString());
                if (res.statusCode() >= 300) {
                    warn("OTLP export got HTTP " + res.statusCode() + ": " + res.body());
                }
            } catch (Exception ex) {
                warn("OTLP export failed: " + ex);
            }
        }

        private void warn(String msg) {
            if (!warned) {
                warned = true;
                System.err.println("[zombie4j] " + msg + " (further errors suppressed)");
            }
        }

        private static List<Map<String, Object>> attributes(Map<String, ?> attrs) {
            List<Map<String, Object>> out = new ArrayList<>();
            attrs.forEach((k, v) -> {
                Map<String, Object> value = v instanceof Number n
                        ? Map.of("intValue", String.valueOf(n.longValue()))
                        : Map.of("stringValue", String.valueOf(v));
                out.add(Map.of("key", k, "value", value));
            });
            return out;
        }
    }
}

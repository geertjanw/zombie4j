package zombie4j.cli;

import java.io.BufferedWriter;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import zombie4j.Inventory;
import zombie4j.Inventory.JarInfo;
import zombie4j.Json;

/**
 * Command line companion to the agent.
 *
 * <pre>
 * java -jar zombie4j.jar inventory app.jar [more.jar|lib/ ...] --out data/events/inventory.ndjson
 * java -jar zombie4j.jar osv data/events/*.ndjson --out data/vulns.ndjson
 * </pre>
 */
public final class Main {

    private static final String OSV = "https://api.osv.dev/v1";

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            usage();
            return;
        }
        List<String> inputs = new ArrayList<>();
        String out = null;
        for (int i = 1; i < args.length; i++) {
            if ("--out".equals(args[i]) && i + 1 < args.length) {
                out = args[++i];
            } else {
                inputs.add(args[i]);
            }
        }
        switch (args[0]) {
            case "inventory" -> inventory(inputs, out == null ? "inventory.ndjson" : out);
            case "osv" -> osv(inputs, out == null ? "vulns.ndjson" : out);
            default -> usage();
        }
    }

    private static void usage() {
        System.out.println("""
                Zombie4J %s

                  inventory <JAR|dir>... [--out file]  what your build ships (CI-friendly)
                  osv <events.ndjson>... [--out file]  look up known vulnerabilities on osv.dev

                The agent: -javaagent:zombie4j.jar=out=zombie.ndjson,service=myapp
                """.formatted(zombie4j.agent.ZombieAgent.VERSION));
    }

    /** Offline inventory: JARs, directories of JARs, and Spring Boot or WAR archives. */
    private static void inventory(List<String> inputs, String out) throws IOException {
        List<Map<String, Object>> events = new ArrayList<>();
        for (String in : inputs) {
            Path p = Path.of(in);
            if (Files.isDirectory(p)) {
                try (Stream<Path> s = Files.walk(p)) {
                    for (Path jar : s.filter(f -> f.toString().endsWith(".jar")).toList()) {
                        addJar(Inventory.scanFile(jar), events);
                    }
                }
            } else {
                addJar(Inventory.scanFile(p), events);
                try (ZipFile zip = new ZipFile(p.toFile())) {
                    for (ZipEntry e : zip.stream().toList()) {
                        String n = e.getName();
                        if (n.endsWith(".jar") && (n.startsWith("BOOT-INF/lib/") || n.startsWith("WEB-INF/lib/"))) {
                            String loc = "jar:" + p.toAbsolutePath().toUri() + "!/" + n + "!/";
                            addJar(Inventory.scan(loc), events);
                        }
                    }
                }
            }
        }
        write(Path.of(out), events);
        long jars = events.stream().filter(e -> "jar".equals(e.get("type"))).count();
        System.out.printf("Inventoried %d JARs, %d classes -> %s%n", jars, events.size() - jars, out);
    }

    private static void addJar(JarInfo info, List<Map<String, Object>> events) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("type", "jar");
        e.put("ts", System.currentTimeMillis());
        e.put("service", "inventory");
        e.put("sha1", info.sha1());
        e.put("location", info.location());
        e.put("groupId", info.groupId());
        e.put("artifactId", info.artifactId());
        e.put("version", info.version());
        e.put("classCount", info.classes().size());
        events.add(e);
        for (String c : info.classes()) {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("type", "shipped");
            s.put("sha1", info.sha1());
            s.put("class", c);
            events.add(s);
        }
    }

    /** Queries osv.dev for every distinct Maven artifact in the events. */
    @SuppressWarnings("unchecked")
    private static void osv(List<String> inputs, String out) throws Exception {
        Map<String, Map<String, Object>> artifacts = new LinkedHashMap<>();
        for (String in : inputs) {
            for (String line : Files.readAllLines(Path.of(in))) {
                if (!line.contains("\"type\":\"jar\"")) {
                    continue;
                }
                Map<String, Object> e = (Map<String, Object>) Json.parse(line);
                if (e.get("groupId") != null && e.get("version") != null) {
                    artifacts.putIfAbsent((String) e.get("sha1"), e);
                }
            }
        }
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
        List<Map<String, Object>> jars = new ArrayList<>(artifacts.values());
        List<Map<String, Object>> results = new ArrayList<>();
        Map<String, Map<String, Object>> details = new LinkedHashMap<>();
        for (int i = 0; i < jars.size(); i += 500) {
            List<Map<String, Object>> chunk = jars.subList(i, Math.min(jars.size(), i + 500));
            List<Object> queries = new ArrayList<>();
            for (Map<String, Object> j : chunk) {
                queries.add(Map.of(
                        "package", Map.of("ecosystem", "Maven",
                                "name", j.get("groupId") + ":" + j.get("artifactId")),
                        "version", j.get("version")));
            }
            Map<String, Object> res = (Map<String, Object>) Json.parse(post(http,
                    OSV + "/querybatch", Json.write(Map.of("queries", queries))));
            List<Object> rs = (List<Object>) res.get("results");
            for (int k = 0; k < rs.size(); k++) {
                Map<String, Object> r = (Map<String, Object>) rs.get(k);
                List<Object> vulns = (List<Object>) r.getOrDefault("vulns", List.of());
                for (Object v : vulns) {
                    String id = (String) ((Map<String, Object>) v).get("id");
                    Map<String, Object> d = details.computeIfAbsent(id, x -> get(http, OSV + "/vulns/" + x));
                    Map<String, Object> jar = chunk.get(k);
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("sha1", jar.get("sha1"));
                    row.put("groupId", jar.get("groupId"));
                    row.put("artifactId", jar.get("artifactId"));
                    row.put("version", jar.get("version"));
                    row.put("vulnId", id);
                    row.put("aliases", d.getOrDefault("aliases", List.of()));
                    row.put("summary", d.getOrDefault("summary", ""));
                    row.put("severity", severity(d));
                    results.add(row);
                }
            }
        }
        write(Path.of(out), results);
        System.out.printf("Checked %d artifacts, found %d known vulnerabilities -> %s%n",
                jars.size(), results.size(), out);
    }

    @SuppressWarnings("unchecked")
    private static String severity(Map<String, Object> d) {
        Object db = d.get("database_specific");
        if (db instanceof Map<?, ?> m && m.get("severity") != null) {
            return String.valueOf(m.get("severity"));
        }
        return "UNKNOWN";
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> get(HttpClient http, String url) {
        try {
            HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create(url)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            return (Map<String, Object>) Json.parse(r.body());
        } catch (Exception e) {
            return Map.of();
        }
    }

    private static String post(HttpClient http, String url, String body) throws Exception {
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
        if (r.statusCode() >= 300) {
            throw new IOException("OSV returned HTTP " + r.statusCode() + ": " + r.body());
        }
        return r.body();
    }

    private static void write(Path out, List<Map<String, Object>> rows) throws IOException {
        if (out.getParent() != null) {
            Files.createDirectories(out.getParent());
        }
        try (BufferedWriter w = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
            for (Map<String, Object> r : rows) {
                w.write(Json.write(r));
                w.newLine();
            }
        }
    }
}

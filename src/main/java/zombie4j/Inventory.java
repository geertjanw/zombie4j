package zombie4j;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Works out what a code source contains: its SHA-1, its Maven coordinates and every class it
 * ships. Handles plain JARs, class directories and JARs nested in Spring Boot or WAR archives.
 */
public final class Inventory {

    private static final Pattern FILE_NAME = Pattern.compile("(.+?)-(\\d[\\w.\\-]*)\\.jar");

    private Inventory() {
    }

    /** What one code source contains. */
    public record JarInfo(String sha1, String location, String groupId, String artifactId,
            String version, List<String> classes) {
    }

    /** Scans a code-source location as reported by a ProtectionDomain. */
    public static JarInfo scan(String location) throws IOException {
        if (location.startsWith("jar:")) {
            return scanNested(location);
        }
        Path path = Path.of(URI.create(location));
        if (Files.isDirectory(path)) {
            return scanDirectory(path, location);
        }
        return scanBytes(Files.readAllBytes(path), location, path.getFileName().toString());
    }

    /** Scans a JAR file on disk, for the CLI. */
    public static JarInfo scanFile(Path path) throws IOException {
        return scanBytes(Files.readAllBytes(path), path.toUri().toString(),
                path.getFileName().toString());
    }

    /**
     * Handles "jar:file:/app.jar!/BOOT-INF/lib/x.jar!/" (Spring Boot 2, 3.0, 3.1) and
     * "jar:nested:/app.jar/!BOOT-INF/lib/x.jar!/" (Spring Boot 3.2 and later).
     */
    private static JarInfo scanNested(String location) throws IOException {
        String rest = location.substring("jar:".length());
        String outer;
        String inner;
        if (rest.startsWith("nested:")) {
            rest = rest.substring("nested:".length());
            int sep = rest.indexOf("/!");
            outer = rest.substring(0, sep);
            inner = rest.substring(sep + 2);
        } else {
            int sep = rest.indexOf("!/");
            outer = rest.substring(0, sep);
            inner = rest.substring(sep + 2);
            if (outer.startsWith("file:")) {
                outer = Path.of(URI.create(outer)).toString();
            }
        }
        outer = URLDecoder.decode(outer, StandardCharsets.UTF_8);
        if (inner.endsWith("!/")) {
            inner = inner.substring(0, inner.length() - 2);
        }
        if (inner.endsWith("/")) {
            inner = inner.substring(0, inner.length() - 1);
        }
        try (ZipFile zip = new ZipFile(outer)) {
            if (inner.isEmpty() || !inner.endsWith(".jar")) {
                // The application's own classes, e.g. BOOT-INF/classes inside the fat JAR.
                return scanBytes(Files.readAllBytes(Path.of(outer)), location,
                        Path.of(outer).getFileName().toString());
            }
            ZipEntry entry = zip.getEntry(inner);
            if (entry == null) {
                throw new IOException("No entry " + inner + " in " + outer);
            }
            try (InputStream in = zip.getInputStream(entry)) {
                String name = inner.substring(inner.lastIndexOf('/') + 1);
                return scanBytes(in.readAllBytes(), location, name);
            }
        }
    }

    private static JarInfo scanDirectory(Path dir, String location) throws IOException {
        TreeSet<String> classes = new TreeSet<>();
        try (Stream<Path> files = Files.walk(dir)) {
            files.filter(p -> p.toString().endsWith(".class")).forEach(p -> {
                String name = className(dir.relativize(p).toString().replace('\\', '/'));
                if (name != null) {
                    classes.add(name);
                }
            });
        }
        String id = "dir:" + sha1(location.getBytes(StandardCharsets.UTF_8));
        return new JarInfo(id, location, null, dir.getFileName().toString(), null,
                new ArrayList<>(classes));
    }

    static JarInfo scanBytes(byte[] bytes, String location, String fileName) throws IOException {
        TreeSet<String> classes = new TreeSet<>();
        List<Properties> poms = new ArrayList<>();
        try (ZipInputStream zin = new ZipInputStream(new ByteArrayInputStream(bytes))) {
            ZipEntry e;
            while ((e = zin.getNextEntry()) != null) {
                String n = e.getName();
                if (n.endsWith(".class")) {
                    String c = className(n);
                    if (c != null) {
                        classes.add(c);
                    }
                } else if (n.startsWith("META-INF/maven/") && n.endsWith("/pom.properties")) {
                    Properties p = new Properties();
                    p.load(new ByteArrayInputStream(zin.readAllBytes()));
                    poms.add(p);
                }
            }
        }
        String groupId = null;
        String artifactId = null;
        String version = null;
        Properties pom = pickPom(poms, fileName);
        if (pom != null) {
            groupId = pom.getProperty("groupId");
            artifactId = pom.getProperty("artifactId");
            version = pom.getProperty("version");
        } else {
            Matcher m = FILE_NAME.matcher(fileName);
            if (m.matches()) {
                artifactId = m.group(1);
                version = m.group(2);
            } else {
                artifactId = fileName;
            }
        }
        return new JarInfo(sha1(bytes), location, groupId, artifactId, version,
                new ArrayList<>(classes));
    }

    /** Shaded JARs carry several pom.properties; prefer the one matching the file name. */
    private static Properties pickPom(List<Properties> poms, String fileName) {
        if (poms.isEmpty()) {
            return null;
        }
        for (Properties p : poms) {
            String a = p.getProperty("artifactId");
            if (a != null && fileName.startsWith(a + "-")) {
                return p;
            }
        }
        return poms.get(0);
    }

    /** Turns a zip entry name into an internal class name, or null if it is not one. */
    static String className(String entry) {
        String n = entry;
        for (String prefix : new String[] {"BOOT-INF/classes/", "WEB-INF/classes/"}) {
            if (n.startsWith(prefix)) {
                n = n.substring(prefix.length());
            }
        }
        if (n.startsWith("BOOT-INF/") || n.startsWith("WEB-INF/")) {
            return null;
        }
        if (n.startsWith("META-INF/versions/")) {
            int slash = n.indexOf('/', "META-INF/versions/".length());
            n = n.substring(slash + 1);
        }
        if (n.endsWith("module-info.class") || n.endsWith("package-info.class")) {
            return null;
        }
        return n.substring(0, n.length() - ".class".length());
    }

    static String sha1(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(bytes));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}

-- Zombie4J report.
-- Run from the repository root:   duckdb < analysis/zombie.sql
-- Expects agent and inventory output in data/events/*.ndjson
-- and (optionally) `zombie4j osv` output in data/vulns.ndjson.

CREATE OR REPLACE TEMP VIEW events AS
SELECT * FROM read_json_auto('data/events/*.ndjson',
    format = 'newline_delimited', union_by_name = true);

-- Every distinct JAR, identified by content hash, however many instances ran it.
CREATE OR REPLACE TEMP VIEW jars AS
SELECT sha1,
       any_value(groupId)    AS groupId,
       any_value(artifactId) AS artifactId,
       any_value(version)    AS version,
       max(classCount)       AS shipped
FROM events
WHERE type = 'jar' AND sha1 <> 'unknown'
GROUP BY sha1;

CREATE OR REPLACE TEMP VIEW loaded AS
SELECT sha1, "class",
       count(DISTINCT instance) AS instances,
       min(ts)                  AS first_seen
FROM events
WHERE type = 'loaded'
GROUP BY ALL;

CREATE OR REPLACE TEMP VIEW shipped AS
SELECT DISTINCT sha1, "class" FROM events WHERE type = 'shipped';

CREATE OR REPLACE TEMP VIEW usage AS
SELECT j.*,
       coalesce(l.n, 0) AS loaded,
       round(100.0 * coalesce(l.n, 0) / nullif(j.shipped, 0), 1) AS pct_used
FROM jars j
LEFT JOIN (SELECT sha1, count(DISTINCT "class") AS n FROM loaded GROUP BY sha1) l USING (sha1);

-- 1. The headline numbers.
SELECT count(*)                                   AS "JARs",
       count(*) FILTER (WHERE loaded = 0)         AS "zombie_JARs",
       sum(shipped)                               AS classes_shipped,
       sum(loaded)                                AS classes_loaded,
       round(100 - 100.0 * sum(loaded) / nullif(sum(shipped), 0), 1) AS pct_zombie_code
FROM usage;

-- 2. Zombie JARs: not one class loaded. Candidates for removal.
SELECT coalesce(groupId || ':', '') || artifactId AS artifact, version, shipped AS classes
FROM usage
WHERE loaded = 0
ORDER BY shipped DESC;

-- 3. Barely alive: JARs where less than 10% of the code ever ran.
SELECT coalesce(groupId || ':', '') || artifactId AS artifact, version, loaded, shipped, pct_used
FROM usage
WHERE loaded > 0 AND pct_used < 10
ORDER BY shipped DESC;

-- 4. Known vulnerabilities, triaged by whether the vulnerable code actually ran.
CREATE OR REPLACE TEMP VIEW vulns AS
SELECT * FROM read_json_auto('data/vulns.ndjson', format = 'newline_delimited');

CREATE OR REPLACE TEMP VIEW symbols AS
SELECT * FROM read_json_auto('symbols/symbols.json');

SELECT * FROM (
SELECT v.artifactId, v.version, v.vulnId, coalesce(s.name, '') AS name, v.severity,
       CASE
           WHEN coalesce(u.loaded, 0) = 0 THEN 'ZOMBIE JAR: delete the dependency'
           WHEN s.classes IS NULL THEN 'IN USE: no symbol data, patch it'
           WHEN EXISTS (SELECT 1 FROM loaded l
                        WHERE l.sha1 = v.sha1 AND list_contains(s.classes, l."class"))
               THEN 'REACHABLE: vulnerable code ran, patch now'
           ELSE 'DORMANT: vulnerable code never ran'
       END AS status
FROM vulns v
LEFT JOIN symbols s
       ON s.groupId = v.groupId AND s.artifactId = v.artifactId
      AND (v.vulnId = s.vuln OR list_contains(CAST(v.aliases AS VARCHAR[]), s.vuln))
LEFT JOIN usage u USING (sha1)
) triage
ORDER BY CASE WHEN status LIKE 'REACHABLE%' THEN 0 WHEN status LIKE 'IN USE%' THEN 1
              WHEN status LIKE 'ZOMBIE%' THEN 2 ELSE 3 END, artifactId;

-- 5. What the fleet runs on, and what to try instead.
SELECT service, vmName, javaVendor, javaVersion, gc,
       count(DISTINCT instance) AS instances,
       CASE
           WHEN vmName ILIKE '%zing%' OR vendorVersion ILIKE '%prime%'
               THEN 'Benchmark OpenJDK 25: Generational ZGC + AOT cache (JEP 483/515)'
           WHEN javaVendor ILIKE '%azul%' OR vendorVersion ILIKE '%zulu%'
               THEN 'Same OpenJDK code as Temurin or Corretto: compare support terms'
           WHEN javaVendor ILIKE '%oracle%'
               THEN 'Oracle build: if it is Oracle JDK, check licensing'
           ELSE 'Free OpenJDK build'
       END AS note
FROM events
WHERE type = 'runtime'
GROUP BY ALL
ORDER BY instances DESC;

-- 6. Java4Shell (CVE-2026-114938): exposure per instance, judged from inside the JVM.
--    Exposure needs all four at once: a vulnerable build, an x86-64 CPU with AVX-512 VBMI,
--    the Base64 intrinsic switched on, and the decoder on a hot (C2-compiled) path.
--    Fixed builds per Oracle/OpenJDK, 17 Nov 2026: 17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1.
--    Vendors that number builds differently: check their own advisory.
CREATE OR REPLACE TEMP VIEW java4shell AS
WITH rt AS (
    SELECT service, instance, runtimeVersion, javaFeature AS f, javaUpdate AS u, javaPatch AS p,
           cpuAvx512Vbmi AS cpu, useBase64Intrinsics AS intrinsic, TRY_CAST(useAVX AS INTEGER) AS avx
    FROM events WHERE type = 'runtime'
),
decoder AS (
    SELECT instance, any_value(caller) AS caller
    FROM events WHERE type = 'loaded' AND "class" = 'java/util/Base64$Decoder'
    GROUP BY instance
),
c2 AS (
    SELECT DISTINCT instance FROM events
    WHERE type = 'jit' AND "class" = 'java.util.Base64$Decoder' AND method = 'decode0'
)
SELECT rt.service, rt.instance, rt.runtimeVersion AS runtime,
       CASE
           WHEN f IN (8, 11) THEN false
           WHEN f = 17 THEN u >= 6 AND (u < 21 OR (u = 21 AND p < 1))
           WHEN f = 21 THEN u < 13 OR (u = 13 AND p < 1)
           WHEN f = 25 THEN u < 5 OR (u = 5 AND p < 1)
           WHEN f = 27 THEN u < 1 OR (u = 1 AND p < 1)
           WHEN f BETWEEN 18 AND 26 THEN true
           ELSE false
       END AS vulnerable_build,
       cpu AS avx512_vbmi,
       intrinsic = 'true' AND coalesce(avx, 0) >= 3 AS intrinsic_on,
       decoder.caller AS decoder_caller,
       c2.instance IS NOT NULL AS decoder_c2
FROM rt
LEFT JOIN decoder USING (instance)
LEFT JOIN c2 USING (instance);

SELECT service, instance, runtime, decoder_caller,
       CASE
           WHEN NOT vulnerable_build THEN 'NOT AFFECTED: fixed build'
           WHEN avx512_vbmi IS NULL THEN 'UNKNOWN: check the CPU flags, then patch'
           WHEN NOT avx512_vbmi THEN 'NOT EXPOSED: no AVX-512 VBMI, patch anyway'
           WHEN NOT intrinsic_on THEN 'MITIGATED: Base64 intrinsic off, patch soon'
           WHEN decoder_c2 THEN 'EXPOSED: hot decoder, patch now'
           WHEN decoder_caller IS NOT NULL THEN 'EXPOSED: decoder in use, patch now'
           ELSE 'LATENT: decoder never loaded, patch soon'
       END AS status
FROM java4shell
ORDER BY CASE WHEN status LIKE 'EXPOSED: hot%' THEN 0 WHEN status LIKE 'EXPOSED%' THEN 1
              WHEN status LIKE 'UNKNOWN%' THEN 2 WHEN status LIKE 'LATENT%' THEN 3
              WHEN status LIKE 'MITIGATED%' THEN 4 ELSE 5 END, service, instance;

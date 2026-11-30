# Zombie4J

**Find the zombie code in your JVM, and the CVEs that actually run.**

Your application ships thousands of classes it never loads. Some of them have CVEs. Zombie4J tells you which JARs are dead weight, and for every known vulnerability whether the vulnerable code has ever executed in production:

```
┌─────────────────────┬─────────┬─────────────────────┬──────────────────────────────────────────┐
│ artifactId          │ version │ name                │ status                                   │
├─────────────────────┼─────────┼─────────────────────┼──────────────────────────────────────────┤
│ commons-text        │ 1.9     │ Text4Shell          │ REACHABLE: vulnerable code ran, patch now│
│ commons-collections │ 3.2.1   │ Commons Collections │ ZOMBIE JAR: delete the dependency        │
│ log4j-core          │ 2.14.1  │ Log4Shell           │ DORMANT: vulnerable code never ran       │
└─────────────────────┴─────────┴─────────────────────┴──────────────────────────────────────────┘
```

Free, Apache-licensed, zero dependencies, any OpenJDK 17+ distribution.

## How it works

1. **The agent** (`-javaagent:zombie4j.jar`) observes every class load. It never changes bytecode: its transformer returns `null`, so the JIT sees exactly the code it would see without it. The cost is one hash-set lookup per class load, and nothing at all once the app has warmed up.
2. The first time a JAR is seen, the agent **inventories** it in a background thread: SHA-1, Maven coordinates from `META-INF/maven/**/pom.properties`, and every class it ships. Plain JARs, class directories, Spring Boot fat JARs (both the classic `jar:file:...!/` and the Boot 3.2+ `jar:nested:` layout) and WARs.
3. Events go to an **NDJSON file**, to any **OTLP/HTTP endpoint** (Dash0, Grafana, Honeycomb, an OpenTelemetry Collector), or both.
4. `zombie4j osv` looks up every artifact on **[osv.dev](https://osv.dev)**.
5. **DuckDB** joins it all: shipped minus loaded = zombies; vulnerable classes ∩ loaded classes = reachable CVEs.

## Quick start

```bash
mvn package                       # or grab target/zombie4j.jar from a release

# 1. Run your app with the agent, in staging or production, for as long as you like
java -javaagent:zombie4j.jar=out=data/events/orders-1.ndjson,service=orders -jar orders.jar

# 2. Look up known vulnerabilities
java -jar zombie4j.jar osv data/events/*.ndjson --out data/vulns.ndjson

# 3. Report
duckdb < analysis/zombie.sql
```

The longer the agent runs, and the more instances it runs on, the more trustworthy "never loaded" becomes. A week of production traffic, including month-end batch jobs, is a good baseline.

## Agent options

`-javaagent:zombie4j.jar=key=value,key=value`

| Option | Default | |
|---|---|---|
| `out` | `zombie4j-<pid>.ndjson` | NDJSON file to append to; `none` disables it |
| `otlp` | `$OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP base URL, e.g. `http://localhost:4318` |
| `headers` | `$OTEL_EXPORTER_OTLP_HEADERS` | `k=v;k=v` |
| `service` | `$OTEL_SERVICE_NAME` | Service name |
| `instance` | `host:pid` | Instance id |
| `flush` | `30` | Seconds between flushes |
| `shipped` | `true` with a file, `false` OTLP-only | One event per shipped class |
| `jit` | `true` | Watch JFR compilation events for the Java4Shell decoder |

### Sending to Dash0 (or any OTLP backend)

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=<your Dash0 OTLP/HTTP endpoint, see Settings → Endpoints>
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer $DASH0_TOKEN,Dash0-Dataset=default"
java -javaagent:zombie4j.jar=out=none,service=orders -jar orders.jar
```

Events arrive as log records with body `zombie4j.loaded`, `zombie4j.jar` or `zombie4j.runtime` and `zombie4j.*` attributes. With OTLP, skip per-class `shipped` events at runtime and produce the inventory in CI instead:

```bash
java -jar zombie4j.jar inventory target/orders.jar --out data/events/inventory.ndjson
```

`inventory` expands `BOOT-INF/lib` and `WEB-INF/lib`, and produces the same SHA-1s as the agent, so the two join.

## The symbol map

OSV tells you *which versions* are vulnerable, rarely *which class*. [`symbols/symbols.json`](symbols/symbols.json) maps a CVE to the classes that must run for it to be exploitable:

```json
{ "vuln": "CVE-2021-44228", "groupId": "org.apache.logging.log4j",
  "artifactId": "log4j-core", "classes": ["org/apache/logging/log4j/core/lookup/JndiLookup"] }
```

Without an entry, a vulnerable JAR that is in use is reported as `IN USE: no symbol data, patch it`, the safe default. **This file is where the community comes in**: every entry added makes every user's triage sharper. Pull requests welcome; please link the advisory or the fix commit that shows the vulnerable class.

## Example: Java4Shell

[Java4Shell (CVE-2026-114938)](https://calif.io/java4shell) is a heap out-of-bounds write in HotSpot's AVX-512 Base64 decoder, disclosed on 17 November 2026. It sits in the JDK, not in a library, so dependency scanners don't see it, and the version number alone doesn't settle it. An instance is exposed only when four things hold at once:

1. **A vulnerable build**: 17.0.6 up to 17.0.21.0.3, 21 before 21.0.13.1, 25 before 25.0.5.1, 27 before 27.0.1.1, and the non-LTS releases in between.
2. **An x86-64 CPU with AVX-512 VBMI**: `avx512f`, `avx512bw`, `avx512vbmi` and `bmi2`. ARM64 is not affected.
3. **The Base64 intrinsic switched on**: the default, unless the JVM runs with `-XX:-UseBASE64Intrinsics` or `-XX:UseAVX=2`.
4. **The decoder on a hot path**: attacker input reaches `java.util.Base64.Decoder` after C2 has compiled it.

The agent checks all four from inside each running JVM. It reads the runtime version and the effective `UseBASE64Intrinsics` and `UseAVX` flags through `HotSpotDiagnosticMXBean`, reads the CPU flags, records which library first called the decoder, and listens to JFR compilation events for the moment C2 compiles `Base64$Decoder::decode0`:

```
┌─────────┬───────────┬────────────────┬────────────────────────────────────┬──────────────────────────────────────────┐
│ service │ instance  │ runtime        │ decoder_caller                     │ status                                   │
├─────────┼───────────┼────────────────┼────────────────────────────────────┼──────────────────────────────────────────┤
│ gateway │ gateway-1 │ 21.0.13+11-LTS │ com.acme.auth.BasicAuthParser.user │ EXPOSED: hot decoder, patch now          │
│ reports │ reports-1 │ 25.0.4+9-LTS   │                                    │ LATENT: decoder never loaded, patch soon │
│ gateway │ gateway-2 │ 21.0.13+11-LTS │ com.acme.auth.BasicAuthParser.user │ MITIGATED: Base64 intrinsic off          │
│ batch   │ batch-1   │ 21.0.12+7-LTS  │ com.acme.auth.BasicAuthParser.user │ NOT EXPOSED: no AVX-512 VBMI             │
│ search  │ search-1  │ 21.0.13.1+2    │ com.acme.auth.BasicAuthParser.user │ NOT AFFECTED: fixed build                │
└─────────┴───────────┴────────────────┴────────────────────────────────────┴──────────────────────────────────────────┘
```

The table above is an illustrative fleet. Every status except NOT AFFECTED still means "patch"; the report tells you the order. Fixed builds follow the [OpenJDK advisory of 17 November 2026](https://openjdk.org/groups/vulnerability/advisories/2026-11-17); if your vendor numbers its builds differently, check its own advisory.

## What it is not

- **Not proof of safety.** "Never loaded" means "never loaded while we watched". Keep patching; use Zombie4J to decide what to patch *first* and what to delete.
- **Class-level, for now.** A loaded class can still have unexecuted vulnerable methods, so `REACHABLE` is conservative. Method-level first-hit probes are on the roadmap.
- **Not a scanner replacement.** It complements Dependabot, OWASP Dependency-Check and friends with runtime evidence.

## The free stack

Zombie4J covers runtime code inventory and vulnerability reachability. Everything else commercial JVMs sell has a free OpenJDK counterpart worth benchmarking:

| Need | Free option |
|---|---|
| Supported OpenJDK builds | Eclipse Temurin, Amazon Corretto, Microsoft Build of OpenJDK, Red Hat build of OpenJDK |
| Low-pause garbage collection | Generational ZGC (JDK 21+, the ZGC default since JDK 23) |
| Fast startup and warm-up | AOT cache from Project Leyden (JEP 483 in JDK 24, JEP 514 and 515 in JDK 25), CRaC |
| Runtime code inventory, CVE reachability | Zombie4J |

Benchmark your own workload before switching anything; that's the only number that counts.

## Roadmap

- More runtime CVEs on the JDK watch list
- Method-level first-hit probes (instrument, record, restore original bytecode)
- Dash0 dashboard and alert definitions
- GitHub Action: inventory in CI, comment zombie JARs on pull requests
- A bigger `symbols.json`

## License

Apache License 2.0

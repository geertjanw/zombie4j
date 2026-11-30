# zombie4j-analysis

Analyze Zombie4J triage reports and generate actionable remediation recommendations.

## What it does

Interprets zombie4j NDJSON event files and triage output to:
- Identify safe dependency deletion candidates (ZOMBIE JARs with no transitive dependencies)
- Prioritize critical vulnerabilities (REACHABLE CVEs requiring immediate patching)
- Assess risk of removing each zombie JAR
- Detect symbol map gaps where vulnerabilities are unidentified
- Generate dependency graphs to show why JARs are kept or deleted
- Create commit messages for dependency removals

## Usage

```bash
# Analyze a zombie4j report
claude zombie4j-analysis <path-to-report.ndjson>

# With more verbose output showing dependency chain
claude zombie4j-analysis <report.ndjson> --show-graph

# Focus on a specific artifact
claude zombie4j-analysis <report.ndjson> --artifact commons-collections
```

## Input format

The skill expects NDJSON output from `zombie4j osv` command:

```json
{"artifactId":"commons-text","version":"1.9","name":"Text4Shell","status":"REACHABLE","class":"org.apache.commons.text.lookup.StringLookup"}
{"artifactId":"commons-collections","version":"3.2.1","name":"Commons Collections","status":"ZOMBIE_JAR"}
{"artifactId":"log4j-core","version":"2.14.1","name":"Log4Shell","status":"DORMANT","class":"org.apache.logging.log4j.core.lookup.JndiLookup"}
```

## Output format

Returns structured recommendations:

```
DELETION CANDIDATES (Safe to remove immediately):
├─ commons-collections 3.2.1 (risk: LOW)
│  └─ Reason: ZOMBIE_JAR, no loaded classes, 0 transitive dependents
│  └─ Saves: 1.2 MB, 847 classes
└─ xml-apis 1.4.01 (risk: LOW)
   └─ Reason: ZOMBIE_JAR, unused since 2015
   └─ Suggested commit: "chore: remove unused xml-apis dependency"

REACHABLE CVEs (Patch now):
├─ Text4Shell (CVE-2021-1234) in commons-text 1.9
│  └─ Impact: HIGH - StringLookup class is loaded on every request
│  └─ Action: Upgrade to commons-text 1.10 or later
└─ [Next CVE...]

DORMANT CVEs (Patch in normal cycle):
├─ Log4Shell (CVE-2021-44228) in log4j-core 2.14.1
│  └─ Reason: JndiLookup class loaded but never reached (feature flag off)
│  └─ Action: Upgrade in next release window
└─ [Next CVE...]

SYMBOL MAP GAPS (Contribute to Zombie4J):
├─ CVE-2024-5678 in unknown-lib 1.0
│  └─ No symbol data available
│  └─ Impact: Prevents accurate triage
│  └─ Action: Review advisory and contribute to symbols/symbols.json
└─ [Next gap...]
```

## Examples

**Analyze a report from production:**
```bash
claude zombie4j-analysis data/vulns.ndjson
```

**Show dependency graph for investigation:**
```bash
claude zombie4j-analysis data/vulns.ndjson --show-graph
```

**Focused analysis on a single package:**
```bash
claude zombie4j-analysis data/vulns.ndjson --artifact log4j-core
```

## Integration

This skill works best with:
- `zombie4j-integration` - to set up reporting in CI/CD
- `zombie4j-symbols` - to contribute missing symbol entries
- foojay.io articles on zombie4j workflow

## Related

- [Zombie4J Repository](https://github.com/geertjanw/zombie4j)
- [Article: Your Java App Is Full of Zombies](https://foojay.io/today/your-java-app-is-full-of-zombies/)

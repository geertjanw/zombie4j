# zombie4j-symbols

Expand the Zombie4J symbol map with new CVE-to-class mappings from security advisories.

## What it does

Helps contribute to `symbols/symbols.json` by:
- Parsing security advisories and CVE descriptions
- Extracting vulnerable class names from fix commits and patch diffs
- Validating entries against OSV data
- Formatting entries for the symbol map
- Generating pull requests with documentation
- Detecting and preventing duplicates or conflicts
- Verifying Maven coordinates

## Usage

```bash
# Contribute a new CVE with advisory link
claude zombie4j-symbols --cve CVE-2024-1234 --advisory https://...

# Extract classes from a GitHub fix commit
claude zombie4j-symbols --cve CVE-2024-1234 --fix-commit https://github.com/.../commit/abc123

# Add multiple entries from a security bulletin
claude zombie4j-symbols --bulletin "Spring Framework Security Advisory 2024.01"

# Validate existing symbols.json entries
claude zombie4j-symbols --validate
```

## Input formats

### From advisory URL
```bash
claude zombie4j-symbols --cve CVE-2021-44228 --advisory https://logging.apache.org/log4j/2.x/security.html
# Extracts: vulnerable class name from advisory text
```

### From fix commit
```bash
claude zombie4j-symbols --cve CVE-2024-5678 --fix-commit https://github.com/springframework/spring-framework/commit/abc123
# Parses diff: finds deleted/renamed classes with @Vulnerable markers
```

### Manual entry
```bash
claude zombie4j-symbols --groupId org.apache.commons \
  --artifactId commons-text \
  --classes org/apache/commons/text/lookup/StringLookup \
  --advisory "https://commons.apache.org/proper/commons-text/security-reports.html"
```

## Output format

Generates validated entries for `symbols/symbols.json`:

```json
{
  "vuln": "CVE-2021-44228",
  "groupId": "org.apache.logging.log4j",
  "artifactId": "log4j-core",
  "classes": [
    "org/apache/logging/log4j/core/lookup/JndiLookup"
  ],
  "advisory": "https://logging.apache.org/log4j/2.x/security.html",
  "fixedIn": "2.16.0",
  "contributed": "true"
}
```

## Validation checks

The skill verifies:
- CVE exists in OSV database
- Maven coordinates are valid (artifact found in Maven Central)
- Vulnerable classes exist in affected version
- Entry doesn't duplicate existing symbols
- Multiple classes per CVE are properly formatted
- Advisory link is accessible

## Generate a PR

```bash
# After analysis, create a commit and push
claude zombie4j-symbols --cve CVE-2024-1234 --advisory <url> --create-pr

# Output: PR URL and branch name
```

## Examples

**Contribute Log4Shell symbol:**
```bash
claude zombie4j-symbols \
  --cve CVE-2021-44228 \
  --advisory https://logging.apache.org/log4j/2.x/security.html
```

**Contribute from Spring Security bulletin:**
```bash
claude zombie4j-symbols \
  --bulletin "https://spring.io/security/cve-2024-1234" \
  --framework spring
```

**Extract from fix commit:**
```bash
claude zombie4j-symbols \
  --cve CVE-2024-5678 \
  --fix-commit "https://github.com/library/repo/commit/abc123def456"
```

**Validate entire symbol map:**
```bash
claude zombie4j-symbols --validate symbols/symbols.json
```

## Community contributions

Your entries are part of the public symbol map. Add:
- `advisory`: Link to security bulletin
- `fixedIn`: Version where CVE is patched
- `contributed`: Mark as community contribution

This helps every Zombie4J user get accurate triage faster.

## Symbol map guidelines

Before contributing, review:
- Entry should represent ONE vulnerable class per CVE
- Multiple classes in one CVE go in one entry with multiple `classes` values
- Include both the vulnerable class AND the entry point if different
- Link to official advisory or fix commit
- Verify the class name matches the actual vulnerable code

## Integration

Works with:
- `zombie4j-analysis` - to identify gaps in symbol map
- `zombie4j-integration` - to run gated CI tests
- Community PRs on the [Zombie4J repository](https://github.com/geertjanw/zombie4j)

## Related

- [symbols/symbols.json](https://github.com/geertjanw/zombie4j/blob/main/symbols/symbols.json)
- [OSV Database](https://osv.dev/)
- [Article: Your Java App Is Full of Zombies](https://foojay.io/today/your-java-app-is-full-of-zombies/)

# Zombie4J Claude Skills

Three Claude skills to make Zombie4J analysis and integration easier for AI-assisted development.

## Available Skills

### 1. `zombie4j-analysis`
**Analyze triage reports and generate remediation recommendations**

Interprets zombie4j NDJSON output to:
- Identify safe dependency deletion candidates
- Prioritize critical vulnerabilities
- Generate risk assessments
- Detect symbol map gaps
- Create commit-ready recommendations

**Use case:** "Analyze my zombie4j report and tell me what to delete"

```bash
claude zombie4j-analysis data/vulns.ndjson
```

---

### 2. `zombie4j-integration`
**Generate CI/CD pipeline configurations**

Creates production-ready setups for:
- Maven POM configuration
- GitHub Actions workflows
- Harness CI/CD pipelines with Continuous Verification
- OTLP backend integration (Dash0, Datadog, etc.)
- Local testing scripts
- Custom DuckDB analysis queries

**Use case:** "Set up zombie4j in my GitHub Actions and block deployments on REACHABLE CVEs"

```bash
claude zombie4j-integration --github-actions --framework spring-boot
```

---

### 3. `zombie4j-symbols`
**Contribute to the symbol map**

Helps expand `symbols/symbols.json` by:
- Parsing security advisories
- Extracting vulnerable classes from fix commits
- Validating entries against OSV data
- Generating pull requests
- Detecting duplicates and conflicts

**Use case:** "Add this CVE to the symbol map from the advisory"

```bash
claude zombie4j-symbols --cve CVE-2024-1234 --advisory https://...
```

---

## Quick Start

### Install skills in Claude Code

The skills are automatically available when you use Claude Code in this repository.

### Use a skill

```bash
# In any Claude Code session in this repo
/zombie4j-analysis          # Analyze a report
/zombie4j-integration       # Generate pipeline configs
/zombie4j-symbols          # Contribute to symbol map
```

### Examples

**Analyze production traffic:**
```bash
claude zombie4j-analysis /path/to/report.ndjson --show-graph
```

**Set up GitHub Actions for continuous monitoring:**
```bash
claude zombie4j-integration --github-actions --framework spring-boot
```

**Contribute a missing CVE mapping:**
```bash
claude zombie4j-symbols --cve CVE-2021-1234 --fix-commit https://github.com/.../commit/abc123
```

---

## Workflow Example

Typical workflow when using Zombie4J with these skills:

1. **Collect data** - Run agent in production
2. **Analyze** (`zombie4j-analysis`) - Get recommendations
3. **Integrate** (`zombie4j-integration`) - Add to CI/CD
4. **Contribute** (`zombie4j-symbols`) - Improve symbol map
5. **Monitor** - Continuous verification catches regressions

---

## Integration with foojay.io

These skills support the articles:
- [Your Java App Is Full of Zombies](https://foojay.io/today/your-java-app-is-full-of-zombies/)
- [From Eval Score to Release Decision: harness-evals in a Harness Pipeline](https://foojay.io/today/from-eval-score-to-release-decision-harness-evals-in-a-harness-pipeline/)

---

## For Claude Code Users

When you open this repository in Claude Code:

1. Skills are automatically registered
2. Use `/zombie4j-*` to invoke them
3. Skills have full access to your repository files
4. They can read zombie4j data files and generate new configs

### Example session:

```
User: Analyze my production zombie4j report

Claude: /zombie4j-analysis
> Reads data/vulns.ndjson
> Generates recommendations
> Shows deletion candidates, patch priorities, symbol gaps

User: Set up GitHub Actions to monitor this

Claude: /zombie4j-integration --github-actions
> Generates .github/workflows/zombie4j.yml
> Shows configuration steps
```

---

## Development

Each skill is a `SKILL.md` file with:
- Clear description of functionality
- Usage examples
- Input/output formats
- Integration points

To extend or customize:
1. Edit the relevant `SKILL.md`
2. Add helper scripts in the skill directory if needed
3. Test with `claude <skill-name> --help`

---

## Related Resources

- [Zombie4J Repository](https://github.com/geertjanw/zombie4j)
- [OSV Database](https://osv.dev/)
- [Apache-Licensed](LICENSE)
- [Contributors Welcome](CONTRIBUTING.md)

---

## Questions?

For issues or feature requests with these skills, open an issue on the [Zombie4J repository](https://github.com/geertjanw/zombie4j/issues).

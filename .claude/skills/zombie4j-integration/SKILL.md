# zombie4j-integration

Generate CI/CD pipeline configurations and integration scripts for Zombie4J.

## What it does

Creates production-ready configurations to integrate Zombie4J into release pipelines:
- Maven POM snippets and BOM imports
- GitHub Actions workflows for event collection and analysis
- Harness CI/CD pipeline YAML with CV (Continuous Verification)
- Shell scripts for local testing and debugging
- OTLP endpoint configurations (Dash0, Datadog, Honeycomb, etc.)
- DuckDB analysis queries customized to your stack

## Usage

```bash
# Generate Maven config for your pom.xml
claude zombie4j-integration --maven

# Generate GitHub Actions workflow
claude zombie4j-integration --github-actions

# Generate Harness pipeline YAML
claude zombie4j-integration --harness

# Generate OTLP setup for Dash0
claude zombie4j-integration --otlp dash0 --token <token>

# Generate complete local setup script
claude zombie4j-integration --local-setup
```

## Output types

### Maven POM snippet
```xml
<properties>
  <zombie4j.version>0.1.0</zombie4j.version>
</properties>
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>io.github.geertjanw</groupId>
      <artifactId>zombie4j</artifactId>
      <version>${zombie4j.version}</version>
    </dependency>
  </dependencies>
</dependencyManagement>
```

### GitHub Actions workflow
- Runs zombie4j agent in test environment
- Collects events and exports to NDJSON
- Runs `osv` lookup and analysis
- Comments on PR with triage results
- Uploads reports as artifacts

### Harness CI/CD pipeline YAML
- Build stage: Run agent during integration tests
- Analysis stage: OSV lookup and triage
- Verification stage: CV checks REACHABLE CVEs
- Promotion gate: Block deploy if critical CVEs found
- Continuous Verification: Monitor production for new REACHABLE classes

### OTLP configurations
- Dash0 export setup with headers
- OpenTelemetry Collector configuration
- Dashboard queries for zombie4j metrics
- Alert rules for new REACHABLE CVEs

## Examples

**Setup GitHub Actions for a Spring Boot app:**
```bash
claude zombie4j-integration --github-actions --framework spring-boot
```

**Generate Harness pipeline with CV:**
```bash
claude zombie4j-integration --harness --with-cv
```

**Configure OTLP export to Dash0:**
```bash
claude zombie4j-integration --otlp dash0 --token $DASH0_TOKEN --service orders
```

**Create local development script:**
```bash
claude zombie4j-integration --local-setup --app target/my-app.jar
```

## Generated files

```
.github/workflows/zombie4j.yml              # GitHub Actions
.harness/zombie4j-pipeline.yaml            # Harness pipeline
.zombie4j/setup-local.sh                   # Local setup
.zombie4j/otlp-config.env                  # OTLP variables
pom.xml (updated)                           # Maven config
analysis/custom-queries.sql                 # DuckDB queries
```

## Integration with other skills

Works with:
- `zombie4j-analysis` - to interpret generated reports
- `zombie4j-symbols` - to contribute missing symbol entries
- Your existing deployment pipelines (Harness, GitHub, GitLab, Jenkins)

## Customization options

- **Framework**: Spring Boot, Quarkus, Jakarta EE, Micronaut
- **Backend**: Dash0, Datadog, Honeycomb, Grafana, New Relic
- **Environment**: Local, staging, production
- **Frequency**: Every commit, release branch only, nightly
- **Blocking**: Fail on REACHABLE, warn on DORMANT, etc.

## Related

- [Zombie4J Repository](https://github.com/geertjanw/zombie4j)
- [Article: From Eval Score to Release Decision (Harness)](https://foojay.io/today/from-eval-score-to-release-decision-harness-evals-in-a-harness-pipeline/)

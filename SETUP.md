# Sonatype Vulnerability Remediation Workflow — Setup Guide

A step-by-step guide to run the full end-to-end flow from a fresh machine to an
automatically-created Pull Request.

---

## Prerequisites

| Tool | Version | Install |
|---|---|---|
| Java | 21 | https://adoptium.net/ |
| Maven | 3.9+ | https://maven.apache.org/ (or use the bundled `mvnw`) |
| Git | any | https://git-scm.com/ |

> **Local Scanning:** Because local environments typically do not have an enterprise Sonatype IQ Server license, local testing uses Sonatype OSS Index and the OSV API directly (100% license-free).

---

## Step 1 — Build the CLI

```bash
# Linux / macOS
./mvnw -B clean package -DskipTests

# Windows (PowerShell)
.\mvnw.cmd -B clean package -DskipTests
```

---

## Step 2 — (Optional) Set OSS Index Credentials

Sonatype OSS Index is free to use. Register at [https://ossindex.sonatype.org](https://ossindex.sonatype.org) to obtain free API credentials for higher rate limits.

```bash
# Linux / macOS
export OSS_INDEX_USER="your-email@example.com"
export OSS_INDEX_TOKEN="your-oss-index-api-token"

# Windows (PowerShell)
[System.Environment]::SetEnvironmentVariable("OSS_INDEX_USER", "your-email@example.com", "User")
[System.Environment]::SetEnvironmentVariable("OSS_INDEX_TOKEN", "your-oss-index-api-token", "User")
```

*(If you have access to a central enterprise Sonatype IQ Server, you can alternatively set `IQ_SERVER_URL`, `SONATYPE_USER`, and `SONATYPE_TOKEN`.)*

---

## Step 3 — Run the remediation (dry run first)

```bash
# Linux / macOS  — DRY_RUN=true prints the plan and stops; nothing is modified
chmod +x run-e2e.sh
./run-e2e.sh

# Windows (PowerShell)
.\run-e2e.ps1
```

You will see output like:

```
=======================================================
 SONATYPE VULNERABILITY REMEDIATION PLAN
=======================================================
Application ID: local-vulnerable-service
Repository:     .../local-vulnerable-service
Findings found: 2
Planned Fixes:  2
-------------------------------------------------------
Vulnerable: org.apache.logging.log4j:log4j-core:2.14.1
  Owner:    DIRECT_PROPERTY
  Strategy: recommended-non-breaking-with-dependencies
  Target:   2.17.1
  Status:   PENDING

Vulnerable: com.fasterxml.jackson.core:jackson-databind:2.12.3
  Owner:    DIRECT_LITERAL
  Strategy: recommended-non-breaking-with-dependencies
  Target:   2.12.7
  Status:   PENDING
=======================================================
```

A `plan.json` file is written to the project root.

---

## Step 4 — Apply the patches and create Pull Requests

```bash
# Linux / macOS
export DRY_RUN=false
export GITHUB_TOKEN=<your-github-pat>
export GITHUB_REPOSITORY=your-org/your-repo
./run-e2e.sh

# Windows (PowerShell)
$env:DRY_RUN           = "false"
$env:GITHUB_TOKEN      = "<your-github-pat>"
$env:GITHUB_REPOSITORY = "your-org/your-repo"
.\run-e2e.ps1
```

The workflow will:
1. Apply the POM edits in an isolated temp directory
2. Run `mvn clean verify` and a startup smoke test
3. Re-scan the patched artifact with IQ Server
4. Push a branch `remediate/<dep>-<version>` and open a PR

> **Never merge or deploy automatically.** The PR requires a human reviewer.

---

## Optional — Enable AI self-healing

If you have an OpenAI-compatible API key, the AI advisor explains build
failures and picks the next best candidate version automatically.

```bash
export OPENAI_API_KEY=sk-...

# Or, to point at IBM watsonx (OpenAI-compatible endpoint):
# Edit src/main/resources/application.properties:
#   spring.ai.openai.base-url=https://us-south.ml.cloud.ibm.com/ml/v1
#   spring.ai.openai.api-key=${OPENAI_API_KEY:}
```

Without the key, the AI module runs in simulation mode and the repair loop
uses a simple version-increment fallback — the full workflow still works.

---

## GitHub Actions

The workflow in [`.github/workflows/remediate.yml`](.github/workflows/remediate.yml)
mirrors the local steps exactly.

**Repository secrets to configure:**

| Secret | Description |
|---|---|
| `IQ_SERVER_URL` | Full URL to your IQ Server |
| `SONATYPE_USER` | IQ Server username |
| `SONATYPE_TOKEN` | IQ Server password / token |
| `OPENAI_API_KEY` | Optional — AI self-healing |

**Manual trigger:**

1. Go to **Actions → Sonatype Vulnerability Remediation Workflow**
2. Click **Run workflow**
3. Set `applicationId`, `severityScope`, and `dryRun`
4. The `apply-and-pr` job will pause for **manual approval** before creating any PRs

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `curl: (7) Failed to connect to localhost:8070` | IQ Server still starting — wait 60 s and retry |
| `401 Unauthorized` from IQ Server | Check `SONATYPE_USER` / `SONATYPE_TOKEN` values |
| `No pom.xml found` | Ensure `--repo` points to the directory containing `pom.xml` |
| `Maven build failed` during validation | Check Java 21 is on `PATH`; run `java -version` |
| AI returns invalid JSON | The model is unavailable — simulation mode kicks in automatically |
| PR creation fails with 404 | Verify `GITHUB_REPOSITORY` is `owner/repo` and the branch exists |

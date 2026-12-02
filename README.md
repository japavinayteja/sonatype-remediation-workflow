# Sonatype Vulnerability Remediation Workflow

> **An automated security tool that finds vulnerable dependencies in Java
> applications, plans the safest fix, validates it, and opens a Pull Request
> for a human to review — all without ever merging or deploying anything automatically.**

---

## Repositories at a glance

This project spans two GitHub repositories — they have different purposes and should never be confused.

| Repository | What it is | What it does |
|---|---|---|
| [`japavinayteja/sonatype-remediation-workflow`](https://github.com/japavinayteja/sonatype-remediation-workflow) | **This repo — the tool** | Contains the CLI, GitHub Actions workflow, and all source code that performs the scanning, planning, patching, and PR creation |
| [`japavinayteja/sample-vulnerable-service`](https://github.com/japavinayteja/sample-vulnerable-service) | **The real target repo** | A standalone Spring Boot REST API with 3 intentional CVEs. The workflow clones it, patches it, and opens real PRs in it |

Additionally, this repo contains a local folder:

| Folder | What it is | What it does |
|---|---|---|
| `local-vulnerable-service/` | **Local mock fixture** | A minimal Spring Boot project with the same CVEs, included directly in this repo. Used only for offline mock testing — never deployed, never pushed to any remote, never modified by the tool (protected by `--dry-run`) |

> **Rule of thumb:**
> - You run **this repo's** workflow — it acts on **`sample-vulnerable-service`**
> - You test locally using **`local-vulnerable-service/`** — no network needed

---

## Table of contents

- [Repositories at a glance](#repositories-at-a-glance)
- [What problem does this solve?](#what-problem-does-this-solve)
- [How it works](#how-it-works)
- [Key features](#key-features)
- [Technologies used](#technologies-used)
- [Project structure](#project-structure)
- [Module overview](#module-overview)
- [CLI reference](#cli-reference)
- [How to test it right now](#how-to-test-it-right-now)
- [Target service](#target-service)
- [Security guarantees](#security-guarantees)
- [GitHub Actions workflow](#github-actions-workflow)
- [Requirements](#requirements)
- [Integrating your Spring Boot projects](#integrating-your-spring-boot-projects)
- [Contributing](#contributing)
- [Reporting a vulnerability](#reporting-a-vulnerability)
- [License](#license)

---

## What problem does this solve?

Every Java application uses dozens of open-source libraries (called
**dependencies**). Sometimes those libraries are discovered to have security
vulnerabilities — bugs that attackers can exploit. When that happens, the fix
is usually simple: upgrade the library to a newer, safe version.

The problem is that large projects can have **hundreds of dependencies**, and:

- Finding which ones are vulnerable takes time
- Knowing which version is safe is non-trivial
- Upgrading can break tests or introduce new issues
- Repeating this for every project in a company is exhausting

**This tool automates all of that.** It scans your project, picks the safest
upgrade, tests it, and opens a Pull Request with a full report — ready for a
human to review and merge.

---

## How it works

```
┌─────────────────────────────────────────────────────────────────┐
│                                                                 │
│  1. SCAN          Sonatype IQ Server scans your project and     │
│                   reports which libraries have known CVEs        │
│                   (security vulnerabilities).                   │
│                                                                 │
│  2. PLAN          The tool reads those findings, looks at your  │
│                   pom.xml, and decides the smallest safe        │
│                   version upgrade for each vulnerable library.  │
│                   Nothing is changed yet.                       │
│                                                                 │
│  3. APPLY         In a temporary isolated copy of your project, │
│                   it edits the pom.xml, rebuilds, and runs all  │
│                   tests. Optionally re-scans with IQ Server.    │
│                   If a fix breaks something, it automatically   │
│                   tries the next candidate version (up to 3x).  │
│                                                                 │
│  4. PULL REQUEST  If everything passes, it opens a GitHub PR    │
│                   with the fix, test results, and scan report.  │
│                   A human reviews and merges. The tool never    │
│                   merges or deploys on its own.                 │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## Key features

| Feature | Description |
|---|---|
| 🔍 **Smart vulnerability scanning** | Integrates with Sonatype Lifecycle (IQ Server) for enterprise scanning, with automatic fallback to Sonatype OSS Index & OSV API |
| 🌳 **Dependency ownership analysis** | Knows whether a vulnerable library is declared directly, via a property, managed by Spring Boot, imported via a BOM, owned by a corporate parent, or pulled in transitively |
| 🔧 **Safe XML editing** | Edits `pom.xml` through a real XML parser (JDOM2), not text find-and-replace |
| ✅ **Full validation pipeline** | `mvn clean verify` + optional Sonatype re-scan — both must pass before a PR is opened |
| ⏭️ **Skippable re-scan** | `--skip-rescan` CLI flag and `skipRescan` workflow input let you bypass the IQ Server step when it is unavailable, without breaking the build gate |
| 🔁 **Self-healing repair loop** | Up to 3 automatic retry attempts with the next candidate version before giving up |
| 📬 **Smart PR deduplication** | Updates existing PRs instead of opening duplicates |
| 🔒 **Security-first design** | Never merges, never deploys, never suppresses policies, never logs secrets |
| 🤖 **GitHub Actions ready** | Full CI/CD workflow with manual approval gate, least-privilege permissions, and all third-party actions pinned to full commit SHAs |
| 🌐 **Free OSS Index fallback** | Works out-of-the-box with Sonatype OSS Index and OSV API without needing an enterprise IQ Server instance |

---

## Technologies used

### Core language and framework

| Technology | Version | What it does |
|---|---|---|
| **Java** | 21 | The programming language the entire tool is written in |
| **Spring Boot** | 3.3.2 | Framework that wires all components together and provides the runtime |
| **Maven** | 3.9+ | Build tool — compiles code, manages dependencies, runs tests (always via `./mvnw -B`) |

### Security scanning

| Technology | What it does |
|---|---|
| **Sonatype Lifecycle (IQ Server)** | Enterprise security scanner that checks every dependency against a database of known vulnerabilities (CVEs) and company policies |
| **Sonatype CLM Maven Plugin** | Maven plugin used to submit a built artifact to IQ Server for a re-scan after patching |

### CLI

| Technology | What it does |
|---|---|
| **Picocli** | Library for building command-line interfaces in Java — powers the `plan`, `apply`, and `pr` commands |

### XML processing

| Technology | What it does |
|---|---|
| **JDOM2** | Structured Java XML library used to safely edit `pom.xml` files without breaking formatting or comments |

### Source control and CI/CD

| Technology | What it does |
|---|---|
| **GitHub** | Hosts the code repository |
| **GitHub Actions** | Runs the workflow automatically on a schedule or manual trigger |
| **GitHub REST API** | Used to programmatically create and update Pull Requests |

## Project structure

```
sonatype-remediation-workflow/
│
├── src/main/java/com/ibm/remediation/
│   │
│   ├── RemediationApplication.java      ← Spring Boot + Picocli entry point
│   │
│   ├── cli/                             ← Command-line interface
│   │   ├── RemediationCommand.java      ← Root command: "remediate"
│   │   ├── PlanCommand.java             ← "remediate plan"
│   │   ├── ApplyCommand.java            ← "remediate apply" (--skip-rescan flag)
│   │   └── PrCommand.java              ← "remediate pr" (--repo-dir flag)
│   │
│   ├── client/
│   │   ├── ClientConfiguration.java     ← Auto-selects Sonatype IQ Server vs OSS Index
│   │   ├── VulnerabilityClient.java     ← Common scanning & remediation interface
│   │   ├── SonatypeClient.java          ← IQ Server REST API client (enterprise)
│   │   └── OssIndexClient.java          ← Sonatype OSS Index + OSV API client (license-free local)
│   │
│   ├── resolver/
│   │   └── DependencyGraphResolver.java ← Runs mvn help:effective-pom + dependency:tree
│   │
│   ├── classifier/
│   │   └── OwnershipClassifier.java     ← Classifies how each dep version is owned
│   │
│   ├── planner/
│   │   └── RemediationPlanner.java      ← Deterministic rule-based upgrade planner
│   │
│   ├── executor/
│   │   └── PatchExecutor.java           ← Edits pom.xml with JDOM2
│   │
│   ├── validator/
│   │   └── ValidationRunner.java        ← mvn clean verify + optional Sonatype re-scan
│   │
│   ├── publisher/
│   │   └── PullRequestPublisher.java    ← Creates/updates GitHub PRs via REST API
│   │
│   └── model/                           ← Data classes (findings, upgrades, plan)
│       ├── ArtifactCoordinates.java
│       ├── DependencyGraph.java
│       ├── DependencyNode.java
│       ├── DependencyUpgrade.java
│       ├── OwnershipClassification.java
│       ├── RemediationPlan.java
│       └── VulnerabilityFinding.java
│
├── .github/workflows/
│   └── remediate.yml                    ← 3-job GitHub Actions workflow
│
├── templates/
│   └── sonatype-remediation-trigger.yml ← Drop-in trigger for target repos
│
├── local-vulnerable-service/            ← Local fixture (intentionally vulnerable)
│   └── pom.xml                          ← jackson-databind 2.12.3, log4j2 2.14.1
│
├── repos.yml                            ← Registry of Spring Boot repos to remediate
├── SETUP.md                             ← Detailed setup guide
└── SECURITY.md                          ← Vulnerability reporting policy
```

---

## Module overview

### 1. Vulnerability Clients (`SonatypeClient` & `OssIndexClient`)
*"The investigator"*
Discovers security issues and candidate remediation versions:
- **`SonatypeClient`**: Connects to an enterprise Sonatype IQ Server when `IQ_SERVER_URL` is configured.
- **`OssIndexClient`**: Free fallback client that queries the Sonatype OSS Index REST API for component CVE findings and the OSV API for fixed version recommendations.
- **`ClientConfiguration`**: Dynamically wires the appropriate client at startup based on your environment.

### 2. DependencyGraphResolver
*"The map maker"*  
Runs `./mvnw -B help:effective-pom` and `./mvnw -B dependency:tree` to build a
complete map of every library the project uses — including libraries that
libraries use (transitive dependencies).

### 3. OwnershipClassifier
*"The detective"*  
For each vulnerable library, figures out exactly how its version is controlled:

| Classification | Meaning |
|---|---|
| `DIRECT_LITERAL` | Version is written literally in `pom.xml` |
| `DIRECT_PROPERTY` | Version is set via a `${property}` in `pom.xml` |
| `SPRING_BOOT_MANAGED` | Version is managed by the Spring Boot parent BOM |
| `IMPORTED_BOM` | Version is managed by an imported BOM |
| `CORPORATE_PARENT` | Version is managed by a corporate parent POM — do not edit |
| `TRANSITIVE` | Pulled in by another dependency, not declared directly |

The fix strategy is different for each classification.

### 4. RemediationPlanner
*"The strategist"*  
Uses deterministic rules (not AI) to decide which upgrade is safe. Respects
configurable policies:
- Maximum upgrade level: `patch` or `minor` (never auto-major)
- Allowed `groupId` allowlist
- Maximum files changed per PR
- Maximum dependency changes per PR

It never invents versions — only uses candidates that Sonatype recommends.
If no safe candidate exists, it reports "needs human decision" and stops.

### 5. PatchExecutor
*"The surgeon"*  
Makes the actual edit to `pom.xml` using JDOM2 — a proper XML library, not
regex. It changes only exactly what the plan specifies. It will not override a
managed version unless the plan explicitly authorises it.

### 6. ValidationRunner
*"The quality gate"*  
In an isolated temporary copy of the repository, it:

1. Runs `./mvnw -B clean verify` — full build and unit tests
2. Optionally submits the patched artifact to IQ Server for a re-scan

The re-scan step is **skipped automatically** when:
- `--skip-rescan` CLI flag is passed, **or**
- `SKIP_RESCAN=true` environment variable is set, **or**
- `IQ_SERVER_URL` is not configured, **or**
- The IQ Server is configured but not reachable (ping check)

The skip reason is always logged so the PR description is accurate.

### 7. PullRequestPublisher
*"The reporter"*  
Creates a GitHub Pull Request with a full report including: what was vulnerable,
the dependency ownership path, the chosen strategy, the diff, test results, and
re-scan confirmation. If a PR already exists for the same fix
(`repository + version owner + target version`), it updates it instead of
opening a duplicate.

---

## CLI reference

```
remediate plan  --application <id> --repo <path>
```
Prints the remediation plan and writes `plan.json`. Makes no changes to any file.

```
remediate apply --plan plan.json [--skip-rescan] [--dry-run]
```
Applies patches in a temp workspace, runs `mvn clean verify`, optionally
re-scans. Writes results back into `plan.json`.

| Option | Default | Description |
|---|---|---|
| `--plan` | *(required)* | Path to `plan.json` produced by `plan` |
| `--skip-rescan` | `false` | Skip the Sonatype IQ Server re-scan step |
| `--dry-run` | `false` | Validate only — do **not** write the patched pom.xml back to the source repo. The fixture stays unchanged. Use for mock/offline testing |

```
remediate pr    --plan plan.json --repo-dir <path>
```
Creates or updates a Pull Request in the target repo. Only runs when all
success gates in `plan.json` have status `PASSED`.

| Option | Default | Description |
|---|---|---|
| `--plan` | *(required)* | Path to `plan.json` |
| `--repo-dir` | *(required on CI)* | Absolute path to the cloned target repo |

---

## How to test it right now

### Option A — GitHub Actions dry run (fastest, no local install needed)

1. Go to the **Actions** tab in this repository
2. Click **"Sonatype Vulnerability Remediation Workflow"**
3. Click **"Run workflow"**
4. Set `dryRun = true` (default), `skipRescan = true` (unless you have an IQ Server)
5. Watch the `plan` job scan [`sample-vulnerable-service`](https://github.com/japavinayteja/sample-vulnerable-service)
6. Download the `plan-japavinayteja-sample-vulnerable-service` artifact to inspect `plan.json`

### Option B — Local run with Sonatype OSS Index & OSV (No local IQ Server license needed)

Because local machines typically do not have a dedicated Sonatype IQ Server enterprise license, local testing runs license-free using Sonatype OSS Index and the OSV API.
The `local-vulnerable-service/` fixture is already included in this repo — no cloning required.

```powershell
# Optional: Set OSS Index credentials for higher rate limits (free from https://ossindex.sonatype.org)
# $env:OSS_INDEX_USER  = "your-email@example.com"
# $env:OSS_INDEX_TOKEN = "your-api-token"

# 1. Build CLI
.\mvnw.cmd -B clean package -DskipTests

# 2. Plan — scans via Sonatype OSS Index & OSV
java -jar target\sonatype-remediation-workflow-1.0.0-SNAPSHOT.jar `
  plan --application local-vulnerable-service --repo .\local-vulnerable-service

# 3. Apply — validates in a temp workspace, --dry-run keeps fixture unchanged
java -jar target\sonatype-remediation-workflow-1.0.0-SNAPSHOT.jar `
  apply --plan plan.json --skip-rescan --dry-run

# 4. PR (prints full PR description in console — no remote changes without GITHUB_TOKEN)
java -jar target\sonatype-remediation-workflow-1.0.0-SNAPSHOT.jar `
  pr --plan plan.json --repo-dir .\local-vulnerable-service
```

See [SETUP.md](SETUP.md) for the complete step-by-step guide.

---

## Target service

The remediation workflow runs against [`sample-vulnerable-service`](https://github.com/japavinayteja/sample-vulnerable-service) —
a real Spring Boot REST API with three intentionally vulnerable dependencies:

| Library | Vulnerable version | CVE | Description | CVSS |
|---|---|---|---|---|
| `log4j-core` | `2.14.1` | CVE-2021-44228 | Log4Shell — remote code execution | **10.0** |
| `jackson-databind` | `2.12.3` | CVE-2020-36518 | Uncontrolled resource consumption | 7.5 |
| `spring-webmvc` | `5.3.17` | CVE-2022-22965 | Spring4Shell — remote code execution | **9.8** |

To add your own Spring Boot service, add an entry to [`repos.yml`](repos.yml) and set `enabled: true`.

---

## Security guarantees

This tool is designed so it **cannot** cause damage even if something goes wrong:

| Constraint | How it's enforced |
|---|---|
| Never auto-merges | PRs require human review — the tool only calls the GitHub "create PR" API |
| Never deploys | No deployment steps exist anywhere in the code or workflow |
| Never modifies CI config | The workflow has `contents: read` by default; write access only on the PR job |
| Never suppresses policies | The Sonatype re-scan uses the same policies — if a new violation appears, the PR is blocked |
| Never logs secrets | Credentials are read from environment variables only; tokens are redacted in all output |
| Prompt injection protection | Build logs and scan descriptions are treated as untrusted data — never interpreted or executed |
| Isolated testing | All patches are applied in a temp folder — your source is never touched until validation passes |
| Re-scan skip is transparent | When `--skip-rescan` is used, the reason is recorded in `plan.json` and the PR description |

---

## GitHub Actions workflow

The workflow runs automatically every Sunday at midnight UTC, or manually on demand.

### Jobs

```
workflow_dispatch / schedule
         │
         ▼
┌──────────────────┐
│ build-matrix     │  Reads repos.yml, emits JSON matrix.
│ (no secrets)     │  No write access.
└────────┬─────────┘
         │ matrix
         ▼
┌──────────────────┐
│ plan             │  One job per repo (parallel).
│ (no write)       │  Build CLI → remediate plan → upload plan.json artifact.
└────────┬─────────┘
         │ plan.json artifact
         ▼
┌──────────────────────────────────────────┐
│ apply-and-pr                             │
│ Skipped when dryRun=true                 │
│ Requires manual approval gate            │  ← human clicks "Approve" in GitHub UI
│ (contents:write + pull-requests:write)   │
│                                          │
│  • Download plan.json                    │
│  • remediate apply [--skip-rescan]       │
│  • remediate pr --repo-dir ...           │
│  • Upload validation report artifact     │
└──────────────────────────────────────────┘
```

### `workflow_dispatch` inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `applicationId` | string | *(blank = all)* | Target a single Sonatype app ID |
| `repoFilter` | string | *(blank = all)* | Target a single repo e.g. `owner/my-service` |
| `severityScope` | string | `high` | Minimum severity to remediate (`critical`, `high`, `medium`) |
| `dryRun` | boolean | `true` | Plan only — skip apply and PR creation |
| `skipRescan` | boolean | `false` | Skip the Sonatype IQ Server re-scan step |

### Permissions

| Scope | Level |
|---|---|
| Top-level (all jobs) | `contents: read` |
| `apply-and-pr` job only | `contents: write`, `pull-requests: write` |

### Security hardening

- All third-party Actions are pinned to **full commit SHAs** (not floating tags)
- `persist-credentials: false` on every checkout
- Secrets are never printed; `SONATYPE_TOKEN` and `REMEDIATION_PAT` are only
  passed as environment variables to the specific steps that need them
- The `apply-and-pr` job runs only after a human approves the
  `remediation-approval` environment gate
- Branch naming: `remediate/<dependency>-<version>` — re-runs update the
  existing PR instead of opening duplicates

---

## Requirements

| Tool | Version | Download |
|---|---|---|
| Java | 21+ | https://adoptium.net |
| Maven | 3.9+ | Bundled `mvnw` / https://maven.apache.org |
| Git | Any | https://git-scm.com |

---

## Integrating your Spring Boot projects

This tool acts as a **central security hub**. Register your Spring Boot repos
once and it scans and remediates all of them automatically.

### Step 1 — Register each project in `repos.yml`

Edit [`repos.yml`](repos.yml) and add one entry per service:

```yaml
repos:
  - name: "My Service"
    repo: "your-org/your-service"
    branch: "main"
    sonatypeAppId: "your-service"   # publicId registered in IQ Server
    mavenModule: "."                 # subfolder with pom.xml, "." for root
    enabled: true
```

The workflow automatically runs against every `enabled: true` entry.

### Step 2 — Add repository secrets

| Secret | Where to add | Description |
|---|---|---|
| `REMEDIATION_PAT` | This repo → Settings → Secrets → Actions | Fine-grained PAT with `Contents` + `Pull requests` read/write on all target repos |
| `SONATYPE_USER` | This repo → Settings → Secrets → Actions | IQ Server username |
| `SONATYPE_TOKEN` | This repo → Settings → Secrets → Actions | IQ Server token / password |
| `IQ_SERVER_URL` | This repo → Settings → Secrets → Actions | Full URL e.g. `http://iq.example.com:8070` |

Create the PAT at:  
`GitHub → Settings → Developer settings → Fine-grained tokens → New token`  
Permissions needed: `Contents: Read and Write`, `Pull requests: Read and Write`

### Step 3 — (Optional) Add a trigger to each Spring Boot repo

Copy the template into each target repo:

```
templates/sonatype-remediation-trigger.yml
  →  your-spring-boot-repo/.github/workflows/sonatype-remediation-trigger.yml
```

Edit the three variables at the top:

```yaml
env:
  REMEDIATION_REPO: "your-org/sonatype-remediation-workflow"
  SONATYPE_APP_ID:  "order-service"
  MAVEN_MODULE:     "."
```

Add one secret to each Spring Boot repo:

```
REMEDIATION_WORKFLOW_TOKEN = <same fine-grained PAT>
```

### How the multi-repo flow works

```
repos.yml
  sample-vulnerable-service ──┐
  your-service               ──┼── build-matrix emits JSON matrix
  another-service            ──┘
                                        │
                        plan job (matrix, parallel, one per repo)
                                        │
                        apply-and-pr job (matrix, parallel)
                        requires manual approval gate
                        opens PRs in each target repo
```

**Key behaviours:**
- All repos are scanned in parallel
- One repo failing does not cancel others (`fail-fast: false`)
- Each repo gets its own `plan.json` artifact to download and inspect
- PRs are opened in the **target repo**, not in this workflow repo
- The manual approval gate covers all repos at once

### Running against a single repo on demand

```
Actions > Run workflow

  applicationId: sample-vulnerable-service
  repoFilter:    japavinayteja/sample-vulnerable-service
  severityScope: high
  dryRun:        false
  skipRescan:    true          ← set false only when IQ Server is reachable
```

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-change`
3. Make your changes and ensure `.\mvnw.cmd -B clean verify` passes
4. Open a Pull Request

---

## Reporting a vulnerability

Please do **not** open a public GitHub Issue to report a security vulnerability.

Report it privately by email: **[vinayteja.japa@gmail.com](mailto:vinayteja.japa@gmail.com)**

See [SECURITY.md](SECURITY.md) for the full disclosure policy, expected
response times, and scope details.

---

## License

Apache 2.0 — see [LICENSE](LICENSE) for details.

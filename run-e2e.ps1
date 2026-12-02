# =============================================================================
# run-e2e.ps1  —  full end-to-end remediation run (PowerShell)
#
# Runs: build CLI → plan → apply → pr (skipped when $DryRun = $true)
#
# Optional env vars:
#   $env:IQ_SERVER_URL        Enterprise IQ Server URL (if unset, uses Sonatype OSS Index)
#   $env:SONATYPE_USER        IQ Server user
#   $env:SONATYPE_TOKEN       IQ Server token
#   $env:OSS_INDEX_USER       OSS Index username
#   $env:OSS_INDEX_TOKEN      OSS Index token
#   $env:APP_ID               Application ID          (default: sample-service)
#   $env:REPO_PATH            Path to repo            (default: .\local-vulnerable-service)
#   $env:DRY_RUN              "true" = plan only       (default: true)
#   $env:GITHUB_TOKEN         For real PR creation     (optional)
#   $env:GITHUB_REPOSITORY    e.g. my-org/my-repo      (optional)
# =============================================================================
$ErrorActionPreference = "Stop"

$Root     = $PSScriptRoot
$AppId    = if ($env:APP_ID)    { $env:APP_ID }    else { "sample-service" }
$RepoPath = if ($env:REPO_PATH) { $env:REPO_PATH } else { Join-Path $Root "local-vulnerable-service" }
$DryRun   = if ($env:DRY_RUN)   { $env:DRY_RUN }   else { "true" }
$CliJar   = Join-Path $Root "target\sonatype-remediation-workflow-1.0.0-SNAPSHOT.jar"

Write-Host "======================================================"
Write-Host "  Sonatype Remediation — End-to-End Run"
Write-Host "======================================================"
$Provider = if ($env:IQ_SERVER_URL) { "Sonatype IQ Server ($($env:IQ_SERVER_URL))" } else { "Sonatype OSS Index + OSV API" }
Write-Host "  Provider  : $Provider"
Write-Host "  App ID    : $AppId"
Write-Host "  Repo      : $RepoPath"
Write-Host "  Dry Run   : $DryRun"
Write-Host "======================================================"
Write-Host ""

# ---- Step 1: Build CLI ----
Write-Host "[1/4] Building Remediation CLI ..."
Push-Location $Root
& .\mvnw.cmd -B clean package -DskipTests -q
if ($LASTEXITCODE -ne 0) { throw "CLI build failed" }
Pop-Location
Write-Host "      Done -> $CliJar"
Write-Host ""

# ---- Step 2: Plan ----
Write-Host "[2/4] Generating remediation plan ..."
& java -jar $CliJar plan --application $AppId --repo $RepoPath
if ($LASTEXITCODE -ne 0) { throw "Plan step failed" }
Write-Host ""
Write-Host "      plan.json written to: $(Join-Path $Root 'plan.json')"
Write-Host ""

if ($DryRun -eq "true") {
    Write-Host "======================================================"
    Write-Host "  DRY_RUN=true  —  stopping after plan."
    Write-Host "  Set `$env:DRY_RUN='false' and re-run to apply and open PRs."
    Write-Host "======================================================"
    exit 0
}

# ---- Step 3: Apply & self-heal ----
Write-Host "[3/4] Applying patches and running validation ..."
& java -jar $CliJar apply --plan plan.json
if ($LASTEXITCODE -ne 0) { throw "Apply step failed" }
Write-Host ""

# ---- Step 4: Publish PRs ----
Write-Host "[4/4] Publishing Pull Requests ..."
& java -jar $CliJar pr --plan plan.json
if ($LASTEXITCODE -ne 0) { throw "PR step failed" }
Write-Host ""

Write-Host "======================================================"
Write-Host "  Remediation run complete. Check plan.json for PR links."
Write-Host "======================================================"

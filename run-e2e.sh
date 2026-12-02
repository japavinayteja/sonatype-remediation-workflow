#!/usr/bin/env bash
# =============================================================================
# run-e2e.sh  —  full end-to-end remediation run
#
# Runs: build CLI → plan → apply → pr (skipped when DRY_RUN=true)
#
# Optional env vars:
#   IQ_SERVER_URL   Enterprise IQ Server URL (if unset, uses Sonatype OSS Index)
#   SONATYPE_USER   IQ Server user
#   SONATYPE_TOKEN  IQ Server token
#   OSS_INDEX_USER  OSS Index username
#   OSS_INDEX_TOKEN OSS Index token
#   APP_ID          Application ID                 (default: sample-service)
#   REPO_PATH       Path to the Spring Boot repo   (default: ./local-vulnerable-service)
#   DRY_RUN         true = plan only, no PR        (default: true)
#   GITHUB_TOKEN    Required only for real PR creation (optional)
#   GITHUB_REPOSITORY  e.g. my-org/my-repo        (optional)
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

APP_ID="${APP_ID:-sample-service}"
REPO_PATH="${REPO_PATH:-${SCRIPT_DIR}/local-vulnerable-service}"
DRY_RUN="${DRY_RUN:-true}"
CLI_JAR="${SCRIPT_DIR}/target/sonatype-remediation-workflow-1.0.0-SNAPSHOT.jar"

echo "======================================================"
echo "  Sonatype Remediation — End-to-End Run"
echo "======================================================"
PROVIDER="${IQ_SERVER_URL:-Sonatype OSS Index + OSV API}"
echo "  Provider  : ${PROVIDER}"
echo "  App ID    : ${APP_ID}"
echo "  Repo      : ${REPO_PATH}"
echo "  Dry Run   : ${DRY_RUN}"
echo "======================================================"
echo ""

# ---- Step 1: Build the CLI ----
echo "[1/4] Building Remediation CLI ..."
./mvnw -B clean package -DskipTests -q
echo "      Done → ${CLI_JAR}"
echo ""

# ---- Step 2: Plan ----
echo "[2/4] Generating remediation plan ..."
java -jar "${CLI_JAR}" plan \
  --application "${APP_ID}" \
  --repo        "${REPO_PATH}"
echo ""
echo "      plan.json written to: ${SCRIPT_DIR}/plan.json"
echo ""

if [ "${DRY_RUN}" = "true" ]; then
  echo "======================================================"
  echo "  DRY_RUN=true  —  stopping after plan."
  echo "  Set DRY_RUN=false and re-run to apply and open PRs."
  echo "======================================================"
  exit 0
fi

# ---- Step 3: Apply & self-heal ----
echo "[3/4] Applying patches and running validation ..."
java -jar "${CLI_JAR}" apply \
  --plan plan.json
echo ""

# ---- Step 4: Create / update Pull Requests ----
echo "[4/4] Publishing Pull Requests ..."
java -jar "${CLI_JAR}" pr \
  --plan plan.json
echo ""

echo "======================================================"
echo "  Remediation run complete. Check plan.json for PR links."
echo "======================================================"

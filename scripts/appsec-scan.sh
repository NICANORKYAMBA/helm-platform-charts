#!/usr/bin/env bash
# Application security gates (docs/21). One script, so CI, `make appsec`, the Tekton pipeline's
# checks and tests/appsec-tests.sh all run the same scanners, at the same pinned digests, with
# the same flags.
#
#   scripts/appsec-scan.sh                  # every gate, on this repository
#   scripts/appsec-scan.sh sast secrets     # only these gates
#   TARGET=/some/dir scripts/appsec-scan.sh sast   # scan another directory with this repo's rules
#
# Gates (each exits non-zero on a finding):
#   secrets    gitleaks: the full git history (when TARGET is a git repository) and the working tree
#   sast       Semgrep: registry rule packs and the custom rules in appsec/semgrep/ (whose own
#              tests run first: a rule that stopped matching would pass everything)
#   workflows  zizmor: the GitHub Actions workflows and Dependabot settings
#   iac        Checkov: Dockerfiles, Helm charts and committed secrets, with .checkov.yaml
#   sca        Trivy: the apps' dependency lock files (fixable HIGH and CRITICAL) and secrets
#
# DAST (OWASP ZAP) needs a running app, so it runs in the CI deploy job, against kind.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
TARGET=$(cd "${TARGET:-$REPO}" && pwd)

# Scanner images, pinned by digest (a tag can be re-pushed). Update tag and digest together.
GITLEAKS=zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
SEMGREP=semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40
ZIZMOR=ghcr.io/zizmorcore/zizmor:1.34.0@sha256:7f345fd799c6c70a228d2e32e36cd5cf679fd622bc4431bc9cd8a8c02cda27c3
CHECKOV=bridgecrew/checkov:3.4.20@sha256:1c5f618d66e66483f015ece1beded362239ab77ac9de6841a3c89c44b2dadfb3
TRIVY=${TRIVY_IMAGE:-aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb}

# The registry packs: the languages and file types in this repository
SEMGREP_PACKS=(p/python p/flask p/javascript p/nodejs p/dockerfile p/secrets p/github-actions)

# Each gate ends with "|| return 1" after every command but the last. The gates are called from
# an if, and bash ignores set -e inside a function called from an if: without it, only the last
# command's exit code would count (tests/appsec-tests.sh caught a history leak passing that way).
#
# Every scanner gets the target read-only: a scanner has no reason to change what it scans
run() { docker run --rm -v "$TARGET:/src:ro" -v "$REPO:/repo:ro" -w /src "$@"; }

gate_secrets() {
  if git -C "$TARGET" rev-parse --git-dir >/dev/null 2>&1; then
    # every commit on every branch: a secret deleted in a later commit is still in the history
    run "$GITLEAKS" git /src --redact --no-banner --log-level warn || return 1
  fi
  run "$GITLEAKS" dir /src --redact --no-banner --log-level warn
}

gate_sast() {
  run "$SEMGREP" semgrep --metrics=off --quiet --test /repo/appsec/semgrep/ || return 1
  local packs=()
  for p in "${SEMGREP_PACKS[@]}"; do packs+=(--config "$p"); done
  run "$SEMGREP" semgrep scan --metrics=off --error --quiet "${packs[@]}" --config /repo/appsec/semgrep/ /src
}

gate_workflows() {
  # With a token, zizmor also checks online: actions pinned to commits that are not in the
  # action's repository (impostor commits) and actions with known advisories.
  # The token is passed by name (-e GH_TOKEN), so its value never appears in a command line.
  if [ -n "${GH_TOKEN:-}" ]; then
    run -e GH_TOKEN "$ZIZMOR" --no-progress /src
  else
    run "$ZIZMOR" --offline --no-progress /src
  fi
}

gate_iac() {
  run "$CHECKOV" --config-file /repo/.checkov.yaml -d /src
}

gate_sca() {
  # a cache volume, so the vulnerability database is downloaded once, not on every run
  run -v appsec-trivy-cache:/root/.cache/trivy "$TRIVY" fs --quiet \
    --scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
    --skip-dirs /src/tests/fixtures/vulnerable-image --skip-dirs /src/appsec/semgrep /src
}

gates=("$@")
[ ${#gates[@]} -eq 0 ] && gates=(secrets sast workflows iac sca)
failed=()
for g in "${gates[@]}"; do
  declare -F "gate_$g" >/dev/null || { echo "unknown gate: $g (secrets sast workflows iac sca)" >&2; exit 2; }
  echo "== $g"
  if "gate_$g"; then echo "PASS $g"; else echo "FAIL $g"; failed+=("$g"); fi
done
if [ ${#failed[@]} -gt 0 ]; then
  echo "failed gates: ${failed[*]}" >&2
  exit 1
fi
echo "all gates passed: ${gates[*]}"

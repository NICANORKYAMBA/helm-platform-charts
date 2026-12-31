#!/usr/bin/env bash
# Tests for the application security gates (docs/21, section 7), run in CI.
#
# A gate that passes the repository proves nothing on its own: a scanner that crashed, scanned 0
# files or lost its rules also "passes" (Checkov's github_actions framework did exactly that,
# finding 3). So each gate is also run on a throwaway directory with one known problem planted
# in it, and must FAIL there, naming the problem.
#
# The planted problems are written at run time into a temporary directory and deleted after.
# None of them is committed: the fake access key is generated fresh on every run, so no secret
# scanner (here or on GitHub) ever sees one in this repository.
set -uo pipefail
cd "$(dirname "$0")/.."
REPO=$PWD
scan=$REPO/scripts/appsec-scan.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pass=0; fail=0

expect_fail() {  # expect_fail <gate> <text the output must contain> <name> <planted dir>
  local gate="$1" text="$2" name="$3" dir="$4" out rc
  out=$(TARGET="$dir" "$scan" "$gate" 2>&1); rc=$?
  if [[ $rc -ne 0 && "$out" == *"$text"* ]]; then echo "  PASS  $name"; pass=$((pass+1))
  else echo "  FAIL  $name (exit $rc, expected a failure naming '$text')"; echo "$out" | tail -5 | sed 's/^/        /'; fail=$((fail+1)); fi
}
expect_pass() {  # expect_pass <name> <command...>
  local name="$1" out rc; shift
  out=$("$@" 2>&1); rc=$?
  if [[ $rc -eq 0 ]]; then echo "  PASS  $name"; pass=$((pass+1))
  else echo "  FAIL  $name (exit $rc)"; echo "$out" | tail -5 | sed 's/^/        /'; fail=$((fail+1)); fi
}
plant() { mkdir -p "$work/$1"; echo "$work/$1"; }

# A random AWS-style access key ID: AKIA + 16 characters of base32. Built here, never stored.
fake_key() { printf 'AKIA%s' "$(head -c 64 /dev/urandom | base32 | tr -dc 'A-Z2-7' | head -c 16)"; }

echo "secrets (gitleaks)"
d=$(plant secret-in-tree)
printf 'AWS_ACCESS_KEY_ID=%s\nAWS_REGION=eu-west-1\n' "$(fake_key)" > "$d/settings.env"
expect_fail secrets "leaks found" "an access key in the working tree is found" "$d"

# Deleted in the next commit, so the tree is clean: only the history still has it
d=$(plant secret-in-history)
git -C "$d" init -q
printf 'AWS_ACCESS_KEY_ID=%s\n' "$(fake_key)" > "$d/settings.env"
git -C "$d" add . && git -C "$d" -c user.name=test -c user.email=test@example.invalid commit -qm "add settings"
git -C "$d" rm -q settings.env && git -C "$d" -c user.name=test -c user.email=test@example.invalid commit -qm "remove settings"
expect_fail secrets "leaks found" "an access key deleted in a later commit is still found in the history" "$d"

echo "sast (Semgrep)"
d=$(plant fallback-secret)
cat > "$d/app.py" <<'EOF'
import os
SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-not-a-real-key")
EOF
expect_fail sast "secret-env-with-literal-fallback" "a literal fallback for a secret is found (custom rule)" "$d"

d=$(plant unbounded-body)
cat > "$d/server.js" <<'EOF'
const http = require('http');
http.createServer((req, res) => {
  let body = '';
  req.on('data', chunk => { body += chunk; });
  req.on('end', () => res.end(body));
}).listen(8080);
EOF
expect_fail sast "unbounded-request-body" "a request body with no size limit is found (custom rule)" "$d"

d=$(plant flask-debug)
cat > "$d/app.py" <<'EOF'
from flask import Flask
app = Flask(__name__)
if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
EOF
expect_fail sast "debug" "Flask debug mode is found (registry pack)" "$d"

echo "workflows (zizmor)"
d=$(plant workflow-injection)
mkdir -p "$d/.github/workflows"
cat > "$d/.github/workflows/triage.yml" <<'EOF'
name: triage
on: issues
permissions: {}
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "New issue: ${{ github.event.issue.title }}"
EOF
expect_fail workflows "template-injection" "an issue title expanded into a script is found" "$d"

echo "iac (Checkov)"
d=$(plant root-dockerfile)
cat > "$d/Dockerfile" <<'EOF'
FROM python:3.11-slim
COPY app.py /app/app.py
CMD ["python", "/app/app.py"]
EOF
expect_fail iac "CKV_DOCKER_3" "an image that runs as root is found" "$d"

echo "sca (Trivy)"
d=$(plant old-dependency)
printf 'flask==0.12.2\npyyaml==5.3\n' > "$d/requirements.txt"
expect_fail sca "CVE-" "dependencies with fixed HIGH and CRITICAL vulnerabilities are found" "$d"

echo "suppressions"
expect_pass "every suppression in the repository has a reason and a current review date" \
  python3 scripts/check-suppressions.py .
d=$(plant expired-suppression)
mkdir -p "$d/appsec"
printf 'skip-check:\n  # reason: accepted for the migration. review: 2020-01-01\n  - CKV_K8S_21\n' > "$d/.checkov.yaml"
printf '10049\tIGNORE\t(responses are no-store on purpose. review: 2099-01-01)\n10020\tIGNORE\t\n' > "$d/appsec/zap-rules.tsv"
printf 'image: app:1.0  # checkov:skip=CKV_K8S_43\n' > "$d/values.yaml"
out=$(python3 scripts/check-suppressions.py "$d" 2>&1); rc=$?
for want in "review date 2020-01-01 has passed" "rule 10020: no reason" "inline suppression without a reason"; do
  if [[ $rc -ne 0 && "$out" == *"$want"* ]]; then echo "  PASS  refused: $want"; pass=$((pass+1))
  else echo "  FAIL  not refused: $want (exit $rc)"; echo "$out" | sed 's/^/        /'; fail=$((fail+1)); fi
done

echo "Passed: $pass  Failed: $fail"
[[ $fail -eq 0 ]]

#!/usr/bin/env bash
# Offline tests for cluster/compliance/cis-gate.py (docs/20 section 2.4), run in CI.
# The fixtures are small synthetic kube-bench reports, not real scans.
set -uo pipefail
cd "$(dirname "$0")/.."
gate=cluster/compliance/cis-gate.py; reg=cluster/compliance/cis-exceptions.yaml; fx=tests/fixtures/kube-bench
pass=0; fail=0
expect() {  # expect <exit code> <text the output must contain> <name> <args...>
  local code="$1" text="$2" name="$3"; shift 3
  out=$(python3 "$gate" "$@" 2>&1); rc=$?
  if [[ $rc -eq $code && "$out" == *"$text"* ]]; then echo "  PASS  $name"; pass=$((pass+1))
  else echo "  FAIL  $name (exit $rc)"; echo "        $out" | head -3; fail=$((fail+1)); fi
}
echo "cis-gate"
expect 0 "all accepted"         "only accepted FAILs pass"                "$fx/accepted" "$reg"
expect 1 "unaccepted FAIL 1.2.16" "a new FAIL is refused"                 "$fx/new-fail" "$reg"
expect 1 "stale exception 1.1.19" "an exception that now passes is stale" "$fx/stale"    "$reg"
expect 1 "expired on 2020-01-01"  "an expired exception is refused"       "$fx/accepted" "$fx/expired-exceptions.yaml"
expect 1 "no kube-bench results"  "an empty report is refused"            "$fx"          "$reg"
echo "Passed: $pass  Failed: $fail"
[[ $fail -eq 0 ]]

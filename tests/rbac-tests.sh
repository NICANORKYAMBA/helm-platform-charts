#!/usr/bin/env bash
# Access tests for developers in platform-dev (docs/15, section 8). Needs gitops/team-access.yaml
# applied. Each case asks the API server (kubectl auth can-i, as an impersonated member of the
# developers group), and the last one tries the real attack: minting a token for eso-vault.
set -uo pipefail

NS=${NS:-platform-dev}
AS=(--as=dev-test --as-group=platform-dev:developers)
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; echo "        $2" | cut -c1-240; fail=$((fail+1)); }
can() {  # can <yes|no> <verb> <resource> [subresource]
  local sub=${4:+--subresource=$4}
  out=$(kubectl auth can-i "$2" "$3" -n "$NS" "${AS[@]}" $sub 2>&1)
  [[ "$out" == "$1" ]] && ok "developers $( [[ $1 == yes ]] && echo can || echo "can't" ) $2 $3${4:+/$4}" || bad "$2 $3${4:+/$4}: expected $1" "$out"
}

echo "Developer access tests in namespace $NS"
can yes get    pods
can yes get    pods log
can yes list   deployments.apps
can yes get    externalsecrets.external-secrets.io
can yes create pods portforward
can no  get    secrets
can no  list   secrets
can no  create pods
can no  create pods exec
can no  create deployments.apps
can no  patch  deployments.apps
can no  create serviceaccounts token
can no  create externalsecrets.external-secrets.io

out=$(kubectl -n "$NS" create token eso-vault --audience=vault --duration=10m "${AS[@]}" 2>&1)
[[ "$out" == *'cannot create resource "serviceaccounts/token"'* ]] && ok "minting a Vault token for eso-vault is refused" || bad "minting a token for eso-vault: expected Forbidden" "${out:0:40}"

echo "Passed: $pass  Failed: $fail"
[[ $fail -eq 0 ]]

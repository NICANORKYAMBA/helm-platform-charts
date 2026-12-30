#!/usr/bin/env bash
# Admission tests for the platform-dev guardrails (docs/14). Needs a cluster with Kyverno,
# policies/require-signed-images.yaml and gitops/namespaces.yaml applied.
# Every case is a server-side dry run: the API server and its webhooks decide, nothing is created.
set -uo pipefail

NS=${NS:-platform-dev}
G=ghcr.io/nicanorkyamba/helm-platform-charts
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; echo "        $2" | cut -c1-240; fail=$((fail+1)); }

# A pod spec that meets Pod Security "restricted", so only the image decides
restricted() {
  printf '{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":10001,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"c","image":"%s","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' "$1"
}
try() {  # try <image> [overrides] -> prints the admitted image, or the error
  kubectl -n "$NS" run policy-test --restart=Never --dry-run=server --image="$1" \
    --overrides="${2:-$(restricted "$1")}" -o jsonpath='{.spec.containers[0].image}' 2>&1
}
expect_admit() {  # the image must be admitted and pinned to a digest
  out=$(try "$2"); [[ "$out" == *"@sha256:"* && "$out" != *rror* ]] && ok "$1" || bad "$1" "$out"
}
expect_deny() {   # must be refused, and the message must contain $3
  out=$(try "$2" "${4:-}"); [[ "$out" == *"$3"* ]] && ok "$1" || bad "$1" "$out"
}

echo "Admission tests in namespace $NS"
expect_admit "signed release image (backend-api) is admitted and pinned to its digest" "$G/backend-api:1.0.1"
expect_admit "signed release image (node-api) is admitted and pinned to its digest"    "$G/node-api:1.0.1"
expect_deny  "unsigned image is refused"                       "nginxinc/nginx-unprivileged:1.27-alpine" "must be signed by the release workflow"
expect_deny  "image signed by someone else (Trivy) is refused" "aquasec/trivy:0.76.2"                    "must be signed by the release workflow"
expect_deny  "a digest nobody published is refused"            "$G/node-api@sha256:$(printf x | sha256sum | cut -d' ' -f1)" "require-signed-images"
expect_deny  "a tag that doesn't exist is refused"             "$G/node-api:9.9.9"                       "require-signed-images"
expect_deny  "signed image run privileged as root is refused by Pod Security" "$G/node-api:1.0.1" "violates PodSecurity" \
  "{\"spec\":{\"containers\":[{\"name\":\"c\",\"image\":\"$G/node-api:1.0.1\",\"securityContext\":{\"privileged\":true,\"runAsUser\":0}}]}}"

echo
echo "Passed: $pass  Failed: $fail"
[ "$fail" -eq 0 ]

#!/usr/bin/env bash
# Admission tests for the platform-dev guardrails (docs/14, docs/16). Needs a cluster with
# Kyverno, both policies in policies/ and gitops/namespaces.yaml applied. The Harbor cases run
# only if the in-cluster Harbor and Tekton Chains are installed (docs/16); they find their images
# from the TaskRuns in platform-ci, so they follow whatever the pipeline last built.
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

H=harbor.harbor.svc.cluster.local/platform
# image of the newest TaskRun whose Chains status is $1 (true: signed; failed: pushed, never signed)
built() {
  kubectl -n platform-ci get taskruns -o json 2>/dev/null | jq -r --arg s "$1" \
    '[.items | sort_by(.metadata.creationTimestamp)[] | select(.metadata.annotations["chains.tekton.dev/signed"] == $s)
      | .status.results[]? | select(.name == "IMAGE_URL") | .value] | last // empty'
}
signed=$(built true); unsigned=$(built failed)
if [[ -n $signed ]]; then
  echo "Harbor images (Tekton Chains)"
  expect_admit "image signed by Tekton Chains is admitted and pinned ($signed)" "$signed"
  expect_deny  "a digest Chains never signed is refused" "${signed%%:*}@sha256:$(printf x | sha256sum | cut -d' ' -f1)" "require-chains-signed-images"
  [[ -n $unsigned ]] && expect_deny "image pushed to Harbor but never signed is refused ($unsigned)" "$unsigned" "must be signed by Tekton Chains"
  expect_deny  "image in another Harbor project needs the release signature" \
    "harbor.harbor.svc.cluster.local/platform-signatures/chains:latest" "require-signed-images"
  expect_deny  "a signed Harbor image does not carry an unsigned one in the same pod" "$signed" "must be signed by the release workflow" \
    "$(restricted "$signed" | jq -c '.spec.containers += [.spec.containers[0] | .name = "d" | .image = "nginxinc/nginx-unprivileged:1.27-alpine"]')"
else
  echo "Harbor images: skipped (no TaskRun signed by Tekton Chains in platform-ci)"
fi

echo
echo "Passed: $pass  Failed: $fail"
[ "$fail" -eq 0 ]

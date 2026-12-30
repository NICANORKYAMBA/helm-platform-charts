#!/usr/bin/env bash
# Admission tests for platform-ci (docs/16): policies/ci-pod-security.yaml must enforce Pod Security
# "restricted", with the one BuildKit exception and nothing more. Server-side dry runs: the API
# server and Kyverno decide, nothing is created.
set -uo pipefail

NS=${NS:-platform-ci}
BK=docker.io/moby/buildkit:v0.35.2-rootless@sha256:0d706fe3ed5604c894881c3c2b15a15f786f90520c3e40d3954b93c03db52585
BB=busybox:1.36
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; echo "        $2" | cut -c1-240; fail=$((fail+1)); }

RSC='{"runAsNonRoot":true,"runAsUser":1000,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}'
BSC='{"runAsNonRoot":true,"runAsUser":1000,"runAsGroup":1000,"seccompProfile":{"type":"Unconfined"}}'
pod() {  # pod <image> <container securityContext JSON> [extra pod spec JSON, merged]
  jq -nc --arg i "$1" --argjson sc "$2" --argjson x "${3:-{\}}" \
    '{apiVersion:"v1",kind:"Pod",metadata:{name:"ci-policy-test"},spec:({restartPolicy:"Never",containers:[{name:"c",image:$i,securityContext:$sc}]} * $x)}'
}
try() { pod "$@" | kubectl -n "$NS" apply --dry-run=server -f - -o name 2>&1 | grep -v '^Warning'; }
expect_admit() { out=$(try "${@:2}"); [[ "$out" == "pod/ci-policy-test" ]] && ok "$1" || bad "$1" "$out"; }
expect_deny()  { out=$(try "${@:3}"); [[ "$out" == *"$2"* ]] && ok "$1" || bad "$1 (expected: $2)" "$out"; }

with() { jq -c "$1" <<<"$2"; }   # with <jq filter> <json>

echo "CI admission tests in namespace $NS"
expect_admit "a restricted pod is admitted"                       $BB "$RSC"
expect_admit "the pinned BuildKit image with seccomp Unconfined is admitted" $BK "$BSC"
expect_deny  "BuildKit privileged is refused"           "privileged containers"      $BK "$(with '.privileged=true' "$BSC")"
expect_deny  "BuildKit as root is refused"              "non-root"                   $BK "$(with '.runAsUser=0' "$BSC")"
expect_deny  "BuildKit with SYS_ADMIN added is refused" "capabilities may not be added" $BK "$(with '.capabilities={add:["SYS_ADMIN"]}' "$BSC")"
expect_deny  "BuildKit with hostPath is refused"        "volumes are allowed"        $BK "$BSC" '{"volumes":[{"name":"h","hostPath":{"path":"/"}}]}'
expect_deny  "BuildKit with hostNetwork is refused"     "host namespaces"            $BK "$BSC" '{"hostNetwork":true}'
expect_deny  "another BuildKit tag can't use Unconfined" "only the pinned BuildKit"  docker.io/moby/buildkit:rootless "$BSC"
expect_deny  "the short image name doesn't match the exception" "only the pinned BuildKit" "${BK#docker.io/}" "$BSC"
expect_deny  "any other image with Unconfined is refused" "only the pinned BuildKit" $BB "$(with '.seccompProfile.type="Unconfined"' "$RSC")"
expect_deny  "privilege escalation outside BuildKit is refused" "allowPrivilegeEscalation" $BB "$(with 'del(.allowPrivilegeEscalation)' "$RSC")"
expect_deny  "capabilities not dropped outside BuildKit is refused" "drop ALL"      $BB "$(with 'del(.capabilities)' "$RSC")"
expect_deny  "a BuildKit init container can't smuggle a root sidecar" "non-root"     $BK "$BSC" \
  "{\"initContainers\":[{\"name\":\"i\",\"image\":\"$BB\",\"securityContext\":$(with '.runAsUser=0|.runAsNonRoot=false' "$RSC")}]}"

echo "Passed: $pass  Failed: $fail"
[[ $fail -eq 0 ]]

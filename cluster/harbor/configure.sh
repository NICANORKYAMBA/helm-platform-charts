#!/usr/bin/env bash
# Configure the lab Harbor for the CI pipeline (docs/16). Safe to run again.
#   - private project "platform": scan on push, pulls of images with any Critical finding refused,
#     every tag immutable. Not "High": Harbor counts findings that have no fix, and Debian-based
#     images carry dozens of those, so every image would be unpullable. The pipeline blocks
#     fixable High and Critical before the push; Harbor blocks Critical at pull time, including
#     CVEs published after the build (docs/16);
#   - private project "platform-signatures" for Chains' signatures and attestations;
#   - robot "tekton-push" (push and pull, Secret platform-ci/harbor-push) for the pipeline and
#     Chains, and robot "platform-dev-pull" (pull only, Secret platform-dev/harbor-pull) for the
#     nodes. Both are limited to those two projects and expire in 30 days. Their secrets go straight
#     into Secrets and are never printed. ROTATE=1 ./configure.sh issues new secrets (the old
#     ones stop working at once).
# The admin password is read from ~/.harbor-lab/secrets.env and reaches curl through a netrc
# file descriptor, never as an argument.
set -euo pipefail

LAB=~/.harbor-lab
PORT=${PORT:-18080}
REGISTRY=harbor.harbor.svc.cluster.local
# shellcheck disable=SC1091
source "$LAB/secrets.env"

kubectl -n harbor port-forward svc/harbor "$PORT:443" >/dev/null 2>&1 & pf=$!
trap 'kill $pf 2>/dev/null' EXIT
for _ in $(seq 1 20); do curl -sf --cacert "$LAB/ca.crt" --resolve "$REGISTRY:$PORT:127.0.0.1" "https://$REGISTRY:$PORT/api/v2.0/ping" >/dev/null && break; sleep 1; done

api() {  # api <method> <path> [json body]
  # HTTPS through the port-forward, checked against the lab CA under Harbor's real name
  curl -sS --fail-with-body -X "$1" "https://$REGISTRY:$PORT/api/v2.0$2" \
    --cacert "$LAB/ca.crt" --resolve "$REGISTRY:$PORT:127.0.0.1" \
    --netrc-file <(printf 'machine %s login admin password %s\n' "$REGISTRY" "$HARBOR_ADMIN_PASSWORD") \
    -H 'Content-Type: application/json' ${3:+-d "$3"}
}

echo "== project platform (private, scan on push, block Critical at pull time)"
if [[ $(api GET '/projects?name=platform' | jq '[.[] | select(.name=="platform")] | length') == 0 ]]; then
  api POST /projects '{"project_name":"platform","public":false}' >/dev/null
fi
api PUT /projects/platform '{"metadata":{"public":"false","auto_scan":"true","prevent_vul":"true","severity":"critical"}}' >/dev/null
api GET /projects/platform | jq -c '.metadata'

echo "== every tag in platform is immutable"
if [[ $(api GET /projects/platform/immutabletagrules | jq 'length') == 0 ]]; then
  api POST /projects/platform/immutabletagrules '{"action":"immutable","template":"immutable_template",
    "tag_selectors":[{"kind":"doublestar","decoration":"matches","pattern":"**"}],
    "scope_selectors":{"repository":[{"kind":"doublestar","decoration":"repoMatches","pattern":"**"}]}}' >/dev/null
fi
api GET /projects/platform/immutabletagrules | jq -c '[.[] | {disabled, tags: .tag_selectors[0].pattern}]'

echo "== project platform-signatures (private): cosign signatures and SLSA attestations from Tekton Chains"
# Separate from "platform" because Harbor treats an attestation (.att) as an image: it can't scan
# it, and the vulnerability policy then refuses to serve it. Nothing here is runnable, so the
# project has no vulnerability policy. Kyverno and cosign read from it (docs/16, section 7).
if [[ $(api GET '/projects?name=platform-signatures' | jq '[.[] | select(.name=="platform-signatures")] | length') == 0 ]]; then
  api POST /projects '{"project_name":"platform-signatures","public":false}' >/dev/null
fi
api GET /projects/platform-signatures | jq -c '.metadata'

robots='/robots?q=Level%3Dsystem'
# robot <name> <namespace> <secret name> <actions, comma-separated>: a system-level robot limited to
# projects platform and platform-signatures (one credential per registry host is all Chains and
# the kubelet use), 30 days. Its secret goes straight into a dockerconfigjson Secret, never printed.
robot() {  # ... [extra access on platform, JSON list]
  local name=$1 ns=$2 secret_name=$3 actions=$4 extra=${5:-[]}
  local access perms id secret=""
  access=$(jq -c -n --arg a "$actions" '[$a | split(",")[] | {resource:"repository", action:.}]')
  perms=$(jq -c -n --argjson a "$access" --argjson x "$extra" \
    '[{kind:"project",namespace:"platform",access:($a + $x)},{kind:"project",namespace:"platform-signatures",access:$a}]')
  id=$(api GET "$robots" | jq -r --arg n "robot\$$name" '[.[] | select(.name==$n)][0].id // empty')
  if [[ -n $id ]]; then   # keep the permissions as written here, even on an existing robot
    api GET "/robots/$id" | jq -c --argjson p "$perms" '.permissions = $p' | { read -r body; api PUT "/robots/$id" "$body" >/dev/null; }
  fi
  if [[ -z $id ]]; then
    secret=$(api POST /robots "$(jq -c -n --arg n "$name" --argjson p "$perms" '{name:$n, level:"system", duration:30, permissions:$p}')" | jq -r .secret)
  elif [[ ${ROTATE:-0} == 1 ]] || ! kubectl -n "$ns" get secret "$secret_name" >/dev/null 2>&1; then
    secret=$(api PATCH "/robots/$id" '{}' | jq -r .secret)
  fi
  [[ $secret == null ]] && { echo "Harbor returned no secret for $name"; exit 1; }
  if [[ -n $secret ]]; then
    local auth; auth=$(printf '%s' "robot\$$name:$secret" | base64 -w0)
    kubectl -n "$ns" create secret generic "$secret_name" --type=kubernetes.io/dockerconfigjson \
      --from-file=.dockerconfigjson=<(printf '{"auths":{"%s":{"auth":"%s"}}}' "$REGISTRY" "$auth") \
      --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    echo "   Secret $ns/$secret_name written (value not shown)"
  else
    echo "   $name exists and Secret $ns/$secret_name present (ROTATE=1 to issue a new secret)"
  fi
}

echo "== robot tekton-push: push and pull, for the pipeline and Tekton Chains in platform-ci"
# artifact:read on platform: the pipeline's last step reads Harbor's scan result for its image
robot tekton-push platform-ci harbor-push push,pull '[{"resource":"artifact","action":"read"}]'
echo "== robot platform-dev-pull: pull only, for the nodes running platform-dev"
robot platform-dev-pull platform-dev harbor-pull pull
# Kyverno's own identity: it reads images and their Chains signatures to admit pods
# (policies/require-chains-signed-images.yaml). Pull only, nothing else.
robot kyverno-verify kyverno harbor-pull pull
api GET "$robots" | jq -c '.[] | {name, expires: (.expires_at|todate), access: [.permissions[] | .namespace + ":" + ([.access[] | .resource + "/" + .action]|join(","))]}'

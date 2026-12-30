#!/usr/bin/env bash
# Configure the lab Harbor for the CI pipeline (docs/16). Safe to run again.
#   - private project "platform": scan on push, pulls of images with any Critical finding refused,
#     every tag immutable. Not "High": Harbor counts findings that have no fix, and Debian-based
#     images carry dozens of those, so every image would be unpullable. The pipeline blocks
#     fixable High and Critical before the push; Harbor blocks Critical at pull time, including
#     CVEs published after the build (docs/16);
#   - robot account "tekton-push": push and pull to that one project only, expires in 30 days.
#     Its secret goes straight into Secret harbor-push in platform-ci and is never printed.
#     ROTATE=1 ./configure.sh issues a new secret (the old one stops working at once).
# The admin password is read from ~/.harbor-lab/secrets.env and reaches curl through a netrc
# file descriptor, never as an argument.
set -euo pipefail

LAB=~/.harbor-lab
PORT=${PORT:-18080}
REGISTRY=harbor.harbor.svc.cluster.local
# shellcheck disable=SC1091
source "$LAB/secrets.env"

kubectl -n harbor port-forward svc/harbor "$PORT:80" >/dev/null 2>&1 & pf=$!
trap 'kill $pf 2>/dev/null' EXIT
for _ in $(seq 1 20); do curl -sf "http://127.0.0.1:$PORT/api/v2.0/ping" >/dev/null && break; sleep 1; done

api() {  # api <method> <path> [json body]
  curl -sS --fail-with-body -X "$1" "http://127.0.0.1:$PORT/api/v2.0$2" \
    --netrc-file <(printf 'machine 127.0.0.1 login admin password %s\n' "$HARBOR_ADMIN_PASSWORD") \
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

echo "== robot tekton-push (push and pull to platform only, 30 days)"
project_id=$(api GET /projects/platform | jq .project_id)
robots="/robots?q=Level%3Dproject%2CProjectID%3D$project_id"   # project robots aren't in a plain /robots list
robot_id=$(api GET "$robots" | jq -r '[.[] | select(.name=="robot$platform+tekton-push")][0].id // empty')
secret=""
if [[ -z $robot_id ]]; then
  secret=$(api POST /robots '{"name":"tekton-push","level":"project","duration":30,"description":"Tekton pipeline in platform-ci (docs/16)",
    "permissions":[{"kind":"project","namespace":"platform","access":[{"resource":"repository","action":"push"},{"resource":"repository","action":"pull"}]}]}' | jq -r .secret)
elif [[ ${ROTATE:-0} == 1 ]] || ! kubectl -n platform-ci get secret harbor-push >/dev/null 2>&1; then
  secret=$(api PATCH "/robots/$robot_id" '{}' | jq -r .secret)
fi
[[ $secret == null ]] && { echo "Harbor returned no robot secret"; exit 1; }
if [[ -n $secret ]]; then
  auth=$(printf '%s' "robot\$platform+tekton-push:$secret" | base64 -w0)
  kubectl -n platform-ci create secret generic harbor-push --type=kubernetes.io/dockerconfigjson \
    --from-file=.dockerconfigjson=<(printf '{"auths":{"%s":{"auth":"%s"}}}' "$REGISTRY" "$auth") \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  unset secret auth
  echo "   Secret platform-ci/harbor-push written (value not shown)"
else
  echo "   robot exists and Secret present (ROTATE=1 to issue a new secret)"
fi
api GET "$robots" | jq -c '.[] | {name, expires: (.expires_at|todate), access: [.permissions[].access[] | "\(.resource):\(.action)"]}'

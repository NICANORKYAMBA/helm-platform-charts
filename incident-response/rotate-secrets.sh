#!/usr/bin/env bash
# Rotate secrets that a compromised pod could read, end to end:
# Vault -> External Secrets -> Kubernetes Secret -> running pods.
#
#   incident-response/rotate-secrets.sh <namespace> <externalsecret> <deployment> <KEY>...
#   e.g. rotate-secrets.sh platform-dev platform-backend-api platform-backend-api API_KEY DB_PASSWORD
#
# After ANY shell in a pod, rotate every secret that pod had in its
# environment or mounted files: env vars are readable by anyone with exec,
# and Falco cannot see a read of the process's own environment.
#
# This lab's values are random demo values that nothing else uses. With a real
# credential the order is: create the new credential at the target system
# (database user, API provider), run this script, check the app works, THEN
# revoke the old credential. Never revoke first (docs/15, section 7).
#
# Values are generated here, travel to Vault on stdin, and are never printed.
# Only SHA-256 prefixes are shown, so you can see that they changed.
set -euo pipefail

NS=${1:?usage: rotate-secrets.sh <ns> <externalsecret> <deployment> <KEY>...}
ES=${2:?}; DEPLOY=${3:?}; shift 3
(( $# )) || { echo "name at least one key to rotate" >&2; exit 2; }

VAULT_NS=${VAULT_NS:-vault}; VAULT_POD=${VAULT_POD:-vault-0}
TOKEN=${VAULT_TOKEN:-$(jq -r .root_token ~/.vault-lab/init.json)}

# Vault path from the ExternalSecret itself, so the script cannot rotate the wrong one.
VPATH=$(kubectl -n "$NS" get externalsecret "$ES" -o jsonpath='{.spec.dataFrom[0].extract.key}')
SECRET=$(kubectl -n "$NS" get externalsecret "$ES" -o jsonpath='{.spec.target.name}')
SECRET=${SECRET:-$ES}
[[ -n $VPATH ]] || { echo "could not read the Vault path from ExternalSecret $NS/$ES" >&2; exit 1; }

fingerprint() {  # key -> first 8 hex chars of the SHA-256 of the value in the k8s Secret
  kubectl -n "$NS" get secret "$SECRET" -o json \
    | jq -r --arg k "$1" '.data[$k] // ""' | base64 -d | sha256sum | cut -c1-8
}

declare -A BEFORE
for k in "$@"; do BEFORE[$k]=$(fingerprint "$k"); done

echo "== 1. new values into Vault (secret/$VPATH): $*"
json='{}'
for k in "$@"; do
  v=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)
  json=$(jq -c --arg k "$k" --arg v "$v" '. + {($k): $v}' <<<"$json")
done
# kv patch changes only the named keys and keeps the others.
kubectl -n "$VAULT_NS" exec -i "$VAULT_POD" -- sh -c \
  "read -r VAULT_TOKEN; export VAULT_TOKEN; vault kv patch secret/$VPATH - >/dev/null" \
  <<<"$TOKEN
$json"
unset json v

echo "== 2. ESO: sync now instead of waiting for refreshInterval"
kubectl -n "$NS" annotate externalsecret "$ES" force-sync="$(date +%s)" --overwrite >/dev/null
for _ in $(seq 1 30); do
  changed=1
  for k in "$@"; do [[ $(fingerprint "$k") != "${BEFORE[$k]}" ]] || changed=0; done
  (( changed )) && break
  sleep 2
done
(( changed )) || { echo "Secret $NS/$SECRET did not change within 60 s; check the ExternalSecret status" >&2; exit 1; }
for k in "$@"; do echo "   $k: ${BEFORE[$k]} -> $(fingerprint "$k")"; done

echo "== 3. roll the pods (env vars are read only at container start)"
kubectl -n "$NS" rollout restart deployment "$DEPLOY"
kubectl -n "$NS" rollout status deployment "$DEPLOY" --timeout=5m

echo "== 4. check every running pod sees the new values (fingerprints only)"
SEL=$(kubectl -n "$NS" get deployment "$DEPLOY" -o jsonpath='{.spec.selector.matchLabels}' \
  | jq -r 'to_entries | map("\(.key)=\(.value)") | join(",")')
# A terminating pod still reports phase Running, so skip pods with a deletionTimestamp.
PODS=$(kubectl -n "$NS" get pods -l "$SEL" -o json \
  | jq -r '.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running") | .metadata.name')
for POD in $PODS; do
  for k in "$@"; do
    got=$(kubectl -n "$NS" exec "$POD" -- python3 -c "import os,hashlib;print(hashlib.sha256(os.environ.get('$k','').encode()).hexdigest()[:8])")
    [[ $got == "$(fingerprint "$k")" ]] && echo "   ok: $POD has the new $k" \
      || { echo "   FAIL: $POD has an old $k" >&2; exit 1; }
  done
done
echo "Rotated $* for $NS/$DEPLOY. With real credentials: now revoke the old ones at the source."

#!/usr/bin/env bash
# Configure the lab Vault for External Secrets (docs/15). Safe to run again.
# Needs a Vault token with admin rights in VAULT_TOKEN, or reads the root token from
# ~/.vault-lab/init.json (created by `vault operator init`, never committed).
# Secrets and tokens go to the pod on stdin, never as command-line arguments.
set -euo pipefail

NS=${VAULT_NAMESPACE:-vault}
POD=${VAULT_POD:-vault-0}
TOKEN=${VAULT_TOKEN:-$(jq -r .root_token ~/.vault-lab/init.json)}

# vault_sh '<shell script>': runs inside the Vault pod, logged in with $TOKEN
vault_sh() { kubectl -n "$NS" exec -i "$POD" -- sh -c "read -r VAULT_TOKEN; export VAULT_TOKEN; $1" <<<"$TOKEN"; }

echo "== audit log (every request, with secret values HMAC-hashed)"
vault_sh 'vault audit list 2>/dev/null | grep -q "^file/" || vault audit enable file file_path=/vault/audit/audit.log'

echo "== KV version 2 secrets engine at secret/"
vault_sh 'vault secrets list | grep -q "^secret/" || vault secrets enable -path=secret -version=2 kv'

echo "== policy platform-dev-read: read the dev secrets, nothing else"
vault_sh 'vault policy write platform-dev-read - <<POLICY
path "secret/data/platform/dev/*" {
  capabilities = ["read"]
}
POLICY'

echo "== Kubernetes auth: pods log in with their ServiceAccount token"
vault_sh 'vault auth list | grep -q "^kubernetes/" || vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc:443'

echo "== role platform-dev-eso: only ServiceAccount eso-vault in platform-dev, audience vault, 15-minute tokens"
vault_sh 'vault write auth/kubernetes/role/platform-dev-eso \
  bound_service_account_names=eso-vault \
  bound_service_account_namespaces=platform-dev \
  audience=vault \
  token_policies=platform-dev-read \
  token_ttl=15m token_max_ttl=30m'

echo "== demo secrets for backend-api in dev (random, created only if missing)"
if ! vault_sh 'vault kv get secret/platform/dev/backend-api >/dev/null 2>&1' 2>/dev/null; then
  api_key=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)
  db_pass=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
  # the values travel on stdin as a JSON document; they never appear in arguments or output
  kubectl -n "$NS" exec -i "$POD" -- sh -c 'read -r VAULT_TOKEN; export VAULT_TOKEN; vault kv put secret/platform/dev/backend-api - >/dev/null' \
    <<<"$TOKEN
{\"API_KEY\": \"$api_key\", \"DB_PASSWORD\": \"$db_pass\"}"
  echo "   created (values not shown)"
else
  echo "   already present"
fi
echo "done"

#!/usr/bin/env bash
# Prove the newest Vault snapshot can be restored (docs/19, section 4), without touching the cluster:
# start a throwaway Vault (same version, raft storage) in docker, restore the snapshot into it,
# show it is then sealed with the ORIGINAL keys (its own no longer work), unseal it with the real
# unseal key from ~/.vault-lab/init.json, and check a secret matches what the cluster has.
# Keys and tokens go through files in a mode-700 temp dir and stdin, never arguments or output.
set -euo pipefail
DR=$HOME/.dr-lab
INIT=$HOME/.vault-lab/init.json
S3=${S3:-http://192.168.49.1:8333}
AWS=amazon/aws-cli:2.44.10@sha256:6666d51cf623c206e4539b35bcedffa80114c2440a0322bf268921e7565b8ec9
VAULT=hashicorp/vault:2.2.2@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6
PORT=18200; ADDR=http://127.0.0.1:$PORT
WORK=$(mktemp -d); chmod 700 "$WORK"; umask 077
cleanup() { docker rm -f vault-restore-test >/dev/null 2>&1 || true; rm -rf -- "$WORK"; }
trap cleanup EXIT
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
t0=$SECONDS; step() { printf '== %-40s (%3d s)\n' "$1" $((SECONDS - t0)); }
aws_() { docker run --rm --network host --env-file "$DR/admin.env" -e AWS_DEFAULT_REGION=us-east-1 \
           -u "$(id -u)" -e HOME=/w -v "$WORK:/w" "$AWS" --endpoint-url "$S3" "$@"; }
api() {  # api METHOD PATH [json-file] ; token from $WORK/token if present
  local h=(); [[ -s $WORK/token ]] && h=(-H "@$WORK/token.hdr")
  curl -s --max-time 10 -X "$1" "${h[@]}" ${3:+--data @"$3"} "$ADDR/v1/$2"
}
set_token() { jq -r "$1" > "$WORK/token"; printf 'X-Vault-Token: %s\n' "$(cat "$WORK/token")" > "$WORK/token.hdr"; }

step "find and download the newest snapshot"
latest=$(aws_ s3 ls s3://vault-backups/minikube/ | awk '{print $2}' | sort | tail -1)
[[ -n $latest ]] || { echo "no snapshots found"; exit 1; }
echo "   s3://vault-backups/minikube/$latest"
aws_ s3 cp --recursive --only-show-errors "s3://vault-backups/minikube/$latest" /w/
(cd "$WORK" && sha256sum -c --quiet vault.snap.sha256) && ok "checksum matches" || bad "checksum"

step "start a throwaway Vault (raft)"
mkdir -p "$WORK/data" "$WORK/audit"
cat > "$WORK/vault.hcl" <<HCL
storage "raft" { path = "/vault/data" }
listener "tcp" { address = "0.0.0.0:8200" tls_disable = 1 }
api_addr = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"
disable_mlock = true
HCL
chmod 644 "$WORK/vault.hcl"
# Run as our own uid, so the temp dir can be cleaned up. The image's entrypoint adds
# -config=/vault/config itself: passing the file again loads the listener twice ("address in use").
docker pull -q "$VAULT" >/dev/null
docker run -d --name vault-restore-test -u "$(id -u):$(id -g)" -e SKIP_SETCAP=1 -p 127.0.0.1:$PORT:8200 \
  -v "$WORK/vault.hcl:/vault/config/vault.hcl:ro" -v "$WORK/data:/vault/data" -v "$WORK/audit:/vault/audit" \
  "$VAULT" server >/dev/null
# /vault/audit: the restored config has a file audit device there. Vault fails closed on audit: if
# an enabled audit device can't be opened, it won't become active. A restore target needs the
# original's audit paths (docs/19, finding 9).
for _ in $(seq 1 30); do curl -s --max-time 10 "$ADDR/v1/sys/health" >/dev/null && break; sleep 1; done

step "initialise and unseal it with its own key"
echo '{"secret_shares":1,"secret_threshold":1}' > "$WORK/init-req.json"
api PUT sys/init "$WORK/init-req.json" > "$WORK/temp-init.json"
jq '{key: .keys[0]}' "$WORK/temp-init.json" > "$WORK/temp-unseal.json"
api PUT sys/unseal "$WORK/temp-unseal.json" | jq -e '.sealed == false' >/dev/null && ok "throwaway Vault unsealed" || bad "unseal"
set_token '.root_token' < "$WORK/temp-init.json"
for _ in $(seq 1 30); do api GET sys/leader | jq -e '.is_self' >/dev/null 2>&1 && break; sleep 1; done

step "restore the snapshot (-force: from another cluster)"
code=$(curl -s --max-time 10 -o "$WORK/restore.out" -w '%{http_code}' -X POST -H "@$WORK/token.hdr" \
  --data-binary @"$WORK/vault.snap" "$ADDR/v1/sys/storage/raft/snapshot-force")
[[ $code == 204 ]] && ok "snapshot restored (HTTP $code)" || { bad "restore HTTP $code"; cat "$WORK/restore.out"; }
# The node keeps running on the throwaway keyring for ~15 s, then fails to reload the root key and
# seals itself. An unseal sent in that window "succeeds" and is then undone. So: restart, then unseal.
# The snapshot also carries the ORIGINAL raft membership (vault-0 at vault-0.vault-internal:8201).
# This node isn't in it, so after a restart nobody can become leader. Recovery for a lost quorum:
# write the membership you want to raft/peers.json before starting (Vault reads it once, deletes it).
rm -f "$WORK/token" "$WORK/token.hdr"
docker stop vault-restore-test >/dev/null
jq -n --arg id "$(cat "$WORK/data/node-id")" '[{id: $id, address: "127.0.0.1:8201", non_voter: false}]' \
  > "$WORK/data/raft/peers.json"
docker start vault-restore-test >/dev/null
for _ in $(seq 1 30); do curl -s --max-time 10 "$ADDR/v1/sys/seal-status" | jq -e '.initialized' >/dev/null 2>&1 && break; sleep 1; done
api GET sys/seal-status | jq -e '.sealed == true' >/dev/null && ok "after restart it is sealed" || bad "not sealed after restart"
api PUT sys/unseal "$WORK/temp-unseal.json" | jq -e '.errors[0] | test("failed to decrypt")' >/dev/null \
  && ok "its own key no longer unseals it (the restored data needs the original keys)" || bad "own key still works"

step "unseal with the real key (~/.vault-lab/init.json)"
jq '{key: .unseal_keys_b64[0]}' "$INIT" > "$WORK/real-unseal.json"
api PUT sys/unseal "$WORK/real-unseal.json" | jq -e '.sealed == false' >/dev/null && ok "unsealed with the original key" || bad "original key"
for _ in $(seq 1 60); do [[ $(curl -s --max-time 10 -o /dev/null -w '%{http_code}' "$ADDR/v1/sys/health") == 200 ]] && break; sleep 1; done
if [[ $(curl -s --max-time 10 -o /dev/null -w '%{http_code}' "$ADDR/v1/sys/health") == 200 ]]; then ok "active and serving"
else bad "not active"; docker logs vault-restore-test 2>&1 | grep -iE "raft|peers|leader|error" | tail -8 | cut -c1-200; fi
set_token '.root_token' < "$INIT"

step "compare a secret with the cluster (fingerprints only)"
restored=$(api GET secret/data/platform/dev/backend-api | jq -j '.data.data.API_KEY // empty' | sha256sum | cut -c1-8)
live=$(kubectl -n platform-dev get secret platform-backend-api -o jsonpath='{.data.API_KEY}' | base64 -d | sha256sum | cut -c1-8)
[[ $restored == "$live" ]] && ok "API_KEY in the restored Vault matches the cluster ($restored)" \
  || bad "API_KEY differs: restored $restored, live $live (rotated after the snapshot?)"
api LIST sys/policies/acl | jq -r '.data.keys | join(" ")' | sed 's/^/   policies: /'
api LIST auth/kubernetes/role | jq -r '.data.keys | join(" ")' | sed 's/^/   kubernetes roles: /'

step "done"
echo "Passed: $pass  Failed: $fail  (restore drill: $((SECONDS - t0)) s)"
[[ $fail -eq 0 ]]

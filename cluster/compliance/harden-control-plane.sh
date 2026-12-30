#!/usr/bin/env bash
# Fix the CIS findings that live on the nodes (docs/20 section 3):
#   1. kubelet: serving certificate signed by the cluster CA, files mode 600
#   2. control plane: Secrets encrypted at rest, API audit log, no profiling,
#      kubelet certificate verified, service-account tokens not extended
#   3. every existing Secret rewritten so it is stored encrypted
#
#   cluster/compliance/harden-control-plane.sh
#
# Idempotent: safe to re-run, and it MUST be re-run after `minikube start`,
# which regenerates the static pod manifests and the kubelet config. Until it
# is, the API server runs without the encryption config and cannot read any
# Secret (docs/20 finding 6, runbook 20-A).
#
# Nodes are reached with `docker exec` (minikube's docker driver). Every secret
# goes through stdin or files, never command-line arguments.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
keydir="$HOME/.compliance-lab"
encfile="$keydir/encryption-config.yaml"
cp_node="$(kubectl get nodes -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[0].metadata.name}')"
nodes="$(kubectl get nodes -o jsonpath='{.items[*].metadata.name}')"

log() { printf '\n== %s\n' "$*"; }
node_sh() { local n="$1"; shift; docker exec -i "$n" sh -c "$*"; }

# --- 0. The encryption key, generated once on the host -----------------------
# The only copy outside the control-plane node. Without it, an etcd snapshot's
# Secrets cannot be read: back it up with the DR keys (docs/19 runbook B).
log "encryption key"
if [[ ! -s "$encfile" ]]; then
  install -d -m 700 "$keydir"
  (umask 077 && python3 - "$encfile" <<'EOF'
import base64, datetime, os, sys
name = "key-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")
secret = base64.b64encode(os.urandom(32)).decode()
open(sys.argv[1], "w").write(f"""# Kubernetes EncryptionConfiguration (docs/20 section 3.3). Keep it secret.
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: ["secrets"]
    providers:
      # The first provider encrypts every write. The others can only decrypt.
      - secretbox:
          keys:
            - name: {name}
              secret: {secret}
      # Reads Secrets written before encryption was switched on. Remove it
      # once every Secret has been rewritten (step 3) and verified.
      - identity: {{}}
""")
EOF
  )
  echo "generated $encfile"
fi
chmod 600 "$encfile"
echo "key sha256 prefix: $(grep -o 'secret: .*' "$encfile" | sha256sum | cut -c1-12)"

# --- 1. kubelets ------------------------------------------------------------
approve_serving_csrs() {
  # Approve a kubelet-serving CSR only if it comes from that node's own identity
  # and asks for nothing but the node's name and IP. Blanket approval would let
  # any node get a certificate for any address (docs/20 section 3.2).
  local node="$1" ip="$2" csr user sans want
  want="$(printf '%s\n' "DNS:$node" "IP Address:$ip" | sort | tr '\n' ' ')"
  for csr in $(kubectl get csr -o json | jq -r --arg u "system:node:$node" \
      '.items[] | select(.spec.signerName=="kubernetes.io/kubelet-serving" and .spec.username==$u and (.status.conditions // [] | length)==0) | .metadata.name'); do
    sans="$(kubectl get csr "$csr" -o jsonpath='{.spec.request}' | base64 -d |
      openssl req -noout -text | grep -A1 'Subject Alternative Name' | tail -1 |
      tr ',' '\n' | sed 's/^ *//' | sort | tr '\n' ' ')"
    if [[ "$sans" == "$want" ]]; then
      kubectl certificate approve "$csr" >/dev/null && echo "approved $csr for $node ($sans)"
    else
      echo "REFUSED $csr for $node: SANs '$sans', expected '$want'" >&2
      kubectl certificate deny "$csr" >/dev/null
    fi
  done
}

for n in $nodes; do
  log "kubelet on $n"
  ip="$(kubectl get node "$n" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')"
  changed="$(node_sh "$n" '
    c=/var/lib/kubelet/config.yaml
    if ! grep -q "^serverTLSBootstrap: true" $c; then echo "serverTLSBootstrap: true" >> $c; echo yes; fi
    chmod 600 $c /etc/systemd/system/kubelet.service.d/10-kubeadm.conf /lib/systemd/system/kubelet.service')"
  if [[ "$changed" == yes ]]; then
    node_sh "$n" 'systemctl restart kubelet'
    echo "kubelet restarted with serverTLSBootstrap"
  fi
  for _ in $(seq 1 30); do
    approve_serving_csrs "$n" "$ip"
    if node_sh "$n" 'test -s /var/lib/kubelet/pki/kubelet-server-current.pem'; then break; fi
    sleep 2
  done
  issuer="$(node_sh "$n" 'openssl x509 -noout -issuer -enddate -in /var/lib/kubelet/pki/kubelet-server-current.pem' | tr '\n' ' ')"
  echo "serving cert: $issuer"
  [[ "$issuer" == *minikubeCA* ]] || { echo "kubelet on $n has no CA-signed serving cert; not enabling --kubelet-certificate-authority" >&2; exit 1; }
done

# --- 2. control plane -------------------------------------------------------
log "control-plane files on $cp_node"
node_sh "$cp_node" 'install -d -m 700 /etc/kubernetes/enc /etc/kubernetes/audit /var/log/kubernetes/audit
  install -d -m 700 /etc/kubernetes/manifests-backup
  for f in /etc/kubernetes/manifests/*.yaml; do b=/etc/kubernetes/manifests-backup/$(basename $f); [ -e $b ] || cp -p $f $b; done'
node_sh "$cp_node" 'umask 077; cat > /etc/kubernetes/enc/encryption-config.yaml' < "$encfile"
node_sh "$cp_node" 'umask 077; cat > /etc/kubernetes/audit/policy.yaml' < "$here/audit-policy.yaml"
echo "encryption config, audit policy and log dir in place (originals in /etc/kubernetes/manifests-backup)"

config_hash="$(cat "$encfile" "$here/audit-policy.yaml" | sha256sum | cut -c1-16)"
export CONFIG_HASH="$config_hash"
apiserver_changed=no
for c in apiserver controller-manager scheduler; do
  f="/etc/kubernetes/manifests/kube-$c.yaml"
  old="$(node_sh "$cp_node" "cat $f")"
  new="$(printf '%s\n' "$old" | python3 "$here/patch-static-pod.py" "$c")"
  if [[ "$(printf '%s\n' "$old" | python3 -c 'import sys,yaml; print(yaml.safe_dump(yaml.safe_load(sys.stdin)))')" == \
        "$(printf '%s\n' "$new" | python3 -c 'import sys,yaml; print(yaml.safe_dump(yaml.safe_load(sys.stdin)))')" ]]; then
    echo "kube-$c: already hardened"
    continue
  fi
  # Write outside the manifests dir, then mv: the kubelet never sees half a file.
  printf '%s\n' "$new" | node_sh "$cp_node" "umask 077; cat > /etc/kubernetes/kube-$c.new && mv /etc/kubernetes/kube-$c.new $f"
  echo "kube-$c: patched"
  [[ $c == apiserver ]] && apiserver_changed=yes
done

if [[ $apiserver_changed == yes ]]; then
  log "waiting for the API server to restart"
  sleep 15
  for i in $(seq 1 60); do
    if node_sh "$cp_node" 'ps -eo args | grep "^kube-apiserver" | grep -q -- --encryption-provider-config' &&
       kubectl get --raw /readyz >/dev/null 2>&1; then
      echo "API server ready with the new flags after $((15 + i * 3)) s"; break
    fi
    [[ $i == 60 ]] && { echo "API server did not come back; restore /etc/kubernetes/manifests-backup/kube-apiserver.yaml (runbook 20-A)" >&2; exit 1; }
    sleep 3
  done
fi

# --- 3. rewrite every Secret so it is stored encrypted ----------------------
# Encryption applies on write. A Secret written before step 2 stays plaintext
# in etcd until something rewrites it. `replace` with no change does that.
# resourceVersion is kept, so a Secret changed by its controller in between
# fails with a conflict instead of being overwritten; that namespace is retried.
log "rewriting Secrets"
for ns in $(kubectl get ns -o jsonpath='{.items[*].metadata.name}'); do
  for attempt in 1 2 3; do
    if kubectl -n "$ns" get secrets -o json | kubectl replace -f - >/dev/null 2>&1; then break; fi
    [[ $attempt == 3 ]] && { echo "could not rewrite Secrets in $ns" >&2; exit 1; }
    sleep 2
  done
done
echo "rewrote $(kubectl get secrets -A --no-headers | wc -l) Secrets"

log "done; verify with: make compliance-test"

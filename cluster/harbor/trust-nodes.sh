#!/usr/bin/env bash
# Let every minikube node pull from the lab Harbor over HTTPS (docs/16, section 6). Run after
# tls.sh, and again after every minikube restart (node files are not kept).
#   - /etc/hosts: Harbor's service name -> its ClusterIP. The kubelet and containerd use the
#     node's resolver, which doesn't know cluster DNS names.
#   - /etc/containerd/certs.d/<name>/: the lab CA, so containerd verifies Harbor's certificate.
#     Nothing here turns verification off.
# On a real cluster: a DNS name every node resolves, and the CA in the node image (or a
# certificate from a CA the nodes already trust).
set -euo pipefail
cd "$(dirname "$0")"
NAME=harbor.harbor.svc.cluster.local
IP=$(kubectl -n harbor get svc harbor -o jsonpath='{.spec.clusterIP}')
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
printf 'server = "https://%s"\n\n[host."https://%s"]\n  capabilities = ["pull", "resolve"]\n  ca = "/etc/containerd/certs.d/%s/ca.crt"\n' \
  "$NAME" "$NAME" "$NAME" > "$tmp/hosts.toml"

for node in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
  # minikube cp copies into the node; ssh only runs commands (it doesn't pass stdin through reliably)
  minikube cp lab-ca.crt "$node:/tmp/harbor-ca.crt" >/dev/null
  minikube cp "$tmp/hosts.toml" "$node:/tmp/harbor-hosts.toml" >/dev/null
  minikube ssh -n "$node" -- "sudo mkdir -p /etc/containerd/certs.d/$NAME &&
    sudo mv /tmp/harbor-ca.crt /etc/containerd/certs.d/$NAME/ca.crt &&
    sudo mv /tmp/harbor-hosts.toml /etc/containerd/certs.d/$NAME/hosts.toml &&
    { grep -v ' $NAME\$' /etc/hosts; echo '$IP $NAME'; } > /tmp/hosts.new && sudo cp /tmp/hosts.new /etc/hosts" </dev/null
  echo "$node: $(minikube ssh -n "$node" -- "getent hosts $NAME | tr -s ' '; ls /etc/containerd/certs.d/$NAME | tr '\n' ' '" </dev/null)"
done

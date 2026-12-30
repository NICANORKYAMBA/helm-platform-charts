#!/usr/bin/env bash
# Install kube-prometheus-stack on the lab cluster (docs/17). Safe to run again.
#   1. the chart must be signed by the Prometheus community's Helm key (Helm provenance, PGP).
#      The key is committed (prometheus-community.gpg) and its fingerprint pinned here; it was
#      checked against keyserver.ubuntu.com, not only the site that serves the chart;
#   2. the chart must also have the SHA-256 recorded here (the file that was reviewed);
#   3. Grafana's admin password is generated once into ~/.monitoring-lab (mode 600) and reaches
#      the cluster as a Secret, never as an argument. The chart's default is "prom-operator".
set -euo pipefail
cd "$(dirname "$0")"

VERSION=96.13.1
SHA256=594894a3bfb9514a334ba3eeafc60946fc7ea546692369ff65c78fd62b5ce32c
FINGERPRINT=E2F102EFA9ACD882585BFE1A27252B168248743B
URL=https://github.com/prometheus-community/helm-charts/releases/download/kube-prometheus-stack-$VERSION
LAB=~/.monitoring-lab
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT

for f in kube-prometheus-stack-$VERSION.tgz kube-prometheus-stack-$VERSION.tgz.prov; do
  curl -fsSL -o "$tmp/$f" "$URL/$f"
done
echo "$SHA256  $tmp/kube-prometheus-stack-$VERSION.tgz" | sha256sum -c --quiet && echo "chart $VERSION: checksum ok"

# a throwaway keyring with only the pinned key
export GNUPGHOME=$tmp/gnupg; mkdir -m 700 "$GNUPGHOME"
gpg -q --import prometheus-community.gpg 2>/dev/null
gpg --with-colons --fingerprint | grep -q "^fpr:::::::::$FINGERPRINT:" || { echo "unexpected key in prometheus-community.gpg"; exit 1; }
gpg --export "$FINGERPRINT" > "$tmp/keyring.gpg"
helm verify --keyring "$tmp/keyring.gpg" "$tmp/kube-prometheus-stack-$VERSION.tgz" | grep -E "Signed by|Chart Hash"

if [[ ! -f $LAB/grafana.env ]]; then
  (umask 077; mkdir -p "$LAB"
   { echo "admin-user=admin"; echo "admin-password=$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"; } > "$LAB/grafana.env")
  echo "generated $LAB/grafana.env (value not shown)"
fi
kubectl apply -f ../../gitops/namespaces.yaml >/dev/null      # namespace monitoring, with its Pod Security labels
kubectl -n monitoring create secret generic grafana-admin --from-env-file="$LAB/grafana.env" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

helm upgrade --install monitoring "$tmp/kube-prometheus-stack-$VERSION.tgz" -n monitoring \
  -f values.yaml --wait --timeout 10m
kubectl -n monitoring get pods

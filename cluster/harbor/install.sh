#!/usr/bin/env bash
# Install Harbor on the lab cluster (docs/16). Safe to run again.
# Passwords are generated once into ~/.harbor-lab (chmod 600, outside every repository) and
# reach the cluster as Secrets or a values file, never as command-line arguments.
set -euo pipefail
cd "$(dirname "$0")"

CHART_VERSION=1.20.0
CHART_SHA256=6b7caf06c86ea94ef00aa6519769b48f634ecc3375ac68db4af724638bd03ae2
LAB=~/.harbor-lab
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT

helm repo add harbor https://helm.goharbor.io >/dev/null 2>&1 || true
helm repo update harbor >/dev/null
helm pull harbor/harbor --version "$CHART_VERSION" -d "$tmp"
echo "$CHART_SHA256  $tmp/harbor-$CHART_VERSION.tgz" | sha256sum -c --quiet && echo "chart $CHART_VERSION: checksum ok"

rand() { head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
if [[ ! -f $LAB/secrets.env ]]; then
  (umask 077; mkdir -p "$LAB"
   { echo "HARBOR_ADMIN_PASSWORD=$(rand 24)"; echo "SECRET_KEY=$(rand 16)"; echo "DB_PASSWORD=$(rand 24)"; } > "$LAB/secrets.env")
  echo "generated $LAB/secrets.env (values not shown)"
fi
# shellcheck disable=SC1091
source "$LAB/secrets.env"

kubectl create namespace harbor --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n harbor get secret harbor-tls >/dev/null 2>&1 || ./tls.sh     # HTTPS certificate from the lab CA
kubectl -n harbor create secret generic harbor-admin --from-env-file=<(echo "HARBOR_ADMIN_PASSWORD=$HARBOR_ADMIN_PASSWORD") \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n harbor create secret generic harbor-secret-key --from-env-file=<(echo "secretKey=$SECRET_KEY") \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
(umask 077; printf 'database:\n  internal:\n    password: "%s"\n' "$DB_PASSWORD" > "$tmp/db.yaml")

helm upgrade --install harbor "$tmp/harbor-$CHART_VERSION.tgz" -n harbor \
  -f values.yaml -f "$tmp/db.yaml" --wait --timeout 10m

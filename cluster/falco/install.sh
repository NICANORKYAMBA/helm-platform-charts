#!/usr/bin/env bash
# Install Falco and Falcosidekick on the lab cluster (docs/18). Safe to run again.
#   1. the chart is pulled from ghcr.io by version, must match the SHA-256 recorded here, and must be
#      signed (cosign, keyless) by the falcosecurity/charts release workflow;
#   2. every image the release runs is pinned by digest in values.yaml; each must be signed by its
#      own project's workflow AT THE MATCHING TAG, so a signature from another release doesn't count;
#   3. the rules are the stable set inside the image plus rules/platform-rules.yaml, validated with
#      the same Falco image before anything is installed. No rules are downloaded (values.yaml).
set -euo pipefail
cd "$(dirname "$0")"

CHART=oci://ghcr.io/falcosecurity/charts/falco
VERSION=9.2.2
SHA256=b8a1aa984c3d513ab1639be760e6a07a9eb203d4da77a45a1512d382b6d3687d
ISSUER=https://token.actions.githubusercontent.com
FALCO=docker.io/falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e
SIDEKICK=docker.io/falcosecurity/falcosidekick:2.35.1@sha256:a9bb60d2c7742febd912315ca1155839abc0199bf322c58d3adbb8b0849fadb9
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT

cosign verify "${CHART#oci://}:$VERSION" --certificate-oidc-issuer "$ISSUER" \
  --certificate-identity-regexp '^https://github.com/falcosecurity/charts/\.github/workflows/release\.yml@refs/heads/(master|main)$' \
  >/dev/null 2>&1 && echo "chart $VERSION: signature ok" || { echo "chart $VERSION: signature check FAILED"; exit 1; }
helm pull "$CHART" --version "$VERSION" -d "$tmp" >/dev/null 2>&1
echo "$SHA256  $tmp/falco-$VERSION.tgz" | sha256sum -c --quiet && echo "chart $VERSION: checksum ok"

verify_image() {   # image, workflow identity
  cosign verify "$1" --certificate-oidc-issuer "$ISSUER" --certificate-identity-regexp "$2" >/dev/null 2>&1 \
    && echo "image ${1%@*}: signature ok" || { echo "image ${1%@*}: signature check FAILED"; exit 1; }
}
verify_image "$FALCO"    '^https://github.com/falcosecurity/falco/\.github/workflows/.*@refs/tags/0\.45\.2$'
verify_image "$SIDEKICK" '^https://github.com/falcosecurity/falcosidekick/\.github/workflows/.*@refs/tags/2\.35\.1$'
grep -q "${FALCO#*@}" values.yaml && grep -q "${SIDEKICK#*@}" values.yaml \
  || { echo "values.yaml doesn't pin the digests verified here"; exit 1; }

# the rules must load, without warnings, in the Falco that will run them
../../tests/falco-rules-check.sh

kubectl apply -f ../../gitops/namespaces.yaml >/dev/null      # namespace falco, with its Pod Security labels
helm upgrade --install falco "$tmp/falco-$VERSION.tgz" -n falco \
  -f values.yaml --set-file 'customRules.platform-rules\.yaml=rules/platform-rules.yaml' \
  --wait --timeout 10m
kubectl -n falco get pods -o wide

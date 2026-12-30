#!/usr/bin/env bash
# Install Tekton Pipelines on the lab cluster (docs/16), but only after checking what we apply:
#   1. release.yaml must have the SHA-256 recorded here (the file we reviewed),
#   2. every image in it must be pinned by digest and signed with Tekton's release key.
# The key (tekton-release.pub) comes from the Rekor entry linked in the GitHub release notes, and
# the same key signed v1.18.0, v1.19.0 and v1.20.0. The older key in tektoncd/plumbing's docs
# does not verify these releases.
set -euo pipefail
cd "$(dirname "$0")"

VERSION=v1.20.0
SHA256=3874744ba621599aecd6680006cd1bd3aaf7a761db8f6e37d62c8ae41deee958
URL=https://infra.tekton.dev/tekton-releases/pipeline/previous/$VERSION/release.yaml
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT

curl -sSfL -o "$tmp/release.yaml" "$URL"
echo "$SHA256  $tmp/release.yaml" | sha256sum -c --quiet && echo "release.yaml $VERSION: checksum ok"

images=$(grep -oE 'ghcr\.io/tektoncd/[^ "]+' "$tmp/release.yaml" | sort -u)
for i in $images; do
  [[ "$i" == *@sha256:* ]] || { echo "not pinned by digest: $i"; exit 1; }
  cosign verify --key tekton-release.pub "$i" >/dev/null 2>&1 || { echo "signature check failed: $i"; exit 1; }
  echo "signed: ${i%%@*}"
done

kubectl apply -f "$tmp/release.yaml"
kubectl -n tekton-pipelines rollout status deploy --timeout=5m

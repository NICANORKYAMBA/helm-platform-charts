#!/usr/bin/env bash
# Install a Tekton component on the lab cluster (docs/16), but only after checking what we apply:
#   1. its release.yaml must have the SHA-256 recorded here (the file we reviewed),
#   2. every image in it must be pinned by digest and signed with Tekton's release key.
# The key (tekton-release.pub) comes from the Rekor entry linked in the GitHub release notes, and
# the same key signed Pipelines v1.18.0, v1.19.0, v1.20.0 and Chains v0.30.0. The older key in
# tektoncd/plumbing's docs does not verify these releases.
#
#   ./install.sh pipeline      Tekton Pipelines, with credential copying into steps turned off
#   ./install.sh chains        Tekton Chains (signing and provenance, docs/16 section 7)
set -euo pipefail
cd "$(dirname "$0")"

case ${1:-pipeline} in
  pipeline) VERSION=v1.20.0 NS=tekton-pipelines SHA256=3874744ba621599aecd6680006cd1bd3aaf7a761db8f6e37d62c8ae41deee958 ;;
  chains)   VERSION=v0.30.0 NS=tekton-chains    SHA256=c42ae4c77db8fdc4f41339c88ffb59ce918559942b185b80628ceb7b8a7ebdf6 ;;
  *) echo "usage: $0 pipeline|chains"; exit 2 ;;
esac
URL=https://infra.tekton.dev/tekton-releases/$1/previous/$VERSION/release.yaml
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT

curl -sSfL -o "$tmp/release.yaml" "$URL"
echo "$SHA256  $tmp/release.yaml" | sha256sum -c --quiet && echo "$1 $VERSION: checksum ok"

images=$(grep -oE '(ghcr|gcr)\.io/tektoncd/[^ "]+' "$tmp/release.yaml" | sort -u)
for i in $images; do
  [[ "$i" == *@sha256:* ]] || { echo "not pinned by digest: $i"; exit 1; }
  cosign verify --key tekton-release.pub "$i" >/dev/null 2>&1 || { echo "signature check failed: $i"; exit 1; }
  echo "signed: ${i%%@*}"
done

kubectl apply -f "$tmp/release.yaml"
kubectl -n "$NS" rollout status deploy --timeout=5m

if [[ $1 == pipeline ]]; then
  # No credential copying into steps. A Secret listed on the ServiceAccount (Chains needs
  # harbor-push there, gitops/ci.yaml) is otherwise copied into every step's $HOME by
  # creds-init. Steps mount the Secret themselves where they need it (tekton/build-scan-push.yaml).
  kubectl -n "$NS" patch configmap feature-flags --type merge -p '{"data":{"disable-creds-init":"true"}}'
fi

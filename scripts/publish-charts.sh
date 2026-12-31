#!/usr/bin/env bash
# Package every chart and push it to an OCI registry (GHCR, Harbor, ECR and others all speak OCI).
#
#   scripts/publish-charts.sh oci://ghcr.io/<owner>/charts
#   scripts/publish-charts.sh oci://localhost:5001/charts --plain-http    # local test registry
#
# Order matters: the library first, then the services that depend on it, then the umbrella chart.
#
# A published version is immutable. helm package embeds timestamps, so re-pushing an unchanged
# version would give it a new digest; versions already in the registry are skipped instead.
# Every chart pushed in this run is written to dist/pushed.txt as <ref>@<digest> for signing.
#
# With SIGNER_IDENTITY set (CI sets it), an existing version is skipped only if it carries a
# signature from that identity, the same rule as the images (docs/13, section 6.1). An existing
# but unsigned chart fails the run: it may be a half-finished release, a manual push or an
# attacker, and a person must decide which. v0.4.0 is why (docs/13, section 6.5).
set -euo pipefail

registry=${1:?usage: publish-charts.sh oci://<registry>/<path> [--plain-http]}
shift
out=dist
rm -rf "$out" && mkdir -p "$out"
: > "$out/pushed.txt"

# Build every chart's dependencies first, leaves before the umbrella (helm dependency build is
# not recursive), so a chart that is skipped below is still complete inside the umbrella.
for chart in backend-api node-api platform; do
  helm dependency build "charts/$chart" >/dev/null
done

for chart in platform-lib backend-api node-api platform; do
  version=$(sed -n 's/^version: *//p' "charts/$chart/Chart.yaml")
  if helm show chart "$registry/$chart" --version "$version" "$@" >/dev/null 2>&1; then
    if [ -n "${SIGNER_IDENTITY:-}" ] && ! cosign verify "${registry#oci://}/$chart:$version" \
         --certificate-identity-regexp "$SIGNER_IDENTITY" \
         --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1; then
      echo "::error::$chart $version exists but has no signature from this workflow. Investigate it, then bump the version." >&2
      exit 1
    fi
    echo "exists    $chart $version (skipped: published versions are never overwritten)"
    continue
  fi
  # Use the exact path helm prints: a glob like platform-*.tgz would also match platform-lib-*.tgz
  pkg=$(helm package "charts/$chart" --destination "$out" | sed -n 's/^Successfully packaged chart and saved it to: //p')
  echo "packaged  $pkg"
  digest=$(helm push "$pkg" "$registry" "$@" 2>&1 | tee /dev/stderr | sed -n 's/^Digest: //p')
  echo "${registry#oci://}/$chart@$digest" >> "$out/pushed.txt"
done

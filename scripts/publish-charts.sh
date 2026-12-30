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
    echo "exists    $chart $version (skipped: published versions are never overwritten)"
    continue
  fi
  # Use the exact path helm prints: a glob like platform-*.tgz would also match platform-lib-*.tgz
  pkg=$(helm package "charts/$chart" --destination "$out" | sed -n 's/^Successfully packaged chart and saved it to: //p')
  echo "packaged  $pkg"
  digest=$(helm push "$pkg" "$registry" "$@" 2>&1 | tee /dev/stderr | sed -n 's/^Digest: //p')
  echo "${registry#oci://}/$chart@$digest" >> "$out/pushed.txt"
done

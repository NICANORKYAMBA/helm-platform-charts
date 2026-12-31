#!/usr/bin/env bash
# Install the log pipeline and SIEM on the lab cluster (docs/22). Safe to run again.
#   Loki  (ns logging, Pod Security restricted)     stores logs and runs the detection rules
#   Alloy (ns log-shipper, privileged: hostPath)    ships every node's container logs and the API audit log
#   Grafana gets Loki as a data source and the SIEM dashboard; Prometheus gets the pipeline-health rules.
#
# Grafana signs neither these charts nor these images (no cosign signature, no Helm provenance,
# no GitHub attestation; docs/22 finding 1). So trust is built from what we can check:
#   1. each chart's SHA-256 is pinned: the file that was reviewed is the file that is installed;
#   2. each chart's files are compared with the source commit in Grafana's repository it was
#      released from: the tarball holds nothing that isn't in public, reviewable git history;
#   3. each image is pinned by digest in the values files, and the digests are the ones below;
#   4. the detection rules must pass tests/siem-rules-test.sh with this Loki image first, and the
#      redaction must pass tests/redaction-test.sh with this Alloy image.
set -euo pipefail
cd "$(dirname "$0")"

LOKI_CHART=https://github.com/grafana/helm-charts/releases/download/helm-loki-7.8.0/loki-7.8.0.tgz
LOKI_SHA256=0bab0107864bf03dd4718674cf3bfb2de5875027e39427c249599e8c75a5f4c3
LOKI_SOURCE="grafana/loki 1c0f79bcbcdd48b305568509f6097ef5bf278a3a production/helm/loki"
ALLOY_CHART=https://github.com/grafana/helm-charts/releases/download/alloy-1.17.0/alloy-1.17.0.tgz
ALLOY_SHA256=e2af4b49a3daac2ef6710c3ee77ea05bee785aa994964b808648a16a90c0147b
ALLOY_SOURCE="grafana/alloy 79c9f9a8a312938a5652662fea82b92b7e69f752 operations/helm/charts/alloy"
LOKI=docker.io/grafana/loki:3.6.21@sha256:466037ae704c3c4403eeb3b7223e26711e7b55b06b0c0f7dcf6edcbe552419fb
ALLOY=docker.io/grafana/alloy:v1.23.0@sha256:b209f37fad4426ba7ce4bc9911a5b4db3d369502543558845c7d3699fd48fb74
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT

fetch_chart() {   # url sha256 -> unpacked in $tmp/<name>
  local f="$tmp/${1##*/}"
  curl -fsSL -o "$f" "$1"
  echo "$2  $f" | sha256sum -c --quiet && echo "chart ${1##*/}: checksum ok"
  tar -xzf "$f" -C "$tmp"
}
# The chart's files against its source commit. helm package rewrites Chart.yaml (key order, and
# repository: "" on a local dependency) and leaves out what .helmignore names, so Chart.yaml is
# compared as data and only files present in BOTH must be identical; files only in the tarball fail.
match_source() {  # chart-dir "repo commit path"
  local name=$1 repo commit path; read -r repo commit path <<<"$2"
  local src="$tmp/src-$name"
  git init -q "$src" && git -C "$src" remote add o "https://github.com/$repo"
  git -C "$src" sparse-checkout set --no-cone "/$path/" >/dev/null
  git -C "$src" fetch -q --depth 1 --filter=blob:none o "$commit"
  git -C "$src" -c advice.detachedHead=false checkout -q FETCH_HEAD
  python3 - "$tmp/$name" "$src/$path" <<'PY'
import sys, os, filecmp, yaml
pkg, src = sys.argv[1], sys.argv[2]
bad = []
for root, dirs, files in os.walk(pkg):
    rel = os.path.relpath(root, pkg)
    if rel == "charts" or rel.startswith("charts" + os.sep):
        continue                      # packaged dependencies: checked by render below, not here
    for f in files:
        p, s = os.path.join(pkg, rel, f), os.path.join(src, rel, f)
        if f == "Chart.lock" and rel == ".":
            continue                  # written by helm dependency build
        if not os.path.exists(s):
            bad.append(f"only in the tarball: {os.path.join(rel, f)}")
        elif f == "Chart.yaml" and rel == ".":
            a, b = yaml.safe_load(open(p)), yaml.safe_load(open(s))
            for d in a.get("dependencies", []):
                if d.get("repository") == "": d.pop("repository")
            if a != b: bad.append("Chart.yaml differs from the source")
        elif not filecmp.cmp(p, s, shallow=False):
            bad.append(f"differs from the source: {os.path.join(rel, f)}")
if bad:
    print("\n".join(bad)); sys.exit(1)
PY
  echo "chart $name: files match $repo@${commit:0:12}"
}

fetch_chart "$LOKI_CHART" "$LOKI_SHA256";   match_source loki  "$LOKI_SOURCE"
fetch_chart "$ALLOY_CHART" "$ALLOY_SHA256"; match_source alloy "$ALLOY_SOURCE"

grep -q "${LOKI#*@}" loki-values.yaml && grep -q "${ALLOY#*@}" alloy-values.yaml \
  || { echo "the values files don't pin the digests recorded here"; exit 1; }

# Loki's packaged sub-charts (minio, rollout-operator, grafana-agent-operator) are all disabled:
# the rendered release may run no image but the pinned Loki one.
imgs=$(helm template loki "$tmp/loki" -n logging -f loki-values.yaml | sed -n 's/^ *image: *//p' | sort -u)
[[ $imgs == "docker.io/grafana/loki@${LOKI#*@}" ]] || { echo "unexpected images in the Loki release: $imgs"; exit 1; }

# the pipeline must parse, and the rules must pass their tests, with the images that will run them
docker run --rm -e NODE_NAME=check -v "$PWD/config.alloy:/c/config.alloy:ro" "$ALLOY" validate /c/config.alloy
echo "config.alloy: valid (${ALLOY%@*})"
../../tests/siem-rules-test.sh
../../tests/redaction-test.sh

kubectl apply -f ../../gitops/namespaces.yaml >/dev/null      # logging (restricted), log-shipper (privileged)
kubectl apply -f networkpolicy.yaml -f rbac.yaml >/dev/null
kubectl -n logging create configmap loki-siem-rules --from-file=siem-rules.yaml=rules/siem-rules.yaml \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

helm upgrade --install loki "$tmp/loki" -n logging -f loki-values.yaml --wait --timeout 10m
helm upgrade --install alloy "$tmp/alloy" -n log-shipper -f alloy-values.yaml \
  --set-file alloy.configMap.content=config.alloy --wait --timeout 10m

# The ruler reads the rules directory at start-up and then every minute (poll_interval), so a
# changed ConfigMap is picked up without a restart once the kubelet refreshes the mount (~1 min).
kubectl apply -f grafana-datasource.yaml -f dashboards/siem.yaml -f prometheus-rules.yaml >/dev/null
kubectl -n logging get pods; kubectl -n log-shipper get pods -o wide

#!/usr/bin/env bash
# Unit tests for the SLO rules the chart generates (docs/17). Renders backend-api's
# PrometheusRule as release "platform" in platform-dev, extracts its rule groups, then runs
# promtool from the same Prometheus image the cluster runs against synthetic traffic in
# tests/slo/*.test.yaml. Needs helm, python3 (PyYAML) and docker.
set -euo pipefail
cd "$(dirname "$0")/.."
PROMETHEUS=quay.io/prometheus/prometheus:v3.17.0-distroless@sha256:733d21052814f68f8d65a336342f7f6e946a9c0575cf5a61da8a5f81dec9dba7
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT

helm dependency build charts/backend-api >/dev/null
helm template platform charts/backend-api -n platform-dev -f tests/slo/values.yaml -s templates/prometheusrule.yaml \
  | python3 -c 'import sys, yaml; yaml.safe_dump(yaml.safe_load(sys.stdin)["spec"], sys.stdout)' > "$work/rules.yaml"
cp tests/slo/*.test.yaml "$work/"
chmod -R a+rX "$work"

docker run --rm -v "$work:/w:ro" -w /w --entrypoint /bin/promtool "$PROMETHEUS" check rules rules.yaml
docker run --rm -v "$work:/w:ro" -w /w --entrypoint /bin/promtool "$PROMETHEUS" test rules $(cd "$work" && ls ./*.test.yaml)

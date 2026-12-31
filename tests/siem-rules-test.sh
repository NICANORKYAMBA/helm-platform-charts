#!/usr/bin/env bash
# Unit-test the SIEM detections (cluster/logging/rules/siem-rules.yaml) in a throwaway Loki, the
# image the cluster runs (docs/22 section 5.2). Needs docker; runs in CI and before every install.
#   phase "empty":   no logs at all. Only KubeAuditLogSilent may fire.
#   phase "attacks": one synthetic attack per rule and the closest legitimate look-alike for each
#                    (tests/siem/events.py). The firing alerts must be exactly the expected set:
#                    a missing alert is a blind spot, an extra one is a false positive.
set -euo pipefail
cd "$(dirname "$0")/.."
LOKI=$(sed -n 's/^LOKI=//p' cluster/logging/install.sh)     # one pin, kept in install.sh
name=siem-rules-test-$$
rules=$(mktemp -d); trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf -- "$rules"' EXIT
# The test evaluates every 10 s instead of every minute; nothing else in the rules changes.
mkdir "$rules/fake"; sed 's/^\(    interval:\) 1m$/\1 10s/' cluster/logging/rules/siem-rules.yaml > "$rules/fake/siem-rules.yaml"
chmod -R a+rX "$rules"

docker pull -q "$LOKI" >/dev/null
docker run -d --name "$name" -p 127.0.0.1::3100 \
  -v "$PWD/tests/siem/loki-test.yaml:/etc/loki/test.yaml:ro" -v "$rules:/rules:ro" \
  "$LOKI" -config.file=/etc/loki/test.yaml >/dev/null
url="http://$(docker port "$name" 3100/tcp | head -1)"
for _ in $(seq 60); do curl -fsS "$url/ready" >/dev/null 2>&1 && break; sleep 2; done
curl -fsS "$url/ready" >/dev/null || { docker logs "$name" | tail -20; exit 1; }
echo "Loki ready (${LOKI%@*})"

python3 tests/siem/events.py check "$url" empty   || { docker logs "$name" 2>&1 | tail -20; exit 1; }
python3 tests/siem/events.py push "$url"
python3 tests/siem/events.py check "$url" attacks || { docker logs "$name" 2>&1 | tail -20; exit 1; }
echo "SIEM rules: all detections fire on their attack and stay quiet on the look-alikes"

#!/usr/bin/env bash
# Validate cluster/falco/rules/platform-rules.yaml with the pinned Falco image (docs/18): the rules
# must load next to the stable rules shipped in the image, with NO warnings ("Ok, with warnings"
# fails too: Falco 0.45 warns, for example, about the deprecated evt.dir field). Needs docker.
# Used by cluster/falco/install.sh before installing, and by CI.
set -euo pipefail
cd "$(dirname "$0")/../cluster/falco"
FALCO=$(sed -n 's/^FALCO=//p' install.sh)     # one pin, kept in install.sh
out=$(docker run --rm -v "$PWD/rules:/w:ro" --entrypoint falco "$FALCO" \
        -V /etc/falco/falco_rules.yaml -V /w/platform-rules.yaml 2>&1) || { echo "$out" | tail -20; exit 1; }
grep -q '^/w/platform-rules.yaml: Ok$' <<<"$out" && echo "rules: valid (${FALCO%@*})" \
  || { echo "$out" | tail -20; exit 1; }

#!/usr/bin/env bash
# Offline test of the credential redaction in cluster/logging/config.alloy (docs/22 section 4): the
# pinned Alloy image runs exactly the stage.replace stages of the "pods" pipeline over
# tests/redaction/cases.tsv. Every line must come out as expected: a credential that gets through
# is a leak, and a redacted line that held none is lost evidence. Needs docker; runs in CI.
set -euo pipefail
cd "$(dirname "$0")/.."
ALLOY=$(sed -n 's/^ALLOY=//p' cluster/logging/install.sh)     # one pin, kept in install.sh
work=$(mktemp -d); name=redaction-test-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf -- "$work"' EXIT

# The stages under test: every stage.replace block in loki.process "pods", copied, not rewritten.
python3 - cluster/logging/config.alloy > "$work/stages.alloy" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
body = src[src.index('loki.process "pods" {'):]
body = body[:body.index('\nloki.')]          # up to the next component
blocks = re.findall(r'^  stage\.replace \{\n.*?^  \}\n', body, re.S | re.M)
assert blocks, "no stage.replace in loki.process \"pods\""
print("".join(blocks), end="")
PY
n_stages=$(grep -c 'stage.replace' "$work/stages.alloy")

# Credential-shaped values are made here, not committed (the secret scanners would rightly flag them)
aws_key="AKIA$(head -c 256 /dev/urandom | tr -dc 'A-Z2-7' | head -c 16)"
[ ${#aws_key} -eq 20 ] || { echo "could not make a fake AWS key"; exit 1; }
b64() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
jwt="$(printf '{"alg":"HS256","typ":"JWT"}' | b64).$(printf '{"sub":"redaction-test-%s"}' "$RANDOM" | b64).$(head -c 32 /dev/urandom | b64)"
pw="$(head -c 256 /dev/urandom | tr -dc 'a-z0-9' | head -c 12)"
grep -v '^#' tests/redaction/cases.tsv | grep -v '^$' | sed "s|{PW}|$pw|g; s|{AWS_KEY}|$aws_key|g; s|{JWT}|$jwt|g" > "$work/cases"
cut -f1 "$work/cases" > "$work/in.log"
total=$(wc -l < "$work/cases")
{ cat <<'CFG'
local.file_match "in" {
  path_targets = [{"__path__" = "/w/in.log"}]
}
loki.source.file "in" {
  targets    = local.file_match.in.targets
  forward_to = [loki.process.redact.receiver]
}
loki.process "redact" {
  forward_to = [loki.echo.out.receiver]
CFG
  cat "$work/stages.alloy"
  echo "}"
  echo 'loki.echo "out" { }'
} > "$work/config.alloy"
chmod -R a+rX "$work"

docker pull -q "$ALLOY" >/dev/null
docker run -d --name "$name" -v "$work:/w:ro" "$ALLOY" run --storage.path=/tmp/alloy /w/config.alloy >/dev/null
for _ in $(seq 60); do
  [ "$(docker logs "$name" 2>&1 | grep -c 'component_id=loki.echo.out')" -ge "$total" ] && break; sleep 1
done
docker logs "$name" > "$work/alloy.log" 2>&1

python3 - "$work/cases" "$work/alloy.log" "$n_stages" <<'PY'
import re, sys
cases = [l.rstrip("\n").split("\t") for l in open(sys.argv[1])]
got = []
for line in open(sys.argv[2]):
    if "component_id=loki.echo.out" not in line: continue
    m = re.search(r'entry="((?:[^"\\]|\\.)*)"', line)
    if m: got.append(m.group(1).encode().decode("unicode_escape"))
fail = 0
# one input file read in order, so the n-th echoed line came from the n-th case
for i, (inp, exp) in enumerate(cases):
    out = got[i] if i < len(got) else "(no output)"
    if out == exp:
        print(f"  PASS  {exp}")
    else:
        print(f"  FAIL  {inp}\n          want {exp}\n          got  {out}"); fail += 1
print(f"\n{len(cases) - fail}/{len(cases)} lines as expected ({sys.argv[3]} redaction stages, {len(got)} lines echoed)")
sys.exit(1 if fail or len(got) < len(cases) else 0)
PY

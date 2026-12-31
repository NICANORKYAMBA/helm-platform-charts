#!/usr/bin/env bash
# Run the CIS Kubernetes Benchmark (kube-bench) on every node and keep the
# results as evidence. See docs/20 section 2.
#
#   cluster/compliance/run-kube-bench.sh [OUT_DIR]
#
# OUT_DIR defaults to ~/compliance-reports/<UTC timestamp>. It gets one JSON
# file per node plus summary.txt. A report is evidence, so it stays outside the
# repository. Exits 0 when the scan ran, even with FAILs: a FAIL is a finding to
# triage, not a broken script. Use `make cis-gate` to fail on unaccepted FAILs.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$HOME/compliance-reports/$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$out"

kubectl apply -f "$here/namespace.yaml" >/dev/null

for node in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
  if kubectl get node "$node" -o jsonpath='{.metadata.labels}' | grep -q 'node-role.kubernetes.io/control-plane'; then
    targets="master,controlplane,etcd,node,policies"; keep='.'
  else
    targets="node"; keep='# cp-only'
  fi
  job="kube-bench-$node"
  kubectl -n compliance delete job "$job" --ignore-not-found --wait=true >/dev/null
  sed -e "s/__NODE__/$node/g" -e "s/__TARGETS__/$targets/" "$here/kube-bench-job.yaml" | { if [ "$keep" = . ]; then cat; else grep -v -- "$keep"; fi; } | kubectl apply -f - >/dev/null
  if ! kubectl -n compliance wait --for=condition=complete "job/$job" --timeout=180s >/dev/null; then
    echo "kube-bench failed on $node:" >&2
    kubectl -n compliance logs "job/$job" --tail=20 >&2 || true
    exit 1
  fi
  kubectl -n compliance logs "job/$job" | grep '^{' > "$out/$node.json"   # drop kube-bench warnings
  echo "scanned $node ($targets)"
done

{
  echo "CIS Kubernetes Benchmark, kube-bench v0.17.0, benchmark cis-2.0, $(date -u +%FT%TZ)"
  echo "cluster $(kubectl version -o json | jq -r .serverVersion.gitVersion), reported $(jq -r '.Controls[].version' "$out"/*.json | sort -u | tr '\n' ' ')"
  echo
  printf '%-14s %-14s %5s %5s %5s %5s\n' node section PASS FAIL WARN INFO
  for f in "$out"/*.json; do
    n="$(basename "$f" .json)"
    jq -r --arg n "$n" '.Controls[] | [$n, .node_type, .total_pass, .total_fail, .total_warn, .total_info] | @tsv' "$f" |
      while IFS=$'\t' read -r a b c d e g; do printf '%-14s %-14s %5s %5s %5s %5s\n' "$a" "$b" "$c" "$d" "$e" "$g"; done
  done
  echo
  echo "FAIL:"
  for f in "$out"/*.json; do
    jq -r --arg n "$(basename "$f" .json)" '.Controls[].tests[].results[] | select(.status=="FAIL") | "  \($n)\t\(.test_number)\t\(.test_desc)"' "$f"
  done
} > "$out/summary.txt"

cat "$out/summary.txt"
echo
echo "evidence: $out"

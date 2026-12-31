#!/usr/bin/env bash
# Compliance controls, tested against the live cluster (docs/20). Needs
# cluster/compliance/harden-control-plane.sh, gitops/namespaces.yaml and
# cluster/harbor/network-policies.yaml applied.
#
#   tests/compliance-tests.sh            all checks, including a CIS scan (~1 min)
#   SKIP_CIS=1 tests/compliance-tests.sh without the CIS scan
#
# Each check tries the real thing (writes a Secret and reads etcd, opens a TCP
# connection, creates a RoleBinding and reads the audit log) instead of only
# reading configuration. Nothing secret is printed: the canary Secret's value is
# random and only ever compared, through stdin.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
CP=$(kubectl get nodes -l node-role.kubernetes.io/control-plane -o jsonpath='{.items[0].metadata.name}')
BUSYBOX=docker.io/busybox:stable@sha256:3fbc632167424a6d997e74f52b878d7cc478225cffac6bc977eedfe51c7f4e79
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; [[ -n "${2:-}" ]] && echo "        $2" | cut -c1-240; fail=$((fail+1)); }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

apiserver_args() { docker exec "$CP" sh -c 'ps -eo args | grep "^kube-apiserver"'; }
etcdctl() {
  kubectl -n kube-system exec "etcd-$CP" -- etcdctl --cacert=/var/lib/minikube/certs/etcd/ca.crt \
    --cert=/var/lib/minikube/certs/etcd/server.crt --key=/var/lib/minikube/certs/etcd/server.key "$@"
}
audit_tail() { docker exec "$CP" tail -n "${1:-20000}" /var/log/kubernetes/audit/audit.log; }
# tcp <namespace> <host> <port>: REACHED or BLOCKED, from a throwaway restricted pod
# Create, wait, read the log, delete. Not `kubectl run -i --rm`: a pod that exits in a second can
# finish before kubectl attaches, and the answer is lost (the kyverno check once printed nothing
# though the connection worked; docs/20 finding 16).
tcp() {
  local name="np-$RANDOM"
  kubectl -n "$1" run "$name" --restart=Never --image="$BUSYBOX" --overrides="$(jq -nc \
    --arg n "$name" --arg i "$BUSYBOX" --arg c "nc -z -w 3 $2 $3 && echo REACHED || echo BLOCKED" '{spec: {
      securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: "RuntimeDefault"}},
      containers: [{name: $n, image: $i, command: ["sh", "-c", $c],
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}}]}}')" >/dev/null 2>&1
  kubectl -n "$1" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" --timeout=60s >/dev/null 2>&1
  kubectl -n "$1" logs "$name" 2>/dev/null | grep -E -o 'REACHED|BLOCKED' | tail -1
  kubectl -n "$1" delete pod "$name" --wait=false >/dev/null 2>&1
}

# Right after the API server restarts, clients are still reconnecting; wait so
# a check doesn't fail on that (two did, once, in docs/20 section 3.4).
for _ in $(seq 1 40); do kubectl get --raw /readyz >/dev/null 2>&1 && break; sleep 3; done
kubectl -n harbor wait --for=condition=Ready pod --all --timeout=180s >/dev/null 2>&1 || true

echo "1. Pod Security Admission"
unlabelled=$(kubectl get ns -o json | jq -r '.items[] | select(.metadata.labels["pod-security.kubernetes.io/enforce"]==null) | .metadata.name' | xargs)
[[ -z "$unlabelled" ]] && ok "every namespace has an enforce level" || bad "namespaces without an enforce level" "$unlabelled"
allowed="compliance falco ingress-nginx kube-system local-path-storage monitoring platform-ci velero"
extra=$(kubectl get ns -l pod-security.kubernetes.io/enforce=privileged -o jsonpath='{.items[*].metadata.name}' | tr ' ' '\n' | grep -v -x -F -f <(tr ' ' '\n' <<<"$allowed") | xargs)
[[ -z "$extra" ]] && ok "privileged only in the 8 documented namespaces" || bad "privileged namespaces not in the exception list" "$extra"
out=$(kubectl -n vault run psa-probe --dry-run=server --image="$BUSYBOX" --overrides='{"spec":{"hostPID":true}}' 2>&1)
[[ "$out" == *'violates PodSecurity "restricted'* ]] && ok "vault (restricted) refuses a hostPID pod" || bad "vault should refuse a hostPID pod" "$out"
out=$(kubectl -n harbor run psa-probe --dry-run=server --image="$BUSYBOX" 2>&1)
[[ "$out" == *'violates PodSecurity "restricted'* ]] && ok "harbor (restricted) refuses a pod without a securityContext" || bad "harbor should refuse an unhardened pod" "$out"

echo "2. Secrets encrypted at rest"
check "API server runs with --encryption-provider-config" grep -q -- '--encryption-provider-config=' <(apiserver_args)
prefixes=$(etcdctl get /registry/secrets/ --prefix -w json | jq -r '.kvs[].value | @base64d | .[0:21]' | sort | uniq -c | sed 's/^ *//')
plain=$(grep -v 'k8s:enc:secretbox:v1:' <<<"$prefixes" | awk '{s+=$1} END {print s+0}')
total=$(awk '{s+=$1} END {print s+0}' <<<"$prefixes")
[[ $plain -eq 0 && $total -gt 0 ]] && ok "all $total Secrets in etcd are secretbox ciphertext" || bad "$plain of $total Secrets in etcd are not encrypted"
canary="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
kubectl -n platform-sandbox create secret generic compliance-canary --from-file=value=<(printf '%s' "$canary") >/dev/null
raw=$(etcdctl get /registry/secrets/platform-sandbox/compliance-canary --print-value-only | head -c 21)
[[ "$raw" == "k8s:enc:secretbox:v1:" ]] && ok "a new Secret is written encrypted" || bad "new Secret prefix" "$raw"
hits=$(etcdctl get /registry/secrets/platform-sandbox/compliance-canary --print-value-only | grep -c -a -F -f <(printf '%s\n' "$canary"))
[[ $hits -eq 0 ]] && ok "the Secret's value does not appear in etcd in clear" || bad "the canary value is readable in etcd"

echo "3. API audit log"
check "API server runs with an audit policy and 30-day / 10-file / 100 MB rotation" \
  sh -c "ps_out=\"\$(docker exec $CP sh -c 'ps -eo args | grep ^kube-apiserver')\"; for f in audit-policy-file= audit-log-path= audit-log-maxage=30 audit-log-maxbackup=10 audit-log-maxsize=100; do echo \"\$ps_out\" | grep -q -- \"--\$f\" || exit 1; done"
age=$(docker exec "$CP" sh -c 'echo $(( $(date +%s) - $(stat -c %Y /var/log/kubernetes/audit/audit.log) ))')
[[ $age -lt 60 ]] && ok "the audit log was written ${age}s ago" || bad "the audit log is ${age}s old"
kubectl -n platform-sandbox get secret compliance-canary -o name >/dev/null
rb="compliance-canary-$RANDOM"
kubectl -n platform-sandbox create rolebinding "$rb" --clusterrole=view --user=audit-test >/dev/null
pod=$(kubectl -n platform-dev get pods -l app.kubernetes.io/name=node-api -o jsonpath='{.items[0].metadata.name}')
kubectl -n platform-dev exec "$pod" -- true
sleep 2
events=$(audit_tail 20000)
n=$(jq -c --arg rb "$rb" 'select(.objectRef.name==$rb and .verb=="create" and .level=="RequestResponse" and .requestObject.subjects[0].name=="audit-test")' <<<"$events" | wc -l)
[[ $n -ge 1 ]] && ok "a RoleBinding is logged with who it grants (RequestResponse)" || bad "RoleBinding $rb not logged at RequestResponse"
lvl=$(jq -r 'select(.objectRef.resource=="secrets" and .objectRef.name=="compliance-canary" and .verb=="get") | .level' <<<"$events" | sort -u | xargs)
[[ "$lvl" == "Metadata" ]] && ok "reading a Secret is logged, at Metadata only" || bad "Secret read logged at '$lvl', expected Metadata"
n=$(jq -c --arg p "$pod" 'select(.objectRef.subresource=="exec" and .objectRef.name==$p)' <<<"$events" | wc -l)
[[ $n -ge 1 ]] && ok "kubectl exec is logged" || bad "exec into $pod not logged"
hits=$(docker exec -i "$CP" sh -c 'grep -c -F -f /dev/stdin /var/log/kubernetes/audit/audit.log*' <<<"$canary" | awk -F: '{s+=$NF} END {print s+0}')
b64=$(printf '%s' "$canary" | base64 | tr -d '\n')
hits64=$(docker exec -i "$CP" sh -c 'grep -c -F -f /dev/stdin /var/log/kubernetes/audit/audit.log*' <<<"$b64" | awk -F: '{s+=$NF} END {print s+0}')
[[ $((hits + hits64)) -eq 0 ]] && ok "the Secret's value is in no audit file (plain or base64)" || bad "the canary value leaked into the audit log ($hits plain, $hits64 base64)"
kubectl -n platform-sandbox delete rolebinding "$rb" >/dev/null
kubectl -n platform-sandbox delete secret compliance-canary >/dev/null

echo "4. API server to kubelet TLS"
check "API server verifies kubelets (--kubelet-certificate-authority)" grep -q -- '--kubelet-certificate-authority=' <(apiserver_args)
for n in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
  iss=$(docker exec "$n" openssl x509 -noout -issuer -in /var/lib/kubelet/pki/kubelet-server-current.pem 2>&1)
  [[ "$iss" == *minikubeCA* ]] && ok "kubelet on $n serves a CA-signed certificate" || bad "kubelet on $n serving cert" "$iss"
done
out=$(kubectl -n platform-dev logs "$pod" --tail=1 2>&1)
[[ $? -eq 0 && "$out" != *"x509"* ]] && ok "kubectl logs works through the verified connection" || bad "kubectl logs" "$out"

echo "5. Harbor NetworkPolicies"
for t in "harbor-database.harbor 5432 database" "harbor-redis.harbor 6379 redis" "harbor.harbor 443 registry"; do
  set -- $t
  r=$(tcp platform-sandbox "$1" "$2")
  [[ "$r" == BLOCKED ]] && ok "platform-sandbox cannot reach Harbor's $3" || bad "platform-sandbox -> $3: $r"
done
r=$(tcp platform-ci harbor.harbor 443)
[[ "$r" == REACHED ]] && ok "platform-ci (Tekton) reaches the registry" || bad "platform-ci -> registry: $r"
r=$(tcp kyverno harbor.harbor 443)
[[ "$r" == REACHED ]] && ok "kyverno reaches the registry (signature checks)" || bad "kyverno -> registry: $r"
health=$(kubectl -n harbor exec deploy/harbor-core -- curl -s -m 5 http://localhost:8080/api/v2.0/health 2>/dev/null)
unhealthy=$(jq -r '[.components[] | select(.status!="healthy") | .name] | join(",")' <<<"$health" 2>/dev/null)
[[ -n "$health" && -z "$unhealthy" ]] && ok "Harbor reports every component healthy (core -> database, redis)" || bad "Harbor health" "${unhealthy:-$health}"

if [[ "${SKIP_CIS:-0}" != 1 ]]; then
  echo "6. CIS Kubernetes Benchmark"
  report="$HOME/compliance-reports/test-$(date -u +%Y%m%dT%H%M%SZ)"
  "$here/../cluster/compliance/run-kube-bench.sh" "$report" >/dev/null 2>&1
  unexpected=$(python3 "$here/../cluster/compliance/cis-gate.py" "$report" "$here/../cluster/compliance/cis-exceptions.yaml")
  [[ $? -eq 0 ]] && ok "no CIS FAIL outside cluster/compliance/cis-exceptions.yaml" || bad "CIS FAILs without an accepted exception" "$unexpected"
  echo "        report: $report"
fi

echo "Passed: $pass  Failed: $fail"
[[ $fail -eq 0 ]]

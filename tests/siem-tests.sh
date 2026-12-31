#!/usr/bin/env bash
# Live SIEM tests (docs/22 section 8): real attacks on the lab cluster must raise the expected
# alerts in Alertmanager, through the whole path: API server audit log -> Alloy -> Loki -> ruler
# -> Alertmanager. Plus the pipeline's own controls: redaction, NetworkPolicy, no delete API.
# Needs cluster/logging/install.sh (and Falco, docs/18, for the correlation case).
#
# Every attack is harmless by construction: the cluster-admin binding names a service account that
# doesn't exist and is deleted at once; the webhook is a decoy that matches nothing; the stolen
# token belongs to an account with no permissions and expires in 10 minutes.
set -uo pipefail
NS=platform-siemtest          # platform-*: in scope for the Falco platform rules (correlation case)
IMG=ghcr.io/nicanorkyamba/helm-platform-charts/backend-api:1.1.0@sha256:8be966bec546f9feb7c29eb87a0e58824a912f84c5abdb964577605f7f2fd03c
API=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
CA=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.certificate-authority}')
ME=$(kubectl auth whoami -o jsonpath='{.status.userInfo.username}')
# A new pod name every run: the rules look back 5 and 15 minutes, so a fixed name would let the
# previous run's alerts count as this run's.
POD=target-$(date +%s)
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
tmp=$(mktemp -d); chmod 700 "$tmp"
cleanup() {
  kill $(jobs -p) 2>/dev/null
  kubectl delete clusterrolebinding siemtest-pwn --ignore-not-found >/dev/null 2>&1
  kubectl delete validatingwebhookconfiguration siemtest-decoy --ignore-not-found >/dev/null 2>&1
  kubectl delete ns $NS --wait=false --ignore-not-found >/dev/null 2>&1
  rm -rf -- "$tmp"
}
trap cleanup EXIT

kubectl -n monitoring port-forward svc/monitoring-kube-prometheus-alertmanager 19093:9093 >/dev/null 2>&1 &
kubectl -n logging port-forward svc/loki 13100:3100 >/dev/null 2>&1 &
kubectl -n monitoring port-forward svc/monitoring-grafana 13000:80 >/dev/null 2>&1 &
sleep 3
AM=http://127.0.0.1:19093 LOKI=http://127.0.0.1:13100 GRAFANA=http://127.0.0.1:13000

# alerts NAME: the label sets of that alert currently in Alertmanager, one JSON object per line
alerts() { curl -fsS -G "$AM/api/v2/alerts" --data-urlencode "filter=alertname=\"$1\"" | jq -c '.[].labels'; }

# A previous run's namespace may still be terminating.
kubectl wait --for=delete ns/$NS --timeout=300s >/dev/null 2>&1

echo "== The cluster's normal work is quiet"
# Before any attack: none of these may be firing. (KubePodExec isn't checked: people exec into pods.)
# A previous run's alerts resolve once their events leave the 5-minute window, so wait up to 7
# minutes for quiet; anything still firing after that is the cluster's normal work raising it.
quiet_alerts="KubeSecretsListedClusterWide KubeClusterAdminGranted KubeForbiddenBurst KubeAnonymousRequest
  KubeServiceAccountTokenUsedOutsideCluster KubeSecurityControlTampered KubeAuditLogSilent"
for _ in $(seq 42); do
  busy=0; for a in ${quiet_alerts}; do [ -n "$(alerts $a)" ] && busy=1; done
  [ $busy -eq 0 ] && break; sleep 10
done
for a in ${quiet_alerts}; do
  [ -z "$(alerts $a)" ] && ok "$a is not firing" || bad "$a is firing before any attack: $(alerts $a | head -2)"
done

echo "== Setting up the target"
kubectl create ns $NS --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl label ns $NS pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
kubectl -n $NS create serviceaccount prober --dry-run=client -o yaml | kubectl apply -f - >/dev/null
# AKIA + 16 characters, the access key ID format, made up at runtime: never a real key. (tr keeps about
# 1 byte in 8 of the random input, so 512 bytes always leave more than 16.)
fake_key="AKIA$(head -c 512 /dev/urandom | tr -dc 'A-Z2-7' | head -c 16)"
[ ${#fake_key} -eq 20 ] || { echo "could not make a test key"; exit 1; }
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $POD, namespace: $NS}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $IMG
      # Prints credentials once, the way a careless debug line would, then waits.
      command: [sh, -c, "exec python -c 'import time; print(\"login ok password=hunter2-siemtest\", flush=True); print(\"aws key $fake_key\", flush=True); print(\"Authorization: Bearer siemtest.tok3n.value\", flush=True); time.sleep(3600)'"]
      resources: {requests: {cpu: 10m, memory: 32Mi}, limits: {memory: 64Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
kubectl wait -n $NS pod/$POD --for=condition=Ready --timeout=5m >/dev/null || { echo "target pod not ready"; exit 1; }
echo "  target ready on $(kubectl get pod -n $NS $POD -o jsonpath='{.spec.nodeName}')"

echo "== Attacks"
started=$(date +%s)
# 1. collect every Secret in one call (as the admin running this test)
kubectl get secrets -A >/dev/null && echo "  listed Secrets in all namespaces as $ME"
# 2. a shell in a platform pod: an exec in the audit log, and Falco's "Platform shell in workload"
kubectl exec -n $NS $POD -- sh -c true && echo "  ran a shell in $NS/$POD"
# 3. hand out cluster-admin (to an account that doesn't exist), then remove it
kubectl create clusterrolebinding siemtest-pwn --clusterrole=cluster-admin --serviceaccount=$NS:nobody >/dev/null \
  && kubectl delete clusterrolebinding siemtest-pwn >/dev/null && echo "  bound cluster-admin and removed it"
# 4. a stolen token, used from outside the cluster (this host), probing what it can do
( umask 077; printf 'Authorization: Bearer %s\n' "$(kubectl -n $NS create token prober --duration=10m)" > "$tmp/hdr" )
for r in secrets pods nodes configmaps namespaces deployments services roles rolebindings clusterroles serviceaccounts persistentvolumes; do
  case $r in deployments) p=apis/apps/v1;; roles|rolebindings|clusterroles) p=apis/rbac.authorization.k8s.io/v1;; *) p=api/v1;; esac
  curl -s -o /dev/null --cacert "$CA" -H @"$tmp/hdr" "$API/$p/$r"
done
rm -f -- "$tmp/hdr"; echo "  probed 12 resources with the prober token from this host"
# 5. no credentials at all
curl -s -o /dev/null --cacert "$CA" "$API/api/v1/namespaces" && echo "  sent an anonymous request"
# 6. remove an admission webhook (a decoy created for the purpose: it matches nothing)
kubectl apply -f - >/dev/null <<EOF
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: siemtest-decoy}
webhooks:
  - name: decoy.siemtest.invalid
    admissionReviewVersions: [v1]
    sideEffects: None
    failurePolicy: Ignore
    clientConfig: {service: {namespace: $NS, name: nothing, port: 443}}
    objectSelector: {matchLabels: {siemtest: never-matches}}
    rules: [{operations: [CREATE], apiGroups: [""], apiVersions: [v1], resources: [configmaps]}]
EOF
kubectl delete validatingwebhookconfiguration siemtest-decoy >/dev/null && echo "  deleted an admission webhook"

echo "== Each attack reaches Alertmanager (rules run every minute; up to 5 minutes)"
# expect NAME "jq condition on labels" "description"
want=(
  "KubeSecretsListedClusterWide|.user==\"$ME\"|Secrets listed cluster-wide by $ME"
  "KubePodExec|.user==\"$ME\" and .ns==\"$NS\" and .pod==\"$POD\"|shell in $NS/$POD"
  "KubeExecFollowedByRuntimeAlert|.target_pod==\"$POD\"|exec + Falco alert on the same pod (correlation)"
  "KubeClusterAdminGranted|.user==\"$ME\" and .name==\"siemtest-pwn\"|cluster-admin binding siemtest-pwn"
  "KubeForbiddenBurst|.user==\"system:serviceaccount:$NS:prober\"|403 burst from the prober token"
  "KubeServiceAccountTokenUsedOutsideCluster|.user==\"system:serviceaccount:$NS:prober\"|prober token used from outside"
  "KubeAnonymousRequest|true|anonymous request"
  "KubeSecurityControlTampered|.name==\"siemtest-decoy\"|webhook siemtest-decoy deleted"
)
# seen[i]=1 once want[i] has been found. (A plain counter for the total: with set -u, bash treats
# an empty associative array as unbound, which aborted this loop on its first pass.)
seen=(); found=0
deadline=$((started + 300))
while [ $found -lt ${#want[@]} ] && [ "$(date +%s)" -lt $deadline ]; do
  for i in "${!want[@]}"; do
    [ "${seen[$i]:-0}" = 1 ] && continue
    IFS='|' read -r name cond desc <<<"${want[$i]}"
    if alerts "$name" | jq -e "select($cond)" >/dev/null 2>&1; then
      seen[$i]=1; found=$((found+1)); ok "$desc  [$name after $(( $(date +%s) - started ))s]"
    fi
  done
  [ $found -lt ${#want[@]} ] && sleep 10
done
for i in "${!want[@]}"; do
  IFS='|' read -r name cond desc <<<"${want[$i]}"
  [ "${seen[$i]:-0}" = 1 ] || bad "$desc  [$name not in Alertmanager after 300s]"
done
src=$(alerts KubeServiceAccountTokenUsedOutsideCluster | jq -r "select(.user==\"system:serviceaccount:$NS:prober\") | .src" | head -1)
echo "  (the stolen token was seen coming from $src)"

echo "== The pipeline's own controls"
# Redaction: the target printed a password, a key and a bearer token; Loki must hold none of them.
q='{namespace="'$NS'", pod="'$POD'"}'
lines=$(curl -fsS -G "$LOKI/loki/api/v1/query_range" --data-urlencode "query=$q" --data-urlencode "since=15m" | jq -r '.data.result[].values[][1]')
if [ -z "$lines" ]; then bad "the target's log lines never reached Loki"
else
  grep -q 'hunter2-siemtest' <<<"$lines" && bad "password stored in clear" || ok "password redacted ($(grep -o 'password=[^ ]*' <<<"$lines" | head -1))"
  grep -q "$fake_key" <<<"$lines" && bad "AWS key stored in clear" || ok "AWS access key redacted ($(grep -o 'aws key [^ ]*' <<<"$lines" | head -1))"
  grep -q 'siemtest.tok3n.value' <<<"$lines" && bad "bearer token stored in clear" || ok "bearer token redacted ($(grep -o 'Bearer [^ ]*' <<<"$lines" | head -1))"
fi

# NetworkPolicy: a pod outside the pipeline can neither push to nor query Loki.
reach=$(kubectl exec -n $NS $POD -- python -c "
import socket
try: socket.create_connection(('loki.logging.svc.cluster.local', 3100), 3); print('open')
except Exception as e: print('blocked', type(e).__name__)" 2>&1)
[[ $reach == blocked* ]] && ok "an ordinary pod can't reach Loki ($reach)" || bad "an ordinary pod reached Loki: $reach"

# Grafana can query Loki (its data source health check runs a query through Loki's API).
( umask 077; printf 'machine 127.0.0.1 login %s password %s\n' \
    "$(grep '^admin-user=' ~/.monitoring-lab/grafana.env | cut -d= -f2-)" \
    "$(grep '^admin-password=' ~/.monitoring-lab/grafana.env | cut -d= -f2-)" > "$tmp/netrc" )
h=$(curl -s --netrc-file "$tmp/netrc" "$GRAFANA/api/datasources/uid/loki/health" | jq -r .status)
rm -f -- "$tmp/netrc"
[ "$h" = OK ] && ok "Grafana queries Loki (data source health: $h)" || bad "Grafana can't query Loki (health: $h)"

# No delete API: asking Loki to erase lines is refused.
code=$(curl -s -o "$tmp/del" -w '%{http_code}' -X POST -G "$LOKI/loki/api/v1/delete" \
  --data-urlencode "query={namespace=\"$NS\"}" --data-urlencode "start=$(( $(date +%s) - 3600 ))")
[[ $code != 2* ]] && ok "log deletion refused (HTTP $code: $(head -c 60 "$tmp/del"))" || bad "Loki accepted a delete request (HTTP $code)"

echo
echo "Passed: $pass  Failed: $fail"
[ "$fail" -eq 0 ]

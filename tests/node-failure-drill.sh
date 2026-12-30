#!/usr/bin/env bash
# Node failure drill (docs/19, section 5): power off worker node minikube-m02 without warning and
# record, second by second, what Kubernetes does and doesn't do. Then recover it.
#
#   phase 1  docker kill (no graceful shutdown) and watch: NotReady, then the 300 s eviction
#   phase 2  the out-of-service taint: tell Kubernetes the node is really gone
#   phase 3  start the node again, remove the taint, unseal Vault, verify
#
# Lab only: it takes down whatever runs on m02. Vault's unseal key is read from ~/.vault-lab/init.json.
set -euo pipefail
NODE=${NODE:-minikube-m02}
WATCH_AFTER_EVICTION=${WATCH_AFTER_EVICTION:-60}   # seconds to keep watching after the eviction
t0=0
ts() { printf '%4ss' $((SECONDS - t0)); }

state() {   # one line describing everything we care about; printed only when it changes
  local node vault api eso ledger stuck
  node=$(kubectl get node "$NODE" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
  stuck=$(kubectl get pods -A --field-selector spec.nodeName="$NODE" -o json 2>/dev/null \
    | jq -r '[.items[] | select(.metadata.ownerReferences[0].kind != "DaemonSet") | select(.status.phase == "Running" or .status.phase == "Pending")]
             | "\([.[] | select(.metadata.deletionTimestamp == null)] | length)live/\([.[] | select(.metadata.deletionTimestamp)] | length)terminating"')
  vault=$(kubectl -n vault get pod vault-0 -o jsonpath='{.status.phase}/{.spec.nodeName}/ready={.status.containerStatuses[0].ready}{.metadata.deletionTimestamp}' 2>/dev/null | sed 's/ready=\(true\|false\)20.*/\1,terminating/')
  api=$(kubectl -n platform-dev get endpointslices -l kubernetes.io/service-name=platform-backend-api -o json 2>/dev/null \
    | jq '[.items[].endpoints[]? | select(.conditions.ready)] | length')
  eso=$(kubectl -n platform-dev get externalsecret platform-backend-api -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}' 2>/dev/null)
  ledger=$(kubectl -n drtest get pod ledger-0 -o jsonpath='{.status.phase}/{.spec.nodeName}{.metadata.deletionTimestamp}' 2>/dev/null | sed 's/\/\([a-z0-9-]*\)20.*/\/\1,terminating/')
  echo "node=$node pods-on-node=$stuck vault=$vault api-endpoints=$api eso=$eso ledger=${ledger:-none}"
}
watch_until() {   # watch_until <seconds> [condition-command]: log changes until the time is up or the condition holds
  local end=$((SECONDS + $1)) last="" now
  while (( SECONDS < end )); do
    now=$(state); [[ $now != "$last" ]] && echo "$(ts)  $now" && last=$now
    if [[ -n ${2:-} ]] && eval "$2"; then return 0; fi
    sleep 5
  done
}
# evicted: no ReplicaSet pod on the node is still live (evicted pods stay Terminating: no kubelet confirms)
evicted() { [[ $(kubectl get pods -A --field-selector spec.nodeName="$NODE" -o json | jq '[.items[] | select(.metadata.ownerReferences[0].kind == "ReplicaSet" and .metadata.deletionTimestamp == null)] | length') -eq 0 ]]; }

echo "== baseline"; t0=$SECONDS; echo "$(ts)  $(state)"
grace=$(kubectl -n kube-system get pod -l component=kube-controller-manager -o jsonpath='{.items[0].spec.containers[0].command}' | jq -r '.[] | select(startswith("--node-monitor-grace-period"))')
echo "       node-monitor-grace-period: ${grace:-default (50s)}; pods tolerate unreachable for 300 s"

echo "== phase 1: power loss (docker kill $NODE)"
docker kill "$NODE" >/dev/null; t0=$SECONDS
watch_until 480 evicted || true
echo "$(ts)  every ReplicaSet pod on the node is evicted; watching what stays stuck"
watch_until "$WATCH_AFTER_EVICTION"
kubectl get pods -A --field-selector spec.nodeName="$NODE" -o json | jq -r '.items[] | select(.metadata.ownerReferences[0].kind != "DaemonSet") | select(.status.phase == "Running" or .status.phase == "Pending")
    | "       stuck: \(.metadata.namespace)/\(.metadata.name) (\(.metadata.ownerReferences[0].kind // "none"), \(if .metadata.deletionTimestamp then "Terminating" else "live" end))"'

echo "== phase 2: out-of-service taint (the node is really gone)"
kubectl taint node "$NODE" node.kubernetes.io/out-of-service=nodeshutdown:NoExecute >/dev/null
watch_until 60
echo "       vault-0 now: $(kubectl -n vault get pod vault-0 -o jsonpath='{.status.phase} {.status.conditions[?(@.type=="PodScheduled")].message}' 2>/dev/null | cut -c1-160)"

echo "== phase 3: recover"
docker start "$NODE" >/dev/null
# minikube-specific: docker rewrites /etc/hosts on every container start, and only `minikube start`
# adds control-plane.minikube.internal, so the kubelet can't find the API server. Copy the entries.
sleep 5
docker exec minikube grep -E 'host.minikube.internal|control-plane.minikube.internal' /etc/hosts \
  | docker exec -i "$NODE" sh -c 'grep -q control-plane.minikube.internal /etc/hosts || cat >> /etc/hosts'
kubectl wait node "$NODE" --for=condition=Ready --timeout=5m >/dev/null && echo "$(ts)  node Ready" \
  || { echo "$(ts)  node NOT Ready: docker exec $NODE journalctl -u kubelet -n 20"; exit 1; }
kubectl taint node "$NODE" node.kubernetes.io/out-of-service- >/dev/null && echo "$(ts)  taint removed"
kubectl -n vault wait pod vault-0 --for=jsonpath='{.status.phase}'=Running --timeout=5m >/dev/null \
  || { echo "$(ts)  vault-0 not Running"; exit 1; }
for _ in $(seq 1 30); do   # vault status: 0 unsealed, 2 sealed, 1 not answering yet
  rc=0; kubectl -n vault exec vault-0 -- vault status >/dev/null 2>&1 || rc=$?; [[ $rc -ne 1 ]] && break; sleep 2
done
echo "$(ts)  vault-0 running, sealed=$(kubectl -n vault exec vault-0 -- vault status -format=json 2>/dev/null | jq .sealed)"
kubectl -n vault exec -i vault-0 -- sh -c 'read k; vault operator unseal "$k" >/dev/null' \
  <<<"$(jq -r '.unseal_keys_b64[0]' ~/.vault-lab/init.json)"
kubectl -n vault wait pod vault-0 --for=condition=Ready --timeout=3m >/dev/null && echo "$(ts)  vault-0 unsealed and Ready"
kubectl -n platform-dev annotate externalsecret platform-backend-api force-sync="$(date +%s)" --overwrite >/dev/null
watch_until 120 '[[ $(state) == *"eso=SecretSynced"* && $(state) == *"ledger=Running"* ]]'
echo "== after"; echo "$(ts)  $(state)"
# Replacements that landed on a node without their images may never start (serialized pulls). A
# stuck old pod that never started a container is safe to force-delete; one that ran is left alone.
kubectl get pods -A -o json | jq -r '.items[] | select(.metadata.deletionTimestamp) | "\(.metadata.namespace) \(.metadata.name) \([.status.containerStatuses[]?, .status.initContainerStatuses[]? | select(.state.running or .lastState.running or (.state.terminated and .state.terminated.reason != "Completed"))] | length)"' \
  | while read -r ns pod ran; do
      if [[ $ran == 0 ]]; then kubectl -n "$ns" delete pod "$pod" --force --grace-period=0 >/dev/null 2>&1 && echo "       force-deleted (never ran): $ns/$pod"
      else echo "       still terminating (ran): $ns/$pod"; fi
    done
kubectl get pods -A -o json | jq -r '[.items[] | select(.status.phase != "Running" and .status.phase != "Succeeded")] | "       pods not Running: \(length)", (.[] | "         \(.metadata.namespace)/\(.metadata.name) \(.status.phase)")'

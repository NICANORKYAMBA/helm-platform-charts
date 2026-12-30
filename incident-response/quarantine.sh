#!/usr/bin/env bash
# Take one compromised pod out of service WITHOUT killing it.
#
#   incident-response/quarantine.sh <namespace> <pod> <incident-id>
#
# Why not just delete it? Deleting destroys the evidence: the process list,
# files the attacker dropped in /tmp, open connections. Instead:
#
#   1. Record who owns the pod and what its labels were (evidence + undo).
#   2. Remove the labels the ReplicaSet and Service select on. The ReplicaSet
#      stops counting the pod (it is "orphaned") and starts a clean
#      replacement, and the Service stops sending it traffic.
#   3. Label it security.platform/quarantine=<incident-id> and annotate who
#      did it and when.
#   4. Apply a deny-all NetworkPolicy for that label: no ingress, no egress.
#      This only works if the CNI enforces NetworkPolicy. The script checks
#      egress afterwards and says so loudly if it is still open.
#
# The pod keeps running until you have run collect-evidence.sh and decided
# to delete it.
set -euo pipefail
umask 077   # evidence files: owner only

NS=${1:?usage: quarantine.sh <namespace> <pod> <incident-id>}
POD=${2:?usage: quarantine.sh <namespace> <pod> <incident-id>}
ID=${3:?usage: quarantine.sh <namespace> <pod> <incident-id>}
[[ $ID =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] \
  || { echo "incident-id must be a lowercase DNS label (got: $ID)" >&2; exit 2; }

EVIDENCE=${EVIDENCE_DIR:-$HOME/ir-evidence}/$ID
mkdir -p "$EVIDENCE"
chmod 700 "${EVIDENCE%/*}" "$EVIDENCE"

ACTOR=$(kubectl auth whoami -o jsonpath='{.status.userInfo.username}' 2>/dev/null || echo unknown)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)

echo "== 1. record the pod before touching it"
kubectl -n "$NS" get pod "$POD" -o yaml > "$EVIDENCE/pod-before-quarantine.yaml"
OWNER=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.metadata.ownerReferences[0].kind}/{.metadata.ownerReferences[0].name}')
echo "owner: ${OWNER:-none}"

echo "== 2. detach it from its ReplicaSet and Service"
# These are the selector labels the platform charts use. A pod that keeps
# any of them stays behind the Service.
kubectl -n "$NS" label pod "$POD" \
  app.kubernetes.io/name- app.kubernetes.io/instance- \
  "security.platform/quarantine=$ID" --overwrite
kubectl -n "$NS" annotate pod "$POD" --overwrite \
  "security.platform/incident=$ID" \
  "security.platform/quarantined-at=$NOW" \
  "security.platform/quarantined-by=$ACTOR" \
  "security.platform/original-owner=$OWNER"

echo "== 3. deny all traffic to and from it"
kubectl -n "$NS" apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: quarantine-$ID
  labels:
    security.platform/incident: "$ID"
spec:
  podSelector:
    matchLabels:
      security.platform/quarantine: "$ID"
  policyTypes: [Ingress, Egress]
  # No ingress or egress rules: everything is denied.
YAML

echo "== 4. check"
REMAINING=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.metadata.ownerReferences}')
[[ -z $REMAINING ]] && echo "ok: pod has no owner any more" \
  || echo "WARN: pod still has an owner: $REMAINING"
if kubectl -n "$NS" get endpointslices -o jsonpath='{range .items[*].endpoints[*]}{.targetRef.name}{"\n"}{end}' | grep -qx "$POD"; then
  echo "WARN: pod is still a Service endpoint"
else
  echo "ok: pod is not a Service endpoint"
fi
# Egress test from inside the pod. Uses python because the platform images
# have no curl. A refused or timed-out connection is the good result.
sleep 5
if kubectl -n "$NS" exec "$POD" -- python3 -c \
  'import socket; socket.create_connection(("1.1.1.1", 443), timeout=5)' 2>/dev/null; then
  echo "WARN: egress is STILL OPEN. The CNI does not enforce NetworkPolicy."
  echo "      Contain at another layer: cordon/isolate the node, or delete the pod after evidence."
  echo "egress-open" > "$EVIDENCE/containment-status"
else
  echo "ok: egress blocked"
  echo "egress-blocked" > "$EVIDENCE/containment-status"
fi
echo "Quarantined $NS/$POD as $ID at $NOW by $ACTOR. Next: collect-evidence.sh $NS $POD $ID"

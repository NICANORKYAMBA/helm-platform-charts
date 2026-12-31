#!/usr/bin/env bash
# Pod Security labels for the two namespaces that minikube's addons own: local-path-storage
# (storage-provisioner-rancher) and ingress-nginx (ingress).
#
# Why not in gitops/namespaces.yaml like every other namespace (docs/20 finding 15):
# `minikube start` re-applies each addon's manifest from /etc/kubernetes/addons with client-side
# `kubectl apply`. Those manifests carry no Pod Security labels. If our labels were set with
# `kubectl apply`, they are recorded in the namespace's last-applied annotation, and the next
# three-way merge reads "in last-applied, not in the new file" as "removed" and deletes them.
# That happened: after a restart local-path-storage had no enforce level at all.
#
# `kubectl label` doesn't touch the last-applied annotation, so labels set this way survive the
# addon re-apply (tested by replaying minikube's own apply). The annotation is removed first,
# so labels an earlier `kubectl apply` recorded there can't be taken away either.
#
# Why each level (both privileged, warn/audit restricted so the exception stays visible):
#   local-path-storage  the provisioner starts a helper pod here that mounts the node's disk with
#                       hostPath, which baseline forbids. A dry-run passed baseline only because no
#                       helper pod was running at that moment (finding 8).
#   ingress-nginx       minikube's ingress binds ports 80 and 443 on the node (hostPort), which
#                       baseline forbids. A cloud cluster uses a LoadBalancer Service instead.
#
# Idempotent; `make compliance` runs it. Re-run after `minikube start` (runbook 20-A).
set -euo pipefail

for ns in local-path-storage ingress-nginx; do
  kubectl get namespace "$ns" >/dev/null || { echo "namespace $ns not found (addon disabled?), skipped"; continue; }
  kubectl annotate namespace "$ns" kubectl.kubernetes.io/last-applied-configuration- >/dev/null 2>&1 || true
  kubectl label namespace "$ns" --overwrite \
    pod-security.kubernetes.io/enforce=privileged \
    pod-security.kubernetes.io/warn=restricted \
    pod-security.kubernetes.io/warn-version=v1.37 \
    pod-security.kubernetes.io/audit=restricted \
    pod-security.kubernetes.io/audit-version=v1.37 >/dev/null
  echo "$ns: enforce=privileged, warn/audit=restricted (v1.37)"
done

#!/usr/bin/env bash
# Runtime detection tests (docs/18): each platform rule must fire for the behaviour it describes,
# and stay quiet for the service's normal work. Needs Falco from cluster/falco/install.sh.
#
# The target is a pod running the released backend-api image in a throwaway namespace
# platform-sectest (in scope for the platform rules). Each case runs one command in it and waits for
# the named rule to appear in the log of the Falco pod on the same node, matched on this pod's name.
set -uo pipefail
NS=${NS:-platform-sectest}   # NS=other-name runs it outside the rules' scope: the detections must then FAIL
IMG=ghcr.io/nicanorkyamba/helm-platform-charts/backend-api:1.1.0@sha256:8be966bec546f9feb7c29eb87a0e58824a912f84c5abdb964577605f7f2fd03c
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }

kubectl create ns $NS --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl label ns $NS pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: target, namespace: $NS}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $IMG
      # Started through sh -c exec, as the real backend-api image is (its CMD expands \$PORT).
      # The shell is then the container's PID 1, and must not count as "a shell in a workload".
      command: [sh, -c, "exec python -c 'import time; time.sleep(3600)'"]
      resources: {requests: {cpu: 10m, memory: 32Mi}, limits: {memory: 64Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: tmp, mountPath: /tmp}]
  volumes: [{name: tmp, emptyDir: {sizeLimit: 16Mi}}]
EOF
kubectl wait -n $NS pod/target --for=condition=Ready --timeout=5m >/dev/null || { echo "target pod not ready"; exit 1; }
node=$(kubectl get pod -n $NS target -o jsonpath='{.spec.nodeName}')
falco=$(kubectl get pods -n falco -l app.kubernetes.io/name=falco --field-selector spec.nodeName="$node" -o name)
echo "target on $node, watched by $falco"

# expect RULE "description" COMMAND...: run the command in the target, then wait up to 20 s for the rule
# POD (default target) is the pod the command runs in and the alert must name.
POD=target
expect() {
  local rule=$1 desc=$2; shift 2
  local since; since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  kubectl exec -n $NS $POD -- "$@" >/dev/null 2>&1
  for _ in $(seq 1 10); do
    if kubectl logs -n falco "$falco" --since-time="$since" | grep '^{' \
        | jq -e --arg r "$rule" --arg p "$POD" 'select(.rule == $r and .output_fields["k8s.pod.name"] == $p)' >/dev/null 2>&1; then
      ok "$desc  [$rule]"; return
    fi
    sleep 2
  done
  bad "$desc  [$rule not seen]"
}
# quiet "description" COMMAND...: no platform rule may fire
quiet() {
  local desc=$1; shift
  local since; since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  kubectl exec -n $NS $POD -- "$@" >/dev/null 2>&1
  sleep 10
  local hits
  hits=$(kubectl logs -n falco "$falco" --since-time="$since" | grep '^{' \
    | jq -r --arg p "$POD" 'select((.rule|startswith("Platform")) and .output_fields["k8s.pod.name"] == $p) | .rule' | sort -u)
  [ -z "$hits" ] && ok "$desc" || bad "$desc  [fired: $hits]"
}

echo "== Normal work stays quiet"
sleep 10
hits=$(kubectl logs -n falco "$falco" --since-time="$started" | grep '^{' \
  | jq -r 'select((.rule|startswith("Platform")) and .output_fields["k8s.pod.name"] == "target") | .rule' | sort -u)
[ -z "$hits" ] && ok "container start through 'sh -c exec' (the image's own entrypoint)" \
  || bad "container start through 'sh -c exec'  [fired: $hits]"
quiet "the app's own interpreter reading its files" python -c "open('/etc/hostname').read()"
quiet "an in-cluster connection (cluster DNS over TCP)" python -c "import socket; socket.create_connection(('kube-dns.kube-system.svc', 53), 3)"
# Not the API server: the apps never call it, and Falco's own "Contact K8S API Server From Container" fires.

echo "== Each attacker step is detected"
expect "Platform shell in workload"                   "a shell, without a TTY (kubectl exec pod -- sh -c)"  sh -c true
expect "Platform executable from writable mount"     "a binary dropped in /tmp and run"                    sh -c 'cp /bin/true /tmp/x && /tmp/x'
expect "Platform tool download or install"           "a network tool brought in (curl, as /tmp/curl)"      sh -c 'cp /bin/true /tmp/curl && /tmp/curl'
expect "Platform service account token access"       "looking for a token that isn't mounted"             python -c "open('/var/run/secrets/kubernetes.io/serviceaccount/token')"
expect "Platform outbound connection to the internet" "a connection to a public address"                  python -c "import socket; socket.create_connection(('1.1.1.1', 443), 3)"

echo "== A pod that mounts a token (finding 18)"
# The charts turn token mounts off, but other pods in platform-* namespaces may have one. runc opens
# the mount directory while it sets the container up; that must not fire. Reading the token must,
# also from a process that renames itself to look like runc.
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: target-sa, namespace: $NS}
spec:
  nodeName: $node        # the same node, so the same Falco pod watches it
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: $IMG
      command: [python, -c, "import time; time.sleep(3600)"]
      resources: {requests: {cpu: 10m, memory: 32Mi}, limits: {memory: 64Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
EOF
kubectl wait -n $NS pod/target-sa --for=condition=Ready --timeout=5m >/dev/null || bad "target-sa pod not ready"
sleep 10
hits=$(kubectl logs -n falco "$falco" --since-time="$started" | grep '^{' \
  | jq -r 'select((.rule|startswith("Platform")) and .output_fields["k8s.pod.name"] == "target-sa") | .rule' | sort -u)
[ -z "$hits" ] && ok "container start with a mounted token (runc opens the mount)" \
  || bad "container start with a mounted token  [fired: $hits]"
POD=target-sa
expect "Platform service account token access" "reading a mounted token" python -c "open('/var/run/secrets/kubernetes.io/serviceaccount/token').read()"
expect "Platform service account token access" "reading it as a process named like runc" \
  python -c "import ctypes; ctypes.CDLL(None).prctl(15, b'runc:[1:CHILD]', 0, 0, 0); open('/var/run/secrets/kubernetes.io/serviceaccount/token').read()"

kubectl delete ns $NS --wait=false >/dev/null
echo
echo "Passed: $pass  Failed: $fail"
[ "$fail" -eq 0 ]

#!/usr/bin/env bash
# Collect evidence from a (quarantined) pod into ~/ir-evidence/<incident-id>/.
#
#   incident-response/collect-evidence.sh <namespace> <pod> <incident-id>
#
# The evidence directory is outside every git repo and mode 700: it can hold
# logs with customer data in them. Never commit it.
#
# What is collected, and why:
#   pod.yaml, describe.txt   spec, labels, annotations, status, restart count
#   image.txt                the image digest that actually ran (imageID),
#                            to check against the signed release digests
#   logs-*.txt               current and previous logs of every container
#   events.txt               namespace events (scheduling, probes, kills)
#   node.txt                 which node, so you know which Falco saw it
#   inspection.txt            process list, read from /proc by an EPHEMERAL
#                            container built from the signed platform image.
#                            We do not trust the compromised container's own
#                            ps/ls: an attacker can replace them.
#   falco-events.json        every Falco event for this pod from that node
#   SHA256SUMS               checksums of all of the above, so you can show
#                            later that nothing was changed
set -euo pipefail

NS=${1:?usage: collect-evidence.sh <namespace> <pod> <incident-id>}
POD=${2:?usage: collect-evidence.sh <namespace> <pod> <incident-id>}
ID=${3:?usage: collect-evidence.sh <namespace> <pod> <incident-id>}
# The ephemeral container image. Default: the pod's own image, by the digest that
# is running. In namespaces with policy.platform/signed-images=required, keep the
# default: Kyverno 1.20's images.containers does not list ephemeral containers, so
# only an image the pod already runs (and so was verified) is admitted; any other
# image, even a signed one, is refused by validationConfigurations.required (docs/18).
TOOLS_IMAGE=${TOOLS_IMAGE:-}

OUT=${EVIDENCE_DIR:-$HOME/ir-evidence}/$ID
mkdir -p "$OUT"
chmod 700 "${OUT%/*}" "$OUT"
umask 077
cd "$OUT"

log() { printf '== %s\n' "$*"; }

log "pod spec and status"
kubectl -n "$NS" get pod "$POD" -o yaml > pod.yaml
kubectl -n "$NS" describe pod "$POD" > describe.txt
NODE=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.spec.nodeName}')
echo "$NODE" > node.txt
kubectl -n "$NS" get pod "$POD" \
  -o jsonpath='{range .status.containerStatuses[*]}{.name}{"\t"}{.image}{"\t"}{.imageID}{"\n"}{end}' > image.txt
cat image.txt

log "logs"
for c in $(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.spec.containers[*].name}'); do
  kubectl -n "$NS" logs "$POD" -c "$c" --timestamps > "logs-$c.txt" 2>&1 || true
  kubectl -n "$NS" logs "$POD" -c "$c" --timestamps --previous > "logs-$c-previous.txt" 2>&1 || true
done

log "events"
kubectl -n "$NS" get events --sort-by=.lastTimestamp > events.txt

log "process list via an ephemeral container"
TARGET=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.spec.containers[0].name}')
if [[ -z $TOOLS_IMAGE ]]; then
  # The pod's own image, pinned by the digest that is actually running.
  TOOLS_IMAGE=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.spec.containers[0].image}')
  DIGEST=$(kubectl -n "$NS" get pod "$POD" -o jsonpath='{.status.containerStatuses[0].imageID}' | sed -n 's/.*@\(sha256:[0-9a-f]*\)$/\1/p')
  [[ -n $DIGEST ]] && TOOLS_IMAGE="${TOOLS_IMAGE%@*}@$DIGEST"
fi
DBG="ir-$(date +%s)"
# --target shares the process namespace of the suspect container, so /proc
# shows its processes. --profile=restricted keeps the debug container within
# Pod Security "restricted". The python reads only /proc: no shell is run.
kubectl -n "$NS" debug "$POD" --image="$TOOLS_IMAGE" --target="$TARGET" \
  --profile=restricted -c "$DBG" --quiet -- python3 -c '
import hashlib, os
print("PID\tPPID\tUID\tEXE\tCMDLINE")
for p in sorted((d for d in os.listdir("/proc") if d.isdigit()), key=int):
    try:
        st = open(f"/proc/{p}/status").read().splitlines()
        f = {l.split(":")[0]: l.split(":", 1)[1].strip() for l in st if ":" in l}
        cmd = open(f"/proc/{p}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
        try:
            exe = os.readlink(f"/proc/{p}/exe")
        except OSError:
            exe = "?"
        ppid = f.get("PPid", "?")
        uid = (f.get("Uid", "?").split() or ["?"])[0]
        print(f"{p}\t{ppid}\t{uid}\t{exe}\t{cmd}")
    except OSError:
        pass
# Files in the writable mounts, seen through the suspect process root. This is
# where droppers put their payloads (Falco rule "executable from writable mount").
print()
print("DIR\tFILE\tBYTES\tSHA256")
for d in ("/tmp", "/dev/shm"):
    base = "/proc/1/root" + d
    try:
        for top, _, names in os.walk(base):
            for n in sorted(names):
                f = os.path.join(top, n)
                try:
                    h = hashlib.sha256(open(f, "rb").read()).hexdigest()
                    rel = top[len("/proc/1/root"):]
                    print(f"{rel}\t{n}\t{os.stat(f).st_size}\t{h}")
                except OSError as e:
                    print(f"{top}\t{n}\t?\t{e}")
    except OSError as e:
        print(f"{d}\t-\t-\t{e}")
' >/dev/null
# kubectl debug returns before the container finishes; wait for it.
for _ in $(seq 1 30); do
  STATE=$(kubectl -n "$NS" get pod "$POD" -o jsonpath="{.status.ephemeralContainerStatuses[?(@.name=='$DBG')].state.terminated.reason}")
  [[ -n $STATE ]] && break
  sleep 2
done
kubectl -n "$NS" logs "$POD" -c "$DBG" > inspection.txt
echo "$TOOLS_IMAGE" > inspection-tool-image.txt
cat inspection.txt

log "Falco events for this pod (node $NODE)"
FALCO=$(kubectl -n falco get pods -l app.kubernetes.io/name=falco \
  --field-selector "spec.nodeName=$NODE" -o jsonpath='{.items[0].metadata.name}')
kubectl -n falco logs "$FALCO" -c falco \
  | grep '^{' \
  | jq -c --arg ns "$NS" --arg pod "$POD" \
      'select(.output_fields["k8s.ns.name"] == $ns and .output_fields["k8s.pod.name"] == $pod)' \
  > falco-events.json || true
jq -r '"\(.priority)\t\(.rule)"' falco-events.json | sort | uniq -c | sort -rn || true

log "checksums"
find . -maxdepth 1 -type f ! -name SHA256SUMS -printf "%P\0" | sort -z | xargs -0 sha256sum -- > SHA256SUMS
echo "Evidence for $ID in $OUT ($(wc -l < SHA256SUMS) files). Verify later with: (cd $OUT && sha256sum -c SHA256SUMS)"

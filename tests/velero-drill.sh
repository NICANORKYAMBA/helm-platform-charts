#!/usr/bin/env bash
# Velero disaster drill (docs/19, section 3): back up namespace drtest with its volume data, delete
# the namespace (its PersistentVolume and data go too), restore it, and prove the data came back
# complete and unmodified (hash chain). Measures RPO (records lost) and RTO (delete -> serving).
# Needs Velero (cluster/dr/install.sh) and tests/fixtures/dr-ledger.yaml.
set -euo pipefail
NS=drtest
ID=drill-$(date +%s)
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
step() { printf '== %s  (%s)\n' "$1" "$(date -u +%H:%M:%S)"; }

# verify the chain in the pod: every record's hash matches, and each links to the previous one
verify_chain() {
  kubectl -n $NS exec ledger-0 -c ledger -- python3 -c '
import hashlib
lines = open("/data/ledger.txt").read().splitlines()
prev = "0" * 64
for i, l in enumerate(lines, 1):
    n, ts, h, p = l.split()
    assert int(n) == i, f"record {i}: number {n}"
    assert p == prev, f"record {i}: broken link"
    assert hashlib.sha256(f"{n} {ts} {p}".encode()).hexdigest() == h, f"record {i}: bad hash"
    prev = h
print(len(lines), lines[-1].split()[1])'
}
wait_phase() {  # wait_phase <kind> <name> -> prints the final phase
  local p=""
  for _ in $(seq 1 120); do
    p=$(kubectl -n velero get "$1" "$2" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    [[ $p == Completed || $p == Failed || $p == PartiallyFailed || $p == FailedValidation ]] && break
    sleep 5
  done
  echo "$p"
}

step "before"
kubectl -n $NS rollout status sts/ledger --timeout=2m >/dev/null
read -r before_n before_ts < <(verify_chain) && ok "chain valid before the backup: $before_n records" || bad "chain broken before"

step "backup $ID (namespace + volume data, Kopia)"
cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: velero.io/v1
kind: Backup
metadata: {name: $ID, namespace: velero}
spec:
  includedNamespaces: [$NS]
  defaultVolumesToFsBackup: true
  storageLocation: default
  ttl: 72h0m0s
EOF
phase=$(wait_phase backup "$ID")
[[ $phase == Completed ]] && ok "backup Completed" || bad "backup $phase"
kubectl -n velero get backup "$ID" -o jsonpath='   items backed up: {.status.progress.itemsBackedUp}, errors: {.status.errors}, warnings: {.status.warnings}{"\n"}'
pvb=$(kubectl -n velero get podvolumebackups -l velero.io/backup-name="$ID" -o jsonpath='{range .items[*]}{.status.phase} {.status.progress.totalBytes}{"\n"}{end}')
[[ $pvb == Completed* ]] && ok "volume data backed up ($(awk '{print $2}' <<<"$pvb") bytes)" || bad "pod volume backup: $pvb"
read -r backup_n _ < <(verify_chain)
if [[ $fail -ne 0 ]]; then                    # never run the destructive step on a bad backup
  echo "Backup is not good: stopping before the delete. Errors: kubectl -n velero logs -l name=velero -c velero | grep $ID"
  echo "Passed: $pass  Failed: $fail"; exit 1
fi

step "disaster: delete the namespace (PVC, PV and data go with it)"
sleep 10                                    # writes after the backup: these are the RPO
read -r last_n _ < <(verify_chain)
pv=$(kubectl -n $NS get pvc data-ledger-0 -o jsonpath='{.spec.volumeName}')
t_disaster=$SECONDS
kubectl delete ns $NS --wait=true --timeout=3m >/dev/null
for _ in $(seq 1 30); do kubectl get pv "$pv" >/dev/null 2>&1 || break; sleep 2; done
kubectl get pv "$pv" >/dev/null 2>&1 && bad "PV $pv still exists" || ok "namespace and PV $pv gone"

step "restore from $ID"
cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: velero.io/v1
kind: Restore
metadata: {name: $ID-restore, namespace: velero}
spec:
  backupName: $ID
EOF
phase=$(wait_phase restore "$ID-restore")
[[ $phase == Completed ]] && ok "restore Completed" || bad "restore $phase"
kubectl -n $NS rollout status sts/ledger --timeout=5m >/dev/null && t_rto=$((SECONDS - t_disaster)) \
  && ok "ledger serving again ${t_rto} s after the delete (RTO)" || bad "ledger not ready"

step "verify"
read -r after_n _ < <(verify_chain) && ok "chain valid after the restore: $after_n records" || bad "chain broken after restore"
# the writer logs "resuming at record N", N being the last record on the restored volume; an empty
# volume logs nothing. N must lie between the count before the backup started and the count after it ended.
restored_n=$(kubectl -n $NS logs ledger-0 -c ledger | sed -n 's/resuming at record //p' | head -1)
if [[ -n $restored_n && $restored_n -ge $before_n && $restored_n -le $backup_n ]]; then
  ok "volume restored with records 1-$restored_n (backup window: $before_n-$backup_n)"
  echo "   RPO: $((last_n - restored_n)) records written after the backup were lost (one per second)"
else
  bad "volume data not restored (resumed at '${restored_n:-nothing: empty volume}')"
fi
[[ $(kubectl -n $NS get secret ledger-key -o jsonpath='{.data.KEY}' | base64 -d) == drill-only-not-a-real-secret ]] \
  && ok "Secret restored" || bad "Secret missing"
kubectl -n $NS get cm ledger-config >/dev/null && ok "ConfigMap restored" || bad "ConfigMap missing"
echo "Passed: $pass  Failed: $fail"
[[ $fail -eq 0 ]]

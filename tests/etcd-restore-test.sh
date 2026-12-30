#!/usr/bin/env bash
# Prove the newest etcd backup can be restored (docs/19, section 2), without touching the cluster:
# download it from the off-cluster store, check its SHA-256, decrypt it with the offline age key,
# rebuild an etcd data directory from it, start a throwaway etcd on it, and read the cluster back.
# A backup nobody has restored is a hope, not a backup. Run it after every change to the backup job,
# and on a schedule.
set -euo pipefail
DR=$HOME/.dr-lab
S3=${S3:-http://192.168.49.1:8333}
AWS=amazon/aws-cli:2.44.10@sha256:6666d51cf623c206e4539b35bcedffa80114c2440a0322bf268921e7565b8ec9
ETCD=registry.k8s.io/etcd:3.7.0-0@sha256:6ecefbe2510c4a30573a62a4d6dd175acf881ca67003fcd91849a16df7a724d5
WORK=$(mktemp -d); chmod 700 "$WORK"
cleanup() { docker rm -f etcd-restore-test >/dev/null 2>&1 || true; rm -rf -- "$WORK"; }
trap cleanup EXIT
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
t0=$SECONDS; step() { printf '== %-34s (%3d s)\n' "$1" $((SECONDS - t0)); }

aws_() { docker run --rm --network host --env-file "$DR/admin.env" -e AWS_DEFAULT_REGION=us-east-1 \
           -u "$(id -u)" -e HOME=/w -v "$WORK:/w" "$AWS" --endpoint-url "$S3" "$@"; }

step "find the newest backup"
latest=$(aws_ s3 ls s3://etcd-backups/minikube/ | awk '{print $2}' | sort | tail -1)
[[ -n $latest ]] || { echo "no backups found"; exit 1; }
echo "   s3://etcd-backups/minikube/$latest"
step "download"
aws_ s3 cp --recursive --only-show-errors "s3://etcd-backups/minikube/$latest" /w/
step "checksum"
(cd "$WORK" && sha256sum -c --quiet etcd.db.age.sha256) && ok "checksum matches" || bad "checksum"
step "decrypt (offline key)"
( umask 077; "$DR/bin/age" -d -i "$DR/age-backup.key" -o "$WORK/etcd.db" "$WORK/etcd.db.age" ) && ok "decrypted" || bad "decrypt"
step "restore into a new data directory"
docker run --rm -u "$(id -u)" -v "$WORK:/w" "$ETCD" etcdutl snapshot restore /w/etcd.db --data-dir /w/data \
  --name restore-test --initial-cluster restore-test=http://localhost:2380 \
  --initial-advertise-peer-urls http://localhost:2380 >/dev/null 2>&1 && ok "etcdutl snapshot restore" || bad "restore"
step "start a throwaway etcd"
docker run -d --name etcd-restore-test -u "$(id -u)" -v "$WORK:/w" "$ETCD" etcd --data-dir /w/data \
  --name restore-test --listen-client-urls http://127.0.0.1:2379 --advertise-client-urls http://127.0.0.1:2379 \
  --listen-peer-urls http://localhost:2380 >/dev/null
q() { docker exec etcd-restore-test etcdctl --command-timeout=10s "$@"; }
for _ in $(seq 1 30); do q endpoint health >/dev/null 2>&1 && break; sleep 1; done
step "read it back"
keys=$(q get /registry/ --prefix --keys-only | grep -c . || true)
[[ $keys -gt 500 ]] && ok "$keys keys under /registry" || bad "only $keys keys"
for k in /registry/namespaces/platform-dev /registry/deployments/platform-dev/platform-backend-api \
         /registry/statefulsets/vault/vault; do
  [[ -n $(q get "$k" --keys-only) ]] && ok "has $k" || bad "missing $k"
done
# Are Secrets encrypted at rest? "k8s:enc:" prefix = yes. Plain "k8s" protobuf = no (finding 3).
prefix=$(q get /registry/secrets/platform-dev/platform-backend-api --print-value-only | head -c 8 | tr -dc 'a-z0-9:')
[[ $prefix == k8s:enc* ]] && echo "   Secrets are encrypted at rest" || echo "   NOTE: Secrets in this snapshot are NOT encrypted at rest (prefix '$prefix')"
step "done"
echo "Passed: $pass  Failed: $fail  (restore drill: $((SECONDS - t0)) s)"
[[ $fail -eq 0 ]]

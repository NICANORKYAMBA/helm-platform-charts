#!/usr/bin/env bash
# The backup store (docs/19): S3-compatible object storage OUTSIDE the cluster, so backups survive
# losing it. SeaweedFS 4.59, run as a container on the host, listening only on the minikube bridge
# (192.168.49.1), not on the LAN. Safe to run again.
#
# Why not MinIO: the community edition stopped publishing releases and images in late 2025, and a
# backup store must get security fixes. Why not in the cluster: a backup stored in the cluster it
# protects is lost with it. In production this is a bucket in another account or region, with
# versioning and Object Lock.
#
# Each client gets its own key, allowed only on its own bucket:
#   velero       -> bucket velero          (namespace backups, docs/19 section 3)
#   etcd-backup  -> bucket etcd-backups    (control-plane snapshots, section 2)
#   vault-backup -> bucket vault-backups   (Vault raft snapshots, section 4)
#   harbor-backup -> bucket harbor-backups (Harbor's database dumps, section 4.3)
# Keys live in ~/.dr-lab/ (mode 600), outside every repository, and are never printed.
set -euo pipefail

IMAGE=chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef
ADDR=${ADDR:-192.168.49.1}          # the minikube network's gateway: reachable from pods, not from the LAN
PORT=8333
DIR=$HOME/.dr-lab
NAME=dr-s3

cosign verify "$IMAGE" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/seaweedfs/seaweedfs/\.github/workflows/.*@refs/tags/4\.59$' \
  >/dev/null 2>&1 && echo "image ${IMAGE%@*}: signature ok" || { echo "image signature check FAILED"; exit 1; }

umask 077
mkdir -p "$DIR/s3-data"
chmod 700 "$DIR"

key() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
for c in velero etcd-backup vault-backup harbor-backup admin; do
  f="$DIR/$c.env"
  [[ -s $f ]] || printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$(key 20)" "$(key 40)" > "$f"
done
get() { grep "^$2=" "$DIR/$1.env" | cut -d= -f2; }   # get <client> <var>

# identities: each client may only touch its own bucket; admin creates buckets
jq -n \
  --arg va "$(get velero AWS_ACCESS_KEY_ID)"       --arg vs "$(get velero AWS_SECRET_ACCESS_KEY)" \
  --arg ea "$(get etcd-backup AWS_ACCESS_KEY_ID)"  --arg es "$(get etcd-backup AWS_SECRET_ACCESS_KEY)" \
  --arg ta "$(get vault-backup AWS_ACCESS_KEY_ID)" --arg ts "$(get vault-backup AWS_SECRET_ACCESS_KEY)" \
  --arg ha "$(get harbor-backup AWS_ACCESS_KEY_ID)" --arg hs "$(get harbor-backup AWS_SECRET_ACCESS_KEY)" \
  --arg aa "$(get admin AWS_ACCESS_KEY_ID)"        --arg as "$(get admin AWS_SECRET_ACCESS_KEY)" '
  def scoped($b): ["Read:\($b)", "Write:\($b)", "List:\($b)", "Tagging:\($b)"];
  {identities: [
    {name: "velero",       credentials: [{accessKey: $va, secretKey: $vs}], actions: scoped("velero")},
    {name: "etcd-backup",  credentials: [{accessKey: $ea, secretKey: $es}], actions: scoped("etcd-backups")},
    {name: "vault-backup", credentials: [{accessKey: $ta, secretKey: $ts}], actions: scoped("vault-backups")},
    {name: "harbor-backup", credentials: [{accessKey: $ha, secretKey: $hs}], actions: scoped("harbor-backups")},
    {name: "admin",        credentials: [{accessKey: $aa, secretKey: $as}], actions: ["Admin", "Read", "Write", "List", "Tagging"]}
  ]}' > "$DIR/s3.json"

if ! docker inspect "$NAME" >/dev/null 2>&1; then
  docker run -d --name "$NAME" --restart unless-stopped \
    -p "$ADDR:$PORT:$PORT" \
    -v "$DIR/s3-data:/data" -v "$DIR/s3.json:/etc/seaweedfs/s3.json:ro" \
    "$IMAGE" server -dir=/data -s3 -s3.port=$PORT -s3.config=/etc/seaweedfs/s3.json >/dev/null
else
  docker restart "$NAME" >/dev/null     # picks up a changed s3.json
fi

# wait for S3, then create the buckets as admin (aws CLI in a container; keys via env file, not args)
AWS_IMAGE=amazon/aws-cli:2.44.10@sha256:6666d51cf623c206e4539b35bcedffa80114c2440a0322bf268921e7565b8ec9   # tooling on the host only
for _ in $(seq 1 30); do
  curl -s -o /dev/null "http://$ADDR:$PORT/" && break; sleep 2
done
aws_admin() { docker run --rm --network host --env-file "$DIR/admin.env" -e AWS_DEFAULT_REGION=us-east-1 "$AWS_IMAGE" --endpoint-url "http://$ADDR:$PORT" "$@"; }
for b in velero etcd-backups vault-backups harbor-backups; do
  aws_admin s3api head-bucket --bucket "$b" >/dev/null 2>&1 || aws_admin s3api create-bucket --bucket "$b" >/dev/null
  aws_admin s3api put-bucket-versioning --bucket "$b" --versioning-configuration Status=Enabled
done
aws_admin s3 ls
echo "S3 store on http://$ADDR:$PORT (keys in $DIR/*.env, not shown)"

#!/usr/bin/env bash
# Backups for the lab cluster (docs/19). Safe to run again. Needs cluster/dr/s3-store.sh first.
#   1. etcd: the age binary goes onto the control-plane node (checked against the SHA-256 GitHub
#      publishes for the release asset), then the CronJob in etcd-backup.yaml with its S3 key and
#      the age PUBLIC key.
# Keys come from ~/.dr-lab/ and go straight into Secrets; nothing is printed.
set -euo pipefail
cd "$(dirname "$0")"
DR=$HOME/.dr-lab

AGE_VERSION=v1.4.0
AGE_TGZ_SHA256=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd   # GitHub asset digest
AGE_SHA256=6626cb0c408c915ed7a0142e07a372407b7026acc851ae9850bdfed17f5707af       # the binary inside
NODE=${NODE:-minikube}                                                            # control-plane node container

# --- age, on the host and on the control-plane node --------------------------------------------
if ! echo "$AGE_SHA256  $DR/bin/age" | sha256sum -c --quiet - 2>/dev/null; then
  mkdir -p "$DR/dl" "$DR/bin"
  curl -sSL -o "$DR/dl/age.tgz" "https://github.com/FiloSottile/age/releases/download/$AGE_VERSION/age-$AGE_VERSION-linux-amd64.tar.gz"
  echo "$AGE_TGZ_SHA256  $DR/dl/age.tgz" | sha256sum -c --quiet -
  tar -xzf "$DR/dl/age.tgz" -C "$DR/dl"
  install -m 755 "$DR/dl/age/age" "$DR/dl/age/age-keygen" "$DR/bin/"
  echo "$AGE_SHA256  $DR/bin/age" | sha256sum -c --quiet -
fi
echo "age $AGE_VERSION: checksum ok"
# minikube's docker driver: the node is a container. On a real control-plane node this is a
# package or a file your config management puts there, with the same hash check.
docker exec "$NODE" mkdir -p /var/lib/minikube/dr-tools
docker cp "$DR/bin/age" "$NODE:/var/lib/minikube/dr-tools/age"
docker exec "$NODE" sh -c "chown root:root /var/lib/minikube/dr-tools/age && chmod 755 /var/lib/minikube/dr-tools/age \
  && echo '$AGE_SHA256  /var/lib/minikube/dr-tools/age' | sha256sum -c --quiet -"
echo "age on node $NODE: checksum ok"

# --- the backup key pair: private key stays here ------------------------------------------------
( umask 077; [[ -s $DR/age-backup.key ]] || "$DR/bin/age-keygen" -o "$DR/age-backup.key" 2>/dev/null )
"$DR/bin/age-keygen" -y "$DR/age-backup.key" > "$DR/age-backup.pub"

# --- etcd backup CronJob --------------------------------------------------------------------------
kubectl -n kube-system create secret generic etcd-backup-s3 --from-env-file="$DR/etcd-backup.env" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n kube-system create configmap etcd-backup-recipients --from-file=recipients.txt="$DR/age-backup.pub" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
grep -q "$AGE_SHA256" etcd-backup.yaml || { echo "etcd-backup.yaml pins a different age binary"; exit 1; }
kubectl apply -f etcd-backup.yaml
echo "etcd backups: scheduled ($(kubectl -n kube-system get cronjob etcd-backup -o jsonpath='{.spec.schedule}')). Run one now:"
echo "  kubectl -n kube-system create job --from=cronjob/etcd-backup etcd-backup-manual-\$(date +%s)"

# --- Vault raft snapshots ---------------------------------------------------------------------------
# A Vault role that may read raft snapshots and nothing else, for one ServiceAccount, 5-minute tokens.
VAULT_TOKEN_ADMIN=${VAULT_TOKEN:-$(jq -r .root_token ~/.vault-lab/init.json)}
kubectl -n vault exec -i vault-0 -- sh -c 'read -r VAULT_TOKEN; export VAULT_TOKEN
vault policy write raft-snapshot - >/dev/null <<POLICY
path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}
POLICY
vault write auth/kubernetes/role/vault-backup \
  bound_service_account_names=vault-backup bound_service_account_namespaces=vault \
  audience=vault token_policies=raft-snapshot token_ttl=5m token_max_ttl=5m >/dev/null' <<<"$VAULT_TOKEN_ADMIN"
unset VAULT_TOKEN_ADMIN
echo "vault: policy raft-snapshot and role vault-backup written"
kubectl -n vault create secret generic vault-backup-s3 --from-env-file="$DR/vault-backup.env" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f vault-backup.yaml
echo "vault backups: scheduled ($(kubectl -n vault get cronjob vault-backup -o jsonpath='{.spec.schedule}')). Run one now:"
echo "  kubectl -n vault create job --from=cronjob/vault-backup vault-backup-manual-\$(date +%s)"

# --- Harbor database dumps --------------------------------------------------------------------------
# Encrypted to a gpg public key; the key pair is made here once, the private key never leaves ~/.dr-lab.
GPG_HOME=$DR/gnupg
if ! gpg --homedir "$GPG_HOME" --list-secret-keys harbor-backup >/dev/null 2>&1; then
  ( umask 077; mkdir -p "$GPG_HOME"
    gpg --homedir "$GPG_HOME" --batch --passphrase '' --quick-gen-key 'harbor-backup (lab DR, docs/19)' ed25519 cert never
    fpr=$(gpg --homedir "$GPG_HOME" --list-keys --with-colons harbor-backup | awk -F: '/^fpr/{print $10; exit}')
    gpg --homedir "$GPG_HOME" --batch --passphrase '' --quick-add-key "$fpr" cv25519 encr never ) 2>/dev/null
  echo "harbor: new backup key pair; update RECIPIENT in harbor-db-backup.yaml to its fingerprint"
fi
gpg --homedir "$GPG_HOME" --armor --export harbor-backup > "$DR/harbor-backup.pub.asc"
kubectl -n harbor create configmap harbor-db-backup-key --from-file=harbor-backup.pub.asc="$DR/harbor-backup.pub.asc" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n harbor create secret generic harbor-db-backup-s3 --from-env-file="$DR/harbor-backup.env" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f harbor-db-backup.yaml
echo "harbor backups: scheduled ($(kubectl -n harbor get cronjob harbor-db-backup -o jsonpath='{.spec.schedule}')). Run one now:"
echo "  kubectl -n harbor create job --from=cronjob/harbor-db-backup harbor-db-backup-manual-\$(date +%s)"

# --- Velero ------------------------------------------------------------------------------------------
VELERO_CHART_URL=https://github.com/vmware-tanzu/helm-charts/releases/download/velero-12.2.6/velero-12.2.6.tgz
VELERO_CHART_SHA256=c76ed250a97f50df5ea6247d75e46f3da8c1de5c5b6897b6c4a478ab13462e1b   # from the repo's index.yaml
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
curl -sSL -o "$tmp/velero.tgz" "$VELERO_CHART_URL"
echo "$VELERO_CHART_SHA256  $tmp/velero.tgz" | sha256sum -c --quiet - && echo "velero chart 12.2.6: checksum ok"
kubectl apply -f ../../gitops/namespaces.yaml >/dev/null      # namespace velero, with its Pod Security labels
# the S3 key, as the AWS credentials file Velero expects (key "cloud")
printf '[default]\naws_access_key_id=%s\naws_secret_access_key=%s\n' \
  "$(grep ^AWS_ACCESS_KEY_ID= "$DR/velero.env" | cut -d= -f2)" "$(grep ^AWS_SECRET_ACCESS_KEY= "$DR/velero.env" | cut -d= -f2)" \
  | kubectl -n velero create secret generic velero-s3 --from-file=cloud=/dev/stdin --dry-run=client -o yaml \
  | kubectl apply -f - >/dev/null
helm upgrade --install velero "$tmp/velero.tgz" -n velero -f velero-values.yaml --wait --timeout 10m
kubectl -n velero get backupstoragelocation default -o jsonpath='{.status.phase}{"\n"}' || true
kubectl apply -f velero-schedules.yaml

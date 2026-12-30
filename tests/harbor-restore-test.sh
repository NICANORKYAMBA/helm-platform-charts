#!/usr/bin/env bash
# Prove the newest Harbor database dump can be restored (docs/19, section 4.3), without touching
# Harbor: download it, check its checksum, decrypt it on this machine (the private key never enters
# the cluster), restore it into a throwaway PostgreSQL (the harbor-db image, already on the nodes)
# in a temporary namespace, and compare what matters with the live database.
# The plaintext dump exists only in a mode-700 temp dir here and in the throwaway pod.
set -euo pipefail
DR=$HOME/.dr-lab
S3=${S3:-http://192.168.49.1:8333}
AWS=amazon/aws-cli:2.44.10@sha256:6666d51cf623c206e4539b35bcedffa80114c2440a0322bf268921e7565b8ec9
DB_IMAGE=docker.io/goharbor/harbor-db:v2.16.0@sha256:051b774efcad4e169f6c225906a592756d30f32e01dc0ced34e03df186162e6b
NS=harbor-restore-test
WORK=$(mktemp -d); chmod 700 "$WORK"; umask 077
cleanup() { kubectl delete ns "$NS" --wait=false >/dev/null 2>&1 || true; rm -rf -- "$WORK"; }
trap cleanup EXIT
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
t0=$SECONDS; step() { printf '== %-44s (%3d s)\n' "$1" $((SECONDS - t0)); }
aws_() { docker run --rm --network host --env-file "$DR/admin.env" -e AWS_DEFAULT_REGION=us-east-1 \
           -u "$(id -u)" -e HOME=/w -v "$WORK:/w" "$AWS" --endpoint-url "$S3" "$@"; }

step "find and download the newest dump"
latest=$(aws_ s3 ls s3://harbor-backups/minikube/ | awk '{print $2}' | sort | tail -1)
[[ -n $latest ]] || { echo "no dumps found"; exit 1; }
echo "   s3://harbor-backups/minikube/$latest"
aws_ s3 cp --recursive --only-show-errors "s3://harbor-backups/minikube/$latest" /w/
(cd "$WORK" && sha256sum -c --quiet registry.dump.gpg.sha256) && ok "checksum matches" || bad "checksum"
gpg --homedir "$DR/gnupg" --batch --quiet --output "$WORK/registry.dump" --decrypt "$WORK/registry.dump.gpg" 2>/dev/null \
  && ok "decrypted with the offline key ($(wc -c < "$WORK/registry.dump") bytes)" || bad "decrypt"

step "start a throwaway PostgreSQL"
kubectl create ns "$NS" >/dev/null
kubectl label ns "$NS" pod-security.kubernetes.io/enforce=restricted >/dev/null
cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: pg, namespace: $NS}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 999, runAsGroup: 999, fsGroup: 999, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: pg
      image: $DB_IMAGE
      command: [sh, -c, 'initdb -D /tmp/pg -A trust -U postgres >/dev/null && exec postgres -D /tmp/pg -k /tmp -c listen_addresses=']
      readinessProbe: {exec: {command: [pg_isready, -h, /tmp, -U, postgres]}, periodSeconds: 2}
      resources: {requests: {cpu: 50m, memory: 128Mi}, limits: {memory: 512Mi}}
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: tmp, mountPath: /tmp}, {name: run, mountPath: /run/postgresql}]
  volumes: [{name: tmp, emptyDir: {sizeLimit: 1Gi}}, {name: run, emptyDir: {}}]
EOF
kubectl -n "$NS" wait pod pg --for=condition=Ready --timeout=180s >/dev/null && ok "throwaway PostgreSQL ready" || bad "PostgreSQL not ready"
psql_t() { kubectl -n "$NS" exec -i pg -- psql -h /tmp -U postgres -v ON_ERROR_STOP=1 -At "$@"; }

step "restore"
kubectl -n "$NS" exec -i pg -- sh -c 'cat > /tmp/registry.dump' < "$WORK/registry.dump"
psql_t -c 'create database registry' >/dev/null
if kubectl -n "$NS" exec pg -- pg_restore -h /tmp -U postgres -d registry --no-owner --exit-on-error /tmp/registry.dump 2>"$WORK/restore.err"; then
  ok "pg_restore without errors"
else bad "pg_restore failed"; head -5 "$WORK/restore.err"; fi

step "compare with the live database"
live() { kubectl -n harbor exec harbor-database-0 -c database -- psql -U postgres -d registry -At -c "$1"; }
for t in project harbor_user repository artifact robot quota; do
  r=$(psql_t -d registry -c "select count(*) from $t"); l=$(live "select count(*) from $t")
  [[ $r == "$l" ]] && ok "$t: $r rows, same as live" || bad "$t: restored $r, live $l (changed since the dump?)"
done
q="select string_agg(name, ',' order by name) from project"
[[ $(psql_t -d registry -c "$q") == "$(live "$q")" ]] && ok "project names match: $(live "$q")" || bad "project names differ"
echo "   schema version: $(psql_t -d registry -c "select version || case when dirty then ' (dirty)' else '' end from schema_migrations")"

step "done"
echo "Passed: $pass  Failed: $fail  (restore drill: $((SECONDS - t0)) s)"
[[ $fail -eq 0 ]]

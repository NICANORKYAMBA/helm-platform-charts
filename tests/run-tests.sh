#!/usr/bin/env bash
# Chart tests: lint and render every chart, then prove each template control
# rejects bad values with a clear message. Run from the repository root.
set -uo pipefail

pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; fail=$((fail + 1)); }

# expect_render <description> <chart> [helm args...]
expect_render() {
  local desc=$1 chart=$2; shift 2
  if out=$(helm template t "charts/$chart" "$@" 2>&1); then ok "$desc"; else bad "$desc"; echo "$out" | sed 's/^/        /'; fi
}

# expect_reject <description> <expected message> <chart> [helm args...]
expect_reject() {
  local desc=$1 msg=$2 chart=$3; shift 3
  if out=$(helm template t "charts/$chart" "$@" 2>&1); then
    bad "$desc (rendered, but should have been rejected)"
  elif grep -qF -- "$msg" <<<"$out"; then ok "$desc"
  else bad "$desc (rejected for the wrong reason)"; echo "$out" | sed 's/^/        /'
  fi
}

echo "== Schema stays identical across service charts"
for c in backend-api node-api; do
  if cmp -s schema/service-values.schema.json "charts/$c/values.schema.json"; then ok "$c uses the shared schema"
  else bad "$c values.schema.json differs from schema/service-values.schema.json"; fi
done

echo "== Dependencies and lint"
for c in backend-api node-api platform; do
  helm dependency build "charts/$c" >/dev/null 2>&1 || { bad "$c dependency build"; continue; }
  if helm lint "charts/$c" >/dev/null 2>&1; then ok "$c lints cleanly"; else bad "$c lint"; helm lint "charts/$c"; fi
done
for env in dev prod; do
  if helm lint charts/platform -f "environments/$env.yaml" >/dev/null 2>&1; then ok "platform lints with $env values"; else bad "platform lint ($env)"; fi
done

echo "== Exercise solution stays valid"
if helm dependency build docs/solutions/web >/dev/null 2>&1 && helm lint docs/solutions/web >/dev/null 2>&1 && helm template t docs/solutions/web >/dev/null 2>&1; then
  ok "docs/solutions/web lints and renders"
else bad "docs/solutions/web no longer lints or renders"; fi

echo "== Renders"
expect_render "backend-api renders with defaults" backend-api
expect_render "node-api renders with defaults" node-api
expect_render "platform renders for dev" platform -f environments/dev.yaml
expect_render "platform renders for prod" platform -f environments/prod.yaml
expect_render "platform renders with node-api switched off" platform --set node-api.enabled=false

echo "== Rendered output"
prod=$(helm template t charts/platform -f environments/prod.yaml)
grep -q 'image: "registry.example.com/platform/backend-api:1.0.1"' <<<"$prod" && ok "global image registry reaches subcharts" || bad "global image registry not applied"
grep -q 'environment: prod' <<<"$prod" && ok "global environment label reaches subcharts" || bad "environment label missing"
[ "$(grep -c '^kind: HorizontalPodAutoscaler' <<<"$prod")" = 2 ] && ok "prod autoscales both services" || bad "expected 2 HPAs in prod"
! grep -q '^  replicas:' <<<"$prod" && ok "fixed replica count dropped when autoscaling" || bad "replicas set alongside HPA"
off=$(helm template t charts/platform --set node-api.enabled=false)
! grep -q 'name: t-node-api' <<<"$off" && ok "condition removes a disabled subchart" || bad "disabled subchart still rendered"
one=$(helm template t charts/backend-api --set replicaCount=1)
! grep -q '^kind: PodDisruptionBudget' <<<"$one" && ok "no PodDisruptionBudget for a single replica" || bad "PDB rendered for one replica"
a=$(helm template t charts/backend-api | grep checksum/config); b=$(helm template t charts/backend-api --set config.APP_ENV=staging | grep checksum/config)
[ "$a" != "$b" ] && ok "config change rolls pods (checksum annotation)" || bad "checksum unchanged after config change"

echo "== Template controls reject bad values"
expect_reject "floating tag 'latest'"            "/image/tag': 'not' failed"                        backend-api --set image.tag=latest
expect_reject "missing image tag"                "/image/tag': minLength"                        backend-api --set image.tag=
expect_reject "running as root"                  "/podSecurityContext/runAsNonRoot"               backend-api --set podSecurityContext.runAsNonRoot=false
expect_reject "privilege escalation"             "/securityContext/allowPrivilegeEscalation"   backend-api --set securityContext.allowPrivilegeEscalation=true
expect_reject "privileged container"             "/securityContext/privileged"                 node-api   --set securityContext.privileged=true
expect_reject "writable root filesystem"         "/securityContext/readOnlyRootFilesystem"     node-api   --set securityContext.readOnlyRootFilesystem=false
expect_reject "added Linux capabilities"         "/securityContext/capabilities/add"                        node-api   --set 'securityContext.capabilities.add={NET_ADMIN}'
expect_reject "missing memory limit"             "missing property 'memory'"                     backend-api --set resources.limits.memory=null
expect_reject "secret in plain config"           "invalid propertyName 'DB_PASSWORD'"                backend-api --set config.DB_PASSWORD=hunter2
expect_reject "ingress without TLS"              "ingress.tls.secretName"     backend-api --set ingress.enabled=true --set ingress.host=a.example.com
expect_reject "typo in a values key"             "additional properties 'replicaCnt' not allowed"                 node-api   --set replicaCnt=3
expect_reject "probe path without leading slash" "does not match pattern '^/'"                       node-api   --set probes.liveness.path=health
expect_reject "autoscaling min above max"        "minReplicas cannot exceed maxReplicas"                backend-api --set autoscaling.enabled=true --set autoscaling.minReplicas=6 --set autoscaling.maxReplicas=3
expect_reject "unknown environment name"         "/global/environment"                platform   --set global.environment=qa
expect_reject "externalSecret and existingSecret together" "set either externalSecret or existingSecret" backend-api --set externalSecret.enabled=true --set externalSecret.key=platform/dev/x --set existingSecret=s
expect_reject "externalSecret without a key"     "externalSecret.key is required"        backend-api --set externalSecret.enabled=true
expect_reject "externalSecret key with a bad path" "/externalSecret/key"                 node-api   --set externalSecret.enabled=true --set externalSecret.key=../prod/x
expect_reject "externalSecret refresh not a duration" "/externalSecret/refreshInterval"  node-api   --set externalSecret.enabled=true --set externalSecret.key=a/b --set externalSecret.refreshInterval=hourly

echo "== ExternalSecret wiring"
es=$(helm template t charts/backend-api --set externalSecret.enabled=true --set externalSecret.key=platform/dev/backend-api)
if grep -q '^kind: ExternalSecret' <<<"$es" && grep -q 'key: platform/dev/backend-api' <<<"$es"; then ok "ExternalSecret renders with the store path"; else bad "ExternalSecret not rendered"; fi
if [ "$(grep -A1 'secretRef:' <<<"$es" | grep -c 'name: t-backend-api')" = 1 ]; then ok "Deployment loads the Secret the ExternalSecret creates"; else bad "Deployment secretRef does not match the ExternalSecret target"; fi
if ! helm template t charts/backend-api | grep -q 'kind: ExternalSecret'; then ok "no ExternalSecret unless enabled"; else bad "ExternalSecret rendered by default"; fi

echo
echo "Passed: $pass  Failed: $fail"
[ "$fail" -eq 0 ]

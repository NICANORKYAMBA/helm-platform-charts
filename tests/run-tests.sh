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
grep -q 'image: "registry.example.com/platform/backend-api:1.1.0"' <<<"$prod" && ok "global image registry reaches subcharts" || bad "global image registry not applied"
grep -q 'environment: prod' <<<"$prod" && ok "global environment label reaches subcharts" || bad "environment label missing"
[ "$(grep -c '^kind: HorizontalPodAutoscaler' <<<"$prod")" = 2 ] && ok "prod autoscales both services" || bad "expected 2 HPAs in prod"
! grep -q '^  replicas:' <<<"$prod" && ok "fixed replica count dropped when autoscaling" || bad "replicas set alongside HPA"
off=$(helm template t charts/platform --set node-api.enabled=false)
! grep -q 'name: t-node-api' <<<"$off" && ok "condition removes a disabled subchart" || bad "disabled subchart still rendered"
one=$(helm template t charts/backend-api --set replicaCount=1)
! grep -q '^kind: PodDisruptionBudget' <<<"$one" && ok "no PodDisruptionBudget for a single replica" || bad "PDB rendered for one replica"
a=$(helm template t charts/backend-api | grep checksum/config); b=$(helm template t charts/backend-api --set config.APP_ENV=staging | grep checksum/config)
[ "$a" != "$b" ] && ok "config change rolls pods (checksum annotation)" || bad "checksum unchanged after config change"
spread=$(helm template t charts/backend-api | sed -n '/topologySpreadConstraints:/,/labelSelector:/p')
grep -q 'whenUnsatisfiable: DoNotSchedule' <<<"$spread" && grep -q 'nodeTaintsPolicy: Honor' <<<"$spread" \
  && grep -q 'matchLabelKeys: \[pod-template-hash\]' <<<"$spread" \
  && ok "replicas kept on different nodes; tainted nodes don't count (docs/19)" || bad "spread is not enforced: $spread"
helm template t charts/node-api --set topologySpread.whenUnsatisfiable=ScheduleAnyway | grep -q 'whenUnsatisfiable: ScheduleAnyway' \
  && ok "spread can be relaxed to ScheduleAnyway" || bad "ScheduleAnyway override ignored"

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
expect_reject "unknown spread mode"              "/topologySpread/whenUnsatisfiable"               backend-api --set topologySpread.whenUnsatisfiable=Sometimes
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

echo "== Private registry pull secrets"
expect_reject "pull secret name that is not a DNS name" "/imagePullSecrets/0/name" backend-api --set 'imagePullSecrets[0].name=Harbor_Pull'
! grep -q imagePullSecrets <<<"$(helm template t charts/platform)" && ok "no imagePullSecrets unless asked for" || bad "imagePullSecrets rendered by default"
ps=$(helm template t charts/platform --set 'global.imagePullSecrets[0].name=harbor-pull' --set 'node-api.imagePullSecrets[0].name=harbor-pull' --set 'node-api.imagePullSecrets[1].name=extra')
[ "$(grep -c -- '- name: harbor-pull' <<<"$ps")" = 2 ] && [ "$(grep -c -- '- name: extra' <<<"$ps")" = 1 ] && ok "global pull secret reaches every service, duplicates dropped" || bad "pull secrets not merged"

echo "== Monitoring and SLOs (docs/17)"
mon=(--set monitoring.enabled=true --set monitoring.slo.enabled=true)
expect_reject "availability objective of 100% (no budget to alert on)" "/monitoring/slo/availability" backend-api "${mon[@]}" --set monitoring.slo.availability=100
expect_reject "availability objective below 90%"   "/monitoring/slo/availability"      backend-api "${mon[@]}" --set monitoring.slo.availability=80
expect_reject "latency threshold of zero"          "/monitoring/slo/latency/threshold" node-api    "${mon[@]}" --set monitoring.slo.latency.threshold=0
expect_reject "scrape interval not a duration"     "/monitoring/interval"              node-api    --set monitoring.enabled=true --set monitoring.interval=often
expect_reject "metrics path without leading slash" "/monitoring/path"                  backend-api --set monitoring.enabled=true --set monitoring.path=metrics
expect_reject "typo in an SLO key"                 "additional properties 'availabilty' not allowed" backend-api "${mon[@]}" --set monitoring.slo.availabilty=99
off=$(helm template t charts/backend-api)
! grep -qE '^kind: (ServiceMonitor|PrometheusRule)' <<<"$off" && ok "no ServiceMonitor or PrometheusRule unless enabled" || bad "monitoring objects rendered by default"
sm=$(helm template t charts/backend-api --set monitoring.enabled=true)
grep -q '^kind: ServiceMonitor' <<<"$sm" && ! grep -q '^kind: PrometheusRule' <<<"$sm" && ok "monitoring alone adds a ServiceMonitor, SLO rules are a separate switch" || bad "monitoring.enabled rendered the wrong objects"
grep -q 'app.kubernetes.io/name: prometheus' <<<"$sm" && ok "NetworkPolicy admits the platform Prometheus when monitoring is on" || bad "Prometheus not admitted by the NetworkPolicy"
! grep -q 'app.kubernetes.io/name: prometheus' <<<"$off" && ok "NetworkPolicy admits no Prometheus when monitoring is off" || bad "Prometheus admitted with monitoring off"
rules=$(helm template t charts/backend-api -n team-a "${mon[@]}")
[ "$(grep -c 'alert: SLOErrorBudgetBurn' <<<"$rules")" = 4 ] && ok "two SLOs, two burn-rate alerts each" || bad "expected 4 SLO alerts"
! grep -E 'slo:sli_error:ratio_rate[0-9a-z]+\{' <<<"$rules" | grep -vq 'namespace="team-a"' && ok "every SLO alert selects its own namespace" || bad "an SLO alert ignores the namespace"
grep -q 'le="1.0"' <<<"$(helm template t charts/backend-api "${mon[@]}" --set monitoring.slo.latency.threshold=1)" && ok "whole-number latency threshold matches Prometheus 3's le=\"1.0\"" || bad "le not normalised"

echo
echo "Passed: $pass  Failed: $fail"
[ "$fail" -eq 0 ]

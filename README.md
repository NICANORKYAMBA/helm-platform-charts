# helm-platform-charts

[![charts](https://github.com/NICANORKYAMBA/helm-platform-charts/actions/workflows/charts.yml/badge.svg)](https://github.com/NICANORKYAMBA/helm-platform-charts/actions/workflows/charts.yml)

Helm charts for onboarding services onto a Kubernetes platform the same way every time. A **library chart** holds the templates, each **service chart** is just values, and an **umbrella chart** deploys the services together as **subchart dependencies**. A shared **values schema** and template checks act as guardrails, so an unsafe or mistyped release is refused before it reaches the cluster.

## Layout

```
charts/
  platform-lib/   library chart: Deployment, Service, ServiceAccount, ConfigMap, Ingress,
                  HPA, PodDisruptionBudget, NetworkPolicy, helm test, plus validation rules
  backend-api/    service chart (Python, Flask and gunicorn); templates are one-line includes
  node-api/       service chart (Node.js); same values contract as backend-api
  platform/       umbrella chart; both services as dependencies with on/off conditions
schema/
  service-values.schema.json   the one values contract every service chart copies
environments/
  dev.yaml, prod.yaml           per-environment overrides for the umbrella chart
apps/                           the two sample services and their Dockerfiles
tests/run-tests.sh              lint, render and guardrail tests
.github/workflows/charts.yml    CI: tests, Kubernetes schema validation, kind install with helm test
```

## How onboarding works

A new service gets a chart with a `Chart.yaml` that depends on `platform-lib`, a `values.yaml` and the shared schema. Its templates are one line each:

```yaml
# charts/<service>/templates/deployment.yaml
{{ include "platform-lib.deployment" . }}
```

Everything else (names, labels, probes, security context, disruption budget, network policy, tests) comes from the library, so every service is built and secured the same way. To add it to the platform, list it as a dependency of `charts/platform` with a `condition`.

## Guardrails

| Rule | Enforced by |
|---|---|
| Image tag must be pinned; `latest` and empty tags are refused | schema and library |
| Non-root user (UID 1000 or above), no privilege escalation, no privileged containers | schema and library |
| Read-only root filesystem, all Linux capabilities dropped, none added | schema |
| CPU and memory requests and limits on every container | schema and library |
| Secret-looking keys (`*PASSWORD*`, `*TOKEN*`, `*SECRET*`, ...) refused in plain config; secrets come from `existingSecret` | schema |
| Ingress only with TLS | library |
| Unknown values keys refused, so a typo fails instead of being ignored | schema (`additionalProperties: false`) |
| Probe paths must start with `/`; autoscaling min cannot exceed max; known environment names only | schema and library |

Secure defaults in every rendered workload: `seccompProfile: RuntimeDefault`, no service account token mounted, a writable `/tmp` only, rolling updates with `maxUnavailable: 0`, a PodDisruptionBudget when there is more than one replica, spread across nodes, a NetworkPolicy that admits only the namespace and listed namespaces, and a config checksum so a config change rolls the pods.

## Environments

`environments/dev.yaml` keeps a small footprint and local images. `environments/prod.yaml` sets a private image registry globally, autoscaling, larger disruption budgets, TLS ingress and secrets from an existing Secret. Global values (`environment`, `imageRegistry`, `partOf`) flow from the umbrella chart down to every service.

## Run it

```bash
./tests/run-tests.sh                                   # 33 checks: lint, renders, guardrails

# local cluster (minikube shown)
minikube image build --all -t backend-api:1.0.0 apps/backend-api
minikube image build --all -t node-api:1.0.0 apps/node-api
helm dependency build charts/platform
helm upgrade --install platform charts/platform -n platform-dev --create-namespace \
  -f environments/dev.yaml --wait

helm test platform -n platform-dev                     # HTTP check against each service
kubectl rollout status deploy -l app.kubernetes.io/instance=platform -n platform-dev
```

## Verified

On a 2-node minikube cluster (Kubernetes v1.37.4, Helm v4.3.3), 30 December 2026:

- all 33 chart tests pass
- install: 4 pods ready, spread across both nodes, PodDisruptionBudgets and NetworkPolicies created
- `helm test`: both services answer their health check over HTTP
- pods run as UID 10001 with a read-only root filesystem (writing to `/` fails, `/tmp` works)
- upgrade with a config change rolls the pods; `helm rollback` restores the previous config
- an upgrade with `image.tag=latest` is refused, and the release history is unchanged

CI repeats the tests on every push, validates the rendered manifests with kubeconform and installs the charts on a kind cluster.

## Licence

MIT

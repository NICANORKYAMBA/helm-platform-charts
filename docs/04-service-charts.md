# 4. Service charts and the values contract

## A service chart is values

`charts/backend-api` and `charts/node-api` have the same structure:

```
Chart.yaml          name, versions, dependency on platform-lib
values.yaml         this service's settings
values.schema.json  a copy of schema/service-values.schema.json
templates/          one-line includes, identical in every service chart
```

The only real differences between the two services are in `values.yaml`: the image, the container port, the probe paths and the config. That is what "onboarding by values, not templates" means. A developer adding a service writes perhaps 20 lines of settings; the platform team owns the templates.

## The values contract

Every service chart has exactly the same keys, defined once in `schema/service-values.schema.json` and copied into each chart (the test suite fails if a copy differs). Because the keys never vary, anyone who knows one service chart knows them all, and environment files can override any service the same way.

| Key | Purpose | Default |
|---|---|---|
| `replicaCount` | pods when autoscaling is off | `2` |
| `image.registry`, `.repository`, `.tag`, `.pullPolicy` | which image; the tag must be pinned | `backend-api:1.0.1` |
| `containerPort` | port the app listens on (1024 or above, since the app runs as non-root) | `5000` / `8080` |
| `service.type`, `.port` | how other workloads reach it | `ClusterIP`, `80` |
| `serviceAccount.create`, `.name`, `.automountToken`, `.annotations` | identity; annotations carry the IRSA role on EKS | own account, no token |
| `config` | non-secret settings, as environment variables | per service |
| `existingSecret` | name of a Secret created outside the chart | empty |
| `env` | extra raw environment entries (for example `valueFrom` a field) | empty |
| `probes.startup`, `.liveness`, `.readiness` | path plus timings | `/health`, `/ready` |
| `resources.requests`, `.limits` | CPU and memory, both required | 50m / 64Mi, 250m / 192Mi |
| `podSecurityContext`, `securityContext` | non-root, read-only, no escalation, capabilities dropped | locked down |
| `autoscaling.*` | HPA on CPU | off |
| `pdb.enabled`, `.minAvailable` | disruption budget | on, `1` |
| `networkPolicy.enabled`, `.allowNamespaces` | who may connect | on, same namespace only |
| `ingress.*` | TLS-only ingress | off |
| `topologySpread.enabled`, `.whenUnsatisfiable` | spread pods across nodes; `DoNotSchedule` enforces it, `ScheduleAnyway` only prefers it | on, `DoNotSchedule` |
| `podAnnotations`, `nodeSelector`, `tolerations` | scheduling and metadata | empty |
| `tests.path`, `.expect` | what `helm test` checks | `/health`, `healthy` |

## Secrets: why `existingSecret` and not values

Values end up in the release record (a Secret in the namespace, readable by anyone who can read Secrets there), in `helm get values`, in CI logs and in git. So secrets never go into values. The chart only takes the **name** of a Secret that something else creates:

- on EKS, the Secrets Store CSI Driver syncing from AWS Secrets Manager
- HashiCorp Vault (Agent Injector or Vault Secrets Operator)
- External Secrets Operator, from any of those stores

The schema backs this up: a `config` key that looks like a secret (`*PASSWORD*`, `*TOKEN*`, `*SECRET*`, `*APIKEY*`, `*PRIVATE_KEY*`) is refused.

## Why the apps were changed for Kubernetes

Both Dockerfiles in `apps/` run as **UID 10001**, a fixed number. `runAsNonRoot: true` makes the kubelet check that the container's user is not root, and it can only check a numeric user. With `USER appuser` (a name), the kubelet cannot verify it and refuses to start the pod. The charts set `runAsUser: 10001` to match.

## Try it

```bash
diff charts/backend-api/values.yaml charts/node-api/values.yaml
diff -r charts/backend-api/templates charts/node-api/templates      # no output: identical
make deps
helm template t charts/node-api --set config.LOG_LEVEL=debug --show-only templates/configmap.yaml
helm template t charts/node-api --set existingSecret=node-api-secrets --show-only templates/deployment.yaml | grep -A6 envFrom
```

## Check yourself

1. A developer wants to add `DB_PASSWORD` to `config`. What happens, and what should they do instead?
2. Why does `containerPort` have a minimum of 1024?
3. Two services need different probe timings. Do you change templates or values?

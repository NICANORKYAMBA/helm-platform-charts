# 3. The library chart, line by line

## Why a library chart

Without one, every service chart carries its own copy of the Deployment, Service and the rest. Copies drift: one service gets a security fix, another does not; one has a disruption budget, another forgets. A platform team then has to review every chart separately.

A **library chart** (`type: library` in `Chart.yaml`) holds the templates once. Service charts depend on it and call its templates. Fix or harden the library, bump its version, and every service picks up the change at its next release.

A library chart:

- contains only `define` blocks (in `_*.tpl` files), never objects of its own
- cannot be installed (`helm install` refuses `type: library`)
- runs with the **calling chart's** context, so `.Values`, `.Chart.Name` and `.Release` belong to the service that included it

## Files

```
charts/platform-lib/templates/
  _helpers.tpl       names, labels, service account name, image reference
  _validate.tpl      rules that need logic (chapter 6)
  _deployment.tpl    the Deployment and the probe helper
  _service.tpl       Service, ServiceAccount, ConfigMap
  _ingress.tpl       TLS-only Ingress
  _availability.tpl  HPA, PodDisruptionBudget, NetworkPolicy
  _monitoring.tpl    ServiceMonitor, SLO recording rules and burn-rate alerts (chapter 17)
  _test.tpl          the helm test Pod
```

## `_helpers.tpl`

### `platform-lib.name` and `platform-lib.fullname`

```yaml
{{- define "platform-lib.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}
```

Every object is named `<release>-<chart>`, for example `platform-backend-api`. Two releases of the same chart in one namespace therefore never collide. If the release name already contains the chart name (`helm install backend-api ...`), the name is not doubled. Names are cut to 63 characters, the Kubernetes limit for many names and label values.

### Labels

```yaml
{{- define "platform-lib.selectorLabels" -}}
app.kubernetes.io/name: {{ include "platform-lib.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
```

Two sets, on purpose:

- **Selector labels** (`name` and `instance`) identify the pods of one service in one release. They are used in Deployment selectors, Service selectors, PDBs and NetworkPolicies. A Deployment's selector **cannot be changed** after creation, so these must never include anything that changes between releases, such as the version.
- **Common labels** (`platform-lib.labels`) add `helm.sh/chart`, `app.kubernetes.io/version`, `managed-by`, `part-of` and, when set globally, `environment`. They are for people and tools (dashboards, cost reports, `kubectl get -l`), not for selection.

These are the [recommended Kubernetes labels](https://kubernetes.io/docs/concepts/overview/working-with-objects/common-labels/).

### `platform-lib.global`

Returns the umbrella chart's `global` values as YAML text, or an empty map when a service chart is installed on its own. See chapter 2 for why it returns text.

### `platform-lib.image`

```yaml
{{- $registry := $global.imageRegistry | default .Values.image.registry -}}
{{- $tag := required (printf "%s: image.tag is required" .Chart.Name) .Values.image.tag | toString -}}
{{- if eq $tag "latest" -}}
{{- fail (printf "%s: image.tag must not be \"latest\"; pin a version or commit SHA" .Chart.Name) -}}
{{- end -}}
```

- A registry set once in the umbrella chart (`global.imageRegistry`) overrides each service's own. That is how prod pulls from a private registry without touching the service charts.
- Pull secrets work the same way: `global.imagePullSecrets` from the umbrella, plus the service's own `imagePullSecrets`, merged without duplicates (`platform-lib.imagePullSecretNames`). They name Secrets that already exist in the namespace; credentials never go through values.
- The tag must be set and must not be `latest`. A floating tag means two pods of the same release can run different code, and you cannot tell from the release which code is running.

## `_deployment.tpl`

Read it alongside the rendered output (`helm template demo charts/backend-api --show-only templates/deployment.yaml`). The choices worth being able to explain:

| Line | Why |
|---|---|
| `{{- include "platform-lib.validate" . -}}` at the top | the rules in chapter 6 run before anything renders |
| `replicas` only when autoscaling is off | with an HPA, a fixed `replicas` would fight the autoscaler on every sync |
| `maxUnavailable: 0`, `maxSurge: 1` | rolling updates add a new pod before removing an old one, so capacity never drops |
| `revisionHistoryLimit: 5` | keeps a few old ReplicaSets for `kubectl rollout undo`, not hundreds |
| `checksum/config` annotation | a hash of the config. Change the config and the hash changes, which changes the pod template, which rolls the pods. Without it, pods keep the old environment variables until they restart for some other reason. |
| `automountServiceAccountToken: false` | pods get no Kubernetes API token unless a service needs one, so a compromised pod cannot talk to the API |
| `podSecurityContext` and `securityContext` from values | non-root, read-only root filesystem, no privilege escalation, all capabilities dropped, `RuntimeDefault` seccomp |
| `topologySpreadConstraints` on `kubernetes.io/hostname` | keeps replicas on different nodes. Since 0.3.1 it's `DoNotSchedule` (enforced) with `nodeTaintsPolicy: Honor`, so a cordoned or dead node doesn't count and the replacement can still run, and `matchLabelKeys: [pod-template-hash]`, so each rollout is spread on its own. Before 0.3.1 it was `ScheduleAnyway`, a preference: both backend-api replicas ended up on one node, and when that node lost power the service was down for ~6 m 45 s (docs/19, finding 13). On EKS you would add `topology.kubernetes.io/zone` to spread across availability zones. |
| `envFrom` ConfigMap and `existingSecret` | settings from the chart's ConfigMap; secrets from a Secret created by the secrets platform, never from values |
| `startupProbe`, `livenessProbe`, `readinessProbe` | startup gives slow starters time before liveness can kill them; readiness takes a pod out of the Service while it cannot serve |
| `/tmp` `emptyDir` with `sizeLimit` | the root filesystem is read-only, so the app gets a small writable scratch area and nothing else |

### The probe helper

```yaml
{{- define "platform-lib.probe" -}}
httpGet:
  path: {{ .path }}
  port: http
{{- toYaml (omit . "path") | nindent 0 }}
{{- end -}}
```

Values give `path` plus timing fields. The helper turns `path` into an `httpGet` against the named port `http` and copies every other field as it is. `include "platform-lib.probe" .Values.probes.liveness` passes just that probe's map as `.`.

## `_service.tpl`, `_ingress.tpl`, `_availability.tpl`

- **Service** targets the named port `http`, so the container port can change without touching the Service.
- **ServiceAccount** is created per service (`serviceAccount.create: true`), so each workload has its own identity. On EKS, the IRSA role goes in `serviceAccount.annotations`.
- **ConfigMap** renders only when `config` has entries; every value is quoted, so `8080` and `true` arrive as strings, which is what environment variables are.
- **Ingress** always has a `tls` block; the validation rule makes `tls.secretName` mandatory.
- **HPA** (`autoscaling/v2`) scales on CPU utilisation.
- **PodDisruptionBudget** renders only with more than one replica or with autoscaling. A PDB of `minAvailable: 1` on a single replica would block node drains forever.
- **NetworkPolicy** admits traffic to the `http` port only from pods in the same namespace, plus any namespace listed in `networkPolicy.allowNamespaces`, such as the ingress controller's. It takes effect only on clusters whose network plugin enforces policies. Calico and Cilium do, and so does kindnet, minikube's default (tested in chapters 18 and 20; flannel on its own does not).

## `_monitoring.tpl`

Renders a ServiceMonitor when `monitoring.enabled`, and a PrometheusRule with the SLO recording rules and burn-rate alerts when `monitoring.slo.enabled` too. When monitoring is on, `_availability.tpl` also admits Prometheus to the `http` port. [Chapter 17](17-observability-and-slos.md) explains the rules.

**Adding a key without breaking older charts.** Every service chart depends on the library, and not all of them will have the new `monitoring` key in their values. `.Values.monitoring.enabled` on a chart without it fails with `nil pointer evaluating interface {}.enabled`. That happened here, to the exercise solution in `docs/solutions/web`. The library reads new keys with a default instead:

```yaml
{{- if dig "enabled" false (.Values.monitoring | default dict) }}
```

New features in a shared library are optional and off by default, and CI renders every chart that depends on it.

## `_test.tpl`

A Pod with the annotation `helm.sh/hook: test`. It is not installed with the release; `helm test` creates it, waits for it to finish and reports pass or fail. It fetches `tests.path` from the service and checks for the word in `tests.expect` (`grep -w`, so "unhealthy" does not count as "healthy"). The hook delete policy removes it after success, and before the next run.

## How a service uses the library

```yaml
# charts/backend-api/Chart.yaml
dependencies:
  - name: platform-lib
    version: 0.1.0
    repository: file://../platform-lib
```

```yaml
# charts/backend-api/templates/deployment.yaml
{{ include "platform-lib.deployment" . }}
```

That single line is the whole template. The `.` passed in is the service chart's context, so the library renders the service's own names, values and release.

## Try it

```bash
helm install demo charts/platform-lib --dry-run=client   # Error: library charts are not installable
make deps
helm template demo charts/backend-api --show-only templates/pdb.yaml
helm template demo charts/backend-api --set replicaCount=1 --show-only templates/pdb.yaml
# Error: could not find template templates/pdb.yaml: with one replica the PDB is not rendered at all
helm template demo charts/backend-api | grep checksum/config
helm template demo charts/backend-api --set config.APP_ENV=staging | grep checksum/config   # different hash
```

## Check yourself

1. Why are the version and chart labels kept out of the selector labels?
2. What would go wrong if the Deployment always set `replicas` while an HPA was active?
3. A team asks for a CronJob template. Where would you add it, and what would each service chart need to do to use it?

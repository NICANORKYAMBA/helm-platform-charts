# 6. Guardrails: schema and template checks

A platform's charts are only as safe as their worst values file. Guardrails make unsafe or mistaken values fail the release, with a message saying why, before anything reaches the cluster.

## Two layers

| Layer | File | Good at | Runs |
|---|---|---|---|
| **Values schema** | `values.schema.json` in each chart | types, required keys, allowed values, patterns, rejecting unknown keys | before any template renders |
| **Template checks** | `platform-lib/templates/_validate.tpl`, `required` and `fail` in helpers | rules that need logic across several values | while rendering |

Helm validates the merged values against the schema of **every** chart in the tree, each against its own scoped values, on `install`, `upgrade`, `template` and `lint`. If a schema fails, nothing renders.

Both layers enforce some of the same rules (non-root, pinned tags, limits). That is deliberate: the schema gives the earliest, clearest error, and the library still protects any chart that uses it without the schema.

## The schema, rule by rule

`schema/service-values.schema.json` uses JSON Schema draft-07.

| Rule | Schema |
|---|---|
| unknown keys refused, so `replicaCnt: 3` fails instead of being silently ignored | `"additionalProperties": false` at the top level and in most objects |
| image tag present and not `latest` | `"tag": { "minLength": 1, "not": { "const": "latest" } }` |
| non-root | `"runAsNonRoot": { "const": true }`, `"runAsUser": { "minimum": 1000 }` |
| no privilege escalation, no privileged mode, read-only root filesystem | `const false` / `const true` |
| all capabilities dropped, none added | `"drop": { "contains": { "const": "ALL" } }`, `"add": { "maxItems": 0 }` |
| requests and limits for CPU and memory | `"required": ["cpu", "memory"]` |
| no secrets in plain config | `"propertyNames": { "not": { "pattern": "(?i)(password\|secret\|token\|apikey\|api_key\|private_key)" } }` |
| probe and test paths start with `/` | `"pattern": "^/"` |
| ports in range, environment names from a known list | `minimum` / `maximum`, `enum` |

`(?i)` makes the secret pattern case-insensitive, so `db_password` is caught too.

One quirk: Helm adds a `platform-lib` key to the values of any chart that depends on the library, so the schema allows that key. The umbrella also sets `enabled` on each service for its `condition`, so that is allowed as well.

## The template checks

```yaml
{{- define "platform-lib.validate" -}}
{{- if not (and $limits.cpu $limits.memory) -}}
{{- fail (printf "%s: resources.limits.cpu and resources.limits.memory are required" $name) -}}
{{- end -}}
...
{{- if and .Values.ingress.enabled (not .Values.ingress.tls.secretName) -}}
{{- fail (printf "%s: ingress.tls.secretName is required when ingress is enabled (no plain-HTTP ingress)" $name) -}}
{{- end -}}
{{- if and .Values.autoscaling.enabled (gt (int .Values.autoscaling.minReplicas) (int .Values.autoscaling.maxReplicas)) -}}
{{- fail ... "autoscaling.minReplicas cannot exceed maxReplicas" -}}
{{- end -}}
{{- end -}}
```

"Ingress needs TLS only when it is enabled" and "min must not exceed max" compare values with each other. That is easier to read in a template than in JSON Schema.

## The tests prove each rule

`tests/run-tests.sh` has 34 checks. The guardrail section runs each bad value and checks that it is refused **with the expected message**, not just refused. A check that only looked for "failed" would pass even if the chart broke for an unrelated reason.

```bash
expect_reject "floating tag 'latest'" "/image/tag': 'not' failed" backend-api --set image.tag=latest
```

## Where guardrails stop, and what comes next

Chart guardrails only cover releases made through these charts. Someone with `kubectl` access can still apply a privileged pod by hand. Cluster-side admission control closes that gap:

- **Pod Security Admission** (built into Kubernetes): label the namespace `pod-security.kubernetes.io/enforce=restricted`. These charts already meet the `restricted` profile.
- **OPA Gatekeeper or Kyverno**: custom policies (allowed registries, required labels, no `latest`) enforced for everything that enters the cluster.

Charts make the right thing the default; admission control makes the wrong thing impossible.

## Try it

```bash
make deps
helm template t charts/backend-api --set image.tag=latest
helm template t charts/backend-api --set config.DB_PASSWORD=x
helm template t charts/node-api --set replicaCnt=3
helm template t charts/backend-api --set ingress.enabled=true --set ingress.host=a.example.com
kubectl label ns platform-sandbox pod-security.kubernetes.io/enforce=restricted --overwrite 2>/dev/null || true
make test
```

## Check yourself

1. Why check "no `latest`" in both the schema and the library?
2. Why is `additionalProperties: false` a security feature and not just tidiness?
3. What stops someone bypassing the charts with `kubectl apply`?

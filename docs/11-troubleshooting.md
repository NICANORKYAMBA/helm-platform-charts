# 11. Troubleshooting

Start every investigation by looking at what Helm would apply:

```bash
helm template t charts/platform -f environments/dev.yaml --debug > /tmp/out.yaml
```

`--debug` prints the rendered YAML even when it is invalid, which usually shows the problem straight away.

## Rendering errors

| Error | Cause | Fix |
|---|---|---|
| `values don't meet the specifications of the schema(s)` followed by `at '/image/tag': ...` | a value breaks `values.schema.json`; the path says which one | fix the value; read chapter 6 for the rule |
| `additional properties 'xyz' not allowed` | a typo, or a key the schema does not know | fix the spelling, or add the key to the schema (and the template) on purpose |
| `no template "platform-lib.deployment" associated with template "gotpl"` | the library is not inside the service chart's `charts/` folder | `make deps` (services before the umbrella) |
| `nil pointer evaluating interface {}.enabled` | a template reads `.Values.a.b` but `a` is missing | add a default in `values.yaml`, or guard with `with` or `dig` |
| `error converting YAML to JSON: yaml: line N` | broken indentation in rendered output or in a values file | render with `--debug`, look at line N, check the `nindent` numbers |
| `execution error at (...): backend-api: ingress.tls.secretName is required...` | a template check (`fail`) | the message says what to change |
| Rendered output has fields at the wrong level, but no error | wrong `nindent` | Helm does not validate Kubernetes structure: use `kubectl apply --dry-run=server -f` or kubeconform |

## Install and upgrade errors

| Symptom | Cause | Fix |
|---|---|---|
| `ErrImagePull` / `ImagePullBackOff` | image not in the registry, or not on the node | minikube: `make images` builds on all nodes; otherwise check registry, tag and pull secret |
| `CreateContainerConfigError: container has runAsNonRoot and image has non-numeric user` | the Dockerfile uses `USER name` | use a numeric `USER 10001` (chapter 4) |
| `CrashLoopBackOff` with `Read-only file system` in logs | the app writes outside `/tmp` | point the app's cache or temp dir at `/tmp`, or mount another `emptyDir` |
| pods not ready, `helm upgrade --wait` times out | readiness probe failing | `kubectl describe pod` (Events), check `probes.readiness.path` and port |
| `another operation (install/upgrade/rollback) is in progress` | a previous command was interrupted, the release is stuck `pending-*` | `helm history`, then `helm rollback <release> <last good revision>` |
| `rendered manifests contain a resource that already exists` | the object was created outside this release (by hand, another release or Argo CD) | delete it, or adopt it; never let two tools manage one namespace |
| `helm test` fails | the service is not answering on `tests.path` | `kubectl logs <release>-<chart>-test-http` before it is deleted, and check the Service has endpoints: `kubectl get endpoints` |

## Argo CD

| Symptom | Cause | Fix |
|---|---|---|
| `ComparisonError: failed to execute helm template` | the chart does not render with those values | run the same `helm template` locally; the message includes the Helm error |
| `Unknown` sync status, `no template ... "gotpl"` | deploying a git folder whose subcharts were not built recursively | deploy the published package (chapter 9) |
| `resource X is not permitted in project platform` | the kind is not in the AppProject whitelist | add it on purpose, or remove it from the chart |
| `OutOfSync` again right after syncing | something else keeps changing a field (an HPA changing `replicas`, a mutating webhook) | do not set the field (this chart drops `replicas` under an HPA), or use `ignoreDifferences` |
| app does not pick up a new commit | Argo CD polls every 3 minutes | refresh: `kubectl annotate application <app> -n argocd argocd.argoproj.io/refresh=normal --overwrite`, or add a webhook |

## Useful commands

```bash
helm get values platform -n <ns>            # values of the current revision
helm get manifest platform -n <ns>          # what was applied
helm history platform -n <ns>
helm diff upgrade ...                       # needs the helm-diff plugin
kubectl get events -n <ns> --sort-by=.lastTimestamp | tail
kubectl get application platform-dev -n argocd -o yaml | less    # status.conditions and operationState
```

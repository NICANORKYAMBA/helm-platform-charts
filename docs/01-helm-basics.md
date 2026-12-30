# 1. Helm in 15 minutes

## The problem Helm solves

A service on Kubernetes needs several objects: a Deployment, a Service, a ServiceAccount, a ConfigMap, maybe an Ingress, an autoscaler and a disruption budget. Written by hand, that is hundreds of lines of YAML per service, copied between services and environments, and slightly different every time.

Helm turns that YAML into **templates** with **values** filled in. The templates are written once; each service and environment only supplies values.

## The words you need

| Word | Meaning | In this repo |
|---|---|---|
| **Chart** | A folder with `Chart.yaml`, `values.yaml` and `templates/`. A package of templated Kubernetes YAML. | `charts/backend-api/` |
| **Values** | The settings fed into the templates. Defaults live in the chart's `values.yaml`; you override them with `-f file.yaml` or `--set key=value`. | `charts/backend-api/values.yaml`, `environments/dev.yaml` |
| **Release** | One installed copy of a chart in a namespace, with a name. The same chart can be installed many times under different names. | `platform` in `platform-dev` |
| **Revision** | Every install, upgrade or rollback adds a numbered revision to the release, so you can go back. | `helm history platform -n platform-dev` |
| **Application chart** | A chart that produces Kubernetes objects and can be installed. | `backend-api`, `node-api`, `platform` |
| **Library chart** | A chart that only provides reusable template definitions. It cannot be installed on its own. | `platform-lib` |
| **Dependency / subchart** | A chart listed under `dependencies:` in another chart's `Chart.yaml`. It is rendered as part of the parent. | `platform` depends on `backend-api` and `node-api` |
| **Umbrella chart** | A parent chart whose main job is to bundle subcharts and deploy them together. | `charts/platform/` |

## Anatomy of a chart

```
charts/backend-api/
  Chart.yaml           name, version, appVersion, dependencies
  values.yaml          default values
  values.schema.json   rules the values must meet (optional, used here everywhere)
  templates/           files that render into Kubernetes objects
    deployment.yaml
    tests/test-http.yaml   a test Pod run by `helm test`
  charts/              dependencies, filled in by `helm dependency build` (not in git)
```

`Chart.yaml` has two versions that people often confuse:

- `version`: the version of the **chart** (its templates and defaults). Bump it whenever the chart changes. It must follow semantic versioning: `0.1.0`, `0.2.0`, `1.0.0`.
- `appVersion`: the version of the **application** the chart deploys by default. Informational; this repo uses the image tag for the version label.

## What happens when you run `helm install`

```
1. Load the chart and its dependencies
2. Merge values: chart defaults  <  parent chart values  <  -f files (in order)  <  --set
3. Validate the merged values against every values.schema.json in the tree
4. Render every template in templates/ (files starting with _ are definitions only, never rendered)
5. Send the objects to the API server in a safe order (ServiceAccount and ConfigMap before Deployment)
6. Record the release revision as a Secret in the namespace
```

Step 3 happens before step 4, which matters for the guardrails in chapter 6: a value that breaks the schema stops the release before any template runs.

## Try it

```bash
helm show chart charts/backend-api          # Chart.yaml
helm show values charts/backend-api         # default values
make deps                                   # fetch the library into each service chart
helm template demo charts/backend-api       # render without a cluster
helm template demo charts/backend-api --set replicaCount=3 | grep 'replicas:'
helm template demo charts/backend-api -f environments/dev.yaml --show-only templates/configmap.yaml
```

The last command fails with a schema error. That is expected: `environments/dev.yaml` is written for the **umbrella** chart (its keys are `backend-api:` and `node-api:`), not for a single service. Chapter 5 explains why.

## Check yourself

1. What is the difference between a chart, a release and a revision?
2. Which wins: a value in `values.yaml`, in a `-f` file, or in `--set`?
3. Why can `platform-lib` not be installed?

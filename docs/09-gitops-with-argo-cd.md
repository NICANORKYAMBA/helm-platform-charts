# 9. GitOps with Argo CD

## The idea

With GitOps, git (plus the registry) is the only record of what should be running. Nobody runs `helm upgrade` against production. A controller in the cluster, Argo CD, compares what git says with what is live and makes the cluster match:

- **sync**: apply what git says
- **self-heal**: undo changes made directly on the cluster
- **prune**: delete objects that are no longer in git

Every change is a commit: reviewed, traceable and reversible with `git revert`.

## How Argo CD uses Helm

Argo CD does not run `helm install`. It runs `helm template` with your values, then applies the output itself and tracks every object. So:

- there are **no Helm release Secrets** in an Argo CD-managed namespace (`kubectl get secrets -n platform-dev -l owner=helm` finds none) and `helm list` shows nothing there
- `helm rollback` does not apply; you roll back by changing git (or the pinned chart version)
- Helm **test hooks are not run** by Argo CD; run your checks in the pipeline, or as Argo CD `PostSync` hooks

## The manifests in `gitops/`

### `project.yaml`: the AppProject

```yaml
spec:
  sourceRepos:
    - https://github.com/NICANORKYAMBA/helm-platform-charts.git   # values
    - ghcr.io/nicanorkyamba/charts                               # published charts
  destinations:
    - server: https://kubernetes.default.svc
      namespace: platform-*
  clusterResourceWhitelist: []
  namespaceResourceWhitelist: [ConfigMap, Service, ServiceAccount, Deployment, HPA, PDB, NetworkPolicy, Ingress,
                               ExternalSecret, ServiceMonitor, PrometheusRule]
```

A project is the security boundary. Applications in `platform` can only come from these two sources, only deploy into `platform-*` namespaces, can create no cluster-wide objects (no ClusterRoles, no CRDs) and only the listed kinds. A mistake or a malicious commit cannot, for example, create a ClusterRoleBinding.

The last three were added later. An application may ask for secrets (`ExternalSecret`, chapter 15) but not choose where they come from. It may be scraped and declare its SLOs (`ServiceMonitor`, `PrometheusRule`, chapter 17), but the Prometheus that reads them belongs to the platform. Without those entries, Argo CD would refuse to sync a chart with monitoring turned on: the AppProject is checked before anything is applied.

### `repository.yaml`: the chart registry

Registers `ghcr.io/nicanorkyamba/charts` as a Helm OCI repository. It is public, so there are no credentials. For a private registry like Harbor, add a username and password (a robot account) from your secrets store.

### `applicationset.yaml`: one Application per environment

```yaml
generators:
  - list:
      elements:
        - env: dev
          chartVersion: 0.1.3
          autoSync: true
template:
  spec:
    sources:
      - repoURL: ghcr.io/nicanorkyamba/charts
        chart: platform
        targetRevision: "{{ .chartVersion }}"
        helm:
          valueFiles:
            - "$values/environments/{{ .env }}.yaml"
      - repoURL: https://github.com/NICANORKYAMBA/helm-platform-charts.git
        targetRevision: main
        ref: values
```

- The **list generator** produces one Application per element: `platform-dev` now; `platform-prod` when the commented element is enabled.
- **Two sources** (multi-source): the chart is a **pinned published version** from the registry; the values come from git (`ref: values` makes `$values` point at the repository root).
- **Promotion** is a one-line change: set `chartVersion: 0.2.0` for dev, check it, then for prod.
- `templatePatch` turns on `automated` sync with `prune` and `selfHeal` only where `autoSync: true`. Production stays manual, so a person presses Sync inside an agreed change window. Argo CD also supports **sync windows** on the AppProject, to forbid syncs at busy hours.

### Why the chart comes from the registry, not the git folder

The first version pointed Argo CD at `charts/platform` in git. It failed:

```
template: no template "platform-lib.test" associated with template "gotpl"
```

Argo CD built the umbrella's dependencies, but that build is not recursive (chapter 5): the service charts were packaged without the library inside them. The published package already contains the full tree, and it is a fixed, tested version. Deploying packages is the more reliable design anyway: what was tested in CI is exactly what runs.

## Run it

```bash
helm repo add argo https://argoproj.github.io/argo-helm
helm upgrade --install argocd argo/argo-cd -n argocd --create-namespace \
  --set dex.enabled=false --set notifications.enabled=false --wait
kubectl apply -f gitops/namespaces.yaml       # platform-owned: Pod Security and image policy labels (chapter 14)
kubectl apply -f gitops/secret-stores.yaml    # platform-owned: how platform-dev reaches Vault (chapter 15; needs ESO and Vault)
kubectl apply -f gitops/team-access.yaml     # platform-owned: what developers may do by hand in platform-dev (chapter 15, section 8)
kubectl apply -f gitops/ci.yaml              # platform-owned: the pipeline ServiceAccount in platform-ci (chapter 16)
kubectl apply -f gitops/repository.yaml -f gitops/project.yaml -f gitops/applicationset.yaml

kubectl get applications -n argocd
kubectl get application platform-dev -n argocd \
  -o jsonpath='{.status.sync.status}/{.status.health.status} {.status.sync.revisions}{"\n"}'
# Synced/Healthy ["0.1.3","<git commit>"]
```

The revisions show exactly what is deployed: chart `0.1.3` and the git commit of the values.

The web UI:

```bash
kubectl port-forward svc/argocd-server -n argocd 8080:443
kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo
# open https://localhost:8080, user admin
```

## A promotion, step by step: dev from 0.1.0 to the signed 0.1.3

Dev ran chart `0.1.0` with unsigned images built inside minikube. Moving it to the signed release changed two things:

| What | Where it lives | How it reaches the cluster |
|---|---|---|
| `chartVersion: 0.1.3` | `gitops/applicationset.yaml` | `kubectl apply` by a person (the ApplicationSet isn't managed by Argo CD) |
| `global.imageRegistry: ghcr.io/nicanorkyamba/helm-platform-charts` | `environments/dev.yaml` | Argo CD, from `main`, on its next sync |

**The order matters.** Chart `0.1.0` defaults to image tag `1.0.0`, which was never published to GHCR. If the values change had merged first, Argo CD would have rendered chart `0.1.0` with the GHCR registry, tried to pull an image that doesn't exist, and broken dev. The safe order:

1. Apply the ApplicationSet with `0.1.3` while the values still say "local images". Dev rolls to chart `0.1.3` with the local `1.0.1` images, which exist on both nodes.
2. Merge the values change. Dev rolls to the signed GHCR images.

Both steps were checked with `kubectl get application platform-dev -n argocd` (Synced and Healthy) and the pods' `imageID`.

**The weakness this shows:** one change was split across two delivery paths. The usual fix is *app of apps*: a small Argo CD Application that manages `gitops/` itself, so a single reviewed merge changes the chart version and the values together, and nobody runs `kubectl apply` by hand.

**Testing still uses local builds.** CI's kind job and `make install` build the images themselves and pass `--set global.imageRegistry=`. Without that override, CI would quietly test the already-released images instead of the change in the pull request.

## See self-heal and sync for yourself

These were run while building the repository:

```bash
# Self-heal: a manual change is undone
kubectl scale deploy platform-backend-api -n platform-dev --replicas=5
kubectl get deploy platform-backend-api -n platform-dev     # back to 2 within seconds

# A deleted object comes back
kubectl delete configmap platform-backend-api -n platform-dev
kubectl get configmap platform-backend-api -n platform-dev

# A git change reaches the cluster: node-api in dev went from 2 to 3 replicas
# by editing environments/dev.yaml and pushing, with no kubectl or helm command
```

## Connecting the rest of a delivery pipeline

```
developer push -> CI: build image, scan (Trivy), push image with a commit-SHA tag
               -> image tag written to git (Argo CD Image Updater, or CI commits it)
               -> Argo CD syncs the new values
chart change   -> CI: chart tests, kind install, publish new chart version on a v* tag
               -> chartVersion bumped per environment in the ApplicationSet
```

## Check yourself

1. Why does `helm list -n platform-dev` show nothing?
2. How do you roll back an Argo CD-managed environment?
3. What stops an Application in the `platform` project from creating a ClusterRole?
4. Why is production `autoSync: false`?

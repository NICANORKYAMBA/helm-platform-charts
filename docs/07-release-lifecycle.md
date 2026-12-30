# 7. Release lifecycle: install, test, upgrade, roll back

This chapter installs the platform with the Helm CLI into `platform-sandbox`. (`platform-dev` is managed by Argo CD in chapter 9; two tools managing one namespace would fight.)

## Install

```bash
make images                       # once: build the app images inside minikube
make install                      # helm upgrade --install ... -n platform-sandbox --wait
```

`helm upgrade --install` installs when the release does not exist and upgrades when it does, so the same command works every time. It is the form to use in pipelines.

`--wait` makes Helm wait until Deployments are ready (pods passing readiness probes) before reporting success. Without it, Helm reports success as soon as the API server accepts the objects, even if every pod then crashes.

## Verify

DTB-style "verify every change with evidence" looks like this:

```bash
make verify                       # rollout status + helm test --logs
kubectl get pods -n platform-sandbox -o wide       # replicas on different nodes
kubectl exec -n platform-sandbox deploy/platform-backend-api -- id              # uid=10001
kubectl exec -n platform-sandbox deploy/platform-backend-api -- touch /x        # Read-only file system
```

| Check | What it proves |
|---|---|
| `kubectl rollout status` | the new ReplicaSet is fully rolled out and its pods are ready |
| `helm test` | the service answers over HTTP through its Service, from inside the cluster |
| `id`, `touch /x` | the security context really applies to the running process |

## Upgrade

```bash
helm upgrade platform charts/platform -n platform-sandbox -f environments/dev.yaml \
  --set backend-api.config.APP_ENV=staging --wait
kubectl exec -n platform-sandbox deploy/platform-backend-api -- printenv APP_ENV     # staging
make history
```

The config change altered the `checksum/config` annotation, so the pods rolled. Helm compares the previous release, the new chart output and the live objects (a three-way merge), so changes made by hand to fields the chart does not set are kept.

Useful upgrade flags:

| Flag | Effect |
|---|---|
| `--wait --timeout 5m` | wait for readiness, fail after 5 minutes |
| `--atomic` (Helm 3) / `--rollback-on-failure` (Helm 4) | roll back automatically if the upgrade fails |
| `--reuse-values` | start from the last release's values (convenient, but can hide drift; prefer passing the files every time) |
| `--dry-run=server` | render and validate against the API server without changing anything |

## Roll back

```bash
helm rollback platform 1 -n platform-sandbox --wait
kubectl exec -n platform-sandbox deploy/platform-backend-api -- printenv APP_ENV     # development
make history
```

A rollback does not delete history: it creates a **new** revision whose content is a copy of revision 1. History reads install, upgrade, rollback.

## A bad release never starts

```bash
helm upgrade platform charts/platform -n platform-sandbox -f environments/dev.yaml \
  --set backend-api.image.tag=latest
make history                      # no new revision
```

## Where the release is stored

```bash
kubectl get secrets -n platform-sandbox -l owner=helm
```

Each revision is a Secret holding the chart, values and rendered manifest. That is why secrets must never be in values: anyone who can read Secrets in the namespace can read the release.

## Clean up

```bash
make uninstall
kubectl delete ns platform-sandbox
```

## Check yourself

1. What does `--wait` change, and why should a pipeline always use it?
2. After a rollback, what is the revision number, and what does it contain?
3. Why prefer passing `-f environments/dev.yaml` on every upgrade over `--reuse-values`?

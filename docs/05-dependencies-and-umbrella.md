# 5. Dependencies, subcharts and the umbrella chart

## Declaring dependencies

```yaml
# charts/platform/Chart.yaml
dependencies:
  - name: backend-api
    version: 0.1.0
    repository: file://../backend-api
    condition: backend-api.enabled
  - name: node-api
    version: 0.1.0
    repository: file://../node-api
    condition: node-api.enabled
```

| Field | Meaning |
|---|---|
| `name` | the dependency's chart name, and the key its values live under in the parent |
| `version` | the version or range accepted (`0.1.0`, `~0.1.0`, `^1.2.0`, `>=1.0.0 <2.0.0`) |
| `repository` | where to get it: `file://` (a folder), `https://` (a classic chart repository) or `oci://` (a registry) |
| `condition` | a values path; when it is false, the subchart is not rendered at all |
| `alias` (not used here) | install the same chart twice under different names |
| `tags` (not used here) | switch groups of subcharts on or off together |

Real dependencies from the wider ecosystem look the same:

```yaml
  - name: redis
    version: 20.x.x
    repository: oci://registry-1.docker.io/bitnamicharts
    condition: redis.enabled
```

## `helm dependency update` and `helm dependency build`

| Command | What it does |
|---|---|
| `helm dependency update charts/platform` | resolves the versions in `Chart.yaml`, downloads them into `charts/platform/charts/` as `.tgz` files and writes `Chart.lock` with the exact versions |
| `helm dependency build charts/platform` | downloads exactly what `Chart.lock` says (or resolves, if there is no lock) |
| `helm dependency list charts/platform` | shows each dependency and whether it is present |

Two things to know:

1. **Dependencies are packaged copies.** `charts/platform/charts/backend-api-0.1.0.tgz` is a snapshot of `charts/backend-api` at the time you ran the command. Edit `backend-api` and the umbrella still uses the old copy until you build again. `make deps` rebuilds all three in the right order.
2. **The build is not recursive.** Building the umbrella packages `backend-api`, but `backend-api`'s own dependency (the library) is only included if `charts/backend-api/charts/` was built first. That is why `make deps` builds the service charts before the umbrella, and why Argo CD deploys the published package instead of the git folder (chapter 9).

In this repository the `charts/*/charts/` folders and `Chart.lock` files are generated, so they are in `.gitignore`. For charts that pull from remote repositories you would commit `Chart.lock`, so every build gets the same versions.

## How values reach a subchart

A subchart only sees values under its own name. In the umbrella:

```yaml
# environments/prod.yaml (used with charts/platform)
backend-api:
  autoscaling:
    enabled: true
```

Inside the `backend-api` subchart, that arrives as `.Values.autoscaling.enabled`. The `backend-api:` prefix is removed. The subchart's own `values.yaml` supplies everything not overridden. The parent cannot see into the subchart's values, and one subchart cannot see another's.

That is why chapter 1's `helm template charts/backend-api -f environments/dev.yaml` fails: given directly to the service chart, `backend-api:` is just an unknown key.

## `global`: values every chart can see

`global` is the one exception to scoping: it is visible in the parent and in every subchart, at `.Values.global`.

```yaml
# charts/platform/values.yaml
global:
  partOf: platform
  environment: ""
  imageRegistry: ""
```

The library reads `global.environment` for the `environment` label, `global.partOf` for `app.kubernetes.io/part-of`, and `global.imageRegistry` for every image. Set the registry once for prod and every service pulls from it.

Use `global` sparingly, for settings that are truly the same for everything. Anything service-specific belongs under the service's key.

## Conditions in practice

```bash
make deps
helm template t charts/platform --set node-api.enabled=false | grep -c '^kind:'    # backend-api only
helm template t charts/platform | grep -c '^kind:'                                  # both
```

A disabled subchart is not rendered at all: no Deployment, no Service, no test Pod.

## Why an umbrella chart

- **One release, one revision history** for the whole platform: upgrade or roll back everything together.
- **One place for environment differences:** `environments/dev.yaml` and `prod.yaml` hold every override, for every service.
- **Version pinning:** the umbrella's `Chart.yaml` records which version of each service chart makes up a platform release.

The trade-off: services in one umbrella are released together. Teams that ship independently often give each service its own release (in Argo CD, its own Application) and use the umbrella only for shared pieces. This repository's ApplicationSet could just as well create one Application per service.

## Try it

```bash
make deps
helm dependency list charts/platform
tar tzf charts/platform/charts/backend-api-0.1.0.tgz | head        # the packaged copy
helm template t charts/platform -f environments/prod.yaml | grep 'image: "registry'
helm template t charts/platform --set global.environment=staging | grep -m1 'environment:'
```

## Check yourself

1. You change a default in `charts/backend-api/values.yaml` and render the umbrella, but nothing changes. Why?
2. How would you give `node-api` a different image registry from everything else?
3. When would you use `alias`?

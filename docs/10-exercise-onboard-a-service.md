# 10. Exercise: onboard a new service

Add a third service, `web`, a static front end served by the unprivileged NGINX image `nginxinc/nginx-unprivileged:1.27-alpine`, listening on port 8080. Do it without writing any new template logic.

Try it yourself first. A tested solution is in [`solutions/web/`](solutions/web/); compare at the end.

## Step 1: create the chart

```bash
mkdir -p charts/web/templates/tests
cp charts/node-api/Chart.yaml charts/node-api/values.yaml charts/web/
cp charts/node-api/templates/*.yaml charts/web/templates/
cp charts/node-api/templates/tests/test-http.yaml charts/web/templates/tests/
cp schema/service-values.schema.json charts/web/values.schema.json
```

## Step 2: edit `Chart.yaml`

Change `name` to `web`, `description` to describe it, and `appVersion` to `"1.27"`. Keep the `platform-lib` dependency.

## Step 3: edit `values.yaml`

What to change, and the questions to answer as you do:

| Key | New value | Think about |
|---|---|---|
| `image.repository` | `nginxinc/nginx-unprivileged` | |
| `image.tag` | `"1.27-alpine"` | why not `latest`? |
| `containerPort` | `8080` | why does this image not use port 80? |
| `config` | `{}` | NGINX needs no settings here |
| `probes.*.path` | `/` | the image has no `/health` endpoint |
| `tests.path`, `tests.expect` | `/`, `"nginx"` | the default page contains the word nginx |

Keep the security settings as they are. The image is built to run as any non-root user and to write only to `/tmp`, so it works with `runAsUser: 10001` and a read-only root filesystem.

## Step 4: render and test

```bash
helm dependency build charts/web
helm lint charts/web
helm template t charts/web | less
./tests/run-tests.sh              # still 34 passing; add tests for web if you like
```

## Step 5: install and verify

```bash
helm upgrade --install web charts/web -n platform-exercise --create-namespace --wait
helm test web -n platform-exercise
kubectl exec -n platform-exercise deploy/web -- id
```

## Step 6: add it to the platform

In `charts/platform/Chart.yaml`:

```yaml
  - name: web
    version: 0.1.0
    repository: file://../web
    condition: web.enabled
```

In `charts/platform/values.yaml`, add `web: { enabled: true }`. In `charts/platform/values.schema.json`, allow the new key (`"web": { "type": "object" }`); the umbrella schema rejects unknown keys too. In the `Makefile`'s `deps` target and in both loops of `scripts/publish-charts.sh`, add `web` before `platform`.

```bash
make deps
helm template t charts/platform | grep -c '^kind:'     # more objects than before
```

## Step 7: ship it the GitOps way

1. Bump `charts/platform` to `0.2.0` (a new subchart is a new feature).
2. Commit, push, tag `v0.2.0`; CI publishes the charts.
3. In `gitops/applicationset.yaml`, set dev's `chartVersion: 0.2.0`, commit and push.
4. Watch Argo CD roll it out: `kubectl get pods -n platform-dev -w`.

## Check your work

```bash
diff -r charts/web docs/solutions/web --exclude=charts --exclude=Chart.lock
```

Expect only two differences, both in `Chart.yaml`: your `description` wording, and the dependency path (the solution lives two folders deeper, so it uses `file://../../../charts/platform-lib`).

## Clean up

```bash
helm uninstall web -n platform-exercise && kubectl delete ns platform-exercise
```

If you do not want to keep `web`, remove `charts/web` and undo step 6 with `git checkout`.

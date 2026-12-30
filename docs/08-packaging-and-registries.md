# 8. Packaging and OCI registries

## From folder to package

`helm package charts/platform` produces `platform-0.1.0.tgz`: the chart folder, its built dependencies (nested, all the way down) and nothing else. That file is what gets versioned, published and deployed.

```bash
make deps
helm package charts/platform -d /tmp/pkg
tar tzf /tmp/pkg/platform-0.1.0.tgz | grep Chart.yaml
# platform/Chart.yaml
# platform/charts/backend-api/Chart.yaml
# platform/charts/backend-api/charts/platform-lib/Chart.yaml
# platform/charts/node-api/Chart.yaml
# platform/charts/node-api/charts/platform-lib/Chart.yaml
```

Because the package carries its whole tree, a deployment from a package does not depend on how anyone's local `charts/` folders look. That is why Argo CD deploys the package (chapter 9).

## Versioning

- A published version is **immutable**. Never push different content as the same version; bump instead.
- Follow semantic versioning for the chart `version`: patch (`0.1.1`) for fixes, minor (`0.2.0`) for new features that keep values compatible, major (`1.0.0`) for changes that need values to change.
- When the library changes, bump it, then bump every chart that depends on it, so each release records exactly which library it was built with.

## OCI registries

Helm 3.8 and later store charts in **OCI registries**, the same registries that store container images. A chart is pushed and pulled like an image:

```bash
helm push platform-0.1.0.tgz oci://ghcr.io/nicanorkyamba/charts
helm pull oci://ghcr.io/nicanorkyamba/charts/platform --version 0.1.0
helm show values oci://ghcr.io/nicanorkyamba/charts/backend-api --version 0.1.0
helm install platform oci://ghcr.io/nicanorkyamba/charts/platform --version 0.1.0 -n platform-sandbox --create-namespace -f environments/dev.yaml
```

Any OCI registry works: GitHub Container Registry, Amazon ECR, Azure Container Registry, Google Artifact Registry, Docker Hub and **Harbor**.

## `scripts/publish-charts.sh`

```bash
scripts/publish-charts.sh oci://ghcr.io/<owner>/charts
scripts/publish-charts.sh oci://localhost:5001/charts --plain-http     # local test registry
```

It packages in dependency order (library, services, umbrella) and pushes each one. One bug fixed while writing it is worth remembering: finding the package with the glob `platform-*.tgz` also matched `platform-lib-0.1.0.tgz`, so two files were pushed at once and the push failed. The script now uses the exact path that `helm package` prints.

Two more rules it enforces:

- **Versions already in the registry are skipped, never re-pushed.** `helm package` embeds timestamps, so re-pushing an unchanged `platform-lib 0.1.0` would give the same version a new digest, and every pin or signature that referred to the old digest would break. The script checks with `helm show chart` first.
- **All dependencies are built before anything is skipped,** leaves first, because `helm dependency build` is not recursive: a skipped service must still be complete inside the umbrella.

Each chart it pushes is written to `dist/pushed.txt` as `<ref>@<digest>`, which CI signs ([chapter 13](13-supply-chain-security.md)).

Try it against a throwaway registry:

```bash
make publish-local                # starts registry:2 on port 5001, pushes all four charts, removes it
```

## Publishing from CI

Nothing reaches `main` directly, and nothing is published by hand. A release goes through these steps:

```bash
git switch -c release/0.2.0                 # 1. a branch for the change
# bump every chart that changed, and every chart that contains it (here: the services and platform)
helm dependency update charts/platform      #    keeps Chart.lock in step with the new versions
bash tests/run-tests.sh                     #    41 checks, locally first
git commit -am "Charts 0.2.0: ..." && git push -u origin release/0.2.0
gh pr create --base main                    # 2. a pull request: CI runs test, image scan and kind deploy
gh pr merge --merge --delete-branch         # 3. merge only when CI is green; the branch is deleted
git switch main && git pull
git tag -a v0.2.0 -m "v0.2.0: ..."          # 4. tag the merge commit on main
git push origin v0.2.0                      #    this starts the publish jobs
```

On a `v*` tag, after the test, scan and deploy jobs pass:

| Job | What it does |
|---|---|
| `publish-images` | builds each app, scans it again with today's vulnerability data, pushes it, signs the digest keylessly, and attaches a CycloneDX SBOM and SLSA provenance. The push retries up to 3 times |
| `publish-charts` | packages and pushes every chart version that isn't in the registry yet, then signs and verifies each one |
| `verify` | checks everything again the way a consumer would: signatures, SBOM, provenance, charts |

It logs in to `ghcr.io` with the workflow's own short-lived `GITHUB_TOKEN` (`packages: write`), so no registry password is stored anywhere. Chapter 13 explains the signing and verification.

Rules that come from real failures (chapter 13, section 6):

- **A tag is never moved or reused.** If a release run fails, fix the cause in a new PR and release the next version. `v0.1.1` and `v0.1.2` are failed attempts, and they stay where they are; `v0.1.3` is the first fully signed release.
- **A failed job can be re-run on the same tag.** Every step is safe to repeat: a version that's already published and signed by this workflow is verified and skipped.
- **The pipeline fails closed.** An existing image without this workflow's signature stops the release, so a person decides what it is.

## How this maps to Harbor## How this maps to Harbor

Harbor is an open-source registry many companies run themselves. Everything above works the same against it (`helm push ... oci://harbor.example.com/platform`). What Harbor adds, and how a platform team typically uses it:

| Harbor feature | Use |
|---|---|
| projects with role-based access | one project per team or per stage, developers can pull, only CI can push |
| robot accounts | the credential CI uses to push, scoped to one project, instead of a person's account |
| vulnerability scanning (Trivy) | scan images on push, block pulls of images with critical vulnerabilities |
| tag immutability rules | refuse overwriting a pushed version |
| retention policies | delete old development tags automatically |
| replication | copy approved artifacts between registries, for example to a DR site |
| signatures (Cosign or Notation) | only deploy artifacts signed by CI |

This repository does not run Harbor; GHCR plays its part. The commands and the chart side are identical.

## Check yourself

1. Why must a published chart version never be overwritten?
2. The library chart gets a security fix. Which charts need new versions?
3. What does CI use to authenticate to GHCR, and why is that better than a stored password?
4. A release run fails after pushing one image. Why do you release the next version instead of moving the tag?

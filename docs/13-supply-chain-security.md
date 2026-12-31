# 13. Supply chain security: scan, SBOM, sign, attest, verify

Chapters 1 to 12 make sure the **charts** are correct. This chapter makes sure the **things they deploy** are trustworthy: that an image has no known fixable vulnerabilities, that you know exactly what is inside it, and that the image running in the cluster is the one this repository's pipeline built, not something pushed under the same tag by someone else.

## Why it matters

Attackers increasingly go after the build and delivery path instead of the application:

| Incident | What was attacked | The control that helps |
|---|---|---|
| SolarWinds (2020) | the build system injected a backdoor into signed releases | provenance: a record of which source and build produced an artifact |
| Codecov (2021) | a modified script in CI stole secrets | pinned, verified tools; least-privilege tokens |
| xz-utils (2024) | a backdoor in a widely used dependency | SBOMs: find out in minutes whether you ship it |
| tj-actions/changed-files (2025) | a GitHub Action's tags were moved to malicious code | pin actions to full commit SHAs |

The industry frameworks are **SLSA** (Supply-chain Levels for Software Artifacts, from the OpenSSF) and **Sigstore** (free signing infrastructure, used by Kubernetes, npm, PyPI and many others). Everything here is vendor-neutral: Snyk, Prisma, Aqua, Notary and AWS Signer do the same jobs.

## What this repository does

```
pull request / push to main                      version tag (v*)
──────────────────────────                       ───────────────────────────────────────────────
test:   chart tests, kubeconform,                publish-images (per app, only if the tag is new):
        Trivy misconfiguration scan                build → scan again → push → sign by digest
images: build + Trivy scan                         → SBOM attestation → SLSA provenance attestation
        (fixable HIGH/CRITICAL or a secret       publish-charts: push new chart versions → sign → verify
        fails the build)                         verify: check every signature, SBOM and provenance
deploy: kind install + helm test                         the way a consumer would
```

| Control | Where |
|---|---|
| Vulnerability and secret scanning, with a gate | `images` and `publish-images` jobs |
| Misconfiguration scanning of the rendered charts | `test` job |
| Hardened images: base pinned by digest, OS updates, no package managers at runtime | `apps/*/Dockerfile` |
| SBOM (CycloneDX), attached as a signed attestation | `publish-images` |
| Keyless signatures on images and charts | `publish-images`, `publish-charts` |
| SLSA build provenance | `publish-images` (`actions/attest-build-provenance`) |
| Every action pinned to a commit SHA, scanners pinned by digest | `.github/workflows/charts.yml` |
| Pins kept current by pull requests | `.github/dependabot.yml` |
| Published versions never overwritten | `scripts/publish-charts.sh`, `publish-images` |

## 1. Scanning, and what the first scan found

The first scan of the original images, with Trivy 0.76.2:

| Image | CRITICAL | HIGH | of which fixable |
|---|---|---|---|
| `node-api:1.0.0` | 1 | 39 | 1 critical, 38 high |
| `backend-api:1.0.0` | 0 | 57 | 4 high |

Grouping the fixable findings by package showed where they came from:

* **node-api:** every Node.js finding (`cross-spawn`, `tar`, `brace-expansion`, ...) was inside **npm's own bundled packages**. The app has no dependencies and never runs npm. Three more were in Alpine's `busybox`.
* **backend-api:** `gunicorn 21.2.0` (2 HIGH), plus `wheel` and `jaraco.context`, which belong to **pip and setuptools**, again tools the running app never uses.

The fix was not to chase CVEs one by one but to **remove what doesn't need to be there**:

```dockerfile
# node-api: the app has no dependencies, so npm, npx, yarn and corepack are only attack surface
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/yarn /usr/local/bin/yarnpkg /usr/local/bin/corepack
```

```dockerfile
# backend-api: OS fixes, then remove pip/setuptools/wheel from the runtime image
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && pip uninstall -y pip setuptools wheel ...
```

plus `flask 3.1.3` and `gunicorn 27.0.1`. Result for `1.0.1`:

| Image | CRITICAL | HIGH | fixable |
|---|---|---|---|
| `node-api:1.0.1` | 0 | 0 | 0 |
| `backend-api:1.0.1` | 0 | 53 | **0** |

The 53 remaining HIGH findings in backend-api are Debian packages with **no fix released yet**. That's why the gate is:

```bash
trivy image --scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 <image>
```

**Fail on what you can fix; track what you can't.** A gate that fails on unfixable findings gets switched off within a week. Unfixed findings are handled by a policy instead: review them, check whether the vulnerable code is even reachable, and watch for fixes (the next scan picks them up automatically). If a fixable finding must be accepted for a while, record it in `.trivyignore.yaml` with the reason, an owner and an expiry date (`expired_at`), so the exception is reviewed, not forgotten.

Upgrading gunicorn also showed why every change needs a real test: gunicorn 27 opens a control socket under `/app`, which fails on the read-only root filesystem the charts enforce. The Dockerfile now passes `--no-control-socket`.

**Secrets:** `--scanners secret` finds credentials baked into image layers. A fake GitHub token written to `/app/.env` fails the build as CRITICAL (`GitHub (github-pat)`). Trivy deliberately skips AWS's documented example keys (anything containing `EXAMPLE`), so test with a realistic fake.

**Misconfiguration:** `trivy config` on the rendered dev and prod manifests finds no HIGH or CRITICAL issues. It reports one MEDIUM, KSV-0125 "Restrict container images to trusted registries", which is an admission policy's job. [Chapter 14](14-policy-as-code.md) adds it with Kyverno.

## 2. SBOM: knowing what you ship

A **Software Bill of Materials** lists every package in an artifact, with versions and licences. When the next xz-utils or Log4Shell is announced, the question "do we run it anywhere?" becomes a search instead of a week of rebuilding and rescanning.

```bash
syft scan registry:localhost:5001/node-api:1.0.1 -o cyclonedx-json=node-api.cdx.json   # 106 components
trivy sbom node-api.cdx.json      # scan the SBOM later, without the image
```

Two formats dominate: **CycloneDX** (OWASP, security focus) and **SPDX** (Linux Foundation, licence focus). Tools also catalogue differently: Syft listed 106 components for node-api and Trivy 21, because Syft also records individual files and binaries. Pick one tool and format and use it consistently. CI uses Trivy for the SBOM because its own image signature can be verified (see section 5), and Syft's images are not signed.

An SBOM is only useful if it can be trusted, so CI attaches it to the image as a **signed attestation** (section 4).

## 3. Signing: proving where an artifact came from

A tag such as `node-api:1.0.1` is a movable label. Anyone who can push to the registry can point it at another image. A **digest** (`sha256:...`) identifies exact content, and a **signature** on that digest proves who produced it.

### Keyless signing (what CI does)

```bash
cosign sign --yes ghcr.io/nicanorkyamba/helm-platform-charts/node-api@sha256:...
```

There is no private key to store, rotate or leak:

1. The job gets a short-lived **OIDC token** from GitHub (`id-token: write`). It says "this is workflow `charts.yml` of repo X, running for tag `v0.1.3`".
2. Sigstore's **Fulcio** issues a certificate valid for about 10 minutes, with that identity inside it.
3. Cosign signs the digest, and the signature is recorded in **Rekor**, a public, append-only transparency log. A signature made with a stolen token would show up there.

Verifying checks the identity, not a key:

```bash
cosign verify ghcr.io/nicanorkyamba/helm-platform-charts/node-api:1.0.1 \
  --certificate-identity-regexp '^https://github.com/NICANORKYAMBA/helm-platform-charts/\.github/workflows/charts\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

That reads: *signed by this repository's `charts.yml` workflow, running for a version tag*. A signature from a fork, a branch, a different workflow or a developer's laptop fails.

### Key-pair signing (air-gapped or private registries)

Where Sigstore's public services can't be reached (many banks), use a key pair, ideally held in a KMS or HSM (`--key awskms://...`, `hashivault://...`). Tested locally with a throwaway registry:

```bash
cosign generate-key-pair                                     # cosign.key (encrypted) + cosign.pub
cosign signing-config create --no-default-fulcio --no-default-rekor \
  --no-default-oidc --no-default-tsa --out offline-signing-config.json
cosign sign --key cosign.key --signing-config offline-signing-config.json \
  --allow-insecure-registry -y localhost:5001/node-api@sha256:bda92706...
cosign verify --key cosign.pub --insecure-ignore-tlog --allow-insecure-registry localhost:5001/node-api@sha256:bda92706...
```

Cosign 3 replaced `--tlog-upload=false` with a signing config that lists no transparency log; `--insecure-ignore-tlog` on verify says the same thing explicitly.

### What the tests proved

| Test | Result |
|---|---|
| Original image, right key | verified |
| A backdoored image pushed under the **same tag** | `no signatures found` |
| The original digest after the tag was moved | still verified: the signature follows the content, not the tag |
| A different key | `accepted signatures do not match threshold, Found: 0, Expected 1` |

`cosign tree <image>` shows what is stored next to an image: signatures, attestations and SBOMs, as OCI referrers in the same registry.

## 4. Attestations and SLSA provenance

A signature says *who*. An **attestation** is a signed statement *about* an artifact, in the in-toto format:

* **SBOM attestation:** `cosign attest --type cyclonedx --predicate sbom.cdx.json <image@digest>`. Verified locally: `cosign verify-attestation --type cyclonedx ...` returned predicate type `https://cyclonedx.org/bom` with 106 components.
* **Build provenance:** `actions/attest-build-provenance` records the source repository, commit, workflow, trigger and runner. GitHub documents that this, on GitHub-hosted runners, meets **SLSA Build Level 2** (signed provenance from a hosted build service). Level 3 additionally needs the build isolated from the workflow being built (a reusable workflow).

```bash
gh attestation verify oci://ghcr.io/nicanorkyamba/helm-platform-charts/node-api:1.0.1 --repo NICANORKYAMBA/helm-platform-charts
```

## 5. Securing the pipeline itself

The scanner and the signer are code too:

* **Actions pinned to full commit SHAs** (`actions/checkout@3d3c42e5...  # v7.0.1`). A tag like `@v4` can be moved to malicious code; a SHA cannot. Dependabot proposes updates as pull requests.
* **Fewer actions:** builds, pushes and logins use plain `docker` and `helm` commands. Five third-party actions remain (checkout, setup-helm, kind, cosign-installer, attest-build-provenance), each pinned.
* **Scanners pinned by digest and verified:** CI runs `aquasec/trivy@sha256:8f6bb947...`. Its signature was checked before pinning:

  ```bash
  cosign verify aquasec/trivy:0.76.2 \
    --certificate-identity-regexp '^https://github.com/aquasecurity/trivy/' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

* **Least privilege:** the workflow default is `contents: read`. Only the publish jobs get `packages: write`, `id-token: write` (signing) and `attestations: write`. Pull requests from forks get a read-only token and never publish.
* **Base images pinned by digest** in the Dockerfiles, so a rebuild uses exactly what was scanned.
* **Immutable versions:** `publish-charts.sh` and `publish-images` skip any version already in the registry. `helm package` embeds timestamps, so re-pushing an unchanged chart would give the same version a new digest and break every signature and pin that referred to it. The first release with signing skips `platform-lib 0.1.0`, which was published before signing existed, so the `verify` job reports it as a notice instead of failing.

## 6. What went wrong on the first releases, and the fix

Two release tags failed before a release went through. Both failures are written up here, because the way they were investigated matters as much as the fix.

### 6.1 `v0.1.1`: a half-finished release

1. The `node-api` push was **denied** by GHCR.
2. GitHub then cancelled the other matrix job, `backend-api`, **after its push and before its signing step**. That left an unsigned `backend-api:1.0.1` in the registry.
3. The "skip versions that already exist" rule would have skipped that image on every later run, so it would **never have been signed**.

Push and sign are two separate steps, so there is always a moment when an image is published but not yet signed. The fixes:

| Fix | Why |
|---|---|
| An existing tag is skipped only if `cosign verify` shows **this workflow's** signature. Otherwise the job fails | Fail closed. An unsigned image under your name might come from a half-finished run, a manual push or an attacker, and a person must decide which |
| `fail-fast: false` on the publish matrix | One app's failure no longer cancels the other in the middle of a release |
| Images are named `ghcr.io/<owner>/<repo>/<app>` | The package name says which repository owns it |
| The tag is never moved or reused | A tag that was used for a release attempt stays where it is, so the next attempt gets a new version |

### 6.2 `v0.1.2`: a denial that could not be reproduced

Both apps were denied under the new names. What the log showed:

- the token had `packages: write`, and `docker login` succeeded;
- every layer reached **Pushed**;
- only the final step, writing the manifest (the tag), returned `denied`.

The first theory was that an unrelated package with the same name blocked the push. **That was wrong.** The account's package list showed that both old packages were linked to this repository.

Next, a throwaway workflow on a temporary branch tested each remaining difference, one at a time:

| Test | Result |
|---|---|
| Push a pulled image, a built image with BuildKit attestations, and one without | all pushed |
| Raw manifest `PUT` with `curl` to the exact name that had been denied | `201 Created` |
| The real `apps/*` builds, with and without `--provenance=false --sbom=false`, including tag `1.0.1` | all pushed |
| The same build, run from a tag with the release job's exact permissions (`id-token`, `attestations`) | pushed |

None of the tests reproduced the denial: not the image format, the package name, the tag, the trigger or the permissions. The conclusion is that the denial was **registry-side state at that moment**, not anything in this repository. One likely cause is package records still being created or changed while the release ran. Two lessons:

- Change one variable at a time, and write down the theories that turned out wrong. The first explanation in the `v0.1.2` commit message was one of them.
- The fail-closed rules from 6.1 did their job. Neither failed run left an unsigned image behind.

### 6.3 `v0.1.3`: the same denial, then a clean retry

The `v0.1.3` run published `node-api`, but `backend-api` was denied at the same manifest step. The two pushes were 10 seconds apart and didn't overlap, so this was not a race between the jobs. Over three releases the denial hit a different app each time, which points to an intermittent problem on GHCR's side, not in this repository.

Only the failed job was re-run, against the same tag. The publish job is safe to repeat: `node-api` was already signed by this workflow, so the job verified it and skipped it, and `backend-api` was built, pushed, signed and attested. Every job then passed, including the consumer check.

The fix is a retry in the workflow. `docker push` now tries up to three times, waiting 20 s and then 40 s. A retry is safe because it pushes the same local image to the same digest. It is **not** a way around a real permission problem: a push that fails three times still fails the job.

### 6.4 Cleaning up by hand

The workflow token is not allowed to delete packages. That is deliberate: a compromised pipeline should not be able to erase evidence. Some things therefore have to be removed by hand, in GitHub → Packages → package settings:

- the unsigned `backend-api:1.0.1` and the empty `node-api` under the old names;
- the `diag` package, and the `diag*` tags in the app packages, left by the investigation.

The other half of the answer is policy as code ([chapter 14](14-policy-as-code.md)). The cluster now admits **only** images signed by this workflow, so a stray unsigned image can't be deployed even if it exists.

### 6.5 `v0.4.0`: the same gap, in the chart job

The images of `v0.4.0` published, signed and attested cleanly. The chart job pushed all four charts, signed `platform-lib`, and then GHCR refused the signature upload for `backend-api` (`MANIFEST_BLOB_UNKNOWN: blob unknown to registry`), so the job stopped there. That left `backend-api`, `node-api` and `platform` 0.4.0 in the registry **without a signature**.

Section 6.1's fix had been made for images only. For charts, two things would have hidden the problem:

1. A rerun would have found all four versions already published, skipped them, **signed nothing and passed**.
2. The `verify` job treated an unsigned chart as one "published before signing was added" and printed a notice, not an error.

So a rerun would have ended green with three unsigned charts. The fixes, in the same PR as the next version:

| Fix | Why |
|---|---|
| `publish-charts.sh` skips an existing chart only if it carries this workflow's signature (`SIGNER_IDENTITY`, set in CI). Otherwise the job fails | The images' fail-closed rule (6.1), now for charts too. Tested against GHCR: `platform-lib` 0.4.0 skipped, `backend-api` 0.4.0 refused, exit 1 |
| `cosign sign` retries up to 3 times, 20 s then 40 s apart | Signing the same digest again is safe; GHCR's refusals have been intermittent every time |
| `verify` fails on any unsigned chart | No release names a pre-signing chart version any more, so the notice could only ever hide a real problem |
| Charts released again with a new version, the tag `v0.4.0` left where it is | A published version is never overwritten, and signing the 0.4.0 charts now would vouch for bytes nobody can prove CI built (`helm package` isn't reproducible) |

The unsigned 0.4.0 charts stay in the registry, and `cosign verify` correctly rejects them. The 1.2.0 images were signed by `v0.4.0` and are not rebuilt: the publish job sees this workflow's signature and skips them.

**`v0.4.1` failed too, and showed the deeper problem.** `platform-lib` 0.4.1 was pushed, then GHCR answered `403 denied` to the `backend-api` manifest, the same intermittent refusal as 6.2 and 6.3. The image job has had a push retry since then. The chart push never got one. And because every chart was pushed first and signed in a later step, the refusal left `platform-lib` 0.4.1 **pushed and unsigned**. The new fail-closed rule then correctly refused a re-run, so 0.4.1 was spent as well.

The second fix is about the order of the steps:

| Fix | Why |
|---|---|
| Each chart is **signed right after its own push**, before the next chart is pushed (`SIGN=1` in CI) | A failure part-way leaves only signed charts behind. Re-running the same tag skips them (signed by this workflow) and carries on, so a GHCR refusal no longer costs a version |
| `helm push` and `cosign sign` each retry 3 times, 20 s then 40 s apart | Pushing the same package again gives the same digest; signing again is harmless. Three refusals still fail the job |

Tested before release: a clean publish to a local registry pushed 4 charts; a re-run skipped all 4; an unreachable registry was tried 3 times and failed the run; a stand-in `cosign` that fails twice per call showed each chart signed, after two retries, before the next push.

The charts were released as **0.4.2**. `platform-lib` 0.4.1 is the one unsigned leftover of that attempt, alongside the three from 0.4.0.

## 7. What this does not cover yet

| Gap | Covered by |
|---|---|
| The cluster still runs unsigned images if asked to | **done**: [chapter 14](14-policy-as-code.md), Kyverno `ImageValidatingPolicy` and Pod Security `restricted` |
| Source protection (branch rules, required reviews, signed commits) | repository settings |
| Static analysis of application code, dependency and IaC scanning in pull requests | gap 4: the security-gated pipeline |
| Private registry with built-in scanning (Harbor) | gap 4 |

## Try it

```bash
# scan
trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed node-api:1.0.0   # fails: 1 critical, 38 high
trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed node-api:1.0.1   # clean
# misconfigurations
helm template platform charts/platform -f environments/prod.yaml > /tmp/prod.yaml && trivy config /tmp/prod.yaml
# verify the published release (v0.1.3)
cosign verify ghcr.io/nicanorkyamba/helm-platform-charts/node-api:1.0.1 \
  --certificate-identity-regexp '^https://github.com/NICANORKYAMBA/helm-platform-charts/\.github/workflows/charts\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/nicanorkyamba/helm-platform-charts/node-api:1.0.1 --repo NICANORKYAMBA/helm-platform-charts
```

The hands-on version, with a local registry, your own key pair and a tampered image, is Part 2 of Lab 02 in the CKAD repository.

## Interview questions

**What is software supply chain security?**
Making sure everything between a commit and a running workload can be trusted: dependencies, base images, build tools, the pipeline, the registry and the deployment. You scan what you ship, record what's inside it, sign it, record how it was built, and verify all of that before it runs.

**Your scanner reports 53 HIGH vulnerabilities. Do you block the release?**
Not on that number alone. I gate on fixable HIGH and CRITICAL, because those I can act on today. The unfixed ones I review for reachability and exposure, track, and pick up automatically when fixes ship. A temporary exception goes in an ignore file with an owner and an expiry date. In this project most findings disappeared by removing npm and pip from the runtime images, not by patching.

**Tag or digest?**
A tag is a movable label; a digest is the content. Deploy and sign by digest. I showed it here: a backdoored image pushed under the same tag had no valid signature, while the original digest still verified.

**What does keyless signing mean? Where is the key?**
There is no long-lived key. The CI job proves its identity with a short-lived OIDC token, Fulcio issues a short-lived certificate for that identity, the signature goes into the Rekor transparency log, and verification checks the identity (this repo, this workflow, a version tag) instead of a key. Nothing can leak because nothing is stored.

**SBOM: what is it and when did it help?**
A list of every component in an artifact. The value is response time: when a vulnerability like xz-utils is announced, you search your SBOMs instead of rescanning everything. I attach mine as signed attestations so they can't be swapped.

**What is SLSA, and which level does this reach?**
A framework of levels for build integrity. Signed provenance from a hosted build service is Build Level 2, which GitHub artifact attestations on hosted runners provide. Level 3 needs an isolated, hardened build, for example a reusable workflow the project can't modify.

**How do you secure GitHub Actions?**
Pin third-party actions to commit SHAs and update them through reviewed pull requests, use as few as possible, give the token least privilege per job, use OIDC instead of stored cloud keys, and verify the tools you run.

**Signed images are pushed. What stops someone running an unsigned one?**
Nothing yet: that's admission control. Kyverno `verifyImages` (or Sigstore policy-controller) rejects pods whose images aren't signed by the expected identity. That is the next step for this project.

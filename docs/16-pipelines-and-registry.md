# 16. Pipelines in the cluster: Tekton and Harbor

Chapters 13–15 used GitHub Actions to build, scan and sign, and GHCR to store images. Many companies can't, or won't, do that. Code and images must stay on their own network, builds must run on their own clusters, and the registry must be one they operate. The usual open-source answer is **Tekton** for pipelines and **Harbor** for the registry. This chapter runs both on the lab cluster. It builds `backend-api` from this repository, scans it, and pushes it to Harbor, and every guardrail was tested by trying to get past it.

```text
 PipelineRun (platform-ci)                                  Harbor (ns harbor)
 ┌─────────────────────────── one pod ─────────────────────┐  project "platform" (private)
 │ clone      alpine/git, non-root                         │   - scan on push (Trivy)
 │ build      rootless BuildKit  -> image.tar (not pushed) │   - pull refused if any Critical
 │ scan       Trivy: fixable High/Critical -> stop         │   - every tag immutable
 │ push       crane, robot "tekton-push" -> Harbor ────────┼─► robot: push+pull to platform only,
 └──────────────────────────────────────────────────────────┘          30-day expiry
   Kyverno ci-pod-security: Pod Security "restricted" for every container, one exact exception
```

| Piece | Where | Owner |
|---|---|---|
| Tekton Pipelines v1.20.0 | ns `tekton-pipelines`, [`cluster/tekton/install.sh`](../cluster/tekton/install.sh) | platform |
| Harbor 2.16.0 (chart 1.20.0) | ns `harbor`, [`cluster/harbor/`](../cluster/harbor/) | platform |
| Namespace `platform-ci` and its ServiceAccount | [`gitops/namespaces.yaml`](../gitops/namespaces.yaml), [`gitops/ci.yaml`](../gitops/ci.yaml) | platform |
| Pod policy for CI | [`policies/ci-pod-security.yaml`](../policies/ci-pod-security.yaml) | platform / security |
| Task, Pipeline, PipelineRun | [`tekton/`](../tekton/) | platform; services start runs |

## 1. Installing what you didn't build

Both tools are software you run with high privileges, so the first question is the one from chapter 13: is this the file the project released?

**Tekton** publishes `release.yaml` and signs its images. The release notes give a Rekor entry for checking, but its recipe didn't work: the entry is a `hashedrekord` whose hash isn't `release.yaml`'s. The public key in Tekton's [signing docs](https://github.com/tektoncd/plumbing/blob/main/docs/signing.md) doesn't verify the v1.20.0 images either. The key that does is the one inside that Rekor entry, and the same key signed v1.18.0 and v1.19.0. So [`cluster/tekton/install.sh`](../cluster/tekton/install.sh):

1. downloads `release.yaml` and checks its SHA-256 against the file that was reviewed;
2. checks that every Tekton image in it is pinned by digest **and** signed with that key ([`tekton-release.pub`](../cluster/tekton/tekton-release.pub));
3. applies it only if all 8 pass.

```text
release.yaml v1.20.0: checksum ok
signed: ghcr.io/tektoncd/pipeline/controller-10a3e32792f33651396d02b6855a6e36:v1.20.0
... (8 images)
```

**Harbor** publishes neither image signatures nor a Helm provenance file (`harbor-1.20.0.tgz.prov`: 404). So the chart is pinned by SHA-256 in [`install.sh`](../cluster/harbor/install.sh), and all 9 images by digest in [`values.yaml`](../cluster/harbor/values.yaml). The scan results are below, as a risk acceptance, the same treatment as Vault in chapter 15.

## 2. Harbor

```bash
./cluster/harbor/install.sh      # chart checksum, passwords, helm install
./cluster/harbor/configure.sh    # project, scanning, immutability, robot account
```

**Passwords.** The chart defaults are `Harbor12345` (admin), `not-a-secure-key` (encryption) and `changeit` (database). `install.sh` generates all three once into `~/.harbor-lab/secrets.env` (mode 600, outside every repository). The admin password and the encryption key reach the cluster as Secrets. The database password has no Secret option in the chart, so it is passed in a temporary values file, never as an argument. `configure.sh` sends the admin password to `curl` through a netrc file descriptor, so it never appears in `ps`.

**The project `platform`:**

| Setting | Value | Why |
|---|---|---|
| public | false | pulling needs credentials |
| auto scan | on push | Harbor's own Trivy scans every image as it arrives |
| prevent vulnerable images | severity `critical` | pulls of an image with any Critical finding are refused (`412`), including CVEs published after the build |
| tag immutability | every tag (`**`) | a pushed tag can never point at different content |

**The robot account** `robot$platform+tekton-push` can push and pull to `platform` and nothing else, and it expires after 30 days. Its secret is shown by Harbor exactly once. `configure.sh` writes it straight into the Secret `platform-ci/harbor-push` (type `dockerconfigjson`) without printing it. `ROTATE=1 ./configure.sh` issues a new secret, and the old one stops working at once. Rotation was tested: the next pipeline run pushed with the new secret.

### Finding: two scanners, two policies

The first Harbor setting was "refuse High and Critical". The pipeline's image passed the pipeline's gate, but Harbor then refused to serve it:

```text
HEAD .../platform/backend-api/manifests/14944958cea5: 412 Precondition Failed
Harbor scan: High 53, fixable 0
```

The pipeline gate, like GitHub CI, counts **fixable** findings (`--ignore-unfixed`): there's no point stopping a build for something nobody can fix. Harbor's policy counts **all** of them, and has no "ignore unfixed" option. The 53 were in Debian base packages with no fix released. At "High", Harbor would refuse every image this pipeline builds, so nothing could ever deploy.

Resolved by giving each layer its own job:

- the **pipeline** refuses fixable High and Critical before anything is pushed (you can act on it now);
- **Harbor** refuses any Critical at pull time, fixed or not (an emergency stop, also for CVEs published after the build).

Unfixed Highs are visible in Harbor's scan report. Track them, don't block on them. Write down whichever thresholds you pick. Two tools with different defaults quietly disagreeing is a common way for "secure" pipelines to end up switched off.

## 3. Building images without privileged pods

The hard part of CI on Kubernetes is building images. The classic answers are a mounted Docker socket (root on the node) or a `privileged: true` pod. Both hand the node to anything that runs in the build. The tests below were run before choosing:

| Approach | Result on this cluster |
|---|---|
| kaniko | the original project was archived in June 2025; only forks are maintained |
| rootless BuildKit, seccomp `RuntimeDefault` | fails: it needs `unshare` and `mount` to build its own user namespace |
| rootless BuildKit with user namespaces (`hostUsers: false`) | the pod sandbox fails to start on minikube's nested containers |
| rootless BuildKit, seccomp `Unconfined`, all capabilities dropped | fails: `newuidmap ... operation not permitted` (it's setuid, and needs the default capability set) |
| rootless BuildKit, seccomp `Unconfined`, default capabilities | **works**, as UID 1000, not privileged, no added capabilities |

Pod Security can't express that last row. `baseline` already refuses seccomp `Unconfined` (tested: `must not set securityContext.seccompProfile.type to "Unconfined"`), so `platform-ci` would have to be `privileged`, which allows everything. So the namespace's Pod Security *enforces* nothing, but still *warns* and *audits* at `restricted`, and Kyverno does the precise job.

### The CI pod policy

[`policies/ci-pod-security.yaml`](../policies/ci-pod-security.yaml) applies Pod Security `restricted`, rule by rule, to every container, init container and **ephemeral** container (`kubectl debug`) in namespaces labelled `policy.platform/ci-pod-security=enforced`:

- no host namespaces or `hostPort`, and only safe volume types (no `hostPath`);
- not privileged, and no added capabilities (except `NET_BIND_SERVICE`);
- non-root (`runAsNonRoot`, never UID 0);
- seccomp `RuntimeDefault` or `Localhost`, `allowPrivilegeEscalation: false`, capabilities drop `ALL`.

The last three are lifted for **one exact image string**: `docker.io/moby/buildkit:v0.35.2-rootless@sha256:0d706fe3…`. Everything else still applies to it. [`tests/ci-policy-tests.sh`](../tests/ci-policy-tests.sh) (`make ci-policy-test`) proves the exception is as narrow as intended:

```text
  PASS  a restricted pod is admitted
  PASS  the pinned BuildKit image with seccomp Unconfined is admitted
  PASS  BuildKit privileged is refused
  PASS  BuildKit as root is refused
  PASS  BuildKit with SYS_ADMIN added is refused
  PASS  BuildKit with hostPath is refused
  PASS  BuildKit with hostNetwork is refused
  PASS  another BuildKit tag can't use Unconfined
  PASS  the short image name doesn't match the exception
  PASS  any other image with Unconfined is refused
  PASS  privilege escalation outside BuildKit is refused
  PASS  capabilities not dropped outside BuildKit is refused
  PASS  a BuildKit init container can't smuggle a root sidecar
Passed: 13  Failed: 0
```

`kubectl debug --profile=sysadmin` on a running pod in `platform-ci` is refused too (`privileged containers are not allowed`), and `--profile=restricted` is allowed. That's why `pods/ephemeralcontainers` is in the policy. Kyverno's reports controller needs read access to that subresource, or the policy stays "not ready", so the file also ships a small aggregated ClusterRole.

Two more decisions keep the exception from being borrowed:

- BuildKit runs **inside each pipeline run** (`buildctl-daemonless.sh`), not as a shared daemon. A shared daemon is reachable by anything in the cluster, and one build can poison another's cache.
- Developers can't create PipelineRuns or TaskRuns with inline steps. Anyone who can create pods in `platform-ci` can use the BuildKit image's exception for their own code (the lesson of chapter 15, section 8).

## 4. The pipeline

[`tekton/build-scan-push.yaml`](../tekton/build-scan-push.yaml) is a Task with four steps in one pod, sharing an `emptyDir`:

| Step | Image (pinned by digest) | Runs as | Does |
|---|---|---|---|
| clone | `alpine/git:v2.56.1` | 65532 | fetches one revision (`--depth 1`), records the commit as a result |
| build | `moby/buildkit:v0.35.2-rootless` | 1000 | builds to a **tarball**, with OCI labels for source and revision. Nothing is pushed |
| scan | `aquasec/trivy:0.76.2` | 65532 | the same gate as GitHub CI: fixable High/Critical vulnerabilities, and secrets |
| push | `crane` (`debug` tag, commit `8a72a42`) | 65532 | pushes the tarball as `<repo>:<short commit>`, records `IMAGE_URL` and `IMAGE_DIGEST` |

The pipeline's ServiceAccount (`pipeline`) has no Kubernetes permissions, and its token isn't mounted (`automountServiceAccountToken: false`): building an image needs no API access. Tekton's own init containers already meet `restricted`, because `set-security-context` is `true` in Tekton's feature flags.

```bash
kubectl apply -f gitops/ci.yaml
kubectl -n platform-ci apply -f tekton/build-scan-push.yaml -f tekton/build-image.yaml
kubectl create -f tekton/run-backend-api.yaml          # create, not apply: generateName
kubectl -n platform-ci get pipelinerun
```

### What was tested

| Run | Result |
|---|---|
| `backend-api` at `main` | **Succeeded** in 362 s: clone 2 s, build 276 s, scan 34 s, push 1 s. Pushed `backend-api:14944958cea5@sha256:c0055082…` |
| the same commit again | **Failed** at push: `PRECONDITION: ... 'backend-api:14944958cea5' configured as immutable`. The rebuild had a different digest (builds aren't byte-for-byte reproducible), so immutability is what stops a tag that's in use from changing underneath it |
| [`tests/fixtures/vulnerable-image`](../tests/fixtures/vulnerable-image/Dockerfile) (`python:3.9.0-slim`, from 2020) | **Failed** at scan: `Total: 98 (HIGH: 74, CRITICAL: 24)`, all fixable. The push step was skipped, and no `vulnerable` repository exists in Harbor |

### The bypass: pushing around the pipeline

The robot credentials sit in a Secret in `platform-ci`. Anyone who can read it, or run a pod that mounts it, can push without the pipeline's scan. That was tested by copying the same vulnerable `python:3.9.0-slim` into `platform/bypass:1` with `crane copy`. The push succeeded. Then Harbor scanned it (Critical 26, High 105), and:

- the image **index** (the multi-arch list) was still served;
- the **amd64 image** a node would actually run was refused: `PROJECTPOLICYVIOLATION: current image with ... vulnerabilities cannot be pulled`.

So the pull policy is the backstop for anything the pipeline didn't build. Harbor's audit log (`/api/v2.0/auditlog-exts`) names the robot for every push and pull. The bypass is visible, but it isn't prevented: only signatures can prove an image came *through* the pipeline (section 7).

Removing the bad image needed an admin. Immutability also blocks **deleting** a tag (`412`), so the rule had to be disabled, the repository deleted, and the rule enabled again. Harbor logged each step. That's the right friction: whoever cleans up a bad image leaves a trail.

## 5. Harbor's own images: risk acceptance

Scanned with the same gate as the pipeline (Trivy, fixable High and Critical):

| Image (v2.16.0, by digest) | Fixable Critical | Fixable High |
|---|---|---|
| `harbor-core` | 21 | 78 |
| `harbor-db` | 20 | 94 |
| `harbor-jobservice` | 21 | 78 |
| `harbor-portal` | 20 | 73 |
| `harbor-registryctl` | 21 | 84 |
| `registry-photon` | 20 | 76 |
| `trivy-adapter-photon` | 20 | 91 |
| `valkey-photon` | 20 | 73 |
| `nginx-photon` | 20 | 73 |

Almost all of it is the shared Photon OS 5.0 base layer, not Harbor's own code. In `harbor-core`, 20 of the 21 Criticals are `curl` and `curl-libs` 8.22.0 (fixed in 8.23.0). Most Highs are `curl` again, then `krb5`, `glibc` and `sqlite`, with 5 in the Go standard library. Harbor 2.16.0 (10 Nov 2026) was the newest release when this was written, so there was nothing to upgrade to. Harbor's own pipeline gate (fixable High and Critical) would refuse every one of these images.

The registry that guards the images can't be held to a laxer standard than the images it guards without someone deciding so. The decision for this lab: accepted until the next Harbor patch release, then rescan. In production that is a ticket with an owner and a date, not a sentence in a doc.

## 6. Running it again

| Task | Command |
|---|---|
| CI pod policy tests | `make ci-policy-test` |
| Rotate the robot secret | `ROTATE=1 ./cluster/harbor/configure.sh` |
| List images and their Harbor scan | `kubectl -n harbor port-forward svc/harbor 18080:80`, then `GET /api/v2.0/projects/platform/repositories/<repo>/artifacts?with_scan_overview=true` |
| Who pushed and pulled what | `GET /api/v2.0/auditlog-exts` |
| Upgrade BuildKit | change the digest in **both** `tekton/build-scan-push.yaml` and `policies/ci-pod-security.yaml`, then run `make ci-policy-test` |

## 7. What this doesn't cover yet

| Gap | Next step |
|---|---|
| Images built here aren't signed, so `platform-dev` can't tell a pipeline image from a robot push | **Tekton Chains**: signs each image and records SLSA provenance from the TaskRun, then Kyverno accepts Harbor images only with that signature (the next PR) |
| Nodes can't pull from Harbor (plain HTTP) | TLS on Harbor (cert-manager), and the CA trusted by containerd on every node |
| Nothing starts a run on a git push | Tekton Triggers: an EventListener for GitHub webhooks, with the webhook secret checked |
| The build takes 276 s, mostly re-downloading layers | BuildKit cache in Harbor (`--export-cache type=registry`), and a Trivy DB mirror |
| The pipeline builds but doesn't test | a chart-tests Task in the same Pipeline (`tests/run-tests.sh`) |
| Robot secret in a Kubernetes Secret, rotated by hand | store it in Vault and sync it with External Secrets (chapter 15). Harbor can't federate to a cluster identity, so automate rotation before the 30-day expiry |
| Admin password is a local file | OIDC login for people (Harbor supports it). Then the admin account is for break-glass only |
| A crash of Kyverno fails closed, a scale to 0 fails open (chapter 14) | the same mitigations apply to `ci-pod-security` |

## Interview questions

**How do you build container images in Kubernetes without privileged pods?**
Rootless BuildKit, run as a step in each pipeline pod. On this cluster it needs seccomp `Unconfined` and the default capability set, because it builds its own user namespace. Pod Security can't allow that without allowing everything, so the namespace's Pod Security only warns, and a Kyverno policy enforces `restricted` with an exception for one pinned image digest. Thirteen tests prove the exception can't be stretched.

**Why scan before pushing, if the registry scans anyway?**
So a vulnerable image never reaches the registry, where something might pull it before the registry's scan finishes. The registry scan is the second layer: it also catches CVEs published after the build, and images that didn't come through the pipeline.

**Your pipeline passes an image and Harbor refuses to serve it. What happened?**
That happened here. The pipeline ignored findings with no fix; Harbor counted all 53 unfixed Highs. Decide which layer does what: the pipeline blocks what you can fix, the registry blocks Critical at pull time. Write it down so the two don't drift.

**What does tag immutability protect against?**
A tag changing to different content after it's deployed or approved, by accident or on purpose. Here a rebuild of the same commit produced a new digest and was refused. It also stops deletion, so removing a bad image is a logged admin action.

**Someone with the robot password pushes an image directly. What stops it?**
The pull policy, if the image is vulnerable: Harbor refused to serve it. The audit log, which names the robot. And, once images are signed by Tekton Chains, admission control: an image without the pipeline's signature is refused, whatever its scan says.

**How did you know the Tekton release you installed was genuine?**
Its images are signed. The documented key no longer verifies them, so I took the key from the Rekor entry linked in the release notes, checked that the same key signed the two previous releases, pinned it in the repo, and made the install script verify the release file's checksum and every image's signature before applying anything.

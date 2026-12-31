# 16. Pipelines in the cluster: Tekton and Harbor

Chapters 13–15 used GitHub Actions to build, scan and sign, and GHCR to store images. Many companies can't, or won't, do that. Code and images must stay on their own network, builds must run on their own clusters, and the registry must be one they operate. The usual open-source answer is **Tekton** for pipelines and **Harbor** for the registry. This chapter runs both on the lab cluster. It builds `backend-api` from this repository, scans it, pushes it to Harbor over TLS, and signs it with **Tekton Chains**, and Kyverno admits Harbor images only with that signature. Every guardrail was tested by trying to get past it.

```text
 PipelineRun (platform-ci)                                  Harbor (ns harbor, HTTPS, lab CA)
 ┌─────────────────────────── one pod ─────────────────────┐  project "platform" (private)
 │ clone      alpine/git, non-root                         │   - scan on push (Trivy)
 │ build      rootless BuildKit  -> image.tar (not pushed) │   - pull refused if any Critical
 │ scan       Trivy: fixable High/Critical -> stop         │   - every tag immutable
 │ push       crane, robot "tekton-push" -> Harbor ────────┼─► project "platform-signatures"
 │ wait       until Harbor's own scan has finished         │   - Chains signatures and provenance
 └──────────────────────────────────────────────────────────┘
   Tekton Chains: when the TaskRun succeeds, signs the pushed digest + SLSA provenance
   Kyverno ci-pod-security: Pod Security "restricted" for every container, one exact exception
   Kyverno require-chains-signed-images: platform-dev runs a Harbor image only if Chains signed it
```

| Piece | Where | Owner |
|---|---|---|
| Tekton Pipelines v1.20.0 | ns `tekton-pipelines`, [`cluster/tekton/install.sh`](../cluster/tekton/install.sh) | platform |
| Tekton Chains v0.30.0 | ns `tekton-chains`, [`install.sh chains`](../cluster/tekton/install.sh), [`configure-chains.sh`](../cluster/tekton/configure-chains.sh) | platform / security |
| Harbor 2.16.0 (chart 1.20.0) | ns `harbor`, [`cluster/harbor/`](../cluster/harbor/) | platform |
| Namespace `platform-ci` and its ServiceAccount | [`gitops/namespaces.yaml`](../gitops/namespaces.yaml), [`gitops/ci.yaml`](../gitops/ci.yaml) | platform |
| Pod policy for CI | [`policies/ci-pod-security.yaml`](../policies/ci-pod-security.yaml) | platform / security |
| Admission for Harbor images | [`policies/require-chains-signed-images.yaml`](../policies/require-chains-signed-images.yaml), [`cluster/kyverno/values.yaml`](../cluster/kyverno/values.yaml) | security |
| Task, Pipeline, PipelineRun | [`tekton/`](../tekton/) | platform; services start runs |

## 1. Installing what you didn't build

Both tools are software you run with high privileges, so the first question is the one from chapter 13: is this the file the project released?

**Tekton** publishes `release.yaml` and signs its images. The release notes give a Rekor entry for checking, but its recipe didn't work: the entry is a `hashedrekord` whose hash isn't `release.yaml`'s. The public key in Tekton's [signing docs](https://github.com/tektoncd/plumbing/blob/main/docs/signing.md) doesn't verify the v1.20.0 images either. The key that does is the one inside that Rekor entry, and the same key signed v1.18.0 and v1.19.0. So [`cluster/tekton/install.sh`](../cluster/tekton/install.sh):

1. downloads `release.yaml` and checks its SHA-256 against the file that was reviewed;
2. checks that every Tekton image in it is pinned by digest **and** signed with that key ([`tekton-release.pub`](../cluster/tekton/tekton-release.pub));
3. applies it only if every one passes (8 images for Pipelines; `./install.sh chains` checks Chains v0.30.0 the same way, with the same key).

```text
release.yaml v1.20.0: checksum ok
signed: ghcr.io/tektoncd/pipeline/controller-10a3e32792f33651396d02b6855a6e36:v1.20.0
... (8 images)
```

**Harbor** publishes neither image signatures nor a Helm provenance file (`harbor-1.20.0.tgz.prov`: 404). So the chart is pinned by SHA-256 in [`install.sh`](../cluster/harbor/install.sh), and all 9 images by digest in [`values.yaml`](../cluster/harbor/values.yaml). The scan results are below, as a risk acceptance, the same treatment as Vault in chapter 15.

## 2. Harbor

```bash
./cluster/harbor/install.sh      # chart checksum, passwords, TLS certificate (tls.sh), helm install
./cluster/harbor/trust-nodes.sh  # every node trusts the lab CA (section 6)
./cluster/harbor/configure.sh    # projects, scanning, immutability, robot accounts
```

**Passwords.** The chart defaults are `Harbor12345` (admin), `not-a-secure-key` (encryption) and `changeit` (database). `install.sh` generates all three once into `~/.harbor-lab/secrets.env` (mode 600, outside every repository). The admin password and the encryption key reach the cluster as Secrets. The database password has no Secret option in the chart, so it is passed in a temporary values file, never as an argument. `configure.sh` sends the admin password to `curl` through a netrc file descriptor, so it never appears in `ps`.

**The project `platform`:**

| Setting | Value | Why |
|---|---|---|
| public | false | pulling needs credentials |
| auto scan | on push | Harbor's own Trivy scans every image as it arrives |
| prevent vulnerable images | severity `critical` | pulls of an image with any Critical finding are refused (`412`), including CVEs published after the build |
| tag immutability | every tag (`**`) | a pushed tag can never point at different content |

**Robot accounts.** Each one is a separate identity with only what it needs, and each expires after 30 days. They are system-level robots, because a project robot can't reach a second project, and the signatures live in one (section 7).

| Robot | Can | Secret it's written to |
|---|---|---|
| `robot$tekton-push` | push and pull `platform` and `platform-signatures`; read scan results in `platform` | `platform-ci/harbor-push` |
| `robot$platform-dev-pull` | pull both | `platform-dev/harbor-pull` (the kubelet pulls with it) |
| `robot$kyverno-verify` | pull both | `kyverno/harbor-pull` (Kyverno reads signatures with it) |

A robot's secret is shown by Harbor exactly once. `configure.sh` writes it straight into the Secret (type `dockerconfigjson`) without printing it, and resets each robot's permissions to what the script says on every run. `ROTATE=1 ./configure.sh` issues new secrets, and the old one stops working at once. Rotation was tested: the next pipeline run pushed with the new secret.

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

[`tekton/build-scan-push.yaml`](../tekton/build-scan-push.yaml) is a Task with seven steps in one pod, sharing an `emptyDir` (the two source scans were added in [chapter 21](21-application-security.md)):

| Step | Image (pinned by digest) | Runs as | Does |
|---|---|---|---|
| clone | `alpine/git:v2.56.1` | 65532 | fetches one revision (`--depth 1`), records the commit as a result |
| secret-scan | `zricethezav/gitleaks:v8.30.1` | 65532 | gitleaks on the source tree; a credential stops the build (chapter 21) |
| sast | `semgrep/semgrep:1.189.0` | 65532 | the repository's own Semgrep rules (`appsec/semgrep/`), no network needed (chapter 21) |
| build | `moby/buildkit:v0.35.2-rootless` | 1000 | builds to a **tarball**, with OCI labels for source and revision. Nothing is pushed |
| scan | `aquasec/trivy:0.76.2` | 65532 | the same gate as GitHub CI: fixable High/Critical vulnerabilities, and secrets |
| push | `crane` (`debug` tag, commit `8a72a42`) | 65532 | pushes the tarball over HTTPS as `<repo>:<short commit>`, records `IMAGE_URL` and `IMAGE_DIGEST` |
| wait-for-harbor-scan | `curlimages/curl:8.24.0` (unsigned upstream) | 65532 | polls Harbor until its own scan of that digest is done; fails on Critical (section 7) |

The pipeline's ServiceAccount (`pipeline`) has no Kubernetes permissions, and its token isn't mounted (`automountServiceAccountToken: false`): building an image needs no API access. It lists `harbor-push` under `secrets:`, because that's where Tekton Chains looks for registry credentials (section 7). Tekton would otherwise copy every such secret into every step's home directory (`creds-init`), so `install.sh` turns that off (`disable-creds-init: "true"`), and each step mounts the secret only where it's needed. Tekton's own init containers already meet `restricted`, because `set-security-context` is `true` in Tekton's feature flags.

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

## 6. TLS: letting nodes pull from Harbor

This chapter's first version served Harbor over plain HTTP. The pipeline could push with `--insecure`, but nodes couldn't pull: containerd refuses a plain-HTTP registry unless you configure it to, and turning verification off on every node is the habit to avoid. So Harbor now has a certificate from a **lab CA**:

| Piece | Where |
|---|---|
| Lab CA (EC P-256, 825 days) | key `~/.harbor-lab/ca.key` (mode 600, never in git or the cluster); certificate [`cluster/harbor/lab-ca.crt`](../cluster/harbor/lab-ca.crt) |
| Harbor's certificate (90 days) | Secret `harbor/harbor-tls`, for `harbor.harbor.svc.cluster.local`, `harbor.harbor.svc`, `harbor.harbor` |
| Who trusts the CA | the nodes (`trust-nodes.sh`), the pipeline's push and wait steps, Tekton Chains, Kyverno (ConfigMap `harbor-ca` in each namespace) |

[`tls.sh`](../cluster/harbor/tls.sh) creates the CA once and signs Harbor's certificate; `install.sh` runs it if the Secret is missing. Harbor's values switch `expose.tls` to that Secret, and `externalURL` becomes `https://harbor.harbor.svc.cluster.local`.

**The nodes.** Two things stop a minikube node pulling from a Service name, and [`trust-nodes.sh`](../cluster/harbor/trust-nodes.sh) fixes both on every node:

- the kubelet and containerd use the **node's** resolver, which doesn't know cluster DNS, so `/etc/hosts` maps Harbor's name to its ClusterIP;
- containerd reads per-registry settings from `/etc/containerd/certs.d/<host>/hosts.toml`, so the CA goes there. Nothing turns verification off.

Tested on `minikube-m02`: a pod in `platform-dev` pulled `backend-api@sha256:c0055082…` with the `harbor-pull` secret, and the same pod without the secret failed to pull. **minikube doesn't keep these node files**: after a restart, run `trust-nodes.sh` again. On a real cluster you'd use a DNS name every node resolves, and either a certificate from a CA the nodes already trust, or the CA in the node image.

**Trusting the CA in a Go program without losing the public roots.** Chains and Kyverno also talk to ghcr.io and Rekor, so replacing their CA bundle with the lab CA would break that. Go reads every directory listed in `SSL_CERT_DIR` *in addition to* the system bundle, so each gets `SSL_CERT_DIR=/etc/ssl/certs:/etc/harbor-ca` and the CA mounted from a ConfigMap. Kyverno's chart has a `caCertificates` option, but it *replaces* the bundle, which is why [`cluster/kyverno/values.yaml`](../cluster/kyverno/values.yaml) doesn't use it.

## 7. Signing with Tekton Chains

Section 4 ended with the bypass: anyone with the robot password can push an image that never went through the pipeline. A scan can't tell the two apart. A signature can. **Tekton Chains** watches TaskRuns. When one succeeds and reports `IMAGE_URL` and `IMAGE_DIGEST`, Chains signs that digest and attaches **SLSA provenance**, a signed record of how the image was built (Task, parameters, step images by digest, timing).

[`configure-chains.sh`](../cluster/tekton/configure-chains.sh) sets it up:

| Setting | Value | Why |
|---|---|---|
| signing key | cosign key pair in Secret `tekton-chains/signing-secrets`, created once with a random password | public key committed as [`cluster/tekton/chains.pub`](../cluster/tekton/chains.pub) for Kyverno and for you |
| `artifacts.taskrun.format` | `slsa/v2alpha4` | SLSA v1.0 provenance (`https://slsa.dev/provenance/v1`) |
| `artifacts.oci.storage`, `artifacts.taskrun.storage` | `oci` | signature and provenance stored in the registry, next to nothing else |
| `storage.oci.repository` | `harbor.harbor.svc.cluster.local/platform-signatures/chains` | a separate project (finding 2 below) |
| `transparency.enabled` | `false` | no public transparency log: the registry is private, and this would publish build metadata to the world |

### Verified

```text
$ cosign verify --key chains.pub --insecure-ignore-tlog=true \
    harbor.harbor.svc.cluster.local/platform/backend-api@sha256:11c7ecb5…      # COSIGN_REPOSITORY set
Verification for harbor.harbor.svc.cluster.local/platform/backend-api@sha256:11c7ecb5… --
The following checks were performed on each of these signatures:
  - The signatures were verified against the specified public key

$ cosign verify-attestation --type slsaprovenance1 ...                         # same key, same image
{ "predicateType": "https://slsa.dev/provenance/v1",
  "builder": "https://tekton.dev/chains/v2",
  "subject": "11c7ecb5…" }
```

Both checks run inside the cluster, in a pod with the pinned cosign v3.1.7 image (signed by Sigstore's own release identity). The provenance names the repository URL, the Task (`build-scan-push`), and every step image by digest.

### Findings

Six things went wrong on the way, and each one is a real-world trap:

1. **Chains ignored `imagePullSecrets`.** Signing failed with `UNAUTHORIZED` and an anonymous token. Chains v0.30 reads registry credentials only from the ServiceAccount's `secrets:` list, not `imagePullSecrets` (its docs say otherwise). Fixed in [`gitops/ci.yaml`](../gitops/ci.yaml).
2. **Harbor refused to serve the attestation.** Harbor treats cosign's `.att` artifact as an image. It can't scan it, the scan errors, and the project's vulnerability policy then refuses it, so verification failed although signing had worked. Fixed by storing signatures and attestations in their own project, `platform-signatures`, which has no vulnerability policy because nothing in it runs. (Harbor recognizes `.sig` as a signature accessory, but not `.att`.)
3. **Moving the storage didn't move old signatures.** An image signed *before* the move kept its signature in `platform/backend-api`. Running it again didn't write a new one, so verifying at the new location said "no signatures found". Changing where signatures live means re-signing or rebuilding everything already in use. The admission tests show that image being refused.
4. **Signing raced Harbor's scan.** A fresh build failed to sign: `PROJECTPOLICYVIOLATION: The image's vulnerability scan is in [progress]`. Harbor refuses pulls until its scan-on-push finishes, and Chains signs the moment the TaskRun ends. Fixed with the **wait-for-harbor-scan** step: it polls `GET /api/v2.0/projects/platform/repositories/<repo>/artifacts/<digest>?with_scan_overview=true` until `scan_status` is `Success`, and fails on Critical. The TaskRun now ends only after Harbor has finished (5 s in the last run). Chains signs only images Harbor has already cleared, and the run shows Harbor's verdict too. The robot needed one more permission for this: read access to artifacts in `platform`.
5. **The credentials were copied into every step** (`warning: unsuccessful cred copy`). That's Tekton's `creds-init`, triggered by the ServiceAccount secret from finding 1. Turned off (section 4).
6. **The provenance didn't say which commit was built.** It listed every step image by digest, but `resolvedDependencies` had no source: the commit was only an untyped result, base64-encoded under `byproducts`. A policy can't bind an image to a commit from that. Chains needs **type hints**, results named exactly `CHAINS-GIT_URL` and `CHAINS-GIT_COMMIT`. With those, the provenance records `git+https://github.com/NICANORKYAMBA/helm-platform-charts.git` with digest `sha1:<commit>`. That was verified on a `node-api` build: the digest was the exact branch head that was built.

### What a Chains signature proves, and what it doesn't

A step's results are just strings the step writes. Chains signs **whatever digest a successful TaskRun reports**, in any namespace, as long as that TaskRun's ServiceAccount can write to the signature repository. So the signature means "a TaskRun in this cluster reported this digest". It does not mean "this pipeline built it". Part of the trust boundary is therefore:

- **who can create TaskRuns.** Developers can't, in any namespace (`kubectl auth can-i create taskruns --as-group platform-dev:developers`: `no`). But Tekton adds TaskRun creation to the built-in `edit` and `admin` roles (`tekton-aggregate-edit`), so anyone holding those anywhere can;
- **who holds push credentials** to `platform-signatures` (only `tekton-push`, in `platform-ci`);
- **who can read the signing key** (cluster admins only).

The provenance closes part of that gap, because it records which Task ran with which parameters. That's why checking it at admission matters (next section). A Task name alone isn't enough, though, since anyone can call their Task `build-scan-push`; the check must also pin where it ran.

## 8. Admitting only images Chains signed

Two policies now split every image between them, by an exact string test, so no image is checked by neither:

| Image | Policy | Requires |
|---|---|---|
| starts with `harbor.harbor.svc.cluster.local/platform/` | [`require-chains-signed-images`](../policies/require-chains-signed-images.yaml) | a signature made with the Chains key, read from `platform-signatures/chains` |
| anything else | [`require-signed-images`](../policies/require-signed-images.yaml) (chapter 14) | keyless signature by this repository's release workflow, plus SBOM and provenance |

Both use `matchImageReferences` with CEL expressions (`ref.startsWith(...)` and its negation), not globs: a glob's `*` may or may not match a `/`, and the two rules must be exact complements. Images in Harbor's *other* projects get no exception: they need the release signature, and are refused.

Kyverno reads Harbor with its own pull-only robot (`kyverno/harbor-pull`) and trusts the lab CA (section 6). Install or upgrade it with the values file:

```bash
helm upgrade --install kyverno oci://ghcr.io/kyverno/charts/kyverno --version 3.10.0 \
  -n kyverno --create-namespace -f cluster/kyverno/values.yaml --wait
kubectl apply -f policies/require-signed-images.yaml -f policies/require-chains-signed-images.yaml
```

[`tests/policy-tests.sh`](../tests/policy-tests.sh) (`make policy-test`) finds the newest signed and unsigned images from the TaskRuns in `platform-ci`, so it follows whatever the pipeline last built:

```text
Harbor images (Tekton Chains)
  PASS  image signed by Tekton Chains is admitted and pinned (.../backend-api:8228fe63ffbf)
  PASS  a digest Chains never signed is refused
  PASS  image pushed to Harbor but never signed is refused (.../backend-api:8b5e57cfb431)
  PASS  image in another Harbor project needs the release signature
  PASS  a signed Harbor image does not carry an unsigned one in the same pod
Passed: 12  Failed: 0
```

The image "pushed but never signed" is a real one: the build that lost the scan race (finding 4). It is in Harbor, it passed both scans, and it's still refused. That's exactly the bypass of section 4. A real pod with the signed image then ran in `platform-dev`: Kyverno pinned it to `@sha256:11c7ecb5…`, and `minikube-m02` pulled it over TLS.

### Finding: Kyverno can't check the provenance yet

The plan was to require the SLSA provenance at admission too: built by Chains, by `build-scan-push`, from this repository. Kyverno 1.20.0 refused every image with `cosign bundle verification failed`, although `cosign verify-attestation` accepts the same attestation. Kyverno's source explains why. Its signature check accepts a key signature without a transparency-log entry when `insecureIgnoreTlog` is set; its attestation check has no such branch. This is an open upstream bug ([kyverno/kyverno#19081](https://github.com/kyverno/kyverno/issues/19081), [#17109](https://github.com/kyverno/kyverno/issues/17109)). The fix ([#18898](https://github.com/kyverno/kyverno/pull/18898)) isn't merged, and 1.20.1 was still a release candidate. The workaround in the issue, the older `ClusterPolicy` engine, no longer works either: 1.20 refuses to create one (`removed execution of legacy kyverno.io policy types`).

So the policy checks the **signature only**, and its header holds the provenance checks to add once the fix ships. There were three ways round it:

| Option | Why not now |
|---|---|
| Turn on Chains' transparency log (public Rekor) | publishes this cluster's build metadata to a permanent public log; a decision for the owner, not a default |
| Run a private Rekor in the cluster | the right production answer, and a project of its own |
| Wait for the Kyverno fix | what the lab does, with the gap written down here and in section 10 |

The lesson: when a security tool says no, find out *why* before you change the policy. "Turn the check off" and "the check can't work yet, here's the compensating control" are different decisions, and the second one has to be written down.

## 9. Running it again

| Task | Command |
|---|---|
| CI pod policy tests | `make ci-policy-test` |
| Admission tests, including Harbor images | `make policy-test` |
| Rotate the robot secrets | `ROTATE=1 ./cluster/harbor/configure.sh` |
| After a minikube restart | `./cluster/harbor/trust-nodes.sh` (and unseal Vault, chapter 15) |
| Is this image signed? | `cosign verify --key cluster/tekton/chains.pub --insecure-ignore-tlog=true <image@digest>`, with `COSIGN_REPOSITORY=harbor.harbor.svc.cluster.local/platform-signatures/chains` and the lab CA trusted |
| Did Chains sign a run? | `kubectl -n platform-ci get taskrun <name> -o jsonpath='{.metadata.annotations.chains\.tekton\.dev/signed}'` (`true` or `failed`) |
| List images and their Harbor scan | `kubectl -n harbor port-forward svc/harbor 8443:443`, then `GET /api/v2.0/projects/platform/repositories/<repo>/artifacts?with_scan_overview=true` with `--cacert cluster/harbor/lab-ca.crt` |
| Who pushed and pulled what | `GET /api/v2.0/auditlog-exts` |
| Upgrade BuildKit | change the digest in **both** `tekton/build-scan-push.yaml` and `policies/ci-pod-security.yaml`, then run `make ci-policy-test` |

## 10. What this doesn't cover yet

| Gap | Next step |
|---|---|
| Kyverno checks the Chains signature but not the provenance (section 8) | add the provenance checks when kyverno/kyverno#18898 ships, pinning the namespace the TaskRun ran in, the Task, and the source repository in `resolvedDependencies` (finding 6) |
| No transparency log, so a signature can't be checked against a public record, and a stolen key leaves no trace | a private Rekor, or a KMS key whose use is audited |
| The signing key is a Kubernetes Secret | a KMS key (Chains supports it), so the private key never leaves the KMS |
| Anyone with `edit` in a namespace can create TaskRuns, and Chains signs their reported digest | restrict Chains to `platform-ci` runs in the provenance check, and remove the aggregated TaskRun rights from `edit` |
| Nothing starts a run on a git push | Tekton Triggers: an EventListener for GitHub webhooks, with the webhook secret checked |
| The build takes 276 s, mostly re-downloading layers | BuildKit cache in Harbor (`--export-cache type=registry`), and a Trivy DB mirror |
| The pipeline builds but doesn't test | a chart-tests Task in the same Pipeline (`tests/run-tests.sh`) |
| Robot secrets in Kubernetes Secrets, rotated by hand | store them in Vault and sync them with External Secrets (chapter 15). Harbor can't federate to a cluster identity, so automate rotation before the 30-day expiry |
| The lab CA is hand-made, and Harbor's certificate expires after 90 days | cert-manager, issuing from a CA kept outside the cluster, with renewal and alerts |
| Admin password is a local file | OIDC login for people (Harbor supports it). Then the admin account is for break-glass only |
| A crash of Kyverno fails closed, a scale to 0 fails open (chapter 14) | the same mitigations apply to both Harbor policies |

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
Admission control. Tekton Chains signs what the pipeline builds, and Kyverno refuses any Harbor image without that signature, whatever its scan says. That was tested with a real image that was pushed but never signed. Behind that, the pull policy refuses anything with a Critical, and the audit log names the robot.

**What does a Tekton Chains signature actually prove?**
That a successful TaskRun in this cluster reported that digest. Results are strings a step writes, and Chains signs any TaskRun whose ServiceAccount can write signatures. So who can create TaskRuns, and who holds the registry credentials, are part of the trust boundary. The SLSA provenance narrows it, because it records the Task, the parameters and every step image by digest, so check it at admission too, pinned to the namespace.

**Why did Chains fail to sign a freshly built image?**
Harbor refuses pulls while its own scan-on-push is running, and Chains signs the moment the TaskRun ends. I added a last step that waits for Harbor's scan verdict on that digest, so the run ends only after Harbor has cleared the image, and fails if Harbor finds a Critical.

**Your admission policy rejects a correctly signed attestation. What do you do?**
Find out why before touching the policy. Here `cosign` accepted it and Kyverno didn't. Kyverno's source showed its attestation path ignores `insecureIgnoreTlog`, which is an open upstream bug. I kept the signature check, wrote the provenance check into the policy's header for when the fix ships, recorded the gap, and listed the options: a private Rekor, the public log, or waiting.

**How do you make nodes trust a private registry without turning TLS verification off?**
Give the registry a certificate from a CA you control, and install that CA where each client looks: containerd's `certs.d/<host>/` on the nodes, and `SSL_CERT_DIR` (added beside the system bundle, not replacing it) for Go programs like Chains and Kyverno that also talk to public registries.

**How did you know the Tekton release you installed was genuine?**
Its images are signed. The documented key no longer verifies them, so I took the key from the Rekor entry linked in the release notes, checked that the same key signed the two previous releases, pinned it in the repo, and made the install script verify the release file's checksum and every image's signature before applying anything.

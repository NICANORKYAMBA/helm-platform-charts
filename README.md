# helm-platform-charts

[![charts](https://github.com/NICANORKYAMBA/helm-platform-charts/actions/workflows/charts.yml/badge.svg)](https://github.com/NICANORKYAMBA/helm-platform-charts/actions/workflows/charts.yml)

Helm charts for onboarding services onto a Kubernetes platform the same way every time. A **library chart** holds the templates, each **service chart** is just values, and an **umbrella chart** deploys the services together as **subchart dependencies**. A shared **values schema** and template checks act as guardrails, so an unsafe or mistyped release is refused before it reaches the cluster. CI tests every change, scans the images, publishes **signed** charts and images with **SBOMs and SLSA provenance** to an **OCI registry**, and **Argo CD** deploys pinned versions with an ApplicationSet.

**New to Helm or to this repo? Start with the [learning guide](docs/README.md)**: 22 chapters from Helm basics and GitOps through supply chain security, policy, secrets, in-cluster CI, observability, runtime security, disaster recovery, compliance, application security and a SIEM, with commands to run, an onboarding exercise with a tested solution, troubleshooting and interview preparation.

## Layout

```
charts/
  platform-lib/   library chart: Deployment, Service, ServiceAccount, ConfigMap, Ingress,
                  HPA, PodDisruptionBudget, NetworkPolicy, helm test, ServiceMonitor and
                  SLO rules, plus validation rules
  backend-api/    service chart (Python, Flask and gunicorn); templates are one-line includes
  node-api/       service chart (Node.js); same values contract as backend-api
  platform/       umbrella chart; both services as dependencies with on/off conditions
schema/
  service-values.schema.json   the one values contract every service chart copies
environments/
  dev.yaml, prod.yaml           per-environment overrides for the umbrella chart
gitops/                         Argo CD AppProject, OCI repository and ApplicationSet; platform-owned
                                namespaces, SecretStores, team access and CI ServiceAccount
scripts/publish-charts.sh       package all charts in dependency order and push to an OCI registry
scripts/appsec-scan.sh          the application security gates; check-suppressions.py governs their skips (docs/21)
appsec/                         custom Semgrep rules with their tests, and the ZAP rules file (docs/21)
apps/                           the two sample services and their Dockerfiles
tests/run-tests.sh              lint, render and guardrail tests
tests/slo-tests.sh              promtool unit tests for the SLO recording rules and burn-rate alerts
tests/falco-*.sh                Falco rules: static check (CI) and live detection tests
tests/*-restore-test.sh         restore the newest etcd, Vault and Harbor DB backups into throwaway copies (docs/19)
tests/velero-drill.sh           back up, delete and restore a namespace; verify its data (docs/19)
tests/node-failure-drill.sh     power off a node, record what Kubernetes does, recover (docs/19)
tests/compliance-tests.sh       prove each compliance control on the live cluster, then gate the CIS scan (docs/20)
tests/appsec-tests.sh           each appsec gate must fail on a planted problem (docs/21)
incident-response/              quarantine a pod, collect evidence, rotate its secrets (docs/18)
tekton/                         in-cluster pipeline: scan the source, build, scan, push to Harbor, signed by Chains (docs/16, 21)
cluster/                        installs for Vault, ESO, Tekton, Chains, Harbor, the monitoring stack, Falco, backups
                                (cluster/dr: S3 store, etcd and Vault backup jobs, Velero), Kyverno values, and
                                cluster/compliance: CIS scan, exception register, node hardening, audit policy
policies/                       Kyverno policies (signed images; CI pod security)
docs/                           the learning guide, and the solution to its exercise
Makefile                        shortcuts: make help
.github/workflows/charts.yml    CI: tests, appsec gates and CodeQL, kubeconform, kind install with helm test
                                and a ZAP scan, upgrade and rollback; publish to ghcr.io on v* tags
```

## How onboarding works

A new service gets a chart with a `Chart.yaml` that depends on `platform-lib`, a `values.yaml` and the shared schema. Its templates are one line each:

```yaml
# charts/<service>/templates/deployment.yaml
{{ include "platform-lib.deployment" . }}
```

Everything else (names, labels, probes, security context, disruption budget, network policy, tests) comes from the library, so every service is built and secured the same way. To add it to the platform, list it as a dependency of `charts/platform` with a `condition`.

## Guardrails

| Rule | Enforced by |
|---|---|
| Image tag must be pinned; `latest` and empty tags are refused | schema and library |
| Non-root user (UID 1000 or above), no privilege escalation, no privileged containers | schema and library |
| Read-only root filesystem, all Linux capabilities dropped, none added | schema |
| CPU and memory requests and limits on every container | schema and library |
| Secret-looking keys (`*PASSWORD*`, `*TOKEN*`, `*SECRET*`, ...) refused in plain config; secrets come from `existingSecret` | schema |
| Ingress only with TLS | library |
| Unknown values keys refused, so a typo fails instead of being ignored | schema (`additionalProperties: false`) |
| Probe paths must start with `/`; autoscaling min cannot exceed max; known environment names only | schema and library |

Secure defaults in every rendered workload: `seccompProfile: RuntimeDefault`, no service account token mounted, a writable `/tmp` only, rolling updates with `maxUnavailable: 0`, a PodDisruptionBudget when there is more than one replica, spread across nodes, a NetworkPolicy that admits only the namespace and listed namespaces, and a config checksum so a config change rolls the pods.

## Environments

`environments/dev.yaml` keeps a small footprint and runs the signed release images from GHCR (CI and `make install` override it to test local builds). `environments/prod.yaml` sets a private image registry globally, autoscaling, larger disruption budgets, TLS ingress and secrets from an existing Secret. Global values (`environment`, `imageRegistry`, `partOf`) flow from the umbrella chart down to every service.

## Published charts

Version tags publish every chart to GitHub Container Registry:

```bash
helm show chart oci://ghcr.io/nicanorkyamba/charts/platform --version 0.1.3
helm install platform oci://ghcr.io/nicanorkyamba/charts/platform --version 0.1.3 \
  -n platform-sandbox --create-namespace -f environments/dev.yaml
```

## Supply chain security

Every image and chart that reaches the registry is scanned, described, signed and attested by CI, and checked again the way a consumer would check it. See [chapter 13](docs/13-supply-chain-security.md).

| Control | How |
|---|---|
| Vulnerability and secret scanning | Trivy fails the build on fixable HIGH or CRITICAL findings, or on a secret in any layer |
| Misconfiguration scanning | Trivy checks the rendered dev and prod manifests |
| Hardened images | base images pinned by digest, OS updates applied, no package managers in the runtime image |
| SBOM | CycloneDX, attached to each image as a signed attestation |
| Signatures | keyless Cosign signatures (GitHub OIDC, Sigstore) on images and charts, by digest |
| Provenance | SLSA build provenance from GitHub artifact attestations |
| Pipeline | actions pinned to commit SHAs, scanner pinned by digest and its signature verified, least-privilege tokens, Dependabot updates |
| Immutability | published image tags and chart versions are never overwritten |

```bash
cosign verify ghcr.io/nicanorkyamba/helm-platform-charts/node-api:1.0.1 \
  --certificate-identity-regexp '^https://github.com/NICANORKYAMBA/helm-platform-charts/\.github/workflows/charts\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/nicanorkyamba/helm-platform-charts/node-api:1.0.1 --repo NICANORKYAMBA/helm-platform-charts
```

## Policy as code

Signatures only protect you if something checks them. In `platform-dev`, two admission guardrails decide what may run. See [chapter 14](docs/14-policy-as-code.md).

| Guardrail | Refuses |
|---|---|
| Kyverno [`require-signed-images`](policies/require-signed-images.yaml) | any image not signed by this repo's `charts.yml` for a `v*` tag, or missing its signed SBOM or SLSA provenance. Admitted images are rewritten to the verified digest |
| Pod Security Admission, `restricted` ([`gitops/namespaces.yaml`](gitops/namespaces.yaml)) | root, privileged, privilege escalation, extra capabilities, no seccomp |

```bash
bash tests/policy-tests.sh       # admission tests as server-side dry runs (15 with Harbor and a running pod)
```

## Secrets

No secret is ever in values or git. A service names a **path in Vault**, and External Secrets Operator turns it into a Kubernetes Secret that the pods load. See [chapter 15](docs/15-secrets-with-vault.md).

| Layer | Owner | Limits |
|---|---|---|
| Vault policy and Kubernetes auth role ([`cluster/vault/configure.sh`](cluster/vault/configure.sh)) | platform / security | dev's reader may only `read` `secret/data/platform/dev/*`; only ServiceAccount `eso-vault` in `platform-dev`, audience `vault`, 15-minute tokens |
| `SecretStore` + ServiceAccount ([`gitops/secret-stores.yaml`](gitops/secret-stores.yaml)) | platform | apps can't create stores or Secrets: the AppProject allows only `ExternalSecret` |
| `ExternalSecret` (`externalSecret.key` in values) | the service | validated by the schema; can't be combined with `existingSecret` |
| Developer Role ([`gitops/team-access.yaml`](gitops/team-access.yaml)) | platform | read and debug only: no Secrets, pod creation, exec, or ServiceAccount tokens. The built-in `edit` role could mint a token for `eso-vault` and read Vault directly; `make rbac-test` proves the gap is closed |

```yaml
backend-api:
  externalSecret:
    enabled: true
    key: platform/dev/backend-api     # API_KEY and DB_PASSWORD become environment variables
```

## Pipelines in the cluster

For teams that can't build on GitHub, the same build, scan and push runs inside the cluster: a Tekton pipeline in `platform-ci` builds with rootless BuildKit, refuses fixable High and Critical findings, pushes to a private Harbor over TLS, and Tekton Chains signs the result. See [chapter 16](docs/16-pipelines-and-registry.md).

| Layer | Refuses |
|---|---|
| Tekton Task [`build-scan-push`](tekton/build-scan-push.yaml) | pushing an image with fixable High or Critical findings: it's scanned as a tarball, before it reaches the registry |
| Kyverno [`ci-pod-security`](policies/ci-pod-security.yaml) | anything below Pod Security `restricted` in `platform-ci`. The single exception is the pinned rootless BuildKit image's seccomp profile. `make ci-policy-test`: 13 cases |
| Harbor project `platform` ([`cluster/harbor/configure.sh`](cluster/harbor/configure.sh)) | pulls of images with any Critical finding, overwriting or deleting a tag, and pushes by the pipeline's robot anywhere but `platform` and `platform-signatures` |
| Kyverno [`require-chains-signed-images`](policies/require-chains-signed-images.yaml) | running a Harbor image in `platform-dev` that Tekton Chains didn't sign, such as one pushed around the pipeline. `make policy-test`: 12 cases |

## Observability and SLOs

Both services export request counts and latency per route. A service turns on `monitoring.enabled` and `monitoring.slo` in its values, and the library renders a ServiceMonitor and a PrometheusRule: SLO recording rules over seven windows, and multiwindow burn-rate alerts. A fast burn pages, a slow burn opens a ticket, and an inhibit rule keeps one incident from doing both. The rules are unit-tested with promtool (`make slo-test`) and were proven with a fault-injection drill. The stack is kube-prometheus-stack, installed only after its chart's PGP signature checks out. See [chapter 17](docs/17-observability-and-slos.md).

```yaml
monitoring:
  enabled: true
  slo:
    enabled: true
    availability: 99.5           # % of requests that are not a 5xx
    latency: {threshold: 0.3, target: 99}
```

## Runtime security and incident response

Admission decides what may start; Falco watches what runs. Five platform rules (shell, binary from `/tmp`, network tool, token access, internet connection) cover what the services never do, and Falcosidekick sends them to Alertmanager on the SLO routes: CRITICAL pages, WARNING opens a ticket. When one fires, [`incident-response/`](incident-response/) takes the pod out of service without destroying it, collects evidence through a trusted ephemeral container, and rotates every secret the pod could read. See [chapter 18](docs/18-runtime-security-and-incident-response.md), which includes the runbook.

```bash
make falco          # verified chart and images, rules validated, then installed
make falco-test     # each rule fires; normal work, including the image's own start, stays quiet
./incident-response/quarantine.sh platform-dev <pod> <incident-id>
./incident-response/collect-evidence.sh platform-dev <pod> <incident-id>
./incident-response/rotate-secrets.sh platform-dev platform-backend-api platform-backend-api API_KEY DB_PASSWORD
```

## Backup and disaster recovery

Backups go to an S3 store outside the cluster, with one key per bucket. etcd snapshots are encrypted on the node with age (and since chapter 20 the Secrets inside them are encrypted at rest too, so the encryption key is part of a restore). Vault is backed up with raft snapshots by its own least-privileged role, Harbor's database with an encrypted `pg_dump`, and namespaces with their volume data by Velero and Kopia. Every backup has a restore test, and a namespace drill proves its data came back unmodified (a hash chain). A node-failure drill powers off a worker and records what Kubernetes does and doesn't do. See [chapter 19](docs/19-backup-and-disaster-recovery.md), with findings, RTO/RPO and four runbooks.

```bash
make dr-store dr              # S3 store on the host; etcd and Vault backup jobs; Velero and its schedules
make etcd-restore-test        # newest etcd backup: decrypt, restore into a throwaway etcd, read it back
make vault-restore-test       # newest Vault snapshot into a throwaway Vault; a secret's fingerprint matches
make harbor-restore-test      # newest Harbor DB dump: decrypt, restore into a throwaway PostgreSQL, compare
make velero-drill             # back up drtest, delete it, restore it, verify every record
make node-failure-drill       # disruptive: power off minikube-m02, then recover
```

## Compliance

The cluster is scanned against the CIS Kubernetes Benchmark (kube-bench, CIS 2.0) and hardened until only two FAILs remain, both in an exception register with a reason, evidence, an owner and a review date. A gate fails on any new FAIL, an expired exception or a stale one. Secrets are encrypted at rest (verified by reading etcd directly), the API server keeps an audit log that records RBAC changes in full and never a Secret's value, the API server verifies the kubelets' certificates, every namespace has a Pod Security level (privileged only where named, with the reason), and NetworkPolicies keep every other namespace away from Harbor's database. See [chapter 20](docs/20-compliance.md), with 16 findings and four runbooks.

```bash
make cis                      # CIS scan of every node; JSON evidence in ~/compliance-reports
make compliance               # harden the nodes, label namespaces, Harbor NetworkPolicies (re-run after minikube start)
make compliance-test          # 25 checks against the live cluster, ending with the CIS gate
```

## Application security

Every push runs five gates on the source, each a scanner pinned by digest that fails the build: gitleaks on the working tree and every commit in the history, Semgrep with seven registry packs and three rules written for mistakes this code actually made, zizmor on the CI workflows, Checkov on the Dockerfiles and rendered charts, and Trivy on a hashed lock file. CodeQL reports to the Security tab, and OWASP ZAP scans both apps running on kind, where any warning fails the job. Reading the code found six problems no scanner reported, including an unauthenticated request that restarted the pod; all are fixed, and the patterns have rules. Each gate is tested on a planted problem (Checkov's GitHub Actions scan passed while scanning nothing), and every suppression needs a reason and a review date. The in-cluster Tekton build scans the source before it builds. See [chapter 21](docs/21-application-security.md), with 14 findings and four runbooks.

```bash
make appsec                   # gitleaks, Semgrep, zizmor, Checkov, Trivy fs on the repository (GATES="sast" for one)
make appsec-test              # each gate must fail on a planted problem; every suppression justified
```

## Logging and SIEM

Grafana Alloy on every node ships each container's log, Falco's events and the API server's audit log to Loki, which keeps 30 days. Credentials are redacted before anything is stored. Nine LogQL detections run every minute and alert through Alertmanager, each mapped to a MITRE ATT&CK technique with a runbook: Secrets listed cluster-wide, a shell in a pod, cluster-admin granted, permission probing, anonymous requests, a service account token used from outside the cluster, a security control deleted, the audit log going quiet, and a correlation of a shell with a Falco alert on the same pod. The rules were tuned on the cluster's own audit history, which turned up Grafana reading every Secret in the cluster, and are unit-tested in CI against synthetic attacks and their nearest legitimate look-alikes. Only Alloy may write logs and only Grafana may read them; nobody may delete them. Grafana signs none of these charts or images, so each chart is pinned by checksum and compared with its public source. See [chapter 22](docs/22-centralised-logging-and-siem.md), with 12 findings and eight runbooks.

```bash
make logging                  # verify both charts against their source, test the rules, install Loki, Alloy, dashboard
make siem-rules-test          # each detection against synthetic attacks and look-alikes, in a throwaway Loki
make redaction-test           # the credential redaction over 23 lines that must, or must not, change
make siem-test                # real attacks on the cluster must reach Alertmanager; redaction, NetworkPolicy, no delete
```

## GitOps

`gitops/applicationset.yaml` creates one Argo CD Application per environment. Each takes the umbrella chart at a **pinned version from the registry** and its values from `environments/<env>.yaml` in this repository (multi-source). Dev syncs automatically with prune and self-heal; production is written to sync by hand. The `platform` AppProject limits the applications to this repository and its charts, to `platform-*` namespaces, and to a whitelist of namespaced kinds. See [chapter 9](docs/09-gitops-with-argo-cd.md).

## Run it

```bash
./tests/run-tests.sh                                   # 57 checks: lint, renders, guardrails
./tests/slo-tests.sh                                   # SLO alert rules, unit-tested with promtool
./tests/falco-rules-check.sh                           # Falco rules load in the pinned Falco, no warnings

# local cluster (minikube shown)
minikube image build --all -t backend-api:1.1.0 apps/backend-api     # the tag in charts/<app>/values.yaml
minikube image build --all -t node-api:1.1.0 apps/node-api
make deps                                              # services first, then the umbrella (not recursive)
helm upgrade --install platform charts/platform -n platform-sandbox --create-namespace \
  -f environments/dev.yaml --set global.imageRegistry= --wait     # empty registry = the local images

helm test platform -n platform-sandbox                     # HTTP check against each service
kubectl rollout status deploy -l app.kubernetes.io/instance=platform -n platform-sandbox
```

The same steps as shortcuts: `make images install verify` (installs into `platform-sandbox`).

## Verified

On a 2-node minikube cluster (Kubernetes v1.37.4, Helm v4.3.3), 30 December 2026:

- all 34 chart tests pass
- install: 4 pods ready, spread across both nodes, PodDisruptionBudgets and NetworkPolicies created
- `helm test`: both services answer their health check over HTTP
- pods run as UID 10001 with a read-only root filesystem (writing to `/` fails, `/tmp` works)
- upgrade with a config change rolls the pods; `helm rollback` restores the previous config
- an upgrade with `image.tag=latest` is refused, and the release history is unchanged

Also verified:

- `v0.1.0` published to `ghcr.io/nicanorkyamba/charts` by CI, and pullable anonymously
- Argo CD deploys chart `0.1.0` with values from git: Synced and Healthy
- self-heal: a manual scale to 5 replicas was reverted to 2 within seconds; a deleted ConfigMap was recreated
- a values change pushed to git (node-api to 3 replicas in dev) rolled out with no manual step

Supply chain, 30 December 2026 (Trivy 0.76.2, Cosign 3.1.1):

- first scan of the original images: node-api 1 CRITICAL and 38 fixable HIGH, all inside npm and busybox; backend-api 4 fixable HIGH (gunicorn, pip tooling)
- after hardening (`1.0.1`): node-api 0 vulnerabilities, backend-api 0 fixable; both still pass `helm test` on a read-only root filesystem
- the image gate fails the original node-api and passes both hardened images; a fake GitHub token baked into a layer fails as CRITICAL
- rendered dev and prod manifests: 0 HIGH or CRITICAL misconfigurations
- local signing test: a backdoored image pushed under the same tag has no valid signature; a different key is rejected; the SBOM attestation verifies
- dev promoted by GitOps to chart `0.1.3` and the signed GHCR images; Argo CD Synced and Healthy, and every pod's `imageID` matches the signed digest
- Kyverno v1.20.0 enforcing in `platform-dev`, Pod Security `restricted`: `tests/policy-tests.sh` 7/7 there, 0/7 in the unguarded sandbox (the tests can fail)
- Vault 2.2.2 and External Secrets 3.0.0 on minikube: backend-api in dev gets `API_KEY` and `DB_PASSWORD` from Vault; another namespace copying the store gets `403 namespace not authorized`, a prod path gets `403 permission denied`; the audit log holds 0 plaintext secret values; a rotation reaches the Secret at once and the pods after a restart
- Tekton v1.20.0 (release checksum and 8 image signatures verified before install) and Harbor 2.16.0 on minikube:
  - `backend-api` built, scanned and pushed in 362 s by a rootless BuildKit step; every container ran under the `restricted` rules, with the one BuildKit exception;
  - a rebuild of the same commit was refused as immutable, and an image with 98 fixable findings was stopped at the scan with nothing pushed;
  - a vulnerable image pushed around the pipeline with the robot's credentials could not be pulled;
  - Harbor's first "High" policy would have blocked every image (53 unfixed Highs), so Harbor now blocks Critical and the pipeline blocks fixable High;
  - Harbor over TLS from a lab CA, and nodes pull from it with verification on;
  - Tekton Chains v0.30.0 signs each image and attaches SLSA v1 provenance, both verified with cosign; Kyverno admits a Harbor image in `platform-dev` only with that signature, and an image pushed but never signed is refused (`tests/policy-tests.sh` 12/12). Kyverno 1.20.0 can't yet check the provenance (upstream bug kyverno/kyverno#19081), and that gap is written down
- with the built-in `edit` role, a user minted a token for `eso-vault` and read the dev secret from Vault, logged as `eso-vault`; with the `platform-developer` Role the same attempt is refused, and `tests/rbac-tests.sh` passes 14/14
- release `v0.1.3`, checked from a laptop with no registry login:
  - both images signed by `charts.yml@refs/tags/v0.1.3` (keyless, public Rekor log)
  - CycloneDX SBOM attestations verify: backend-api 97 components, node-api 21
  - SLSA provenance verifies with `gh attestation verify`
  - charts `backend-api`, `node-api` and `platform` 0.1.3 signed and verified
- publishing from a clean checkout skips versions already in the registry, and the umbrella pulled back from the registry renders identically to the local chart

Observability, 30 December 2026 (kube-prometheus-stack 96.13.1, Prometheus v3.17.0):

- the chart's checksum and PGP signature verified before install (`Signed by: Prometheus Community Helm Charts`); all nine images pinned by digest, 0 fixable Critical in each
- images built by the Tekton pipeline and signed by Chains, installed in a namespace with Pod Security `restricted` and Kyverno's signed-image rule, pulling from Harbor with the chart's new `imagePullSecrets`
- 4 of 4 targets up; real traffic counted per route, and probe and scrape traffic kept out of the SLO
- 30% of backend-api requests failed on purpose while both pods stayed Ready: `SLOErrorBudgetBurnFast` fired 3 minutes later and reached the `page` receiver, and the slow-burn ticket was inhibited; after the fix the page cleared in 27.7 minutes (the 30-minute window) and the ticket took over
- the drill found that with zero errors the availability SLI read "no data" instead of 0; fixed, with a regression test that fails without the fix
- `tests/slo-tests.sh`: 20 rules, 8 promtool test cases, SUCCESS
- release `v0.3.0` checked with no registry login: images signed by `charts.yml@refs/tags/v0.3.0`, SBOMs (backend-api 98 components, node-api 21), SLSA provenance, charts signed. Dev promoted by GitOps to chart 0.3.0 with monitoring on: running digests match the signed ones, 5 of 5 targets up, SLO rules healthy
- Falco 0.45.2 (modern eBPF) and Falcosidekick 2.35.1, installed only after the chart's cosign signature and checksum and both images' signatures at their release tags check out; no rules downloaded at runtime
- `tests/falco-tests.sh` 11/11 in scope (including a pod that mounts a token: its start is quiet, a read of the token fires), and the detections fail out of scope (the tests can fail)
- incident drill in `platform-dev`: all five attacker steps detected within a second, the three CRITICAL ones paged; the pod was quarantined (replacement Running in 23 s, egress and ingress blocked, Argo CD Healthy), evidence collected with checksums, `API_KEY` and `DB_PASSWORD` rotated and verified in every new pod
- the drill found and fixed: the signed-image policy blocking the quarantine (it re-verified on label changes and timed out), `kubectl debug` admitting an unsigned image, and a false positive on every backend-api start

- backups: etcd every 6 h (age-encrypted, restore test 7/7 in 6 s), Vault every 6 h (restore test 8/8 in 20 s: restored secret matches the cluster), Harbor's database every 6 h (gpg-encrypted `pg_dump`, restore test 11/11 in 13 s: every table count matches live), Velero `cluster-resources` (1,257 objects in 10 s) and `drtest-data`
- Velero drill 10/10: namespace and volume deleted, restored and serving in 65 s, the data's hash chain intact. The first two runs failed and found that hardening broke Kopia (`$HOME`), and that Velero skips every local-path (hostPath) volume while reporting the backup Completed
- node failure (power off a worker): stateless service down ~6 m 45 s because both replicas were on that node; Vault down until the node returned (node-local volume); recovered with the out-of-service taint and a Vault unseal; fsync'd data intact
- CIS Kubernetes Benchmark 2.0 (kube-bench v0.17.0, image pinned by digest): FAIL 15 → 2, PASS 73 → 88, the 2 left accepted in the exception register; the first scan had silently run CIS 1.6 and created directories on the nodes
- `tests/compliance-tests.sh` 25/25: all 69 Secrets in etcd are secretbox ciphertext, a RoleBinding, a Secret read and an `exec` each found in the audit log, a canary Secret's value in no audit file, kubelets serving CA-signed certificates, every namespace labelled, Harbor's database and Redis refused from another namespace while a full Tekton run (push and Chains signature), the database backup and its restore test (11/11) still pass
- audit log tuned from ~1.4 GiB to ~239 MiB a day; the CIS rotation flags pass but hold ~4½ days, so 30-day retention needs shipping off the node (chapter 22 ships it to Loki)

Application security, 31 December 2026 (gitleaks 8.30.1, Semgrep 1.189.0, zizmor 1.34.0, Checkov 3.4.20, Trivy 0.76.2, ZAP 2.17.1):

- first scan of `main`: Semgrep 1 finding, zizmor 4 high and 6 medium, Checkov 60 failures (most of them three checks wrong for Helm), ZAP 5 and 6 warnings; gitleaks and Trivy clean, but 6 of 9 Python packages were unpinned and invisible to Trivy
- after: every gate passes (Semgrep 277 rules on 175 files, 0 findings; zizmor 0; Checkov 0 failures, each skip with a reason and review date; ZAP 0 warnings on both apps)
- the custom Semgrep rules find the 3 original problems on `main` and nothing on the fixed code; their own tests pass 3/3
- `tests/appsec-tests.sh` 12/12; its first run found the secrets gate passing on a leak in the history (bash ignores `set -e` in a function called from `if`)
- the ZAP gate fails the original node-api (exit 2, 5 warnings) and passes the fixed one; every drill endpoint answers 404 unless turned on

Logging and SIEM, 31 December 2026 (Loki 3.6.21, Alloy v1.23.0):

- both charts' files identical to their public source commits; the rendered Loki release runs only the pinned Loki image
- `tests/siem-rules-test.sh`: 9 rules healthy; with no logs only `KubeAuditLogSilent` fires; with 57 synthetic audit and 4 Falco events, exactly the 9 expected alerts fire and none of the look-alikes. Weakening one allowlist makes it fail
- `tests/redaction-test.sh` 23/23: credentials in 16 formats redacted (keys, quoted JSON, signed URLs, one-time tokens in paths), 7 look-alikes unchanged; 14/23 with the original four patterns. Dropping the word boundary on `pass` makes it fail
- `tests/siem-tests.sh` 21/21: nothing firing before the attacks; six real attacks raise all eight expected alerts in Alertmanager within a minute, including the exec-plus-Falco correlation; a password, an AWS key and a bearer token printed by a pod are redacted in Loki; a pod in another namespace can't reach Loki; Grafana can; a delete request is refused
- about 14,000 audit events and 51,000 container lines an hour, shipped within ~2 s; Loki 259 MiB, Alloy 102–190 MiB per node
- found and fixed: Grafana's ClusterRole could read every Secret; Alloy's default RBAC the same; the correlation rule could never fire (a label clash the offline test missed); rescheduling Grafana onto the full control-plane node starved CoreDNS and broke DNS cluster-wide for ~11 minutes

CI repeats the tests on every push, runs the application security gates and CodeQL, validates the rendered manifests with kubeconform, installs the charts on a kind cluster, runs `helm test` and a ZAP scan, upgrades and rolls back.

## Licence

MIT

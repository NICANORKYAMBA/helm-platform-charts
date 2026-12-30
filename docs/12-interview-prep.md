# 12. Interview preparation

Questions a platform or DevSecOps interviewer is likely to ask about Helm and GitOps, with short answers drawn from this repository. Say them in your own words, and be ready to open the file you are describing.

## Describing the project honestly

> At work I deploy services with Kustomize and Argo CD, and I install platform add-ons with Helm and custom values. To go deeper into chart authoring, I built a set of charts with a shared library chart, service charts on top of it, and an umbrella chart that deploys them as subchart dependencies. It has a values schema and template checks as guardrails, 34 tests, CI that installs it on a kind cluster, and published versions in GHCR that Argo CD deploys with an ApplicationSet. Every release is scanned, and its images and charts are signed keylessly with Cosign, with an SBOM and SLSA provenance attached, all verified as a consumer would.

It is a portfolio project, not production. Say so; the depth is what makes it credible.

## Helm fundamentals

**What is the difference between a library chart and an application chart?**
A library chart (`type: library`) only provides named templates and cannot be installed. Application charts render objects. Here, `platform-lib` holds every template and validation rule, and `backend-api` and `node-api` are application charts whose templates are one-line `include`s.

**`include` or `template`?**
`include`: it returns a string you can pipe, for example into `nindent` to fix indentation. `template` writes output directly and cannot be piped.

**How do values reach a subchart?**
Values under the subchart's name (`backend-api:` in the umbrella) become that subchart's `.Values`. `global` is visible to every chart. Nothing else crosses between charts.

**What does `condition` do?**
It names a boolean value; when false, the dependency is not rendered at all. `--set node-api.enabled=false` removes node-api from the platform.

**`helm dependency update` or `build`?**
`update` resolves versions from `Chart.yaml` and rewrites `Chart.lock`. `build` installs exactly what the lock says. Neither is recursive: a subchart's own dependencies must already be built, which is why Argo CD deploys the packaged chart here.

**Chart `version` or `appVersion`?**
`version` is the chart's own SemVer and must change whenever the chart changes; published versions are immutable. `appVersion` describes the default application version.

**How do you make pods restart when a ConfigMap changes?**
A `checksum/config` annotation on the pod template, holding a hash of the config. Change the config, and the pod template changes, so the Deployment rolls.

**Why are version labels not in the selector?**
A Deployment's selector is immutable, and it must match pods across versions. Selectors use only `app.kubernetes.io/name` and `instance`.

## Templates and values design

**How do you standardise values across teams?**
One values contract (`schema/service-values.schema.json`) copied into every service chart, with a test that fails if a copy drifts. Same keys everywhere, so onboarding is filling in values.

**How do you stop bad values?**
Two layers. The JSON Schema rejects wrong types, unknown keys (catches typos), `latest` tags, root users, privilege escalation, missing limits and secret-looking config keys, before rendering. Template checks with `fail` cover cross-field rules: ingress requires TLS, autoscaling min cannot exceed max.

**Where do secrets go?**
Never in values: values are stored in the release Secret, shown by `helm get values` and committed to git. The chart takes either `existingSecret`, the name of a Secret created outside the chart, or `externalSecret`, a path in Vault that External Secrets Operator turns into a Secret (chapter 15).

**How do you handle HPA and `replicas` together?**
Leave `replicas` out of the Deployment when autoscaling is on; otherwise every sync resets the autoscaler's decision.

## Operations

**How do you verify a release?**
`--wait` on install and upgrade; `kubectl rollout status`; `helm test`, which here runs a Pod that calls each service over HTTP; and checks on the running pod (`id` shows UID 10001, writing to `/` fails).

**How do you roll back?**
With the CLI, `helm rollback <release> <revision>`, which creates a new revision. Under Argo CD, revert the git change or pin the previous chart version.

**Walk me through a release.**
A branch and a PR. CI lints, renders, scans both images and installs on kind with `helm test`. Merge when green, then tag `main` with `v<version>`. The tag pipeline rescans, pushes, signs and attests the images, publishes and signs the charts, then verifies everything as a consumer. Chapter 8 has the steps.

**A release failed halfway. What do you do?**
Read the log before changing anything, and change one variable at a time. The first two release attempts here were denied by GHCR, and the first theory about why was wrong. Re-run the failed job on the same tag if every step is safe to repeat; otherwise fix the cause and release the next version. Never move a tag. Chapter 13, section 6, is the real write-up.

**A release is stuck in `pending-upgrade`.**
An earlier command was interrupted. Check `helm history`, then roll back to the last good revision.

## GitOps and Argo CD

**How does Argo CD deploy a Helm chart?**
It runs `helm template` and applies the result itself, so there is no Helm release history in the namespace, and Helm test hooks do not run.

**How do you promote a release between environments?**
Each environment pins a chart version in the ApplicationSet. Promotion is changing `chartVersion` for the next environment, in a reviewed commit.

**How do you limit what an Argo CD application can do?**
An AppProject: allowed source repositories, allowed destination namespaces, no cluster-scoped objects, and a whitelist of kinds.

**Why did deploying from the git folder fail?**
`helm dependency build` is not recursive, so the service charts were packaged without the library. Deploying the published package, which contains the full tree, fixed it and is the better practice anyway.

## Gaps to be honest about

- **Tekton and Harbor**: run here on the lab cluster (chapter 16), not in production. The production CI was GitHub Actions and the registries were GHCR and ECR. You can explain the rootless build, the CI pod policy, Harbor's robot accounts, scan-on-push, pull blocking, immutability, TLS with a private CA, Tekton Chains signing and admission checks of its signatures from having tested them, including what a Chains signature does and doesn't prove. Replication and Harbor at scale you know only from the docs.
- **HashiCorp Vault**: run here on the lab cluster with External Secrets Operator (chapter 15), not in production. Secrets in production work came from AWS Secrets Manager through the Secrets Store CSI Driver. Be clear about which is which.

Supply chain questions (scanning, SBOMs, signing, provenance, tags vs digests) are in [chapter 13](13-supply-chain-security.md#interview-questions). Admission policy questions (Kyverno, Pod Security, fail closed, rollout) are in [chapter 14](14-policy-as-code.md#interview-questions). Secrets questions (Vault, ESO, rotation, audit) are in [chapter 15](15-secrets-with-vault.md#interview-questions). In-cluster pipeline and registry questions (rootless builds, Harbor policies, immutability, bypasses) are in [chapter 16](16-pipelines-and-registry.md#interview-questions).

## Practise out loud

1. Walk through `charts/platform-lib/templates/_deployment.tpl` and explain every block.
2. Break something (`image.tag=latest`, a typo, a missing limit), show the error, explain which layer caught it.
3. Onboard `web` from chapter 10 in front of someone, in under 15 minutes.

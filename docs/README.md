# Learning guide

This guide teaches everything in the repository, from Helm basics to deploying published charts with Argo CD, securing the supply chain behind them, and knowing when they stop working. Work through it in order. Each chapter ends with commands to run, so you see every idea working on a real cluster, not just on the page.

| # | Chapter | You will be able to |
|---|---|---|
| 1 | [Helm in 15 minutes](01-helm-basics.md) | explain charts, releases, values and how Helm turns them into Kubernetes objects |
| 2 | [The template language](02-template-language.md) | read every line of the templates in this repo |
| 3 | [The library chart, line by line](03-library-chart.md) | explain why a library chart exists and how `platform-lib` works |
| 4 | [Service charts and the values contract](04-service-charts.md) | onboard a service by writing values, not templates |
| 5 | [Dependencies, subcharts and the umbrella chart](05-dependencies-and-umbrella.md) | use `dependencies`, `condition`, `global` and value scoping |
| 6 | [Guardrails: schema and template checks](06-guardrails.md) | explain how bad releases are refused before they reach the cluster |
| 7 | [Release lifecycle: install, test, upgrade, roll back](07-release-lifecycle.md) | run and verify a release end to end |
| 8 | [Packaging and OCI registries](08-packaging-and-registries.md) | version, package and publish charts (GHCR, Harbor, ECR) |
| 9 | [GitOps with Argo CD](09-gitops-with-argo-cd.md) | deploy pinned chart versions with an ApplicationSet, self-heal and prune |
| 10 | [Exercise: onboard a new service](10-exercise-onboard-a-service.md) | add a third service yourself, with a tested solution to check against |
| 11 | [Troubleshooting](11-troubleshooting.md) | read the common Helm and Argo CD errors and fix them |
| 12 | [Interview preparation](12-interview-prep.md) | answer the questions a platform or DevSecOps interviewer will ask |
| 13 | [Supply chain security](13-supply-chain-security.md) | scan, SBOM, sign, attest and verify images and charts, and secure the pipeline itself |
| 14 | [Policy as code](14-policy-as-code.md) | make the cluster admit only images signed by the release workflow (Kyverno), and only restricted pods (Pod Security) |
| 15 | [Secrets from Vault](15-secrets-with-vault.md) | Vault stores the secrets, External Secrets copies them into Kubernetes, and each layer reaches only what it must; rotation and audit |
| 16 | [Pipelines in the cluster: Tekton and Harbor](16-pipelines-and-registry.md) | build, scan and push images inside the cluster without privileged pods; a private registry over TLS that scans, blocks and keeps tags immutable; Tekton Chains signatures enforced at admission; the findings from testing it |
| 17 | [Observability and SLOs](17-observability-and-slos.md) | instrument services, define SLOs and error budgets, alert on burn rate (page or ticket), unit-test the alerts, and prove them with a fault-injection drill |
| 18 | [Runtime security and incident response](18-runtime-security-and-incident-response.md) | detect what a running container does (Falco), page on it, then quarantine, collect evidence and rotate secrets in a live drill; the policy bugs the drill found |
| 19 | [Backup and disaster recovery](19-backup-and-disaster-recovery.md) | off-cluster S3, encrypted etcd snapshots, Vault raft snapshots, Velero with volume data; every backup restored by a test; a namespace drill and a node power-off drill with RTO/RPO and runbooks |
| 20 | [Compliance: benchmark, harden, prove](20-compliance.md) | CIS benchmark with kube-bench and an exception register with a gate; Secrets encrypted at rest, an API audit log that doesn't leak, kubelet TLS, Pod Security on every namespace, NetworkPolicies for Harbor; each control proved by a test |
| 21 | [Application security in the pipeline](21-application-security.md) | secret scanning of the whole history, SAST with custom rules, workflow scanning, IaC and dependency scanning, DAST with ZAP against the running apps; what reading the code found that no scanner did; testing that each gate can fail, and suppressions with reasons and review dates |
| 22 | [Centralised logging and a SIEM](22-centralised-logging-and-siem.md) | ship every container log, Falco's events and the API audit log to Loki with Alloy; redact credentials before storage; nine detections mapped to MITRE ATT&CK, tuned on the cluster's own baseline and unit-tested against attacks and look-alikes; protecting the logs themselves; a live attack test end to end; the DNS outage the work caused |

## Before you start

You need a cluster and the tools used throughout:

```bash
minikube start                 # a 2-node cluster is used in the examples
helm version --short           # v4.3.x
kubectl version --client
make help                      # the shortcuts used in this guide
```

Build the two sample images inside the cluster once:

```bash
make images
```

## How the pieces fit

```
                 schema/service-values.schema.json   (one values contract)
                              | copied into
                              v
 charts/platform-lib  --->  charts/backend-api  --->  charts/platform  --->  environments/dev.yaml
 (library: templates)       charts/node-api           (umbrella)            environments/prod.yaml
                            (services: values)              |
                                                            | helm package + push (CI, on tags)
                                                            v
                                               ghcr.io/nicanorkyamba/charts/platform:0.1.0
                                                            |
                                                            | Argo CD ApplicationSet (gitops/)
                                                            v
                                                  namespace platform-dev
```

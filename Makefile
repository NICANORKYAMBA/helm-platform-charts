# Short names for the commands used while working on the charts. Run `make help`.
ENV ?= dev
# Argo CD owns platform-dev, so CLI experiments default to their own namespace
NS  ?= platform-sandbox

.PHONY: help deps lint test render render-prod images install verify upgrade-demo rollback history uninstall publish-local policy-test rbac-test ci-policy-test slo-test monitoring falco falco-rules falco-test dr-store dr etcd-restore-test vault-restore-test harbor-restore-test velero-drill node-failure-drill compliance cis compliance-test cis-gate-test appsec appsec-test logging siem-rules-test redaction-test siem-test

help:            ## list the targets
	@grep -E '^[a-z-]+:.*##' Makefile | sed 's/:.*## /\t/'

deps:            ## build chart dependencies (library into services, services into the umbrella)
	helm dependency build charts/backend-api
	helm dependency build charts/node-api
	helm dependency build charts/platform

lint: deps       ## lint every chart, and the umbrella with each environment's values
	helm lint charts/backend-api charts/node-api charts/platform
	helm lint charts/platform -f environments/dev.yaml
	helm lint charts/platform -f environments/prod.yaml

test:            ## run the chart tests (lint, renders, guardrails)
	./tests/run-tests.sh

render: deps     ## print what would be applied for ENV (default dev)
	helm template platform charts/platform -f environments/$(ENV).yaml

images:          ## build the two app images inside minikube (all nodes), tagged as each chart expects
	@for app in backend-api node-api; do \
	  tag=$$(sed -n 's/^  tag: "\([^"]*\)".*/\1/p' charts/$$app/values.yaml); \
	  echo "building $$app:$$tag"; \
	  minikube image build --all -t $$app:$$tag --build-arg APP_VERSION=$$tag apps/$$app || exit 1; \
	done

# REGISTRY= (empty) uses the images built by `make images`; dev.yaml itself points at GHCR for Argo CD
REGISTRY ?=
install: deps    ## install or upgrade the platform into NS with the CLI (local images unless REGISTRY is set)
	helm upgrade --install platform charts/platform -n $(NS) --create-namespace -f environments/$(ENV).yaml --set global.imageRegistry=$(REGISTRY) --wait

verify:          ## rollout status and helm test for the release in NS
	kubectl rollout status deploy -l app.kubernetes.io/instance=platform -n $(NS)
	helm test platform -n $(NS) --logs

history:         ## release history in NS
	helm history platform -n $(NS)

uninstall:       ## remove the CLI-installed release from NS
	helm uninstall platform -n $(NS)

publish-local:   ## push every chart to a throwaway local OCI registry on port 5001
	docker run -d --rm --name hpc-registry -p 5001:5000 registry:2
	sleep 3
	./scripts/publish-charts.sh oci://localhost:5001/charts --plain-http
	docker rm -f hpc-registry

policy-test:     ## admission tests against the platform-dev guardrails (needs Kyverno, see docs/14; Harbor cases docs/16)
	./tests/policy-tests.sh

rbac-test:       ## developer access tests in platform-dev (needs gitops/team-access.yaml, see docs/15)
	./tests/rbac-tests.sh

ci-policy-test:  ## admission tests for platform-ci pods (needs Kyverno and policies/ci-pod-security.yaml, see docs/16)
	./tests/ci-policy-tests.sh

slo-test:        ## unit-test the SLO recording rules and burn-rate alerts with promtool (needs docker, see docs/17)
	./tests/slo-tests.sh

monitoring:      ## install the verified kube-prometheus-stack and the SLO dashboard into ns monitoring (see docs/17)
	./cluster/monitoring/install.sh
	kubectl apply -f cluster/monitoring/dashboards/slo.yaml

falco:           ## install the verified Falco + Falcosidekick with the platform rules into ns falco (see docs/18)
	./cluster/falco/install.sh

falco-rules:     ## validate the platform Falco rules with the pinned Falco image, no warnings (needs docker, see docs/18)
	./tests/falco-rules-check.sh

falco-test:      ## runtime detection tests: each platform rule fires, normal work stays quiet (needs Falco, see docs/18)
	./tests/falco-tests.sh

dr-store:        ## start the off-cluster S3 store (SeaweedFS on the host) with one scoped key per backup (see docs/19)
	./cluster/dr/s3-store.sh

dr:              ## install etcd, Vault and Harbor DB backup CronJobs and Velero with its schedules (needs dr-store, see docs/19)
	./cluster/dr/install.sh

etcd-restore-test: ## restore the newest etcd backup into a throwaway etcd and check the cluster's keys (needs docker, see docs/19)
	./tests/etcd-restore-test.sh

vault-restore-test: ## restore the newest Vault snapshot into a throwaway Vault and compare a secret (needs docker, see docs/19)
	./tests/vault-restore-test.sh

harbor-restore-test: ## restore the newest Harbor DB dump into a throwaway PostgreSQL and compare with live (see docs/19)
	./tests/harbor-restore-test.sh

velero-drill:    ## back up ns drtest, delete it, restore it and verify the data's hash chain (needs dr, see docs/19)
	./tests/velero-drill.sh

node-failure-drill: ## power off minikube-m02, record what Kubernetes does, then recover it (disruptive, see docs/19)
	./tests/node-failure-drill.sh

compliance:      ## harden the nodes (encryption at rest, audit log, kubelet TLS), label namespaces, Harbor NetworkPolicies; re-run after minikube start (see docs/20)
	./cluster/compliance/harden-control-plane.sh
	kubectl apply -f gitops/namespaces.yaml
	./cluster/compliance/label-addon-namespaces.sh
	kubectl apply -f cluster/harbor/network-policies.yaml

cis:             ## CIS Kubernetes Benchmark with kube-bench on every node; evidence in ~/compliance-reports (see docs/20)
	./cluster/compliance/run-kube-bench.sh

compliance-test: ## prove each control against the live cluster, then gate the CIS results on the exception register (see docs/20)
	./tests/compliance-tests.sh

cis-gate-test:   ## offline tests of the CIS gate (run in CI)
	./tests/cis-gate-tests.sh

appsec: deps     ## application security gates: gitleaks, Semgrep, zizmor, Checkov, Trivy fs (needs docker, see docs/21; GATES="sast secrets" for some)
	helm dependency build docs/solutions/web > /dev/null   # Checkov renders this chart too
	./scripts/appsec-scan.sh $(GATES)

appsec-test:     ## prove each appsec gate fails on a planted problem, and every suppression has a reason and review date (run in CI)
	./tests/appsec-tests.sh

logging:         ## install Loki (SIEM rules) and Alloy, the Grafana data source and SIEM dashboard (needs monitoring, see docs/22)
	./cluster/logging/install.sh

siem-rules-test: ## unit-test the SIEM detections in a throwaway Loki: each fires on its attack, none on look-alikes (needs docker, run in CI)
	./tests/siem-rules-test.sh

redaction-test: ## run the log pipeline's credential redaction over tests/redaction/cases.tsv with the pinned Alloy (needs docker, run in CI)
	./tests/redaction-test.sh

siem-test:       ## live SIEM tests: real attacks on the lab cluster raise the expected alerts in Alertmanager (needs logging, see docs/22)
	./tests/siem-tests.sh

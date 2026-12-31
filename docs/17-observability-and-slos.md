# 17. Observability and SLOs

Chapters 13–16 control what is allowed to run. This chapter is about whether it is working. "The pods are Running" says nothing about users: in the test below, both services passed every health check while 30% of their requests failed. The fix is to measure what users get, agree what is good enough (a **service level objective**), and alert on the rate at which the allowed failures are being used up, not on every error.

What this chapter adds:

- Prometheus, Alertmanager and Grafana (kube-prometheus-stack), installed only after the chart's signature checks out;
- request metrics in both services: count, status and latency per route;
- in the library chart, a ServiceMonitor, SLO recording rules and burn-rate alerts that any service turns on with values;
- alert routing: a fast burn pages someone, a slow burn opens a ticket, and you never get both;
- unit tests for the alert rules (promtool), run in CI;
- a live drill on the lab cluster, with the findings from it.

```text
 platform-obs (or platform-dev)                                 monitoring
 ┌───────────────────────────────────────────────┐   scrape   ┌──────────────────────────────────────────┐
 │ backend-api  /metrics  http_requests_total ◄──┼────────────┤ Prometheus v3.17.0                       │
 │ node-api     /metrics  http_request_duration  │  every 15s │  recording rules  slo:sli_error:ratio_*  │
 │                                               │            │  alert rules      SLOErrorBudgetBurn*    │
 │ ServiceMonitor  ┐ rendered by platform-lib    │            │        │                                 │
 │ PrometheusRule  ┘ when monitoring is enabled  │            │        ▼                                 │
 │ NetworkPolicy: admits Prometheus on port http │            │ Alertmanager v0.35.1                     │
 └───────────────────────────────────────────────┘            │  critical -> "page", others -> "ticket"  │
                                                              │  fast burn inhibits slow burn            │
                                                              │ Grafana 13.4.1: "Platform / Service SLOs"│
                                                              └──────────────────────────────────────────┘
```

| Piece | Where | Owner |
|---|---|---|
| kube-prometheus-stack 96.13.1 | ns `monitoring`, [`cluster/monitoring/install.sh`](../cluster/monitoring/install.sh), [`values.yaml`](../cluster/monitoring/values.yaml) | platform |
| SLO dashboard | [`cluster/monitoring/dashboards/slo.yaml`](../cluster/monitoring/dashboards/slo.yaml) | platform |
| Metrics in the services | [`apps/backend-api/app.py`](../apps/backend-api/app.py), [`gunicorn.conf.py`](../apps/backend-api/gunicorn.conf.py), [`apps/node-api/server.js`](../apps/node-api/server.js) | service teams |
| ServiceMonitor, recording rules, alerts | [`charts/platform-lib/templates/_monitoring.tpl`](../charts/platform-lib/templates/_monitoring.tpl) | platform |
| Objectives per service | `monitoring.slo` in each service's values | service teams |
| Alert rule tests | [`tests/slo-tests.sh`](../tests/slo-tests.sh), [`tests/slo/`](../tests/slo/) | platform |

## 1. Installing the stack

The monitoring stack runs with wide read access to the cluster, so it gets the same treatment as Tekton and Harbor in chapter 16: check what you install before you install it.

**The chart.** The prometheus-community charts are published with a Helm provenance file (`.prov`), a PGP signature over the chart's checksum. [`install.sh`](../cluster/monitoring/install.sh):

1. downloads the chart and its `.prov` from the GitHub release, not from a mirror;
2. compares the chart's sha256 with the one pinned in the script;
3. imports the pinned public key ([`prometheus-community.gpg`](../cluster/monitoring/prometheus-community.gpg)) into a throwaway GnuPG home, and refuses it unless the fingerprint is `E2F102EFA9ACD882585BFE1A27252B168248743B`;
4. runs `helm verify --keyring`, which checks the signature and the chart hash;
5. only then runs `helm upgrade --install`.

```text
chart 96.13.1: checksum ok
Signed by: Prometheus Community Helm Charts
Chart Hash Verified: sha256:594894a3bfb9514a334ba3eeafc60946fc7ea546692369ff65c78fd62b5ce32c
```

The key was cross-checked on keyserver.ubuntu.com. The same chart is also published as an OCI artifact, but that copy is **not signed**, so the script uses the release download.

**The images.** All nine are pinned by digest in `values.yaml`, so a re-pushed tag can't change what runs. Only kube-state-metrics is signed (by the Kubernetes release team, keyless). That signature was verified; the rest have nothing to verify. Trivy results are in section 9.

**Settings that matter on a small cluster:**

| Setting | Why |
|---|---|
| `kubeEtcd`, `kubeScheduler`, `kubeControllerManager`, `kubeProxy` disabled | on minikube they listen on localhost only, so the targets would be down and their alerts would fire forever |
| Prometheus `retention: 3d`, `retentionSize: 2GB`, limit 1536Mi | the longest SLO window is 3 days; keeping more costs memory and disk for nothing |
| `*SelectorNilUsesHelmValues: false` | Prometheus picks up ServiceMonitors and PrometheusRules from every namespace, not only ones labelled for this Helm release. Without it, a service's monitoring objects are silently ignored |
| Grafana admin from a Secret (`existingSecret`) | the password is generated by `install.sh` into `~/.monitoring-lab/grafana.env` (mode 600) and never appears in values or in git |
| Grafana memory limit 512Mi | 256Mi was OOMKilled twice during the first start, while it migrated its database. It runs at about 160Mi afterwards |
| Grafana sidecar `searchNamespace: ALL` | a dashboard ConfigMap labelled `grafana_dashboard: "1"` is loaded from any namespace, so a team can ship its dashboard next to its service |
| Namespace `monitoring` at Pod Security `privileged` (warn and audit at `restricted`) | node-exporter reads the host's `/proc` and `/sys` and uses the host network. It's the only workload that needs this, and the namespace says so in [`gitops/namespaces.yaml`](../gitops/namespaces.yaml) |

## 2. Instrumenting the services

An SLO can only be as good as its metric. Both services now expose the two series every HTTP SLO needs:

```text
http_requests_total{method, route, code}                 counter
http_request_duration_seconds_bucket{method, route, le}  histogram, buckets 5ms … 5s, one at 0.3s
```

Choices you'll be asked to defend:

- **`route` is the route pattern, not the URL.** `/api/users/:id`, not `/api/users/42`. Every distinct label value is a new time series held in memory. A label taken from the raw URL lets anyone with `curl` create unlimited series and take Prometheus down. Paths that match no route are counted as `unmatched`.
- **Probe and scrape traffic is labelled, then excluded from the SLO.** `/health`, `/ready` and `/metrics` are recorded (you still want to see them), but the SLO selector drops them. Kubelet probes every few seconds, always succeed, and would dilute the error ratio: at low traffic they can hide an outage completely.
- **A bucket boundary at the latency threshold.** A histogram can only tell you "faster than 0.3 s" exactly if 0.3 is one of its `le` boundaries. Anywhere else, it's interpolation.
- **Fault injection, off by default.** `FAULT_RATE` (share of requests that return 500) and `FAULT_DELAY_SECONDS` exist so the alerts can be proven on a real cluster (section 7). Probes are exempt, so Kubernetes keeps the pods running while users see errors. That's the situation SLO alerts exist for.

node-api writes the Prometheus text format itself (about 60 lines, no new dependency). backend-api uses `prometheus-client`, and that needed one more piece, described next.

### Finding 1: half the requests were missing

The first test of backend-api sent 40 requests, and the scrape showed 20. gunicorn runs two worker processes, each with its own copy of the counters, and each scrape reaches whichever worker accepts the connection. Every scrape reported one worker's numbers, and the totals jumped up and down between scrapes.

The fix is prometheus-client's **multiprocess mode**. Each worker writes its counters to files in a shared directory (`PROMETHEUS_MULTIPROC_DIR=/tmp/prometheus`, set in the Dockerfile; `/tmp` is the one writable path on the read-only root filesystem), and `/metrics` adds them all up. [`gunicorn.conf.py`](../apps/backend-api/gunicorn.conf.py) empties the directory at start-up, so stale files from an earlier run aren't counted again, and marks dead workers.

A second trap came with it. gunicorn loads `./gunicorn.conf.py` automatically, even without `--config`. The local test, which doesn't set the variable, crashed with a `KeyError`. Both hooks now do nothing unless the variable is set.

## 3. From the chart: ServiceMonitor, NetworkPolicy, rules

A service turns monitoring on in its values. Nothing new to template:

```yaml
monitoring:
  enabled: true            # ServiceMonitor, and Prometheus admitted by the NetworkPolicy
  path: /metrics
  interval: 30s
  prometheusNamespace: monitoring
  slo:
    enabled: true          # recording rules and burn-rate alerts
    availability: 99.5     # % of requests that must not be a 5xx
    latency:
      threshold: 0.3       # seconds; must be one of the histogram's bucket boundaries
      target: 99           # % of requests that must be faster than the threshold
```

The schema refuses an objective of 100% (no error budget, so nothing to alert on), anything below 90%, a latency threshold of 0, a path without a leading `/`, an interval that isn't a duration, and misspelt keys. The tests in `tests/run-tests.sh` cover each of these.

What the library renders:

- **ServiceMonitor** for the `http` port. The Prometheus Operator turns it into scrape config; nobody edits Prometheus' configuration by hand.
- **NetworkPolicy rule** admitting pods labelled `app.kubernetes.io/name: prometheus` from the `monitoring` namespace, on port `http` only. Without it, a cluster that enforces NetworkPolicy would quietly drop every scrape. (minikube's default CNI, kindnet, does enforce NetworkPolicy: chapters 18 and 20 test it. An earlier version of this page said it didn't. Either way, the rule is rendered and tested rather than left to be noticed.)
- **PrometheusRule** with recording rules for both SLIs over seven windows (5m, 30m, 1h, 2h, 6h, 1d, 3d), the objective as a series, and two alerts per SLO.

Older service charts keep working. The library reads `monitoring` with `dig "enabled" false (.Values.monitoring | default dict)`, so a chart written before this key existed renders exactly as before. A library chart is a dependency of every service, so a new key has to be optional ([chapter 3](03-library-chart.md)).

### The SLI as PromQL

The error ratio is recorded once per window. Alerts and dashboards read the recorded series instead of repeating the arithmetic:

```promql
# availability: share of requests answered with a 5xx
(sum(rate(http_requests_total{namespace="platform-obs",service="platform-backend-api",route!~"/health|/ready|/metrics",code=~"5.."}[1h])) or vector(0))
/
sum(rate(http_requests_total{namespace="platform-obs",service="platform-backend-api",route!~"/health|/ready|/metrics"}[1h]))

# latency: share of requests slower than 0.3 s
1 - (
  sum(rate(http_request_duration_seconds_bucket{…,le="0.3"}[1h]))
  /
  sum(rate(http_request_duration_seconds_count{…}[1h]))
)
```

Every recorded series carries `slo`, `service` **and `namespace`**. Without the namespace, two releases with the same name in different namespaces (dev and a drill, say) write the same series and overwrite each other's numbers. The test suite checks that every alert selects its own namespace.

## 4. SLOs and error budgets

An objective of 99.5% availability means 0.5% of requests may fail. That 0.5% is the **error budget**. Over 30 days, at a constant rate, it lasts exactly 30 days.

The **burn rate** is how fast you are spending it:

```text
burn rate = observed error ratio / allowed error ratio

0.5% errors  -> burn rate 1    -> budget lasts 30 days   (fine: that's what it's for)
7.2% errors  -> burn rate 14.4 -> budget gone in ~2 days (someone must act now)
```

That changes the question from "are there errors?" (there always are) to "at this rate, do we break the promise before the month ends?". The budget is also a decision tool. While budget is left, the team ships. When it's gone, risky changes wait and reliability work comes first. Both sides agreed to that in advance, so it's not an argument during an incident.

## 5. Alerts: multiwindow, multi-burn-rate

One threshold on one window is either too noisy or too slow. The rules follow the Google SRE Workbook (chapter 5, "Alerting on SLOs"):

| Alert | Severity | Fires when both windows are above | Budget used before it fires | Who |
|---|---|---|---|---|
| `SLOErrorBudgetBurnFast` | critical | 14.4x over 1h **and** 5m | 2% in an hour | page the on-call engineer |
|  |  | or 6x over 6h **and** 30m | 5% in 6 hours |  |
| `SLOErrorBudgetBurnSlow` | warning | 3x over 1d **and** 2h | 10% in a day | ticket for the team |
|  |  | or 1x over 3d **and** 6h | 10% in 3 days |  |

- **The long window** makes it significant: a 30-second blip can't page anyone.
- **The short window** makes it current. Once the problem is fixed, the alert clears within minutes instead of waiting for the hour-long average to come down. Without it, a page would keep firing for an hour after the fix.
- `for: 2m` on the page and `for: 15m` on the ticket add a little protection against a single bad scrape.
- The thresholds stay as arithmetic in the rule, `> (14.4 * (1 - 99.5 / 100))`, rather than a number Helm computed. Helm renders floats unreliably (section 8, finding 4). PromQL does the division correctly, and the rule reads like the table.

## 6. Routing: page or ticket, never both

A fast burn also satisfies the slow burn's conditions. Without help, one incident sends a page and opens a ticket. In [`cluster/monitoring/values.yaml`](../cluster/monitoring/values.yaml):

```yaml
inhibit_rules:
  - source_matchers: [alertname = SLOErrorBudgetBurnFast]
    target_matchers: [alertname = SLOErrorBudgetBurnSlow]
    equal: [namespace, service, slo]        # only the same SLO of the same service
route:
  group_by: [namespace, alertname, service]
  receiver: ticket                          # default: the team's queue
  routes:
    - receiver: "null"
      matchers: [alertname = Watchdog]      # always firing: proves the alert path works end to end
    - receiver: page
      matchers: [severity = critical]
```

`equal` matters. Without it, a fast burn on backend-api would silence a slow burn on node-api.

The receivers here are named but empty, because the lab has no pager. In production, `page` would be PagerDuty or Opsgenie and `ticket` a Jira or Slack integration. The routing, inhibition and grouping are what you test, and the Alertmanager API shows which receiver every alert reached.

## 7. Testing alerts before they reach production

An alert rule that never fires looks exactly like a healthy service. So the rules have unit tests. [`tests/slo-tests.sh`](../tests/slo-tests.sh) renders the PrometheusRule from the chart, extracts its rule groups, and runs `promtool check rules` and `promtool test rules` in the pinned Prometheus image. The tests ([`tests/slo/backend-api.test.yaml`](../tests/slo/backend-api.test.yaml)) feed synthetic series and assert what fires and when:

| Test | Expected |
|---|---|
| 10% errors for an hour | page fires (and the ticket, which Alertmanager inhibits) |
| 2% errors for a day | ticket only, no page |
| 0.4% errors (within budget) | nothing fires |
| failing `/health`, `/ready` and `/metrics` | ignored by the SLO |
| 20% of requests slower than 0.3 s | latency page |
| a 10-minute outage | page at 70 and 90 minutes, cleared at 105 (the 30-minute short window going clean) |
| recorded 1h ratio with 10% errors | exactly 0.1, labelled with `slo`, `service` and `namespace` |
| no 5xx at all | availability reads 0, not "no data" (finding 5) |

```bash
make slo-test      # 20 rules found, SUCCESS
```

CI runs it on every push, next to `tests/run-tests.sh` and a kubeconform check of the platform chart with monitoring switched on for both services.

Two of the tests were wrong when first written, and the rules were right. I expected the fast burn to page **without** the ticket, and the page to clear as soon as the errors stopped. The ticket fires too, which is what led to the inhibit rule in section 6. The page clears only when the 30-minute window is clean, because a 10-minute outage is a 6x burn over 30 minutes. Writing the test is how you find out what your alert actually does.

## 8. The drill

On the lab cluster, 30 December 2026, with images built by the Tekton pipeline from this branch and signed by Chains (chapter 16):

```bash
kubectl create namespace platform-obs
kubectl label ns platform-obs pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.37 policy.platform/signed-images=required
# copy the Harbor pull secret without printing it
kubectl get secret harbor-pull -n platform-dev -o json \
  | jq '{apiVersion,kind,type,data,metadata:{name:.metadata.name,namespace:"platform-obs"}}' \
  | kubectl apply -f -

helm upgrade --install platform charts/platform -n platform-obs --wait -f - <<'EOF'
global:
  environment: dev
  imageRegistry: harbor.harbor.svc.cluster.local/platform
  imagePullSecrets: [{name: harbor-pull}]
backend-api:
  image: {tag: b5dc7861906f}
  monitoring: {enabled: true, interval: 15s, slo: {enabled: true}}
node-api:
  image: {tag: b5dc7861906f}
  monitoring: {enabled: true, interval: 15s, slo: {enabled: true}}
EOF
```

`imagePullSecrets` is new in this version of the library. It takes the names of Secrets that already exist in the namespace, either globally from the umbrella (next to `global.imageRegistry`) or per service. Duplicates are dropped. The chart never sees the credentials themselves.

**Traffic.** The namespace's NetworkPolicy admits only pods from the same namespace (and Prometheus), and only signed images run there. So the load generator is a pod in `platform-obs` running the signed backend-api image's Python, under the `restricted` profile. A load generator in another namespace would be refused by that NetworkPolicy, which kindnet enforces (chapter 20, section 6.2). It sends about 10 requests a second to each service.

**What was checked:**

| Check | Result |
|---|---|
| Kyverno admits the Harbor images | yes: both Chains-signed |
| Prometheus targets | 4 of 4 `up` |
| Traffic counted per route, probes separate | `/`, `/info`, `/api/users` about 4.9 req/s each; `/health`, `/ready`, `/metrics` labelled and excluded |
| `le="0.3"` and `le="1.0"` buckets present in Prometheus 3 | yes (finding 3) |
| recorded `slo:` series | all 7 windows × 2 SLOs × 2 services, plus objectives |
| Grafana dashboard | loaded from the ConfigMap; every panel query returns data through Grafana's API |

**The fault.** At 13:38:37 UTC:

```bash
kubectl set env deploy/platform-backend-api -n platform-obs FAULT_RATE=0.3
```

| Time (UTC) | 5m error ratio | 1h error ratio | Prometheus | Alertmanager |
|---|---|---|---|---|
| 13:41:16 | 14.1% | 8.9% | Fast and Slow pending | — |
| 13:41:38 | | | **Fast firing** (from `ALERTS_FOR_STATE`) | |
| 13:43:02 | 22.6% | 12.0% | Fast firing, Slow pending | Fast active → receiver **`page`** |
| 13:54:38 | | | **Slow firing** (pending since 13:39:38, `for: 15m`) | |
| 13:55:31 | 29.8% | 22.8% | Fast and Slow firing | Fast active → `page`; **Slow `suppressed`** (receiver `ticket`), `inhibitedBy` = the Fast alert's fingerprint `30ce9043767be7df` |

Prometheus' `ALERTS_FOR_STATE` shows the page went pending at 13:39:38 and so fired at 13:41:38, **3 minutes after the fault**: one minute for the 5-minute window to cross 7.2%, then `for: 2m`. Twelve minutes later the slow burn fired too, as the promtool test predicted, and Alertmanager held it back: one incident, one page, no ticket. Meanwhile both pods stayed `Running` and `Ready`, and every probe passed. Grafana showed a burn rate of 28x against the page line at 14.4, and 86% good requests.

**The recovery.** At 13:56:59 the fault was removed (`kubectl set env … FAULT_RATE-`).

| Time (UTC) | What happened |
|---|---|
| 14:04 | 5m error ratio back to 0, and the page **still firing** |
| 14:24:40 | page cleared, 27.7 minutes after the fix: the 30m ratio fell below 3% (6 × 0.5%), so the 6h/30m branch stopped matching |
| 14:29 | the slow-burn alert is now **active** and routed to `ticket`: with the page gone, nothing inhibits it any more |

Both are what the rules say, and both surprise people. The 14.4x branch clears within 5 minutes of a fix, but a big enough incident also trips the 6x branch, and that one waits for 30 clean minutes. Don't silence a page that is "only" lingering: it clears by itself, and silencing it hides a relapse. Then the ticket appears as the page clears and stays open for hours (the 6h window still read 9.9%). That's the intended hand-over: the emergency is over, and the budget spent is now a work item for the team (step 6 of the runbook). A team that doesn't know this will think the ticket is a second incident.

`kubectl set env` changes the Deployment behind Helm's back. That's fine in a drill namespace. In `platform-dev`, Argo CD's self-heal would revert it within seconds, so a drill there goes through a values change in git, or self-heal is paused for the drill and the pause is announced.

### Promoting dev (release v0.3.0)

The same order as chapter 9, for the same reason. Chart 0.2.0's schema refuses the `monitoring` key, so values that turn it on must not reach dev before the chart that knows it.

1. Apply the AppProject from `main`. **The live project didn't allow ServiceMonitor or PrometheusRule yet.** Merging `gitops/project.yaml` doesn't change the cluster, because the gitops objects are applied by hand. Argo CD would have refused the sync.
2. Apply the ApplicationSet at `chartVersion: 0.3.0`. Dev rolled to the signed 1.1.0 images with monitoring still off. The image pulls took about 10 minutes on this connection, and the old pods kept serving throughout (`maxUnavailable: 0`). The running digests match the ones the v0.3.0 workflow signed.
3. Merge `environments/dev.yaml` (monitoring and SLOs on). Argo CD synced it within a minute: 2 ServiceMonitors, 2 PrometheusRules, 5 of 5 targets up, all four rule groups healthy.

CI caught a gap first: the kind job installs with `dev.yaml`, and the kind cluster didn't know the ServiceMonitor and PrometheusRule kinds. It now applies those two CRDs from the chart archive that `install.sh` verifies, checked against the same SHA-256, and confirms the four objects exist.

**What an idle service looks like.** Dev has no users, only probes, and the SLO ignores probes. So the error ratios are empty, or `NaN` (0 ÷ 0) once a counter exists but hasn't moved in the window. After 30 requests to a new route, node-api read `NaN`: the route's series was born holding 30, and `rate()` saw no increase (finding 7). A `NaN` never satisfies `>`, so no traffic never pages. On the dashboard it means "no traffic", not "no errors" and not "broken".

## 9. Findings

1. **One gunicorn worker per scrape** (section 2). Half the requests were missing until multiprocess mode was on. Any pre-fork server (gunicorn, uWSGI, Puma, PHP-FPM) has the same problem. Test by counting: send N requests, then check that the counter rose by N.
2. **Grafana OOMKilled at 256Mi** during its first start (database migrations). Raised to 512Mi; steady state is about 160Mi. Set limits from what you measure at start-up, not at rest.
3. **Prometheus 3 normalises `le`.** A bucket exported as `le="1"` is stored as `le="1.0"`, so a selector `le="1"` silently matches nothing and the latency SLI reads "no data". The chart renders whole-number thresholds as `1.0`, and a test covers it.
4. **`helm --set` and floats.** `--set monitoring.slo.latency.threshold=0.3` passes a string, and Helm's float formatting of computed values isn't stable. Objectives stay literal in the rules and PromQL does the arithmetic. The tests use `-f values.yaml`.
5. **No errors looked like no data.** In the drill, the availability series didn't exist at all, only latency. Until the first 5xx there is no series with `code=~"5.."`, so the numerator is empty and so is the ratio. The alerts couldn't fire on it (nothing to compare), and the dashboard's budget panel was blank exactly when everything was fine, which teaches people to ignore it. Fixed with `or vector(0)` on the numerator. With no traffic at all, the denominator is still empty and the ratio stays empty, which is the right answer there. The promtool tests had all included some errors, so they missed it. A new test covers zero errors, and fails without the fix.
6. **A library change broke a chart nobody was looking at.** The exercise solution (`docs/solutions/web`) used library 0.2.0. Bumping it to 0.3.0 gave `nil pointer evaluating interface {}.enabled`, because that chart has no `monitoring` key. Reading new keys with `dig` and a default fixed it. Run the tests for every chart that depends on the library, not only the ones you changed.
7. **A known limit, not hit in the drill: the first increment of a new series is invisible.** prometheus-client creates the `code="500"` series at the first 500, with value 1. `rate()` sees no increase until the second, so each service loses its first few errors per label combination. For burn rates over 5 minutes or more, at real traffic, it doesn't matter. For rare, critical events, pre-create the series at 0, or alert on the counter itself.
8. **The CI step I added validated nothing, and an old one broke.** The new kubeconform step passed a service's values file to the umbrella chart, whose schema refuses the unknown top-level key, so the step could never have passed. A local run caught it before CI did. Then the kind job failed on the first push. It built `backend-api:1.0.1` by hand, the charts now asked for `1.1.0`, and the install timed out waiting for images that didn't exist. The kind job and `make images` now read the tag from each chart's `values.yaml`, as the publish job already did. A version written in two places will drift; read it from one.

### Risk acceptance: the monitoring images

Scanned with the pipeline's gate (Trivy, fixable High and Critical):

| Image (by digest) | Fixable Critical | Fixable High |
|---|---|---|
| `grafana` 13.4.1-distroless | 0 | 85 |
| `alertmanager` v0.35.1-distroless | 0 | 14 |
| `prometheus` v3.17.0-distroless | 0 | 12 |
| `node-exporter` v1.13.1-distroless | 0 | 6 |
| `prometheus-operator`, `prometheus-config-reloader` v0.96.0 | 0 | 0 |
| `kube-state-metrics` v2.21.0, `k8s-sidecar` 2.20.1, `kube-webhook-certgen` 1.11.4 | 0 | 0 |

These are distroless images, so there is no OS layer to blame. Almost every High is in the **Go standard library** the binary was compiled with (Grafana 70 of 85, Prometheus 10 of 12, Alertmanager 10 of 14, node-exporter 5 of 6), the rest mostly `golang.org/x/net`. Only the publisher can fix that, by rebuilding with a newer Go; there is nothing to patch on our side. These are the versions chart 96.13.1 ships. Chapter 16's pipeline would refuse four of these images. The same rule applies: a component the platform depends on doesn't get a laxer standard without a decision. **Accepted for the lab until the next release of each, then rescan.** Grafana's 85 deserve more: it holds credentials for its data sources and is the one component people log in to. In production: no anonymous access, SSO only, not exposed outside the cluster, and a ticket with an owner and a date.

## Runbook: SLO burn

`SLOErrorBudgetBurnFast` (page) or `SLOErrorBudgetBurnSlow` (ticket) links here.

1. **Is it real?** Open Grafana → *Platform / Service SLOs*, choose the namespace and service from the alert's labels. Look at *Requests per second by status code* and *Latency*. A burn with almost no traffic can be three failed requests out of ten; it still counts, but the urgency is lower.
2. **What changed?** Most incidents follow a change.
   ```bash
   helm history <release> -n <namespace>
   kubectl rollout history deploy/<service> -n <namespace>
   kubectl get events -n <namespace> --sort-by=.lastTimestamp | tail -20
   ```
   In Argo CD, check the Application's recent syncs. Check the environment variables too: `kubectl set env deploy/<service> --list -n <namespace>` (a forgotten `FAULT_RATE` looks exactly like a bug).
3. **Which requests fail?** In Prometheus:
   ```promql
   sum by (route, code) (rate(http_requests_total{namespace="<ns>",service="<svc>",code=~"5.."}[5m]))
   ```
   One route or all of them? All pods or one (`by (pod)`)? Then read that pod's logs: `kubectl logs -n <ns> <pod> --since=15m`.
4. **Stop the bleeding first, debug second.** If a release caused it: `helm rollback <release> <revision> -n <ns>`, or revert the commit in git and let Argo CD sync. One bad pod: delete it. A failing dependency: that team's on-call.
5. **Confirm.** The page clears once the short window is clean: 5 minutes for the 14.4x branch, up to 30 for the 6x branch (27.7 minutes in the drill). Watch the 5m ratio on the dashboard, not the alert. Don't silence a page that is only lingering; a silence would also hide a relapse.
6. **Afterwards.** When the page clears, the slow-burn ticket for the same SLO usually opens (the page was inhibiting it). That's expected: it's the follow-up, not a new incident. Note how much budget the incident used (*Error budget left*). If the budget is gone, the agreed policy applies: risky changes wait. Write the postmortem without blame, and add a test or an alert for whatever let it through.

A slow burn is the same steps without the urgency: find the cause this week, not tonight.

## 10. What this doesn't cover yet

| Gap | Next step |
|---|---|
| Receivers deliver nowhere | PagerDuty/Opsgenie for `page`, Jira or Slack for `ticket`, their keys from Vault via External Secrets (chapter 15) |
| Prometheus keeps 3 days, but budgets are 30 days | remote write to Thanos or Mimir for long-term SLO reports; the alerts don't need it |
| One Prometheus, no high availability | two replicas behind Alertmanager's deduplication, and a dead-man's switch: an external service that pages when `Watchdog` stops arriving |
| SLOs written by hand per service | generate them with Sloth or Pyrra from an SLO spec, if the number of services grows |
| Metrics only | logs (Loki) and traces (OpenTelemetry, Tempo), linked by trace ID, so the runbook's step 3 leads straight to the failing request |
| Grafana admin is a local password | SSO (OIDC) for people; admin for break-glass only |
| Monitoring images carry fixable Highs | rescan on each release; see the risk acceptance above |
| Who watches the monitoring namespace? | Kyverno admission for the stack's images too, once their publishers sign them |

## Interview questions

**What's the difference between an SLI, an SLO and an SLA?**
The SLI is the measurement: here, the share of requests that aren't a 5xx, and the share faster than 300 ms. The SLO is the target the team sets for it: 99.5% over 30 days. The SLA is a contract with customers, with consequences if broken. It's normally looser than the SLO, so you find out before the customer does.

**Why alert on burn rate instead of error rate?**
Because some errors are allowed: that's the budget. A fixed error threshold either pages for blips that don't threaten the objective, or stays quiet during a slow leak that will. The burn rate asks the question that matters: at this rate, do we break the objective before the period ends? 14.4x over an hour means 2% of the month's budget gone in that hour, about 2 days to zero.

**Why two windows per alert?**
The long one proves it's significant, the short one proves it's still happening. Long only: the alert stays on for an hour after the fix. Short only: it pages for every spike. Both must be above the threshold.

**Your pods are all Running and Ready, and users are getting errors. How?**
Probes test what you point them at, usually `/health`, which doesn't touch the database or the code paths users hit. I reproduced it: 30% errors, every probe passing. That's why the SLO is measured on user traffic with probes excluded, and why a page comes from the SLO, not from pod status.

**Half your requests are missing from the metrics. Where do you look?**
At the process model. gunicorn had two workers, each with its own counters, and each scrape reached one of them. Multiprocess mode, where the workers share counter files, fixed it. I found it by counting: send 40 requests, expect the counter to rise by 40.

**What breaks if you label metrics with the URL?**
Cardinality. Each distinct value is a new series in memory, so `/api/users/1` to `/api/users/1000000` is a million series, and anyone with curl can do it. Use the route pattern, and put unmatched paths in one bucket.

**How do you know an alert rule works before it fires for real?**
Unit tests with promtool: synthetic series in, expected alerts out at given times. Mine cover a fast burn, a slow burn, within-budget errors, failing probes, latency, recovery and zero errors. Two of my expectations were wrong and the rules were right, which I'd never have found by reading them. Then a drill on a real cluster: inject faults, watch the alert arrive at the right receiver.

**A fast burn pages and also opens a ticket. Fix it?**
An Alertmanager inhibit rule: the fast-burn alert suppresses the slow-burn one for the same namespace, service and SLO. `equal` keeps it from silencing other services. Verified through the Alertmanager API, where the slow alert shows as suppressed, inhibited by the fast one.

**You fixed the problem, and the page is still firing 20 minutes later. Why?**
A big incident trips the 6x branch as well as the 14.4x one, and the 6x branch needs its 30-minute window to come clean. In my drill the error ratio was 0 within 5 minutes of the fix, and the page cleared after 27.7. I watch the short-window ratio to confirm the fix, and leave the page alone: silencing it would hide a relapse. When it clears, the slow-burn ticket opens, because the page was inhibiting it. That's the follow-up on the budget spent, not a new incident.

**Your SLO dashboard is blank. Is the service broken?**
Possibly the reverse. Mine was blank because there were no errors: no 5xx series existed, so the ratio had no numerator. `or vector(0)` makes zero errors read as zero. A dashboard that is blank when things are fine teaches people to ignore it.

**How do you keep a shared library chart from breaking teams when you add features?**
New keys are optional, read with `dig` and a default, and off by default. Every chart that depends on the library is rendered in CI, including the exercise solution, which is the one that caught the `nil pointer` when I added monitoring.

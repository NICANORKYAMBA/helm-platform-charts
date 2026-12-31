# 22. Centralised logging and a SIEM

Chapter 18 detects what happens *inside* containers (Falco). Chapter 20 records every request to the Kubernetes API (the audit log). Both produced evidence that nobody could search: Falco's events sat in two pods' logs, gone at the next restart, and the audit log was a 100 MB file, readable by root, on one node. Neither could answer the questions an investigation starts with: *who listed every Secret last night? which token was used from outside the cluster? did anyone open a shell in that pod before Falco fired?*

This chapter ships every log in the cluster to one store, makes it searchable, and runs detection rules over it: a small **SIEM** (security information and event management).

```text
  every node                              ns log-shipper (privileged)       ns logging (restricted)
  ┌───────────────────────────────┐       ┌──────────────────────────┐       ┌──────────────────────────┐
  │ /var/log/pods/*/*/*.log       │──────►│ Grafana Alloy            │──────►│ Loki 3.6                 │
  │   (every container's stdout,  │ read- │  one pod per node        │ push  │  stores 30 days          │
  │    Falco's events included)   │ only  │  parse, redact secrets,  │ :3100 │  ruler: 9 detections,    │
  │ /var/log/kubernetes/audit/    │──────►│  label, timestamp        │       │  every minute            │
  │   (API audit log, control     │       └──────────────────────────┘       └────────────┬─────────────┘
  │    plane only)                │                                              query    │  alerts
  └───────────────────────────────┘                                     ┌─────────────────┴──────────┐
                                                                        ▼                            ▼
                                                                  Grafana (ns monitoring)     Alertmanager
                                                                  "Platform / SIEM" dashboard  page / ticket
                                                                  Explore: LogQL search        (chapter 17)
```

| Part | Tool | Job |
|---|---|---|
| Shipper | Grafana Alloy v1.23.0 (chart 1.17.0), a DaemonSet | reads each node's log files, redacts credentials, adds labels, sends to Loki |
| Store and rule engine | Loki 3.6.21 (chart 7.8.0), single binary | indexes labels, stores compressed log chunks for 30 days, runs LogQL alerting rules |
| Search and dashboard | Grafana (chapter 17) | Loki data source, the "Platform / SIEM" dashboard |
| Alert routing | Alertmanager (chapter 17) | critical pages, warning opens a ticket |
| Pipeline health | Prometheus (chapter 17) | alerts when Loki or a shipper is down: the SIEM can't report its own absence |

Measured on the lab on 31 December 2026, an hour after install: about 14,000 audit events and 51,000 container log lines an hour (about 34 MiB uncompressed; the test runs inflate both), 30 MiB on Loki's disk, Loki using 259 MiB of memory and Alloy 102–190 MiB per node. A real attack in the live test reached Alertmanager in under a minute.

Files:

```text
cluster/logging/install.sh             verify both charts and images, test the rules, install everything (make logging)
cluster/logging/loki-values.yaml       Loki: single binary, 30-day retention, no delete API, the ruler
cluster/logging/alloy-values.yaml      Alloy: narrow read-only mounts, root with one capability, no chart RBAC
cluster/logging/config.alloy           the pipeline: discovery, parsing, redaction, labels
cluster/logging/rbac.yaml              Alloy may list and watch pods, nothing else
cluster/logging/networkpolicy.yaml     who may push to, query and be reached from the log store
cluster/logging/rules/siem-rules.yaml  the 9 detections, each with its MITRE ATT&CK technique and runbook
cluster/logging/prometheus-rules.yaml  pipeline health: Loki down, a node without a shipper, dropped lines
cluster/logging/grafana-datasource.yaml  Loki in Grafana
cluster/logging/dashboards/siem.yaml   the "Platform / SIEM" dashboard
gitops/namespaces.yaml                 log-shipper (privileged) and logging (restricted)
cluster/monitoring/values.yaml         Grafana: ConfigMaps only (finding 3), off the control-plane node (finding 5)
tests/siem-rules-test.sh, tests/siem/  make siem-rules-test: every rule against synthetic attacks and look-alikes (CI)
tests/siem-tests.sh                    make siem-test: real attacks on the cluster, end to end (21 checks)
```

## 1. Why a log pipeline is a security control

Logs are evidence. Three properties make them useful to security, and each one is a design decision here:

1. **They leave the machine they describe.** An attacker with root on a node can edit that node's files. Once a line is in Loki, on another node, behind a NetworkPolicy, editing the original changes nothing. Shipping is continuous (lines arrive within about 2 seconds), so the window to tamper before shipping is short.
2. **They are complete, and you know when they aren't.** A detection that sees nothing proves nothing if the logs stopped arriving. Two rules exist only to say the pipeline is broken (`KubeAuditLogSilent` in Loki, three more in Prometheus, section 5.3).
3. **They don't create a new risk.** A log store is read by more people than any one system it collects from. If it copies passwords from careless log lines, it becomes the easiest place to steal them. Alloy redacts credentials before they are stored (section 4), and the audit policy from chapter 20 never records a Secret's value in the first place.

What a SIEM adds on top of a log store is **detection**: queries that run continuously and raise an alert, instead of waiting for a person to search. And **correlation**: one rule that needs two sources to agree (section 5, `KubeExecFollowedByRuntimeAlert`).

## 2. Two namespaces, on purpose

The shipper and the store need very different privileges:

- **Alloy** reads files on the host: `/var/log/pods` (mode 640) and the audit log (mode 600, root). That needs `hostPath` volumes and root, so its namespace `log-shipper` is Pod Security `privileged` (warn and audit at `restricted`, so the install prints exactly what it was given).
- **Loki** needs nothing from the host: non-root (UID 10001), no capabilities, seccomp `RuntimeDefault`, no Kubernetes API token. Its namespace `logging` enforces `restricted`.

Keeping them apart means the pod with host access never holds the data, and the pod with all the data has no host access. A compromise of one doesn't give both.

How little Alloy gets:

| Need | Given | Not given |
|---|---|---|
| read container logs | `/var/log/pods`, read-only | the chart's option: all of `/var/log` |
| read the audit log | `/var/log/kubernetes/audit`, read-only | write access to either |
| read root-owned files | root with **only** `CAP_DAC_READ_SEARCH` (read any file, write none) | `DAC_OVERRIDE` (read *and* write), `privileged` |
| remember how far it read | `/var/lib/alloy` on the node | |
| find pods on its node | list and watch pods | the chart's default: every Secret and ConfigMap (finding 2) |

## 3. The pipeline

[config.alloy](../cluster/logging/config.alloy) has two inputs and one output. Read it alongside this section.

### 3.1 Container logs

`discovery.kubernetes` with a field selector `spec.nodeName=<this node>` asks the API server for the pods on this node only, so each Alloy pod sees its own node's pods. Relabelling turns pod metadata into labels and builds the file path the kubelet uses: `/var/log/pods/<namespace>_<pod>_<uid>/<container>/<restart>.log`.

Then, per line:

1. `stage.cri` parses containerd's format (`<time> <stdout|stderr> <F|P> <line>`). The time becomes the entry's timestamp, and lines the runtime split (`P`, partial) are joined.
2. `stage.drop older_than = "168h"`: a fresh Alloy reads every file on the node, months of it, and Loki refuses anything older than 7 days. Dropping here counts the lines as a decision (`loki_process_dropped_lines_total{reason="older_than_7d"}`), not as failed sends (finding 4).
3. `stage.label_drop ["filename"]`: the file path would otherwise be a label, a new stream at every container restart (finding 8).
4. Four `stage.replace` redactions (section 4).
5. For Falco's container only (`stage.match {namespace="falco", container="falco"}`): parse the JSON event, make `priority` a label (8 possible values) and `rule` structured metadata (searchable, not indexed), and set `job="falco"`.

### 3.2 The audit log

The file exists only on the control-plane node; on the worker the glob matches nothing. Each line is one JSON audit event. `stage.timestamp` uses the event's own `requestReceivedTimestamp`, so a backlog, or a restarted Alloy catching up, still lands at the right time. That matters for detections: a rule asks "how many in the last 5 minutes?" about *when it happened*, not when it was read.

### 3.3 Labels: why so few

Loki indexes **labels** and stores the text compressed and unindexed. Every distinct combination of label values is a separate stream, with its own chunks and index entries. A label with many values (a user name, a request path, a file name) multiplies the streams and the cost. So:

- Labels: `job`, `namespace`, `pod`, `container`, `node`, `stream`, `cluster`, and Falco's `priority`. All bounded.
- Everything else is extracted **at query time**: `| json user="user.username", verb="verb"`. That is LogQL's design: select a few streams by label, then filter and parse their lines.

The audit log is one stream (`{job="kube-audit", node="minikube"}`), however many users and resources it mentions.

### 3.4 Where Alloy remembers its place

Alloy records how far it has read each file in a positions file. In an `emptyDir` it would be lost at every restart: either re-reading everything (a duplicate burst) or, with "tail from end", silently skipping what was written while it was down. On the node (`/var/lib/alloy`, a `hostPath`), a restarted pod carries on exactly where it stopped. Checked after a rollout: the positions file pointed at byte 102,804,250 of the 102,855,733-byte audit log, 50 KB behind, and caught up in seconds.

## 4. Redaction before storage

Applications log things they shouldn't. Alloy rewrites these patterns before a line leaves the node:

| Pattern | Example in | Stored as |
|---|---|---|
| `Authorization: Bearer <token>` | `Authorization: Bearer eyJ...` | `Authorization: Bearer <redacted>` |
| `password`, `passwd`, `passphrase`, `pwd`, `pass` (as a whole word), `secret`, `token`, `api_key`, `client_secret`, `credential(s)`, `signature`, followed by `=` or `:` | `login ok password=hunter2`, `?pwd=x`, `X-Amz-Signature=…` | `login ok password=<redacted>` |
| the same keys as quoted JSON, up to the closing quote (values with spaces) | `{"passphrase":"correct horse"}` | `{"passphrase":"<redacted>"}` |
| the path segment after `/reset/`, `/password-reset/`, `/invite/`, `/verify/`, `/verify-email/`, `/confirm/`, `/activate/`, `/magic-link/`, `/unsubscribe/` | `GET /reset/k3x9…` | `GET /reset/<redacted>` |
| AWS access key IDs (`AKIA` / `ASIA` + 16) | `aws key AKIA...` | `aws key <redacted-aws-key>` |
| JWTs (three base64url parts starting `eyJ`) | a session token | `<redacted-jwt>` |

A detail that matters: `stage.replace` overwrites **every capture group** in the expression with the replacement. Written as `(password=)(.*)`, it would replace the key too. So the key is a non-capturing group `(?:...)` and only the value is captured.

This is a safety net, not a guarantee: a password logged with no recognisable key next to it passes through. The real fix is the application not logging it (chapter 21's code review).

The patterns are tested in both directions. [`tests/redaction-test.sh`](../tests/redaction-test.sh) (`make redaction-test`, in CI and before every install) copies the `stage.replace` blocks out of `config.alloy`, runs them in the pinned Alloy image over [`tests/redaction/cases.tsv`](../tests/redaction/cases.tsv), and compares each output line with the expected one. A credential that gets through is a leak, and a line redacted for no reason (`bypass=true`, `/api/users/42`, `"code":"200"`) is lost evidence. Dropping the `\b` from `pass` makes it fail on `bypass=` and `compass=`. The live test proves the three formats it plants are gone from Loki (section 8).

## 5. Detections

Nine LogQL alerting rules in [siem-rules.yaml](../cluster/logging/rules/siem-rules.yaml). The ruler runs them every minute, inside the Loki process, and sends firing alerts to the chapter 17 Alertmanager. `severity: critical` pages; `warning` opens a ticket.

| Alert | Fires when | Severity | MITRE ATT&CK | Runbook |
|---|---|---|---|---|
| `KubeSecretsListedClusterWide` | a person or unknown identity lists or watches Secrets across all namespaces | warning | T1552.007 Container API credentials | [22-A](#runbook-22-a-secrets-listed-cluster-wide) |
| `KubePodExec` | `kubectl exec` or `attach` into any pod | warning | T1609 Container administration command | [22-B](#runbook-22-b-pod-exec) |
| `KubeClusterAdminGranted` | a (Cluster)RoleBinding to `cluster-admin` is created or changed | critical | T1098.006 Additional container cluster roles | [22-C](#runbook-22-c-cluster-admin-granted) |
| `KubeForbiddenBurst` | 10 or more `403`s for one identity in 5 minutes | warning | T1613 Container and resource discovery | [22-D](#runbook-22-d-forbidden-burst) |
| `KubeAnonymousRequest` | any API request with no credentials | warning | T1613 | [22-D](#runbook-22-d-forbidden-burst) |
| `KubeServiceAccountTokenUsedOutsideCluster` | a service account token used from outside the pod and node networks | critical | T1550.001 Application access token | [22-E](#runbook-22-e-token-used-outside-cluster) |
| `KubeSecurityControlTampered` | an admission webhook, admission policy or Kyverno policy deleted, or Falco, Kyverno or the log pipeline removed | critical | T1562.001 Disable or modify tools | [22-F](#runbook-22-f-security-control-tampered) |
| `KubeAuditLogSilent` | no audit events for 10 minutes | critical | T1562.008 Disable or modify cloud logs | [22-G](#runbook-22-g-log-pipeline-silent) |
| `KubeExecFollowedByRuntimeAlert` | an exec into a pod **and** a Falco warning or worse from the same pod within 15 minutes | critical | T1609 | [22-H](#runbook-22-h-exec-followed-by-runtime-alert) |

How to read one:

```logql
sum by (user) (count_over_time({job="kube-audit"}                          # 1. the audit stream
  | json verb="verb", resource="objectRef.resource",                       # 2. pull out 5 fields
         ns="objectRef.namespace", user="user.username", code="responseStatus.code"
  | resource="secrets" | verb=~"list|watch" | ns="" | code=~"2.."          # 3. cluster-wide, and it worked
  | user!~"system:(kube-controller-manager|apiserver)|system:serviceaccount:(...)"   # 4. not an allowlisted controller
  [5m])) > 0                                                               # 5. any, in the last 5 minutes, per user
```

`ns=""` matches both an empty and a missing namespace: a cluster-wide request has no `objectRef.namespace`. `code=~"2.."` keeps a refused attempt out of this rule (it belongs to `KubeForbiddenBurst`).

### 5.1 Tuning on the cluster's own baseline

A rule written from a blog post fires on whatever the cluster does normally, and an alert that always fires is ignored. Before writing a threshold, the existing audit log (13 hours, 48,706 events, from chapter 20's policy) was analysed for exactly what each rule would match:

```text
  question                                     baseline (13 h)                          decision
  ───────────────────────────────────────────  ───────────────────────────────────────  ───────────────────────────────────────
  who lists Secrets cluster-wide?               9 controllers (Grafana 719 times!),      allowlist the controllers that need it,
                                                the admin 5 times                        by name. Grafana didn't: finding 3
  who gets 403s?                                admin 16, kube-system controllers 39     threshold 10 in 5 min; kube-system
                                                (during namespace deletion)              controllers excluded
  anonymous requests?                           none                                     any is an alert
  service accounts from outside?                none. From node IPs: thousands           pods reach the API from the pod network
                                                (kube-proxy masquerades pods on the      or a node IP; anything else is outside
                                                other node)
  exec?                                         the admin, 101 sessions (202 events):    count only the start of a session
                                                verb get, code 101, two events each      (finding 7)
  cluster-admin bindings?                       none                                     any is an alert
  deletes of webhooks / policies?               6, all the namespace controller          exclude it, by name
                                                cleaning a deleted namespace
```

Every allowlist entry is a named identity with a reason here, never a wildcard such as `system:serviceaccount:.*`. A wildcard would exclude exactly the stolen service account token an attacker is most likely to hold.

After install, with the cluster doing its normal work, all nine rules were healthy and quiet. The live test checks that again before every run (section 8).

### 5.2 Testing the rules without a cluster

Detection rules are code, and untested detection code fails silently: a typo in a field name doesn't error, it just never matches. [`tests/siem-rules-test.sh`](../tests/siem-rules-test.sh) runs in CI and before every install:

1. Start a throwaway Loki: the **same pinned image** as the cluster, the same rules, evaluated every 10 seconds instead of every minute.
2. **Phase "empty"**: no logs at all. Exactly one alert may fire: `KubeAuditLogSilent`. (This also proves that rule works.)
3. **Phase "attacks"**: push 57 synthetic audit events and 4 Falco events ([`tests/siem/events.py`](../tests/siem/events.py)): one attack per rule, and next to each the **closest legitimate look-alike**: an allowlisted controller listing Secrets, a namespaced list, a refused list, the end of an exec session without its start, the API server's own bootstrap binding, 9 refusals (one under the threshold), a kube-system controller's burst, the same token from a pod, a node and localhost, the namespace controller deleting policies, a Falco event below warning, one without pod metadata.
4. The set of firing alerts, with their labels, must **equal** the expected set. A missing alert is a blind spot; an extra one is a false positive. Both fail.

```text
phase empty: 9 rules healthy, exactly the 1 expected alert(s) firing
    KubeAuditLogSilent {'job': 'kube-audit'}
pushed 57 audit events and 4 Falco events
phase attacks: 9 rules healthy, exactly the 9 expected alert(s) firing
    KubeAnonymousRequest {'src': '203.0.113.9'}
    KubeClusterAdminGranted {'name': 'pwn', 'user': 'mallory'}
    KubeExecFollowedByRuntimeAlert {'target_pod': 'web-1'}
    ...
SIEM rules: all detections fire on their attack and stay quiet on the look-alikes
```

The test was itself tested: removing `external-secrets` from the allowlist made it fail with `unexpected: KubeSecretsListedClusterWide {'user': 'system:serviceaccount:external-secrets:external-secrets'}`.

It still missed one bug, which only the live test found: the synthetic Falco events didn't carry the labels the real pipeline adds, and one of those labels broke the correlation rule (finding 6). Synthetic test data must look like production data, labels included.

### 5.3 Who watches the watcher

If Loki is down, its ruler is down, and nothing pages. So the pipeline's health is in **Prometheus**, a separate system ([prometheus-rules.yaml](../cluster/logging/prometheus-rules.yaml)):

| Alert | Expression (simplified) | Catches |
|---|---|---|
| `LokiDown` | Loki StatefulSet ready replicas < 1 for 5 min | store and ruler gone |
| `LogShipperNotOnEveryNode` | Alloy DaemonSet desired − ready > 0 for 10 min | a node whose logs aren't collected |
| `LogShipperDroppingEntries` | `rate(loki_write_dropped_entries_total)` > 0 for 10 min | Loki refusing lines, or unreachable after retries |

And inside Loki, `KubeAuditLogSilent` catches the case where everything runs but the audit log stopped: auditing turned off in the API server's manifest, the file moved, or Alloy unable to read it.

### 5.4 The dashboard

"Platform / SIEM" in Grafana (uid `platform-siem`): audit events by verb, Falco events by priority, 403s by identity, log volume by namespace, and log panels for exec sessions, Secret access by people, access-control changes, Falco warnings, and tokens used from outside (which should always be empty). Every panel is a LogQL query you can open in Explore and change.

To search by hand: Grafana → Explore → Loki. For example, everything one identity did in the last hour:

```logql
{job="kube-audit"} | json user="user.username", verb="verb", resource="objectRef.resource", ns="objectRef.namespace", name="objectRef.name", code="responseStatus.code"
  | user="system:serviceaccount:platform-dev:default"
  | line_format "{{.verb}} {{.resource}} {{.ns}}/{{.name}} -> {{.code}}"
```

## 6. Protecting the logs themselves

Loki runs with `auth_enabled: false`. Its multi-tenancy header (`X-Scope-OrgID`) is not authentication anyway: whoever reaches the port can claim any tenant. So **the network is the access control** ([networkpolicy.yaml](../cluster/logging/networkpolicy.yaml)):

| Who | May | Why it matters |
|---|---|---|
| Alloy (ns `log-shipper`) | push to Loki :3100 | nobody else can **forge** log lines, or flood the store to hide a trail |
| Grafana (ns `monitoring`) | query Loki :3100 | people read logs through Grafana's login and roles |
| Loki | reach Alertmanager :9093 and DNS, nothing else | the store holding every log line can't open connections out (exfiltration) |
| Alloy | reach Loki, DNS and the API server, nothing else | the same, for the pod with every node's files |
| Prometheus | scrape Alloy :12345 | pipeline health metrics |
| anyone | **delete** logs | nobody: `deletion_mode: disabled`. Logs leave only by the 30-day retention |

Proved live: a pod in another namespace times out connecting to Loki; Grafana's data source health check passes; a delete request is refused with `403 deletion is not available for this tenant`.

Retention is 30 days, enforced by the compactor (`retention_enabled: true`; without it `retention_period` deletes nothing). 30 days is what chapter 20's audit policy was sized for.

**What this doesn't give you: immutability.** Someone with access to the `logging` namespace, the node, or the PVC can still delete chunks on disk. In production:

- store chunks in object storage with **Object Lock** (S3, in compliance mode) for the retention period, so not even the account's root user can delete them early;
- put that bucket in a **separate account** that the cluster's administrators can't administer;
- forward security-relevant streams (audit, Falco) to the organisation's SIEM too (Splunk, Elastic, Sentinel, Chronicle), where a different team owns them.

## 7. Trusting the tools: no signatures to verify

Every other component in this repository was installed after a signature check: cosign for Falco's charts and images, Helm provenance (PGP) for kube-prometheus-stack, release checksums for Tekton. **Grafana signs none of these artifacts**: no cosign signature on the charts (OCI) or the images, no `.prov` file in the chart releases, no GitHub artifact attestation (the API returns 404). Alloy's images carry BuildKit provenance, but it is unsigned, so it proves nothing about who built them.

So trust is built from what can be checked ([install.sh](../cluster/logging/install.sh)):

1. **The chart's SHA-256 is pinned.** The file that was reviewed is the file that is installed.
2. **The chart's files are compared with the public source** at the commit it was released from (`grafana/loki@1c0f79bc`, `grafana/alloy@79c9f9a8`). `helm package` rewrites `Chart.yaml` (key order; `repository: ""` added on a local dependency) and leaves out `.helmignore` files, so `Chart.yaml` is compared as data and only files present in both must be identical. A file only in the tarball fails the install. Result: identical.
3. **Loki's bundled sub-charts** (MinIO, rollout-operator, grafana-agent-operator) are disabled, and the install checks that the rendered release runs **no image except the pinned Loki one**.
4. **Images are pinned by digest**, and the values files must contain the digests recorded in `install.sh`.

That proves the chart is what Grafana published from its public repository. It does not prove Grafana's build wasn't compromised, which is what a signature from their release workflow would show. That is the residual risk, written down (finding 1). If Grafana starts signing, switch to verifying the signature, as `cluster/falco/install.sh` does.

## 8. Testing it live

[`tests/siem-tests.sh`](../tests/siem-tests.sh) (`make siem-test`) attacks the real cluster and checks the whole path: API server → audit log → Alloy → Loki → ruler → Alertmanager. Every attack is harmless by construction: the cluster-admin binding names a service account that doesn't exist and is deleted at once; the webhook is a decoy that matches nothing; the stolen token belongs to an account with no permissions and expires in 10 minutes.

```text
== The cluster's normal work is quiet                     (7 checks: nothing firing before the attacks)
== Attacks
  listed Secrets in all namespaces as minikube-user
  ran a shell in platform-siemtest/target-1798718021
  bound cluster-admin and removed it
  probed 12 resources with the prober token from this host
  sent an anonymous request
  deleted an admission webhook
== Each attack reaches Alertmanager (rules run every minute; up to 5 minutes)
  PASS  exec + Falco alert on the same pod (correlation)  [KubeExecFollowedByRuntimeAlert after 11s]
  PASS  Secrets listed cluster-wide by minikube-user  [KubeSecretsListedClusterWide after 52s]
  PASS  shell in platform-siemtest/target-1798718021  [KubePodExec after 52s]
  PASS  cluster-admin binding siemtest-pwn  [KubeClusterAdminGranted after 52s]
  PASS  403 burst from the prober token  [KubeForbiddenBurst after 52s]
  PASS  prober token used from outside  [KubeServiceAccountTokenUsedOutsideCluster after 52s]
  PASS  anonymous request  [KubeAnonymousRequest after 52s]
  PASS  webhook siemtest-decoy deleted  [KubeSecurityControlTampered after 52s]
  (the stolen token was seen coming from 192.168.49.1)
== The pipeline's own controls
  PASS  password redacted (password=<redacted>)
  PASS  AWS access key redacted (aws key <redacted-aws-key>)
  PASS  bearer token redacted (Bearer <redacted>)
  PASS  an ordinary pod can't reach Loki (blocked TimeoutError)
  PASS  Grafana queries Loki (data source health: OK)
  PASS  log deletion refused (HTTP 403: deletion is not available for this tenant)

Passed: 21  Failed: 0
```

The stolen-token case shows one attack raising two alerts, as it should: the token was used from outside the cluster (critical) *and* it was probing (warning). The 403s alone could be a broken deploy; the source address makes it an incident.

Getting to 21/21 took four test bugs and two real ones, all in the findings. The test bugs are worth reading. Each made the test report failures that weren't there, or would have let a pass count that wasn't earned:

- **The wait loop never waited.** With `set -u`, bash treats an *empty* associative array as unbound. The error aborted the loop on its first pass, before any rule had run, and every alert was reported missing. Replaced with a plain counter.
- **The fake AWS key was too short.** `head -c 64 /dev/urandom | tr -dc 'A-Z2-7'` keeps about 1 byte in 8, so the "key" had 5 characters, and redaction rightly ignored a string that isn't a key. Now 512 bytes and a length check.
- **A previous run's alerts counted.** The rules look back 5 and 15 minutes. With a fixed pod name, the correlation alert from the run before was still firing and "passed" after 1 second. Each run now uses a new pod name, and waits for the previous run's alerts to clear before it starts.
- **The previous run's namespace was still terminating** when the next run started. The test now waits for it.

## 9. What this doesn't detect

- **A token stolen from one pod and used from another.** Both are inside the pod network, so `KubeServiceAccountTokenUsedOutsideCluster` can't see it. This cluster's audit events already carry, in `user.extra`, the pod the token was issued to (`authentication.kubernetes.io/pod-name`, `node-name`) and a per-token `credential-id` (41,239 of the baseline's events had them). A rule can alert when one `credential-id` is used from more than one source address, or from an address that isn't its pod's. That is the next rule to write.
- **Impersonation.** With `kubectl --as=someone`, `user.username` is the real caller and `impersonatedUser` the identity used. The rules attribute the action to the real caller, which is right for accountability, but no rule alerts on impersonation itself.
- **Secrets on command lines.** An `exec` request's URI contains the command (`?command=...`). A password passed as an argument lands in the audit log, URL-encoded, and redaction (which only runs on container logs, and doesn't decode URLs) doesn't touch it. Don't pass secrets as arguments; they also show in `ps`.
- **Node and host logs**: the kubelet, containerd, SSH and sudo (the systemd journal). Alloy's `loki.source.journal` would add them, with the journal mounted read-only.
- **Application-level security events** (failed logins, permission errors inside the apps). They arrive as container logs, but no rule looks at them yet, because the apps don't have users (chapter 21, section 11).
- **Lab-specific addresses**: the token rule names this cluster's pod network (`10.244.0.0/16`) and node network (`192.168.49.2–254`). On another cluster those change.

## 10. Findings

| # | Finding | Fix or decision |
|---|---|---|
| 1 | Grafana signs neither its Helm charts nor its images (no cosign, no Helm provenance, no attestation). Every other component here was signature-verified. | Pinned chart SHA-256, chart files compared with the public source commit, images by digest, rendered images checked. The remaining risk (a compromised upstream build) is written down (section 7). |
| 2 | The Alloy chart's default ClusterRole can read **every Secret and ConfigMap** in the cluster, plus Services, Ingresses, Events and the Prometheus Operator's objects. This pipeline needs only pods. | Chart RBAC off; [rbac.yaml](../cluster/logging/rbac.yaml) grants list/watch on pods. (The chart can't render one narrow rule: it joins two lists, and an empty one breaks its YAML.) |
| 3 | **The SIEM's first finding, from its baseline:** Grafana's service account listed Secrets in every namespace 719 times in 13 hours. Its dashboard and data source sidecars watch `resource: both` (ConfigMaps *and* Secrets) in `ALL` namespaces, which gave Grafana a ClusterRole to **read every Secret in the cluster**. Nothing here keeps dashboards in Secrets. | Both sidecars set to `resource: configmap`; the ClusterRole now covers ConfigMaps only. Grafana stopped listing Secrets, and isn't in the allowlist. |
| 4 | On first start Alloy read pod logs back to November; Loki rejected 75 batches (`timestamp too old`), counted as dropped, which would trip `LogShipperDroppingEntries` after every fresh install. | `stage.drop older_than = "168h"` in Alloy: counted as a decision, not a failure. |
| 5 | **A cluster-wide DNS outage, caused by this work.** Upgrading Grafana (finding 3) rescheduled it onto the control-plane node, whose 4 GiB was already nearly full (API server 1.5 GiB, Prometheus 690 MiB). The node hit its memory limit; tasks were stalled up to 25% of the time; CoreDNS (one replica, on that node) failed its readiness probe, so **every DNS lookup in the cluster failed for about 11 minutes**, and the node flapped NotReady. The first live test failed because of it. | Grafana prefers non-control-plane nodes (`affinity` in `cluster/monitoring/values.yaml`). Once its old pod exited, pressure fell to 3% and DNS recovered. Lessons: the control-plane node has under 500 MiB of headroom; a single CoreDNS replica is a single point of failure for everything; and a change to one component can break another through a shared node. |
| 6 | **The correlation rule could never fire.** Falco's events are the Falco pod's own container log, so their stream already has `pod=falco-xxxxx`. `\| json pod="..."` then clashes with a stream label, and Loki renames the extracted one to `pod_extracted`. The rule joined the Falco pod's name with the target's. The offline test passed because its synthetic Falco stream had no `pod` label. | Join on `target_pod`, a name no stream has. The test's Falco stream now carries the real pipeline's labels, and failed with the old rule before passing with the new one. |
| 7 | `kubectl exec` is audited as verb `get` with code 101 (a websocket), not `create`, and **twice per session** (`ResponseStarted`, `ResponseComplete`). A rule on `verb="create"` never fires; one without a stage filter counts each session twice and alerts when a session *ends*. | Match `subresource=~"exec\|attach"` and `stage="ResponseStarted"`. |
| 8 | `loki.source.file` labels every line with its file path: a new stream at every container restart. | `stage.label_drop ["filename"]`. |
| 9 | Loki's tenant header (`X-Scope-OrgID`) is not authentication: anyone reaching the port can push, query, or, with the default settings, ask the compactor to delete lines. | NetworkPolicy decides who may push and query; `deletion_mode: disabled`. |
| 10 | On minikube's docker driver both Falco pods see every node's syscalls, and the copy on the wrong node has no pod metadata (chapter 18, finding 2). | The correlation rule requires a pod name, so those copies drop out of the join. |
| 11 | Four bugs in the live test, each of which made it report failures that weren't there, or would have let an unearned pass count (section 8). | Fixed. A test has to be able to fail for the right reason *and* pass only for the right reason. |
| 12 | **The redaction missed `pwd=…`, `pass=…`, quoted values with spaces, signed-URL parameters, and one-time tokens in URL paths** (`/reset/<token>`), found by the CKAD lab's secrets-in-logs exercise. The four patterns had no test of their own: the live test only checked the three formats it planted. | Three more stages and wider keys (section 4), and `tests/redaction-test.sh`: 23 cases, 14 passed before the change and 23 after. A leaked credential is still burned: rotate it, whatever the copy in Loki says. |

## Runbooks

Every alert's `runbook_url` points here. First step for all of them: open **Grafana → Explore → Loki** and look at the identity's or pod's full activity for the surrounding hour (section 5.4 has the query). An alert is a starting point, not a verdict.

### Runbook 22-A: Secrets listed cluster-wide

1. Who is `user`? A person (break-glass?), a new controller nobody added to the allowlist, or an identity that shouldn't exist?
2. A new controller that genuinely needs it (it watches Secrets cluster-wide by design): add it to the allowlist in `siem-rules.yaml` **by its exact name**, with a comment saying why, and a case in `tests/siem/events.py`. Never by wildcard.
3. Anything else: treat every Secret as read. Find what the identity did next (the same query, without the resource filter), revoke its credentials (delete its token Secret, rotate its kubeconfig or client certificate), and rotate the Secrets that matter most: Vault's (chapter 15), Harbor's, the registry pull secrets.

### Runbook 22-B: Pod exec

1. Was it planned work (an incident, a debugging session with a ticket)? Then close the ticket with a link.
2. If nobody can explain it: what was run? The audit event's `requestURI` holds the command (`?command=...`). Check Falco for that pod in the same minutes.
3. If both happened, `KubeExecFollowedByRuntimeAlert` has already paged: go to 22-H.

### Runbook 22-C: Cluster-admin granted

1. Find the binding (`name`) and its subjects: `kubectl get clusterrolebinding <name> -o yaml`. The audit event has the full request body (chapter 20's policy records RBAC changes in full).
2. Not a reviewed change (no pull request, no Helm release that explains it): **delete the binding first**, then investigate. Every minute it exists, its subject owns the cluster.
3. Find how the caller got permission to create bindings at all; that is the real hole.

### Runbook 22-D: Forbidden burst

Also used for `KubeAnonymousRequest`.

1. Which resources was it refused, from which address (`sourceIPs`)? A broken deploy is refused the *same* thing repeatedly; probing is refused *many different* things (here: 12 resource types in seconds).
2. A service account: is the source inside the cluster? If not, `KubeServiceAccountTokenUsedOutsideCluster` has fired too: go to 22-E.
3. Anonymous requests: from where? If from outside the node network, someone can reach the API server who shouldn't. Check what exposes port 8443. In production, consider `--anonymous-auth=false` (CIS 1.2.1), which also turns off anonymous health checks.

### Runbook 22-E: Token used outside cluster

1. Treat the token as stolen. Revoke it: a bound token can't be revoked on its own, but deleting the **pod** it was issued to invalidates it; a legacy token Secret is revoked by deleting the Secret. Then rotate the service account's other credentials.
2. Where did it leak from? Check for pods that mount it and were exec'd into (22-B), Secrets that hold it, CI logs, and backups.
3. What did it do? The audit log, filtered by `user`, for the whole period since it was issued.

### Runbook 22-F: Security control tampered

1. Restore the control first: re-apply the policy or webhook from git (`kubectl apply -f policies/`, or let Argo CD re-sync), or reinstall Falco (`make falco`) or the log pipeline (`make logging`).
2. Then investigate the caller, as in 22-C. Removing a guardrail is usually the step *before* the real action. Look at what they did in the minutes after.
3. If it was planned maintenance: next time, announce it and silence the alert in Alertmanager for its window, rather than ignoring it.

### Runbook 22-G: Log pipeline silent

Covers `KubeAuditLogSilent`, `LokiDown`, `LogShipperNotOnEveryNode` and `LogShipperDroppingEntries`.

1. `kubectl -n logging get pods`, `kubectl -n log-shipper get pods -o wide`. Is every node covered?
2. Audit only: is the API server still writing the log? `minikube ssh -- sudo ls -la /var/log/kubernetes/audit/` (the file's time should be seconds old), and `grep audit /etc/kubernetes/manifests/kube-apiserver.yaml`. `make compliance` re-applies the audit flags.
3. Alloy's errors: `kubectl -n log-shipper logs <pod> | grep level=error`. `status=400` is Loki refusing lines (too old, too large, rate limited); connection errors are the network or Loki itself.
4. Until it's fixed, the SIEM is blind for that source. Say so in the incident channel. The logs are still on the nodes, and Alloy catches up from its positions file when it's back.

### Runbook 22-H: Exec followed by runtime alert

Treat it as hands-on-keyboard until shown otherwise. This is chapter 18's incident: follow [runbook 18](18-runtime-security-and-incident-response.md#runbook-falco-alert-on-a-platform-workload), quarantine the pod, collect evidence, then rotate what the pod could reach. The SIEM adds the part Falco can't see: **who** opened the shell (`user` in the audit event), and from **where** (`sourceIPs`). Start with that person's or token's other activity.

## Production differences

| Here | At work |
|---|---|
| Loki single binary, filesystem on a 10 Gi PVC | SimpleScalable or distributed mode, chunks in S3/GCS with Object Lock |
| no Loki authentication; NetworkPolicy | an authenticating gateway (or Grafana Cloud / GEL), per-team tenants |
| 30 days in Loki | 30–90 days searchable, a year or more archived (PCI DSS asks for 12 months, 3 immediately available) |
| detections in the Loki ruler | the same rules, or Sigma rules converted to the company SIEM's language; a SOAR to automate the first steps |
| one cluster | one Loki per region, every cluster shipping to it with a `cluster` label (already set here) |
| alert receivers empty | PagerDuty / Opsgenie for critical, the security team's queue for warning |

## Interview questions

1. *What's the difference between logging and a SIEM?* Logging collects and stores. A SIEM adds continuous detection (rules that run without anyone searching), correlation across sources, and an alerting and investigation workflow. You can't have the second without the first, and the first alone finds things only after someone thinks to look.
2. *Why ship logs off the node quickly?* An attacker with root on the node can edit local files. Once shipped, editing the original changes nothing. Shipping continuously keeps that window to seconds.
3. *How do you tune a detection rule?* Run its query against the existing logs before it alerts: who matches normally, and how often? Here Grafana listing Secrets 719 times showed up, and turned out to be a real over-privilege (finding 3). Allowlist by exact identity, with a reason; never by wildcard, which would hide the stolen token you care about most.
4. *How do you test detection rules?* Like code: synthetic events for each attack, plus the nearest legitimate look-alike, and require the firing set to equal the expected set exactly. Then attack a real environment end to end, because synthetic data can miss what production adds (finding 6).
5. *Why is high cardinality a problem in Loki, and what do you do about it?* Every distinct label set is a stream with its own index entries and chunks. User names, paths and IDs as labels multiply streams and cost. Keep labels to where the log came from, and parse the rest at query time.
6. *Who monitors the monitoring?* A separate system. If Loki is down, its ruler can't alert, so Prometheus alerts on Loki and the shippers. And a rule alerts when a source that should always be talking goes quiet.
7. *How do you stop the log store becoming a security risk?* Redact credentials before storage, never log Secret values (audit policy), restrict who can push (no forged lines), query (only through an authenticated UI) and delete (nobody; retention only), and close its egress. Then make storage immutable with Object Lock.
8. *A vendor doesn't sign its releases. What do you do?* Pin by digest and checksum, compare the artifact with the public source it claims to come from, render and check what it would actually run, and write down the remaining risk: you've proved it matches the public source, not that the vendor's build wasn't compromised.
9. *A service account token was used from outside the cluster. What now?* Treat it as stolen: invalidate it (delete the pod it's bound to, or the legacy token Secret), find what it did from the audit log since it was issued, then find how it leaked.
10. *Your change to Grafana caused a DNS outage. How?* It moved Grafana onto a nearly full control-plane node. Memory pressure starved CoreDNS, its only replica, and every lookup in the cluster failed. A shared node couples unrelated components; capacity headroom and redundant DNS are both part of the fix (finding 5).

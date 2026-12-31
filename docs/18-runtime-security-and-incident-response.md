# 18. Runtime security and incident response

Chapters 13–16 decide what may *start*: signed images, restricted pods, secrets from Vault. None of that says anything about what happens *after* a container starts. Suppose a stolen kubeconfig, a leaked CI token or an app bug gives someone a shell in a running pod. The image is still signed and the pod still passes every admission check, yet someone is inside.

This chapter covers that case. It has two halves:

- **Detection**: Falco watches system calls on every node and flags what the platform services never do: start a shell, run a file from `/tmp`, bring in a network tool, look for a service account token, connect to the internet. Falcosidekick turns Falco's events into Alertmanager alerts, on the same routes as chapter 17's SLO alerts: CRITICAL pages someone, WARNING opens a ticket.
- **Response**: three scripts in [incident-response/](../incident-response/), rehearsed in a live drill on `platform-dev`:
  - quarantine the pod without destroying it;
  - collect evidence without trusting the compromised container;
  - rotate every secret it could read.

The drill found two problems in the platform itself, and both are fixed here:
- the image-signature policy blocked the quarantine;
- `kubectl debug` let an unsigned image into a signed-only namespace.

```text
 node (kernel)                      ns falco                                  ns monitoring
 ┌──────────────┐  syscalls   ┌──────────────────────┐  HTTP   ┌─────────────┐  POST /api/v2/alerts  ┌──────────────┐
 │ pod: sh, curl│ ──────────▶ │ Falco (DaemonSet,    │ ──────▶ │ Falcosidekick│ ───────────────────▶ │ Alertmanager │
 │ connect(...) │  modern     │ modern eBPF)         │  JSON   │ (Deployment) │  severity=critical   │  page/ticket │
 └──────────────┘  eBPF       │ stable + platform    │         └─────────────┘  or warning           └──────────────┘
                              │ rules                │
                              └──────────────────────┘
```

| File | What it is |
|---|---|
| [cluster/falco/install.sh](../cluster/falco/install.sh) | verifies the chart (cosign and SHA-256) and both images (signed at their own release tags), validates the rules, installs |
| [cluster/falco/values.yaml](../cluster/falco/values.yaml) | digests, modern eBPF, no rule downloads, sidekick → Alertmanager |
| [cluster/falco/rules/platform-rules.yaml](../cluster/falco/rules/platform-rules.yaml) | the five platform rules |
| [tests/falco-rules-check.sh](../tests/falco-rules-check.sh) | the rules must load in the pinned Falco **with no warnings** (CI runs it) |
| [tests/falco-tests.sh](../tests/falco-tests.sh) | each rule fires for its behaviour; normal work stays quiet (11 cases) |
| [incident-response/quarantine.sh](../incident-response/quarantine.sh) | takes a pod out of service, keeps it running, denies its traffic |
| [incident-response/collect-evidence.sh](../incident-response/collect-evidence.sh) | evidence into `~/ir-evidence/<id>/`, with checksums |
| [incident-response/rotate-secrets.sh](../incident-response/rotate-secrets.sh) | Vault → ESO → Secret → pods, verified by fingerprints |

Make targets: `make falco`, `make falco-rules`, `make falco-test`.

## 1. Installing Falco

The pieces:
- Falco 0.45.2, chart `falco` 9.2.2;
- Falcosidekick 2.35.1;
- the **modern eBPF** driver. It is compiled once (CO-RE) and needs no kernel headers or kernel module, so it suits a kernel you don't control.

```bash
make falco          # = ./cluster/falco/install.sh
```

The script checks everything before it installs anything:

1. **Chart.**
   - `cosign verify` on the OCI chart, with the identity of the falcosecurity/charts `release.yml` workflow on `master`/`main`;
   - then `helm pull` and a SHA-256 check. The OCI chart is byte-identical to the GitHub release tarball.
2. **Images.** Each image is pinned by digest in values.yaml and must be signed by **its own project's workflow at the matching tag** (`@refs/tags/0.45.2`, `@refs/tags/2.35.1`). Otherwise a valid signature from a different release would pass.
3. **Rules.** `tests/falco-rules-check.sh` loads the stable rules shipped in the image together with `platform-rules.yaml`, in the same Falco image, and requires exactly `Ok`. **"Ok, with warnings" fails too.**

Two choices in values.yaml:

- **No rule downloads.** By default the chart's `falcoctl` sidecars *install* and *follow* rules from the internet, so the rules can change while Falco is running and nobody reviewed the change. Both are off. The image already contains the stable rules (and `libcontainer.so` for container metadata), and our own rules arrive through Helm (`--set-file customRules...`), reviewed in git like everything else.
- **`rule_matching: all`.** The default (`first`) stops at the first rule an event matches. `/tmp/curl` is both "a binary run from /tmp" and "a network tool", and with `first` only one of the two fired (finding 3).

The `falco` namespace is `privileged` under Pod Security (in [gitops/namespaces.yaml](../gitops/namespaces.yaml)), with `warn`/`audit` still set to `restricted` so the exception stays visible. A tool that loads eBPF programs into the kernel can't run restricted. That's the point of a separate namespace: the exception covers Falco and nothing else.

## 2. The platform rules

The rules apply to `platform_workload`: a container in a `platform-*` namespace, except `platform-ci`, where builds legitimately run shells and download things.

| Rule | Fires on | Priority → route | MITRE |
|---|---|---|---|
| Platform shell in workload | `sh`, `bash`, ... started in the container (except as its PID 1, see finding 9) | WARNING → ticket | T1059 |
| Platform executable from writable mount | a process whose binary is in `/tmp/` or `/dev/shm/` | CRITICAL → page | T1105 |
| Platform tool download or install | `curl`, `wget`, `nc`, `nmap`, `ssh`, ... or a package manager | CRITICAL → page | T1105 |
| Platform service account token access | `open*` of `/var/run/secrets/kubernetes.io/serviceaccount/...` (except runc opening the mount directory at start, see finding 18) | WARNING → ticket | T1552 |
| Platform outbound connection to the internet | a connection to a non-private address | CRITICAL → page | T1071 |

These rules are allow-by-absence. Python and Node services never start a shell, never need curl and never call the internet, so *any* of these is a signal. A generic rule set has to guess what your apps do; you know what they do.

A shell is a WARNING because engineers do sometimes `kubectl exec` into dev. In prod, raise it to CRITICAL, or better, make exec into prod need a break-glass role, so that every shell there is unexpected.

The token rule fires even though the platform pods don't mount a token (`automountServiceAccountToken: false`). The `open` fails, but the attempt is what you want to know about.

### Testing the rules

```bash
make falco-rules    # static: loads in the pinned Falco, no warnings
make falco-test     # live: 11 cases against a pod running the released backend-api image
```

`falco-tests.sh` starts a target pod in `platform-sectest` that boots through `sh -c exec ...`, as the real image does. It then checks the following.

- **Quiet:**
  - the container's own start;
  - the interpreter reading its files;
  - a connection inside the cluster (DNS).
- **Detected:** one case per rule.
- **A second pod that mounts a token** (finding 18):
  - quiet: its start, when runc opens the mount directory;
  - detected: reading the token, and reading it from a process renamed `runc:[1:CHILD]`.

The test can fail, and I checked that it does:
- run with `NS=sectest-outside` (out of scope), the five detections fail;
- before the fix for finding 9, the start case failed;
- before the fix for finding 18, the start case of the pod with a token failed (10/11).

## 3. Alerts: Falcosidekick → Alertmanager

Falco sends each event as JSON to Falcosidekick, which sends events of `warning` and above to Alertmanager as alerts:
- `severity=critical` for Critical, Alert and Emergency;
- `warning` for Warning and Error.

So chapter 17's routes apply unchanged: `critical` → receiver `page`, `warning` → `ticket`. Each alert is labelled `team=platform-security` and expires after 15 minutes unless the behaviour repeats.

What arrived during the drill (Alertmanager API, `/api/v2/alerts/groups`):

```text
page   {"alertname":"Platform executable from writable mount"}
page   {"alertname":"Platform outbound connection to the internet"}
page   {"alertname":"Platform tool download or install"}
ticket {"alertname":"Platform service account token access"}
ticket {"alertname":"Platform shell in workload"}
```

The labels include `k8s_ns_name`, `k8s_pod_name`, `container_image_repository`, `proc_cmdline` and `user_uid`, so the page already says *which pod* and *what command*.

## 4. The drill

The drill ran against `platform-dev` on the lab cluster: the real dev environment, managed by Argo CD. One `backend-api` pod (on node `minikube-m02`) played the victim. Times are UTC.

### 4.1 The "attacker"

Every step was a `kubectl exec` into the pod, which is what someone with a stolen kubeconfig would do:

```bash
kubectl -n platform-dev exec $POD -- sh -c 'id; uname -r'
kubectl -n platform-dev exec $POD -- sh -c 'env | cut -d= -f1 | grep -E "KEY|PASS|SECRET|TOKEN"'   # names only
kubectl -n platform-dev exec $POD -- python3 -c 'open("/var/run/secrets/kubernetes.io/serviceaccount/token")'
kubectl -n platform-dev exec $POD -- sh -c 'cp /bin/true /tmp/curl && /tmp/curl'
kubectl -n platform-dev exec $POD -- python3 -c 'import socket; socket.create_connection(("1.1.1.1",443),timeout=5)'
```

The results:
- `uid=10001(appuser)`, not root (chapter 14's restricted profile);
- the environment showed `API_KEY` and `DB_PASSWORD`. The values weren't printed, but anyone with `exec` could read them;
- no token is mounted;
- `/tmp` is writable (an emptyDir);
- **egress to the internet was open.** The chart's NetworkPolicy allows egress so the services can reach their dependencies.

### 4.2 Detection: under a second

```text
17:01:15 Warning  Platform shell in workload            sh -c id; uname -r
17:01:15 Warning  Platform shell in workload            sh -c env | cut -d= -f1 | ...
17:01:15 Warning  Platform service account token access python3 -c print(len(open("/var/run/secrets/...
17:01:15 Warning  Platform shell in workload            sh -c cp /bin/true /tmp/curl && /tmp/curl ...
17:01:15 Critical Platform executable from writable mount   curl
17:01:15 Critical Platform tool download or install         curl
17:01:16 Critical Platform outbound connection to the internet  python3 -c import socket; ...
```

Every step was detected. The three CRITICAL alerts reached receiver `page`.

### 4.3 Quarantine: take it out of service, keep it running

```bash
./incident-response/quarantine.sh platform-dev $POD ir-20261230-01
```

Deleting the pod would destroy the evidence: the running processes, the files in `/tmp`, open connections. The script does the following instead:

1. saves the pod as it was;
2. **removes the selector labels** (`app.kubernetes.io/name`, `app.kubernetes.io/instance`). The ReplicaSet no longer counts the pod, so it orphans it and starts a clean replacement, and the Service stops sending it traffic;
3. labels it `security.platform/quarantine=<id>` and annotates the time, the actor and the original owner;
4. applies a **deny-all NetworkPolicy** for that label;
5. **checks rather than assumes**: no owner left, not a Service endpoint, and egress actually blocked.

The first attempt failed. The webhook timed out and the relabel was refused (finding 10). After the policy fix:

```text
owner: ReplicaSet/platform-backend-api-598d9dd7bd
ok: pod has no owner any more
ok: pod is not a Service endpoint
ok: egress blocked
```

Then I checked it independently:

| Check | Result |
|---|---|
| egress from the quarantined pod to 1.1.1.1:443 | `TimeoutError` (was open before) |
| another backend-api pod → quarantined pod :5000 | `TimeoutError` |
| same pod → the replacement pod :5000 (control) | reachable |
| replacement pod | Running 23 s after the relabel |
| Argo CD `platform-dev` | Synced, Healthy |

I had expected kindnet (minikube's CNI) *not* to enforce NetworkPolicy. It does: the tests above prove the policy was applied. Many CNIs don't enforce NetworkPolicy (for example, flannel on its own). That's why the script tests egress instead of assuming. If the test fails, it says so, and you contain the pod another way (isolate the node, or delete the pod once the evidence is collected).

### 4.4 Evidence

```bash
./incident-response/collect-evidence.sh platform-dev $POD ir-20261230-01   # ~3 s
```

Everything goes to `~/ir-evidence/ir-20261230-01/`, mode 700, outside every repository:

| File | Contents |
|---|---|
| `pod.yaml`, `pod-before-quarantine.yaml`, `describe.txt` | spec, labels, status, before and after |
| `image.txt` | the image that ran: `backend-api@sha256:8be966be...`, the digest signed by the v0.3.0 release |
| `logs-*.txt`, `events.txt`, `node.txt` | logs (current and previous), events, the node |
| `inspection.txt` | process list, and every file in `/tmp` and `/dev/shm` with its SHA-256 |
| `falco-events.json` | every Falco event for this pod, from the Falco on its node |
| `containment-status` | `egress-blocked` or `egress-open`, from quarantine.sh |
| `SHA256SUMS` | checksums of all the files: `sha256sum -c` proves later that nothing changed |

**The process list doesn't come from the compromised container.** An attacker can replace `ps` or `ls` there. The script attaches an **ephemeral container** (`kubectl debug --target=... --profile=restricted`). It runs the pod's own image, pinned to the digest that is running, and reads `/proc` directly with Python. `--target` shares the suspect container's process namespace, and `/proc/1/root/` shows its filesystem:

```text
PID  PPID  UID    EXE                         CMDLINE
1    0     10001  /usr/local/bin/python3.11   ... gunicorn --config gunicorn.conf.py --bind 0.0.0.0:5000 ...
7    1     10001  /usr/local/bin/python3.11   ... gunicorn ...
8    1     10001  /usr/local/bin/python3.11   ... gunicorn ...

DIR   FILE  BYTES  SHA256
/tmp  curl  43432  b381cc8c55ec524b...
```

`/tmp/curl` had already exited, so it isn't in the process list, but the file is still there. Its SHA-256 equals that of the container's own `/bin/true`, which proves it is a renamed copy. In a real incident, this hash is what you check against threat intelligence.

### 4.5 Rotate every secret the pod could read

Environment variables are readable by anyone who can `exec`, and **Falco can't see that read**: a process reading its own environment makes no system call worth watching. So after *any* unexpected shell in a pod, assume its secrets are known.

```bash
./incident-response/rotate-secrets.sh platform-dev platform-backend-api platform-backend-api API_KEY DB_PASSWORD
```

```text
== 1. new values into Vault (secret/platform/dev/backend-api): API_KEY DB_PASSWORD
== 2. ESO: sync now instead of waiting for refreshInterval
   API_KEY: 8a8e4041 -> d4a43d57
   DB_PASSWORD: 327bc2f6 -> b68e651a
== 3. roll the pods (env vars are read only at container start)
deployment "platform-backend-api" successfully rolled out
== 4. check every running pod sees the new values (fingerprints only)
   ok: platform-backend-api-748c55ccbf-6jv6j has the new API_KEY
   ...
```

- The Vault path is read **from the ExternalSecret**, so the script can't rotate the wrong path.
- New values are generated locally and reach Vault on stdin. Only SHA-256 prefixes are ever shown.
- `kv patch` changes the named keys and keeps the rest.
- The quarantined pod isn't restarted: it has no owner any more, and it still holds the old values, which no longer work.

My first version of step 4 picked a pod that was still terminating, because a terminating pod reports phase `Running`, and the script reported "old API_KEY". The check now skips pods with a `deletionTimestamp`.

These are demo values that nothing else uses. With a real credential, the order matters (chapter 15, section 7): create the new credential at the source, run this, check the app, **then** revoke the old one.

### 4.6 Close

```bash
(cd ~/ir-evidence/ir-20261230-01 && sha256sum -c --quiet SHA256SUMS)      # evidence intact
kubectl -n platform-dev delete pod -l security.platform/quarantine=ir-20261230-01
kubectl -n platform-dev delete networkpolicy -l security.platform/incident=ir-20261230-01
```

Afterwards, Argo CD was Synced and Healthy, two fresh backend-api pods were running with the rotated secrets, and no quarantine objects were left.

## 5. Findings

| # | Finding | What was done |
|---|---|---|
| 1 | Falco crash-looped: `perf_event_open() failed: Permission denied`. Debian/Kali set `kernel.perf_event_paranoid=3`, which needs `CAP_SYS_ADMIN` even with `leastPrivileged`'s BPF+PERFMON. | `SYS_ADMIN` added in values.yaml, with a comment. The host sysctl wasn't lowered: changing host kernel security settings for a tool is the wrong trade. On most cloud node images the value is 2 and least-privileged mode works. |
| 2 | With minikube's docker driver, both "nodes" share one kernel, so **each Falco sees every node's syscalls**. Only the Falco on the right node can add k8s metadata, so namespace-scoped rules didn't fire twice. | Noted. Tests read the Falco on the pod's node. On real nodes this doesn't happen. |
| 3 | `rule_matching: first` (the default) hid the second rule for `/tmp/curl`. | `rule_matching: all`. |
| 4 | Falcosidekick's default Alertmanager endpoint is `/api/v1/alerts`, removed in Alertmanager 0.27. Events were lost without an error you'd notice. | `endpoint: /api/v2/alerts`. |
| 5 | The chart's falcoctl sidecars download and hot-reload rules from the internet. | Both off. Rules come from the image and from git. |
| 6 | The chart sets the Falco pod's AppArmor profile to `unconfined`. | Accepted. A syscall monitor needs it. It's contained by its own privileged namespace. |
| 7 | `install.sh ... \| tail` reported success for a failed install: a pipe returns the exit code of its *last* command. | Run scripts without a pipe, or with `set -o pipefail` in bash. `PIPESTATUS` doesn't exist in zsh. |
| 8 | The first "quiet" test called the API server and Falco's stock rule *Contact K8S API Server From Container* fired: the test, not the rule, was wrong. | The quiet test uses cluster DNS. |
| 9 | **False positive on every start of backend-api**: its CMD is `sh -c "exec gunicorn ... ${PORT}"`, so a shell runs as PID 1. The test pod started with `python` directly, so 7/7 passed and missed it. | Rule: `and not proc.vpid = 1`. Test pod now starts through `sh -c exec`. Verified quiet over a dev rollout. **Follow-up:** read `PORT` in `gunicorn.conf.py` and use an exec-form CMD, so no shell is needed at all (next image release). |
| 10 | **The image-signature policy blocked the quarantine.** It matched every Pod `UPDATE`, so relabelling re-ran the online verification (Rekor plus every OCI referrer on ghcr.io), which took over 30 s. With `failurePolicy: Fail`, the relabel was refused. | `matchConditions` on both image policies: verify on CREATE, and on UPDATE only if an image changes. Label change now 0.14 s. An image change is still refused (tested with busybox). Regression test in `policy-tests.sh`. |
| 11 | **`kubectl debug` bypassed the signed-image policy**: the policies matched `pods` but not the subresource `pods/ephemeralcontainers`. An unsigned busybox ran as a debug container in a signed-only namespace. | Subresource added to both policies. Unsigned debug images are refused; tests added. **Limit found:** Kyverno 1.20's `images.containers` doesn't include ephemeral containers. The refusal comes from `validationConfigurations.required` ("no policy performed a signature check"), so the only debug image admitted is one the pod already runs. collect-evidence.sh uses exactly that. |
| 12 | **Cold signature verification on CREATE took 16–31 s**, and twice went over the 30 s maximum webhook timeout, so a pod creation was refused. In an incident, the *replacement* pods are CREATEs. | Not fixed here. ReplicaSets retry, so it's a delay, not an outage, but it's a risk. Options: Kyverno's verification cache with a longer TTL, a registry mirror inside the cluster, fewer attestations checked at admission. Watch `apiserver_admission_webhook_rejection_count`. |
| 13 | Sidekick alerts: every event becomes its *own* alert (labels include `proc_cmdline` and `evt_time`), `startsAt` equals `endsAt` (event time + 15 min), and there's no `namespace` label. | Grouping by `alertname` turns 11 shell alerts into **one** notification. The real event time is in `evt_time` and in Falco's log. Route on `k8s_ns_name` if you need per-namespace routing. |
| 14 | Secrets in environment variables are readable by anyone with `exec`, and Falco can't see the read. | Runbook: any unexpected shell → rotate everything the pod had (`rotate-secrets.sh`). Long term: mounted files, Vault dynamic secrets (chapter 15). |
| 15 | **No API audit log** in the lab (`kube-apiserver` has no `--audit-*` flags). Falco knows *what* ran in the pod, not *who* ran `kubectl exec`. quarantine.sh records only the responder (`minikube-user`). | Gap. In production, enable API audit logging for `pods/exec`, `pods/attach`, `pods/ephemeralcontainers` and Secrets, and ship it to the SIEM. That log answers "whose credential was it?". |
| 16 | The containment check (quarantine.sh's egress test) is itself an outbound connection attempt, and pages. | Expected. Note it in the incident ticket. The pod name and the quarantine label make it obvious. |
| 17 | The stock rule *Terminal shell in container* never fired: it needs a TTY (`proc.tty != 0`), and these sessions had none. | Untested, not broken. The platform rule doesn't depend on a TTY. |
| 18 | **False positive on every start of a `platform-*` pod that mounts a token.** While it sets the container up, runc (`runc:[1:CHILD] init`, before the entrypoint runs) opens the mount directory `/var/run/secrets/kubernetes.io/serviceaccount`, which matched the token rule. The platform charts turn token mounts off, so they never fired it. Lab and test pods did: 25 events in a day, found while building the incident timeline in the logging lab (chapter 22). | Excluded only *runc opening the directory itself*: a process name is easy to fake, but a faked name still has to open `.../token` to get a credential, and that open fires. Two cases in `falco-tests.sh`: the start must be quiet (it failed before the fix), and reading the token from a process renamed `runc:[1:CHILD]` must still fire. |

## Runbook: Falco alert on a platform workload

Runbook anchor: `#runbook-falco-alert`. Alert labels to read first: `rule`, `k8s_ns_name`, `k8s_pod_name`, `proc_cmdline`, `container_image_repository`.

1. **Is it us?** Check the incident channel and change log: is anyone debugging this pod right now? If yes, close the alert with a note. If nobody claims it within minutes, treat it as hostile.
2. **Scope.** Find the other pods with Falco events in the same window:
   ```bash
   kubectl -n falco logs ds/falco -c falco --since=1h | grep '^{' \
     | jq -r 'select(.output_fields["k8s.ns.name"] | startswith("platform-")) | "\(.output_fields["k8s.pod.name"]) \(.rule)"' | sort | uniq -c
   ```
   Note: `ds/falco` reads *one* pod. Loop over all Falco pods for every node.
3. **Contain.** `incident-response/quarantine.sh <ns> <pod> <incident-id>`. If it prints `egress is STILL OPEN`, contain at another layer.
4. **Evidence.** `incident-response/collect-evidence.sh <ns> <pod> <incident-id>`. Then copy the folder to the evidence store, keeping `SHA256SUMS`.
5. **Rotate.** Every secret the pod had (env and files): `incident-response/rotate-secrets.sh ...`. With real credentials: new at source → rotate → check → revoke old.
6. **Find the entry point.** With an API audit log (finding 15): who ran `exec`, and with which credential? Revoke that credential. Without one: check Argo CD, CI and kubeconfig owners.
7. **Close.** Verify the evidence checksums, delete the quarantined pod and its `quarantine-<id>` NetworkPolicy, write the post-incident review.

## 6. What this doesn't cover yet

- **API audit logging** (finding 15), and shipping Falco and audit events to a SIEM with retention. Falco's log in a pod lasts only as long as the pod. Audit logging arrived in chapter 20; [chapter 22](22-centralised-logging-and-siem.md) ships both to Loki and correlates them: a shell opened in a pod and a Falco alert from that pod page together, with who opened it.
- **Prevention** at runtime, as opposed to detection: seccomp profiles tighter than `RuntimeDefault`, and a read-only `/tmp` where the app allows it. An image without a shell would make "shell in workload" impossible rather than merely detected (finding 9's follow-up is the first step).
- **Automated response** (for example, Falco Talon quarantining on a CRITICAL rule). It needs very low false-positive rates first, and finding 9 shows why.
- Node compromise, container escapes and cluster-admin compromise: here the attacker stays inside one restricted pod.

## Interview questions

1. *Admission control already checks signatures. Why run Falco too?* Admission decides what starts. It can't see what a signed, compliant container does once someone has a shell in it.
2. *Why quarantine a pod instead of deleting it?* Deleting destroys the evidence (processes, dropped files). Removing the selector labels makes the ReplicaSet replace it and the Service drop it, while it keeps running for forensics.
3. *How do you know your quarantine NetworkPolicy works?* Test it: whether NetworkPolicy is enforced depends on the CNI. A connection from inside the pod must fail, and a control connection elsewhere must succeed.
4. *Why not run `ps` inside the compromised container?* Its binaries could be replaced. Use a trusted ephemeral container with `--target` and read `/proc` yourself.
5. *A fail-closed admission webhook blocked your incident response. How?* It verified signatures on every Pod UPDATE, including label changes, and the online verification timed out. Fix: `matchConditions` so it only runs when an image changes.
6. *Your signed-only namespace ran an unsigned image. How?* `kubectl debug` adds containers through `pods/ephemeralcontainers`, a subresource the policy didn't match.
7. *Someone had a shell in a pod for 30 seconds. Which secrets do you rotate?* All of them: every env var and mounted file the pod had. The reads are invisible to syscall monitoring.
8. *Why is "shell in workload" a WARNING and "binary from /tmp" CRITICAL?* Engineers do exec into dev; nobody legitimately runs a dropped binary. In prod, make the shell rule CRITICAL too, or require break-glass access for exec.
9. *A detection rule passed all its tests but fired on every deploy. What went wrong?* The test pod didn't start the way the real image does (`sh -c exec` as PID 1). Test with the real entrypoint.

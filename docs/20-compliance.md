# 20. Compliance: benchmark, harden, prove

Chapters 13–19 added security controls one at a time. Compliance asks a different question: **can you show, to someone who doesn't trust you, that the controls are on, and that they work?** An auditor doesn't accept "we encrypt Secrets". They want evidence: the setting, a test that proves it, and a record of every exception with its reason.

This chapter does that for the cluster itself:

| Control | Standard it answers | Evidence here |
|---|---|---|
| CIS Kubernetes Benchmark scan | CIS Kubernetes Benchmark v2.0 | `make cis`: JSON per node in `~/compliance-reports/`, exception register, gate |
| Secrets encrypted at rest | CIS 1.2.27–28 | `make compliance-test` reads etcd directly: every value is ciphertext |
| API audit log | CIS 1.2.16–19; logging controls in ISO 27001 (A.8.15), SOC 2 (CC7), PCI DSS (req. 10) | the test creates a RoleBinding, reads a Secret, runs `exec`, and finds each one in the log |
| API server verifies kubelets | CIS 1.2.5 | kubelet serving certificates signed by the cluster CA; `logs`/`exec` still work |
| Pod Security on every namespace | CIS 5.2, NSA/CISA Kubernetes Hardening Guide | every namespace labelled; privileged only where named, with the reason |
| Network isolation for Harbor | CIS 5.3.2 | TCP from another namespace refused; Harbor's own flows still work |

The result, measured by the same scanner before and after:

| | PASS | FAIL | WARN (manual) |
|---|---|---|---|
| Before (scanner fixed, section 2.2) | 73 | 15 | 68 |
| After | 88 | **2**, both in the exception register | 66 |

Every number in this chapter comes from a run on the lab cluster (minikube, Kubernetes 1.37.4, two nodes) on 30–31 December 2026.

```text
  CIS benchmark (kube-bench)        what it found               what fixed it
  ───────────────────────────       ───────────────────────     ─────────────────────────────────────
  1.2.16-19 audit log               no audit log                audit-policy.yaml + 4 API server flags
  1.2.27 encryption (manual)        Secrets in plaintext        EncryptionConfiguration (secretbox)
  1.2.5 kubelet CA                  kubelet not verified        serverTLSBootstrap + checked CSRs
  1.2.15, 1.3.2, 1.4.1 profiling    pprof on                    --profiling=false (3 components)
  1.2.30 token expiration           tokens extended to 1 year   --service-account-extend-token-expiration=false
  4.1.1, 4.1.9 file modes           kubelet files 644           chmod 600 (both nodes)
  1.1.12 etcd owner, 1.1.19 PKI     kubeadm layout / minikube   exception register (accepted, false positive)
  5.2 Pod Security (manual)         10 namespaces unlabelled    gitops/namespaces.yaml, every namespace
  5.3.2 NetworkPolicy (manual)      Harbor open to all pods     cluster/harbor/network-policies.yaml
```

Files:

```text
cluster/compliance/
  namespace.yaml            the only namespace kube-bench may run in
  kube-bench-job.yaml       the scan job, one per node (rendered by run-kube-bench.sh)
  run-kube-bench.sh         make cis: scan every node, keep the evidence
  cis-exceptions.yaml       the exception register
  cis-gate.py               fail on a FAIL that isn't accepted, an expired or a stale exception
  trivyignore.yaml          the one accepted Trivy finding (kube-bench's host PID)
  harden-control-plane.sh   make compliance: kubelet TLS, encryption, audit, flags, rewrite Secrets
  patch-static-pod.py       adds the flags and volumes to the static pod manifests
  audit-policy.yaml         what the API server records
  label-addon-namespaces.sh Pod Security labels minikube's addons can't strip (finding 15)
cluster/harbor/network-policies.yaml
cluster/vault/values.yaml   now Pod Security "restricted"
gitops/namespaces.yaml      Pod Security level for every namespace
tests/compliance-tests.sh   make compliance-test (25 checks, live cluster)
tests/cis-gate-tests.sh     make cis-gate-test (5 checks, offline, in CI)
```

## 1. Benchmarks, controls, evidence

Three words get mixed up:

- A **framework** or **standard** says what must be true: "access to production is logged", "data is encrypted at rest". ISO 27001, SOC 2 and PCI DSS are frameworks. In Kenya, the Data Protection Act 2019 requires "appropriate technical and organisational measures" for personal data, which is the same kind of statement.
- A **benchmark** turns that into checkable settings for one technology. The **CIS Kubernetes Benchmark** is the usual one: about 130 recommendations, each marked *Automated* (a tool can check it) or *Manual* (a person must judge it).
- **Evidence** is what you show: the scan output, the test results, the exception register, the change history in git.

A benchmark is not the goal. It is a list someone else wrote of common mistakes. Two things follow:

1. **A PASS proves less than it says.** kube-bench checks that `--audit-log-path` is set. It doesn't check that the log is useful, that it doesn't leak secrets, or that it is kept for 30 days. Section 4 shows all three can be wrong while the check passes.
2. **A FAIL isn't always wrong.** Some recommendations don't fit some platforms, and some FAILs are the scanner's mistake (section 2.2). The answer is an exception with a reason, a reviewer and an expiry date. Ignoring the FAIL is not an answer.

## 2. The CIS benchmark with kube-bench

[kube-bench](https://github.com/aquasecurity/kube-bench) runs the CIS checks on a node: it reads the control-plane processes' flags (`ps`), file permissions and config files.

### 2.1 Running it without making it a hole

To do that it needs the host's process list (`hostPID`) and the host's files (`hostPath`). That is exactly what Pod Security forbids everywhere else, so:

- It runs in its own namespace, `compliance` (`cluster/compliance/namespace.yaml`). Its `enforce` level is `privileged`, but `warn` and `audit` stay at `restricted`, so every scan pod is still reported. The namespace is annotated with the reason.
- The job (`kube-bench-job.yaml`) has no service account token, drops every capability, mounts every host path **read-only** with `type: Directory`, and deletes itself 10 minutes after it ends.
- `run-kube-bench.sh` runs one job per node, pinned with `nodeName`. The control-plane node gets the control-plane targets (`master,controlplane,etcd,node,policies`) and the worker gets `node`. The JSON output goes to `~/compliance-reports/<timestamp>/`, outside the repository, with `summary.txt`.

```bash
make cis                      # or: cluster/compliance/run-kube-bench.sh ~/compliance-reports/<name>
```

### 2.2 Three ways the scanner was wrong first

The first scan reported 16 FAILs. Three things in it were wrong, and each one would have produced a misleading report.

1. **It ran the wrong benchmark, silently** (finding 1). Without `--benchmark`, kube-bench asks the API server for the Kubernetes version. The pod has no token, so the call failed. kube-bench printed a warning, *assumed version 1.18*, and ran **CIS 1.6** against a 1.37 cluster. Every result was labelled `cis-1.6`. The fix is to name the benchmark: `--benchmark cis-2.0`. That's the newest one in kube-bench v0.17.0, written for Kubernetes 1.34–1.35. No CIS benchmark covers 1.37 yet, which is normal: benchmarks lag releases by months. Note the gap and use the nearest.
2. **The scanner's image isn't signed** (finding 2). `cosign verify` finds no signature on `aquasec/kube-bench:v0.17.0`, and the release's checksum file isn't signed either. So it is pinned by digest (`sha256:3085c4e9...`, linux/amd64) and scanned: 24 HIGH CVEs, all fixable, in a short-lived read-only job. That's accepted, and written down here.
3. **The upstream job doesn't fit kubeadm or minikube, and it changes the node** (finding 3). It mounts `/var/lib/etcd`, `/var/lib/kube-scheduler`, `/var/lib/kube-controller-manager` and `/srv/kubernetes`. Without a `type`, a missing `hostPath` is **created** on the node, so the first scan left four empty directories on both nodes. They were removed with `rmdir`, and every mount is now `type: Directory`. It also missed minikube's etcd (`/var/lib/minikube/etcd`), so checks 1.1.11–12 stat'ed an empty path and failed. That's now mounted at the same path, because kube-bench finds the directory from etcd's `--data-dir`. Fixed, 1.1.11 passes: the directory really is mode 700.

### 2.3 The baseline

With the scanner fixed:

```text
node           section         PASS  FAIL  WARN
minikube       master            36    11    13
minikube       etcd               7     0     0
minikube       controlplane       0     0     5
minikube       node              14     2     9
minikube       policies           0     0    34
minikube-m02   node              16     2     7
```

The 15 FAILs: no audit log (4 checks), `--profiling` on (3 components), no `--kubelet-certificate-authority`, token expiration extended, kubelet files mode 644 (2 checks × 2 nodes), and the etcd owner and PKI checks (section 2.4). Encryption at rest is check 1.2.27, which is a **WARN**, not a FAIL, because CIS marks it *Manual*. The most important finding in the cluster wasn't a FAIL. Read the WARNs.

The 34 `policies` WARNs (section 5 of CIS: RBAC, Pod Security, NetworkPolicy, Secrets) are all manual. A tool can't know whether a ClusterRoleBinding is justified. Sections 5 and 6 of this chapter handle two of them, and chapter 15's RBAC tests another.

### 2.4 The exception register and the gate

After the fixes, two FAILs remain. Neither can be fixed on this platform, and neither is a real risk here:

| CIS | Type | Why |
|---|---|---|
| 1.1.12 etcd data directory owned by `etcd:etcd` | accepted risk | kubeadm runs etcd as root and the node has no `etcd` user. The directory is mode 700 root:root, so only root can read it, and root can read anything on the node anyway. Secrets in it are now encrypted. |
| 1.1.19 PKI files owned by root:root | false positive | kube-bench checks `/etc/kubernetes/pki`. minikube keeps the PKI in `/var/lib/minikube/certs`, where all 28 files are root:root. |

They're in `cluster/compliance/cis-exceptions.yaml`, each with the reason, a command a reviewer can run to check the claim, an owner and a **review date**. `cis-gate.py` reads a scan and fails on:

- a FAIL that isn't in the register: a new finding, or a regression;
- an exception past its review date, because an exception is a decision that expires, not a permanent waiver;
- an exception that no longer fails: it's stale, so remove it and the register stays true.

```text
$ python3 cluster/compliance/cis-gate.py ~/compliance-reports/after-20261231 cluster/compliance/cis-exceptions.yaml
2 FAIL(s), all accepted in the register
$ python3 cluster/compliance/cis-gate.py ~/compliance-reports/baseline-20261231 cluster/compliance/cis-exceptions.yaml
unaccepted FAIL 1.2.15 on minikube: Ensure that the --profiling argument is set to false (Automated)
...
```

CI runs `tests/cis-gate-tests.sh` against five synthetic reports (only accepted FAILs, a new FAIL, a stale exception, an expired exception, an empty report). CI can't scan a real cluster, but it can prove the gate decides correctly. `make compliance-test` runs the gate on a fresh live scan.

The same idea applies to Trivy. The kube-bench job needs host PID (`KSV-0010`, HIGH). That one finding, for that one file, is accepted in `cluster/compliance/trivyignore.yaml`, with the reason. A blanket `--severity CRITICAL` would also have hidden the next HIGH. Trivy also flagged `KSV-0118`, no pod-level security context. That was a real gap: the pod now says `runAsUser: 0` and `seccompProfile: RuntimeDefault` explicitly.

## 3. Hardening the nodes

All the node changes are in one script, `cluster/compliance/harden-control-plane.sh` (`make compliance`). It is **idempotent**: running it twice changes nothing the second time. That matters, because it has to be re-run whenever minikube rewrites the files it changes (finding 6, runbook 20-A).

Before it ran, a fresh etcd backup was taken (chapter 19's CronJob, triggered by hand). The script also keeps the original manifests in `/etc/kubernetes/manifests-backup/`. That's outside the manifests directory on purpose: the kubelet runs **every** file in `/etc/kubernetes/manifests/` as a pod, so a backup copy left there would start a second API server.

### 3.1 How a static pod manifest is changed safely

The control plane on a kubeadm node is a set of **static pods**: YAML files in `/etc/kubernetes/manifests/` that the kubelet runs directly, without the API server. To add a flag, you edit the file, and the kubelet restarts the pod. Two rules:

- **Write atomically.** The script writes `/etc/kubernetes/kube-apiserver.new`, then `mv`s it into place. If the kubelet sees half a file, the API server doesn't start.
- **A flag that names a file needs a volume too.** The API server runs in a container. `--audit-policy-file=/etc/kubernetes/audit/policy.yaml` is useless unless that path is mounted into it. `patch-static-pod.py` adds each flag and its `hostPath` volume and mount together, and running it again changes nothing.

The API server reads the audit policy and the encryption config **only at start** (finding 7). Changing either file alone does nothing until something restarts the API server. The script puts a hash of both into an annotation on the pod (`platform/config-hash`), so a change to either file changes the manifest, and the kubelet restarts the API server by itself. The first audit-policy change in section 4.2 was applied and silently ignored until this was added.

Each API server restart took 42–45 s. During that time `kubectl` fails, and controllers that lose their leader-election lease restart. minikube's `storage-provisioner` crashed and came back on its own a minute later.

### 3.2 The kubelet's serving certificate (CIS 1.2.5)

When you run `kubectl logs` or `kubectl exec`, the API server connects **to the kubelet** on the node. CIS 1.2.5 says the API server must verify the kubelet's certificate, with `--kubelet-certificate-authority`. Otherwise anyone who can sit on that network path can impersonate a kubelet and receive your `exec` session.

The flag only works if the kubelets have certificates signed by that CA. By default they don't: each kubelet makes a **self-signed** serving certificate (`/var/lib/kubelet/pki/kubelet.crt`). Turning the flag on right away would break every `logs` and `exec` (finding 4). So the script does it in order:

1. On each node, it adds `serverTLSBootstrap: true` to `/var/lib/kubelet/config.yaml` and restarts the kubelet. The kubelet now asks for a serving certificate with a **CertificateSigningRequest** (CSR), signer `kubernetes.io/kubelet-serving`.
2. Nothing approves those CSRs automatically. The controller manager auto-approves only kubelet *client* certificates. The script approves each one only after checking it:
   - it comes from that node's own identity (`system:node:<name>`);
   - its SANs are exactly the node's name and its InternalIP.

   A CSR asking for any other name is denied. Approving blindly would let a compromised node get a certificate for any address, such as the API server's.
3. It checks that each kubelet's new certificate is issued by `minikubeCA`. Only then does it set `--kubelet-certificate-authority`.

```text
approved csr-h4pwb for minikube (DNS:minikube IP Address:192.168.49.2 )
serving cert: issuer=CN = minikubeCA notAfter=Dec 30 21:47:34 2027 GMT
approved csr-vkdzn for minikube-m02 (DNS:minikube-m02 IP Address:192.168.49.3 )
```

The certificates last a year. Renewal makes **new CSRs that also need approval**, or `logs`/`exec` break in a year (runbook 20-C). In production you run an approver that applies the same checks automatically, such as [kubelet-csr-approver](https://github.com/postfinance/kubelet-csr-approver), or use a managed control plane that does it for you.

### 3.3 Secrets encrypted at rest (CIS 1.2.27–28)

Chapter 19 (finding 3) showed that every Secret was stored in etcd as plaintext protobuf: anyone with an etcd snapshot, or read access to its disk, had every password in the cluster.

The API server can encrypt chosen resources before writing them to etcd. The configuration is an `EncryptionConfiguration` with a list of **providers**:

| Provider | What it is | Use it? |
|---|---|---|
| `identity` | no encryption | only as a read fallback while migrating |
| `aescbc` | AES-CBC | not recommended (padding-oracle class of attacks) |
| `aesgcm` | AES-GCM | needs key rotation every 200,000 writes; easy to get wrong |
| `secretbox` | XSalsa20-Poly1305 | **used here**: strong, fast, no rotation-by-count |
| `kms` (v2) | envelope encryption: a data key per object, wrapped by a key in an external KMS | **production**: the key never sits on the node |

How providers work: **the first one in the list encrypts every write. All of them are tried for reads.** So the migration is:

1. Config `[secretbox, identity]`. New and updated Secrets are written encrypted. Old ones are still readable through `identity`.
2. **Rewrite every Secret.** Encryption happens on write, so an existing Secret stays plaintext in etcd until something writes it again. The script runs `kubectl get secrets -o json | kubectl replace -f -` per namespace. It keeps `resourceVersion`, so a Secret changed in between by its controller gives a conflict and is retried, not silently overwritten.
3. **Verify in etcd itself, not through the API.** The API decrypts on read, so `kubectl get secret` looks the same either way. The test asks etcd for the raw values: every Secret's value must start with `k8s:enc:secretbox:v1:`.

   ```text
   68 encrypted secretbox
   ```

4. Remove `identity`. Once every Secret is verified encrypted, the fallback only adds risk: with it, the API server would accept plaintext data written straight into etcd. It was removed on 31 Dec 2026 and the API server restarted. The tests then passed again, 25/25.

The key is generated on the host (32 random bytes) into `~/.compliance-lab/encryption-config.yaml`, mode 600. It's copied to the node through stdin and is never in an argument or in git. The script prints only a SHA-256 prefix.

**The key is now part of disaster recovery** (finding 11). The etcd restore test from chapter 19 now reports `Secrets are encrypted at rest` for the snapshot it restored. That's good for a stolen snapshot, and a trap for a real restore: **a snapshot without this key gives you a cluster whose Secrets can't be read.** So:

- Back the key up offline, with the other DR keys, and **never in the same bucket as the snapshots**. Key and ciphertext together protect nothing.
- Runbook C in chapter 19 now needs a step 0: put the encryption config on the new control plane *before* the restored API server starts.
- The etcd backups are still `age`-encrypted on top. The two layers protect against different things: encryption at rest covers someone reading etcd's disk, and `age` covers someone reading the bucket.

### 3.4 Smaller fixes

- `--profiling=false` on the API server, controller manager and scheduler (CIS 1.2.15, 1.3.2, 1.4.1). It turns off `/debug/pprof`, which exposes internals and can be used to load the process.
- `--service-account-extend-token-expiration=false` (CIS 1.2.30). By default the API server issues projected service-account tokens valid for up to **a year**, to keep old clients working that never re-read their token file. With `false`, a token lasts as long as asked for (1 hour by default), and the kubelet refreshes the file. Every client in this cluster re-reads it: ESO kept syncing from Vault, and Argo, Kyverno and Vault kept working. An old client library that reads the token once would fail after an hour. Watch for 401s after this change.

  **Proved, not assumed** (finding 14). Two things can hide a problem here. First, pods that were already running keep the 1-year token they were given until the kubelet refreshes it, which takes up to 24 hours, so "everything still works" right after the change proves nothing. The real test came after a restart, when every pod had a fresh 60-minute token. Vault's was issued at 05:13 UTC, due to expire at 06:13. The kubelet wrote a new one at 06:02, at about 80% of its life. At 06:20, after the first token had expired, a forced ExternalSecret sync came back `Ready=True SecretSynced` with no errors in the ESO or Vault logs. Vault validates ESO's logins with its own service-account token (the TokenReview call), and re-reads that file rather than caching it, which is what makes 1-hour tokens safe. To repeat it:

  ```bash
  kubectl -n vault exec vault-0 -- cat /var/run/secrets/kubernetes.io/serviceaccount/token |
    python3 -c 'import sys,json,base64,time; p=sys.stdin.read().split(".")[1]; c=json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4))); print("expires", time.ctime(c["exp"]))'   # wait until after this
  kubectl -n platform-dev annotate externalsecret platform-backend-api force-sync=$(date +%s) --overwrite
  kubectl -n platform-dev get externalsecret platform-backend-api   # SecretSynced, Ready=True
  ```
- kubelet config and service files `chmod 600` on both nodes (CIS 4.1.1, 4.1.9).

Right after the restart that removed `identity`, two checks in the test suite failed and then passed on the next run (finding 12): clients were still reconnecting. The suite now waits for `/readyz` and for Harbor's pods before it starts.

### 3.5 Production: the same settings, the right way

Editing static pod manifests by hand is how you learn what they contain. It is not how you run a cluster:

- **kubeadm:** put the flags and volumes in the `ClusterConfiguration` (`apiServer.extraArgs`, `apiServer.extraVolumes`) and the kubelet setting in `KubeletConfiguration`. `kubeadm upgrade` regenerates the manifests from that, so hand edits are lost on the next upgrade. This is finding 6 in its production form.
- **minikube:** `minikube start` can regenerate the manifests and the kubelet config when its own configuration changes. Re-run `make compliance` after it (runbook 20-A).
- **EKS, GKE, AKS:** you don't own the control plane. Encryption is KMS envelope encryption, configured on the cluster. Audit logs are a setting that sends them to the provider's log service: on EKS, the `audit` control-plane log type to CloudWatch Logs. kubelet TLS and profiling are the provider's job. The CIS benchmark has separate versions for each (kube-bench ships `eks-*`, `gke-*`, `aks-*`), and most control-plane checks become "the provider's responsibility": the shared-responsibility model, in benchmark form.

## 4. The API audit log

Every request to the API server can be recorded: who, what, when, from which IP, allowed or not, and optionally the request and response bodies. After an incident it's the record of who did what. Without it, "who gave that service account cluster-admin?" has no answer.

### 4.1 The policy

`cluster/compliance/audit-policy.yaml`. The API server takes the **first rule that matches**, so order is the design. Each request gets one of four levels: `None`, `Metadata` (no bodies), `Request` (plus the request body) or `RequestResponse` (plus the response body).

| Order | What | Level | Why |
|---|---|---|---|
| 1 | health checks, discovery, `/metrics`; leases and events | None | high volume, no security value |
| 1 | the kubelets' own reads; Kyverno's cleanup controller's self-checks | None | named noise (section 4.2) |
| 2 | Secrets, ConfigMaps, `serviceaccounts/token`, TokenReviews, ExternalSecrets | **Metadata** | **never log a body that can hold a secret**; above the "system reads" rule, so even a controller reading a Secret is recorded |
| 3 | `exec`, `attach`, `port-forward`, `nodes/proxy` | Metadata | interactive access to a workload, always |
| 3 | `pods/ephemeralcontainers` | RequestResponse | the debug container's image and target are the evidence (chapter 18) |
| 4 | changes to RBAC, webhooks, CSRs, Kyverno policies, namespaces, service accounts, NetworkPolicies | **RequestResponse** | "who changed the rules": full before/after |
| 5 | reads by the control plane and the platform's own controllers | None | volume (section 4.2) |
| 6 | every other change | Request | what was changed |
| 7 | everything else | Metadata | the catch-all |

The most important rule is the one that *doesn't* log: if Secrets were logged at `Request`, every `kubectl create secret` would put the password, base64-encoded, into a file that log shippers copy everywhere. Then the audit log is the leak. The test checks this directly: it creates a Secret with a random value, reads it, then searches every audit file for the value, both plain and base64-encoded, and must find nothing.

### 4.2 What it costs, and what 30 days really means

The first policy logged **about 1 MiB a minute, roughly 1.4 GiB a day**, on a two-node lab with no users. That was measured over one minute a few minutes after the API server started, so some of it is reconnection; the ranking below is from steady state. The largest sources, by bytes:

```text
 290 KiB  Request          kyverno-cleanup-controller  create  selfsubjectaccessreviews   (a loop)
 264 KiB  RequestResponse  kyverno-admission-controller update validatingwebhookconfigurations
 162 KiB  RequestResponse  kyverno-admission-controller update mutatingwebhookconfigurations
 147 KiB  Metadata         kyverno-reports-controller  get     ephemeralreports
  96 KiB  Metadata         system:node:minikube-m02    watch   configmaps
```

Webhook controllers (Kyverno, Tekton) re-write their own webhook configuration every few seconds, to refresh the CA bundle. "Changes to webhooks at full body" was meant for a person disabling a webhook, and here it caught a controller doing housekeeping. The tuning keeps that distinction:

- **A webhook's own controller** updating **its own** webhook configurations or policies is logged at `Metadata`. The same change by anyone else still gets the full body.
- **Reads by the platform's controllers** (service accounts in kube-system, kyverno, tekton-*, monitoring, argocd, external-secrets, falco, velero, ingress-nginx) are dropped. Reads by people and by **application** service accounts are kept: a token stolen from an app pod is the likeliest one to be abused.
- **The kubelets' reads** are dropped. The Node authorizer already limits each kubelet to its own pods' objects.
- **Kyverno's cleanup controller** asking "can I?" about itself in a loop is dropped by name, for that one identity only.

The result was about **170 KiB a minute, 239 MiB a day: 83% less**, while every check in section 4.3 still passes.

Now the uncomfortable part. CIS checks `--audit-log-maxage=30`, `--audit-log-maxbackup=10` and `--audit-log-maxsize=100`, and all three PASS. But 10 files × 100 MB at 239 MiB a day is **about 4½ days of history**: the files are rotated away long before any of them is 30 days old (finding 5). The checks pass and the 30 days don't exist.

Retention is a property of where the log ends up, not of the flags. In production you ship the log off the node to a store with its own retention and access control: CloudWatch Logs, a SIEM, or object storage with Object Lock. PCI DSS, for example, asks for a year of audit history with the last three months immediately available. The on-node files are a buffer. Sizing that buffer is a real calculation: (bytes per day) × (how long shipping may be down) must fit in maxsize × maxbackup.

### 4.3 What the tests prove

`tests/compliance-tests.sh`, section 3. Each check makes the event and then finds it:

- a RoleBinding is created and appears at `RequestResponse`, with the user it grants (`requestObject.subjects`);
- a Secret is read and appears at `Metadata`, and at no other level;
- `kubectl exec` into a dev pod appears with `subresource: exec`;
- the canary Secret's value is in no audit file, plain or base64-encoded;
- the log was written in the last minute, so it isn't silently stuck.

### 4.4 Reading it

The log is JSON lines, one event each. Questions you'll be asked:

```bash
log() { docker exec minikube cat /var/log/kubernetes/audit/audit.log; }   # lab; production: your log store

# Who read Secrets, and which ones? (not the platform's own controllers: they're filtered at source)
log | jq -r 'select(.objectRef.resource=="secrets" and (.verb=="get" or .verb=="list"))
  | [.stageTimestamp, .user.username, .verb, .objectRef.namespace, (.objectRef.name // "*")] | @tsv'

# Who opened a shell in a pod?
log | jq -r 'select(.objectRef.subresource=="exec") | [.stageTimestamp, .user.username, .sourceIPs[0], .objectRef.namespace, .objectRef.name] | @tsv'

# Every RBAC change, with what it granted
log | jq -c 'select(.objectRef.apiGroup=="rbac.authorization.k8s.io" and .verb!="get")
  | {t: .stageTimestamp, who: .user.username, verb, kind: .objectRef.resource, name: .objectRef.name,
     role: .requestObject.roleRef.name, subjects: [.requestObject.subjects[]?.name]}'

# What was refused? (403s are often the first sign of someone probing)
log | jq -r 'select(.responseStatus.code==403) | [.stageTimestamp, .user.username, .verb, .objectRef.resource] | @tsv' | sort | uniq -c | sort -rn | head
```

Falco (chapter 18) can also read the audit log as an event source (its `k8saudit` plugin) and alert in real time, for example "someone created a ClusterRoleBinding to cluster-admin". That is the next step from *recorded* to *detected*.

## 5. Pod Security on every namespace

Chapter 14 set Pod Security on the namespaces the platform team owns. Ten others had **no label at all**, which means any pod was admitted, including a privileged one that mounts the node's root filesystem. Chapter 19 found this for Harbor (finding 22). It was true for Vault, Argo CD, Kyverno and more.

### 5.1 Choosing a level without breaking anything

For each namespace, ask the API server what a level would break, without applying it:

```bash
kubectl label --dry-run=server --overwrite ns vault pod-security.kubernetes.io/enforce=restricted
# Warning: existing pods in namespace "vault" violate the new PodSecurity enforce level "restricted:latest"
# Warning: vault-0: unrestricted capabilities, seccompProfile
```

Then take the strictest level that passes, **and check the pods that aren't running right now** (finding 8). The dry-run only looks at existing pods. local-path-storage passed `baseline`, because its only running pod was the provisioner. But to create or delete a volume, the provisioner starts a **helper pod** in that namespace that mounts the node's disk with `hostPath`, which `baseline` forbids. Enforcing `baseline` would have broken every new local-path volume, at the next PVC, long after the change. The same check covered CronJobs: the Vault and Harbor backup jobs' pod templates are restricted-compliant (non-root, all capabilities dropped, seccomp `RuntimeDefault`).

### 5.2 The result

All in `gitops/namespaces.yaml`, with the reason next to each level, except the two namespaces minikube's addons own: local-path-storage and ingress-nginx are labelled by `cluster/compliance/label-addon-namespaces.sh` (finding 15). `enforce-version` is pinned to `v1.37`, so a cluster upgrade can't tighten the rules under running workloads without a decision. `warn` and `audit` are `restricted` everywhere (`baseline` for kube-system's warnings), so even a privileged namespace reports what isn't restricted.

| Level | Namespaces |
|---|---|
| restricted (13) | platform-dev, drtest, tekton-pipelines, tekton-pipelines-resolvers, argocd, external-secrets, **harbor**, kyverno, **vault**, platform-sandbox, default, kube-public, kube-node-lease |
| baseline (1) | tekton-chains: the upstream manifest sets no securityContext (follow-up: patch it, section 8) |
| privileged (8), each with its reason | kube-system (control plane, CNI, CSI), ingress-nginx (hostPort 80/443), local-path-storage (hostPath helper pods), monitoring (node exporter), falco (eBPF), velero (node agent reads volumes), platform-ci (rootless BuildKit; Kyverno enforces restricted there instead, chapter 16), compliance (kube-bench) |

**Vault was fixed, not excused.** It already ran as uid 100 with no privilege escalation. It lacked `capabilities: drop: [ALL]` and seccomp `RuntimeDefault`. It needs no capability because `disable_mlock = true`: without that it would need `IPC_LOCK`. Both are in `cluster/vault/values.yaml`. The StatefulSet uses `updateStrategy: OnDelete`, so the new pod spec only applies when the pod is deleted, and a restarted Vault comes back **sealed**. It was unsealed from `~/.vault-lab/init.json` through stdin, as in chapter 15.

The tests check that every namespace has a level, that `privileged` appears only in those 8, and that `vault` and `harbor` really refuse a pod that `restricted` forbids.

**A label can be taken away by someone else's `apply`** (finding 15). After a reboot and `minikube start`, the tests found local-path-storage with no enforce level at all. On every start minikube re-applies each addon's manifest from `/etc/kubernetes/addons/` with client-side `kubectl apply`, and those manifests have no Pod Security labels. Client-side apply is a three-way merge between the new file, the live object and the `kubectl.kubernetes.io/last-applied-configuration` annotation. Our `kubectl apply -f gitops/namespaces.yaml` had recorded our labels in that annotation, so minikube's apply read them as "applied before, gone from the file now" and deleted them. Nothing logged it as an error; the namespace simply stopped enforcing anything.

The fix uses the same mechanism the other way round. `kubectl label` doesn't write to the last-applied annotation, so a label set that way is invisible to the merge and survives it. The script removes the annotation first, then labels. It was tested by replaying minikube's own apply (`docker exec minikube kubectl apply -f /etc/kubernetes/addons/storage-provisioner-rancher.yaml`): the labels stayed. The general lesson: **when two tools apply the same object, only one may own each field.** In production that conflict shows up between Helm, Argo CD and hand-run `kubectl apply`. Server-side apply makes it visible with field managers and conflict errors instead of a silent delete.

## 6. NetworkPolicies for Harbor

### 6.1 The design

Before: any pod in any namespace could open a connection to Harbor's PostgreSQL (users, robot accounts, the audit log) and Redis (job queue, sessions). Only a password stood in the way, and the password is in a Secret that more than one thing can read.

`cluster/harbor/network-policies.yaml` (ingress only):

| From | To | Port |
|---|---|---|
| platform-ci (Tekton pushes), tekton-chains (signatures), kyverno (signature checks), the nodes (containerd pulls) | nginx, the only entry point | 8080, 8443 |
| any pod in `harbor` | core, portal, registry, trivy, jobservice, nginx | any |
| core, jobservice, the backup job | database | 5432 |
| core, jobservice, registry, trivy | redis | 6379 |

How it fits together: NetworkPolicies **add up**. A pod is reachable if any policy that selects it allows the connection. The first policy selects every pod and allows nothing, so anything not listed is refused. The `intra-harbor` policy uses `component NotIn [database, redis]`, so the two data stores only get their own, shorter lists. `NotIn` also matches pods that have no `component` label at all, such as the backup job.

Egress is left open: Harbor's Trivy downloads its vulnerability database from the internet, and replication reaches other registries. Locking egress is the next step, and it needs those destinations listed first.

### 6.2 Test the CNI, don't assume it

A NetworkPolicy is only an API object. The network plugin enforces it, or doesn't. docs/03 and docs/17 said kindnet, minikube's CNI, doesn't enforce NetworkPolicy. Chapter 18 proved it does, and so did this chapter. The two older pages were wrong, and are corrected (finding 10).

Two questions were tested on a throwaway namespace before the Harbor policies were applied:

1. **Does a deny-all block the kubelet's probes?** Redis uses a TCP readiness probe, and the kubelet connects from the node's IP. If probes were blocked, Redis would go unready and Harbor would fail. Test: a pod with a TCP probe, under a deny-all policy. It stayed Ready, so kindnet admits node-to-pod traffic. Other CNIs differ, which is why the policy also names the node network (`192.168.49.0/24`) for nginx, to state the intent explicitly.
2. **Does it block other pods?** Yes. A pod in platform-sandbox got `BLOCKED`.

### 6.3 Proving Harbor still works

Before and after, from `tests/compliance-tests.sh` section 5:

```text
BEFORE                                             AFTER
FAIL  platform-sandbox -> database: REACHED        PASS  platform-sandbox cannot reach Harbor's database
FAIL  platform-sandbox -> redis: REACHED           PASS  platform-sandbox cannot reach Harbor's redis
FAIL  platform-sandbox -> registry: REACHED        PASS  platform-sandbox cannot reach Harbor's registry
PASS  platform-ci (Tekton) reaches the registry    PASS  platform-ci (Tekton) reaches the registry
PASS  kyverno reaches the registry                 PASS  kyverno reaches the registry
PASS  Harbor reports every component healthy       PASS  Harbor reports every component healthy
```

Then the real workflows, each of which crosses a policy:

- **The pipeline**: a full Tekton run (build, scan, push to Harbor, Chains signs). It succeeded in about 6.5 minutes, and the image is signed.
- **The database backup** (backup pod to database): 49 tables dumped and uploaded. **The restore test**: 11/11.
- **A node pulling from Harbor.** This failed, and not because of the policy (finding 9): the nodes couldn't **resolve** `harbor.harbor.svc.cluster.local` at all. `trust-nodes.sh` (chapter 16) adds that name to each node's `/etc/hosts`, and chapter 19's node-failure drill had restarted a node, which rewrote the file. So since that drill, no node could pull from Harbor, and nothing noticed, because nothing running uses Harbor images. After `trust-nodes.sh`, both nodes reach Harbor: TLS completes and Harbor asks for credentials, because the project is private. A connectivity check found a bug that wasn't about connectivity. Re-run `trust-nodes.sh` after any node restart, not only after `minikube start`.

## 7. Findings

| # | Finding | Fix or decision |
|---|---|---|
| 1 | kube-bench couldn't reach the API server for the version, **assumed 1.18 and ran CIS 1.6** against Kubernetes 1.37, with only a warning. | `--benchmark cis-2.0` named explicitly; the newest available, written for 1.34–1.35. |
| 2 | kube-bench's image and release checksums aren't signed. | Pinned by digest, scanned (24 HIGH, all fixable), short-lived and read-only. Recorded. |
| 3 | The upstream job **created four empty directories on each node** (hostPath without `type`) and didn't mount minikube's etcd, so 1.1.11 failed falsely. | `type: Directory` on every mount, the directories removed, minikube's etcd path mounted. |
| 4 | kubelets serve **self-signed** certificates, so `--kubelet-certificate-authority` would break `logs`/`exec`. | `serverTLSBootstrap`, each CSR checked (node identity, exact SANs) before approval. Renewals need approval too (runbook 20-C). |
| 5 | The audit log was **1.4 GiB/day**. After tuning, 239 MiB/day, so the CIS rotation flags PASS but keep **about 4½ days, not 30**. | Named noise rules (83% less); retention belongs to the log store the files are shipped to. |
| 6 | minikube (like `kubeadm upgrade`) can regenerate the manifests and the kubelet config, silently dropping every flag here. Without the encryption config, the API server **can't read any Secret**. | `make compliance` is idempotent; re-run after `minikube start` (runbook 20-A). Production: put it in `ClusterConfiguration`. |
| 7 | The API server reads the audit policy and the encryption config **only at start**. The first policy change was silently ignored. | A hash of both as a pod annotation: a change to either restarts the API server. |
| 8 | A Pod Security dry-run only sees **running** pods. local-path-storage passed `baseline`, but its helper pods need hostPath, so enforcing it would have broken new volumes later. | `privileged` with the reason; CronJob templates checked by hand. |
| 9 | Since chapter 19's node drill, **no node could pull from Harbor**: the `/etc/hosts` entry was lost and nothing noticed. | `trust-nodes.sh` re-run; found while testing the NetworkPolicies. |
| 10 | docs/03 and docs/17 said kindnet doesn't enforce NetworkPolicy. It does (chapter 18, section 6.2). | Corrected. |
| 11 | With encryption at rest, **an etcd snapshot without the key is a cluster with unreadable Secrets**. | Key kept offline, apart from the snapshots; runbook C gets a step 0. |
| 12 | Two checks failed once, right after an API server restart (clients reconnecting). | The test suite waits for `/readyz` and Harbor first. |
| 13 | Trivy: the kube-bench pod had no pod-level security context (KSV-0118) and needs host PID (KSV-0010). | Explicit `runAsUser: 0` and seccomp; KSV-0010 accepted for that file only, with the reason. |
| 14 | Shortening service-account tokens to 1 hour can break a client that reads its token once, and **running pods keep their old 1-year token for up to 24 hours**, hiding the problem. | Tested after a restart, past the first token's expiry: the kubelet rotated Vault's token at 80% of its life, and an ESO sync through Vault still succeeded (section 3.4). |
| 15 | After `minikube start`, **local-path-storage had no Pod Security level**: minikube re-applies its addon manifests, and the client-side three-way merge deleted the labels our `kubectl apply` had recorded in the last-applied annotation. | The two addon-owned namespaces are labelled with `kubectl label` by `label-addon-namespaces.sh` (section 5.2), tested against minikube's own apply. |
| 16 | The NetworkPolicy check "kyverno reaches the registry" printed **nothing** once, though the connection worked: `kubectl run -i --rm` lost the output of a pod that exited before kubectl attached. | The probe creates the pod, waits for `Succeeded`, reads the log, then deletes it. |

Chapter 19's findings 3 (etcd not encrypted) and 22 (Harbor without Pod Security or NetworkPolicy) are closed by sections 3.3, 5 and 6.

## 8. What this doesn't cover yet

- **Shipping the audit log off the node**: to a log store with 30+ days of retention and its own access control (section 4.2), and alerting on it. Done in [chapter 22](22-centralised-logging-and-siem.md): Loki keeps 30 days, and nine detection rules run over the audit log.
- **KMS v2** instead of a key file on the node: in the lab that would mean Vault's transit engine as a KMS plugin.
- **Encryption key rotation**, drilled: add a new key first, restart, rewrite every Secret, then remove the old key. The procedure is runbook 20-B; it hasn't been run.
- **Egress NetworkPolicies** for Harbor, and NetworkPolicies for the other platform namespaces (Vault first: only ESO should reach it).
- **tekton-chains at `restricted`**: patch the upstream Deployment's securityContext.
- **The 66 manual WARNs**: each needs a person's decision. RBAC (CIS 5.1) is partly covered by chapter 15's tests.
- **Continuous compliance**: run `make cis` on a schedule and alert when the gate fails, so a regression is noticed within a day, not at the next audit.

## Runbooks

### 20-A. After `minikube start`, or the API server won't start

1. If `kubectl` hangs: `docker exec minikube crictl ps -a | grep kube-apiserver` and read its logs with `crictl logs <id>`. A bad flag or a missing file says so in the first lines.
2. To roll back: `docker exec minikube cp /etc/kubernetes/manifests-backup/kube-apiserver.yaml /etc/kubernetes/manifests/` (the original, before this chapter). The API server then starts **without** encryption: Secrets already encrypted can't be read until step 3.
3. `make compliance`, then `make compliance-test`. The script restores every file and flag, and the addon namespaces' Pod Security labels (finding 15). After `minikube start`, also run `cluster/harbor/trust-nodes.sh` (finding 9), and unseal Vault (it always comes back sealed).

### 20-B. Rotate the encryption key

1. Add a new key **second** in the `secretbox.keys` list. Restart the API server (the script does this through the hash). Now every API server can read the new key.
2. Move the new key to **first**. Restart. New writes use it.
3. Rewrite every Secret (step 3 of the script).
4. Check in etcd that each value uses the new key. The key name is in the prefix: `k8s:enc:secretbox:v1:<name>:`.
5. Remove the old key. Restart. Back up the new config offline.

With more than one API server, every one must finish step 1 before any does step 2. Otherwise one server writes with a key another can't read yet.

### 20-C. A kubelet's serving certificate is expiring (yearly)

1. `kubectl get csr`: renewals show as `Pending`, signer `kubernetes.io/kubelet-serving`.
2. Run `make compliance`: its approval step checks each one (node identity, exact SANs) before approving. Never `kubectl certificate approve` a CSR you haven't decoded.
3. If it expired anyway: `kubectl logs`/`exec` to that node fail with an x509 error. Approve, then confirm with `make compliance-test`, section 4.

### 20-D. A new CIS FAIL

1. Read the check's `audit` and `actual_value` in the JSON report. Is it real, or the scanner (finding 3)?
2. Fix it, or add it to `cis-exceptions.yaml` with a reason, evidence a reviewer can run, an owner and a review date no more than 6 months out. The change goes through a PR, so the decision has a reviewer and a history.

## Interview questions

1. *How do you know Secrets are encrypted at rest?* Not with `kubectl get secret`: the API decrypts on read, so it looks the same either way. Read etcd directly: each value must start with `k8s:enc:<provider>:v1:`. And then remember that existing Secrets stay plaintext until they're rewritten.
2. *You turned on encryption at rest. What changed for disaster recovery?* The key is now required to restore. Keep it offline and separate from the snapshots. A restored control plane needs the encryption config before the API server starts.
3. *What do you log at which audit level, and what do you never log?* Never log the body of Secrets, ConfigMaps or tokens, or the audit log becomes a copy of every credential. Log RBAC, webhook and policy changes with full bodies. Drop the cluster's own high-volume reads by name, not broadly.
4. *The CIS check for 30-day audit retention passes. Is the audit log kept for 30 days?* Not necessarily: here the rotation keeps about 4½ days. Retention is where the logs are shipped, sized from bytes per day.
5. *What does `--kubelet-certificate-authority` protect, and why might turning it on break things?* It makes the API server verify the kubelet on `exec`/`logs`. Kubelets self-sign by default, so you need `serverTLSBootstrap` and CSRs approved after checking their identity and SANs, including renewals every year.
6. *How do you pick a Pod Security level for an existing namespace?* `kubectl label --dry-run=server` shows which running pods would be refused. Then check what isn't running now (CronJobs, helper pods, Jobs), because the dry-run can't see them.
7. *A scan shows a FAIL that you can't fix. What do you do?* An exception with a reason, evidence, an owner and an expiry, in version control. A gate that fails on new FAILs, expired exceptions and stale ones.
8. *How do you prove a NetworkPolicy works?* Open the connection that should fail from where it should fail, and the ones that should work from where they should work. Then run the real workflows across it. Don't assume your CNI enforces policies.

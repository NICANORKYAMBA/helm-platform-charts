# 19. Backup and disaster recovery

Chapters 9–18 built a platform: GitOps, signed images, Vault, a pipeline, SLOs, runtime detection. This chapter asks what happens when parts of it are **lost**, and proves the answers by actually losing them.

There are four kinds of loss, and each needs its own answer:

| What is lost | Example | What brings it back | Proved by |
|---|---|---|---|
| The cluster's state (etcd) | control plane disk dies, bad upgrade | encrypted etcd snapshot | `tests/etcd-restore-test.sh` |
| A namespace and its data | `kubectl delete ns`, a bad Helm hook, ransomware | Velero backup with volume data | `tests/velero-drill.sh` |
| The secrets (Vault) | Vault's volume lost or corrupted | Vault raft snapshot + the original unseal key | `tests/vault-restore-test.sh` |
| Harbor's database | volume lost, bad upgrade | encrypted `pg_dump` | `tests/harbor-restore-test.sh` |
| A node | power loss, kernel panic | Kubernetes rescheduling, and you | `tests/node-failure-drill.sh` |

The rule behind every section: **a backup you haven't restored is a hope, not a backup.** Each one here is restored by a script, and every script can fail. Two of them did, the first time, and that's how findings 7 and 8 were found.

```text
                        lab host (outside the cluster)
 minikube cluster       ┌──────────────────────────────────────────────┐
 ┌───────────────────┐  │ SeaweedFS S3 (dr-s3), 192.168.49.1:8333      │
 │ CronJob etcd-backup ├──┼─▶ etcd-backups/  (age-encrypted snapshots)   │
 │ CronJob vault-backup├──┼─▶ vault-backups/ (raft snapshots)            │
 │ Velero + node agent ├──┼─▶ velero/        (manifests + Kopia data)    │
 └───────────────────┘  │ one key per bucket, versioning on            │
                        └──────────────────────────────────────────────┘
                          ~/.dr-lab/  keys (mode 600), age private key
                          restore tests run here, against throwaway etcd/Vault
```

## 1. Where backups go: off the cluster

A backup stored in the cluster dies with the cluster. So the first decision is where backups live.

**The store.** SeaweedFS 4.59, an S3-compatible object store, runs as a docker container on the host. It's bound to `192.168.49.1`, the minikube bridge, so it's reachable from the nodes and not from the LAN. [cluster/dr/s3-store.sh](../cluster/dr/s3-store.sh) (`make dr-store`):

- verifies the image's cosign signature (identity: SeaweedFS's release workflow at tag 4.59) before running it, pinned by digest;
- creates three buckets with **versioning** on: `etcd-backups`, `vault-backups`, `velero`;
- creates one identity per bucket, each scoped to its own bucket, plus an admin identity used only from the host by the restore tests. Keys are written to `~/.dr-lab/` (mode 700, files 600), never printed.

Checked: the velero key can write to `velero` and gets **AccessDenied** on `etcd-backups` and `vault-backups`; anonymous requests are denied; the port listens only on the bridge address; a pod in the cluster reaches it.

Why not MinIO? It was the default answer for years, but its community edition stopped publishing releases and images in late 2025 (finding 1). Installing an unmaintained storage server to hold your backups is the wrong trade.

**The lab's limit.** "Off-cluster" here still means the same laptop (finding 2). It survives the cluster's loss, not the machine's. In production the store is in **another account and region**: S3 with versioning, Object Lock, KMS and cross-region replication, so that whoever compromises the cluster can't delete its backups.

## 2. etcd: the cluster's state

etcd holds every Kubernetes object. With a snapshot of it, you can rebuild the control plane exactly as it was.

### 2.1 The finding that shaped this section

Before backing etcd up, look at what's in it:

```bash
# read one Secret's raw bytes straight from etcd (lab only)
... etcdctl get /registry/secrets/platform-dev/platform-backend-api | head -c 16
k8s␀...           # "k8s:enc:" would mean encrypted at rest. This is plain protobuf.
```

The API server has no `--encryption-provider-config`, so **Secrets are stored unencrypted in etcd** (finding 3). An etcd snapshot is therefore a file containing every password, token and key in the cluster. Leaving it as plaintext in a bucket would turn the backup into the biggest leak on the platform.

So snapshots are **encrypted before they leave the node**, with [age](https://age-encryption.org) v1.4.0 and a public key. The CronJob holds only the public key (a post-quantum `age1pq…` recipient, in ConfigMap `etcd-backup-recipients`). The private key, `~/.dr-lab/age-backup.key`, never enters the cluster. Someone who steals the bucket, or the cluster, can't read the backups. Only whoever holds the offline key can restore.

Encryption at rest itself (an `EncryptionConfiguration` with a KMS provider) is a cluster change, left for chapter 20 (compliance).

### 2.2 The backup job

[cluster/dr/etcd-backup.yaml](../cluster/dr/etcd-backup.yaml), CronJob `etcd-backup` in `kube-system`, every 6 hours at :17:

1. **snapshot** (init, the `registry.k8s.io/etcd:3.7.0-0` image by digest): `etcdctl snapshot save` against the node's etcd, with the `healthcheck-client` certificate from the node.
2. **verify** (init): `etcdutl snapshot status`. A corrupt snapshot fails the Job here, not at restore time.
3. **upload** (aws-cli by digest): checks the SHA-256 of the `age` binary, encrypts the snapshot, **deletes the plaintext**, writes a `.sha256`, uploads both to `s3://etcd-backups/minikube/<timestamp>/`.

Design notes:
- It runs on the control-plane node (nodeSelector and toleration), as root, with hostPath mounts for the etcd certificates, which are root-only files. Trivy reports these as MEDIUM (KSV-0012, 0023, 0037), accepted (finding 4). CI fails on any HIGH or CRITICAL in this file.
- **Any etcd client certificate is full access.** etcd has no RBAC here, so the healthcheck-client cert can read every key (finding 4). That's why this job's pod has no service account token, a read-only root filesystem and no capabilities, and why it runs only on the node that already has those files.
- The etcd image has no shell, and `age` isn't in any image on this slow link (about 60 KB/s), so `install.sh` downloads age once, checks it against GitHub's asset digest, and copies it to the node at `/var/lib/minikube/dr-tools/age`. The job re-checks its SHA-256 on every run (finding 5).

### 2.3 Proving the restore

[tests/etcd-restore-test.sh](../tests/etcd-restore-test.sh) (`make etcd-restore-test`) never touches the live cluster:

```text
download the newest backup (admin key) → check sha256 → decrypt with the offline key
→ etcdutl snapshot restore into a new data dir → start a throwaway etcd container on it
→ wait for health → count keys, look up three specific objects → report the at-rest prefix
```

Result: **7/7 in 6 s**, 1,401 keys, and the note *"Secrets in this snapshot are NOT encrypted at rest"*. The first version took 305 s because it queried etcd before it was ready. Now it waits for `endpoint health`.

What it doesn't do is replace the live control plane's etcd. On minikube that means stopping the static pods, restoring into `/var/lib/minikube/etcd` and restarting, which is the runbook below. The test proves the hard part: the backup can be decrypted, it's a valid snapshot, and it contains the cluster.

> On EKS, GKE or AKS you can't back up etcd: the provider runs it. There, "cluster state" is git (Argo CD) plus Velero's `cluster-resources` backup (section 3.4).

## 3. Velero: namespaces and their data

etcd restores *everything* to one point in time. Usually you need less: one namespace, deleted by mistake, with its volumes. That's Velero's job.

### 3.1 Install

Velero 1.18.2, chart 12.2.6, with the AWS plugin 1.14.5 pointed at the `velero` bucket ([velero-values.yaml](../cluster/dr/velero-values.yaml), `make dr`):

- The chart has no provenance file and the images are unsigned (finding 6). install.sh checks the chart's SHA-256 against the repository index, and the images are pinned by digest.
- Pod volumes are copied by the **node agent** (a DaemonSet) using **Kopia**: it reads each volume's files from the host and uploads them, deduplicated and encrypted with a repository key, to the bucket. The node agent needs hostPath access to every pod's volumes, so namespace `velero` is `privileged` (gitops/namespaces.yaml).
- No Velero CLI: it's a 61 MB download on this link. Backups and restores are `Backup` and `Restore` objects, applied with kubectl. That's also how you'd drive Velero from GitOps or CI.

### 3.2 The drill subject

[tests/fixtures/dr-ledger.yaml](../tests/fixtures/dr-ledger.yaml): namespace `drtest` (Pod Security `restricted`) with a ConfigMap, a Secret and a StatefulSet `ledger`. Every second it appends a record to its volume and `fsync`s it:

```text
<n> <timestamp> <sha256(n timestamp prev)> <prev>
```

Each record carries the hash of the one before (a hash chain). After a restore, a check that walks the file proves the data is **complete and unmodified**, not merely present. A missing, reordered or edited line breaks the chain. On start it logs `resuming at record N`, so you can see exactly how much came back.

### 3.3 The drill

[tests/velero-drill.sh](../tests/velero-drill.sh) (`make velero-drill`):

1. check the chain; note the count;
2. `Backup` of `drtest` with `defaultVolumesToFsBackup: true`; wait for `Completed`; check a PodVolumeBackup succeeded. **If anything failed, stop here**: never run the destructive step on a bad backup;
3. wait 10 s (those writes are the RPO), delete the namespace, and check its PersistentVolume is gone too;
4. `Restore`; wait for the ledger to be Ready;
5. check the chain, the restored record range, the Secret and the ConfigMap.

It took three runs.

**Run 1: `PartiallyFailed`, and the namespace was deleted anyway.**

```text
level=error msg="Error backing up item" error="... error to connect to repository: unable to write config file:
unable to create config directory: mkdir /nonexistent: read-only file system"
```

The hardening caused it (finding 7). Velero ran as uid 65534 (`nobody`, whose home is `/nonexistent`) with a read-only root filesystem, and Kopia writes its config under `$HOME`. The fix is `HOME=/scratch`, the chart's emptyDir, set through `configuration.extraEnvVars`, which the chart applies to both the server and the node agent. The script's second mistake was carrying on to the delete. It now aborts. The restore that followed brought back the namespace with an **empty** volume: the ledger started again at record 1.

**Run 2: `Completed`, and still no data.** The drill stopped because no PodVolumeBackup existed. The Backup had one warning:

```text
level=warning msg="Volume data in pod drtest/ledger-0 is a hostPath volume which is not supported for pod volume backup, skipping"
```

This is the most important finding in the chapter (finding 8). The default StorageClass `local-path` (rancher local-path-provisioner) creates **hostPath** PersistentVolumes, and Velero's file-system backup skips hostPath volumes. It says so with a warning and still marks the Backup **Completed**. Every PV in this cluster is local-path:

```text
harbor  harbor-registry (10Gi), database-data-harbor-database-0, data-harbor-trivy-0, data-harbor-redis-0, harbor-jobservice
vault   data-vault-0, audit-vault-0
drtest  data-ledger-0
```

A monitoring dashboard showing "all backups Completed" would have been green while not one byte of Harbor's database or registry was protected. Two lessons:
- **Alert on warnings and on PodVolumeBackup counts**, not only on the Backup's phase.
- **Know which volume types your backup tool can read.** Velero's file-system backup supports any volume type except hostPath. This cluster also has the csi-hostpath driver (`csi-hostpath-sc`) and a VolumeSnapshotClass, which I had wrongly assumed were absent. The fixture now uses `csi-hostpath-sc`.

**Run 3: 10/10.**

```text
  PASS  chain valid before the backup: 37 records
  PASS  backup Completed            (items 23, errors 0, warnings 0)
  PASS  volume data backed up (6767 bytes)
  PASS  namespace and PV pvc-9d1503cd-... gone
  PASS  restore Completed
  PASS  ledger serving again 65 s after the delete (RTO)
  PASS  chain valid after the restore: 48 records
  PASS  volume restored with records 1-44 (backup window: 37-53)
   RPO: 20 records written after the backup were lost (one per second)
  PASS  Secret restored
  PASS  ConfigMap restored
```

- **RPO** (data lost): 20 s here, because the drill deleted the namespace 20 s after the backup. In real life the RPO is up to the schedule's interval. `drtest-data` runs hourly, so up to an hour.
- **RTO** (time to serving): 65 s from the delete, of which about 60 s was the namespace deletion itself. The restore took about 15 s.
- Records 1–44 came back from a backup that started at 37 and ended at 53. File-system backup copies a **live** volume, file by file, at some moment inside the backup window. For an append-only file with fsync'd lines that's fine. For a database it isn't (section 3.5).

### 3.4 Schedules

[cluster/dr/velero-schedules.yaml](../cluster/dr/velero-schedules.yaml), applied by install.sh:

| Schedule | What | When | Kept |
|---|---|---|---|
| `cluster-resources` | every object in every namespace, Secrets included, no volume data | every 6 h | 7 days |
| `drtest-data` | `drtest` with its volume data | hourly | 3 days |

Why back up manifests when git has them? Git holds what Argo CD deploys. It doesn't hold what controllers and people create at runtime: Secrets synced by ESO, Harbor robot secrets, Kyverno reports, the Vault backup role's ServiceAccount. A manual run: **1,257 objects in 10 s**, no errors or warnings.

`useOwnerReferencesInBackup: false` keeps the backups if someone deletes the Schedule. Volume data is opt-in per namespace on purpose: turning it on for Harbor or Vault would produce more "Completed" backups with nothing in them.

### 3.5 What file-system backup can't do

- **Databases.** Copying a running Postgres's files gives a torn copy. Harbor's database needs either a pre-backup hook (`pre.hook.backup.velero.io/command: pg_dump ...` into a volume that's then backed up) or a crash-consistent CSI snapshot. Not done here; it's a follow-up in section 7.
- **Snapshots.** CSI snapshots are point-in-time and fast, but the csi-hostpath driver keeps them **on the node**. Velero's data mover (`snapshotMoveData: true`) copies a snapshot to the bucket. On EKS this is the standard path: EBS CSI snapshots, moved to S3 in another region.

## 4. Vault: the secrets

Velero can't read Vault's volume (local-path), and shouldn't: Vault has its own consistent snapshot API.

### 4.1 The backup job

[cluster/dr/vault-backup.yaml](../cluster/dr/vault-backup.yaml), CronJob `vault-backup` in `vault`, every 6 hours at :47:

- The pod logs in with its **own** identity: a projected service account token (audience `vault`, 10 minutes) for ServiceAccount `vault-backup`, role `vault-backup`, policy `raft-snapshot`:
  ```hcl
  path "sys/storage/raft/snapshot" { capabilities = ["read"] }
  ```
  Checked: that token can take a snapshot and gets **403** reading `secret/` data. The Vault token lives 5 minutes, and the job revokes it as soon as the snapshot is saved.
- `vault operator raft snapshot save`, then upload with a `.sha256` to `s3://vault-backups/minikube/<timestamp>/`.
- The snapshot is **encrypted by Vault's barrier**: without the unseal key(s) it can't be read. That's why it isn't age-encrypted as well, and also why **the unseal key is part of the backup**. A snapshot without the key that sealed it is useless.

### 4.2 Proving the restore

[tests/vault-restore-test.sh](../tests/vault-restore-test.sh) (`make vault-restore-test`) restores into a throwaway Vault container on the host (port 127.0.0.1:18200), not into the cluster. Getting it to pass taught three things you'd otherwise learn during an outage:

1. **After `snapshot-force`, the node seals itself.** It runs for about 15 s on the throwaway Vault's keyring, then logs *"failed to perform key upgrades"* and seals (finding 10). The procedure is: restore, **restart**, then unseal with the **original** key. The test checks that the throwaway's own key now fails with "failed to decrypt", and that the original key works.
2. **No leader is elected.** The snapshot carries the original cluster's raft membership (`vault-0.vault-internal:8201`), which doesn't exist on the new machine (finding 11). Fix: raft's peers.json recovery. Before the restart, write `data/raft/peers.json` with the new node's ID and address:
   ```json
   [{"id": "<contents of data/node-id>", "address": "127.0.0.1:8201", "non_voter": false}]
   ```
3. **The audit device fails closed.** The restored configuration includes the file audit device at `/vault/audit/audit.log`. If that path can't be written, Vault won't become active (finding 9). Correct behaviour for a security tool, but the restore target must have the original's audit paths.

Result: **8/8 in 20 s**:

```text
  PASS  checksum matches
  PASS  throwaway Vault unsealed
  PASS  snapshot restored (HTTP 204)
  PASS  after restart it is sealed
  PASS  its own key no longer unseals it (the restored data needs the original keys)
  PASS  unsealed with the original key
  PASS  active and serving
  PASS  API_KEY in the restored Vault matches the cluster (d4a43d57)
   policies: default default-ceiling platform-dev-read raft-snapshot root
   kubernetes roles: platform-dev-eso vault-backup
```

The secret comparison prints a SHA-256 prefix, never the value. The value in the restored Vault matches the one ESO synced into `platform-dev`, including the rotation done in chapter 18's drill.

Also noticed: namespace `vault` has **no Pod Security label** (finding 12). Every other platform namespace has one. Follow-up for chapter 20.

### 4.3 Harbor's database

Finding 8 left Harbor unprotected: all five of its volumes are local-path. The images can be pushed again from CI. The **database** can't be rebuilt: users, password hashes, projects, robot accounts, retention and immutability rules, and the index of which artifact is which. So it gets the same treatment as Vault: an application-native, consistent dump.

[cluster/dr/harbor-db-backup.yaml](../cluster/dr/harbor-db-backup.yaml), CronJob `harbor-db-backup` in `harbor`, every 6 hours at :27:

1. **dump** (the `harbor-db` image by digest, so `pg_dump` matches the server's PostgreSQL 18.6): `pg_dump -Fc` of database `registry` over the network, with Harbor's own database password from its Secret. `pg_dump` reads one transaction snapshot, so the dump is consistent while Harbor keeps running. Then `pg_restore --list` reads the archive's whole table of contents, so a truncated dump fails the Job here. Result: 276,744 bytes, 49 tables with data.
2. **upload** (aws-cli): encrypt with **gpg** to a public key (ConfigMap `harbor-db-backup-key`; the private key is in `~/.dr-lab/gnupg`, never in the cluster), delete the plaintext, upload with a `.sha256` to bucket `harbor-backups`, using key `harbor-backup`, which is AccessDenied on every other bucket (checked).

Why gpg rather than age, as for etcd: the aws-cli image already has gpg, so no hostPath and no extra binary on a node. But it's a **minimal build** (finding 23): no gpg-agent, so an import that works still exits 2; no trust database, so the usual `--trust-model always` is "invalid option"; and no compression. The job imports, then checks the key is really there, and encrypts without any trust flag.

[tests/harbor-restore-test.sh](../tests/harbor-restore-test.sh) (`make harbor-restore-test`):

```text
download the newest dump (admin key) → check sha256 → decrypt on this machine
→ throwaway PostgreSQL pod (harbor-db image, already on the nodes) in a temporary restricted namespace
→ pg_restore --exit-on-error → compare row counts and project names with the live database
```

Result: **11/11 in 13 s**. project 3, harbor_user 2, repository 3, artifact 26, robot 3, quota 3 rows, all the same as live; projects `library, platform, platform-signatures`; schema version 190. The throwaway runs in the cluster rather than in docker on the host, because its image is already cached on the nodes and the link is slow. The plaintext dump only exists in a mode-700 temp directory and in that pod, which is deleted afterwards.

Also noticed (finding 22): namespace `harbor` has **no Pod Security label and no NetworkPolicy**. Any pod in the cluster can reach Harbor's database on 5432; only the password stops it. Follow-up for chapter 20.

## 5. Node failure

The last loss isn't data: it's a machine. [tests/node-failure-drill.sh](../tests/node-failure-drill.sh) (`make node-failure-drill`, disruptive) runs `docker kill` on the worker node `minikube-m02`, which is the same as pulling its power cord: no graceful shutdown, no draining. It logs a line whenever something changes.

Before pulling the plug: m02 ran 33 non-DaemonSet pods, including Vault, ESO, Velero, Alertmanager, most of Argo CD, Harbor's redis and trivy, the ledger, and **both** replicas of `platform-dev`'s backend-api.

### 5.1 Timeline

```text
   0s  node=True    pods-on-node=33live/0terminating  vault=Running  api-endpoints=2  eso=SecretSynced  ledger=Running
  45s  node=Unknown                                                  api-endpoints=0                                   ← outage starts
 350s  node=Unknown pods-on-node=0live/33terminating  vault=...,terminating   ledger=...,terminating              ← eviction
 416s  out-of-service taint applied
 421s               pods-on-node=0live/0terminating   vault=Pending  ledger=Pending                                ← force-deleted, can't move
 444s                                                                api-endpoints=1                                   ← backend-api back
 450s                                                                api-endpoints=2
 ...   docker start: the node never came back on its own                                                             ← finding 18
 ~20m  node Ready (after a manual fix), Vault unsealed by hand, ledger running: record 219 at 19:38:31, 20 min after record 218
```

What each step means:

- **0–45 s: the node is "Unknown".** The kubelet stopped sending heartbeats. After `node-monitor-grace-period` (50 s by default) the node controller marks the node `Ready=Unknown` and its pods not ready. **The endpoints went to 0 at once**, so backend-api was down. Its PodDisruptionBudget (`minAvailable: 1`) did nothing: a PDB limits *voluntary* disruptions like drains. A dead node isn't voluntary (finding 13).
- **45–350 s: nothing moves.** Every pod has a default toleration for `node.kubernetes.io/unreachable` of **300 s**. Kubernetes waits five minutes in case the node comes back (finding 14). For a stateless service with spare capacity, that's five minutes of avoidable downtime. Lower `tolerationSeconds` for those pods, or better, don't put every replica on one node.
- **350 s: eviction.** The taint manager deletes all 33 pods. They don't disappear: they stay **`Terminating` forever**, because deletion needs the kubelet's confirmation and the kubelet is dead. ReplicaSets don't wait, so they create replacements on the other node. StatefulSets **do** wait: `vault-0`, `ledger-0`, `harbor-redis-0` and the others can only exist once, and Kubernetes can't prove the old copy has stopped (finding 15).
- **416 s: the out-of-service taint.** `node.kubernetes.io/out-of-service=nodeshutdown:NoExecute` (GA since Kubernetes 1.28) is the operator saying "I've confirmed this node is off". Within 5 s the stuck pods were force-deleted and the StatefulSets recreated them. They went **Pending**:
  ```text
  vault-0: 0/2 nodes are available: 1 node(s) didn't match PersistentVolume's node affinity, 1 node(s) had untolerated taint(s).
  ```
  Their volumes are node-local, so the pods can only run where the data is. **Vault was down until the node came back**, and with it every new secret sync (finding 15). Only apply this taint when the node is *really* off. If it's merely partitioned, you now have two copies writing.
- **444 s: backend-api back**, 94 s after the eviction and about 6 m 45 s after the outage began.

### 5.2 Recovery: what went wrong

**The node didn't come back.** After `docker start` the kubelet logged `node "minikube-m02" not found` for 5 minutes. Docker regenerates a container's `/etc/hosts` on every start, and `control-plane.minikube.internal` is added only by `minikube start`, so the kubelet couldn't find the API server (finding 18; lab-specific). Copying the two entries from the control-plane node fixed it at once, and the drill script now does this.

**Failover didn't really fail over.** 21 replacement pods sat in `ContainerCreating` for 14 minutes on the surviving node. Their images had only ever been pulled on m02, the link is slow, and the kubelet pulls **one image at a time** (`serializeImagePulls: true`, the default), so one big image blocked every pod behind it (finding 16). In production the equivalents: a registry mirror or pull-through cache in the same region, smaller images, `serializeImagePulls: false` with `maxParallelImagePulls`, and capacity that's already warm.

**The survivor drowned.** Both nodes advertise the **host's** 15 GiB as capacity, but each node container is capped at **4 GiB**. The scheduler saw plenty of room and placed 3.5 GiB of requests on the control-plane node; the kubelet's memory eviction measures against the wrong total and never triggered. The node hit its cgroup limit, swapped (host swap 10 of 10.3 GiB, I/O wait 42%), and probes timed out, so harbor-core and harbor-nginx kept being restarted (finding 17). The production version of this lesson: **size for N-1**. The remaining nodes must hold everything. And set `kube-reserved`/`system-reserved` so the kubelet's numbers are true.

**Cleanup.** When m02 returned, the ReplicaSet replacements on the survivor were still pulling. Deleting them let the scheduler place them on m02, where the images were cached. Pods stuck `Terminating` that had **never started a container** were force-deleted: no process existed, so there was no risk of two copies. Alertmanager's old pod had run its init container (completed, main containers never started), so I checked that before deleting it. The script now does this check automatically.

**Relieving the survivor.** Restarting kube-apiserver (stopping its static pod's container; it was back in 7 s) cut memory pressure from 24% to 8%, though the API server came back at 1.55 GiB. Moving the app pods back to m02 helped too, but the way I did it caused a short outage (finding 21).

**Vault came back sealed**, as every restart does with manual unsealing. Unsealed with the key from `~/.vault-lab/init.json`, then ESO re-synced. Until a person does this, every secret sync fails (finding 20).

**The ledger's data survived the power loss.** It resumed at record 218, and the chain check passed over all 1,298 records. Each line is fsync'd, so a hard kill lost nothing that had been acknowledged.

### 5.3 Draining isn't failing

For planned maintenance, `kubectl drain` evicts pods through the eviction API, which respects PDBs. A server-side dry run (`kubectl drain minikube-m02 --ignore-daemonsets --delete-emptydir-data --dry-run=server`) passed every eviction. Don't read too much into that: each dry-run eviction is checked on its own, against the current budget. It can't show that evicting backend-api's *second* replica would be blocked until the first replacement is Ready (finding 19). A real drain waits there, which is the PDB doing its job.

## 6. Findings

| # | Finding | What was done |
|---|---|---|
| 1 | MinIO's community edition stopped publishing releases and images in late 2025. | SeaweedFS 4.59, cosign-verified, pinned by digest. |
| 2 | The "off-cluster" store is on the same host as the cluster. | Lab limit, documented. Production: another account and region, Object Lock, replication. |
| 3 | **etcd isn't encrypted at rest** (no `--encryption-provider-config`; raw values start with `k8s`, not `k8s:enc:`). Every snapshot contains every Secret in plaintext. | Snapshots age-encrypted on the node to a post-quantum public key; private key offline. **Fixed in chapter 20**: Secrets are now encrypted at rest (secretbox), verified in etcd. |
| 4 | Any etcd client certificate has full access (no RBAC in etcd). The backup job must run as root with hostPath in kube-system (Trivy MEDIUM ×5). | Accepted, scoped: control-plane node only, no SA token, read-only root, no capabilities. CI fails on HIGH/CRITICAL. |
| 5 | The etcd image has no shell; age isn't in any image; the link is slow. | age verified against GitHub's digest, placed on the node once, re-hashed on every run. |
| 6 | Velero's chart has no provenance file and its images are unsigned. | Chart SHA-256 checked against the index; images pinned by digest. Risk recorded. |
| 7 | **Hardening broke volume backup**: as uid 65534 with a read-only root, Kopia had no `$HOME`. Backup `PartiallyFailed`, and the first drill deleted the namespace anyway. | `HOME=/scratch` via `configuration.extraEnvVars`. The drill now aborts before the delete on any backup error. |
| 8 | **local-path PVs are hostPath, and Velero skips them with only a warning; the Backup still says Completed.** All 8 PVs in the cluster are local-path, Harbor's included. | Drill fixture on `csi-hostpath-sc`. Volume data opt-in per namespace. Vault covered by raft snapshots; Harbor's database needs a hook (section 7). Alert on warnings and PodVolumeBackup counts. |
| 9 | Vault's file audit device fails closed: the restored Vault won't become active unless the audit path is writable. | Restore target mounts the audit path. In the runbook. |
| 10 | After `snapshot-force`, Vault runs ~15 s on the old keyring, then seals itself. | Procedure: restore, restart, unseal with the **original** key. Tested. |
| 11 | The restored snapshot keeps the old raft membership, so no leader is elected. | peers.json recovery before the restart. Tested. |
| 12 | Namespace `vault` has no Pod Security label. | Follow-up, chapter 20. |
| 13 | Both backend-api replicas were on one node. The chart's spread rule is `ScheduleAnyway` (a preference), and nothing rebalances later. The PDB doesn't cover node failure. Outage: ~6 m 45 s. | **Fixed in chart 0.3.1**: `whenUnsatisfiable: DoNotSchedule` **with** `nodeTaintsPolicy: Honor` (otherwise the dead node still counts and the second replacement stays Pending), plus `matchLabelKeys: [pod-template-hash]`. Verified on `platform-sandbox`: one backend-api replica per node. Still open: a descheduler to rebalance after a node returns. |
| 14 | Pods wait 300 s (default `unreachable` toleration) before eviction, plus 50 s to notice. | Documented. For stateless pods with spare capacity, lower `tolerationSeconds`. |
| 15 | StatefulSet pods on a dead node stay Terminating forever; with node-local volumes they can't move even after force-deletion. Vault (one replica, local volume) was down until the node returned. | The out-of-service taint, tested. Real fix: Vault HA (3 replicas across zones) and network-attached volumes. |
| 16 | Failover stalled for 14 min: images weren't on the surviving node, and the kubelet pulls one at a time. | Documented. Production: a registry mirror in-region, parallel pulls, warm capacity. |
| 17 | Nodes report the host's 15 GiB but are capped at 4 GiB; the survivor overcommitted and thrashed. | Lab limit, documented. Production: N-1 capacity, `kube-reserved`/`system-reserved`. |
| 18 | `docker start` of a minikube node loses `control-plane.minikube.internal` from `/etc/hosts`; the kubelet can't register. | Lab-specific. The drill script restores the entries. |
| 19 | `kubectl drain --dry-run=server` checks each eviction separately, so it can't show a PDB blocking the second replica. | Documented. |
| 20 | Every Vault restart needs a person with the unseal key; until then, secret syncs fail. | Known since chapter 15. Production: auto-unseal with a cloud KMS. |
| 21 | **The failback itself caused a short outage.** To move app pods back to m02 I deleted them with `kubectl delete`, waiting on `kubectl wait -l <app>` between deletes. That wait matched the *other* old replica, which was already Ready, so it returned at once: both backend-api replicas in `platform-dev` were deleted within 3 s. `kubectl delete` doesn't go through the eviction API, so the PDB never had a say. | Runbook D, step 6: rebalance with the eviction API (`kubectl drain` on the crowded node, or evicting pods one by one), which respects PDBs, and wait for the **new** pod by name. |
| 22 | Namespace `harbor` has no Pod Security label and no NetworkPolicy: any pod can reach the database on 5432. | **Fixed in chapter 20**: `restricted`, and NetworkPolicies admit only Harbor's own components to the database and Redis. |
| 23 | The aws-cli image's gpg is a minimal build: no agent (import exits 2 although it worked), no trust options, no compression. | The job verifies the imported key instead of trusting the exit code, and uses no trust flag. Tested by decrypting on the host. |

## RTO and RPO

| Loss | RPO (data at risk) | RTO measured | Notes |
|---|---|---|---|
| A namespace (`drtest`) | up to 1 h (hourly schedule); 20 s in the drill | **65 s** (60 s of it the namespace deletion) | volume data on CSI only (finding 8) |
| Cluster objects | up to 6 h | not measured | `cluster-resources`; git covers what Argo CD deploys |
| Harbor's database | up to 6 h | **13 s** to a restored throwaway PostgreSQL | needs the offline gpg key; images are pushed again from CI |
| Vault data | up to 6 h | **20 s** to a serving throwaway Vault | needs the original unseal key and peers.json |
| etcd | up to 6 h | **6 s** to a readable throwaway etcd | replacing the live etcd: runbook C, not drilled |
| Node (stateless service) | none | **~6 m 45 s** (45 s detection + 300 s toleration + rescheduling) | 0 s if replicas are on different nodes |
| Node (Vault, ledger) | none (fsync'd) | **~20 min** = time to repair the node | local volumes pin pods to their node |

The RPOs come from the schedules, not from tests. Tighten them where the business needs it: Vault every hour, for example, costs about 30 KB per snapshot.

## Runbooks

Runbook anchors: `#runbook-restore-namespace`, `#runbook-restore-vault`, `#runbook-restore-etcd`, `#runbook-node-down`.

### A. Restore a namespace (Velero)

1. Find the newest good backup: `kubectl -n velero get backups -l velero.io/schedule-name=drtest-data --sort-by=.status.startTimestamp`. Check `status.phase=Completed`, `status.warnings` empty, and its PodVolumeBackups `Completed`.
2. If the namespace still exists in a bad state, delete it first. Velero doesn't overwrite existing objects (it reports "already exists").
3. Apply a `Restore` with `backupName: <name>`. Wait for `status.phase=Completed` and read `status.warnings`.
4. Verify the application's data, not just its pods. Here: the chain check in `tests/velero-drill.sh`.

### B. Restore Vault from a raft snapshot

1. Get the snapshot and its `.sha256` from `vault-backups`, check the sum, and have the **original unseal key(s)**.
2. Start the target Vault with the same audit paths as the original (finding 9). Init it with a temporary key and unseal it.
3. `POST /v1/sys/storage/raft/snapshot-force` with the snapshot (expect 204).
4. Stop Vault. Write `data/raft/peers.json` with the node's `data/node-id` and its own address (finding 11). Start it.
5. It's sealed. Unseal with the **original** key (finding 10). Wait for `sys/health` 200.
6. Check a known secret's fingerprint against a consumer (the test compares SHA-256 prefixes). Re-sync ESO.

### B2. Restore Harbor's database

1. Get the newest dump and its `.sha256` from `harbor-backups`, check it, decrypt it on a trusted machine: `gpg --homedir ~/.dr-lab/gnupg --decrypt registry.dump.gpg > registry.dump`.
2. Scale Harbor's core, jobservice and registryctl to 0, so nothing writes during the restore.
3. Into the database pod: `pg_restore -U postgres -d registry --clean --if-exists --no-owner registry.dump` (or into a new database, then swap).
4. Scale back up. Check the projects, users and robot accounts in the UI or API; artifacts whose layers are gone from the registry volume must be pushed again.

### C. Restore etcd (whole control plane)

Last resort: it rolls **every** object back to the snapshot's time.

0. **The encryption key first** (chapter 20, finding 11): copy `~/.compliance-lab/encryption-config.yaml` to `/etc/kubernetes/enc/` on the new control plane and run `make compliance` before the restored API server starts. Without it, every Secret in the snapshot is unreadable.
1. Decrypt the newest backup on a trusted machine: `age -d -i age-backup.key -o etcd.db etcd.db.age`, then check the `.sha256`. Keep the plaintext only as long as needed (mode 600). Snapshots from before 31 Dec 2026 contain every Secret in plaintext; later ones hold them encrypted, readable only with the key from step 0.
2. On the control-plane node, move the static pod manifests (`kube-apiserver.yaml`, `etcd.yaml`) out of `/etc/kubernetes/manifests` to stop them.
3. `etcdutl snapshot restore etcd.db --data-dir <new dir>` (with the node's name and peer URLs, as the test does), then point the etcd manifest's data volume at the new directory, or swap the directories.
4. Put the manifests back; wait for the API server. Expect controllers to reconcile hard: anything created after the snapshot is gone, and anything deleted after it is back.
5. Rotate whatever was rotated after the snapshot, because the snapshot holds the *old* Secrets.

### D. A node is down

1. Confirm it's really off: console, cloud API, `docker ps` in the lab. Not just `NotReady`.
2. Stateless pods move by themselves after ~6 minutes. To speed things up for confirmed-dead nodes, use step 3.
3. **Only if confirmed off**: `kubectl taint node <node> node.kubernetes.io/out-of-service=nodeshutdown:NoExecute`. StatefulSet pods are released; those with node-local volumes stay Pending until the node returns.
4. Bring the node back (lab: `docker start`, then check `/etc/hosts`, finding 18). Remove the taint: `kubectl taint node <node> node.kubernetes.io/out-of-service-`.
5. Unseal Vault (chapter 15); force an ESO sync; re-run `cluster/harbor/trust-nodes.sh` if the node was rebuilt rather than restarted.
6. Clean up: pods still Terminating that never started a container can be force-deleted. Check `kubectl get applications -n argocd` is Synced/Healthy. Rebalance replicas that all ended up on one node **through the eviction API**, so PDBs apply: `kubectl drain <crowded-node> --ignore-daemonsets --delete-emptydir-data`, then `kubectl uncordon`. Don't use `kubectl delete pod` for this (finding 21).

## 7. What this doesn't cover yet

- **Harbor's registry storage** (the image layers, 10 Gi, local-path): not backed up. The database is (section 4.3). Images can be rebuilt and pushed by CI, but signatures and attestations made at the time would be new ones. Production: registry storage on object storage, or replication to a second registry.
- **Immutable backups.** The velero key can delete what it wrote. Versioning keeps old versions, but whoever holds a key with version-delete rights can remove them. Not tested here. Production: S3 Object Lock in compliance mode, and a separate account.
- A drilled restore of the *live* etcd (runbook C). Encryption at rest is done (chapter 20), which makes the encryption key part of that restore.
- **Vault HA** (3 replicas, auto-unseal), so one node can't take secrets down.
- **Backup monitoring**: Velero exports Prometheus metrics (`velero_backup_last_status`, `velero_backup_partial_failure_total`, warnings). Alert on a failed or warning backup and on "no successful backup in 2× the interval", plus Job failures of the two CronJobs.
- **A full rebuild from git**: a new cluster, Argo CD pointed at this repository, then Velero for runtime objects and data. The pieces are here. The drill isn't, because this host can't run a second cluster.

## Interview questions

1. *Your backups all show Completed. Are you protected?* Not necessarily. Velero skipped every hostPath volume with only a warning and still said Completed. Check warnings and PodVolumeBackups, and prove it with a restore drill that checks the data.
2. *Why encrypt etcd backups when the bucket is private?* Because here etcd isn't encrypted at rest, so a snapshot is every Secret in plaintext. Encrypt to a public key on the node, and keep the private key off the cluster.
3. *What's the difference between RPO and RTO? Give numbers from your drill.* RPO is how much data you can lose (here up to the schedule interval: 1 h for drtest, 6 h for Vault). RTO is how long until it's serving again (65 s for the namespace, 20 min for Vault on a dead node).
4. *You have a Vault raft snapshot. What else do you need?* The original unseal key(s), because the snapshot is barrier-encrypted. Then: restart after the restore, a peers.json if the addresses changed, and the audit paths.
5. *A node died. Why did your service go down although it had a PDB and two replicas?* Both replicas were on that node. A PDB only limits voluntary disruptions; spreading replicas across nodes and zones protects against failures.
6. *A node is NotReady. Why are its StatefulSet pods still "Terminating" ten minutes later?* Kubernetes can't confirm they've stopped, and a StatefulSet guarantees at most one pod per identity. If you've confirmed the node is off, apply the `out-of-service` taint.
7. *Why didn't the pods recover on the remaining node?* The images weren't cached there and pulls were serialized; then the node overcommitted. Plan N-1 capacity and keep images close.
8. *Why back up Kubernetes objects if you use GitOps?* Git holds what you deploy, not what's created at runtime: synced Secrets, robot accounts, operator state. And git doesn't hold volume data.
9. *What makes a backup drill trustworthy?* It can fail, it checks the data itself (here a hash chain), it never deletes anything until the backup is proven good, and it measures RPO and RTO.

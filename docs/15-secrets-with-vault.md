# 15. Secrets from Vault, through External Secrets

Chapters 13 and 14 control **what** runs. This chapter controls what it **knows**: passwords, API keys, tokens. The rule since chapter 6 has been "no secrets in values or git". The schema even rejects config keys that look like secrets. Until now, though, the charts only had `existingSecret` ("someone else creates it"). Here that someone is real: HashiCorp Vault stores the secrets, External Secrets Operator (ESO) copies them into Kubernetes, and each layer can only reach what it must.

Everything below runs on the 2-node minikube used throughout this guide (Vault 2.2.2 with chart 0.35.0, ESO 3.0.0), and every result comes from it.

## 1. Who owns what

```
 Vault (namespace vault)                      platform team                     application chart
 ┌──────────────────────────────┐   ┌─────────────────────────────────┐   ┌──────────────────────────────┐
 │ secret/platform/dev/...       │   │ SecretStore "vault"             │   │ ExternalSecret               │
 │ policy platform-dev-read      │◄──│   how to reach Vault, and as    │◄──│   "I need the keys at        │
 │ role platform-dev-eso:        │   │   which identity: SA eso-vault  │   │    platform/dev/backend-api" │
 │   only SA eso-vault           │   │ gitops/secret-stores.yaml       │   │ charts/*/values.yaml         │
 │   in platform-dev, aud=vault  │   └─────────────────────────────────┘   └──────────────┬───────────────┘
 └──────────────────────────────┘                                                        │ ESO creates
                                                                                          ▼
                                                     Secret platform-backend-api ──envFrom──► the pods
```

| Piece | Owner | Can't do |
|---|---|---|
| Vault policy and role | security or platform team, through `cluster/vault/configure.sh` | |
| `SecretStore` and its ServiceAccount | platform team, `gitops/secret-stores.yaml` | apps can't create them: the AppProject doesn't allow the kinds |
| `ExternalSecret` | the application chart | choose the store's identity, or read paths outside the store's Vault policy |
| `Secret` | ESO | apps can't write Secrets through Argo CD either |

The application asks for **which** keys. The platform decides **where** they come from and **who** reads them. Vault decides what that reader may see.

## 2. Install and verify

**ESO** signs its chart and images keylessly, and both verify:

```bash
cosign verify ghcr.io/external-secrets/charts/external-secrets:3.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/external-secrets/'
helm upgrade --install external-secrets oci://ghcr.io/external-secrets/charts/external-secrets \
  --version 3.0.0 -n external-secrets --create-namespace -f cluster/external-secrets/values.yaml --wait
```

**Vault** is the honest exception. HashiCorp publishes no Sigstore signature for `hashicorp/vault`, and Docker Content Trust returns nothing either (Docker is retiring it). So:

- the image is **pinned by digest** in [`cluster/vault/values.yaml`](../cluster/vault/values.yaml) (`2.2.2@sha256:dfa48c2f...`), so it can't change under you;
- it was **scanned**: 13 fixable HIGH findings, 7 in Alpine packages and 6 in Vault's Go binary. Our own image gate (chapter 13) would refuse it. You can't rebuild a vendor's binary, so the professional answer is a **recorded risk acceptance with an expiry date**, plus watching for a patched release. Never a quiet exception.

```bash
helm upgrade --install vault hashicorp/vault --version 0.35.0 -n vault --create-namespace \
  -f cluster/vault/values.yaml
```

**Storage trap.** On a 2-node minikube, Vault first crash-looped with `open /vault/data/node-id: permission denied`. minikube's default `standard` storage class creates volume directories on the **control-plane** node only. The pod ran on the other node, where kubelet made an empty, root-owned directory. The fix is the `storage-provisioner-rancher` addon (`local-path` class), which creates the volume on whichever node the pod runs. The values file uses it for Vault's data and audit volumes.

## 3. Initialise, unseal, configure

A new Vault is **sealed**: its data is encrypted, and the key to decrypt it isn't in memory. `vault operator init` creates the unseal key(s) and the first root token:

```bash
umask 077; mkdir -p ~/.vault-lab
kubectl -n vault exec vault-0 -- vault operator init -key-shares=1 -key-threshold=1 -format=json > ~/.vault-lab/init.json
kubectl -n vault exec -i vault-0 -- sh -c 'read k; vault operator unseal "$k" >/dev/null' \
  <<<"$(jq -r '.unseal_keys_b64[0]' ~/.vault-lab/init.json)"
```

- **One key share is a lab shortcut.** Production uses 5 shares with a threshold of 3, held by different people, or **auto-unseal** with a cloud KMS, so Vault unseals itself after a restart.
- `~/.vault-lab/init.json` is readable only by you and lives outside every repository. The root token is for setup only; in production it's revoked after setup and regenerated only in an emergency.
- After a cluster restart, Vault comes back **sealed** (pod `0/1 Ready`) and must be unsealed again.
- The key and token are always passed on **stdin**, never as arguments, so they don't show up in `ps` or shell history.

[`cluster/vault/configure.sh`](../cluster/vault/configure.sh) then sets everything up, and is safe to re-run:

| Step | Why |
|---|---|
| file audit device | every request is logged, with secret values HMAC-hashed (section 6) |
| KV version 2 at `secret/` | versioned secrets: every change is a new version you can read back or roll back |
| policy `platform-dev-read`: `read` on `secret/data/platform/dev/*` only | dev's reader can't list, write, or touch other paths |
| Kubernetes auth method | pods prove who they are with their ServiceAccount token; Vault checks it with the TokenReview API |
| role `platform-dev-eso` | accepts only SA `eso-vault` in namespace `platform-dev`, only tokens for audience `vault`, and issues Vault tokens that live 15 minutes |
| demo secrets at `secret/platform/dev/backend-api` | `API_KEY` and `DB_PASSWORD`, random, created only if missing, never printed |

**Audience `vault`** means the ServiceAccount token ESO sends is minted for Vault only. If it leaked, the Kubernetes API itself would refuse it.

## 4. The chart side

A service turns it on in its environment values:

```yaml
backend-api:
  externalSecret:
    enabled: true
    key: platform/dev/backend-api       # path in the store; every key there becomes an env var
    # secretStore: vault                # the default
    # refreshInterval: 1h               # the default
```

`platform-lib` renders an `ExternalSecret` named after the service, and the Deployment loads the Secret ESO creates (`envFrom.secretRef`). Guardrails, each with a chart test:

- `externalSecret` and `existingSecret` can't both be set;
- `key` is required when enabled, and must look like a path (`../prod/x` is refused by the schema);
- `refreshInterval` must be a duration (`hourly` is refused);
- no `ExternalSecret` renders unless it's enabled.

`creationPolicy: Owner` makes the Secret belong to the ExternalSecret, so deleting the ExternalSecret deletes the Secret. That was tested: the Secret was gone seconds later.

### Validating a kind Kubernetes doesn't know

CI checks every rendered manifest with kubeconform. kubeconform ships schemas for built-in kinds only, so the first CI run of this change failed with `could not find schema for ExternalSecret`. There are two fixes:

- `-ignore-missing-schemas` turns the check green by skipping every CRD kind. A misspelled field in an ExternalSecret would then reach the cluster unseen. Rejected.
- Give kubeconform the real schema. [schema/crds/external-secrets.io/externalsecret_v1.json](../schema/crds/external-secrets.io/externalsecret_v1.json) is the `openAPIV3Schema` of the v1 CRD that ESO 3.0.0 installed in the cluster.

CRD schemas leave objects open (unknown fields are allowed), so `-strict` had nothing to enforce at first: `refreshIntervall:` passed. The committed copy closes every object that declares its properties (`additionalProperties: false`), which is how kubeconform's built-in strict schemas work. Both negative tests now fail as they should:

| Change to the rendered ExternalSecret | Result |
|---|---|
| none | valid |
| `refreshInterval` misspelled as `refreshIntervall` | invalid at `/spec` |
| `creationPolicy: Sometimes` | invalid at `/spec/target/creationPolicy` (not in the enum) |

Regenerate the file when upgrading ESO (the command is in the file's `$comment`), or the check validates against an old API.

### Testing it on kind without a Vault

The kind job installs the charts with `environments/dev.yaml`, so it renders the ExternalSecret too, and the second CI failure was `no matches for kind "ExternalSecret"`: kind had no ESO. Setting `externalSecret.enabled=false` in CI would have made it pass by not testing the new path. Instead the job installs ESO 3.0.0 and applies [tests/fixtures/fake-secret-store.yaml](../tests/fixtures/fake-secret-store.yaml): a SecretStore with the same name (`vault`) that uses ESO's Fake provider, which returns static test values without calling Vault. The chart is unchanged, so CI proves the whole chain: ExternalSecret Ready → Secret created → pods start with `API_KEY` and `DB_PASSWORD` set (the job checks lengths, not values). What it can't prove is the Vault side (auth, policies, audit). That is what sections 5–7 test on the lab cluster.

## 5. Proving the boundaries

Each attempt was run on the cluster, and the reasons come from Vault itself:

| Attempt | Result |
|---|---|
| The rendered ExternalSecret in `platform-dev` | `SecretSynced`: Secret with `API_KEY` (32 chars) and `DB_PASSWORD` (24), owned by the ExternalSecret |
| Another namespace creates the **same** ServiceAccount name and a SecretStore with the **same** role | `403 namespace not authorized` at login. The role is bound to the namespace, not just the name |
| `platform-dev` asks for `platform/prod/backend-api` | `403 permission denied`. The token's policy only covers `platform/dev/*` |

One more thing to know. ESO's chart adds ExternalSecret and SecretStore rights to the built-in `admin` and `edit` roles, the same pattern as Kyverno's PolicyExceptions (chapter 14). A team with `admin` on its namespace can create its own SecretStore. That's not an escalation **here**, because Vault only trusts `eso-vault` in `platform-dev`, as the second row shows. The real boundary is Vault's role binding, so review those bindings as carefully as RBAC.

## 6. The audit log

After the tests above, the audit log had 114 entries. The real `API_KEY` value appeared in it **0** times, and the sensitive fields were HMAC-hashed (`hmac-sha256:...`). The denied prod read is in it too, with the path and the error. In production, ship this log to your SIEM. "Who read the payments database password last Tuesday?" is a one-line query.

## 7. Rotation: the part people get wrong

Tested by rotating `API_KEY` in Vault (`vault kv patch`) while a pod was running:

| Step | Secret in Kubernetes | What the running pod sees |
|---|---|---|
| before | `b7cceaf8…` | `b7cceaf8…` |
| rotated in Vault, then ESO sync (`force-sync` annotation) | `7c374cd9…` | `b7cceaf8…` (old) |
| after the pod restarts | `7c374cd9…` | `7c374cd9…` (new) |

(The values are SHA-256 prefixes; the secrets themselves were never printed.)

ESO delivers a new value within one `refreshInterval`, or at once with `kubectl annotate externalsecret <name> force-sync=$(date +%s) --overwrite`. But **environment variables are read once, when the container starts**. So a rotation is: change it in Vault, let ESO sync, then roll the pods. The usual ways to automate the last step:

- **Stakater Reloader** watches Secrets and rolls the Deployments that use them;
- mount the Secret as a **file** instead: kubelet updates mounted files in about a minute, and the app must re-read them;
- Vault **dynamic secrets**, for example database credentials created per pod with a short lease, so nothing long-lived is rotated at all.

Rotate in this order: add the new credential at the target system, put it in Vault, roll the pods, then revoke the old one. Never revoke first.

## 8. Who else can log in as eso-vault?

Vault trusts any valid token for ServiceAccount `eso-vault` in `platform-dev` with audience `vault`. ESO is the intended holder, but anyone allowed to `create serviceaccounts/token` in the namespace can mint one. The built-in **`edit` role allows it**, and `edit` is what teams are usually given in "their" namespace.

Tested in `platform-dev` with a temporary `edit` binding for a test user, removed straight after:

```bash
kubectl -n platform-dev create rolebinding tmp-edit-demo --clusterrole=edit --user=edit-demo
kubectl -n platform-dev create token eso-vault --audience=vault --duration=10m --as=edit-demo \
  | kubectl -n vault exec -i vault-0 -- sh -c 'VT=$(vault write -field=token auth/kubernetes/login role=platform-dev-eso jwt=-) &&
      VAULT_TOKEN=$VT vault kv get -format=json secret/platform/dev/backend-api | grep -c DB_PASSWORD'
# 1        logged in to Vault and read the dev secret (a count, never the value)
kubectl -n platform-dev delete rolebinding tmp-edit-demo
```

Vault's audit log records that read as `eso-vault` in `platform-dev`, not as the person. And the token reaches **every path the role allows**, including keys no ExternalSecret has synced.

`edit` already reveals Secret values in other ways. Each of these needs closing for the Vault boundary to mean anything:

| Permission (all in `edit`) | How it reveals secrets |
|---|---|
| `get`/`list secrets` | the values directly |
| `create serviceaccounts/token` | a Vault login as `eso-vault`, as above |
| `create pods` (or Deployments, Jobs…) | a pod mounts any Secret in the namespace and prints it |
| `create pods/exec` | reads the env and files of running pods |

**The fix: [`gitops/team-access.yaml`](../gitops/team-access.yaml).** It is a platform-owned Role, `platform-developer`, bound to the group `platform-dev:developers`. In a GitOps namespace, changes arrive through git and Argo CD, so people only need to look and debug. The Role allows read access to workloads, pods, logs, events, ConfigMaps and ExternalSecret status, plus port-forward. It leaves out all four permissions in the table. [`tests/rbac-tests.sh`](../tests/rbac-tests.sh) (`make rbac-test`) checks 14 cases as an impersonated group member, and ends with the real attack:

```text
  PASS  developers can't get secrets
  PASS  developers can't create pods
  PASS  developers can't create pods/exec
  PASS  developers can't create serviceaccounts/token
  PASS  minting a Vault token for eso-vault is refused
Passed: 14  Failed: 0
```

CI runs the same tests on the kind cluster. Before the Role was applied, 6 of the 14 failed.

## 9. What this doesn't cover yet

| Gap | Next step |
|---|---|
| Plain HTTP between ESO and Vault inside the cluster | TLS on the Vault listener (cert-manager), and `caProvider` in the SecretStore |
| One unseal key, manual unseal | 5 shares and threshold 3, or auto-unseal with a cloud KMS |
| Kubernetes Secrets are only base64 in etcd | encryption at rest on the API server (a KMS provider). Managed clusters (EKS, GKE, AKS) offer it as a setting |
| Rotation needs a manual restart | Reloader, or dynamic secrets |
| Vault image unsigned, with known findings | a risk acceptance with an expiry, and an upgrade when HashiCorp ships a fix |
| Root token kept for the lab | revoke it after setup; give people their own login (OIDC) with narrow policies |
| Anyone with a pod in the cluster can reach Vault's API | a NetworkPolicy that admits only the `external-secrets` namespace to Vault (needs a CNI that enforces it) |
| Platform admins and `cluster-admin` can still mint tokens | that's expected. Keep the group small, and alert on `serviceaccounts/token` requests for `eso-vault` from anyone but ESO (API server audit log) |

## Interview questions

**Why not just put secrets in Kubernetes Secrets from CI?**
Then CI holds every secret, the values live in pipeline variables and logs, and rotating means re-running pipelines. With Vault and ESO, git holds only *where* a secret is, Vault is the single source with an audit log and versions, and access is per namespace and per path.

**How does ESO prove who it is to Vault?**
With a short-lived ServiceAccount token for audience `vault`. Vault checks it with the TokenReview API, and the role accepts only that ServiceAccount in that namespace. The token Vault returns is limited to one read-only policy and lives 15 minutes.

**Could another team read dev's secrets by copying the SecretStore?**
No, and it was tested: the same ServiceAccount name in another namespace gets `403 namespace not authorized`. Inside dev, asking for a prod path gets `403 permission denied`.

**Your developers have `edit` in their namespace. Is the Vault boundary still safe?**
No. `edit` can create tokens for any ServiceAccount there, so a developer can mint one for the ESO ServiceAccount and log in to Vault as it, reading every path its role allows. Vault logs the read as the ServiceAccount, not the person. That was tested here. In a GitOps namespace, give people a read-and-debug role without `secrets`, `serviceaccounts/token`, `pods/exec` or pod creation, and test it with `kubectl auth can-i --as`.

**You rotated a password and the app still uses the old one. Why?**
Environment variables are read at container start. ESO updated the Secret, but the pods need to restart. Use Reloader, file mounts the app re-reads, or dynamic secrets.

**The Vault image fails your scan. What do you do?**
Pin it by digest, record a risk acceptance with an owner and an expiry date, check whether the findings are reachable, and upgrade when the vendor ships a fix. Don't quietly add an exception to the gate.

**What's the difference between sealed and unsealed?**
Sealed: Vault has its encrypted data, but not the key to read it. Unsealing loads the key into memory. Production avoids manual unsealing with a cloud KMS (auto-unseal).

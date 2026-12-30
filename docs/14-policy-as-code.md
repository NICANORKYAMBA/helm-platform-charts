# 14. Policy as code: admit only what the pipeline signed

Chapter 13 made every release image **provable**: signed by the release workflow, with an SBOM and SLSA provenance. But a signature nobody checks protects nothing. Kubernetes runs any image it's given. This chapter makes the cluster check, so `platform-dev` runs **only** images that this repository's release workflow built and signed, and only in pods that meet the "restricted" security level.

Everything here runs on the 2-node minikube used throughout this guide (Kubernetes v1.37.4, Kyverno v1.20.0, chart 3.10.0), and every result below comes from it.

## 1. Two admission guardrails

When a Pod is created, the API server asks **admission controllers** whether to allow it. Two are used here:

| | Pod Security Admission (PSA) | Kyverno |
|---|---|---|
| What it is | built into Kubernetes, configured by namespace labels | a policy engine installed in the cluster, called as a webhook |
| What it checks here | how the pod runs: no root, no privilege escalation, no extra capabilities, seccomp on | **what** runs: the image's signature, SBOM and provenance |
| Where the rules live | `gitops/namespaces.yaml` (labels) | `policies/require-signed-images.yaml` |
| When it fails | `Forbidden: violates PodSecurity "restricted:v1.37"` | `denied the request: Policy require-signed-images failed` |

They complement each other. A perfectly signed image can still be run as privileged root, and PSA refuses that. A perfectly restricted pod can still run an attacker's image, and Kyverno refuses that.

## 2. Install Kyverno, and verify it first

Kyverno will decide what may run in the cluster, so it's the last thing you want to install unverified. Kyverno signs its images and charts keylessly, but stores the signatures in a **separate repository**, `ghcr.io/kyverno/signatures`. Without `COSIGN_REPOSITORY`, `cosign verify` reports "no signatures found", which looks exactly like an unsigned image:

```bash
export COSIGN_REPOSITORY=ghcr.io/kyverno/signatures
for ref in ghcr.io/kyverno/charts/kyverno:3.10.0 ghcr.io/kyverno/kyverno:v1.20.0; do
  cosign verify "$ref" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github.com/kyverno/' >/dev/null && echo "verified $ref"
done
# signer: https://github.com/kyverno/kyverno/.github/workflows/release-publish.yaml@refs/tags/v1.20.0
unset COSIGN_REPOSITORY

helm upgrade --install kyverno oci://ghcr.io/kyverno/charts/kyverno --version 3.10.0 \
  -n kyverno --create-namespace --wait
```

(Chapter 16 adds [`cluster/kyverno/values.yaml`](../cluster/kyverno/values.yaml) with `-f`, so Kyverno trusts the lab Harbor's CA.)

Four controllers start: admission (the webhook that matters here), background, cleanup and reports. This is a single-replica lab install. In production the admission controller runs 3 replicas, because the policy fails closed when Kyverno crashes (section 6).

## 3. The policy, line by line

[`policies/require-signed-images.yaml`](../policies/require-signed-images.yaml) is an `ImageValidatingPolicy`, Kyverno's current resource for image verification. Its rules are CEL expressions, the same language Kubernetes uses for its own admission policies.

```yaml
spec:
  validationActions: [Deny]
  failurePolicy: Fail
  matchConstraints:
    resourceRules: [{apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods, pods/ephemeralcontainers]}]
    namespaceSelector:
      matchLabels:
        policy.platform/signed-images: required
  matchConditions:   # UPDATEs are verified only when an image changes
    - name: create-or-image-change
      expression: "request.operation == 'CREATE' || <any container, init or ephemeral image changed>"
```

> **Changed after chapter 18's incident drill.** The first version matched `pods` only, on every UPDATE. Two problems followed. First, relabelling a pod to quarantine it re-ran the online verification, timed out, and was refused; `matchConditions` fixed that. Second, `kubectl debug` added an unsigned image, because ephemeral containers arrive through the `pods/ephemeralcontainers` subresource; adding the subresource fixed that. See [chapter 18, findings 10–12](18-runtime-security-and-incident-response.md#5-findings).

- **`namespaceSelector`**: the policy only applies where the platform team has opted a namespace in. `platform-sandbox`, where you experiment with locally built images, isn't labelled, so it isn't affected.
- **`failurePolicy: Fail`**: if Kyverno can't answer (crashed, or too slow), the pod is refused. A security control that allows everything when it's broken isn't a control. It doesn't help if Kyverno is *scaled to zero*, because then Kyverno removes its webhooks altogether (sections 6 and 7).

```yaml
  autogen:
    podControllers:
      controllers: []
```

By default Kyverno also generates the same rule for Deployments, StatefulSets and so on, so you get refused at `kubectl apply` time. Here that's turned off **on purpose**. The policy rewrites images to digests (next block), and if it rewrote the *Deployment*, Argo CD would see a difference from git, call it drift, and undo it, over and over. Checking **Pods** only keeps the Deployment exactly as git says. The price is that a refusal shows up on the ReplicaSet, not on `kubectl apply` (section 6).

```yaml
  matchImageReferences:
    - glob: "*"
  validationConfigurations:
    mutateDigest: true
    verifyDigest: true
    required: true
```

- **`glob: "*"`**: every image is checked, not just ours. If the policy matched only `ghcr.io/nicanorkyamba/*`, any other image would simply be ignored, and `busybox` would walk in.
- **`mutateDigest: true`**: Kyverno resolves the tag to a digest, verifies **that digest**, and writes it into the Pod. The node then pulls exactly what was verified. Without this, someone could re-push the tag between the check and the pull.

```yaml
  attestors:
    - name: release
      cosign:
        keyless:
          identities:
            - issuer: https://token.actions.githubusercontent.com
              subjectRegExp: '^https://github\.com/NICANORKYAMBA/helm-platform-charts/\.github/workflows/charts\.yml@refs/tags/v.+$'
        ctlog:
          url: https://rekor.sigstore.dev
  attestations:
    - name: sbom
      intoto: {type: https://cyclonedx.org/bom}
    - name: provenance
      intoto: {type: https://slsa.dev/provenance/v1}
  validations:
    - expression: images.containers.map(image, verifyImageSignatures(image, [attestors.release])).all(e, e > 0)
    - expression: images.containers.map(image, verifyAttestationSignatures(image, attestations.sbom, [attestors.release])).all(e, e > 0)
    - expression: images.containers.map(image, verifyAttestationSignatures(image, attestations.provenance, [attestors.release])).all(e, e > 0)
```

The **attestor** is *who* must have signed. It's not "anyone with a valid Sigstore certificate" but the `charts.yml` workflow of this repository, running for a `v*` tag. A push to a branch, a fork, or another workflow in the same repository doesn't match. The three validations require, for every container: a signature, a signed CycloneDX SBOM, and signed SLSA provenance, all from that identity.

## 4. Rolling it out without breaking dev

A policy that's wrong on day one blocks everything, so it went in step by step:

1. **Dev moved to signed images first.** Chapter 9 describes the promotion. Dev used to run unsigned images built inside minikube, and the policy would have refused every one of them.
2. **The policy was tested in a throwaway labelled namespace**, in Deny mode, before touching dev: the signed images were admitted, and `busybox`, Trivy and a nonexistent tag were refused.
3. **Proving the checks actually run.** A test that only ever passes proves nothing. The SBOM rule was temporarily changed to require an attestation type that doesn't exist (`https://spdx.dev/Document`), and the signed image was refused: "every image must have a CycloneDX SBOM attestation". Then it was put back.
4. **Dev was labelled in Audit mode.** One pod per app was recreated so admission ran. The PolicyReports showed `pass` for both.
5. **Deny**: all five dev pods were recreated. Every one now runs `image:tag@sha256:<verified digest>`, and Argo CD stayed Synced and Healthy.

### Who owns the namespace labels

The first attempt put the labels in the ApplicationSet (`managedNamespaceMetadata`). Argo CD refused: "resource :Namespace is not permitted in project platform". That refusal is correct. The `platform` AppProject doesn't allow cluster-scoped objects, and allowing Namespaces would let an application relabel its own namespace, switching off its own Pod Security level and the image policy. So namespaces live in [`gitops/namespaces.yaml`](../gitops/namespaces.yaml), owned and applied by the platform team. The application can't change its own guardrails.

## 5. Test it yourself

[`tests/policy-tests.sh`](../tests/policy-tests.sh) runs every case as a server-side dry run. The API server and webhooks decide, but nothing is created:

```bash
bash tests/policy-tests.sh
#   PASS  signed release image (backend-api) is admitted and pinned to its digest
#   PASS  signed release image (node-api) is admitted and pinned to its digest
#   PASS  unsigned image is refused
#   PASS  image signed by someone else (Trivy) is refused
#   PASS  a digest nobody published is refused
#   PASS  a tag that doesn't exist is refused
#   PASS  signed image run privileged as root is refused by Pod Security
# Passed: 7  Failed: 0

NS=platform-sandbox bash tests/policy-tests.sh     # no guardrails there: Passed: 0  Failed: 7
```

The second run is the proof that the tests can fail. The same script against an unguarded namespace fails every case.

What the refusals say:

```
# Trivy's own, perfectly valid signature, but not ours:
failed to verify certificate identity: no matching CertificateIdentity found, last error:
expected SAN value to match regex "^https://github\.com/NICANORKYAMBA/helm-platform-charts/...",
got "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.2"

# A signed image, run as privileged root:
violates PodSecurity "restricted:v1.37": privileged (container "c" must not set securityContext.privileged=true), ...
```

## 6. Troubleshooting

**"My Deployment applied, but no pods appear."** That's the Pods-only design from section 3. Look at the ReplicaSet:

```bash
kubectl -n platform-dev get events --field-selector reason=FailedCreate
# Error creating: admission webhook "ivpol.validate.kyverno.svc-fail-finegrained-require-signed-images"
# denied the request: Policy require-signed-images failed: every image must be signed by ...
```

**`context deadline exceeded` calling the webhook.** The first verification after Kyverno starts fetches Sigstore's trust data and talks to Rekor and the registry: about 12 s here, and the very first one exceeded the original 20 s timeout. The policy now uses the maximum, 30 s, and later checks of the same image take about 2 s. A ReplicaSet retries on its own, so a slow first pod delays a rollout but doesn't break it.

**Kyverno is down.** It depends on *how* it went down. Both cases were tested here:

| Event | Kyverno's webhooks | New pods in guarded namespaces |
|---|---|---|
| The admission pod crashes, is evicted, or its node dies | stay registered | refused: `failed calling webhook` (fails **closed**) |
| The admission Deployment is **scaled to 0** | **removed by Kyverno** on shutdown, on purpose, so a cluster can't deadlock | admitted **unchecked**, not even pinned to a digest (fails **open**) |

Running pods are never affected: admission only judges new requests. Kyverno's own namespace and `kube-system` are excluded from its webhooks, so the cluster can always recover.

**"no signatures found" for a vendor image that is signed.** Check whether the vendor uses a separate signature repository (`COSIGN_REPOSITORY`), as Kyverno does.

**A new release is refused.** Check the release run's `verify` job first. The policy accepts any `v*` tag of `charts.yml`, so a signed release passes without a policy change. Never "fix" a refusal by widening the identity regex until it passes: find out *why* the signature doesn't match.

## 7. Every way around the guardrails

A guardrail is only as strong as the easiest way to switch it off. Each path was checked as a team's namespace admin, the ServiceAccount bound to the built-in `admin` ClusterRole in its namespace (CKAD Lab 14, Exercise 14):

| Bypass | Result here | Defence |
|---|---|---|
| Remove the policy label from your own namespace | `Forbidden`: Namespaces are cluster-scoped | the platform team owns namespaces (`gitops/namespaces.yaml`), and the AppProject forbids cluster-scoped objects |
| Edit or delete the policy, or Kyverno's webhook configurations | `no`: cluster-scoped | only platform admins, through reviewed PRs |
| Create a `PolicyException` in your own namespace | **allowed**: Kyverno's chart aggregates this right into `admin`. The object is created, then **ignored**, because this install runs with `--enablePolicyException=false` | keep exceptions off. If you need them, enable them only with `--exceptionNamespace=<a namespace only the security team can write to>`, and give each exception an `expiresAt` |
| Add an unsigned image to a running pod with `kubectl debug` (ephemeral container) | was **allowed** until chapter 18: the policy didn't match `pods/ephemeralcontainers`. Now refused | match the subresource; `tests/policy-tests.sh` checks it |
| Scale Kyverno's admission controller to 0 | admission fails **open** (section 6) | RBAC: only platform admins in the `kyverno` namespace; 3 replicas and a PodDisruptionBudget; alert on Kyverno's replica count and on any change to its webhook configurations (API audit log) |

The PolicyException row is the one to remember. It's safe today only because of a default. The day someone enables exceptions "for one emergency", every team can exempt itself from every policy.

## 8. What this doesn't cover yet

| Gap | Next step |
|---|---|
| Argo CD doesn't verify the **chart's** signature before rendering it | verify charts in CI before promotion, or use Argo CD's OCI signature verification as it matures |
| Policies aren't tested in CI | run the Kyverno CLI (`kyverno test`) on every pull request that touches `policies/` |
| The namespace file and ApplicationSet are applied by hand | app of apps: a privileged platform Application that owns `gitops/` (chapter 9) |
| Other policies teams usually add | require resource limits, forbid `latest` and `hostPath`, require NetworkPolicies, restrict registries in every namespace |
| Single-replica Kyverno, and a scale to 0 switches every policy off | HA admission controller, PodDisruptionBudget, alerts on replicas and webhook changes (section 7) |

## Interview questions

**Why sign images if anyone with push rights can just push a new one?**
Pushing is easy; signing as the release workflow isn't, because the signing identity is the workflow itself (GitHub OIDC). The cluster checks that identity at admission, so a pushed but unsigned image never runs.

**Kyverno or Pod Security Admission?**
Both. PSA is built in and checks how a pod runs. Kyverno checks what runs (signatures, attestations), plus custom rules PSA can't express.

**Why `failurePolicy: Fail`?**
Fail open means an attacker only has to slow or crash the webhook. Fail closed means a Kyverno outage blocks new pods, so run it highly available and monitor it. One catch, found by testing: on a **scale to zero**, Kyverno removes its own webhooks, so `failurePolicy` never comes into play and admission fails open. Who may scale it matters as much as the policy.

**How could a team get around your policy?**
Not by relabelling its namespace or editing the policy: both are cluster-scoped. The two real paths were a `PolicyException` (the `admin` role can create them; they're ignored only because exceptions are disabled) and scaling Kyverno to zero. Both are closed with RBAC on Kyverno's namespace, exceptions restricted to one security-owned namespace, and alerts.

**Why did you turn off autogen?**
The policy rewrites images to digests. On a Deployment, that conflicts with Argo CD's view of git, and the two would fight forever. On Pods, git stays the source of truth and the nodes still pull the exact verified digest. The trade-off is that refusals show on the ReplicaSet.

**How did you roll it out safely?**
Signed images first, then a throwaway namespace in Deny mode, then a negative test proving the checks run, then Audit in dev until the reports were clean, then Deny. And a test script that both passes where it should and fails where it should.

**Why can't the application team set its own namespace labels?**
Then they could switch off their own guardrails. The AppProject forbids cluster-scoped objects, and the platform team owns namespaces.

Practice for every answer in this chapter: [CKAD Lab 14, Part 2](https://github.com/NICANORKYAMBA/CKAD/blob/main/labs/14-serviceaccounts-rbac-admission/exercises.md).

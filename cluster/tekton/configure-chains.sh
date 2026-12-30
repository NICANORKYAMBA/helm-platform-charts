#!/usr/bin/env bash
# Configure Tekton Chains for the lab (docs/16, section 7). Safe to run again.
#   - a cosign key pair in Secret tekton-chains/signing-secrets, created once. Its password is
#     random and travels in an environment variable, never as an argument or on screen. The
#     public key is copied to cluster/tekton/chains.pub (committed) for Kyverno and for you.
#   - signatures and SLSA provenance are stored as OCI artifacts in Harbor's platform-signatures
#     project, not next to the image: Harbor can't scan an attestation, and the image project's
#     vulnerability policy then refuses to serve it (docs/16, section 7);
#   - no public transparency log: the registry is private and the cluster is offline-capable;
#   - the controller trusts the lab CA (cluster/harbor/lab-ca.crt) to reach Harbor over HTTPS.
set -euo pipefail
cd "$(dirname "$0")"
NS=tekton-chains

if ! kubectl -n $NS get secret signing-secrets -o jsonpath='{.data.cosign\.key}' 2>/dev/null | grep -q .; then
  kubectl -n $NS delete secret signing-secrets --ignore-not-found >/dev/null   # the release ships an empty one
  COSIGN_PASSWORD=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32) \
    cosign generate-key-pair "k8s://$NS/signing-secrets" >/dev/null
  echo "created signing key in Secret $NS/signing-secrets (private key and password not shown)"
fi
kubectl -n $NS get secret signing-secrets -o jsonpath='{.data.cosign\.pub}' | base64 -d > chains.pub

kubectl -n $NS patch configmap chains-config --type merge -p '{"data":{
  "artifacts.taskrun.format": "slsa/v2alpha4",
  "artifacts.taskrun.storage": "oci",
  "artifacts.oci.storage": "oci",
  "artifacts.oci.format": "simplesigning",
  "artifacts.pipelinerun.storage": "",
  "storage.oci.repository": "harbor.harbor.svc.cluster.local/platform-signatures/chains",
  "transparency.enabled": "false"}}' >/dev/null

kubectl -n $NS create configmap harbor-ca --from-file=ca.crt=../harbor/lab-ca.crt --dry-run=client -o yaml | kubectl apply -f - >/dev/null
if ! kubectl -n $NS get deploy tekton-chains-controller -o json | jq -e '.spec.template.spec.volumes[]? | select(.name=="harbor-ca")' >/dev/null; then
  kubectl -n $NS patch deploy tekton-chains-controller --type json -p '[
    {"op":"add","path":"/spec/template/spec/volumes/-","value":{"name":"harbor-ca","configMap":{"name":"harbor-ca"}}},
    {"op":"add","path":"/spec/template/spec/containers/0/volumeMounts/-","value":{"name":"harbor-ca","mountPath":"/etc/harbor-ca","readOnly":true}},
    {"op":"add","path":"/spec/template/spec/containers/0/env/-","value":{"name":"SSL_CERT_DIR","value":"/etc/ssl/certs:/etc/harbor-ca"}}]' >/dev/null
fi
kubectl -n $NS rollout restart deploy/tekton-chains-controller >/dev/null
kubectl -n $NS rollout status deploy/tekton-chains-controller --timeout=3m
kubectl -n $NS get configmap chains-config -o json | jq -c '.data'

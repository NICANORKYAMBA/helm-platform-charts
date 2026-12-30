#!/usr/bin/env bash
# TLS for the lab Harbor (docs/16, section 6). Safe to run again.
# Creates a lab CA once (key in ~/.harbor-lab/ca.key, mode 600, never in git or the cluster),
# signs a certificate for Harbor's service name, and stores it as Secret harbor/harbor-tls.
# The CA certificate (public) is also written to ConfigMap harbor-ca in platform-ci (for the
# pipeline) and kyverno (for signature checks), and to cluster/harbor/lab-ca.crt for the nodes.
set -euo pipefail
cd "$(dirname "$0")"
LAB=~/.harbor-lab
NAME=harbor.harbor.svc.cluster.local
umask 077

if [[ ! -f $LAB/ca.key ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
    -keyout "$LAB/ca.key" -out "$LAB/ca.crt" -subj "/CN=helm-platform-charts lab CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  echo "created lab CA in $LAB (key not shown)"
fi
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$LAB/harbor.key" -out "$LAB/harbor.csr" \
  -subj "/CN=$NAME" 2>/dev/null
openssl x509 -req -in "$LAB/harbor.csr" -CA "$LAB/ca.crt" -CAkey "$LAB/ca.key" -CAcreateserial -days 90 \
  -out "$LAB/harbor.crt" -extfile <(printf 'subjectAltName=DNS:%s,DNS:harbor.harbor.svc,DNS:harbor.harbor\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n' "$NAME") 2>/dev/null
cp "$LAB/ca.crt" lab-ca.crt && chmod 644 lab-ca.crt

kubectl -n harbor create secret generic harbor-tls --from-file=tls.crt="$LAB/harbor.crt" \
  --from-file=tls.key="$LAB/harbor.key" --from-file=ca.crt="$LAB/ca.crt" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
for ns in platform-ci kyverno; do   # the pipeline pushes to Harbor; Kyverno reads signatures from it
  kubectl -n "$ns" create configmap harbor-ca --from-file=ca.crt=lab-ca.crt --dry-run=client -o yaml | kubectl apply -f - >/dev/null
done
openssl x509 -in "$LAB/harbor.crt" -noout -subject -ext subjectAltName -enddate | tr '\n' ' '; echo

#!/usr/bin/env python3
"""Add the CIS hardening flags and volumes to a control-plane static pod manifest.

    patch-static-pod.py apiserver|controller-manager|scheduler < in.yaml > out.yaml

Idempotent: running it on an already-patched manifest gives the same output.
Used by harden-control-plane.sh; see docs/20 section 3.

The result is what kubeadm would generate from a ClusterConfiguration with
these apiServer.extraArgs and extraVolumes (the production way, docs/20 3.6).
"""
import os
import sys

import yaml

ENC_DIR = "/etc/kubernetes/enc"
AUDIT_POLICY = "/etc/kubernetes/audit/policy.yaml"
AUDIT_LOG_DIR = "/var/log/kubernetes/audit"

FLAGS = {
    "apiserver": {
        # Secrets encrypted at rest (CIS 1.2.27, 1.2.28).
        "--encryption-provider-config": f"{ENC_DIR}/encryption-config.yaml",
        # Audit logging (CIS 1.2.16-1.2.19).
        "--audit-policy-file": AUDIT_POLICY,
        "--audit-log-path": f"{AUDIT_LOG_DIR}/audit.log",
        "--audit-log-maxage": "30",
        "--audit-log-maxbackup": "10",
        "--audit-log-maxsize": "100",
        # Verify the kubelet's serving certificate on exec/logs/port-forward (CIS 1.2.5).
        # Only valid once every kubelet has a CA-signed serving certificate.
        "--kubelet-certificate-authority": "/var/lib/minikube/certs/ca.crt",
        # No /debug/pprof on the API server (CIS 1.2.15).
        "--profiling": "false",
        # Tokens live as long as requested, not up to a year (CIS 1.2.30).
        "--service-account-extend-token-expiration": "false",
    },
    "controller-manager": {"--profiling": "false"},  # CIS 1.3.2
    "scheduler": {"--profiling": "false"},  # CIS 1.4.1
}

VOLUMES = {
    "apiserver": [
        # (name, hostPath, mountPath, hostPath type, readOnly)
        ("encryption-config", ENC_DIR, ENC_DIR, "Directory", True),
        ("audit-policy", AUDIT_POLICY, AUDIT_POLICY, "File", True),
        ("audit-log", AUDIT_LOG_DIR, AUDIT_LOG_DIR, "Directory", False),
    ],
}


def main() -> None:
    component = sys.argv[1]
    pod = yaml.safe_load(sys.stdin)
    spec = pod["spec"]
    # The API server reads its audit policy and encryption config only at start.
    # A hash of both as an annotation makes any change to them a manifest change,
    # so the kubelet restarts the API server (harden-control-plane.sh sets it).
    if component == "apiserver" and os.environ.get("CONFIG_HASH"):
        pod["metadata"].setdefault("annotations", {})["platform/config-hash"] = os.environ["CONFIG_HASH"]
    container = spec["containers"][0]

    command = container["command"]
    for flag, value in FLAGS[component].items():
        command[:] = [c for c in command if not c.startswith(flag + "=")]
        command.append(f"{flag}={value}")

    mounts = container.setdefault("volumeMounts", [])
    volumes = spec.setdefault("volumes", [])
    for name, host, mount, kind, read_only in VOLUMES.get(component, []):
        if not any(v["name"] == name for v in volumes):
            volumes.append({"name": name, "hostPath": {"path": host, "type": kind}})
        if not any(m["name"] == name for m in mounts):
            mounts.append({"name": name, "mountPath": mount, "readOnly": read_only})

    yaml.safe_dump(pod, sys.stdout, default_flow_style=False, sort_keys=False)


if __name__ == "__main__":
    main()

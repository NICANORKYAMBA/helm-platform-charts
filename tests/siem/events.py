#!/usr/bin/env python3
"""Feed a test Loki synthetic audit and Falco events and check which SIEM rules fire (docs/22).

  events.py push  <loki-url>   push one attack per rule, plus look-alike events that must stay quiet
  events.py check <loki-url> <phase>   wait until the firing alerts equal the expected set for <phase>

Each attack (A) names the alert and labels it must raise. Each look-alike (Q) is the closest
legitimate event: an allowlisted controller, a namespaced list, a refused request, a ResponseComplete
stage, a source inside the cluster. If a rule fires for one of those, the set differs and the test fails.
"""
import json, sys, time, uuid, urllib.request

NOW = time.time_ns()


def audit(user, verb, resource="", ns="", name="", subresource="", code=200, src="192.168.49.1",
          stage="ResponseComplete", request_object=None):
    ref = {k: v for k, v in {"resource": resource, "namespace": ns, "name": name,
                             "subresource": subresource}.items() if v}
    e = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata",
         "auditID": str(uuid.uuid4()), "stage": stage, "verb": verb,
         "requestURI": "/synthetic", "user": {"username": user}, "sourceIPs": [src],
         "objectRef": ref, "responseStatus": {"code": code}}
    if request_object:
        e["requestObject"] = request_object
    return e


def falco(pod, priority="Warning", rule="Terminal shell in container"):
    return {"priority": priority, "rule": rule, "source": "syscall", "hostname": "minikube",
            "output": f"{priority} {rule} k8s_pod_name={pod}",
            "output_fields": {"k8s.pod.name": pod, "k8s.ns.name": "platform-dev" if pod else None,
                              "proc.cmdline": "sh"}}


SA_APP = "system:serviceaccount:platform-dev:default"
ADMIN = {"roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"}}
VIEW = {"roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"}}

AUDIT = [
    # A: KubeSecretsListedClusterWide{user=mallory}
    audit("mallory", "list", "secrets"),
    # Q: an allowlisted controller; a namespaced list; a refused list
    audit("system:serviceaccount:external-secrets:external-secrets", "list", "secrets", src="10.244.1.7"),
    audit("mallory", "list", "secrets", ns="platform-dev"),
    audit("eve", "list", "secrets", code=403),

    # A: KubePodExec{user=alice, ns=platform-dev, pod=web-1} (start + end: counted once)
    audit("alice", "get", "pods", ns="platform-dev", name="web-1", subresource="exec", code=101, stage="ResponseStarted"),
    audit("alice", "get", "pods", ns="platform-dev", name="web-1", subresource="exec", code=101),
    # Q: only the end of a session (its start is older than the window); reading pod logs
    audit("bob", "get", "pods", ns="platform-dev", name="web-2", subresource="exec", code=101),
    audit("bob", "get", "pods", ns="platform-dev", name="web-2", subresource="log"),

    # A: KubeClusterAdminGranted{user=mallory, name=pwn}
    audit("mallory", "create", "clusterrolebindings", name="pwn", code=201, request_object=ADMIN),
    # Q: binding a harmless role; the API server's own bootstrap binding; a refused attempt
    audit("mallory", "create", "clusterrolebindings", name="viewers", code=201, request_object=VIEW),
    audit("system:apiserver", "create", "clusterrolebindings", name="cluster-admin", code=201, request_object=ADMIN),
    audit("eve", "create", "clusterrolebindings", name="try", code=403, request_object=ADMIN),
]
# A: KubeForbiddenBurst{user=SA_APP}: 12 refusals from inside the cluster
AUDIT += [audit(SA_APP, "list", "secrets", ns="kube-system", code=403, src="10.244.1.9") for _ in range(12)]
# Q: 9 refusals for one person (eve has 2 above, so 7 more = 9); a kube-system controller's burst
AUDIT += [audit("eve", "get", "nodes", code=403) for _ in range(7)]
AUDIT += [audit("system:serviceaccount:kube-system:replicaset-controller", "create", "pods", ns="gone", code=403, src="10.244.0.3") for _ in range(15)]
AUDIT += [
    # A: KubeAnonymousRequest{src=203.0.113.9}
    audit("system:anonymous", "get", "namespaces", code=403, src="203.0.113.9"),

    # A: KubeServiceAccountTokenUsedOutsideCluster{user=...:ci-bot, src=192.168.49.1}
    audit("system:serviceaccount:platform-ci:ci-bot", "get", "pods", ns="platform-ci", src="192.168.49.1"),
    # Q: the same token from a pod, from a node (kube-proxy masquerade), from the API server itself
    audit("system:serviceaccount:platform-ci:ci-bot", "get", "pods", ns="platform-ci", src="10.244.1.12"),
    audit("system:serviceaccount:platform-ci:ci-bot", "get", "pods", ns="platform-ci", src="192.168.49.3"),
    audit("system:serviceaccount:platform-ci:ci-bot", "get", "pods", ns="platform-ci", src="127.0.0.1"),

    # A: KubeSecurityControlTampered, twice: a webhook, and Falco's DaemonSet
    audit("mallory", "delete", "validatingwebhookconfigurations", name="kyverno-resource-validating-webhook-cfg"),
    audit("mallory", "delete", "daemonsets", ns="falco", name="falco"),
    # Q: the namespace controller cleaning up a deleted namespace's policies; ordinary deletes
    audit("system:serviceaccount:kube-system:namespace-controller", "deletecollection", "policies", ns="team-x", src="192.168.49.2"),
    audit("mallory", "delete", "deployments", ns="platform-dev", name="web"),
    audit("mallory", "delete", "configmaps", ns="default", name="scratch"),
    audit("mallory", "delete", "validatingwebhookconfigurations", name="kyverno-policy-validating-webhook-cfg", code=403),
]

FALCO = [
    falco("web-1"),                          # with alice's exec above: KubeExecFollowedByRuntimeAlert{pod=web-1}
    falco("lonely-pod"),                     # Q: Falco alone, no exec into that pod
    falco("web-2", priority="Notice"),       # Q: below warning (and web-2 had no exec start)
    falco(None),                             # Q: the other node's copy, no Kubernetes metadata
]

EXPECTED = {
    "empty": {("KubeAuditLogSilent", (("job", "kube-audit"),))},   # absent_over_time keeps the selector's labels
    "attacks": {
        ("KubeSecretsListedClusterWide", (("user", "mallory"),)),
        ("KubePodExec", (("ns", "platform-dev"), ("pod", "web-1"), ("user", "alice"))),
        ("KubeClusterAdminGranted", (("name", "pwn"), ("user", "mallory"))),
        ("KubeForbiddenBurst", (("user", SA_APP),)),
        ("KubeAnonymousRequest", (("src", "203.0.113.9"),)),
        ("KubeServiceAccountTokenUsedOutsideCluster", (("src", "192.168.49.1"), ("user", "system:serviceaccount:platform-ci:ci-bot"))),
        ("KubeSecurityControlTampered", (("name", "kyverno-resource-validating-webhook-cfg"), ("resource", "validatingwebhookconfigurations"), ("user", "mallory"))),
        ("KubeSecurityControlTampered", (("name", "falco"), ("ns", "falco"), ("resource", "daemonsets"), ("user", "mallory"))),
        ("KubeExecFollowedByRuntimeAlert", (("target_pod", "web-1"),)),
    },
}
# The labels every alert carries from its rule; anything else on an alert came from the query.
# (An empty label, such as ns on a cluster-scoped object, is dropped, as in Prometheus.)
STATIC = {"alertname", "severity", "team", "mitre"}


def push(url):
    def stream(labels, events):
        # one nanosecond apart, all in the last few seconds, oldest first
        return {"stream": labels, "values": [[str(NOW - (len(events) - i) * 1000), json.dumps(e)] for i, e in enumerate(events)]}
    body = {"streams": [
        stream({"job": "kube-audit", "node": "minikube", "cluster": "lab"}, AUDIT),
        # Falco's events arrive as the Falco pod's container log, so the stream carries the labels
        # config.alloy gives every pod log, pod= included: here the FALCO pod's name, not the target's.
        stream({"job": "falco", "namespace": "falco", "pod": "falco-abcde", "container": "falco", "node": "minikube",
                "stream": "stdout", "priority": "Warning", "cluster": "lab"},
               [e for e in FALCO if e["priority"] == "Warning"]),
        stream({"job": "falco", "namespace": "falco", "pod": "falco-abcde", "container": "falco", "node": "minikube",
                "stream": "stdout", "priority": "Notice", "cluster": "lab"},
               [e for e in FALCO if e["priority"] == "Notice"]),
    ]}
    req = urllib.request.Request(url + "/loki/api/v1/push", json.dumps(body).encode(), {"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10).read()
    print(f"pushed {len(AUDIT)} audit events and {len(FALCO)} Falco events")


def firing(url):
    d = json.load(urllib.request.urlopen(url + "/prometheus/api/v1/alerts", timeout=10))
    out = set()
    for a in d["data"]["alerts"]:
        if a.get("state") not in ("firing", "pending"):
            continue
        lab = a["labels"]
        out.add((lab["alertname"], tuple(sorted((k, v) for k, v in lab.items() if k not in STATIC and v))))
    return out


def rules_loaded(url):
    d = json.load(urllib.request.urlopen(url + "/prometheus/api/v1/rules", timeout=10))
    return [(g["name"], r["name"], r.get("health"), r.get("lastError", "")) for g in d["data"]["groups"] for r in g["rules"]]


def check(url, phase, timeout=90):
    want = EXPECTED[phase]
    deadline, got = time.time() + timeout, set()
    while time.time() < deadline:
        rules = rules_loaded(url)
        broken = [r for r in rules if r[2] == "err" or r[3]]
        if broken:
            print("rule errors:"); [print("  ", r) for r in broken]; sys.exit(1)
        got = firing(url)
        if got == want and all(r[2] == "ok" for r in rules):
            # stable for one more evaluation (10 s), so a late extra alert can't slip past
            time.sleep(12)
            if firing(url) == want:
                print(f"phase {phase}: {len(rules)} rules healthy, exactly the {len(want)} expected alert(s) firing")
                for a in sorted(want): print("   ", a[0], dict(a[1]))
                return
        time.sleep(3)
    print(f"phase {phase}: firing set differs after {timeout}s")
    for a in sorted(want - got): print("  missing:", a[0], dict(a[1]))
    for a in sorted(got - want): print("  unexpected:", a[0], dict(a[1]))
    sys.exit(1)


if __name__ == "__main__":
    cmd, url = sys.argv[1], sys.argv[2]
    push(url) if cmd == "push" else check(url, sys.argv[3])

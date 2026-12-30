"""
CKAD Microservices Project — Backend API
A simple REST API that returns system info, handles health checks,
and demonstrates ConfigMap/Secret injection.
"""
import os
import random
import socket
import datetime
import time
from flask import Flask, Response, abort, g, jsonify, request
from prometheus_client import (CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Histogram,
                               generate_latest, multiprocess)

app = Flask(__name__)

# --- Metrics (docs/17) -------------------------------------------------------------------------
# The two signals the SLOs are built from: how many requests failed, and how many were slow.
# "route" is the URL rule (/info), never the raw path: raw paths would create a new time series
# for every URL anyone sends, and that is how a Prometheus server runs out of memory.
REQUESTS = Counter("http_requests_total", "HTTP requests handled",
                   ["method", "route", "code"])
LATENCY = Histogram("http_request_duration_seconds", "Time to handle an HTTP request",
                    ["method", "route"],
                    # 0.3 must be a bucket boundary: the latency SLO counts requests under 300 ms
                    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.3, 0.5, 1, 2.5, 5))
PROBES = {"/health", "/ready", "/metrics"}

# Fault injection for SLO drills (docs/17): FAULT_RATE is the share of requests that fail with
# 500, FAULT_DELAY_SECONDS is added to every request. Both are 0 unless set. Probes and
# /metrics are exempt, so a drill degrades the service without Kubernetes restarting it.
FAULT_RATE = float(os.environ.get("FAULT_RATE", "0"))
FAULT_DELAY_SECONDS = float(os.environ.get("FAULT_DELAY_SECONDS", "0"))


def route_label():
    return request.url_rule.rule if request.url_rule else "unmatched"


@app.before_request
def start_timer():
    g.start = time.perf_counter()
    if request.path in PROBES:
        return None
    if FAULT_DELAY_SECONDS:
        time.sleep(FAULT_DELAY_SECONDS)
    if FAULT_RATE and random.random() < FAULT_RATE:
        abort(500)
    return None


@app.after_request
def record(response):
    route = route_label()
    REQUESTS.labels(request.method, route, str(response.status_code)).inc()
    if "start" in g:
        LATENCY.labels(request.method, route).observe(time.perf_counter() - g.start)
    return response


@app.route("/metrics")
def metrics():
    # gunicorn runs several worker processes, each with its own counters. In multiprocess mode
    # every worker writes to files in PROMETHEUS_MULTIPROC_DIR, and a scrape adds them all up.
    # Without it, each scrape would see one random worker, and counters would jump up and down.
    if "PROMETHEUS_MULTIPROC_DIR" in os.environ:
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
    else:
        from prometheus_client import REGISTRY as registry
    return Response(generate_latest(registry), mimetype=CONTENT_TYPE_LATEST)

# These will come from ConfigMaps/Secrets in Kubernetes
APP_ENV = os.environ.get("APP_ENV", "development")
APP_VERSION = os.environ.get("APP_VERSION", "1.1.0")
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "not-set")
SECRET_KEY = os.environ.get("SECRET_KEY", "default-secret")


@app.route("/")
def index():
    return jsonify({
        "service": "backend-api",
        "version": APP_VERSION,
        "environment": APP_ENV,
        "hostname": socket.gethostname(),
        "timestamp": datetime.datetime.now().isoformat()
    })


@app.route("/health")
def health():
    """Kubernetes liveness probe endpoint"""
    return jsonify({"status": "healthy"}), 200


@app.route("/ready")
def ready():
    """Kubernetes readiness probe endpoint"""
    # In production, check DB connection here
    return jsonify({"status": "ready"}), 200


@app.route("/config")
def config():
    """Show injected configuration (for debugging)"""
    return jsonify({
        "APP_ENV": APP_ENV,
        "APP_VERSION": APP_VERSION,
        "DB_HOST": DB_HOST,
        "DB_PASSWORD": "***" if DB_PASSWORD != "not-set" else "not-set",
        "SECRET_KEY": "***" if SECRET_KEY != "default-secret" else "default-secret"
    })


@app.route("/info")
def info():
    """System info — useful for canary deployment testing"""
    return jsonify({
        "pod_name": socket.gethostname(),
        "pod_ip": socket.gethostbyname(socket.gethostname()),
        "version": APP_VERSION,
        "environment": APP_ENV,
        "python_path": os.environ.get("PATH", ""),
        "uid": os.getuid(),
        "gid": os.getgid()
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)

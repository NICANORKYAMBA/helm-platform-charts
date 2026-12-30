"""
CKAD Microservices Project — Backend API
A simple REST API that returns system info, handles health checks,
and demonstrates ConfigMap/Secret injection.
"""
import os
import socket
import datetime
from flask import Flask, jsonify

app = Flask(__name__)

# These will come from ConfigMaps/Secrets in Kubernetes
APP_ENV = os.environ.get("APP_ENV", "development")
APP_VERSION = os.environ.get("APP_VERSION", "1.0.1")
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

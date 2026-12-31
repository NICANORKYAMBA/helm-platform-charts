# Backend API: multi-stage build, pinned versions, fixed numeric non-root user.
# The base image is pinned by digest, so a rebuild uses exactly the image that was scanned.
# Dependabot (.github/dependabot.yml) proposes digest updates as pull requests.
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d AS builder

WORKDIR /app
COPY requirements.txt .
# --require-hashes: pip refuses any package that isn't in the lock file with a matching hash, so a
# build can't pick up a new release of an indirect dependency, or a tampered one (docs/21).
RUN pip install --no-cache-dir --require-hashes --no-deps --prefix=/install -r requirements.txt

FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d

ARG APP_VERSION=1.1.0
LABEL org.opencontainers.image.title="backend-api" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.source="https://github.com/NICANORKYAMBA/helm-platform-charts"

# Install OS security fixes, then remove the package tools the app never uses at runtime:
# fewer packages means fewer vulnerabilities to scan, patch and explain.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && pip uninstall -y pip setuptools wheel \
 && groupadd -r -g 10001 appgroup && useradd -r -u 10001 -g appgroup -d /app appuser

WORKDIR /app
COPY --from=builder /install /usr/local
COPY app.py gunicorn.conf.py ./

ENV APP_ENV=production \
    APP_VERSION=${APP_VERSION} \
    PORT=5000 \
    PYTHONDONTWRITEBYTECODE=1 \
    PROMETHEUS_MULTIPROC_DIR=/tmp/prometheus

USER 10001
EXPOSE 5000

# exec so gunicorn is PID 1 and receives SIGTERM on rolling updates.
# --no-control-socket: gunicorn 27 opens a control socket under /app, which fails on a read-only root filesystem.
# gunicorn.conf.py prepares PROMETHEUS_MULTIPROC_DIR (under /tmp, the chart's writable emptyDir).
CMD ["sh", "-c", "exec gunicorn --config gunicorn.conf.py --bind 0.0.0.0:${PORT} --workers 2 --worker-tmp-dir /tmp --no-control-socket app:app"]

# Backend API: multi-stage build, pinned versions, fixed numeric non-root user
FROM python:3.11-slim AS builder

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.11-slim

ARG APP_VERSION=1.0.0
LABEL org.opencontainers.image.title="backend-api" \
      org.opencontainers.image.version="${APP_VERSION}"

# Fixed numeric UID and GID, so Kubernetes runAsNonRoot can verify the user
RUN groupadd -r -g 10001 appgroup && useradd -r -u 10001 -g appgroup -d /app appuser

WORKDIR /app
COPY --from=builder /install /usr/local
COPY app.py .

ENV APP_ENV=production \
    APP_VERSION=${APP_VERSION} \
    PORT=5000 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001
EXPOSE 5000

# exec so gunicorn is PID 1 and receives SIGTERM on rolling updates
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT} --workers 2 --worker-tmp-dir /tmp app:app"]

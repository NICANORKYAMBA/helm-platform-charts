# Node API: pinned base image digest, fixed numeric non-root user, no package managers at runtime.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400

ARG APP_VERSION=1.2.0
LABEL org.opencontainers.image.title="node-api" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.source="https://github.com/NICANORKYAMBA/helm-platform-charts"

# The app has no dependencies, so npm, npx, yarn and corepack are only attack surface.
# Every Node.js finding in the original image was inside npm's own bundled packages.
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/yarn /usr/local/bin/yarnpkg /usr/local/bin/corepack

WORKDIR /app
COPY package.json server.js ./

ENV PORT=8080 \
    VERSION=${APP_VERSION} \
    APP_NAME=node-api

# Fixed numeric non-root UID, so Kubernetes runAsNonRoot can verify it
USER 10001

EXPOSE 8080

CMD ["node", "server.js"]

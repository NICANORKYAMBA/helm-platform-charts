FROM node:22-alpine

WORKDIR /app

COPY package.json server.js ./

ENV PORT=8080 \
    VERSION=1.0.0 \
    APP_NAME=node-api

# Fixed numeric non-root UID, so Kubernetes runAsNonRoot can verify it
USER 10001

EXPOSE 8080

CMD ["node", "server.js"]

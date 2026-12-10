# syntax=docker/dockerfile:1.7

# ---- Build -----------------------------------------------------------------
FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54 AS build

WORKDIR /app

ARG VITE_EVIDENCE_MAX_ONEGATE_ENTRIES=10000
ENV CI=true \
    VITE_EVIDENCE_MAX_ONEGATE_ENTRIES=${VITE_EVIDENCE_MAX_ONEGATE_ENTRIES}

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

# ---- Runtime ---------------------------------------------------------------
FROM nginxinc/nginx-unprivileged:1.31.7-alpine3.24@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e AS runtime

LABEL org.opencontainers.image.title="HAR Workbench" \
      org.opencontainers.image.description="Local-first HAR analysis, diagnostics, security review and redaction" \
      org.opencontainers.image.source="https://github.com/RogerBergling/har-workbench" \
      org.opencontainers.image.version="1.2.16" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Roger Bergling"

ENV TZ=UTC \
    NGINX_ENTRYPOINT_QUIET_LOGS=1

# The pinned Alpine base still ships brotli-libs 1.2.0-r1. Pull the security
# fix (CVE-2026-111497) from the Alpine 3.24 repository until the base digest is
# refreshed upstream. The image defaults to UID 101, so patch as root and drop
# privileges again below.
USER root
RUN apk upgrade --no-cache brotli-libs

COPY docker/nginx.conf /etc/nginx/nginx.conf
COPY --from=build /app/dist /usr/share/nginx/html

USER 101:101

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -q -O - http://127.0.0.1:8080/healthz | grep -q ok || exit 1

STOPSIGNAL SIGQUIT

# syntax=docker/dockerfile:1.7

# ---- Build -----------------------------------------------------------------
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build

WORKDIR /app

ARG VITE_EVIDENCE_MAX_ONEGATE_ENTRIES=10000
ARG VITE_HAR_MAX_FILE_MB=2048
ARG VITE_HAR_MAX_ARCHIVE_MB=1024
ARG VITE_HAR_MAX_ENTRIES=500000
ENV CI=true \
    VITE_EVIDENCE_MAX_ONEGATE_ENTRIES=${VITE_EVIDENCE_MAX_ONEGATE_ENTRIES} \
    VITE_HAR_MAX_FILE_MB=${VITE_HAR_MAX_FILE_MB} \
    VITE_HAR_MAX_ARCHIVE_MB=${VITE_HAR_MAX_ARCHIVE_MB} \
    VITE_HAR_MAX_ENTRIES=${VITE_HAR_MAX_ENTRIES}

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

# ---- Runtime ---------------------------------------------------------------
FROM nginxinc/nginx-unprivileged:1.31-trixie@sha256:09b0d3eda2aa592d2487f284519419015cab010d7df16cd0fe224b585fc60eb6 AS runtime

LABEL org.opencontainers.image.title="HAR Workbench" \
      org.opencontainers.image.description="Local-first HAR analysis, diagnostics, security review and redaction" \
      org.opencontainers.image.source="https://github.com/RogerBergling/har-workbench" \
      org.opencontainers.image.version="1.3.1" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Roger Bergling"

ENV TZ=UTC \
    NGINX_ENTRYPOINT_QUIET_LOGS=1

# The image defaults to UID 101, so patch Debian packages as root and drop
# privileges again below.
USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

COPY docker/nginx.conf /etc/nginx/nginx.conf
COPY --from=build /app/dist /usr/share/nginx/html

USER 101:101

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz | grep -q ok || exit 1

STOPSIGNAL SIGQUIT

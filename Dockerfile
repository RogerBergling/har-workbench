# syntax=docker/dockerfile:1.7

# ---- Build -----------------------------------------------------------------
FROM node:24-alpine AS build

WORKDIR /app

ENV CI=true

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

# ---- Runtime ---------------------------------------------------------------
FROM nginxinc/nginx-unprivileged:1.31.7-alpine3.24 AS runtime

LABEL org.opencontainers.image.title="HAR Workbench" \
      org.opencontainers.image.description="Local-first HAR analysis, diagnostics, security review and redaction" \
      org.opencontainers.image.source="https://github.com/RogerBergling/har-workbench" \
      org.opencontainers.image.licenses="NOASSERTION" \
      org.opencontainers.image.vendor="Roger Bergling"

ENV TZ=UTC \
    NGINX_ENTRYPOINT_QUIET_LOGS=1

COPY docker/nginx.conf /etc/nginx/nginx.conf
COPY --from=build /app/dist /usr/share/nginx/html

USER 101:101

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -q -O - http://127.0.0.1:8080/healthz | grep -q ok || exit 1

STOPSIGNAL SIGQUIT

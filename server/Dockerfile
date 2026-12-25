# syntax=docker/dockerfile:1.7

FROM node:24-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6

LABEL org.opencontainers.image.title="HAR Workbench AI companion" \
      org.opencontainers.image.description="Server-side OpenCode companion for HAR Workbench local AI accounts" \
      org.opencontainers.image.source="https://github.com/RogerBergling/har-workbench" \
      org.opencontainers.image.version="1.2.16" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Roger Bergling"

WORKDIR /app
ENV NODE_ENV=production \
    AI_HOST=0.0.0.0 \
    AI_PORT=8787

# Patch Debian packages while building as root, then drop to the
# unprivileged node user.
USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/local/lib/node_modules/npm \
              /usr/local/lib/node_modules/corepack \
              /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

COPY app.mjs auth.mjs config.mjs opencode.mjs prompt.mjs hash-password.mjs ./

USER node

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "app.mjs"]

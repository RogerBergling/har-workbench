# syntax=docker/dockerfile:1.7

FROM node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54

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

# Node's Alpine base can lag the security repository. Patch OS packages while
# building as root, then drop to the unprivileged node user.
USER root
RUN apk upgrade --no-cache

COPY app.mjs auth.mjs config.mjs opencode.mjs prompt.mjs hash-password.mjs ./

USER node

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "app.mjs"]

# Deployment

HAR Workbench is a static SPA. Deployment is a hardened nginx container serving
an immutable `dist/` directory. There is no application database, backend, cron,
queue or runtime secret.

## Docker Compose

```bash
cp .env.example .env
docker compose pull
docker compose up -d
curl -fsS http://127.0.0.1:8080/healthz
```

Open <http://127.0.0.1:8080>.

The reference Compose service:

- binds to `127.0.0.1` by default;
- runs as `101:101`;
- uses a read-only root filesystem;
- mounts a 32 MiB `/tmp` tmpfs;
- drops all capabilities;
- sets `no-new-privileges`;
- caps PIDs at 64 and memory at 128 MiB;
- uses a container health check;
- rotates logs.

Do not add volumes, privileged mode, host networking or AppArmor/SELinux bypasses
without a documented reason. None are needed.

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `HAR_WORKBENCH_IMAGE` | `ghcr.io/rogerbergling/har-workbench:latest` | image reference |
| `HAR_WORKBENCH_BIND` | `127.0.0.1` | host bind address |
| `HAR_WORKBENCH_PORT` | `8080` | host port |

There are no application secrets. No `VITE_*` variable is required. Anything
prefixed `VITE_` would be embedded in the public bundle; never put credentials in
it.

## TLS and exposure

Put TLS and authentication in front of the app before exposing it beyond
loopback. The container emits HSTS, but HSTS is only effective when the browser
receives the response over HTTPS.

Caddy example:

```caddyfile
har.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8080
}
```

nginx reverse-proxy example (TLS certificate config omitted):

```nginx
server {
    listen 443 ssl http2;
    server_name har.example.com;
    # ssl_certificate ...;
    # ssl_certificate_key ...;

    client_max_body_size 1m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

Add authentication at the proxy (OIDC, basic auth, VPN, Cloudflare Access or
similar) if the workbench will be shared. The app has no accounts or server-side
authorization because it has no server-side data.

## GHCR image

Published tags:

- `latest` — default branch;
- `vX.Y.Z`, `vX.Y`, `vX` — semver tags;
- `main` — branch tag;
- `sha-<commit>` — immutable commit tag.

Platforms: `linux/amd64`, `linux/arm64`. The publish workflow attaches provenance
and SBOM attestations.

```bash
docker pull ghcr.io/rogerbergling/har-workbench:latest
```

New GitHub Container Registry packages may default to private. If anonymous
pulls fail:

1. Open the package page:
   <https://github.com/RogerBergling/har-workbench/pkgs/container/har-workbench>
2. Package settings → change visibility to public (only if intended); or
3. Authenticate:
   ```bash
   echo "$GHCR_TOKEN" | docker login ghcr.io -u <github-user> --password-stdin
   ```
   The token needs `read:packages` for pulls (and `write:packages` only if you
   publish separately).

For production, pin by digest:

```yaml
image: ghcr.io/rogerbergling/har-workbench@sha256:<digest>
```

The digest is printed in the publish workflow job summary.

## Reverse proxy headers

The container already sends:

- `Content-Security-Policy` with `connect-src 'none'`;
- `Strict-Transport-Security`;
- `X-Content-Type-Options: nosniff`;
- `X-Frame-Options: DENY`;
- `Referrer-Policy: no-referrer`;
- `Permissions-Policy` with unused features disabled;
- `Cross-Origin-Opener-Policy: same-origin`;
- `Cross-Origin-Embedder-Policy: require-corp`;
- `Cross-Origin-Resource-Policy: same-origin`.

Do not weaken or replace these headers at the proxy. If the proxy adds its own
CSP, make sure it does not allow network connections or inline scripts and does
not remove `worker-src 'self'`.

## Updating

```bash
docker compose pull
docker compose up -d
docker image prune -f
```

The app keeps no capture state, so replacing the container is lossless. Users
with the page open must reload to get a new asset version.

## Health and observability

- `GET /healthz` → `200 ok` (no access log).
- Container health check uses BusyBox `wget` inside the image.
- Access/error logs go to stdout/stderr and are rotated by the Docker json-file
  driver in the reference Compose file.
- Metrics/tracing are intentionally absent. If you add a proxy, log at the proxy.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Container exits immediately | `docker logs har-workbench`, verify read-only `/tmp` mount and UID 101 |
| Health check fails | `docker exec har-workbench wget -qO- http://127.0.0.1:8080/healthz` |
| 403/405 on assets | proxy method rewriting or `expires`/location rules |
| Blank page | browser console CSP; confirm assets load from same origin |
| GHCR denied | package visibility or `docker login` |
| Port already allocated | change `HAR_WORKBENCH_PORT` |
| App can browse but cannot “fetch” | expected: CSP `connect-src 'none'` blocks runtime network |

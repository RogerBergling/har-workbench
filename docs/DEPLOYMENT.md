# Deployment

HAR Workbench is a static SPA. The default deployment is a hardened nginx
container serving an immutable `dist/` directory. There is no application
database, backend, cron, queue or runtime secret. An optional server-side AI
companion can be added behind OneGate; it owns the local AI account and the
OpenCode key.

## Docker Compose

```bash
cp .env.example .env
docker compose up -d --build
curl -fsS http://127.0.0.1:8080/healthz
```

Open <http://127.0.0.1:8080>. The AI companion is built but stays disabled
while `AI_ENABLED=false`. After the images are published, `docker compose pull`
can replace `--build`.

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

The optional `har-workbench-ai` service runs internally without published ports,
uses the same controls, reads `.env`, and is proxied by nginx at `/api/`.

Do not add volumes, privileged mode, host networking or AppArmor/SELinux bypasses
without a documented reason. None are needed. The static service has no API
keys. The AI companion is optional and disabled by default; see
[Authentication](#authentication) and [AI assist](#ai-assist--opencode).

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `HAR_WORKBENCH_IMAGE` | `ghcr.io/rogerbergling/har-workbench:latest` | image reference |
| `HAR_WORKBENCH_AI_IMAGE` | `ghcr.io/rogerbergling/har-workbench-ai:latest` | optional AI companion image |
| `HAR_WORKBENCH_BIND` | `127.0.0.1` | host bind address |
| `HAR_WORKBENCH_PORT` | `8080` | host port |
| `VITE_EVIDENCE_MAX_ONEGATE_ENTRIES` | `10000` | build-time OneGate request-block import cap; rebuild the static image after changing |
| `VITE_HAR_MAX_FILE_MB` | `2048` | build-time max HAR file size in MiB; rebuild the static image after changing |
| `VITE_HAR_MAX_ARCHIVE_MB` | `1024` | build-time max ZIP archive size in MiB; rebuild the static image after changing |
| `VITE_HAR_MAX_ENTRIES` | `500000` | build-time max HAR request entries; rebuild the static image after changing |
| `AI_ENABLED` | `false` | enable the local AI function |
| `AI_LOCAL_USER` | empty | local AI account username |
| `AI_LOCAL_PASSWORD_HASH` | empty | scrypt password hash from `server/hash-password.mjs` |
| `AI_SESSION_SECRET` | empty | HMAC session signing secret, at least 32 chars |
| `AI_COOKIE_SECURE` | `true` | use a `Secure` `__Host-` cookie; set `false` only for local HTTP |
| `AI_ALLOW_RAW` | `false` server default; example enables it | server-side raw-log allowance; the UI checkbox is still per question |
| `AI_PUBLIC_ORIGIN` | empty | expected browser origin when OneGate rewrites Host |
| `OPENCODE_API_KEY` | empty | `oc_sk_...` service-account key; server-side only |
| `OPENCODE_MODELS_URL` | OpenCode Console models | model discovery endpoint |
| `OPENCODE_DEFAULT_MODEL` | `deepseek-v4.1-flash` | default model |

There are no application secrets in the static image. No `VITE_*` variable is
required at runtime. `VITE_EVIDENCE_MAX_ONEGATE_ENTRIES` and the `VITE_HAR_MAX_*`
limits are optional and baked into the static bundle at build time. Anything
prefixed `VITE_` is embedded in the public bundle; never put credentials in it.

The optional AI companion reads `AI_*` and `OPENCODE_*` variables from `.env`
through Compose. Never expose those values to the browser or bake them into the
static image. `.env` is ignored by Git and Docker. In production, use Docker
secrets or a secret manager.

### Local AI account setup

The easiest path is:

```bash
npm run ai:setup
```

The script prompts for the local username, password (twice, hidden) and OpenCode
service-account key. It generates the scrypt hash and session secret, writes
`.env` with mode `0600`, and never prints the secrets.

If Node is not installed on the Docker host:

```bash
docker run --rm -it --user "$(id -u):$(id -g)" \
  -v "$PWD:/app" -w /app node:24-alpine \
  node server/setup-ai.mjs
```

Manual equivalent:

```bash
cp .env.example .env
read -s AI_PASSWORD
printf '%s' "$AI_PASSWORD" | node server/hash-password.mjs
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
```

If the Docker host has no Node/npm and no source checkout, use the published AI
image for both commands:

```bash
# Generate the password hash. Replace the example password with your own.
printf '%s' 'Choose-A-Long-AI-Password' | docker run --rm -i \
  --entrypoint node ghcr.io/rogerbergling/har-workbench-ai:latest hash-password.mjs

# Generate the session secret.
docker run --rm --entrypoint node ghcr.io/rogerbergling/har-workbench-ai:latest \
  -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
```

Put the printed hash in `AI_LOCAL_PASSWORD_HASH` and the generated value in
`AI_SESSION_SECRET`. **The hash must be single-quoted in `.env`** because it
contains `$`:

```dotenv
AI_LOCAL_USER=admin
AI_LOCAL_PASSWORD_HASH='scrypt$16384$8$1$...'
AI_SESSION_SECRET=...
```

Without the quotes, Compose interprets parts of the hash as variables and the
local AI login fails. Do not paste the password itself; login uses the password
you chose, while the container only receives the hash.

Then set `AI_LOCAL_USER`, add the OpenCode service-account key, and complete the
configuration:

```dotenv
AI_ENABLED=true
OPENCODE_API_KEY=oc_sk_...
OPENCODE_DEFAULT_MODEL=deepseek-v4.1-flash
```

For local HTTP only, set `AI_COOKIE_SECURE=false`; otherwise keep it `true` and
serve through OneGate/TLS. Restart Compose after changing `.env`:

```bash
docker compose up -d --build
```

The AI login form is only for `/api/ai/*`; OneGate still protects the entire
application and supplies the 2FA boundary.

## Authentication

The published image has **no accounts, login screen, passkey support or
server-side session**. It is a static artifact. If the workbench is reachable by
anything other than your own loopback interface, enforce authentication in front
of it.

### Username/password at the proxy

Use the proxy's native auth. Caddy:

```caddyfile
har.example.com {
    basic_auth {
        analyst $2a$14$<hash-from-caddy-hash-password>
    }
    reverse_proxy 127.0.0.1:8080
}
```

nginx:

```nginx
location / {
    auth_basic "HAR Workbench";
    auth_basic_user_file /etc/nginx/har-workbench.htpasswd;
    proxy_pass http://127.0.0.1:8080;
}
```

Use TLS. Do not expose the origin container port publicly, and do not place the
password or hash in `.env.example`, the repository or the frontend bundle.

### Passkey / WebAuthn

Passkeys require a relying-party domain, HTTPS, credential registration,
recovery and session management. Use an identity provider that already
implements them — for example an OIDC provider with WebAuthn support
(Authentik, Authelia, Keycloak, Entra ID) or Cloudflare Access. The static app
should receive only the authenticated request. It must never receive a passkey,
private key or provider token.

### Session and CSRF rules

- TLS on every non-loopback path.
- `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict` session cookies; prefer the
  `__Host-` prefix.
- CSRF protection on state-changing companion requests.
- Rate limits, request-size limits and timeouts at the proxy/companion.
- Do not log raw HAR, console or OneGate content.
- Keep the app container bound to loopback or a private network behind the
  proxy.

## AI assist / OpenCode

The optional AI companion is disabled by default. Its same-origin `/api` path
requires explicit local-account login and per-question consent; the app never
contacts an external provider origin directly.

```text
Browser → OneGate (2FA) → static app
                       → /api/auth/* → local AI account session
                       → /api/ai/*   → OpenCode (server-side key)
```

The companion is responsible for:

- authenticating the local AI account and managing its session and CSRF token;
- storing the local password hash and session secret server-side;
- redacting HAR/console/OneGate data before any outbound request;
- enforcing size, timeout, rate limits and the raw-log policy;
- calling OpenCode with a service-account key stored in `.env` or a secret manager;
- logging metadata and policy decisions, not raw evidence;
- returning plain text with evidence citations.

The UI must show a preview of exactly what will be sent and require an explicit
send action. It must treat console/OneGate text as untrusted data to reduce
prompt-injection risk. Deterministic evidence explanations remain available when
AI is disabled.

AI consent must be fail-closed:

- a session-level “Enable AI assistance” toggle, default off;
- a per-question “Send this evidence” checkbox, default off;
- a separate per-question “Include raw logs” checkbox, default off;
- a preview of files, request IDs, character count and raw/redacted mode;
- no request on import, tab switch or page load.

The companion must reject missing `consent.accepted`, enforce its own raw-log
policy, and never trust the browser to redact. Raw evidence is allowed only when
the deployment explicitly enables it and the user confirms that specific
request.

This local AI login is a second gate only for `/api/ai/*`. OneGate remains the
application-wide 2FA boundary. It is not a Formbase/IdP replacement and does not
require a OneGate identity header.

This deployment intentionally uses a local AI account as a second gate for
`/api/ai/*`. OneGate remains the application-wide authentication and 2FA
boundary. Do not reuse the local AI password for the rest of the app, and do not
put the local account store in the static browser bundle. See
[Local accounts for the AI function only](AI_ASSIST.md#local-accounts-for-the-ai-function-only).

The packaged nginx config uses `connect-src 'self'`; it still blocks provider
origins. Never use `connect-src *`, a provider origin or `unsafe-eval`. Full
contract and threat model: [docs/AI_ASSIST.md](AI_ASSIST.md).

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

Published tags for the static app:

- `latest` — default branch;
- `vX.Y.Z`, `vX.Y`, `vX` — semver tags;
- `main` — branch tag;
- `sha-<commit>` — immutable commit tag.

The optional companion is published separately as
`ghcr.io/rogerbergling/har-workbench-ai` with the same tags.

Platforms: `linux/amd64`, `linux/arm64`. The publish workflow attaches provenance
and SBOM attestations and signs both images with cosign.

```bash
docker pull ghcr.io/rogerbergling/har-workbench:latest
docker pull ghcr.io/rogerbergling/har-workbench-ai:latest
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

- `Content-Security-Policy` with `connect-src 'self'` (same-origin only);
- `Strict-Transport-Security`;
- `X-Content-Type-Options: nosniff`;
- `X-Frame-Options: DENY`;
- `Referrer-Policy: no-referrer`;
- `Permissions-Policy` with unused features disabled;
- `Cross-Origin-Opener-Policy: same-origin`;
- `Cross-Origin-Embedder-Policy: require-corp`;
- `Cross-Origin-Resource-Policy: same-origin`.

Do not weaken or replace these headers at the proxy. If the proxy adds its own
CSP, make sure it does not allow arbitrary network connections or inline
scripts and does not remove `worker-src 'self'`. The only intended CSP change is
the same-origin `connect-src 'self'` required by the optional AI companion;
direct provider origins are not allowed.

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
| App can browse but cannot “fetch” | expected while AI is disabled; the default CSP allows only same-origin `/api`, not external origins |
| AI/OpenCode ask fails | check same-origin `/api`, CSP `connect-src 'self'`, local AI session and server-side provider key; never add the key to the browser |

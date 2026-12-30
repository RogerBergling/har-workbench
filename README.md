# HAR Workbench

**A local-first forensics bench for HTTP Archive (HAR) captures.**
**Version 1.3.1** · [changelog](CHANGELOG.md) · [upgrade notes](docs/UPGRADING.md)

[![CI](https://github.com/RogerBergling/har-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/RogerBergling/har-workbench/actions/workflows/ci.yml)
[![CodeQL](https://github.com/RogerBergling/har-workbench/actions/workflows/codeql.yml/badge.svg)](https://github.com/RogerBergling/har-workbench/actions/workflows/codeql.yml)
[![Publish](https://github.com/RogerBergling/har-workbench/actions/workflows/publish.yml/badge.svg)](https://github.com/RogerBergling/har-workbench/actions/workflows/publish.yml)
[![GHCR](https://img.shields.io/badge/ghcr.io-har--workbench-2496ed?logo=docker&logoColor=white)](https://github.com/RogerBergling/har-workbench/pkgs/container/har-workbench)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

HAR Workbench turns a network capture into an investigation workspace: a
phase-aware waterfall, deep statistics, a troubleshooting rule engine, a
security/secret review, and a redaction pipeline for sharing evidence without
sharing credentials.

Everything runs in the browser by default. There is no backend, no analytics and
no telemetry. The container uses a restrictive CSP; the optional same-origin AI
companion is the only runtime API path, and it is disabled unless configured.

<img src="docs/har-workbench.svg" alt="HAR Workbench icon" width="96" height="96">

[![blog.bergling.net](https://img.shields.io/badge/blog-blog.bergling.net-21759b?logo=wordpress&logoColor=white)](https://blog.bergling.net)

## Screenshots

Synthetic demo capture; no real customer data is shown. The AI screenshot uses
mocked local `/api` responses, not a real OpenCode key or request.

| Overview and triage | Phase-aware waterfall |
| --- | --- |
| ![Overview with investigation health, priority triage and capture metrics](docs/screenshots/overview.png) | ![Waterfall with per-request phases and third-party markers](docs/screenshots/waterfall.png) |

| Request drawer | Combined HAR + console + OneGate evidence |
| --- | --- |
| ![Request drawer with summary, security findings and workspace note](docs/screenshots/request-detail.png) | ![Evidence view correlating console and OneGate messages with explanations](docs/screenshots/evidence.png) |

| AI assist: local account, model picker, consent and preview | Identity / SSO flow diagnostics |
| --- | --- |
| ![AI assist panel with DeepSeek model, local account, consent checkboxes and a mocked answer](docs/screenshots/ai-assist.png) | ![Identity view with SAML and OIDC flow diagnostics, decoded messages and request links](docs/screenshots/identity.png) |

| Decoded SAML, OIDC and JWT messages |
| --- |
| ![Decoded identity messages with SAML fields, OIDC discovery metadata, ID token claims and plain-language explanations](docs/screenshots/identity-messages.png) |

The evidence screenshot shows the cross-source workflow: import a browser
console `.log` and OneGate debug `.log` beside the HAR, then inspect linked
requests and deterministic explanations. See [docs/EVIDENCE.md](docs/EVIDENCE.md).

The AI screenshot shows the optional server-side companion: one local AI
account, selectable OpenCode GO model, session opt-in, per-question evidence
consent, a separate raw-log checkbox and the exact payload preview. See
[docs/AI_ASSIST.md](docs/AI_ASSIST.md).

The identity screenshots use a synthetic HAR with a SAML Redirect request, a
SAML POST response and an OIDC authorization-code + PKCE flow. See
[docs/IDENTITY.md](docs/IDENTITY.md) for SAML/OIDC coverage, diagnostics and
limitations.

## Why this exists

A HAR file is simultaneously the best troubleshooting artifact a browser can
produce and a potential credential dump. Most HAR viewers either upload the file
to a server, hide the important numbers, or ignore the security exposure.

HAR Workbench is opinionated:

- **The file stays local unless you explicitly use AI.** Parsing, analysis and
  report/export generation happen in Web Workers; nothing is uploaded. The
  optional AI companion is opt-in, same-origin and requires per-question consent
  before selected evidence is sent.
- **Every symptom gets an explanation.** Findings state what happened, why it
  matters and what to try next.
- **Statistics are first-class.** Percentiles, phase timing, cache/compression,
  distributions, domains, pages and raw sizes are all exposed.
- **Sharing is a deliberate, redacted action.** Reports omit headers, bodies and
  query values; HAR export can strip auth, cookies, bodies, PII and IPs. A
  session-only **Reveal secrets** toggle unmasks every raw value in the UI when
  you need to inspect it; it never alters export redaction and resets on reload.

## Feature map

### Analyze

- Drag-and-drop `.har`, `.json` and ZIP archives with progress, friendly parse
  failures and a synthetic demo capture.
- Streaming Web Worker parser for large captures (default 2 GiB / 500k entries;
  configurable at build time via `VITE_HAR_MAX_FILE_MB`,
  `VITE_HAR_MAX_ARCHIVE_MB`, `VITE_HAR_MAX_ENTRIES`), plus store/deflate ZIP
  extraction entirely in the tab.
- HAR 1.2 normalization with common Chrome extensions (`_resourceType`,
  `_transferSize`, `_fromCache`, `_initiator`, `_priority`, `_webSocketMessages`).
- Page-aware first/third-party classification using an eTLD+1 heuristic.

### Troubleshoot

- Rule-based findings across reliability, performance, security, privacy,
  caching, content and capture quality.
- Evidence links from every finding into the affected request.
- Status-code guidance, 4xx/5xx separation, auth/rate-limit/redirect-loop
  detection, DNS/connect/TTFB/receive phase analysis, compression and cache
  diagnostics.
- Expired JWT detection and an in-drawer JWT claim inspector.
- Triage plan and “what to try” recommendations written for a human under
  pressure.

### Compare, map and simulate

- **HAR compare/diff** against a baseline: matched requests by method + URL,
  duration/TTFB/size deltas, status changes, added/removed requests, new or
  resolved findings and JSON-aware request/response body diffs (field paths
  only, no values).
- **Critical path** view: initiator dependency tree, longest chains, likely
  render blockers, third-party impact and connection reuse.
- **Browser simulators** for CORS, CSP, cookie-jar replay and cache policy,
  explaining why a captured request would pass, fail or need revalidation.
- **Protocol inspectors** for GraphQL, gRPC, SSE, WebSockets and binary payloads,
  including safe hex/ASCII preview of captured binary bodies.
- **Schema-assisted decoding**, entirely local: load a `.proto` to decode gRPC
  frames, a GraphQL SDL file to validate captured operations, or an OpenAPI
  JSON/YAML document to match paths and required parameters.
- **Regression snapshots** across captures: pin aggregate p95, transfer, cache,
  error and security metrics and compare them over time without storing bodies.

### Remember locally

- **Workspace** per capture in IndexedDB: investigation name, tags, notes and
  per-request annotations.
- **Saved views** for request filter sets, such as “slow third-party XHR”.
- Optional **AES-GCM encryption** with a passphrase (PBKDF2-derived key). The
  passphrase is never stored; lock or reload to re-lock.
- Workspace records contain no HAR bodies, headers, cookies or query values.
  Aggregate snapshots are pruned after 90 days; workspace data stays until you
  delete it.

### Ask AI (optional)

- Server-side **local AI companion** behind OneGate with one local account
  seeded from `.env`; no browser-held password hash or OpenCode key.
- Works with a HAR alone; browser console and OneGate logs are optional.
- OpenCode GO model selector with `deepseek-v4.1-flash` as the default; the
  model list is fetched server-side from the Console API.
- Two independent opt-ins: session-level AI enablement and per-question
  evidence consent.
- Separate **include raw logs** checkbox, reset for every question. Raw logs can
  contain cookies, tokens and personal data; the server enforces an allow-raw
  policy as well.
- **Password review before send**: detects `password`, `passwd`, `pwd`,
  `lösenord` and `losenord`, shows the count and locations, and replaces every
  detected value with the literal word `password` only in the outgoing AI
  payload.
- **Sensitive-data review before send**: detects tokens, cookies, authorization
  headers, session IDs, emails, cards and other redactable values. Choose redact,
  send anyway, or cancel. Password fields are preserved when other values are
  redacted.
- Can confirm or challenge the app’s deterministic report. The AI receives
  summary metrics, timing, distributions, domains, pages, cache, compression,
  passed checks, warnings, security coverage and every finding. Secret values
  are never included; the report carries counts, kinds, coverage and request IDs.
- Live progress with elapsed seconds while waiting, and one-click Markdown
  export of the question, answer, model and report counts.
- Exact payload preview before sending; no automatic call on import or tab load.
- Same-origin `/api/ai/*` only; the browser never receives the OpenCode key.
- Disabled by default; AI login exists only for the AI function.

### Measure

- Request/transfer/decoded/header/body totals.
- Average, median and p75/p90/p95/p99/max timings; TTFB percentiles.
- Duration, TTFB and transfer-size histograms.
- Per-phase timing (blocked, DNS, connect, TLS, send, wait, receive).
- Status, method, resource type, MIME, protocol, scheme, initiator and priority
  distributions.
- Cache hits/304s, Cache-Control directives, static-asset cache gaps, estimated
  savings and cookie-setting cache risks.
- Compression encodings and savings opportunity.
- Domain/page tables with transfer, decoded bytes, average, p95 and errors.
- 40-bucket throughput/error timeline.

### Identity and SSO

- **SAML 2.0 decoding**: `AuthnRequest`, `Response`, `LogoutRequest` and
  `LogoutResponse` from HTTP-Redirect (base64 + raw/zlib DEFLATE) and HTTP-POST
  (base64) bindings.
- **SAML field extraction**: issuer, destination, ACS URL, binding, request ID,
  InResponseTo, RelayState, Status/SubStatus, NameID and format, SessionIndex,
  AuthnContext, Conditions, AudienceRestriction, SubjectConfirmation,
  attributes, XML signature presence and EncryptedAssertion.
- **OpenID Connect / OAuth 2 decoding**: authorization requests and responses,
  token exchanges, UserInfo, discovery documents, JWKS and logout; client_id,
  redirect_uri, response_type, scope, state, nonce, PKCE, grant_type, errors,
  token presence and expiry.
- **JWT claim inspection**: header alg/kid, iss, sub, aud, exp, iat, nonce, azp,
  at_hash, acr, amr and signature-segment presence; no cryptographic verification.
- **Flow grouping**: pair SAML requests/responses by request ID, InResponseTo and
  RelayState; pair OIDC authorization, callback, token and UserInfo by state,
  nonce, code, client_id and time.
- **Deterministic diagnostics**: SAML status/audience/conditions/recipient/
  signature/RelayState issues and OIDC state/nonce/PKCE/redirect_uri/token/
  ID-token claim/UserInfo issues, each with why it matters and what to check next.
- **Plain-language decoding**: every decoded message includes an explanation of
  the binding, entity roles, status, subject/session fields, claims and security
  caveats. See [docs/IDENTITY.md](docs/IDENTITY.md).
- **Safety**: XML, signatures and JWT claims are decoded locally. Signatures and
  certificate chains are **not** cryptographically verified in the browser;
  encrypted assertions and JWE tokens are not decrypted. Raw XML, attributes,
  state/nonce/code and ID token values are masked until **Reveal secrets** is on.

### Security review

- Secret scanning for authorization headers, cookies, JWTs, cloud/provider
  tokens, private keys, URL credentials and sensitive field names.
- Pattern-based PII detection (emails, issuer-prefixed Luhn-valid cards, SSN-shaped values).
- JWT expiry, `alg=none`, missing-signature and claim inspection.
- Transport inspection: plaintext HTTP, mixed content, credentials over HTTP.
- HTML security-header coverage: CSP, HSTS, `nosniff`, frame protection, referrer
  and permissions policy; weak CSP directive detection.
- Cookie hygiene: Secure, HttpOnly, SameSite, session lifetime, scope.
- CORS wildcard/credentials combinations, Basic auth, cacheable responses that
  set cookies, server banners and missing content types.
- Configurable **redacted HAR** export plus sanitized JSON, Markdown and CSV
  reports that never include headers or bodies.
- Redaction **policy profiles, change audit, redacted JSON preview and a SHA-256
  audit manifest** that records field-level changes without copying raw values.

### Inspect

- **Log-only mode**: start from console, OneGate or Chrome `chrome://net-export`
  logs without a HAR. Add a HAR later without losing the logs.
- **Evidence import**: browser console `.log`, OneGate debug `.log`, Chrome
  net-export JSON and HAR. OneGate lines are grouped into request blocks; debug
  noise is counted, kept for raw search and not shown as a timeline event.
- **HAR ↔ OneGate correlation**: paired HAR request and gateway log blocks with
  confidence, request ID, vhost, session, redirect, autostart and raw details.
- **Combined timeline**: HAR requests, console, OneGate and net-export events in
  one view, with multi-select source chips, method and HAR/net-export error
  filters. Click a row’s source badge to isolate it, then add another source;
  **All** restores everything.
- **Line index and range**: every timeline row has a visible `#`; use Lines
  From/To to show only a range such as 100–189. Raw search has its own line
  range.
- **URL-aware search**: `GET https://host/...` works in the timeline, and
  multi-term raw search matches method and host across a small line window.
- **Paged results**: choose 10–5,000 rows per page (including 20, 30 and 50),
  jump with First/Previous/Next/Last or numbered pages above the table, and see
  the visible range and total. The setting is remembered.
- **Time range**: restrict the Combined timeline with From/To date-time fields
  and Clear time. **Zone** defaults to UTC and can be switched to local time.
- **Raw log search**: search every imported line this session, including ignored
  OneGate lines and net-export metadata, with paging through up to 20,000 matches.
- **Cross-source correlation**: match console messages and gateway requests by
  host, path, method, URL and time, with `exact`, `likely` or `approximate`
  confidence. Missing timestamps remain order/text-based rather than invented.
- **Explanations**: deterministic insight cards for autostart parameters,
  VHNAME/vhost selection, cookie scope, cross-host redirects, CSP/CORS, module
  MIME failures, cookie rejection, network errors and uncaught JavaScript.
- **Request-drawer evidence**: see the console and gateway lines linked to a
  specific request without leaving the HAR context.
- Console and OneGate evidence can be stored in an encrypted local workspace;
  raw output is masked until **Reveal secrets** is enabled. See
  [docs/EVIDENCE.md](docs/EVIDENCE.md).
- Search and filter by URL, host, status, MIME, method, resource type, page,
  cache, third-party and slow thresholds.
- Sortable, paginated request inventory.
- Request drawer with summary, headers, content, cookies, timing, security,
  evidence and raw debug metadata.
- Copy URL / headers / body / cURL (explicit, local clipboard action).

## Quick start

### Docker (recommended)

```bash
cp .env.example .env
docker compose up -d --build
```

Open <http://127.0.0.1:8080>. The AI companion is built but disabled while
`AI_ENABLED=false`. Once the published images are available, `docker compose
pull` can replace `--build`.

The default bind is loopback-only and the container runs as UID/GID 101 with a
read-only root filesystem, no Linux capabilities, a 32 MiB `noexec,nosuid,nodev`
`/tmp` tmpfs and a PID/memory ceiling. See
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for TLS,
reverse-proxy and GHCR guidance.

### Enable AI assist

AI is disabled by default. The static app remains usable without it. The easiest
setup is one command:

```bash
npm run ai:setup
```

It prompts for:

- local AI username (default `admin`);
- local AI password, entered twice and hidden;
- OpenCode GO/service-account key, entered hidden (blank keeps the current key).

It writes `.env` with a scrypt password hash, a generated session secret and
`AI_ENABLED=true`. It does not print the password, hash or key. `.env` is ignored
by Git and Docker.

If Node is not installed on the Docker host:

```bash
docker run --rm -it --user "$(id -u):$(id -g)" \
  -v "$PWD:/app" -w /app node:24-alpine \
  node server/setup-ai.mjs
```

If the server only has Docker and no source checkout, generate the two values
from the published AI image instead:

```bash
# Password hash (replace the example password):
printf '%s' 'Choose-A-Long-AI-Password' | docker run --rm -i \
  --entrypoint node ghcr.io/rogerbergling/har-workbench-ai:latest hash-password.mjs

# Session secret:
docker run --rm --entrypoint node ghcr.io/rogerbergling/har-workbench-ai:latest \
  -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
```

Paste the hash into `.env` **inside single quotes**, because it contains `$`:

```dotenv
AI_LOCAL_USER=admin
AI_LOCAL_PASSWORD_HASH='scrypt$16384$8$1$...'
AI_SESSION_SECRET=...
```

Log in with the password you chose, not the hash. The quotes are required so
Compose does not treat `$...` parts of the hash as variables.

Then start:

```bash
docker compose up -d --build
```

Use an OpenCode service-account key with `Models › Request`. The model list is
fetched server-side, so the UI can switch among the GO models the workspace
allows. The default model is `deepseek-v4.1-flash`.

For a local HTTP test only, set `AI_COOKIE_SECURE=false`. Behind OneGate/TLS keep
it `true`.

Route same-origin `/api/*` through OneGate to the app/nginx; the AI companion is
internal-only and has no published port. The app shows an **AI assist** card in
Evidence as soon as a HAR is loaded; console and OneGate logs are optional. The
local AI login appears only when AI is enabled and is a second gate
for `/api/ai/*`; OneGate remains the application-wide 2FA boundary.

No AI request runs on import or page load. The UI requires session opt-in and a
per-question **Send this evidence** checkbox. Raw console/OneGate logs require a
separate checkbox for every question; the server also enforces `AI_ALLOW_RAW`.
Before sending, the UI reviews password fields and offers to replace every value
with the literal word `password`; tokens and session cookies are not changed.

See [docs/AI_ASSIST.md](docs/AI_ASSIST.md) for the OpenCode endpoints, threat
model, model selection, consent flow and deployment checklist.

### Local development

Requirements: Node **22.12+** (Node 24 LTS recommended) and npm.

```bash
nvm use                 # .nvmrc = 24
npm ci
npm run dev             # http://127.0.0.1:5173
```

Quality gates:

```bash
npm run typecheck
npm run lint
npm test
npm run test:coverage
npm run build
npm run check           # all of the above
npx playwright install chromium   # once, for browser tests
npm run test:e2e        # Chromium, Firefox and WebKit in CI
npm run test:csp        # production CSP with workers and lazy schema chunks
npm run benchmark       # synthetic 20k-entry parse/analysis benchmark
# with `npm run preview -- --port 4173` running:
npm run screenshots     # refresh README screenshots from the synthetic demo
```

The production build is a static SPA in `dist/`. Serve it with any static file
server; the included container config is the audited reference.

### Container image

Published by GitHub Actions to GitHub Container Registry:

```bash
docker pull ghcr.io/rogerbergling/har-workbench:latest
docker pull ghcr.io/rogerbergling/har-workbench-ai:latest
```

The static app and optional AI companion are published as separate images with
the same version tags. Tags: `latest` (default branch), semver tags for `v*.*.*`, branch tags, and
`sha-*`. Images are multi-arch (`linux/amd64`, `linux/arm64`) with provenance
and SBOM attestations.

> New GHCR packages can default to private. If anonymous pulls fail, either make
> the package public in GitHub package settings or authenticate first:
> `echo "$GHCR_TOKEN" | docker login ghcr.io -u <user> --password-stdin`.
> See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Repository layout

```text
src/
  components/            React views, charts, drawer, dialogs
  demo/                  synthetic demo capture (no real data)
  e2e/                   Playwright feature and axe accessibility tests
  hooks/                 worker lifecycle, workspace, snapshots, theme
  lib/
    har/                 HAR types, normalization, limits
    analysis/            statistics, findings, scores, rule engine
    evidence/            console/OneGate parsers, correlation and explanations
    security/            header/cookie audit, secrets, JWT, redaction
    workspace/           IndexedDB persistence and AES-GCM workspace crypto
    schema.ts            local protobuf/GraphQL/OpenAPI decoding helpers
    bodyDiff.ts          structural JSON request/response diffs
    export.ts            sanitized reports and downloads
  workers/
    har.worker.ts        off-main-thread parse + analysis
    export.worker.ts     off-main-thread report/redaction generation
server/                   optional local-account AI companion and OpenCode client
scripts/benchmark.ts     synthetic performance and heap benchmark
docker/nginx.conf        hardened static server, CSP and cache policy
compose.yaml             read-only, non-root container + optional AI companion
.github/workflows/       CI, CodeQL, multi-arch GHCR publish
docs/                    architecture, evidence, diagnostics, deployment, privacy,
                         AI boundary and authorized-test guidance
```

## Security model in one minute

- The HAR is treated as **untrusted input and a credential**. Bodies are rendered
  as text only; the app never uses `dangerouslySetInnerHTML`, `innerHTML`,
  `eval` or `new Function`.
- Production CSP: `default-src 'self'`, `script-src 'self'`,
  `connect-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`,
  `base-uri 'none'`, `form-action 'none'`. The only runtime API is the optional
  same-origin `/api` companion; external provider origins are still blocked.
  Inline styles are permitted because chart/bar widths use dynamic `style`
  attributes.
- No third-party scripts, fonts, images or analytics are loaded. Without AI
  enabled, the app makes no capture-data network requests. With AI enabled, the
  browser talks only to the same-origin companion, after explicit consent. A
  HAR never triggers an external request automatically.
- The default image has no AI key; the optional AI companion is included but
  disabled until `AI_ENABLED=true` and a local AI account/OpenCode key are
  configured. The CSP allows only same-origin requests, so external provider
  origins are blocked. Provider keys must never be shipped to the browser. See
  [docs/AI_ASSIST.md](docs/AI_ASSIST.md).
- Secret redaction is **best-effort**. Remove bodies entirely if you are unsure;
  no pattern scanner can prove a file is safe.
- The container is non-root, read-only, capability-free and binds to loopback by
  default. TLS must be terminated in front of it.

Full threat model and reporting instructions: [SECURITY.md](SECURITY.md).
For authorized testing of your own application, see
[docs/PENTEST.md](docs/PENTEST.md). For the auth/AI boundary, see
[docs/AI_ASSIST.md](docs/AI_ASSIST.md).

## Understanding the numbers

- **Transferred** prefers `_transferSize`; otherwise response body + response
  header size. It is an estimate when fields are missing.
- **Decoded/content** comes from `content.size` (uncompressed body).
- **TTFB** is the HAR `wait` phase. **Connect includes TLS**; the URL/waterfall
  views split TLS out for readability.
- **Percentiles** use linear interpolation over all captured entries.
- **First/third party** uses a compact eTLD+1 registry, not the full Public Suffix
  List.
- A HAR cannot prove TLS certificate validity, server authorization policy, CSP
  enforcement in the browser or backend health. Findings are evidence-backed
  heuristics, not verdicts.

Thresholds and the scoring formula are documented in
[docs/DIAGNOSTICS.md](docs/DIAGNOSTICS.md).

## Limitations

- Browser-only safety limits: default 2 GiB streamed HAR, 1 GiB ZIP archive,
  500,000 entries. Raise them with `VITE_HAR_MAX_FILE_MB`,
  `VITE_HAR_MAX_ARCHIVE_MB` and `VITE_HAR_MAX_ENTRIES` and rebuild the static
  image; browser memory still applies.
- Binary response content is not executed; captured binary payloads can show a
  bounded hex/ASCII preview.
- Secret/PII detection is pattern-based and capped at a 1 MB scan window per
  body; it can miss unknown formats and can produce false positives.
- Cache/CORS/CSP/cookie simulations are explanatory heuristics, not a real
  browser replay; service workers, partitioning, eviction and TLS internals are
  not visible in a HAR.
- Some browser extensions omit response bodies or cookie attributes.
- Third-party classification is approximate.
- A HAR records browser observations, not a live server trace.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for internals and
[docs/PRIVACY.md](docs/PRIVACY.md) for the data-handling statement.

## Contributing

Issues and pull requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) before adding rules, dependencies or capture
fixtures. Never commit a real HAR file.

## License

MIT © 2026 Roger Bergling. See [LICENSE](LICENSE).

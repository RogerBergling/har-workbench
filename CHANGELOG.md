# Changelog

All notable changes to HAR Workbench are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [1.3.1] - 2026-12-30

### Added

- Configurable build-time HAR limits: `VITE_HAR_MAX_FILE_MB` (default 2048),
  `VITE_HAR_MAX_ARCHIVE_MB` (default 1024) and `VITE_HAR_MAX_ENTRIES` (default
  500000). They are wired through Docker/Compose build args and documented in
  `.env.example` and `docs/DEPLOYMENT.md`.
- ZIP extraction error text now reports the configured streaming limit.

### Fixed

- `compose.yaml` static-app healthcheck now uses `curl` instead of `wget`,
  matching the Debian nginx base image. The app was serving correctly while
  Docker reported the container unhealthy because `wget` is not installed.

## [1.3.0] - 2026-12-30

### Added

- **Identity / SSO diagnostics** tab for SAML 2.0, OpenID Connect and OAuth 2
  flows found in a HAR.
- SAML decoding for HTTP-Redirect (base64 + raw/zlib DEFLATE) and HTTP-POST
  (base64) `AuthnRequest`, `Response`, `LogoutRequest` and `LogoutResponse`
  messages, including issuer, destination, ACS URL, InResponseTo, RelayState,
  status, NameID, SessionIndex, AuthnContext, Conditions, AudienceRestriction,
  SubjectConfirmation, attributes, signature presence and EncryptedAssertion.
- OIDC/OAuth 2 decoding for discovery documents, authorization requests and
  responses, token exchanges, UserInfo, JWKS and logout; PKCE, state, nonce,
  client_id, redirect_uri, response_type, scope, errors, token presence and JWT
  ID token claims.
- Flow grouping by SAML request ID/InResponseTo/RelayState/time and OIDC
  state/nonce/code/client_id/time.
- Deterministic identity diagnostics for SAML status, audiences, conditions,
  recipients, signatures, RelayState and InResponseTo; OIDC state/nonce, PKCE,
  redirect URI, token errors, ID token alg/claims/audience/issuer/nonce/expiry and
  UserInfo mismatches.
- Plain-language decoded message cards, protocol filters and request links.
- Safe local XML parser that rejects DOCTYPE/entity expansion.

### Changed

- Added Identity to the workspace navigation and lazy-loaded its analysis chunk.
- README includes Identity screenshots; `docs/IDENTITY.md` documents supported
  messages, diagnostics, correctness caveats and capture tips.

## [1.2.16] - 2026-12-10

### Added

- **HAR ↔ OneGate correlation view** in Evidence. Each matched pair shows the
  HAR request beside the gateway log block: method, URL/host/path, status,
  timing, size, OneGate request ID, vhost, session, redirect, autostart and
  messages.
- Pair confidence and reason are shown; **Open HAR request** opens the request
  drawer and **OneGate raw block** expands the matched gateway output.
- Empty-state guidance when OneGate evidence is imported but no HAR request
  matches.

## [1.2.15] - 2026-12-10

### Fixed

- Combined timeline search now includes the full URL, scheme, host, method and
  status in its search text. Queries such as `GET https://produtv...` match HAR
  and OneGate rows instead of requiring the scheme and method in the visible
  title.
- Multi-term raw-log search now matches across an 8-line window, so a `GET`
  request line and a host on the following line match together. `http://` and
  `https://` prefixes are ignored for raw line matching.

## [1.2.14] - 2026-12-10

### Added

- **Visible line index** (`#`) as the first Combined timeline column. The index
  is stable across source/time/method filters.
- **Line-range filter** with From/To and Clear lines. For example, show only
  lines 100–189.
- Timeline search matches `#100` or `100` against the line index.
- Raw log search also has From/To line-range fields and Clear lines.

## [1.2.13] - 2026-12-10

### Fixed

- Time-range filtering now interprets **From/To as UTC by default**, matching
  ISO log timestamps ending in `Z`. A request at `2026-12-10T07:44:19.206Z` now
  matches a `07:44:15–07:45:15` filter regardless of the browser timezone.
- Added a **Zone** selector: UTC (default) or browser local time.

## [1.2.12] - 2026-12-10

### Changed

- Moved the Combined timeline’s visible-range text and numbered pagination
  above the table, so First/Previous/page numbers/Next/Last are visible without
  scrolling past the rows.

## [1.2.11] - 2026-12-10

### Added

- **Numbered page navigation**: First, Previous, page numbers, Next and Last for
  both the Combined timeline and Raw log search.
- **20, 30 and 50 row page sizes** alongside the existing 10–5,000 choices. The
  default is now 50 rows.
- **Time-range filter** for the Combined timeline: From/To date-time fields,
  Clear time, and a note that rows without timestamps are hidden while a range
  is active.

### Changed

- Timeline and raw-search pagination shows the visible range and numbered pages.
- Time, source, method, level and search changes reset the timeline to page 1.

## [1.2.10] - 2026-12-10

### Added

- **Clickable source badges** in the Combined timeline. Click a row’s source to
  isolate it; click another source badge or chip to add it. For example, click
  HAR and then OneGate to show only those two sources.
- **Multi-select source filter chips** for HAR, Console, OneGate and Net-export.
  **All** restores every source.

### Changed

- Replaced the single-select source dropdown with the multi-select chips.
- Source selection and method/level/search changes reset the timeline to page 1.

## [1.2.9] - 2026-12-10

### Added

- **Configurable timeline and raw-search paging**: choose 10, 25, 50, 100, 250,
  500, 1,000, 2,500 or 5,000 rows per page. The choice is remembered in local
  storage.
- **Previous/Next paging with a page index** for both the Combined timeline and
  Raw log search, replacing the hard “first 500 events” display limit.
- **HTTP method filter** for the Combined timeline: All, GET, POST, PUT, PATCH,
  DELETE, OPTIONS and HEAD. The timeline search also matches the method.
- Raw log search now pages through up to 20,000 matches instead of stopping at
  200.

### Changed

- Timeline and raw-search result counts show the visible range, total matches and
  current page.
- Documentation explains the paging controls and method filter.

## [1.2.8] - 2026-12-10

### Added

- **Log-only workspace**: start from the landing page without a HAR, import
  console, OneGate or Chrome net-export logs, and use the Evidence view. A HAR
  can be added later without losing the imported logs.
- **Chrome net-export support**: `chrome://net-export` JSON is parsed into
  searchable events with event type, phase, source and timestamp decoding.
- **Combined timeline**: HAR request rows, console, OneGate and net-export events
  now share one source-filterable timeline. HAR/net-export errors have their own
  filter.
- **Raw log search**: search every line imported this session, including OneGate
  lines outside request blocks and net-export metadata.
- **Sensitive-data review before AI send**: after password replacement, raw
  payloads are checked for tokens, cookies, authorization headers, session IDs,
  emails, cards and other redactable values. Choose redact, send anyway, or
  cancel. Password fields are preserved when other values are redacted.
- `VITE_EVIDENCE_MAX_ONEGATE_ENTRIES` in `.env.example` for the build-time
  OneGate block limit. Rebuild the static image after changing it.

### Changed

- Cookie headers and `session`/`sid`/`cookie` key-value pairs are now redacted by
  the summary redaction engine.
- Log-only mode shows the Evidence tab only; opening a HAR restores the full
  analysis navigation.

## [1.2.7] - 2026-12-09

### Added

- AI requests now include the full compact deterministic analysis report:
  summary metrics, scores, timing, distributions, domains, pages, cache,
  compression, passed checks, warnings, security coverage and every finding.
  Raw secret values remain excluded.
- The report is capped (top distributions/domains/pages, 50 findings, 40 passed
  checks) to stay well below the input limit.
- AI assist shows an indeterminate progress bar with elapsed seconds while a
  request is running, and a **Export answer** action that downloads the question,
  answer, model and report counts as Markdown.

### Fixed

- Payment-card findings now require a known issuer prefix in addition to the
  Luhn checksum. Luhn-valid identifiers such as a 16-digit reference number, and
  13-digit Unix timestamps in milliseconds, are no longer reported as critical
  card numbers. Redaction remains conservative for unknown Luhn-valid numbers.
- AI inference timeout now defaults to 120 seconds instead of 30 seconds, with a
  300-second maximum. nginx allows 300 seconds for `/api/`. Timeout errors now
  say to increase `AI_TIMEOUT_MS` instead of “could not be reached”.

## [1.2.6] - 2026-12-09

### Added

- The AI payload now includes the app’s compact deterministic report: scores,
  security summary (secret counts and kinds, transport, header/cookie coverage,
  CSP/HSTS, CORS) and security/privacy findings with request IDs. Raw secret
  values are never included.
- AI assist shows the number of security detections in the report and offers a
  **Review security findings** quick question.
- The system prompt instructs the model to confirm or challenge the
  deterministic findings and never answer zero when the report contains items.

### Fixed

- AI answers could say “zero security risks” even when the Security tab showed
  findings, because the security report was not part of the AI payload.

## [1.2.5] - 2026-12-09

### Fixed

- AI assist is now rendered without importing console or OneGate evidence. The
  panel was previously inside the “evidence exists” branch, so a HAR-only
  investigation could not reach it.
- The Evidence empty state now says that AI works with the HAR alone and that
  console/OneGate logs are optional.

### Added

- The AI companion writes one non-sensitive completion line per request with
  model, summary/raw mode and duration. Prompt and evidence content are never
  logged.

## [1.2.4] - 2026-12-09

### Fixed

- OpenCode Go inference now sends a stable `x-opencode-session` header and a
  product `User-Agent`. OpenCode Go rejects requests without the session header
  with HTTP 400 `MissingSessionID`.
- Provider errors with nested `{ error: { type, message } }` bodies are now shown
  in the UI and written to the AI container log instead of a bare `HTTP 400`.

### Changed

- AI assist documentation and UI copy now state that HAR-only analysis works;
  console and OneGate logs are optional.

## [1.2.3] - 2026-12-09

### Fixed

- `npm run ai:setup` now writes the scrypt hash single-quoted in `.env`.
  Docker Compose applies interpolation to unquoted values, so the `$` separators
  in the hash were interpreted as variables and local AI login failed.
- The AI image now includes `hash-password.mjs`, so the hash can be generated
  with Docker alone, without Node/npm or a source checkout on the host.

### Changed

- Setup documentation shows Docker-only hash and session-secret commands and
  explains why `AI_LOCAL_PASSWORD_HASH` must be single-quoted in `.env`.

## [1.2.2] - 2026-12-09

### Added

- Password review before AI submission. The exact outgoing payload is scanned
  for `password`, `passwd`, `pwd`, `lösenord` and `losenord`; the UI shows the
  count and locations and requires an explicit **Replace passwords and send**
  action. Every detected value becomes the literal word `password`.
- Tokens and session cookies are deliberately left unchanged by the password
  review, and the local workspace/evidence is never modified.

### Changed

- README and AI assist documentation describe the password review and the
  payload-only replacement guarantee.

## [1.2.1] - 2026-12-09

### Added

- One-command local AI setup: `npm run ai:setup` prompts for the username,
  password and OpenCode service-account key, generates the scrypt hash and
  session secret, and writes `.env` with `0600` permissions without printing
  secrets.
- AI request focus: mentioning `request 236` or `#236` in a question includes
  that HAR request's method, host, path, status, redirect, initiator, timing and
  transfer size in the AI payload. Headers and bodies are not included.

### Changed

- README and deployment docs now use the one-command setup as the primary path.

## [1.2.0] - 2026-12-08

### Added

- Optional server-side AI companion with a single local AI account, scrypt
  password hash, signed session cookie and CSRF protection.
- OpenCode Cloud Console integration: workspace model discovery and
  protocol-specific inference using a server-side GO/service-account key. The
  default model is `deepseek-v4.1-flash`; the model list is selectable.
- Session-level AI opt-in, per-question evidence consent and a separate,
  per-question raw console/OneGate log checkbox.
- Exact payload preview before sending, server-side consent/raw-policy
  enforcement, input-size caps, timeouts and rate limits.
- AI answer panel with model/provider display and evidence-guidance disclaimers.
- Separate `har-workbench-ai` container image, nginx `/api` proxy, Compose
  service and GHCR publishing with Trivy/cosign.
- AI setup and OpenCode Console API documentation.

### Changed

- The production CSP is now `connect-src 'self'` instead of `'none'`, allowing
  only the optional same-origin `/api` companion. External provider origins
  remain blocked.
- Local workspace documentation now clarifies that imported evidence may contain
  cookies/tokens and that AI transfers only happen after explicit consent.
- Compose adds the optional internal AI companion; it is disabled by default and
  has no published port.

## [1.1.0] - 2026-12-08

### Added

- Optional browser console and OneGate debug-log import with request correlation,
  confidence labels and deterministic explanations for autostart, cookie scope,
  vhost selection, redirects, CSP/CORS, module MIME failures, cookie rejection,
  network errors and JavaScript exceptions.
- OneGate request-block parsing groups noisy debug lines and keeps raw evidence
  available without showing every timer/queue line as an event.
- Encrypted local workspace persistence for imported evidence, with explicit
  plaintext confirmation and masked raw output until “Reveal secrets”.
- Console/OneGate evidence compare support in the Compare view.
- Deployment documentation for proxy/IdP authentication, passkey boundaries and
  the server-side OpenCode/AI companion contract.
- Authorized penetration-testing guidance for host/vhost, cookie, redirect,
  cache and SPA troubleshooting.

### Changed

- Workspace documentation now distinguishes aggregate HAR metadata from imported
  evidence logs, which may contain headers, cookies and tokens.

## [1.0.0] - 2026-12-07

First production-oriented local-first release.

### Added

- HAR compare/diff against a baseline with request matching, timing/size/status
  deltas, added/removed requests, finding deltas and JSON structural body diffs.
- Critical-path view with initiator dependency tree, longest chains, render-blocker
  heuristics, third-party impact and connection reuse analysis.
- Browser simulators for CORS, CSP, cookie-jar replay and cache policy.
- Protocol inspectors for GraphQL, gRPC, SSE, WebSockets and binary payloads.
- Schema-assisted inspection: local protobuf `.proto` decoding, GraphQL SDL
  validation and OpenAPI path/parameter matching.
- Streaming HAR import and ZIP extraction. Limits raised to 2 GiB streamed HAR,
  1 GiB ZIP and 500,000 entries.
- Local investigation workspaces in IndexedDB with notes, tags, request
  annotations, saved request-filter views, optional AES-GCM passphrase encryption
  and 90-day aggregate regression snapshots.
- Redaction policy profiles, change audit, redacted JSON preview and SHA-256
  audit manifests.
- Session-only global unmasked inspection mode; safe exports remain redacted.
- GitHub Actions browser E2E (Chromium, Firefox, WebKit), axe WCAG 2 A/AA checks,
  HAR/ZIP/streaming fuzz corpus, synthetic benchmark, Trivy image scan and
  cosign keyless signing.
- MIT license.

### Changed

- Analysis and export generation run in Web Workers rather than the main thread.
- Docker base images are pinned by digest.
- Architecture, diagnostics, deployment and privacy documentation updated for
  the new limits and workflows.

### Known limitations

- gRPC/protobuf decoding requires a matching local `.proto`; msgpack and
  schema-less protobuf field names are not decoded.
- CORS/CSP/cookie/cache simulators are explanatory heuristics, not a real
  browser or server replay.
- Secret/PII detection is pattern-based and best-effort.
- The app has no accounts, tenancy or server-side audit; put authentication and
  TLS at a reverse proxy before sharing a deployment.
- No license was previously declared; 1.0.0 adds MIT licensing.

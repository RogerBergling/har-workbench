# Architecture

HAR Workbench is a static React single-page application. The default build is an
immutable artifact; the container is a hardened file server. An optional
same-origin AI companion can be added behind OneGate; it holds the local AI
account and OpenCode key and is the only runtime API.

## Runtime flow

```text
File input / drag-drop
        │
        ▼
[ Worker: lib/har/parse.ts + lib/zip.ts + lib/analysis/analyze.ts ]
  detect/extract a .har/.json entry from a ZIP (store/deflate)
  small files: read text, strip BOM, JSON.parse
  large files: stream JSON, capture log.entries incrementally
  validate log.entries (500k cap, 2 GiB stream limit)
  normalize headers/cookies/bodies/timings/sizes
  infer resource types, pages, eTLD+1 party
  run statistics, diagnostics and security scans
  emit { HarDocument, Analysis }
        │ structured clone
        ▼
[ Main thread: React views ]
  overview, requests, waterfall, critical path, diagnostics,
  security, simulators, protocols, identity, statistics, evidence,
  workspace, compare
        │ export request
        ▼
[ Worker: workers/export.worker.ts ]
  redacted HAR, preview, JSON/Markdown/CSV reports,
  redaction audit manifest + SHA-256
        │ artifact text
        ▼
  browser download

Optional evidence (separate file imports, local only):
  browser console .log + OneGate debug .log
        │
        ▼
  lib/evidence parsers → request-block/console events
  correlation by host, path, method, URL, time and request ID
  deterministic explanations in the Evidence view and request drawer

Optional AI (disabled by default):
  Evidence view → /api/ai/status + /api/auth/*
        │ same-origin, behind OneGate
        ▼
  server/app.mjs → local AI account session + CSRF
                 → /api/ai/models (OpenCode Console model list)
                 → /api/ai/explain (consent-gated prompt)
                       │ server-side OPENCODE_API_KEY
                       ▼
                 OpenCode Cloud inference

Optional local memory (no HAR bodies from the capture):
  IndexedDB workspace notes/tags/annotations/saved views
  optional encrypted console/OneGate evidence
  aggregate regression snapshots (90-day retention)
```

There is no routing dependency. Tabs are local state; a request drawer is a
portal with focus management. Schema files are parsed lazily in the tab
(`protobufjs`, `graphql`, `yaml` dynamic chunks) and never leave it.

## Key modules

| Module | Responsibility |
| --- | --- |
| `lib/har/types.ts` | permissive raw HAR types, normalized model, safety limits |
| `lib/har/parse.ts` | text/streaming validation, normalization, party classification, warnings |
| `lib/zip.ts` | local ZIP central-directory reader and deflate extraction |
| `lib/analysis/stats.ts` | summaries, percentiles, phase/size/timeline statistics |
| `lib/analysis/rules.ts` | aggregate findings, passed checks and score calculation |
| `lib/compare.ts` | baseline/current request matching, metric and finding deltas |
| `lib/bodyDiff.ts` | bounded, path-level structural JSON diff (values omitted) |
| `lib/critical.ts` | initiator tree, chains, render blockers, third-party and connection analysis |
| `lib/simulators.ts` | CORS, CSP, cookie-jar and cache simulations |
| `lib/protocols.ts` | GraphQL/gRPC/SSE/WebSocket detection and binary preview |
| `lib/schema.ts` | lazy `.proto`/GraphQL SDL/OpenAPI parsing, gRPC decode, validation, path matching |
| `lib/security/audit.ts` | CSP/HSTS parsing, header coverage, cookie/transport/CORS audit |
| `lib/security/secrets.ts` | bounded secret/PII scanning and masking |
| `lib/security/jwt.ts` | claim decoding without signature verification |
| `lib/security/redact.ts` | HAR reconstruction with configurable redaction |
| `lib/security/redactionAudit.ts` | profile policies, field-level audit, manifest metadata |
| `lib/workspace/storage.ts` | IndexedDB workspaces/snapshots, capture keys, retention |
| `lib/workspace/crypto.ts` | PBKDF2 + AES-GCM workspace encryption and payload validation |
| `lib/evidence/console.ts` | best-effort browser console `.log` parsing, raw fallback, timestamps |
| `lib/evidence/onegate.ts` | block parser for OneGate debug logs, vhost/session/autostart/response fields |
| `lib/evidence/correlate.ts` | host/path/method/URL/time correlation with confidence labels |
| `lib/evidence/insights.ts` | deterministic cross-source explanations (CSP, CORS, cookies, vhost, autostart) |
| `lib/evidence/compare.ts` | console/OneGate signature diffs between baseline and current |
| `lib/evidence/sanitize.ts` | re-validation of decrypted/imported evidence |
| `lib/export.ts` | sanitized Markdown/JSON/CSV reports and downloads |
| `lib/exportActions.ts` | worker-safe artifact construction and manifest hashing |
| `workers/har.worker.ts` | off-main-thread parse + analysis with structured progress/errors |
| `workers/export.worker.ts` | off-main-thread redaction/report artifact generation |
| `hooks/useHarWorkspace.ts` | worker lifecycle, cancellation, fallback parsing/analysis |
| `hooks/useExportEngine.ts` | export worker lifecycle and request/response routing |
| `hooks/useWorkspace.ts` | workspace hydration, save, encryption lock/unlock, views |
| `hooks/useSnapshots.ts` | aggregate snapshot list/add/remove/prune client |
| `lib/ai/client.ts` | same-origin AI status/login/model/ask client |
| `lib/ai/context.ts` | consent-aware HAR/evidence case builder |
| `components/AiAssistant.tsx` | local login, model picker, consent, preview and answer UI |
| `server/app.mjs` | optional same-origin AI companion HTTP routes |
| `server/auth.mjs` | local AI account hashing, signed sessions, CSRF and rate limits |
| `server/opencode.mjs` | Console model discovery, protocol selection and inference |
| `server/prompt.mjs` | fixed system prompt and untrusted-evidence compaction |

## Trust boundaries

1. **File content is hostile.** Headers, URLs, MIME types, bodies and page titles
   are untrusted strings. React escapes text; HTML is never interpreted.
2. **The HAR may contain live credentials.** Content is masked in aggregate
   views by default; reveal is local and explicit.
3. **Third-party runtime code is limited and lazy.** React/React DOM are the
   application runtime. Schema inspection adds `protobufjs`, `graphql` and
   `yaml`, loaded only when the user opens a schema and bundled locally. Icons
   and charts are hand-written SVG/CSS.
4. **The network is not part of the core app.** The production CSP allows only
   same-origin `connect-src 'self'`. A user-clicked external request URL is a
   top-level navigation, not an application data flow. An optional same-origin
   AI companion is the only runtime API; it is disabled unless configured and
   requires explicit login and consent.
5. **The server is a file server plus an optional narrow API.** Nginx serves the
   static app and proxies only `/api/` to the AI companion. The companion is
   internal-only, has no direct published port, and holds the local AI account and
   OpenCode key. The root filesystem is read-only.
6. **Local persistence is optional and scope-limited.** IndexedDB stores
   workspace notes/tags/annotations/saved views, optional console/OneGate
   evidence and aggregate snapshot metrics. It never stores HAR bodies, headers,
   cookies or query values from the capture itself. Imported evidence is a
   separate explicit source and may contain those values; it is masked in the UI
   until reveal and should be encrypted at rest. Encrypted workspaces use
   PBKDF2-SHA-256 (150k iterations) + AES-256-GCM; the passphrase is held in
   memory only and is lost on reload/lock.
7. **Imported evidence is hostile text.** Console and gateway logs are rendered
   as text only, never executed or injected as HTML. They are correlated with
   confidence labels rather than treated as ground truth because page
   JavaScript and clients can forge log content.
8. **AI is optional and server-side.** The static app contains no provider key
   or outbound provider call. A same-origin companion holds the local AI account,
   session and OpenCode key; the browser calls only `/api/*` after explicit
   consent. The default AI state is disabled.

## Local persistence

`captureKey()` derives a short stable key from file name, size, entry count and
first/last entry metadata. It is a convenience identifier, not a security
boundary. Workspace payloads are validated again after decryption because
IndexedDB content is untrusted. Aggregate snapshots contain the capture's
summary/score metrics only and are pruned after 90 days. “Clear all local data”
and workspace deletion remove these records; browser site-data clearing also
removes them.

Imported console/OneGate evidence is capped per bundle and stored only when the
user chooses to save it. Plaintext persistence requires an explicit confirmation;
encrypted workspaces are recommended. The parser keeps raw blocks bounded but raw
logs can still contain credentials, so the Evidence view masks raw output until
“Reveal secrets” is enabled.

## Evidence correlation

Correlation is deliberately conservative:

- exact host + path + URL matches score highest;
- method and close timestamps raise confidence;
- with no console timestamps, URL/text matches are used and labelled
  approximate;
- OneGate timestamps are normalized to UTC using the HTTP `Date` header when
  available, otherwise the browser timezone is stated;
- OneGate debug lines are grouped into request blocks, and debug-only lines stay
  in the raw block rather than being displayed as events.

These are browser/gateway observations, not proof of server-side root cause. The
UI keeps the distinction between observed evidence, hypothesis and next step.

## Normalization decisions

- Negative or non-finite HAR numbers become `null`/`0` with warnings rather than
  crashing analysis.
- `transferBytes` prefers `_transferSize`, then response body + header size.
  It is labelled estimated when no `_transferSize` exists.
- `content.size` is treated as decoded size; `response.bodySize` as wire size.
- TLS is a subset of HAR connect time. Waterfall/phase UI subtracts TLS from the
  connect segment to avoid double counting, while the raw table shows both.
- Resource type prefers `_resourceType`, then MIME, then path extension.
- First/third party compares registrable domains. The compact suffix list is a
  deliberate tradeoff; see `lib/domain.ts`.
- Redirect entry `document` responses are not counted as top-level HTML pages
  for header coverage; only 2xx document responses are audited.
- Mixed content excludes top-level document navigations; plaintext HTTP findings
  cover those.
- Streaming mode captures `log.entries` incrementally and parses page metadata
  found before that array. Files with page records after `entries`, or vendor
  extensions containing another `"entries"` array, may lose page-level metadata.
- ZIP import supports store/deflate entries, rejects ZIP64/encrypted archives,
  and streams the extracted HAR without writing it to disk.

## Parsing limits

- File: default 2 GiB, configurable with `VITE_HAR_MAX_FILE_MB` (large files use the streaming entry parser).
- ZIP archive: default 1 GiB compressed, configurable with `VITE_HAR_MAX_ARCHIVE_MB`; selected `.har`/`.json` entry is streamed after extraction.
- Entries: default 500,000, configurable with `VITE_HAR_MAX_ENTRIES`.
- Secret scan: 1 MB per body.
- Preview: 2 MB per body in the drawer.
- Waterfall: 400 DOM rows; use filters for larger captures.
- Request table: 100 rows per page.

These are browser-memory and DOM-responsiveness guardrails, not arbitrary
product limits. They are documented in the UI.

## Analysis pipeline

`analyzeHar(document)` is pure with respect to the document. It computes a
`HarDocument`-derived `Analysis` object once per capture; React memoizes it.
Thresholds are centralized in `lib/analysis/config.ts`.

The rule engine emits two kinds of results:

- **Findings** with severity, category, explanation, impact, recommendation,
  tags and evidence (entry ids + sanitized sample URLs).
- **Passed checks** for transparency, so a clean result shows what was actually
  evaluated.

Scores are a weighted category average with capped penalties. They are a triage
aid, not a compliance score.

## Build and deployment

- Vite 7 + TypeScript 5.9 + React 19.
- Node 24 LTS in CI and the Docker build (`.nvmrc`).
- `npm run build` typechecks then emits `dist/` (no source maps).
- Docker multi-stage: Node build → `nginxinc/nginx-unprivileged` runtime, both
  pinned by digest. The static image has no auth or AI credentials. The optional
  `server/Dockerfile` builds a separate non-root AI companion image.
- GitHub Actions: CI, HAR/ZIP/property fuzz tests, Playwright Chromium/Firefox/
  WebKit + axe accessibility checks, production-CSP worker/schema smoke test,
  synthetic benchmark, read-only container smoke test, CodeQL, and multi-arch
  GHCR publishing of both images with provenance/SBOM, critical Trivy scans and
  keyless cosign signatures.
- Authentication, passkeys and OpenCode/AI require an external proxy/IdP and a
  same-origin BFF; see [DEPLOYMENT.md](DEPLOYMENT.md) and [AI_ASSIST.md](AI_ASSIST.md).

## Extending

To add a diagnostic:

1. Add the rule in `lib/analysis/rules.ts` using the existing helper pattern.
2. Include accurate affected entries and actionable “what to try” text.
3. Add a fixture test in `lib/analysis/analyze.test.ts`.
4. Update `docs/DIAGNOSTICS.md` and the rule threshold table if needed.

Do not add a runtime network dependency without revisiting the CSP, security
model and privacy documentation first.

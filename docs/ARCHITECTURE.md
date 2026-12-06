# Architecture

HAR Workbench is a static React single-page application with no backend. The
build is an immutable artifact; the container is only a hardened file server.

## Runtime flow

```text
File input / drag-drop
        │
        ▼
[ Web Worker: lib/har/parse.ts + lib/zip.ts ]
  detect/extract a .har/.json entry from a ZIP (store/deflate)
  small files: read text, strip BOM, JSON.parse
  large files: stream JSON, capture log.entries incrementally
  validate log.entries (500k cap, 2 GiB stream limit)
  normalize headers/cookies/bodies/timings/sizes
  infer resource types, pages, eTLD+1 party
  emit HarDocument
        │ structured clone
        ▼
[ Main thread: lib/analysis/analyze.ts ]
  summary + percentiles + size histogram
  phase statistics + duration/TTFB histograms
  status/method/type/MIME/protocol distributions
  cache + compression summaries
  domains/pages/40-bucket timeline
  secret/PII/JWT scan (lib/security/secrets.ts)
  header/cookie/transport audit (lib/security/audit.ts)
  findings + scores (lib/analysis/rules.ts)
        │
        ├── React views (overview, requests, waterfall, diagnostics,
        │              security, statistics, request drawer)
        └── sanitized exports / redacted HAR (lib/export.ts,
                                               lib/security/redact.ts)
```

There is no routing dependency. Tabs are local state; a request drawer is a
portal with focus management.

## Key modules

| Module | Responsibility |
| --- | --- |
| `lib/har/types.ts` | permissive raw HAR types, normalized model, safety limits |
| `lib/har/parse.ts` | text/streaming validation, normalization, party classification, warnings |
| `lib/zip.ts` | local ZIP central-directory reader and deflate extraction |
| `lib/analysis/stats.ts` | summaries, percentiles, phase/size/timeline statistics |
| `lib/analysis/rules.ts` | aggregate findings, passed checks and score calculation |
| `lib/compare.ts` | baseline/current request matching, metric and finding deltas |
| `lib/critical.ts` | initiator tree, chains, render blockers, third-party and connection analysis |
| `lib/simulators.ts` | CORS, CSP, cookie-jar and cache simulations |
| `lib/protocols.ts` | GraphQL/gRPC/SSE/WebSocket detection and binary preview |
| `lib/security/audit.ts` | CSP/HSTS parsing, header coverage, cookie/transport/CORS audit |
| `lib/security/secrets.ts` | bounded secret/PII scanning and masking |
| `lib/security/jwt.ts` | claim decoding without signature verification |
| `lib/security/redact.ts` | HAR reconstruction with configurable redaction |
| `lib/security/redactionAudit.ts` | profile policies, field-level audit, manifest metadata |
| `lib/export.ts` | sanitized Markdown/JSON/CSV reports and downloads |
| `workers/har.worker.ts` | off-main-thread parse with structured progress/errors |
| `hooks/useHarWorkspace.ts` | worker lifecycle, cancellation, fallback parsing |

## Trust boundaries

1. **File content is hostile.** Headers, URLs, MIME types, bodies and page titles
   are untrusted strings. React escapes text; HTML is never interpreted.
2. **The HAR may contain live credentials.** Content is masked in aggregate
   views by default; reveal is local and explicit.
3. **Third-party libraries are minimal.** Only React/React DOM ship at runtime.
   Icons and charts are hand-written SVG/CSS.
4. **The network is not part of the app.** Production CSP blocks all connections
   (`connect-src 'none'`). A user-clicked external request URL is a top-level
   navigation, not an application data flow.
5. **The server is a file server.** Nginx cannot upload, execute, proxy or write
   application data; the root filesystem is read-only.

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

- File: 2 GiB (large files use the streaming entry parser).
- ZIP archive: 1 GiB compressed; selected `.har`/`.json` entry is streamed after extraction.
- Entries: 500,000.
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
- Docker multi-stage: Node build → `nginxinc/nginx-unprivileged` runtime.
- GitHub Actions: CI + read-only container smoke test, CodeQL, and multi-arch
  GHCR publishing with provenance/SBOM.

## Extending

To add a diagnostic:

1. Add the rule in `lib/analysis/rules.ts` using the existing helper pattern.
2. Include accurate affected entries and actionable “what to try” text.
3. Add a fixture test in `lib/analysis/analyze.test.ts`.
4. Update `docs/DIAGNOSTICS.md` and the rule threshold table if needed.

Do not add a runtime network dependency without revisiting the CSP, security
model and privacy documentation first.

# Diagnostics: rules, thresholds and triage

The diagnostics engine turns a normalized HAR into evidence-backed findings. It
is deliberately heuristic: browser observations explain symptoms and point to
the next investigation; they rarely prove a server-side root cause on their own.

## How to read a finding

Every finding has:

- **Severity** — `critical`, `warning` or `info`.
- **Category** — reliability, performance, security, privacy, caching or content.
- **Summary** — what the capture shows.
- **Impact** — why it can matter.
- **Recommendation** — concrete next steps.
- **Evidence** — affected request count, entry links and sanitized sample URLs.

The UI also lists **passed checks** so a clean score shows its coverage.

## Scoring

Penalties per finding:

| Severity | Penalty |
| --- | ---: |
| critical | 18 |
| warning | 6 |
| info | 1 |

Category score = `max(0, 100 − min(100, sum of penalties))`. Findings in the
`content` category are scored under performance. Overall score is a weighted
average:

| Category | Weight |
| --- | ---: |
| Performance | 30% |
| Security | 30% |
| Reliability | 20% |
| Caching | 10% |
| Privacy | 10% |

This is a triage aid, not a compliance certificate. A single critical data leak
should dominate a pile of performance notes regardless of the arithmetic.

## Thresholds

Configured in `src/lib/analysis/config.ts` and shown in the Diagnostics view.

| Threshold | Default |
| --- | ---: |
| Slow request | 2,000 ms |
| Slow TTFB | 800 ms |
| Slow download | 1,000 ms and ≥100 KB |
| Slow DNS | 200 ms |
| Slow connect (incl. TLS) | 300 ms |
| Blocked/queued | 500 ms |
| Large response | 1,000,000 bytes |
| Page-weight budget | 5,000,000 bytes |
| Many requests | 150 |
| Third-party share | 30% |
| High HTTP/1.1 count | 10 |
| Minimum compressible text | 50,000 bytes |

Replace these with product-specific budgets after collecting baselines.

## Rule catalog

### Reliability

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `reliability.network-errors` | critical | status 0 / HAR error markers (DNS, TLS, reset, timeout, offline) |
| `reliability.server-errors` | critical | 5xx responses |
| `reliability.client-errors` | warning | 4xx other than 401/403/429 |
| `reliability.auth-errors` | warning | 401/403 authentication or authorization failures |
| `reliability.rate-limited` | warning | 429 rate limiting |
| `reliability.redirect-loop` | critical | redirect chains that revisit a URL |
| `reliability.long-redirect-chain` | warning | redirect chains with 5+ captured hops |
| `reliability.expired-jwt` | warning | JWT samples whose `exp` is in the past |

### Performance

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `performance.slow-requests` | warning / critical | end-to-end duration over threshold (critical at 10 s) |
| `performance.slow-ttfb` | warning | HAR `wait` phase over threshold |
| `performance.slow-download` | warning | slow `receive` on bodies ≥100 KB |
| `performance.slow-dns` | warning | DNS phase over threshold |
| `performance.slow-connect` | info | connect phase over threshold (includes TLS) |
| `performance.request-blocking` | info | blocked/queued time over threshold |
| `performance.heavy-page` | warning | total transfer over page budget |
| `performance.large-responses` | info / warning | individual response over 1 MB (warning at 10 MB) |
| `performance.uncompressed-text` | warning | large text response without Content-Encoding |
| `performance.duplicate-requests` | warning | same method+URL captured 3+ times |
| `performance.many-requests` | info | over 150 requests |
| `performance.http1` | info | more than 10 HTTP/1.1 requests |
| `performance.large-cookie-header` | warning | Cookie request header over 4 KiB |

### Caching

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `caching.static-no-cache-control` | warning | static asset without Cache-Control/Expires |
| `caching.static-no-store` | warning | static asset marked no-store/no-cache |
| `caching.repeated-static` | info | repeated uncached static downloads |
| `caching.sensitive-cacheable` | warning | cookie-setting response with a cacheable policy |

### Security

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `security.plaintext-http` | critical / warning | HTTP requests (critical when active content or cookies) |
| `security.mixed-content` | critical | active mixed content from an HTTPS page |
| `security.passive-mixed-content` | info | images/other passive HTTP resources from HTTPS |
| `security.sensitive-over-http` | critical | auth/cookie/secret material over HTTP |
| `security.secrets` | critical / warning | credential/token/key detections |
| `security.insecure-cookies` | critical / warning | missing Secure/HttpOnly/SameSite (sensitive cookies escalate) |
| `security.csp` | warning | CSP missing or weak (unsafe-inline/eval, wildcard, no script policy) |
| `security.hsts` | warning | missing HSTS or max-age under six months on HTTPS docs |
| `security.xcto` | info | X-Content-Type-Options missing |
| `security.xcto-value` | warning | header present but not `nosniff` |
| `security.frame-protection` | warning | neither XFO nor CSP frame-ancestors |
| `security.referrer-policy` | info | Referrer-Policy missing |
| `security.permissions-policy` | info | Permissions-Policy missing |
| `security.server-disclosure` | info | Server / X-Powered-By banners |
| `security.cors-wildcard` | critical / warning | ACAO `*`; critical with credentials |
| `security.basic-auth` | warning | HTTP Basic authentication captured |
| `security.secret-scan-truncated` | info | one or more bodies exceeded the scan window |

### Privacy

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `privacy.pii` | critical / warning | emails, issuer-prefixed Luhn-valid cards, SSN-shaped values |
| `privacy.third-party-cookies` | info | cookies sent to a different registrable domain |
| `privacy.third-party-share` | info / warning | >30% / >50% third-party requests |

### Content / capture quality

| Rule ID | Severity | What it detects |
| --- | --- | --- |
| `content.missing-content-type` | info | body without Content-Type |
| `content.missing-bodies` | info | text response body not captured |
| `security.secret-scan-truncated` | info | partial body scan coverage |

## A practical triage sequence

1. **Start with security criticals.** Rotate any exposed credential before
   debugging. Redact the capture before it travels.
2. **Separate transport failures from HTTP failures.** status 0 / HAR error means
   DNS, TLS, proxy, connection or timeout. 5xx means the server answered and
   failed; collect the request ID and correlate logs.
3. **For auth problems, inspect state transitions.** Check JWT `exp`, cookie
   flags/domain/path, CORS credentials, redirects and whether the failing request
   actually sends the credential.
4. **Read the timing phases in order.** DNS/connect/TLS → TTFB → download. Server
   traces match the `wait` phase; payload work shows up in `receive`.
5. **Check caching and compression next.** They are cheap, high-leverage fixes.
6. **Then attack payload and request count.** Sort by transfer size, inspect
   duplicates/polling and verify static cache headers.
7. **Use the failing request as the unit of truth.** Everything is linked from a
   finding into the request drawer so the header/body/cookie state is visible.
8. **Add console and gateway evidence when HTTP looks healthy.** Import the
   browser console and OneGate debug log in the **Evidence** view. Deterministic
   insight cards separate observed evidence from hypotheses and point to the next
   check; see [EVIDENCE.md](EVIDENCE.md).

### Quick interpretations

- **High TTFB, low receive**: server, database, cache miss, cold start, upstream
  latency.
- **Low TTFB, high receive**: large or slow body; compression/CDN/bandwidth.
- **High blocked**: browser connection limits, priority, main-thread contention.
- **High DNS**: resolver/network, too many origins, cold cache.
- **High connect/TLS**: geographic distance, cold connection, intercepting proxy,
  OCSP/certificate chain issues.
- **CORS errors are not visible as status 0 in every browser.** Inspect preflight
  requests and `Access-Control-*` headers.
- **A 304 is a cache revalidation, not a failure.** It still needs a round trip.
- **`no-store` on hashed assets** usually points at a middleware default applied
  too broadly.

## Limitations

- Browser observations only; server internals are not included.
- TLS certificate validity, HSTS enforcement and actual CSP execution are not
  replayed.
- Cookie attributes can be absent in some captures; only known attributes are
  audited.
- Secret/PII detection is pattern-based, bounded and can be wrong in both
  directions.
- Third-party classification uses a compact registrable-domain heuristic.
- Thresholds are general-purpose; tune to the product.

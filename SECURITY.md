# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security vulnerability.

Use GitHub's private vulnerability reporting on this repository:
<https://github.com/RogerBergling/har-workbench/security/advisories/new>.

Include the affected version/commit, a minimal reproduction, impact and any
suggested fix. Do not attach a real HAR file. If you must demonstrate a parsing
or rendering issue, use a synthetic capture with fake secrets.

There is no bounty program. Good-faith reports are acknowledged and credited
unless you prefer otherwise.

## Supported versions

| Version | Supported |
| --- | --- |
| `1.x` / `latest` image | Yes |
| `main` | Yes |
| `0.x` | Upgrade recommended; no security backports |

## Security model

### Data path

1. The user selects a file. The browser reads it locally.
2. A module Web Worker parses and normalizes the JSON. It posts a normalized
   document back to the page.
3. Statistics, secret scanning, findings and exports run in the tab.
4. By default no application code calls an external service. The production CSP
   sets `connect-src 'self'`, so only the optional same-origin AI companion can
   be reached. That companion holds the OpenCode key; the browser never does.
   The AI panel is disabled unless configured and requires explicit local-account
   login plus per-question consent.
5. Local persistence is limited to the theme preference and, when the user saves
   a workspace, notes/tags/annotations/saved views, optional encrypted evidence
   logs and aggregate snapshots in IndexedDB. Captures are not uploaded or shared
   unless the user explicitly exports them or opts into an AI request.

### AI companion

- The AI function is disabled by default and served by a separate internal
  companion with no published port.
- The browser gets a local AI session cookie only; it never receives the
  OpenCode key or the local password hash.
- The companion uses a scrypt password hash, signed session cookie, CSRF token,
  login/request rate limits and size/timeout limits.
- Evidence is sent only after session opt-in and per-question consent. Raw logs
  require an additional per-question checkbox and `AI_ALLOW_RAW=true` server
  policy.
- AI answers are text and never injected as HTML. They are hypotheses, not
  verified root causes.

### Rendering untrusted HAR content

- All HAR-derived strings are rendered as React text nodes or inside `<pre>`
  text. The app does not use `dangerouslySetInnerHTML`, `innerHTML`, `eval` or
  `new Function`.
- HTML/JS/JSON response bodies are never executed or injected into the page.
- Request URLs become external links only when the URL parses as `http:` or
  `https:`, and only when the user clicks. No link is opened automatically.
- Object URLs used for downloads are revoked after use.
- URLs and headers in reports are sanitized; query values are removed.

### Revealing secrets in the UI

Aggregate views are masked by default. The global **Reveal secrets** control
unmasks JWTs, cookies, authorization headers, query values, PII, body previews
and the sensitive-detection lists for the current tab only. The state is held in
React memory, resets on reload, is not written to storage, and does not alter
redaction settings for HAR/report exports. The UI shows a persistent warning
while unmasked. Do not screen-share or capture the unmasked state.

### Input limits

- 2 GiB maximum streamed HAR, 1 GiB maximum ZIP archive.
- 500,000 maximum HAR entries.
- Per-body secret scan window: 1 MB.
- ZIP extraction supports store/deflate only, rejects encrypted and ZIP64
  archives, and keeps all work inside the tab.
- Body previews are capped in the UI; binary content is not rendered.
- Invalid entries are skipped with visible parse warnings.

### Redaction

Redaction is deliberately conservative by default: auth headers, cookie
headers/arrays, all query values, known body secrets, PII patterns and server IPs
are removed. Users can additionally remove bodies entirely, which is the only
way to avoid depending on pattern coverage.

Redaction cannot prove safety. Unknown secret formats, data in paths or
hostnames, and data outside the scanned window can survive. Review the output
before sharing.

### Container hardening

- Non-root UID/GID `101:101`.
- Read-only root filesystem with a small `/tmp` tmpfs.
- All Linux capabilities dropped.
- `no-new-privileges` enabled.
- Loopback-only port binding by default.
- No server-side runtime secrets or database.
- Strict CSP, COOP, COEP, CORP, HSTS, `nosniff`, frame denial, referrer and
  permissions policies.
- Static-only method allowlist (`GET`/`HEAD`); all other methods return 405.
- Nginx `server_tokens off`.

TLS must be terminated by a reverse proxy in front of the container. HSTS is
only effective when the browser sees the response over HTTPS.

### Supply chain

- Runtime dependencies are limited to React and React DOM.
- `package-lock.json` is committed and CI uses `npm ci`.
- CI audits production dependencies, then runs typecheck, ESLint, Vitest, CodeQL
  and a read-only container smoke test.
- GitHub Actions are pinned to commit SHAs.
- The publish workflow uses multi-arch BuildKit with provenance and SBOM
  attestations.
- Dependabot monitors npm, GitHub Actions and Docker base images.

## Out of scope

- A HAR file containing real credentials. That is expected input; the product
  provides redaction, but the user must handle and dispose of the original file
  safely.
- False positives/negatives from pattern-based secret or PII detection.
- Self-XSS requiring the user to paste attacker content into DevTools.
- Attacks requiring control of the user's machine, browser profile or clipboard.
- Vulnerabilities in third-party browser extensions that produced the HAR.
- Missing security headers in the *captured* application. HAR Workbench reports
  those; it does not fix the captured app.
- Availability of a self-hosted instance under a denial-of-service attack; put
  it behind an authenticated proxy if exposed.

## Operator recommendations

- Keep the published port on loopback or a private network.
- Put TLS and authentication in front of any shared deployment.
- Pin the image by digest for production.
- Review GHCR package visibility before using anonymous pulls.
- Rebuild and redeploy after Dependabot/security updates.
- Treat downloaded HAR/report files as sensitive data with a retention policy.

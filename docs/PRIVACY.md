# Privacy

HAR Workbench is designed so that capture data has no path off the device through
the application.

## What is processed

- The selected HAR or ZIP file is read into browser memory.
- A ZIP is unpacked in the tab; large HAR files are streamed entry-by-entry.
- Parsing, normalization and analysis run in a Web Worker.
- Secret/PII detection, redaction and report generation run in the tab; exports
  are built in a separate export Worker.
- The capture file itself is not persisted, uploaded, indexed, synced or logged
  by the app.

## What is stored

- `localStorage["har-workbench.theme"]` — `dark` or `light`.
- IndexedDB `har-workbench` — optional workspace records scoped to a capture:
  investigation name, tags, notes, per-request annotations and saved request
  filter views. Workspace records can be AES-GCM encrypted with a passphrase;
  the passphrase is never stored.
- IndexedDB also stores aggregate regression snapshots: request count, transfer
  and content bytes, p95 duration/TTFB, error/cache/third-party rates and score
  counts. Snapshots are pruned after 90 days.
- Workspace records and snapshots never contain HAR bodies, headers, cookies or
  query values. Notes can still contain sensitive text; delete the workspace or
  clear site data to remove them.
- No cookies are set by the app.
- No service worker or cache storage is installed by the app.
- The loaded capture disappears on reload or “Close capture”. Workspace data
  remains until deleted.

## Network activity

- The production CSP sets `connect-src 'none'`; the app has no `fetch`,
  `XMLHttpRequest`, WebSocket or telemetry code.
- There are no third-party scripts, fonts, analytics, pixels or CDN assets.
- If a user explicitly clicks an external request URL in the drawer, the browser
  opens that URL in a new tab. That navigation is user-initiated and leaves the
  app; the destination may log the request.
- Development mode uses Vite's local HMR WebSocket. Production does not.

## Revealing secrets in the UI

Values are masked by default. The global **Reveal secrets** control unmasks raw
JWTs, cookies, headers, query values, PII and body previews in the current tab.
It is an explicit, in-memory action: it resets on reload, is not stored, and does
not change the redacted HAR/report exporters. Do not screen-share or screenshot
the unmasked state.

## Exports

- **Reports** (JSON/Markdown/CSV) intentionally omit headers, bodies and query
  values; hostnames and paths remain.
- **Redacted HAR** removes auth headers, cookies, query values, known body
  secrets, PII patterns and server IPs by default. Users can remove bodies
  entirely, pseudonymize hostnames and strip IPs.
- The redaction **audit manifest** records policy options, counts, field names
  and a SHA-256 of the redacted output. It intentionally does not copy raw secret
  values.
- Redaction is best-effort. There is no guarantee that an unknown secret format
  is removed. Treat every export as sensitive, review it and apply a retention
  policy.

## Clipboard

Copy buttons write explicitly requested content to the local clipboard. The app
does not read the clipboard.

## Browser permissions

The app requests no camera, microphone, geolocation, notification or persistent
storage permissions. The container sends a restrictive `Permissions-Policy`.

## Children / analytics / advertising

None. There is no account, tracking or advertising integration.

## Hosting operator responsibilities

If you self-host or share an instance:

- keep the origin on loopback/private networking unless a TLS proxy and
  authentication are in place;
- do not add reverse-proxy request-body logging for HAR uploads (the app has no
  uploads);
- decide a retention policy for exported HAR files and reports;
- ensure operators understand that redaction is pattern-based.

This document describes data handling, not legal compliance. Consult your privacy
or legal team for GDPR/CCPA/HIPAA obligations in your environment.

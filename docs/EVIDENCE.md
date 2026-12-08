# Evidence import: HAR, console and OneGate logs

The Evidence view combines three sources:

| Source | What it adds |
| --- | --- |
| HAR | requests, responses, headers, cookies, bodies, timings, cache metadata |
| Browser console `.log` | CSP/CORS/mixed-content messages, module MIME failures, cookie rejection, uncaught JavaScript, network errors |
| OneGate debug `.log` | vhost selection, upstream/autostart decisions, session bootstrap, redirects, gateway responses |

## Capturing

### HAR

1. Open DevTools before the first navigation.
2. Network → enable **Preserve log**.
3. Reproduce login → first app → target URL switch → final page.
4. Export the HAR.
5. Repeat in incognito/direct-target mode if the issue is cache or session related.

### Console

- Console → enable **Preserve log**; enable **Show timestamps** if available.
- Clear filters before saving.
- Save the console to a `.log` file.
- Timestamps are optional. Without them, correlation is labelled approximate and
  uses URLs, order and manual inspection.

### OneGate

- Export the debug log for the same interval as the HAR.
- Include the request block for the successful first app and the failing target
  request.
- Keep the original line format and timestamps. Redact secret values, not syntax.

## What the parser does

### Console

- Detects ISO and time-only prefixes when present.
- Recognizes common level prefixes and error-shaped lines.
- Keeps stack lines attached to the preceding console entry.
- Extracts source URL/line/column when present.
- Retains raw text for every entry.

Console exports are not standardized; parsing is best-effort. If a line cannot
be classified, it is still retained.

### OneGate

The OneGate log is block-structured, not line-oriented:

```text
timestamp logger thread (session) message
```

A block begins at a `Request line:` message. Subsequent `Request:` header lines
and un-prefixed HTTP response lines belong to that block. The parser extracts:

- method, URI, host;
- request/response headers and cookies;
- session reference and request ID;
- vhost ID from cookie or host resolution;
- autostart resource/URI/formfill/topnav;
- response status, `Location`, `Set-Cookie`;
- a bounded raw block.

Debug-only lines such as “Waiting for next request”, `RequestList.get`,
connection handlers and session timers stay in the raw block but are not shown as
timeline events. This is the main noise reduction.

## Timestamps and correlation

- OneGate timestamps are naive local times. When the block contains an HTTP
  `Date` header, the parser infers the offset and normalizes to UTC. Otherwise it
  states that the browser timezone was assumed.
- Console timestamps without a zone use the browser timezone.
- Correlation prefers exact host + path + URL, then method and close timestamps.
- Confidence is shown as `exact`, `likely` or `approximate`.
- Missing timestamps do not produce fake precision; use the raw order and manual
  request selection.

## Limits

- Console entries: 20,000 per bundle.
- OneGate request blocks: 10,000 per bundle.
- Message length, raw length and total evidence size are capped.
- Imported evidence can be large; the workspace rejects bundles above the
  configured size limit.
- The UI shows at most 500 timeline rows per filter; narrow the search.

## Privacy and persistence

Console and OneGate logs are not equivalent to aggregate HAR metadata. They can
contain live cookies, bearer tokens, internal hostnames and personal data.

- Evidence is masked until **Reveal secrets** is enabled.
- Encrypted workspace persistence is recommended.
- Plaintext persistence requires an explicit confirmation.
- Clear evidence when the investigation ends.
- If AI assistance is enabled later, it must be opt-in per session and per
  question. Sending raw console/OneGate logs requires a separate checkbox every
  time; the default is a redacted summary. Never upload raw evidence to a ticket
  or external service without a reviewed policy and consent step.

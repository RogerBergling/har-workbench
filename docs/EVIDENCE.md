# Evidence import: HAR, console, OneGate and Chrome net-export

The Evidence view combines four sources:

| Source | What it adds |
| --- | --- |
| HAR | requests, responses, headers, cookies, bodies, timings, cache metadata |
| Browser console `.log` | CSP/CORS/mixed-content messages, module MIME failures, cookie rejection, uncaught JavaScript, network errors |
| OneGate debug `.log` | vhost selection, upstream/autostart decisions, session bootstrap, redirects, gateway responses |
| Chrome net-export JSON | DNS, connection, TLS, HTTP/2, QUIC, proxy and request events from `chrome://net-export` |

You can start with a HAR or with logs only. A HAR can be added later without
losing imported logs. The Combined timeline shows HAR requests and all imported
log sources.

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

### Chrome net-export

- Open `chrome://net-export/`, choose **Everything**, start logging, reproduce
  the issue, then stop and save the JSON file.
- The file is a netlog, not a HAR. Use the **Chrome net-export** import, not
  **Open HAR**.
- The parser decodes event types, phases, source IDs, timestamps and the most
  useful DNS/connection/TLS/HTTP/QUIC fields.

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
timeline events. This is the main noise reduction. They remain searchable in
**Raw log search** for the current session.

### Chrome net-export

- Accepts object-form and array-form netlog events.
- Maps numeric event types and phases through `constants`.
- Adds `timeTickOffset` to event time and shows ISO timestamps.
- Summarizes URL, host, address, error and status fields.
- Keeps a bounded raw JSON event for search and inspection.
- Does not reconstruct packets or request/response bodies.

## HAR ↔ OneGate correlation

Each matched pair shows the HAR request and the gateway log block together:

- HAR: request number, method, URL/host/path, status, timing and size.
- OneGate: request ID, method, host/URI, response status, vhost, session,
  redirect, autostart and messages.
- Pair confidence and reason, plus an expandable raw OneGate block.
- **Open HAR request** opens the full request drawer.

## Combined timeline and raw search

- The Combined timeline includes HAR requests, console, OneGate and net-export
  events, with multi-select source chips, method and error filters.
- A visible `#` line index is the first column. Use **Lines From/To** to show a
  range such as 100–189; **Clear lines** removes it. Search matches `#100`.
- Timeline search includes full URLs and methods, so `GET https://host/...`
  matches even when the visible title only shows `GET host/path`.
- Multi-term raw search matches across an 8-line window; scheme prefixes are
  ignored, so method and host can be on separate lines.
- Raw log search has its own line-range fields.
- Click a source badge on a row to isolate that source; click another source chip
  or badge to add it. For example, HAR + OneGate only. **All** restores every
  source.
- Use **Rows per page** to choose 10–5,000 rows (including 20, 30 and 50). The
  choice is remembered in local storage.
- **First/Previous/Next/Last** and numbered page buttons are shown above the
  timeline table so they are visible without scrolling.
- **From** and **To** restrict the timeline to a time range. **Clear time**
  removes it; rows without timestamps are hidden while a range is active.
- **Zone** selects **UTC** (default) or browser local time. UTC matches ISO
  timestamps ending in `Z`.
- Raw log search searches every imported line for the current session, including
  OneGate lines outside request blocks and net-export metadata. It pages through
  up to 20,000 matches.
- Selecting a HAR row opens the request drawer.
- Saved workspace evidence keeps parsed events only; raw search is session-only.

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
- OneGate request blocks: 10,000 per bundle by default. Set
  `VITE_EVIDENCE_MAX_ONEGATE_ENTRIES` and rebuild the static image to change it.
- Chrome net-export events: 20,000 per bundle.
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

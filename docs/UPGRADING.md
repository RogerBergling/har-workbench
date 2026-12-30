# Upgrading

## To 1.3.1

1. Add or change the build-time limits in `.env`:
   ```dotenv
   VITE_HAR_MAX_FILE_MB=4096
   VITE_HAR_MAX_ARCHIVE_MB=2048
   VITE_HAR_MAX_ENTRIES=1000000
   ```
2. Rebuild the static image so Vite bakes the limits into the bundle:
   ```bash
   docker compose up -d --build har-workbench
   ```
   `docker compose pull` alone cannot change them; they are compile-time values.
3. Browser memory, CPU and device RAM still apply even when the configured limit
   is higher.
4. No AI companion change is required.

## To 1.3.0

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. Open the new **Identity** tab after loading a HAR with SAML or OIDC traffic.
3. Use the protocol filters, flow diagnostics and decoded message cards. Expand
   **Decoded SAML XML** or enable **Reveal secrets** when you need raw values.
4. Signatures, certificates and encrypted assertions are decoded but not
   verified/decrypted in the browser; validate them at your SP/gateway/IdP.
5. No configuration change is required.

## To 1.2.16

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. In Evidence, open **HAR ↔ OneGate correlation** to see each matched HAR
   request beside its gateway log block.
3. Use **Open HAR request** for the full request drawer and expand **OneGate raw
   block** for the matched gateway output.
4. No configuration change is required.

## To 1.2.15

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. Timeline search now matches full URLs, including `GET https://host/...`.
3. Multi-term raw search matches across up to 8 lines, so method and host can be
   on separate lines.
4. No configuration change is required.

## To 1.2.14

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. The Combined timeline now has a visible `#` line index.
3. Use **Lines From/To** to show a range such as 100–189, and **Clear lines**
   to remove it.
4. Raw log search has its own line-range fields.
5. No configuration change is required.

## To 1.2.13

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. The timeline From/To filter now uses **UTC by default**, matching `Z`
   timestamps. Use the **Zone** selector to switch to browser local time.
3. No configuration change is required.

## To 1.2.12

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. The Combined timeline’s numbered pagination is now above the table.
3. No configuration change is required.

## To 1.2.11

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. In the Combined timeline, use the numbered pagination: First, Previous,
   page numbers, Next and Last.
3. Choose 20, 30 or 50 rows per page, or a larger size up to 5,000. The default
   is 50 and the choice is remembered.
4. Use **From** and **To** to restrict the timeline to a time range. **Clear
   time** removes the range. Rows without timestamps are hidden while a range is
   active.
5. No configuration change is required.

## To 1.2.10

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. In the Combined timeline, click a source badge (HAR, Console, OneGate,
   Net-export) to isolate it.
3. Click another source chip or badge to add it. For example, isolate HAR, then
   add OneGate to show only those two.
4. **All** restores every source.
5. No configuration change is required.

## To 1.2.9

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. In Evidence, use **Rows per page** to choose 10–5,000 rows. The setting is
   remembered in the browser.
3. Use **Previous/Next** and the page index to move through the Combined
   timeline and Raw log search.
4. Use the **HTTP method filter** to show GET, POST, PUT, PATCH, DELETE, OPTIONS
   or HEAD requests.
5. No configuration change is required.

## To 1.2.8

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. To use log-only mode, open the landing page and choose **No HAR? Analyze
   console, OneGate or Chrome net-export logs**.
3. Chrome `chrome://net-export` JSON can be imported in Evidence. DevTools
   Network exports are HAR files and continue to use **Open HAR**.
4. Before sending raw logs to AI, review the new sensitive-data warning. It
   covers tokens, cookies, authorization headers, session IDs, emails, cards and
   other redactable values. Passwords remain the literal word `password` when
   other values are redacted.
5. `VITE_EVIDENCE_MAX_ONEGATE_ENTRIES` is a build-time limit. Add it to `.env`
   and rebuild the static image to change it from the default 10000.
6. No configuration change is required.

## To 1.2.7

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. If `.env` contains `AI_TIMEOUT_MS=30000`, raise it to `120000` or remove the
   line to use the new default. The maximum is `300000`.
3. Allow up to 300 seconds for `/api/` in OneGate and any other reverse proxy.
4. AI now receives the full deterministic report. Answers should reference the
   app’s summary, findings and security counts. Secret values are still excluded.
5. No other configuration change is required.

## To 1.2.6

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. AI questions now include the deterministic security report. Ask
   **Review security findings** or “How many security risks do you see?” and the
   answer should start with the app’s counts, then add any additional
   observations separately.
3. Secret values are not included; the report contains counts, kinds, locations,
   header/cookie coverage and request IDs.
4. No configuration change is required.

## To 1.2.5

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. Open **Evidence** after loading a HAR. The **AI assist** card is now present
   without importing a console or OneGate log.
3. Successful AI requests now print one metadata line in the AI container log:
   model, summary/raw mode and duration. Question and evidence content are not
   logged.
4. No configuration change is required.

## To 1.2.4

1. Pull/recreate both images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. AI requests now include the `x-opencode-session` header required by OpenCode
   Go. Without 1.2.4, OpenCode returns HTTP 400 `MissingSessionID`.
3. AI assist works with a HAR alone. Console and OneGate logs are optional.
4. No configuration change is required.

## To 1.2.3

1. If you configured the AI account before 1.2.3, open `.env` and put single
   quotes around the password hash:
   ```dotenv
   AI_LOCAL_PASSWORD_HASH='scrypt$...'
   ```
   Without the quotes, Compose can interpret parts of the hash as variables and
   local AI login fails. The hash itself does not change.
2. Recreate the AI container:
   ```bash
   docker compose up -d --force-recreate har-workbench-ai
   ```
   For a local source build, add `--build`.
3. No other configuration change is required.

## To 1.2.2

1. Pull/recreate the static and AI images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. Before every AI question, review the password warning. It lists the detected
   password fields and replaces every value with the literal word `password`
   only when you choose **Replace passwords and send**. Tokens, session cookies
   and your local workspace are unchanged.
3. No configuration change is required.

## To 1.2.1

1. Pull/recreate the static and AI images:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. To configure the local AI account, run:
   ```bash
   npm run ai:setup
   ```
   It prompts for the username, password and OpenCode key, writes the scrypt
   hash and session secret to `.env`, and does not print them.
3. AI questions can now mention request numbers, e.g. `Why does request 236 go
   to this site?`. The payload includes that request's URL, status, redirect,
   initiator, timing and transfer size; headers/bodies are excluded.
4. Keep the AI companion internal and route same-origin `/api` through OneGate.

## To 1.2.0

1. Pull the new static and AI images and recreate Compose:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
   For a local source build, use `docker compose up -d --build`.
2. The static app now allows same-origin `/api` requests in its CSP. External
   provider origins remain blocked.
3. AI is disabled by default. To enable it:
   - run `npm run ai:setup` and follow the hidden prompts;
   - it writes the local AI password hash, session secret, OpenCode key and
     `AI_ENABLED=true` to `.env`;
   - keep the companion behind OneGate and route `/api` to it.
4. The local AI account is a second gate only for the AI function. OneGate
   remains the application-wide 2FA boundary.
5. Raw evidence is still off by default in the UI. `AI_ALLOW_RAW` is the
   server-side policy gate; the per-question raw checkbox is separate.
6. The AI companion has no published port. Do not expose it directly.

## To 1.1.0

1. Pull the new image and recreate the container:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
2. Hard-refresh the browser to load the new worker and hashed assets.
3. Open the new **Evidence** tab. It can import browser console `.log` and
   OneGate debug `.log` files beside the HAR. Evidence is parsed locally and
   correlated by URL, host, path, method and time.
4. Evidence persistence is optional. Encrypted workspaces are recommended;
   plaintext storage requires explicit confirmation. Delete evidence when the
   investigation ends.
5. AI/OpenCode and Formbase login are **not enabled** in the static 1.1.0 image.
   See [AI_ASSIST.md](AI_ASSIST.md) and [DEPLOYMENT.md](DEPLOYMENT.md) before
   adding a companion API/BFF.

## From 1.0.0

The 1.0.0 image was a static SPA. The 1.1.0 image remains a static SPA; no
server-side migration is required. Existing saved HAR files and browser
workspace data remain compatible.

## From 0.1.0

1. Pull the new image and recreate the container:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
2. Hard-refresh the browser tab so the new hashed assets and workers are loaded.
3. Review the **Workspace** tab. It stores notes, tags, request annotations,
   saved request-filter views and aggregate regression snapshots in IndexedDB.
   It does not store HAR bodies, headers, cookies or query values from the
   capture. Existing captures are not migrated.
4. If you share the app, keep it behind authentication/TLS. The app deliberately
   has no accounts or server-side access control.
5. The 1.x image is multi-arch (`linux/amd64`, `linux/arm64`), scanned for
   critical vulnerabilities, signed with cosign and published with provenance
   and SBOM attestations.
6. Existing saved HAR files remain compatible. HAR 1.2 and common Chrome
   extensions are supported; ZIP archives can be imported directly.

## Limits

- Streamed HAR: 2 GiB.
- ZIP archive: 1 GiB compressed; the extracted HAR entry is capped at 2 GiB.
- Entries: 500,000.
- IndexedDB snapshots are aggregate-only and pruned after 90 days. Workspace
  records persist until you delete them.
- Imported console/OneGate evidence is a separate explicit source and may contain
  cookies, tokens and personal data. Encrypt it or keep it memory-only.

## Licence

1.1.0 is released under the MIT License. See [LICENSE](../LICENSE).

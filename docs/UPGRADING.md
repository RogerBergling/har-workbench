# Upgrading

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

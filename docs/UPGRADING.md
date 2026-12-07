# Upgrading to 1.0.0

HAR Workbench 1.0.0 is still a static, browser-only SPA. There is no backend
migration and no upload path.

## From 0.1.0

1. Pull the new image and recreate the container:
   ```bash
   docker compose pull
   docker compose up -d --force-recreate
   ```
2. Hard-refresh the browser tab so the new hashed assets and workers are loaded.
3. Review the new **Workspace** tab. It stores notes, tags, request annotations,
   saved request-filter views and aggregate regression snapshots in IndexedDB on
   the local browser. It does not store HAR bodies, headers or query values.
   Existing captures are not migrated.
4. If you share the app, keep it behind authentication/TLS. The app deliberately
   has no accounts or server-side access control.
5. The 1.0.0 image is multi-arch (`linux/amd64`, `linux/arm64`), scanned for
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

## Licence

1.0.0 is released under the MIT License. See [LICENSE](../LICENSE).

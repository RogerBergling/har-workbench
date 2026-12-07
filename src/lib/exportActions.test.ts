import { describe, expect, it } from 'vitest'
import { analyzeHar } from './analysis/analyze'
import { buildExportArtifact } from './exportActions'
import { makeRawEntry, makeRawHar, parseHar } from '../test/fixtures'

async function fixture() {
  const document = await parseHar(
    makeRawHar([
      makeRawEntry({
        url: 'https://example.com/orders?access_token=secret-token',
        requestHeaders: [{ name: 'Authorization', value: 'Bearer header-secret' }],
        requestPostData: { mimeType: 'application/json', text: '{"email":"jane@example.com"}' },
        responseText: '{"ok":true}',
      }),
    ]),
  )
  return { document, analysis: analyzeHar(document, undefined, Date.parse('2026-01-01T00:00:00Z')) }
}

describe('export artifacts', () => {
  it('builds redacted HAR, preview, reports and manifest in a worker-safe function', async () => {
    const { document, analysis } = await fixture()
    const redacted = await buildExportArtifact('redacted-har', document, analysis, {})
    expect(redacted.fileName).toContain('-redacted.har')
    expect(redacted.text).not.toContain('header-secret')
    expect(redacted.text).not.toContain('jane@example.com')

    const preview = await buildExportArtifact('preview', document, analysis, {})
    expect(preview.text).not.toContain('secret-token')

    const json = await buildExportArtifact('analysis-json', document, analysis, {})
    expect(json.fileName).toContain('-analysis.json')
    expect(json.text).not.toContain('header-secret')

    const markdown = await buildExportArtifact('markdown', document, analysis, {})
    expect(markdown.mimeType).toBe('text/markdown')
    expect(markdown.text).not.toContain('jane@example.com')

    const csv = await buildExportArtifact('csv', document, analysis, {})
    expect(csv.fileName).toContain('-requests.csv')
    expect(csv.text).not.toContain('secret-token')

    const manifest = await buildExportArtifact('manifest', document, analysis, {})
    expect(manifest.sha256).toMatch(/^[0-9a-f]{64}$/)
    expect(manifest.fileName).toContain('-redaction-manifest.json')
    const parsed = JSON.parse(manifest.text) as Record<string, unknown>
    expect(parsed.policy).toMatchObject({ profile: 'balanced' })
    expect(manifest.text).not.toContain('header-secret')
  })
})

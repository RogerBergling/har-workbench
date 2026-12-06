import { describe, expect, it } from 'vitest'
import { analyzeHar } from './analysis/analyze'
import { buildAnalysisJson, buildMarkdownReport, buildRequestsCsv, redactedHarText } from './export'
import { makeRawEntry, makeRawHar, parseHar } from '../test/fixtures'

async function fixture() {
  const document = await parseHar(
    makeRawHar([
      makeRawEntry({
        url: 'https://example.com/checkout?access_token=query-secret&page=2',
        requestHeaders: [{ name: 'Authorization', value: 'Bearer header-secret' }],
        requestPostData: {
          mimeType: 'application/json',
          text: '{"email":"jane@example.com","password":"hunter2"}',
        },
        responseText: '{"ok":true,"url":"https://user:pass@example.com/private"}',
      }),
    ]),
  )
  const analysis = analyzeHar(document, undefined, Date.parse('2026-01-01T00:00:00Z'))
  return { document, analysis }
}

describe('safe exports', () => {
  it('redacts the HAR according to the default policy', async () => {
    const { document } = await fixture()
    const text = redactedHarText(document, {})
    expect(text).not.toContain('query-secret')
    expect(text).not.toContain('header-secret')
    expect(text).not.toContain('jane@example.com')
    expect(text).not.toContain('hunter2')
    expect(text).not.toContain('user:pass')
    const roundTrip = await parseHar(JSON.parse(text) as Record<string, unknown>)
    expect(roundTrip.entries[0]?.request.cookies).toHaveLength(0)
    expect(roundTrip.entries[0]?.request.headers.some((header) => header.name === 'Authorization')).toBe(false)
  })

  it('keeps headers, bodies and query values out of reports', async () => {
    const { document, analysis } = await fixture()
    const analysisJson = buildAnalysisJson(document, analysis)
    expect(analysisJson).not.toContain('"rawValue"')
    expect(analysisJson).not.toContain('"maskedValue"')
    for (const report of [
      analysisJson,
      buildMarkdownReport(document, analysis),
      buildRequestsCsv(document.entries),
    ]) {
      expect(report).not.toContain('query-secret')
      expect(report).not.toContain('header-secret')
      expect(report).not.toContain('hunter2')
      expect(report).not.toContain('jane@example.com')
      expect(report).not.toContain('Authorization: Bearer')
    }
  })

  it('produces a CSV with a formula-safe header and escaped values', async () => {
    const { document } = await fixture()
    const csv = buildRequestsCsv(document.entries)
    expect(csv.startsWith('\uFEFFindex,started_at,method')).toBe(true)
    expect(csv).toContain('https://example.com/checkout?access_token=%5Bredacted%5D&page=%5Bredacted%5D')
    expect(csv).toContain('example.com')
  })

  it('escapes markdown control characters in captured data', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://example.com/|pipe|<script>',
          responseText: '<script>alert(1)</script>',
        }),
      ]),
    )
    const analysis = analyzeHar(document, undefined, Date.parse('2026-01-01T00:00:00Z'))
    const markdown = buildMarkdownReport(document, analysis)
    expect(markdown).not.toContain('<script>')
    expect(markdown).not.toContain('|pipe|')
  })
})

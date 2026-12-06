import { describe, expect, it } from 'vitest'
import { analyzeHar } from '../lib/analysis/analyze'
import { parseHarFile } from '../lib/har/parse'
import { DEMO_HAR_JSON, DEMO_FILE_NAME } from './demoHar'

describe('synthetic demo capture', () => {
  it('parses, analyzes and exercises the diagnostics engine', async () => {
    const document = await parseHarFile({
      name: DEMO_FILE_NAME,
      size: new TextEncoder().encode(DEMO_HAR_JSON).length,
      text: async () => DEMO_HAR_JSON,
    })
    expect(document.entries.length).toBeGreaterThan(15)
    expect(document.pages).toHaveLength(1)
    expect(document.primaryOrigin).toBe('https://app.harbor.test')
    expect(document.warnings).toHaveLength(0)

    const analysis = analyzeHar(document, undefined, Date.parse('2026-12-06T00:00:00Z'))
    expect(analysis.summary.requestCount).toBe(document.entries.length)
    expect(analysis.findings.length).toBeGreaterThan(10)
    expect(analysis.security.secrets.severityCounts.critical).toBeGreaterThan(0)
    expect(analysis.security.secrets.pii.emails).toBeGreaterThan(0)
    expect(analysis.security.csp.weak).toBeGreaterThan(0)
    expect(analysis.security.transport.mixedContentEntries).toBeGreaterThan(0)
    expect(analysis.timeSeries.some((bucket) => bucket.errors > 0)).toBe(true)
    expect(analysis.domains.some((domain) => domain.thirdParty)).toBe(true)
  })
})

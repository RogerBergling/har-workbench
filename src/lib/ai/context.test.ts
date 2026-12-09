import { describe, expect, it } from 'vitest'
import { makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'
import { analyzeHar } from '../analysis/analyze'
import type { EvidenceBundle } from '../evidence/types'
import type { EvidenceInsight } from '../evidence/insights'
import { buildAiCase, extractRequestNumbers } from './context'

const insight: EvidenceInsight = {
  id: 'console.cookie',
  severity: 'warning',
  title: 'Cookie rejected',
  summary: 'jane@example.com cookie rejected',
  why: 'Domain scope',
  next: 'Inspect cookie',
  sources: ['Browser console'],
  entryIds: [1],
}

function evidence(): EvidenceBundle {
  return {
    version: 1,
    files: [],
    warnings: [],
    console: [
      {
        id: 'console-1',
        source: 'console',
        timestampMs: null,
        timestampLabel: '12:00:00',
        level: 'error',
        message: 'Cookie rejected for jane@example.com',
        sourceUrl: 'https://example.com/app.js',
        sourceLine: 1,
        sourceColumn: 1,
        stack: [],
        raw: 'Cookie: SID=secret-value',
        lineNumber: 1,
      },
    ],
    onegate: [
      {
        id: 'onegate-1',
        source: 'onegate',
        timestampMs: null,
        timestampLabel: '12:00:01',
        thread: '1',
        sessionRef: 'ref',
        requestId: '565169',
        method: 'GET',
        uri: '/mg-local/autostart?resource=blis&uri=/&formfill=true',
        host: 'blis.example.com',
        requestHeaders: [],
        cookies: [],
        vhostId: '2',
        responseStatus: 302,
        responseHeaders: [],
        location: 'https://blis.example.com/mg-local/cookie.html',
        setCookies: [],
        autostartResource: 'blis',
        autostartUri: '/',
        autostartFormFill: true,
        autostartTopNav: false,
        messages: ['Setting AutoStartInfo Resource: blis'],
        raw: 'Cookie: SID=secret-value',
        lineStart: 1,
        lineEnd: 2,
      },
    ],
  }
}

describe('AI case builder', () => {
  it('builds a redacted summary by default', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({ url: 'https://example.com/', resourceType: 'document' }),
        makeRawEntry({ url: 'https://cdn.example.com/app.js', resourceType: 'script' }),
      ]),
    )
    const result = buildAiCase(document, evidence(), [insight], analyzeHar(document), false)
    expect(result.mode).toBe('summary')
    expect(result.console[0]?.message).not.toContain('jane@example.com')
    expect(result.console[0]?.raw).toBeUndefined()
    expect(result.onegate[0]?.raw).toBeUndefined()
    expect(result.insights[0]?.summary).not.toContain('jane@example.com')
  })

  it('includes raw fields only in raw mode', async () => {
    const document = await parseHar(makeRawHar([makeRawEntry()]))
    const result = buildAiCase(document, evidence(), [insight], analyzeHar(document), true)
    expect(result.mode).toBe('raw')
    expect(result.console[0]?.raw).toContain('SID=secret-value')
    expect(result.onegate[0]?.raw).toContain('SID=secret-value')
    expect(result.console[0]?.message).toContain('jane@example.com')
  })

  it('extracts explicit request references and includes focused request details', async () => {
    expect(extractRequestNumbers('Why does request 236 take me here?')).toEqual([236])
    expect(extractRequestNumbers('Check #12 and request 3')).toEqual([3, 12])
    expect(extractRequestNumbers('Status 236 is not a request reference')).toEqual([])

    const document = await parseHar(
      makeRawHar([
        makeRawEntry({ url: 'https://example.com/first' }),
        makeRawEntry({
          url: 'https://example.com/target',
          status: 302,
          responseHeaders: [{ name: 'Location', value: 'https://example.com/login' }],
          extra: { _initiator: { type: 'script', url: 'https://example.com/app.js' } },
        }),
      ]),
    )
    const result = buildAiCase(document, evidence(), [insight], analyzeHar(document), false, [2])
    expect(result.requests).toHaveLength(1)
    expect(result.requests[0]).toMatchObject({
      number: 2,
      method: 'GET',
      host: 'example.com',
      status: 302,
      redirect: 'https://example.com/login',
      initiator: 'script',
    })
    expect(JSON.stringify(result.requests)).not.toContain('authorization')
  })

  it('includes the deterministic security report without exposing secret values', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://example.com/',
          requestHeaders: [{ name: 'Authorization', value: 'Bearer secret-token' }],
        }),
      ]),
    )
    const analysis = analyzeHar(document)
    const result = buildAiCase(document, null, [], analysis, false)
    expect(result.report.security.secrets.total).toBeGreaterThan(0)
    expect(result.report.security.secrets.kinds.length).toBeGreaterThan(0)
    expect(result.report.findings.some((finding) => finding.category === 'security')).toBe(true)
    expect(result.report.summary.requestCount).toBe(1)
    expect(result.report.distributions.methods.length).toBeGreaterThan(0)
    expect(result.report.findings.length).toBeGreaterThan(0)
    const serialized = JSON.stringify(result.report)
    expect(serialized).not.toContain('secret-token')
    expect(serialized).not.toContain('rawValue')
  })
})

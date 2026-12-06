import { describe, expect, it } from 'vitest'
import { analyzeHar } from './analyze'
import { DEFAULT_ANALYSIS_CONFIG } from './config'
import { percentile } from './stats'
import { makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'

const now = Date.parse('2026-01-01T00:00:00.000Z')

const secureHeaders = [
  { name: 'Content-Type', value: 'text/html; charset=utf-8' },
  { name: 'Content-Encoding', value: 'br' },
  { name: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
  {
    name: 'Content-Security-Policy',
    value: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  },
  { name: 'X-Content-Type-Options', value: 'nosniff' },
  { name: 'X-Frame-Options', value: 'DENY' },
  { name: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { name: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
]

describe('analysis', () => {
  it('computes percentiles with interpolation', () => {
    expect(percentile([1, 2, 3, 4], 0.5)).toBe(2.5)
    expect(percentile([10], 0.95)).toBe(10)
    expect(percentile([], 0.9)).toBe(0)
  })

  it('scores clean, secure, compressed traffic highly', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          responseHeaders: secureHeaders,
          size: 50_000,
          bodySize: 10_000,
          transferSize: 10_600,
          duration: 120,
          timings: { blocked: 0, dns: 5, connect: 10, ssl: 4, send: 1, wait: 80, receive: 24 },
        }),
      ]),
    )
    const analysis = analyzeHar(document, DEFAULT_ANALYSIS_CONFIG, now)
    expect(analysis.summary.requestCount).toBe(1)
    expect(analysis.summary.transferredBytes).toBe(10_600)
    expect(analysis.summary.contentBytes).toBe(50_000)
    expect(analysis.scores.overall).toBeGreaterThanOrEqual(95)
    expect(analysis.findings).toHaveLength(0)
    expect(analysis.passedChecks.length).toBeGreaterThan(5)
    expect(analysis.security.hsts.present).toBe(1)
    expect(analysis.security.csp.present).toBe(1)
    expect(analysis.compression.encodedResponses).toBe(1)
  })

  it('detects mixed content, server errors, secrets, slow requests and weak cookies', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://app.example.com/',
          startedOffset: 0,
          duration: 4_000,
          responseHeaders: [{ name: 'Content-Type', value: 'text/html' }],
          responseCookies: [
            {
              name: 'session',
              value: 'cookie-secret',
              httpOnly: false,
              secure: false,
              sameSite: null,
              path: '/',
            },
          ],
        }),
        makeRawEntry({
          url: 'http://legacy.example.com/widget.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          responseText: 'alert(1)',
          startedOffset: 100,
          duration: 2_000,
          timings: { blocked: 700, dns: 300, connect: 400, ssl: 0, send: 1, wait: 900, receive: 100 },
          requestCookies: [
            { name: 'session', value: 'cookie-secret', httpOnly: false, secure: false, sameSite: null },
          ],
          responseHeaders: [
            { name: 'Content-Type', value: 'application/javascript' },
            { name: 'Access-Control-Allow-Origin', value: '*' },
            { name: 'Access-Control-Allow-Credentials', value: 'true' },
          ],
        }),
        makeRawEntry({
          url: 'https://api.example.com/orders',
          resourceType: 'xhr',
          mimeType: 'application/json',
          status: 500,
          startedOffset: 200,
          duration: 500,
          requestHeaders: [{ name: 'Authorization', value: 'Bearer top-secret-token' }],
          responseText: JSON.stringify({ error: 'boom', email: 'ops@example.com' }),
          responseHeaders: [{ name: 'Content-Type', value: 'application/json' }],
          extra: {},
        }),
        makeRawEntry({
          url: 'https://api.example.com/orders',
          resourceType: 'xhr',
          mimeType: 'application/json',
          startedOffset: 800,
          duration: 500,
          responseText: '{"ok":true}',
          responseHeaders: [{ name: 'Content-Type', value: 'application/json' }],
        }),
        makeRawEntry({
          url: 'https://cdn.third.test/analytics',
          resourceType: 'xhr',
          mimeType: 'application/json',
          startedOffset: 900,
          duration: 300,
          responseText: '{"ok":true}',
          responseHeaders: [{ name: 'Content-Type', value: 'application/json' }],
        }),
      ]),
    )
    const analysis = analyzeHar(document, DEFAULT_ANALYSIS_CONFIG, now)
    const ids = new Set(analysis.findings.map((finding) => finding.ruleId))
    expect(ids.has('reliability.server-errors')).toBe(true)
    expect(ids.has('security.mixed-content')).toBe(true)
    expect(ids.has('security.sensitive-over-http')).toBe(true)
    expect(ids.has('security.secrets')).toBe(true)
    expect(ids.has('security.insecure-cookies')).toBe(true)
    expect(ids.has('performance.slow-ttfb')).toBe(true)
    expect(ids.has('security.cors-wildcard')).toBe(true)
    expect(analysis.scores.security).toBeLessThan(80)
    expect(analysis.summary.thirdPartyRequests).toBeGreaterThan(0)
    expect(analysis.summary.cacheHits).toBe(0)
    expect(analysis.findings.every((finding) => finding.evidence.entryIds.length > 0)).toBe(true)
  })

  it('builds time series buckets and domain statistics', async () => {
    const entries = Array.from({ length: 10 }, (_, index) =>
      makeRawEntry({
        url: index % 2 === 0 ? 'https://example.com/a' : 'https://cdn.other.test/b',
        startedOffset: index * 100,
        duration: 50 + index,
        resourceType: index % 2 === 0 ? 'xhr' : 'script',
        mimeType: 'application/json',
      }),
    )
    const document = await parseHar(makeRawHar(entries))
    const analysis = analyzeHar(document, DEFAULT_ANALYSIS_CONFIG, now)
    expect(analysis.timeSeries).toHaveLength(40)
    expect(analysis.timeSeries.reduce((sum, bucket) => sum + bucket.requests, 0)).toBe(10)
    expect(analysis.domains.some((domain) => domain.thirdParty)).toBe(true)
    expect(analysis.domains.some((domain) => !domain.thirdParty)).toBe(true)
    expect(analysis.pages).toHaveLength(1)
    expect(analysis.pages[0]?.requests).toBe(10)
  })

  it('flags uncompressed text and missing cache headers on static assets', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://example.com/',
          responseHeaders: secureHeaders,
          size: 30_000,
          bodySize: 7_000,
        }),
        makeRawEntry({
          url: 'https://example.com/app.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          responseText: 'console.log("a long string")',
          size: 200_000,
          bodySize: 200_000,
          transferSize: 200_400,
          responseHeaders: [{ name: 'Content-Type', value: 'application/javascript' }],
          startedOffset: 50,
        }),
      ]),
    )
    const analysis = analyzeHar(document, DEFAULT_ANALYSIS_CONFIG, now)
    const ids = new Set(analysis.findings.map((finding) => finding.ruleId))
    expect(ids.has('performance.uncompressed-text')).toBe(true)
    expect(ids.has('caching.static-no-cache-control')).toBe(true)
  })

  it('reports third-party share and private data without leaking values in evidence', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://app.example.com/',
          responseHeaders: secureHeaders,
        }),
        makeRawEntry({
          url: 'https://tracker.one.test/p?email=person@example.com',
          resourceType: 'xhr',
          mimeType: 'application/json',
          responseText: '{"email":"person@example.com"}',
          startedOffset: 10,
          responseHeaders: [{ name: 'Content-Type', value: 'application/json' }],
        }),
      ]),
    )
    const analysis = analyzeHar(document, DEFAULT_ANALYSIS_CONFIG, now)
    const pii = analysis.findings.find((finding) => finding.ruleId === 'privacy.pii')
    expect(pii).toBeDefined()
    for (const url of pii?.evidence.sampleUrls ?? []) {
      expect(url).not.toContain('person@example.com')
    }
    expect(analysis.security.secrets.pii.emails).toBeGreaterThan(0)
  })
})

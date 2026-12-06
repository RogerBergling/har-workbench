import { describe, expect, it } from 'vitest'
import { simulateBrowserBehavior } from './simulators'
import { makeRawEntry, makeRawHar, parseHar } from '../test/fixtures'

describe('browser simulators', () => {
  it('evaluates CORS, CSP, cookie and cache behavior', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://app.example.com/',
          responseHeaders: [
            { name: 'Content-Type', value: 'text/html' },
            {
              name: 'Content-Security-Policy',
              value: "default-src 'self'; script-src 'self'; connect-src https://api.example.com; img-src 'self'",
            },
          ],
          responseCookies: [
            {
              name: 'session',
              value: 'secret',
              domain: 'app.example.com',
              path: '/',
              httpOnly: false,
              secure: false,
              sameSite: null,
            },
          ],
        }),
        makeRawEntry({
          url: 'https://app.example.com/app.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          startedOffset: 10,
          responseCookies: [],
        }),
        makeRawEntry({
          url: 'https://cdn.other.test/tracker.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          startedOffset: 20,
          responseHeaders: [{ name: 'Content-Type', value: 'application/javascript' }],
        }),
        makeRawEntry({
          url: 'https://api.example.com/data',
          resourceType: 'xhr',
          mimeType: 'application/json',
          startedOffset: 30,
          requestHeaders: [
            { name: 'Origin', value: 'https://app.example.com' },
            { name: 'Authorization', value: 'Bearer secret-token' },
          ],
          responseHeaders: [
            { name: 'Content-Type', value: 'application/json' },
            { name: 'Access-Control-Allow-Origin', value: '*' },
            { name: 'Access-Control-Allow-Credentials', value: 'true' },
          ],
        }),
        makeRawEntry({
          url: 'https://app.example.com/assets/app.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          startedOffset: 50,
          responseHeaders: [
            { name: 'Content-Type', value: 'application/javascript' },
            { name: 'Cache-Control', value: 'public, max-age=3600' },
          ],
        }),
        makeRawEntry({
          url: 'https://app.example.com/assets/app.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          startedOffset: 60,
          responseHeaders: [
            { name: 'Content-Type', value: 'application/javascript' },
            { name: 'Cache-Control', value: 'public, max-age=3600' },
          ],
        }),
      ]),
    )
    const report = simulateBrowserBehavior(
      document.entries,
      document.primaryOrigin,
      Date.parse('2026-01-01T00:00:00Z'),
    )
    expect(report.cors.evaluated).toBe(1)
    expect(report.cors.failures).toBe(1)
    expect(report.cors.results[0]?.reasons.join(' ')).toContain('Wildcard')
    expect(report.csp.documentsWithPolicy).toBe(1)
    expect(report.csp.violations).toBeGreaterThan(0)
    expect(report.csp.results.some((result) => result.url.includes('cdn.other.test') && result.verdict === 'fail')).toBe(true)
    expect(report.cookies.defined).toBe(1)
    expect(report.cookies.issues.length).toBeGreaterThan(0)
    expect(report.cache.repeatedUrls).toBe(1)
    expect(report.cache.possibleSavings).toBeGreaterThan(0)
    expect(report.cache.results[0]?.verdict).toBe('warn')
  })
})

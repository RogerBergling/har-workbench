import { describe, expect, it } from 'vitest'
import { analyzeCspValue, buildSecurityAudit, parseCsp, parseHsts } from './audit'
import { scanSecrets } from './secrets'
import { makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'

describe('security header parsers', () => {
  it('detects a strong CSP and weak directives', () => {
    const strong = analyzeCspValue(
      "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    )
    expect(strong.weak).toBe(false)
    expect(strong.missingObjectSrc).toBe(false)
    expect(strong.missingFrameAncestors).toBe(false)

    const weak = analyzeCspValue(
      "default-src *; script-src * 'unsafe-inline' 'unsafe-eval' data:",
    )
    expect(weak.weak).toBe(true)
    expect(weak.unsafeInline).toBe(true)
    expect(weak.unsafeEval).toBe(true)
    expect(weak.wildcard).toBe(true)
    expect(weak.dataScripts).toBe(true)

    const parsed = parseCsp("default-src 'self'; frame-ancestors 'none'")
    expect(parsed.directives.get('frame-ancestors')).toEqual(["'none'"])
  })

  it('parses HSTS max-age, includeSubDomains and preload', () => {
    expect(parseHsts('max-age=31536000; includeSubDomains; preload')).toEqual({
      maxAge: 31_536_000,
      includeSubDomains: true,
      preload: true,
    })
    expect(parseHsts('max-age=60')).toMatchObject({ maxAge: 60, includeSubDomains: false })
    expect(parseHsts('includeSubDomains')).toMatchObject({ maxAge: null })
  })
})

describe('buildSecurityAudit', () => {
  it('counts only successful HTML documents, flags headers, cookies and mixed content', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://app.example.com/',
          responseHeaders: [
            { name: 'Content-Type', value: 'text/html' },
            { name: 'Content-Security-Policy', value: "default-src *; script-src 'unsafe-inline'" },
            { name: 'X-Content-Type-Options', value: 'nosniff' },
          ],
          responseCookies: [
            {
              name: 'session',
              value: 'secret-cookie',
              domain: 'app.example.com',
              path: '/',
              httpOnly: false,
              secure: false,
              sameSite: null,
            },
          ],
        }),
        makeRawEntry({
          url: 'http://app.example.com/login',
          status: 301,
          resourceType: 'document',
          mimeType: 'text/html',
          startedOffset: 100,
          extra: { response: { ...(makeRawEntry().response as Record<string, unknown>), status: 301 } },
        }),
        makeRawEntry({
          url: 'http://legacy.example.com/old.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          responseText: 'old()',
          startedOffset: 200,
          requestCookies: [
            { name: 'session', value: 'secret-cookie', httpOnly: false, secure: false },
          ],
          responseHeaders: [
            { name: 'Content-Type', value: 'application/javascript' },
            { name: 'Access-Control-Allow-Origin', value: '*' },
            { name: 'Access-Control-Allow-Credentials', value: 'true' },
          ],
        }),
        makeRawEntry({
          url: 'http://legacy.example.com/badge.png',
          resourceType: 'image',
          mimeType: 'image/png',
          startedOffset: 300,
          responseHeaders: [{ name: 'Content-Type', value: 'image/png' }],
        }),
      ]),
    )
    const secrets = scanSecrets(document.entries)
    const audit = buildSecurityAudit(document.entries, {
      pages: document.pages,
      primaryOrigin: document.primaryOrigin,
      secrets,
    })

    expect(audit.documents).toBe(1)
    expect(audit.headers.find((header) => header.key === 'csp')).toMatchObject({
      present: 1,
      weak: 1,
      total: 1,
    })
    expect(audit.headers.find((header) => header.key === 'hsts')).toMatchObject({
      present: 0,
      total: 1,
    })
    expect(audit.headers.find((header) => header.key === 'xcto')).toMatchObject({
      present: 1,
      weak: 0,
    })
    expect(audit.cookies[0]).toMatchObject({
      name: 'session',
      missingSecure: 1,
      missingHttpOnly: 1,
      missingSameSite: 1,
    })
    expect(audit.transport.mixedContentEntries).toBe(2)
    expect(audit.transport.activeMixedContentEntries).toBe(1)
    expect(audit.corsWildcard).toHaveLength(1)
    expect(audit.corsCredentialsWildcard).toBe(1)
  })
})

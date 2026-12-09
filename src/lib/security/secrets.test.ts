import { describe, expect, it } from 'vitest'
import { scanSecrets } from './secrets'
import { makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'

function b64url(value: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url')
}

const now = Date.parse('2026-01-01T00:00:00.000Z')
const expiredJwt = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ sub: 'user-1', exp: 1_600_000_000 })}.signature`
const githubToken = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789'

describe('scanSecrets', () => {
  it('finds auth headers, JWTs, body fields, PII and responses', async () => {
    const documentEntry = makeRawEntry({
      url: 'https://example.com/?access_token=query-secret',
      requestHeaders: [
        { name: 'Authorization', value: `Bearer ${expiredJwt}` },
        { name: 'X-Custom', value: 'nothing sensitive' },
      ],
      requestPostData: {
        mimeType: 'application/json',
        text: JSON.stringify({
          password: 'hunter2',
          email: 'jane.doe@example.com',
          card: '4111 1111 1111 1111',
          safe: 'hello',
        }),
      },
      responseText: JSON.stringify({ token: githubToken, ok: true }),
      responseCookies: [
        {
          name: 'session',
          value: 'session-secret-value',
          httpOnly: false,
          secure: false,
          sameSite: null,
        },
      ],
    })
    const document = await parseHar(makeRawHar([documentEntry]))
    const result = scanSecrets(document.entries, now)

    expect(result.scannedEntries).toBe(1)
    expect(result.kindCounts['authorization-header']?.count).toBe(1)
    expect(result.kindCounts['jwt']?.count).toBeGreaterThanOrEqual(1)
    expect(result.kindCounts['named-secret']?.count).toBeGreaterThanOrEqual(2)
    expect(result.kindCounts['github-token']?.count).toBe(1)
    expect(result.kindCounts['session-cookie']?.count).toBe(1)
    expect(result.pii.emails).toBe(1)
    expect(result.pii.cards).toBe(1)
    expect(result.severityCounts.critical).toBeGreaterThan(0)
    expect(result.findings.some((finding) => finding.jwt?.expired === true)).toBe(true)
    expect(result.findings.some((finding) => finding.rawValue === expiredJwt)).toBe(true)
    expect(result.findings.some((finding) => finding.rawValue === 'jane.doe@example.com')).toBe(true)
    for (const finding of result.findings) {
      expect(finding.maskedValue).not.toContain('hunter2')
      expect(finding.maskedValue).not.toContain(expiredJwt)
      expect(finding.maskedValue).not.toContain(githubToken)
      expect(finding.maskedValue).not.toContain('jane.doe')
    }
  })

  it('masks email and card samples and detects SSN patterns', async () => {
    const entry = makeRawEntry({
      requestPostData: {
        mimeType: 'application/x-www-form-urlencoded',
        text: 'email=user%40corp.test&ssn=123-45-6789&card=4111111111111111',
      },
    })
    const document = await parseHar(makeRawHar([entry]))
    const result = scanSecrets(document.entries, now)
    expect(result.pii.emails).toBe(1)
    expect(result.pii.ssns).toBe(1)
    expect(result.pii.cards).toBe(1)
    const email = result.findings.find((finding) => finding.piiType === 'email')
    expect(email?.maskedValue).toMatch(/^u\*\*\*@corp\.test$/)
    const card = result.findings.find((finding) => finding.piiType === 'card')
    expect(card?.maskedValue).toContain('1111')
  })

  it('does not flag Luhn-valid timestamps or non-card identifiers as cards', async () => {
    const entry = makeRawEntry({
      responseText: JSON.stringify({
        createdAt: 1779261618308,
        reference: '1455485964726021',
      }),
      responseHeaders: [{ name: 'Content-Type', value: 'application/json' }],
    })
    const document = await parseHar(makeRawHar([entry]))
    const result = scanSecrets(document.entries, now)
    expect(result.pii.cards).toBe(0)
    expect(result.kindCounts['pii-card']).toBeUndefined()
  })

  it('returns an empty, safe result for clean traffic', async () => {
    const entry = makeRawEntry({
      responseText: '{"message":"hello"}',
      responseHeaders: [{ name: 'Content-Type', value: 'application/json' }],
    })
    const document = await parseHar(makeRawHar([entry]))
    const result = scanSecrets(document.entries, now)
    expect(result.total).toBe(0)
    expect(result.pii).toEqual({ emails: 0, cards: 0, ssns: 0 })
    expect(result.severityCounts).toEqual({ critical: 0, warning: 0, info: 0 })
  })

  it('does not scan binary bodies as text', async () => {
    const entry = makeRawEntry({
      mimeType: 'image/png',
      responseText: 'iVBORw0KGgoAAAANSUhEUg==',
      extra: {},
    })
    ;(entry.response as Record<string, unknown>).content = {
      size: 20,
      mimeType: 'image/png',
      text: 'iVBORw0KGgoAAAANSUhEUg==',
      encoding: 'base64',
    }
    const document = await parseHar(makeRawHar([entry]))
    const result = scanSecrets(document.entries, now)
    expect(result.total).toBe(0)
  })
})

import { describe, expect, it } from 'vitest'
import { DEFAULT_REDACTION_OPTIONS, redactHar } from './redact'
import { makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'

const jwt =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEiLCJleHAiOjE2MDAwMDAwMDB9.signature'

describe('redactHar', () => {
  it('removes credentials, cookies, query values, PII and server IPs', async () => {
    const har = makeRawHar([
      makeRawEntry({
        url: 'https://example.com/checkout?token=super-secret&page=2',
        method: 'POST',
        pageRef: 'page_1',
        requestHeaders: [
          { name: 'Authorization', value: `Bearer ${jwt}` },
          { name: 'Cookie', value: 'session=my-session-cookie' },
          { name: 'X-Trace', value: 'trace-1' },
        ],
        requestCookies: [
          { name: 'session', value: 'my-session-cookie', httpOnly: true, secure: true },
        ],
        requestPostData: {
          mimeType: 'application/json',
          text: JSON.stringify({
            email: 'jane@example.com',
            password: 'hunter2',
            safe: 'keep me',
          }),
        },
        responseHeaders: [
          { name: 'Set-Cookie', value: 'session=my-session-cookie; Path=/; HttpOnly' },
          { name: 'Content-Type', value: 'application/json' },
        ],
        responseCookies: [
          {
            name: 'session',
            value: 'my-session-cookie',
            domain: 'example.com',
            path: '/',
            httpOnly: true,
            secure: true,
            sameSite: 'Lax',
          },
        ],
        responseText: JSON.stringify({ token: 'ghp_abcdefghijklmnopqrstuvwxyz0123456789' }),
        serverIPAddress: '203.0.113.99',
      }),
    ])
    const document = await parseHar(har)
    const redacted = redactHar(document)
    const serialized = JSON.stringify(redacted)

    expect(serialized).not.toContain('super-secret')
    expect(serialized).not.toContain('hunter2')
    expect(serialized).not.toContain('my-session-cookie')
    expect(serialized).not.toContain('jane@example.com')
    expect(serialized).not.toContain('203.0.113.99')
    expect(serialized).not.toContain('ghp_abcdefghijklmnopqrstuvwxyz0123456789')
    expect(serialized).not.toContain('Bearer eyJ')
    expect(serialized).toContain('[redacted]')
    expect(serialized).toContain('keep me')

    const roundTrip = await parseHar(redacted as unknown as Record<string, unknown>)
    const entry = roundTrip.entries[0]
    expect(entry?.request.headers.some((header) => header.name === 'Authorization')).toBe(false)
    expect(entry?.request.cookies).toHaveLength(0)
    expect(entry?.query.find((query) => query.name === 'page')?.value).toBe('[redacted]')
    expect(entry?.serverIPAddress).toBeNull()
  })

  it('can remove bodies entirely while preserving request structure', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          requestPostData: { mimeType: 'application/json', text: '{"a":1}' },
          responseText: '{"secret":"value"}',
        }),
      ]),
    )
    const redacted = redactHar(document, {
      ...DEFAULT_REDACTION_OPTIONS,
      removeBodies: true,
    })
    const serialized = JSON.stringify(redacted)
    expect(serialized).not.toContain('"a":1')
    expect(serialized).not.toContain('"secret":"value"')
    expect(serialized).toContain('[redacted]')
    const roundTrip = await parseHar(redacted as unknown as Record<string, unknown>)
    expect(roundTrip.entries[0]?.response.content.text).toBe('[redacted]')
  })

  it('pseudonymizes hosts while keeping first and third party separation', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({ url: 'https://app.example.com/', startedOffset: 0 }),
        makeRawEntry({
          url: 'https://api.example.com/data',
          resourceType: 'xhr',
          mimeType: 'application/json',
          startedOffset: 10,
        }),
        makeRawEntry({
          url: 'https://tracker.other.test/collect',
          resourceType: 'xhr',
          mimeType: 'application/json',
          startedOffset: 20,
        }),
      ]),
    )
    const redacted = redactHar(document, { anonymizeHosts: true })
    const serialized = JSON.stringify(redacted)
    expect(serialized).not.toContain('app.example.com')
    expect(serialized).not.toContain('tracker.other.test')
    expect(serialized).toContain('site-')
    const roundTrip = await parseHar(redacted as unknown as Record<string, unknown>)
    expect(roundTrip.entries[0]?.host).not.toBe('app.example.com')
    expect(roundTrip.entries[1]?.thirdParty).toBe(false)
    expect(roundTrip.entries[2]?.thirdParty).toBe(true)
  })

  it('strips credentials embedded in URLs even with query redaction disabled', async () => {
    const document = await parseHar(
      makeRawHar([makeRawEntry({ url: 'https://user:pass@example.com/path?page=2' })]),
    )
    const redacted = redactHar(document, { redactQueryValues: false })
    const serialized = JSON.stringify(redacted)
    expect(serialized).not.toContain('user:pass')
    expect(serialized).toContain('page=2')
  })
})

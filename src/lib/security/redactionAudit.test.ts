import { describe, expect, it } from 'vitest'
import { REDACTION_PROFILES, auditRedaction, auditSummary, profileFor } from './redactionAudit'
import { DEFAULT_REDACTION_OPTIONS } from './redact'
import { sha256Hex } from '../hash'
import { makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'

describe('redaction auditing', () => {
  it('reports field-level changes without copying raw values into the audit', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://example.com/checkout?access_token=query-secret&page=2',
          requestHeaders: [{ name: 'Authorization', value: 'Bearer header-secret' }],
          requestCookies: [{ name: 'session', value: 'cookie-secret' }],
          requestPostData: {
            mimeType: 'application/json',
            text: '{"email":"jane@example.com","password":"hunter2"}',
          },
          responseCookies: [{ name: 'auth', value: 'response-cookie-secret' }],
          responseText: '{"token":"response-secret"}',
          serverIPAddress: '203.0.113.99',
        }),
      ]),
    )
    const audit = auditRedaction(document)
    const serialized = JSON.stringify(audit)
    expect(audit.counts.headersRemoved).toBeGreaterThan(0)
    expect(audit.counts.cookiesRemoved).toBeGreaterThan(0)
    expect(audit.counts.queryValuesRedacted).toBe(2)
    expect(audit.counts.bodiesRedacted).toBeGreaterThan(0)
    expect(audit.counts.serverIpsRemoved).toBe(1)
    expect(audit.changes.some((change) => change.kind === 'request-header' && change.field === 'Authorization')).toBe(true)
    expect(serialized).not.toContain('query-secret')
    expect(serialized).not.toContain('header-secret')
    expect(serialized).not.toContain('cookie-secret')
    expect(serialized).not.toContain('jane@example.com')
    expect(serialized).not.toContain('hunter2')
    expect(auditSummary(audit)).toContain('headers removed')
  })

  it('exposes strict and balanced profiles and detects custom options', () => {
    const strict = REDACTION_PROFILES.find((profile) => profile.id === 'strict')
    expect(strict?.options.removeBodies).toBe(true)
    expect(strict?.options.anonymizeHosts).toBe(true)
    expect(profileFor({ ...DEFAULT_REDACTION_OPTIONS })).toBe('balanced')
    expect(profileFor({ ...DEFAULT_REDACTION_OPTIONS, removeBodies: true })).toBe('custom')
  })

  it('hashes the redacted output for an audit manifest', async () => {
    await expect(sha256Hex('hello')).resolves.toBe(
      '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
    )
  })
})

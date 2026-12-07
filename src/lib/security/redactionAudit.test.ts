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

  it('exposes strict, balanced and internal profiles and detects custom options', () => {
    const strict = REDACTION_PROFILES.find((profile) => profile.id === 'strict')
    const internal = REDACTION_PROFILES.find((profile) => profile.id === 'internal')
    expect(strict?.options.removeBodies).toBe(true)
    expect(strict?.options.anonymizeHosts).toBe(true)
    expect(internal?.options.maskPersonalData).toBe(false)
    expect(profileFor({ ...DEFAULT_REDACTION_OPTIONS })).toBe('balanced')
    expect(profileFor({ ...DEFAULT_REDACTION_OPTIONS, removeBodies: true })).toBe('custom')
    expect(profileFor({ ...DEFAULT_REDACTION_OPTIONS, maskPersonalData: false, anonymizeHosts: false, stripServerIps: false })).toBe('internal')
  })

  it('reports an empty audit when no data would change', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          requestHeaders: [],
          requestCookies: [],
          responseCookies: [],
          responseText: '{"safe":"yes"}',
          url: 'https://example.com/',
        }),
      ]),
    )
    const audit = auditRedaction(document, {
      removeAuthHeaders: false,
      removeCookies: false,
      redactQueryValues: false,
      removeBodies: false,
      maskBodySecrets: false,
      maskPersonalData: false,
      anonymizeHosts: false,
      stripServerIps: false,
    })
    expect(audit.counts.headersRemoved).toBe(0)
    expect(audit.counts.cookiesRemoved).toBe(0)
    expect(audit.counts.queryValuesRedacted).toBe(0)
    expect(audit.counts.bodiesRedacted).toBe(0)
    expect(audit.changes).toHaveLength(0)
  })

  it('reports strict body and host changes', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://api.example.com/path?token=x',
          requestPostData: { mimeType: 'application/json', text: '{"x":1}' },
          responseText: '{"y":2}',
          serverIPAddress: '203.0.113.10',
        }),
      ]),
    )
    const audit = auditRedaction(document, {
      ...DEFAULT_REDACTION_OPTIONS,
      removeBodies: true,
      anonymizeHosts: true,
    })
    expect(audit.counts.bodiesRemoved).toBeGreaterThan(0)
    expect(audit.counts.hostsAnonymized).toBe(1)
    expect(audit.changes.some((change) => change.action === 'anonymized')).toBe(true)
  })

  it('hashes the redacted output for an audit manifest', async () => {
    await expect(sha256Hex('hello')).resolves.toBe(
      '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
    )
  })
})

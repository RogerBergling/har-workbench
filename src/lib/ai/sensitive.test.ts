import { describe, expect, it } from 'vitest'
import { findSensitiveValues, redactSensitiveValues } from './sensitive'

describe('AI sensitive-data review', () => {
  it('finds tokens, cookies and authorization headers outside password fields', () => {
    const findings = findSensitiveValues({
      console: [{ message: 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz' }],
      onegate: [{ raw: 'Cookie: SID=secret-session-value; token=abc123' }],
    })
    expect(findings.length).toBeGreaterThanOrEqual(2)
    expect(findings.map((finding) => finding.path)).toContain('console[0].message')
  })

  it('redacts sensitive values in a cloned payload only', () => {
    const original = {
      message: 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz',
      cookie: 'Cookie: SID=secret-session-value',
      safe: 'nothing here',
    }
    const result = redactSensitiveValues(original)
    expect(result.count).toBeGreaterThan(0)
    expect(result.value.message).not.toContain('abcdefghijklmnopqrstuvwxyz')
    expect(result.value.cookie).not.toContain('secret-session-value')
    expect(result.value.safe).toBe('nothing here')
    expect(original.message).toContain('abcdefghijklmnopqrstuvwxyz')
  })

  it('preserves password fields when redacting other sensitive values', () => {
    const result = redactSensitiveValues({ message: 'password=password token=abc123' })
    expect(result.value.message).toContain('password=password')
    expect(result.value.message).not.toContain('abc123')
  })

  it('ignores clean text', () => {
    expect(findSensitiveValues({ message: 'request completed' })).toEqual([])
  })
})

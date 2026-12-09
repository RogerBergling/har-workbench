import { describe, expect, it } from 'vitest'
import { findPasswords, replacePasswords } from './passwords'

describe('AI password review', () => {
  it('detects password fields and ignores tokens and session cookies', () => {
    const findings = findPasswords({
      console: [{ message: 'login failed password=hunter2 token=abc123 cookie=SID=xyz' }],
      onegate: [{ raw: 'lösenord: "hemligt" pwd=abc' }],
    })
    expect(findings).toHaveLength(3)
    expect(findings.map((finding) => finding.field)).toEqual(['password', 'losenord', 'pwd'])
    expect(findings.some((finding) => finding.path.includes('console'))).toBe(true)
  })

  it('replaces all password values with the literal word password', () => {
    const original = {
      json: '{"password":"first","name":"x"}',
      form: 'password=second&losenord=third',
      token: 'token=keep-me',
      cookie: 'session=keep-me-too',
    }
    const result = replacePasswords(original)
    expect(result.count).toBe(3)
    expect((result.value as typeof original).json).toContain('"password":"password"')
    expect((result.value as typeof original).form).toContain('password=password')
    expect((result.value as typeof original).form).toContain('losenord=password')
    expect((result.value as typeof original).token).toBe('token=keep-me')
    expect((result.value as typeof original).cookie).toBe('session=keep-me-too')
    expect((original.form)).toBe('password=second&losenord=third')
  })

  it('does not report or replace an existing placeholder', () => {
    expect(findPasswords({ message: 'password=password' })).toEqual([])
    const result = replacePasswords({ message: 'password=password' })
    expect(result.count).toBe(0)
    expect(result.value).toEqual({ message: 'password=password' })
  })
})

import { describe, expect, it } from 'vitest'
import { bearerToken, inspectJwt, looksLikeJwt } from './jwt'

function b64url(value: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url')
}

describe('JWT inspection', () => {
  const header = b64url({ alg: 'HS256', typ: 'JWT' })
  const payload = b64url({ sub: 'user-1', iss: 'https://issuer.test', exp: 1_600_000_000 })

  it('detects and decodes a token without verifying it', () => {
    const token = `${header}.${payload}.signature`
    expect(looksLikeJwt(token)).toBe(true)
    const result = inspectJwt(token, Date.parse('2026-01-01T00:00:00Z'))
    expect(result?.algorithm).toBe('HS256')
    expect(result?.expired).toBe(true)
    expect(result?.payload?.sub).toBe('user-1')
    expect(result?.hasSignature).toBe(true)
    expect(result?.malformed).toBe(false)
  })

  it('flags alg=none and a missing signature', () => {
    const token = `${b64url({ alg: 'none' })}.${payload}.`
    const result = inspectJwt(token)
    expect(result?.algorithmNone).toBe(true)
    expect(result?.hasSignature).toBe(false)
  })

  it('rejects garbage and extracts bearer tokens', () => {
    expect(looksLikeJwt('not-a-token')).toBe(false)
    expect(inspectJwt('a.b.c')).not.toBeNull() // structurally decodable, but malformed claims
    expect(inspectJwt('x'.repeat(20_000))).toBeNull()
    expect(bearerToken('Bearer abc.def.ghi')).toBe('abc.def.ghi')
    expect(bearerToken('Basic abc')).toBeNull()
  })
})

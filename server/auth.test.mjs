import { describe, expect, it } from 'vitest'
import {
  FixedWindowLimiter,
  SessionStore,
  hashPassword,
  safeEqual,
  verifyPassword,
} from './auth.mjs'

describe('AI local account authentication', () => {
  it('hashes and verifies scrypt passwords', () => {
    const encoded = hashPassword('correct horse battery staple')
    expect(encoded).toMatch(/^scrypt\$/)
    expect(verifyPassword('correct horse battery staple', encoded)).toBe(true)
    expect(verifyPassword('wrong password', encoded)).toBe(false)
    expect(verifyPassword('correct horse battery staple', 'not-a-hash')).toBe(false)
  })

  it('signs session cookies and rejects tampering', () => {
    const store = new SessionStore({
      ttlMs: 60_000,
      secure: false,
      secret: 'a'.repeat(64),
    })
    const session = store.create()
    const value = store.cookieValue(session.id)
    expect(store.readCookie(value)).toBe(session.id)
    expect(store.readCookie(`${session.id}.tampered`)).toBeNull()
    expect(store.readCookie('garbage')).toBeNull()
  })

  it('limits repeated attempts within a window', () => {
    const limiter = new FixedWindowLimiter(2, 60_000)
    expect(limiter.check('ip', 1_000)).toBe(true)
    expect(limiter.check('ip', 1_001)).toBe(true)
    expect(limiter.check('ip', 1_002)).toBe(false)
    expect(limiter.check('other', 1_003)).toBe(true)
  })

  it('compares CSRF values safely', () => {
    expect(safeEqual('abc', 'abc')).toBe(true)
    expect(safeEqual('abc', 'abd')).toBe(false)
    expect(safeEqual('abc', 'ab')).toBe(false)
  })
})

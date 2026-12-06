import { describe, expect, it } from 'vitest'
import {
  decodeBase64ToText,
  maskUrlSecrets,
  safeExternalHref,
  sanitizeUrlForReport,
  shortPath,
} from './url'

describe('URL safety helpers', () => {
  it('only allows http(s) external links', () => {
    expect(safeExternalHref('https://example.com/a')).toBe('https://example.com/a')
    expect(safeExternalHref('http://example.com')).toBe('http://example.com/')
    expect(safeExternalHref('javascript:alert(1)')).toBeNull()
    expect(safeExternalHref('data:text/html,<script>')).toBeNull()
    expect(safeExternalHref('not a url')).toBeNull()
  })

  it('masks known secret query values and URL credentials', () => {
    const masked = maskUrlSecrets(
      'https://user:pass@example.com/path?token=secret&page=2&access_token=another',
    )
    expect(masked).not.toContain('user:pass')
    expect(masked).not.toContain('secret')
    expect(masked).not.toContain('another')
    expect(masked).toContain('page=2')
    expect(masked).toContain('token=%5Bredacted%5D')
  })

  it('removes all query values for shareable reports', () => {
    const sanitized = sanitizeUrlForReport(
      'https://user:pass@example.com/a?email=jane%40example.com&page=2',
    )
    expect(sanitized).toBe(
      'https://example.com/a?email=%5Bredacted%5D&page=%5Bredacted%5D',
    )
  })

  it('decodes base64 text safely and returns null on invalid input', () => {
    expect(decodeBase64ToText(btoa('hello world'))).toBe('hello world')
    expect(decodeBase64ToText('%%%not-base64%%%')).toBeNull()
    expect(decodeBase64ToText(btoa('x'.repeat(100)), 10)).toBeNull()
  })

  it('keeps both ends of a long path', () => {
    const short = shortPath('/one/two/three/four/five', 14)
    expect(short.length).toBeLessThanOrEqual(14)
    expect(short.startsWith('/on')).toBe(true)
    expect(short.endsWith('five')).toBe(true)
  })
})

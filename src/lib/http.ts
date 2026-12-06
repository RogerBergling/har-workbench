import type { NormalizedCookie, NormalizedHeader } from './har/types'

export interface NamedValue {
  name: string
  value: string
}

const SENSITIVE_HEADER_NAME =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|www-authenticate|proxy-authenticate|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-amz-security-token|x-goog-api-key|x-hub-signature.*)$/i

const SENSITIVE_COOKIE_NAME =
  /(?:session|sess|sid|token|auth|jwt|csrf|xsrf|api[_-]?key|secret|passw|remember|refresh|access)/i

export function isSensitiveHeaderName(name: string): boolean {
  return SENSITIVE_HEADER_NAME.test(name.trim())
}

export function isSensitiveCookieName(name: string): boolean {
  return SENSITIVE_COOKIE_NAME.test(name.trim())
}

export function getHeaderValue(headers: readonly NamedValue[], name: string): string | null {
  const wanted = name.toLowerCase()
  for (const header of headers) {
    if (header.name.trim().toLowerCase() === wanted) return header.value
  }
  return null
}

export function getAllHeaderValues(headers: readonly NamedValue[], name: string): string[] {
  const wanted = name.toLowerCase()
  return headers
    .filter((header) => header.name.trim().toLowerCase() === wanted)
    .map((header) => header.value)
}

export function getContentType(headers: readonly NamedValue[]): string | null {
  const value = getHeaderValue(headers, 'content-type')
  return value ? value.split(';')[0]?.trim().toLowerCase() ?? null : null
}

export function parseCacheControl(value: string | null): Map<string, string | true> {
  const result = new Map<string, string | true>()
  if (!value) return result
  for (const part of value.split(',')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const equals = trimmed.indexOf('=')
    if (equals === -1) {
      result.set(trimmed.toLowerCase(), true)
    } else {
      const name = trimmed.slice(0, equals).trim().toLowerCase()
      const raw = trimmed.slice(equals + 1).trim().replace(/^"|"$/g, '')
      if (name) result.set(name, raw)
    }
  }
  return result
}

export function parseMaxAge(cacheControl: string | null): number | null {
  const value = parseCacheControl(cacheControl).get('max-age')
  return typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : null
}

export function isCompressedEncoding(value: string | null): boolean {
  if (!value) return false
  return /(?:gzip|br|brotli|deflate|zstd|compress)/i.test(value)
}

export function isTextMimeType(mimeType: string): boolean {
  const mime = mimeType.toLowerCase().split(';')[0]?.trim() ?? ''
  return (
    mime.startsWith('text/') ||
    mime === 'application/json' ||
    mime.endsWith('+json') ||
    mime === 'application/xml' ||
    mime.endsWith('+xml') ||
    mime === 'application/javascript' ||
    mime === 'application/x-javascript' ||
    mime === 'application/ecmascript' ||
    mime === 'application/graphql' ||
    mime === 'application/x-www-form-urlencoded' ||
    mime === 'application/sql' ||
    mime === 'application/yaml' ||
    mime === 'application/x-yaml' ||
    mime === 'image/svg+xml'
  )
}

export function isBinaryMimeType(mimeType: string): boolean {
  const mime = mimeType.toLowerCase().split(';')[0]?.trim() ?? ''
  if (!mime) return false
  if (isTextMimeType(mime)) return false
  return (
    mime.startsWith('image/') ||
    mime.startsWith('audio/') ||
    mime.startsWith('video/') ||
    mime.startsWith('font/') ||
    mime.startsWith('application/font') ||
    mime === 'application/octet-stream' ||
    mime === 'application/pdf' ||
    mime === 'application/zip' ||
    mime === 'application/gzip' ||
    mime === 'application/wasm'
  )
}

export function parseAuthScheme(value: string | null): string | null {
  if (!value) return null
  const match = /^\s*([a-z][a-z0-9_-]*)\b/i.exec(value)
  return match?.[1]?.toLowerCase() ?? null
}

export function parseCookieHeader(value: string): Array<{ name: string; value: string }> {
  const result: Array<{ name: string; value: string }> = []
  for (const part of value.split(';')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const index = trimmed.indexOf('=')
    if (index <= 0) continue
    result.push({
      name: trimmed.slice(0, index).trim(),
      value: trimmed.slice(index + 1).trim(),
    })
  }
  return result
}

export function parseSetCookieHeader(value: string): NormalizedCookie | null {
  const parts = value.split(';')
  const first = parts.shift()?.trim() ?? ''
  const equals = first.indexOf('=')
  if (equals <= 0) return null
  const name = first.slice(0, equals).trim()
  const cookieValue = first.slice(equals + 1).trim()
  let domain: string | null = null
  let path: string | null = null
  let expires: string | null = null
  let httpOnly = false
  let secure = false
  let sameSite: string | null = null
  for (const attribute of parts) {
    const trimmed = attribute.trim()
    if (!trimmed) continue
    const split = trimmed.indexOf('=')
    const attrName = (split === -1 ? trimmed : trimmed.slice(0, split)).trim().toLowerCase()
    const attrValue = split === -1 ? '' : trimmed.slice(split + 1).trim()
    if (attrName === 'domain') domain = attrValue || null
    else if (attrName === 'path') path = attrValue || null
    else if (attrName === 'expires') expires = attrValue || null
    else if (attrName === 'httponly') httpOnly = true
    else if (attrName === 'secure') secure = true
    else if (attrName === 'samesite') sameSite = attrValue || null
  }
  return {
    name,
    value: cookieValue,
    domain,
    path,
    expires,
    httpOnly,
    secure,
    sameSite,
    session: !expires,
    sensitive: isSensitiveCookieName(name),
    attributesKnown: true,
  }
}

export function headerValueLooksSecret(value: string): boolean {
  return (
    /(?:bearer|basic|digest|token)\s+[A-Za-z0-9._~+/=-]{12,}/i.test(value) ||
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/.test(value) ||
    /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/.test(value)
  )
}

export function headerToNormalized(header: { name: string; value: string }): NormalizedHeader {
  return {
    name: header.name,
    value: header.value,
    sensitive: isSensitiveHeaderName(header.name) || headerValueLooksSecret(header.value),
  }
}

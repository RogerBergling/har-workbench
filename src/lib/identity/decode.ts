import type { OidcJwt } from './types'

export function decodeBase64(value: string): Uint8Array {
  const compact = value.replace(/[\r\n\t]/g, '').trim()
  const toBinary = (input: string): Uint8Array => {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/')
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
    const binary = atob(padded)
    const bytes = new Uint8Array(binary.length)
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index)
    }
    return bytes
  }
  try {
    return toBinary(compact.replace(/\s+/g, ''))
  } catch {
    // Some form decoders turn an unescaped base64 '+' into a space.
    return toBinary(compact.replace(/ /g, '+').replace(/\s+/g, ''))
  }
}

async function inflate(bytes: Uint8Array, format: 'deflate' | 'deflate-raw'): Promise<Uint8Array> {
  const stream = new Blob([bytes as BlobPart]).stream().pipeThrough(new DecompressionStream(format))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

export interface DecodedSamlPayload {
  xml: string
  compression: 'deflate' | 'raw-deflate' | 'none'
  bytes: number
}

function looksLikeXml(text: string): boolean {
  const trimmed = text.replace(/^\uFEFF/, '').trimStart()
  return trimmed.startsWith('<')
}

export async function decodeSamlPayload(value: string): Promise<DecodedSamlPayload> {
  const bytes = decodeBase64(value)
  const decoder = new TextDecoder('utf-8', { fatal: false })
  const rawText = decoder.decode(bytes)
  if (looksLikeXml(rawText)) {
    return { xml: rawText, compression: 'none', bytes: bytes.length }
  }
  const formats: Array<'deflate-raw' | 'deflate'> = ['deflate-raw', 'deflate']
  for (const format of formats) {
    try {
      const inflated = await inflate(bytes, format)
      const text = decoder.decode(inflated)
      if (looksLikeXml(text)) {
        return {
          xml: text,
          compression: format === 'deflate-raw' ? 'raw-deflate' : 'deflate',
          bytes: inflated.length,
        }
      }
    } catch {
      // Try the next DEFLATE variant.
    }
  }
  throw new Error('The SAML message could not be decoded as base64 XML or DEFLATE-compressed XML.')
}

/** Parses query values without converting literal '+' to space. */
export function rawQueryParams(url: string): Record<string, string> {
  const start = url.indexOf('?')
  if (start < 0) return {}
  const raw = url.slice(start + 1).split('#')[0] ?? ''
  const result: Record<string, string> = {}
  for (const pair of raw.split('&')) {
    if (!pair) continue
    const separator = pair.indexOf('=')
    if (separator < 0) continue
    const rawKey = pair.slice(0, separator)
    const rawValue = pair.slice(separator + 1)
    try {
      result[decodeURIComponent(rawKey)] = decodeURIComponent(rawValue)
    } catch {
      result[rawKey] = rawValue
    }
  }
  return result
}

export function queryParams(url: string): Record<string, string> {
  const result: Record<string, string> = {}
  try {
    const parsed = new URL(url, 'https://local.invalid')
    for (const [key, value] of parsed.searchParams) result[key] = value
  } catch {
    // Fall back to raw query parsing.
  }
  return result
}

export function parseFormEncoded(text: string, plusAsSpace = true): Record<string, string> {
  const result: Record<string, string> = {}
  for (const pair of text.split('&')) {
    if (!pair) continue
    const separator = pair.indexOf('=')
    const rawKey = separator < 0 ? pair : pair.slice(0, separator)
    const rawValue = separator < 0 ? '' : pair.slice(separator + 1)
    const decode = (value: string): string => {
      const prepared = plusAsSpace ? value.replace(/\+/g, ' ') : value
      try {
        return decodeURIComponent(prepared)
      } catch {
        return prepared
      }
    }
    result[decode(rawKey)] = decode(rawValue)
  }
  return result
}

export function decodeJwt(raw: string): OidcJwt {
  const empty: OidcJwt = {
    raw,
    header: {},
    payload: {},
    signaturePresent: false,
    decodeError: null,
  }
  const parts = raw.split('.')
  if (parts.length !== 3) {
    return {
      ...empty,
      decodeError:
        parts.length === 5
          ? 'Encrypted JWE token; cannot inspect claims without the decryption key.'
          : 'Not a compact JWS/JWT (expected three dot-separated parts).',
    }
  }
  try {
    const headerText = new TextDecoder().decode(decodeBase64(parts[0] ?? ''))
    const payloadText = new TextDecoder().decode(decodeBase64(parts[1] ?? ''))
    const header = JSON.parse(headerText) as unknown
    const payload = JSON.parse(payloadText) as unknown
    if (typeof header !== 'object' || header === null || Array.isArray(header)) {
      throw new Error('JWT header is not a JSON object.')
    }
    if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
      throw new Error('JWT payload is not a JSON object.')
    }
    return {
      raw,
      header: header as Record<string, unknown>,
      payload: payload as Record<string, unknown>,
      signaturePresent: Boolean(parts[2]),
      decodeError: null,
    }
  } catch (error) {
    return {
      ...empty,
      decodeError: error instanceof Error ? error.message : 'Could not decode JWT.',
    }
  }
}

export function parseJsonObject(text: string | null | undefined): Record<string, unknown> | null {
  if (!text) return null
  try {
    const parsed = JSON.parse(text) as unknown
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>
    }
  } catch {
    // Not JSON.
  }
  return null
}

export interface JwtInspection {
  header: Record<string, unknown> | null
  payload: Record<string, unknown> | null
  algorithm: string | null
  algorithmNone: boolean
  hasSignature: boolean
  expiresAt: number | null
  issuedAt: number | null
  expired: boolean | null
  malformed: boolean
}

export function looksLikeJwt(value: string): boolean {
  return /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/.test(value.trim())
}

function decodeBase64Url(value: string): string | null {
  try {
    const normalized = value.replace(/-/g, '+').replace(/_/g, '/')
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=')
    const binary = atob(padded)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return null
  }
}

function parseJsonObject(value: string | null): Record<string, unknown> | null {
  if (!value) return null
  try {
    const parsed: unknown = JSON.parse(value)
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

/** Inspects a JWT without verifying its signature. Verification requires a key. */
export function inspectJwt(token: string, now = Date.now()): JwtInspection | null {
  const trimmed = token.trim()
  if (trimmed.length > 16_384) return null
  const parts = trimmed.split('.')
  if (parts.length !== 3) return null
  const header = parseJsonObject(decodeBase64Url(parts[0] ?? ''))
  const payload = parseJsonObject(decodeBase64Url(parts[1] ?? ''))
  const alg = typeof header?.alg === 'string' ? header.alg : null
  const exp = typeof payload?.exp === 'number' ? payload.exp : null
  const iat = typeof payload?.iat === 'number' ? payload.iat : null
  return {
    header,
    payload,
    algorithm: alg,
    algorithmNone: alg?.toLowerCase() === 'none',
    hasSignature: (parts[2] ?? '').length > 0,
    expiresAt: exp !== null ? exp * 1000 : null,
    issuedAt: iat !== null ? iat * 1000 : null,
    expired: exp !== null ? exp * 1000 <= now : null,
    malformed: header === null || payload === null,
  }
}

export function bearerToken(value: string | null): string | null {
  if (!value) return null
  const match = /^\s*bearer\s+(.+)$/i.exec(value)
  return match?.[1]?.trim() ?? null
}

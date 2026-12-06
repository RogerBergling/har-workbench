const SENSITIVE_QUERY_NAME =
  /^(?:access_?token|refresh_?token|id_?token|auth|authorization|api_?key|apikey|key|secret|client_?secret|password|passwd|pwd|session|session_?id|sid|jwt|token|code|signature|sig|x-amz-signature|x-amz-credential|credential)$/i

export function isSensitiveName(name: string): boolean {
  return SENSITIVE_QUERY_NAME.test(name.trim())
}

export function safeParseUrl(value: string, base?: string): URL | null {
  try {
    return base ? new URL(value, base) : new URL(value)
  } catch {
    return null
  }
}

/** Only HTTP(S) URLs are safe to offer as external links. */
export function safeExternalHref(value: string): string | null {
  const parsed = safeParseUrl(value)
  if (!parsed) return null
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null
  return parsed.href
}

/**
 * Returns a display URL with the values of likely-secret query parameters
 * masked, while keeping the names so troubleshooting remains possible.
 */
export function maskUrlSecrets(value: string): string {
  const parsed = safeParseUrl(value)
  if (!parsed) return value
  for (const [name] of parsed.searchParams) {
    const values = parsed.searchParams.getAll(name)
    if (!isSensitiveName(name)) continue
    parsed.searchParams.delete(name)
    for (const item of values) {
      parsed.searchParams.append(name, item.length > 0 ? '[redacted]' : '')
    }
  }
  if (parsed.username || parsed.password) {
    parsed.username = '[redacted]'
    parsed.password = '[redacted]'
  }
  return parsed.href
}

/** Removes query values entirely for reports that may be shared. */
export function sanitizeUrlForReport(value: string): string {
  const parsed = safeParseUrl(value)
  if (!parsed) return value.split('?')[0] ?? value
  parsed.username = ''
  parsed.password = ''
  const names = [...new Set(parsed.searchParams.keys())]
  for (const name of [...parsed.searchParams.keys()]) parsed.searchParams.delete(name)
  for (const name of names) parsed.searchParams.append(name, '[redacted]')
  return parsed.href
}

export function shortPath(pathname: string, max = 90): string {
  if (pathname.length <= max) return pathname
  const head = Math.ceil((max - 3) / 2)
  const tail = Math.floor((max - 3) / 2)
  return `${pathname.slice(0, head)}...${pathname.slice(-tail)}`
}

export function decodeBase64ToText(input: string, maxChars = 1_000_000): string | null {
  if (input.length > maxChars * 2) return null
  try {
    const normalized = input.replace(/\s+/g, '')
    const binary = atob(normalized)
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i)
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return null
  }
}

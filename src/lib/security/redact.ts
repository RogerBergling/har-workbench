import type {
  HarDocument,
  NormalizedCookie,
  NormalizedEntry,
  NormalizedHeader,
} from '../har/types'
import { isSensitiveHeaderName } from '../http'
import { registrableDomain } from '../domain'
import { isSensitiveName, safeParseUrl } from '../url'

export interface RedactionOptions {
  removeAuthHeaders: boolean
  removeCookies: boolean
  redactQueryValues: boolean
  removeBodies: boolean
  maskBodySecrets: boolean
  maskPersonalData: boolean
  anonymizeHosts: boolean
  stripServerIps: boolean
}

export const DEFAULT_REDACTION_OPTIONS: RedactionOptions = {
  removeAuthHeaders: true,
  removeCookies: true,
  redactQueryValues: true,
  removeBodies: false,
  maskBodySecrets: true,
  maskPersonalData: true,
  anonymizeHosts: false,
  stripServerIps: true,
}

const SECRET_PATTERNS: Array<{ regex: RegExp; replacement: string }> = [
  {
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
    replacement: '[redacted-private-key]',
  },
  { regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, replacement: '[redacted-aws-key]' },
  {
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/g,
    replacement: '[redacted-github-token]',
  },
  { regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: '[redacted-slack-token]' },
  { regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g, replacement: '[redacted-stripe-key]' },
  { regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, replacement: '[redacted-google-key]' },
  {
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replacement: '[redacted-jwt]',
  },
  { regex: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi, replacement: 'Bearer [redacted]' },
  {
    regex: /\b([a-z][a-z0-9+.-]*:\/\/)[^/\s:@]+:[^/\s@]+@/gi,
    replacement: '$1[redacted]@',
  },
  {
    regex: /([?&](?:access_?token|refresh_?token|id_?token|api_?key|token|password|secret|signature|sig|code)=)[^&\s"'<>]+/gi,
    replacement: '$1[redacted]',
  },
  {
    regex: /(["']?(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|authorization|jwt)["']?\s*[:=]\s*["']?)[^"',}\s&]+/gi,
    replacement: '$1[redacted]',
  },
]

const SECRET_KEYS =
  /^(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|token|authorization|session|session[_-]?id|sid|jwt|private[_-]?key|credit[_-]?card|card[_-]?number|ssn)$/i

function luhnValid(value: string): boolean {
  const digits = value.replace(/\D/g, '')
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let double = false
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48
    if (double) {
      digit *= 2
      if (digit > 9) digit -= 9
    }
    sum += digit
    double = !double
  }
  return sum % 10 === 0
}

function maskPii(text: string): string {
  return text
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b/gi, '[redacted-email]')
    .replace(/\b\d(?:[ -]?\d){12,18}\b/g, (candidate) =>
      luhnValid(candidate) ? '[redacted-card]' : candidate,
    )
    .replace(/\b\d{3}-\d{2}-\d{4}\b/g, '[redacted-ssn]')
}

function maskSecrets(text: string): string {
  let result = text
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0
    result = result.replace(pattern.regex, pattern.replacement)
  }
  return result
}

export function redactText(text: string, options: RedactionOptions): string {
  if (!options.maskBodySecrets && !options.maskPersonalData) return text
  let result = text
  if (options.maskBodySecrets) result = maskSecrets(result)
  if (options.maskPersonalData) result = maskPii(result)
  return result
}

function redactJsonBody(text: string, options: RedactionOptions): string {
  let parsed: unknown
  try {
    parsed = JSON.parse(text) as unknown
  } catch {
    return redactText(text, options)
  }
  const stack: Array<{ value: unknown; depth: number }> = [{ value: parsed, depth: 0 }]
  while (stack.length > 0) {
    const current = stack.pop()
    if (!current || current.depth > 12) continue
    if (Array.isArray(current.value)) {
      for (const [index, item] of current.value.entries()) {
        if (typeof item === 'string') {
          current.value[index] = redactText(item, options)
        } else {
          stack.push({ value: item, depth: current.depth + 1 })
        }
      }
      continue
    }
    if (typeof current.value !== 'object' || current.value === null) continue
    const record = current.value as Record<string, unknown>
    for (const [key, value] of Object.entries(record)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue
      if (SECRET_KEYS.test(key) || isSensitiveName(key)) {
        if (typeof value === 'string' || typeof value === 'number') {
          record[key] = '[redacted]'
        }
      } else if (typeof value === 'string') {
        record[key] = redactText(value, options)
      } else if (typeof value === 'object' && value !== null) {
        stack.push({ value, depth: current.depth + 1 })
      }
    }
  }
  return JSON.stringify(parsed)
}

function redactFormBody(text: string, options: RedactionOptions): string {
  const params = new URLSearchParams(text)
  for (const [name, value] of [...params.entries()]) {
    if (isSensitiveName(name)) {
      params.set(name, '[redacted]')
    } else {
      params.set(name, redactText(value, options))
    }
  }
  return params.toString()
}

export function redactBody(text: string, mimeType: string, options: RedactionOptions): string {
  const mime = mimeType.toLowerCase()
  if (mime === 'application/json' || mime.endsWith('+json')) {
    return redactJsonBody(text, options)
  }
  if (mime === 'application/x-www-form-urlencoded') {
    return redactFormBody(text, options)
  }
  return redactText(text, options)
}

function encodeBase64(text: string): string {
  const bytes = new TextEncoder().encode(text)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function decodeBase64(text: string): string | null {
  try {
    const binary = atob(text.replace(/\s+/g, ''))
    const bytes = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return null
  }
}

function isTextMime(mimeType: string): boolean {
  const mime = mimeType.toLowerCase()
  return (
    mime.startsWith('text/') ||
    mime.includes('json') ||
    mime.includes('xml') ||
    mime.includes('javascript') ||
    mime.includes('ecmascript') ||
    mime.includes('x-www-form-urlencoded') ||
    mime === 'image/svg+xml'
  )
}

interface HostMap {
  domains: Map<string, string>
  hosts: Map<string, string>
}

function buildHostMap(entries: NormalizedEntry[]): HostMap {
  const hosts = new Set<string>()
  for (const entry of entries) {
    const parsed = safeParseUrl(entry.url)
    if (parsed?.hostname) hosts.add(parsed.hostname.toLowerCase())
  }
  const domainMap = new Map<string, string>()
  const hostMap = new Map<string, string>()
  const sortedHosts = [...hosts].sort()
  let site = 1
  for (const host of sortedHosts) {
    const domain = registrableDomain(host)
    if (!domainMap.has(domain)) {
      domainMap.set(domain, `site-${site}.example`)
      site += 1
    }
    const mappedDomain = domainMap.get(domain) ?? `site-${site}.example`
    if (host === domain) {
      hostMap.set(host, mappedDomain)
    } else {
      const prefix = host.slice(0, host.length - domain.length).replace(/\.$/, '')
      hostMap.set(host, `${prefix}.${mappedDomain}`)
    }
  }
  return { domains: domainMap, hosts: hostMap }
}

function anonymizeHostname(host: string, map: HostMap): string {
  if (!host) return host
  const normalized = host.toLowerCase().replace(/^\./, '')
  const mappedHost = map.hosts.get(host.toLowerCase()) ?? map.hosts.get(normalized)
  if (mappedHost) return mappedHost
  const mappedDomain = map.domains.get(registrableDomain(normalized))
  return mappedDomain ?? host
}

function redactUrl(
  raw: string,
  base: string | undefined,
  options: RedactionOptions,
  hostMap: HostMap,
): string {
  const parsed = safeParseUrl(raw, base)
  if (!parsed) return redactText(raw, options)
  parsed.username = ''
  parsed.password = ''
  if (options.anonymizeHosts) parsed.hostname = anonymizeHostname(parsed.hostname, hostMap)
  for (const name of [...parsed.searchParams.keys()]) {
    const values = parsed.searchParams.getAll(name)
    parsed.searchParams.delete(name)
    for (const value of values) {
      if (options.redactQueryValues || isSensitiveName(name)) {
        parsed.searchParams.append(name, value.length > 0 ? '[redacted]' : '')
      } else {
        parsed.searchParams.append(name, redactText(value, options))
      }
    }
  }
  if (options.redactQueryValues && parsed.hash.includes('=')) {
    parsed.hash = parsed.hash.replace(/([?&#][^=&#]+=)[^&#]*/g, '$1[redacted]')
  }
  return parsed.href
}

function redactHeader(
  header: NormalizedHeader,
  entry: NormalizedEntry,
  options: RedactionOptions,
  hostMap: HostMap,
): NormalizedHeader | null {
  const name = header.name.trim()
  const lower = name.toLowerCase()
  if (options.removeCookies && (lower === 'cookie' || lower === 'set-cookie')) return null
  if (
    options.removeAuthHeaders &&
    lower !== 'cookie' &&
    lower !== 'set-cookie' &&
    isSensitiveHeaderName(name)
  ) {
    return null
  }
  if (lower === 'host' && options.anonymizeHosts) {
    return { ...header, value: anonymizeHostname(header.value, hostMap) }
  }
  const urlHeaders = new Set([
    'location',
    'referer',
    'referrer',
    'origin',
    'access-control-allow-origin',
    'content-location',
  ])
  if (urlHeaders.has(lower) && header.value !== '*') {
    return {
      ...header,
      value: redactUrl(header.value, entry.url, options, hostMap),
    }
  }
  return {
    ...header,
    value: redactText(header.value, options),
  }
}

function redactCookie(
  cookie: NormalizedCookie,
  options: RedactionOptions,
  hostMap: HostMap,
): NormalizedCookie {
  return {
    ...cookie,
    value: options.removeCookies ? '[redacted]' : redactText(cookie.value, options),
    domain:
      cookie.domain && options.anonymizeHosts
        ? anonymizeHostname(cookie.domain, hostMap)
        : cookie.domain,
  }
}

function redactBodyText(
  text: string,
  mimeType: string,
  encoding: string | null,
  options: RedactionOptions,
): { text: string | undefined; encoding: string | undefined } {
  if (options.removeBodies) return { text: '[redacted]', encoding: undefined }
  if (!isTextMime(mimeType)) return { text: undefined, encoding: undefined }
  if (encoding?.toLowerCase() === 'base64') {
    const decoded = decodeBase64(text)
    if (decoded === null) return { text: undefined, encoding: undefined }
    return {
      text: encodeBase64(redactBody(decoded, mimeType, options)),
      encoding: 'base64',
    }
  }
  return { text: redactBody(text, mimeType, options), encoding: encoding ?? undefined }
}

export interface RedactedHar {
  log: {
    version: string
    creator: { name: string; version: string }
    browser?: { name: string; version: string }
    pages: Array<{
      id: string
      title: string
      startedDateTime: string
      pageTimings: { onContentLoad?: number; onLoad?: number }
    }>
    entries: Array<Record<string, unknown>>
  }
}

function timingObject(entry: NormalizedEntry): Record<string, number> {
  const timings: Record<string, number> = {}
  for (const key of ['blocked', 'dns', 'connect', 'send', 'wait', 'receive', 'ssl'] as const) {
    const value = entry.timings[key]
    if (value !== null) timings[key] = value
  }
  return timings
}

export function redactHar(
  document: HarDocument,
  overrides: Partial<RedactionOptions> = {},
): RedactedHar {
  const options: RedactionOptions = { ...DEFAULT_REDACTION_OPTIONS, ...overrides }
  const hostMap = buildHostMap(document.entries)

  const entries: Array<Record<string, unknown>> = document.entries.map((entry) => {
    const requestHeaders = entry.request.headers
      .map((header) => redactHeader(header, entry, options, hostMap))
      .filter((header): header is NormalizedHeader => header !== null)
    const responseHeaders = entry.response.headers
      .map((header) => redactHeader(header, entry, options, hostMap))
      .filter((header): header is NormalizedHeader => header !== null)
    const requestUrl = redactUrl(entry.url, undefined, options, hostMap)
    const parsedUrl = safeParseUrl(requestUrl)
    const queryString = parsedUrl
      ? [...parsedUrl.searchParams.entries()].map(([name, value]) => ({ name, value }))
      : entry.query.map((query) => ({ name: query.name, value: '[redacted]' }))

    const postData = entry.request.postData
    let redactedPostData: Record<string, unknown> | undefined
    if (postData) {
      const body = postData.text
        ? redactBodyText(postData.text, postData.mimeType, postData.encoding, options)
        : null
      redactedPostData = {
        mimeType: postData.mimeType,
        ...(body?.text !== undefined ? { text: body.text } : {}),
        ...(body?.encoding ? { encoding: body.encoding } : {}),
        ...(options.removeBodies
          ? {}
          : {
              params: postData.params.map((param) => ({
                name: param.name,
                value: isSensitiveName(param.name)
                  ? '[redacted]'
                  : redactText(param.value, options),
                ...(param.fileName ? { fileName: param.fileName } : {}),
                ...(param.contentType ? { contentType: param.contentType } : {}),
              })),
            }),
      }
    }

    const content = entry.response.content
    const body = content.text
      ? redactBodyText(content.text, content.mimeType, content.encoding, options)
      : null
    const redactedContent = {
      size: content.size,
      mimeType: content.mimeType,
      ...(body?.text !== undefined ? { text: body.text } : {}),
      ...(body?.encoding ? { encoding: body.encoding } : {}),
      ...(content.compression !== null ? { compression: content.compression } : {}),
    }

    const timings = timingObject(entry)
    const redirectUrl = entry.response.redirectUrl
      ? redactUrl(entry.response.redirectUrl, entry.url, options, hostMap)
      : ''
    const wsMessages = entry.websocketMessages.map((message) => ({
      type: message.type,
      ...(message.timeMs !== null ? { time: message.timeMs } : {}),
      ...(message.opcode !== null ? { opcode: message.opcode } : {}),
      data: options.removeBodies
        ? '[redacted]'
        : redactText(message.dataPreview, options),
    }))

    return {
      pageref: entry.pageRef ?? undefined,
      startedDateTime:
        entry.startedAtMs !== null
          ? new Date(entry.startedAtMs).toISOString()
          : document.importedAt,
      time: entry.durationMs,
      request: {
        method: entry.method,
        url: requestUrl,
        httpVersion: entry.httpVersion,
        cookies: options.removeCookies
          ? []
          : entry.request.cookies.map((cookie) => redactCookie(cookie, options, hostMap)),
        headers: requestHeaders.map((header) => ({ name: header.name, value: header.value })),
        queryString,
        ...(redactedPostData ? { postData: redactedPostData } : {}),
        headersSize: entry.request.headersSize,
        bodySize: entry.request.bodySize,
      },
      response: {
        status: entry.status,
        statusText: entry.statusText,
        httpVersion: entry.httpVersion,
        cookies: options.removeCookies
          ? []
          : entry.response.cookies.map((cookie) => redactCookie(cookie, options, hostMap)),
        headers: responseHeaders.map((header) => ({ name: header.name, value: header.value })),
        content: redactedContent,
        redirectURL: redirectUrl,
        headersSize: entry.response.headersSize,
        bodySize: entry.response.bodySize,
        ...(entry.error
          ? { _error: redactText(entry.error, options) }
          : {}),
      },
      cache: {},
      timings,
      ...(entry.serverIPAddress && !options.stripServerIps && !options.anonymizeHosts
        ? { serverIPAddress: entry.serverIPAddress }
        : {}),
      ...(entry.connection ? { connection: entry.connection } : {}),
      _resourceType: entry.resourceType,
      _transferSize: entry.sizes.transferBytes,
      ...(entry.cache.fromCache ? { _fromCache: entry.cache.fromCache } : {}),
      ...(entry.priority ? { _priority: entry.priority } : {}),
      ...(entry.error
        ? { _error: redactText(entry.error, options) }
        : {}),
      ...(entry.initiator
        ? {
            _initiator: {
              type: entry.initiator.type,
              ...(entry.initiator.url
                ? { url: redactUrl(entry.initiator.url, entry.url, options, hostMap) }
                : {}),
              ...(entry.initiator.lineNumber !== null
                ? { lineNumber: entry.initiator.lineNumber }
                : {}),
            },
          }
        : {}),
      ...(wsMessages.length > 0 ? { _webSocketMessages: wsMessages } : {}),
    }
  })

  return {
    log: {
      version: '1.2',
      creator: {
        name: document.creator.name || 'HAR Workbench',
        version: document.creator.version || 'redacted',
      },
      ...(document.browser ? { browser: { name: document.browser, version: '' } } : {}),
      pages: document.pages.map((page) => ({
        id: page.id,
        title:
          options.maskPersonalData || options.maskBodySecrets
            ? redactText(page.title, options)
            : page.title,
        startedDateTime:
          page.startedAtMs !== null ? new Date(page.startedAtMs).toISOString() : document.importedAt,
        pageTimings: {
          ...(page.onContentLoadMs !== null
            ? { onContentLoad: page.onContentLoadMs }
            : {}),
          ...(page.onLoadMs !== null ? { onLoad: page.onLoadMs } : {}),
        },
      })),
      entries,
    },
  }
}

import type { BodyKind, NormalizedEntry, NormalizedHeader } from '../har/types'
import { decodedBody, decodedPostData } from '../content'
import { headerValueLooksSecret, isSensitiveCookieName, isSensitiveHeaderName } from '../http'
import { isSensitiveName, safeParseUrl } from '../url'
import { inspectJwt, looksLikeJwt } from './jwt'

export type SecretSeverity = 'critical' | 'warning' | 'info'
export type SecretCategory = 'credential' | 'token' | 'key' | 'pii' | 'cookie'
export type SecretLocation =
  | 'request-header'
  | 'response-header'
  | 'cookie'
  | 'query'
  | 'request-body'
  | 'response-body'
  | 'url'

export interface JwtMeta {
  algorithm: string | null
  algorithmNone: boolean
  expiresAt: number | null
  expired: boolean | null
  hasSignature: boolean
}

export interface SecretFinding {
  id: string
  kind: string
  label: string
  severity: SecretSeverity
  category: SecretCategory
  entryId: number
  location: SecretLocation
  field: string
  /** Raw value stays in memory for explicit local reveal; never serialized in reports. */
  rawValue: string
  maskedValue: string
  hint: string | null
  jwt: JwtMeta | null
  piiType: 'email' | 'card' | 'ssn' | null
}

export interface SecretKindAggregate {
  label: string
  severity: SecretSeverity
  category: SecretCategory
  count: number
}

export interface SecretsResult {
  findings: SecretFinding[]
  kindCounts: Record<string, SecretKindAggregate>
  severityCounts: Record<SecretSeverity, number>
  pii: {
    emails: number
    cards: number
    ssns: number
  }
  total: number
  scannedEntries: number
  truncatedEntries: number
}

interface ScanTarget {
  text: string
  mimeType: string
  kind: BodyKind
}

interface AddOptions {
  entry: NormalizedEntry
  kind: string
  label: string
  severity: SecretSeverity
  category: SecretCategory
  location: SecretLocation
  field: string
  value: string
  hint?: string | null
  jwt?: JwtMeta | null
  piiType?: 'email' | 'card' | 'ssn' | null
}

interface ValuePattern {
  kind: string
  label: string
  severity: SecretSeverity
  category: SecretCategory
  regex: RegExp
  hint: string
}

const MAX_FINDINGS = 500

const VALUE_PATTERNS: ValuePattern[] = [
  {
    kind: 'private-key',
    label: 'Private key material',
    severity: 'critical',
    category: 'key',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{20,}?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
    hint: 'Private keys in a HAR should be considered compromised. Rotate them.',
  },
  {
    kind: 'aws-access-key',
    label: 'AWS access key ID',
    severity: 'critical',
    category: 'key',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    hint: 'Rotate the access key and review CloudTrail for use.',
  },
  {
    kind: 'github-token',
    label: 'GitHub token',
    severity: 'critical',
    category: 'token',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/g,
    hint: 'Revoke the token in GitHub settings and audit its activity.',
  },
  {
    kind: 'slack-token',
    label: 'Slack token',
    severity: 'critical',
    category: 'token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    hint: 'Revoke the token and review workspace audit logs.',
  },
  {
    kind: 'stripe-key',
    label: 'Stripe live key',
    severity: 'critical',
    category: 'key',
    regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b/g,
    hint: 'Roll the Stripe key immediately and inspect payment activity.',
  },
  {
    kind: 'google-api-key',
    label: 'Google API key',
    severity: 'warning',
    category: 'key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    hint: 'Restrict the key by referrer/IP and rotate it if it is not public by design.',
  },
  {
    kind: 'url-credentials',
    label: 'Username or password in URL',
    severity: 'critical',
    category: 'credential',
    regex: /\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^/\s@]+@/gi,
    hint: 'Credentials in URLs leak through logs, history and referrers.',
  },
]

const SENSITIVE_JSON_KEYS =
  /^(?:password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|token|authorization|session|session[_-]?id|sid|jwt|private[_-]?key|credit[_-]?card|card[_-]?number|ssn)$/i

function maskValue(value: string, kind: string): string {
  const trimmed = value.trim()
  if (trimmed.length === 0) return '[empty]'
  if (kind === 'email' || kind === 'pii-email') {
    const at = trimmed.indexOf('@')
    if (at > 0) {
      const domain = trimmed.slice(at + 1)
      return `${trimmed.slice(0, 1)}***@${domain}`
    }
  }
  if (kind === 'pii-card') return `**** **** **** ${trimmed.replace(/\D/g, '').slice(-4)}`
  if (kind === 'pii-ssn') return `***-**-${trimmed.slice(-4)}`
  if (looksLikeJwt(trimmed)) return `${trimmed.slice(0, 10)}...${trimmed.slice(-6)}`
  if (trimmed.length <= 8) return `${trimmed.slice(0, 2)}...`
  return `${trimmed.slice(0, 4)}...${trimmed.slice(-4)}`
}

function addFinding(ctx: SecretsResult, seen: Set<string>, options: AddOptions): void {
  const raw = options.value
  if (!raw || raw.length === 0) return
  const identity = `${options.entry.id}|${options.location}|${options.field}|${raw}`
  if (seen.has(identity)) return
  seen.add(identity)

  ctx.total += 1
  ctx.severityCounts[options.severity] += 1
  const existing = ctx.kindCounts[options.kind]
  if (existing) {
    existing.count += 1
  } else {
    ctx.kindCounts[options.kind] = {
      label: options.label,
      severity: options.severity,
      category: options.category,
      count: 1,
    }
  }
  if (ctx.findings.length >= MAX_FINDINGS) return
  ctx.findings.push({
    id: `${options.entry.id}-${options.location}-${options.kind}-${ctx.findings.length}`,
    kind: options.kind,
    label: options.label,
    severity: options.severity,
    category: options.category,
    entryId: options.entry.id,
    location: options.location,
    field: options.field,
    rawValue: raw,
    maskedValue: maskValue(raw, options.kind),
    hint: options.hint ?? null,
    jwt: options.jwt ?? null,
    piiType: options.piiType ?? null,
  })
}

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

function addJwt(
  ctx: SecretsResult,
  seen: Set<string>,
  entry: NormalizedEntry,
  location: SecretLocation,
  field: string,
  token: string,
  now: number,
): void {
  if (!looksLikeJwt(token)) return
  const inspection = inspectJwt(token, now)
  if (!inspection) return
  const danger =
    inspection.algorithmNone || inspection.expired === false || inspection.expired === null
  const severity: SecretSeverity = inspection.expired === true ? 'warning' : danger ? 'critical' : 'warning'
  const hint = inspection.algorithmNone
    ? 'This JWT advertises alg=none. Treat it as forged or dangerously misconfigured.'
    : inspection.expired === true
      ? 'The JWT is already expired. Sentry traces may simply show a stale-token auth failure.'
      : 'A bearer JWT is present in the capture. Treat the file as a credential dump.'
  addFinding(ctx, seen, {
    entry,
    kind: 'jwt',
    label: inspection.expired === true ? 'Expired JSON Web Token' : 'JSON Web Token',
    severity,
    category: 'token',
    location,
    field,
    value: token,
    hint,
    jwt: {
      algorithm: inspection.algorithm,
      algorithmNone: inspection.algorithmNone,
      expiresAt: inspection.expiresAt,
      expired: inspection.expired,
      hasSignature: inspection.hasSignature,
    },
  })
}

function scanStructuredFields(
  ctx: SecretsResult,
  seen: Set<string>,
  entry: NormalizedEntry,
  location: SecretLocation,
  fields: Array<{ name: string; value: string }>,
  now: number,
): void {
  for (const field of fields) {
    if (!field.value) continue
    if (isSensitiveName(field.name) || SENSITIVE_JSON_KEYS.test(field.name)) {
      addFinding(ctx, seen, {
        entry,
        kind: 'named-secret',
        label: `Sensitive field "${field.name}"`,
        severity: 'warning',
        category: 'credential',
        location,
        field: field.name,
        value: field.value,
        hint: 'Field names like token, password and api_key usually contain live credentials.',
      })
    }
    addJwt(ctx, seen, entry, location, field.name, field.value, now)
  }
}

function scanJson(
  ctx: SecretsResult,
  seen: Set<string>,
  entry: NormalizedEntry,
  location: SecretLocation,
  text: string,
  now: number,
): void {
  if (text.length > 1_500_000) return
  let parsed: unknown
  try {
    parsed = JSON.parse(text) as unknown
  } catch {
    return
  }
  const stack: Array<{ value: unknown; path: string; depth: number }> = [
    { value: parsed, path: '$', depth: 0 },
  ]
  while (stack.length > 0) {
    const current = stack.pop()
    if (!current || current.depth > 8) continue
    if (Array.isArray(current.value)) {
      for (const [index, item] of current.value.entries()) {
        stack.push({ value: item, path: `${current.path}[${index}]`, depth: current.depth + 1 })
      }
      continue
    }
    if (typeof current.value !== 'object' || current.value === null) continue
    for (const [key, value] of Object.entries(current.value)) {
      const path = `${current.path}.${key}`
      if (typeof value === 'string' || typeof value === 'number') {
        const stringValue = String(value)
        if (SENSITIVE_JSON_KEYS.test(key) || isSensitiveName(key)) {
          addFinding(ctx, seen, {
            entry,
            kind: 'named-secret',
            label: `Sensitive JSON field "${key}"`,
            severity: 'warning',
            category: 'credential',
            location,
            field: path,
            value: stringValue,
            hint: 'Review whether this value is a live credential before sharing the HAR.',
          })
        }
        addJwt(ctx, seen, entry, location, path, stringValue, now)
      } else if (typeof value === 'object' && value !== null) {
        stack.push({ value, path, depth: current.depth + 1 })
      }
    }
  }
}

function scanPii(
  ctx: SecretsResult,
  seen: Set<string>,
  entry: NormalizedEntry,
  location: SecretLocation,
  text: string,
): void {
  let samples = 0
  for (const match of text.matchAll(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b/gi)) {
    const value = match[0]
    if (!value) continue
    ctx.pii.emails += 1
    if (samples < 3) {
      addFinding(ctx, seen, {
        entry,
        kind: 'pii-email',
        label: 'Email address',
        severity: 'info',
        category: 'pii',
        location,
        field: 'body',
        value,
        hint: 'HAR captures often contain customer email addresses.',
        piiType: 'email',
      })
      samples += 1
    }
  }
  samples = 0
  for (const match of text.matchAll(/\b\d(?:[ -]?\d){12,18}\b/g)) {
    const value = match[0]
    if (!value || !luhnValid(value)) continue
    ctx.pii.cards += 1
    if (samples < 3) {
      addFinding(ctx, seen, {
        entry,
        kind: 'pii-card',
        label: 'Payment card number',
        severity: 'critical',
        category: 'pii',
        location,
        field: 'body',
        value,
        hint: 'A Luhn-valid card number was captured. Redact the HAR before sharing.',
        piiType: 'card',
      })
      samples += 1
    }
  }
  samples = 0
  for (const match of text.matchAll(/\b\d{3}-\d{2}-\d{4}\b/g)) {
    const value = match[0]
    if (!value) continue
    ctx.pii.ssns += 1
    if (samples < 3) {
      addFinding(ctx, seen, {
        entry,
        kind: 'pii-ssn',
        label: 'US Social Security number pattern',
        severity: 'critical',
        category: 'pii',
        location,
        field: 'body',
        value,
        hint: 'Treat this capture as containing regulated personal data.',
        piiType: 'ssn',
      })
      samples += 1
    }
  }
}

function scanText(
  ctx: SecretsResult,
  seen: Set<string>,
  entry: NormalizedEntry,
  location: SecretLocation,
  target: ScanTarget,
): void {
  for (const pattern of VALUE_PATTERNS) {
    pattern.regex.lastIndex = 0
    for (const match of target.text.matchAll(pattern.regex)) {
      const value = match[0]
      if (!value) continue
      if (pattern.kind === 'url-credentials') {
        const parsed = safeParseUrl(value.replace(/\/+$/, ''))
        if (!parsed || (!parsed.username && !parsed.password)) continue
      }
      addFinding(ctx, seen, {
        entry,
        kind: pattern.kind,
        label: pattern.label,
        severity: pattern.severity,
        category: pattern.category,
        location,
        field: 'text',
        value,
        hint: pattern.hint,
      })
    }
  }
  scanPii(ctx, seen, entry, location, target.text)
}

function headerShouldBeSkipped(name: string): boolean {
  const normalized = name.trim().toLowerCase()
  return normalized === 'cookie' || normalized === 'set-cookie'
}

function scanHeader(
  ctx: SecretsResult,
  seen: Set<string>,
  entry: NormalizedEntry,
  location: 'request-header' | 'response-header',
  header: NormalizedHeader,
  now: number,
): void {
  if (headerShouldBeSkipped(header.name) || !header.value) return
  if (isSensitiveHeaderName(header.name)) {
    const isAuthorization = /^(?:authorization|proxy-authorization)$/i.test(header.name)
    if (isAuthorization) {
      const jwt = /^\s*bearer\s+(.+)$/i.exec(header.value)?.[1]
      if (jwt && looksLikeJwt(jwt)) addJwt(ctx, seen, entry, location, header.name, jwt, now)
    }
    addFinding(ctx, seen, {
      entry,
      kind: isAuthorization ? 'authorization-header' : 'sensitive-header',
      label: isAuthorization ? 'Authorization header' : `Sensitive header "${header.name}"`,
      severity: 'warning',
      category: 'credential',
      location,
      field: header.name,
      value: header.value,
      hint: 'HAR files commonly leak bearer tokens and API keys through headers.',
    })
    return
  }
  if (!headerValueLooksSecret(header.value)) return
  scanText(ctx, seen, entry, location, {
    text: header.value,
    mimeType: 'text/plain',
    kind: 'text',
  })
}

function scanCookie(
  ctx: SecretsResult,
  seen: Set<string>,
  entry: NormalizedEntry,
  cookie: { name: string; value: string; sensitive: boolean },
  location: 'request' | 'response',
  now: number,
): void {
  if (!cookie.name) return
  addJwt(ctx, seen, entry, 'cookie', cookie.name, cookie.value, now)
  if (!cookie.sensitive && !isSensitiveCookieName(cookie.name)) return
  addFinding(ctx, seen, {
    entry,
    kind: 'session-cookie',
    label: location === 'request' ? 'Session cookie sent' : 'Cookie set by response',
    severity: 'info',
    category: 'cookie',
    location: 'cookie',
    field: `${cookie.name}${location === 'response' ? ' (Set-Cookie)' : ''}`,
    value: cookie.value,
    hint: 'Cookie values are authentication material. Remove them before sharing.',
  })
}

function bodyTarget(
  postData: { mimeType: string; kind: BodyKind; text: string | null; encoding: string | null; base64: boolean },
): { target: ScanTarget; truncated: boolean } | null {
  if (postData.text === null) return null
  const decoded = decodedPostData(postData, 1_000_000)
  if (decoded.text === null) return null
  return {
    target: { text: decoded.text, mimeType: postData.mimeType, kind: postData.kind },
    truncated: decoded.truncated,
  }
}

export function scanSecrets(entries: NormalizedEntry[], now = Date.now()): SecretsResult {
  const ctx: SecretsResult = {
    findings: [],
    kindCounts: {},
    severityCounts: { critical: 0, warning: 0, info: 0 },
    pii: { emails: 0, cards: 0, ssns: 0 },
    total: 0,
    scannedEntries: 0,
    truncatedEntries: 0,
  }
  const seen = new Set<string>()

  for (const entry of entries) {
    ctx.scannedEntries += 1
    const parsedUrl = safeParseUrl(entry.url)
    if (parsedUrl && (parsedUrl.username || parsedUrl.password)) {
      addFinding(ctx, seen, {
        entry,
        kind: 'url-credentials',
        label: 'Username or password in URL',
        severity: 'critical',
        category: 'credential',
        location: 'url',
        field: 'userinfo',
        value: `${parsedUrl.username}:${parsedUrl.password}`,
        hint: 'Remove embedded credentials from capture configuration.',
      })
    }

    for (const header of entry.request.headers) {
      scanHeader(ctx, seen, entry, 'request-header', header, now)
    }
    for (const header of entry.response.headers) {
      scanHeader(ctx, seen, entry, 'response-header', header, now)
    }
    for (const cookie of entry.request.cookies) {
      scanCookie(ctx, seen, entry, cookie, 'request', now)
    }
    for (const cookie of entry.response.cookies) {
      scanCookie(ctx, seen, entry, cookie, 'response', now)
    }

    scanStructuredFields(
      ctx,
      seen,
      entry,
      'query',
      entry.query.map((item) => ({ name: item.name, value: item.value })),
      now,
    )
    for (const item of entry.query) {
      if (item.value && headerValueLooksSecret(item.value)) {
        scanText(ctx, seen, entry, 'query', {
          text: item.value,
          mimeType: 'text/plain',
          kind: 'text',
        })
      }
    }

    const requestTarget = entry.request.postData
      ? bodyTarget({
          mimeType: entry.request.postData.mimeType,
          kind: entry.request.postData.kind,
          text: entry.request.postData.text,
          encoding: entry.request.postData.encoding,
          base64: entry.request.postData.base64,
        })
      : null
    if (requestTarget) {
      if (requestTarget.truncated) ctx.truncatedEntries += 1
      if (requestTarget.target.kind === 'json') {
        scanJson(ctx, seen, entry, 'request-body', requestTarget.target.text, now)
      }
      if (requestTarget.target.kind === 'form') {
        const params = new URLSearchParams(requestTarget.target.text)
        const fields = [...params.entries()].map(([name, value]) => ({ name, value }))
        scanStructuredFields(ctx, seen, entry, 'request-body', fields, now)
        scanText(ctx, seen, entry, 'request-body', {
          text: fields.map((field) => `${field.name}=${field.value}`).join('&'),
          mimeType: 'text/plain',
          kind: 'text',
        })
      } else {
        scanText(ctx, seen, entry, 'request-body', requestTarget.target)
      }
    }

    const decodedResponse = decodedBody(entry.response.content, 1_000_000)
    if (decodedResponse.text !== null) {
      const target: ScanTarget = {
        text: decodedResponse.text,
        mimeType: entry.response.content.mimeType,
        kind: entry.response.content.kind,
      }
      if (target.kind === 'json') {
        scanJson(ctx, seen, entry, 'response-body', target.text, now)
      }
      scanText(ctx, seen, entry, 'response-body', target)
      if (decodedResponse.truncated) ctx.truncatedEntries += 1
    }

    for (const message of entry.websocketMessages) {
      if (!message.dataPreview) continue
      scanText(ctx, seen, entry, 'response-body', {
        text: message.dataPreview,
        mimeType: 'text/plain',
        kind: 'text',
      })
    }
  }

  return ctx
}

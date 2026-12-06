import type { NormalizedEntry, NormalizedPage } from '../har/types'
import type {
  CookieStat,
  CorsFinding,
  CspSummary,
  HeaderCoverage,
  HstsSummary,
  SecurityAudit,
  TransportSummary,
} from '../analysis/types'
import { getHeaderValue, parseAuthScheme, parseCacheControl, parseMaxAge } from '../http'
import type { SecretsResult } from './secrets'

const HSTS_MIN_AGE = 15_552_000 // six months
const ACTIVE_MIXED_TYPES = new Set(['script', 'stylesheet', 'xhr', 'fetch', 'websocket'])

export function isDocumentEntry(entry: NormalizedEntry): boolean {
  return entry.resourceType === 'document' || entry.mimeType.includes('text/html')
}

interface ParsedCsp {
  directives: Map<string, string[]>
  raw: string
}

export function parseCsp(value: string): ParsedCsp {
  const directives = new Map<string, string[]>()
  for (const part of value.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean)
    const name = tokens.shift()?.toLowerCase()
    if (!name) continue
    directives.set(name, tokens.map((token) => token.toLowerCase()))
  }
  return { directives, raw: value }
}

function effectiveDirective(csp: ParsedCsp, name: string, fallback = 'default-src'): string[] | null {
  return csp.directives.get(name) ?? csp.directives.get(fallback) ?? null
}

export interface CspValueAnalysis {
  unsafeInline: boolean
  unsafeEval: boolean
  wildcard: boolean
  dataScripts: boolean
  missingObjectSrc: boolean
  missingBaseUri: boolean
  missingFrameAncestors: boolean
  missingScriptPolicy: boolean
  weak: boolean
}

export function analyzeCspValue(value: string): CspValueAnalysis {
  const csp = parseCsp(value)
  const script = effectiveDirective(csp, 'script-src')
  const scriptText = script?.join(' ') ?? ''
  const unsafeInline = scriptText.includes("'unsafe-inline'")
  const unsafeEval = scriptText.includes("'unsafe-eval'")
  const wildcard = script?.includes('*') ?? false
  const dataScripts = script?.includes('data:') ?? false
  const missingScriptPolicy = script === null || script.length === 0
  return {
    unsafeInline,
    unsafeEval,
    wildcard,
    dataScripts,
    missingObjectSrc: !csp.directives.has('object-src'),
    missingBaseUri: !csp.directives.has('base-uri'),
    missingFrameAncestors: !csp.directives.has('frame-ancestors'),
    missingScriptPolicy,
    weak:
      unsafeInline ||
      unsafeEval ||
      wildcard ||
      dataScripts ||
      missingScriptPolicy,
  }
}

interface HstsParse {
  maxAge: number | null
  includeSubDomains: boolean
  preload: boolean
}

export function parseHsts(value: string): HstsParse {
  const maxAge = /max-age\s*=\s*(\d+)/i.exec(value)
  return {
    maxAge: maxAge?.[1] ? Number(maxAge[1]) : null,
    includeSubDomains: /includeSubDomains/i.test(value),
    preload: /preload/i.test(value),
  }
}

function coverage(
  key: HeaderCoverage['key'],
  label: string,
  description: string,
  total: number,
  present: number,
  weak: number,
): HeaderCoverage {
  return {
    key,
    label,
    description,
    total,
    present,
    weak,
    rate: total > 0 ? present / total : 0,
  }
}

function aggregateCookies(entries: NormalizedEntry[]): CookieStat[] {
  const map = new Map<string, CookieStat>()
  for (const entry of entries) {
    for (const cookie of entry.response.cookies) {
      const domain = cookie.domain ?? entry.host
      const path = cookie.path ?? '/'
      const key = `${cookie.name}|${domain}|${path}`
      let stat = map.get(key)
      if (!stat) {
        stat = {
          name: cookie.name,
          domain,
          path,
          count: 0,
          missingSecure: 0,
          missingHttpOnly: 0,
          missingSameSite: 0,
          session: 0,
          sensitive: cookie.sensitive,
          attributesKnown: 0,
        }
        map.set(key, stat)
      }
      stat.count += 1
      stat.sensitive = stat.sensitive || cookie.sensitive
      if (cookie.attributesKnown) {
        stat.attributesKnown += 1
        if (!cookie.secure) stat.missingSecure += 1
        if (!cookie.httpOnly) stat.missingHttpOnly += 1
        if (!cookie.sameSite) stat.missingSameSite += 1
      }
      if (cookie.session) stat.session += 1
    }
  }
  return [...map.values()].sort((a, b) => b.count - a.count)
}

function isCacheableResponse(entry: NormalizedEntry): boolean {
  const cacheControl = getHeaderValue(entry.response.headers, 'cache-control')
  const directives = parseCacheControl(cacheControl)
  if (directives.has('no-store') || directives.has('no-cache') || directives.has('private')) {
    return false
  }
  const maxAge = parseMaxAge(cacheControl)
  if (maxAge !== null && maxAge > 0) return true
  if (directives.has('public')) return true
  const expires = getHeaderValue(entry.response.headers, 'expires')
  if (expires) {
    const time = Date.parse(expires)
    if (Number.isFinite(time) && time > Date.now()) return true
  }
  return false
}

function sensitiveRequest(entry: NormalizedEntry): boolean {
  if (!entry.url.toLowerCase().startsWith('http:')) return false
  if (getHeaderValue(entry.request.headers, 'authorization')) return true
  if (entry.request.cookies.some((cookie) => cookie.sensitive)) return true
  if (entry.query.some((query) => query.sensitive && query.value.length > 0)) return true
  return false
}

interface AuditContext {
  pages: NormalizedPage[]
  primaryOrigin: string | null
  secrets: SecretsResult
}

export function buildSecurityAudit(
  entries: NormalizedEntry[],
  context: AuditContext,
): SecurityAudit {
  const documents = entries.filter(
    (entry) => isDocumentEntry(entry) && entry.status >= 200 && entry.status < 300,
  )
  const totalDocuments = documents.length
  let cspPresent = 0
  let cspReportOnly = 0
  let cspMissing = 0
  let cspWeak = 0
  let unsafeInline = 0
  let unsafeEval = 0
  let wildcard = 0
  let missingObjectSrc = 0
  let missingBaseUri = 0
  let missingFrameAncestors = 0
  let hstsPresent = 0
  let hstsWeak = 0
  let hstsMissing = 0
  let hstsMinMaxAge: number | null = null
  let hstsIncludeSubDomains = 0
  let hstsPreload = 0
  let xctoPresent = 0
  let xctoWeak = 0
  let framePresent = 0
  let referrerPresent = 0
  let referrerWeak = 0
  let permissionsPresent = 0

  for (const entry of documents) {
    const cspHeaders = entry.response.headers
      .filter((header) => header.name.toLowerCase() === 'content-security-policy')
      .map((header) => header.value)
    const reportOnly = entry.response.headers.some(
      (header) => header.name.toLowerCase() === 'content-security-policy-report-only',
    )
    if (reportOnly) cspReportOnly += 1
    if (cspHeaders.length === 0) {
      cspMissing += 1
    } else {
      cspPresent += 1
      const analysis = analyzeCspValue(cspHeaders[0] ?? '')
      if (analysis.weak) cspWeak += 1
      if (analysis.unsafeInline) unsafeInline += 1
      if (analysis.unsafeEval) unsafeEval += 1
      if (analysis.wildcard || analysis.dataScripts) wildcard += 1
      if (analysis.missingObjectSrc) missingObjectSrc += 1
      if (analysis.missingBaseUri) missingBaseUri += 1
      if (analysis.missingFrameAncestors) missingFrameAncestors += 1
    }

    const hstsHeader = getHeaderValue(entry.response.headers, 'strict-transport-security')
    if (!hstsHeader) {
      hstsMissing += 1
    } else {
      hstsPresent += 1
      const parsed = parseHsts(hstsHeader)
      if (parsed.maxAge === null || parsed.maxAge < HSTS_MIN_AGE) hstsWeak += 1
      if (parsed.maxAge !== null) {
        hstsMinMaxAge =
          hstsMinMaxAge === null ? parsed.maxAge : Math.min(hstsMinMaxAge, parsed.maxAge)
      }
      if (parsed.includeSubDomains) hstsIncludeSubDomains += 1
      if (parsed.preload) hstsPreload += 1
    }

    const xcto = getHeaderValue(entry.response.headers, 'x-content-type-options')
    if (xcto) {
      xctoPresent += 1
      if (xcto.trim().toLowerCase() !== 'nosniff') xctoWeak += 1
    }

    const csp = cspHeaders[0] ? parseCsp(cspHeaders[0]) : null
    const hasFrameAncestors = csp?.directives.has('frame-ancestors') ?? false
    if (getHeaderValue(entry.response.headers, 'x-frame-options') || hasFrameAncestors) {
      framePresent += 1
    }

    const referrer = getHeaderValue(entry.response.headers, 'referrer-policy')
    if (referrer) {
      referrerPresent += 1
      if (referrer.toLowerCase().includes('unsafe-url')) referrerWeak += 1
    }
    if (getHeaderValue(entry.response.headers, 'permissions-policy')) permissionsPresent += 1
  }

  const cookies = aggregateCookies(entries)
  const pageOrigins = new Map(
    context.pages.map((page) => [page.id, page.primaryOrigin] as const),
  )
  let httpsRequests = 0
  let httpRequests = 0
  let httpsDocuments = 0
  let httpDocuments = 0
  let mixedContent = 0
  let activeMixedContent = 0
  let sensitiveOverHttp = 0
  let basicAuth = 0
  let cacheableWithSetCookie = 0
  let missingContentType = 0
  const corsWildcard: CorsFinding[] = []
  let corsCredentialsWildcard = 0
  let serverCount = 0
  let poweredByCount = 0
  const serverSamples = new Set<string>()

  for (const entry of entries) {
    if (entry.scheme === 'https') httpsRequests += 1
    if (entry.scheme === 'http') httpRequests += 1
    if (isDocumentEntry(entry)) {
      if (entry.scheme === 'https') httpsDocuments += 1
      if (entry.scheme === 'http') httpDocuments += 1
    }
    if (!entry.url.startsWith('http://') && !entry.url.startsWith('https://')) continue

    const pageOrigin =
      (entry.pageRef ? pageOrigins.get(entry.pageRef) : null) ?? context.primaryOrigin
    if (
      entry.scheme === 'http' &&
      pageOrigin?.startsWith('https://') &&
      entry.resourceType !== 'document'
    ) {
      mixedContent += 1
      if (ACTIVE_MIXED_TYPES.has(entry.resourceType)) activeMixedContent += 1
    }
    if (sensitiveRequest(entry)) sensitiveOverHttp += 1
    const authorization = getHeaderValue(entry.request.headers, 'authorization')
    if (parseAuthScheme(authorization) === 'basic') basicAuth += 1

    const allowOrigin = getHeaderValue(entry.response.headers, 'access-control-allow-origin')
    if (allowOrigin?.trim() === '*') {
      const credentials =
        getHeaderValue(entry.response.headers, 'access-control-allow-credentials')?.toLowerCase() ===
        'true'
      if (credentials) corsCredentialsWildcard += 1
      corsWildcard.push({
        entryId: entry.id,
        url: entry.url,
        origin: getHeaderValue(entry.request.headers, 'origin') ?? '',
        credentials,
      })
    }

    if (
      entry.response.cookies.length > 0 &&
      isCacheableResponse(entry) &&
      (entry.mimeType.includes('json') || isDocumentEntry(entry))
    ) {
      cacheableWithSetCookie += 1
    }

    const contentType = getHeaderValue(entry.response.headers, 'content-type')
    if (
      !contentType &&
      entry.response.content.size > 0 &&
      entry.status !== 204 &&
      entry.status !== 304
    ) {
      missingContentType += 1
    }

    const server = getHeaderValue(entry.response.headers, 'server')
    if (server) {
      serverCount += 1
      if (serverSamples.size < 5) serverSamples.add(server)
    }
    const poweredBy = getHeaderValue(entry.response.headers, 'x-powered-by')
    if (poweredBy) {
      poweredByCount += 1
      if (serverSamples.size < 5) serverSamples.add(poweredBy)
    }
  }

  const transport: TransportSummary = {
    httpsRequests,
    httpRequests,
    httpsDocuments,
    httpDocuments,
    mixedContentEntries: mixedContent,
    activeMixedContentEntries: activeMixedContent,
    sensitiveOverHttp,
  }

  const csp: CspSummary = {
    missing: cspMissing,
    present: cspPresent,
    reportOnly: cspReportOnly,
    weak: cspWeak,
    unsafeInline,
    unsafeEval,
    wildcard,
    missingObjectSrc,
    missingBaseUri,
    missingFrameAncestors,
  }

  const hsts: HstsSummary = {
    missing: hstsMissing,
    present: hstsPresent,
    weak: hstsWeak,
    minMaxAge: hstsMinMaxAge,
    includeSubDomains: hstsIncludeSubDomains,
    preload: hstsPreload,
  }

  return {
    documents: totalDocuments,
    headers: [
      coverage(
        'csp',
        'Content-Security-Policy',
        'Restricts script, style and frame sources. Prefer enforcing policies with nonces or hashes.',
        totalDocuments,
        cspPresent,
        cspWeak,
      ),
      coverage(
        'hsts',
        'Strict-Transport-Security',
        'Tells browsers to use HTTPS for future visits. Needs a sufficiently long max-age.',
        totalDocuments,
        hstsPresent,
        hstsWeak,
      ),
      coverage(
        'xcto',
        'X-Content-Type-Options',
        'Stops MIME sniffing. The only valid value is nosniff.',
        totalDocuments,
        xctoPresent,
        xctoWeak,
      ),
      coverage(
        'frame',
        'Frame protection',
        'X-Frame-Options or CSP frame-ancestors prevents clickjacking.',
        totalDocuments,
        framePresent,
        0,
      ),
      coverage(
        'referrer',
        'Referrer-Policy',
        'Limits how much URL data is sent to other origins.',
        totalDocuments,
        referrerPresent,
        referrerWeak,
      ),
      coverage(
        'permissions',
        'Permissions-Policy',
        'Restricts powerful browser features such as camera and geolocation.',
        totalDocuments,
        permissionsPresent,
        0,
      ),
    ],
    cookies,
    transport,
    csp,
    hsts,
    secrets: context.secrets,
    serverDisclosure: {
      server: serverCount,
      poweredBy: poweredByCount,
      samples: [...serverSamples],
    },
    corsWildcard,
    corsCredentialsWildcard,
    basicAuth,
    cacheableWithSetCookie,
    missingContentType,
  }
}

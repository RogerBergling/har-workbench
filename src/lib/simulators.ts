import type { NormalizedCookie, NormalizedEntry } from './har/types'
import { parseCsp } from './security/audit'
import { getHeaderValue, isSensitiveCookieName, parseCacheControl, parseMaxAge } from './http'
import { safeParseUrl } from './url'

export type SimulationVerdict = 'pass' | 'fail' | 'warn' | 'info' | 'n/a'

export interface CorsSimulation {
  entryId: number
  method: string
  url: string
  origin: string
  targetOrigin: string
  verdict: SimulationVerdict
  reasons: string[]
  allowOrigin: string | null
  allowCredentials: boolean
  preflightEntryId: number | null
}

export interface CorsReport {
  evaluated: number
  failures: number
  warnings: number
  results: CorsSimulation[]
}

export interface CspSimulation {
  entryId: number
  documentId: number
  url: string
  resourceType: string
  directive: string
  policy: string
  verdict: SimulationVerdict
  reason: string
}

export interface CspReport {
  documentsWithPolicy: number
  subresourcesEvaluated: number
  violations: number
  results: CspSimulation[]
}

export interface CookieJarSimulation {
  name: string
  domain: string
  path: string
  setAtEntryId: number
  sent: number
  issues: string[]
}

export interface CookieJarReport {
  defined: number
  sent: number
  neverSent: number
  cookies: CookieJarSimulation[]
  issues: Array<{ entryId: number; name: string; message: string; severity: 'warn' | 'info' }>
}

export interface CacheSimulation {
  url: string
  requests: number
  verdict: SimulationVerdict
  policy: string
  observed: string
  explanation: string
  entryIds: number[]
}

export interface CacheReport {
  repeatedUrls: number
  possibleSavings: number
  results: CacheSimulation[]
}

export interface SimulatorReport {
  cors: CorsReport
  csp: CspReport
  cookies: CookieJarReport
  cache: CacheReport
}

function originOf(url: string): string | null {
  return safeParseUrl(url)?.origin ?? null
}

function evaluateCors(entries: NormalizedEntry[]): CorsReport {
  const results: CorsSimulation[] = []
  const preflights = new Map<string, NormalizedEntry>()
  for (const candidate of entries) {
    if (candidate.method !== 'OPTIONS') continue
    if (!preflights.has(candidate.url)) preflights.set(candidate.url, candidate)
  }
  for (const entry of entries) {
    if (entry.resourceType !== 'xhr' && entry.resourceType !== 'fetch') continue
    const origin = getHeaderValue(entry.request.headers, 'origin')
    if (!origin) continue
    const targetOrigin = originOf(entry.url)
    if (!targetOrigin) continue
    if (origin === targetOrigin) continue
    const allowOrigin = getHeaderValue(entry.response.headers, 'access-control-allow-origin')
    const allowCredentials =
      getHeaderValue(entry.response.headers, 'access-control-allow-credentials')?.toLowerCase() ===
      'true'
    const hasCredentials =
      allowCredentials ||
      Boolean(getHeaderValue(entry.request.headers, 'authorization')) ||
      entry.request.cookies.length > 0
    let verdict: SimulationVerdict = 'pass'
    const reasons: string[] = []
    if (!allowOrigin) {
      verdict = 'fail'
      reasons.push('Cross-origin XHR/fetch has no Access-Control-Allow-Origin header.')
    } else if (allowOrigin.trim() === '*') {
      if (hasCredentials) {
        verdict = 'fail'
        reasons.push('Wildcard ACAO cannot be combined with credentialed requests.')
      } else {
        reasons.push('Wildcard ACAO allows this request, but exposes data to any origin.')
        verdict = 'warn'
      }
    } else if (allowOrigin.trim() !== origin) {
      verdict = 'fail'
      reasons.push(`ACAO "${allowOrigin}" does not match request Origin "${origin}".`)
    } else if (hasCredentials && !allowCredentials) {
      verdict = 'fail'
      reasons.push('Request uses credentials but ACAO is not accompanied by Allow-Credentials: true.')
    } else {
      reasons.push('ACAO matches the request Origin.')
    }
    const preflight = preflights.get(entry.url)
    if (preflight && preflight.status >= 400) {
      verdict = 'fail'
      reasons.push(`Preflight OPTIONS returned ${preflight.status}.`)
    }
    results.push({
      entryId: entry.id,
      method: entry.method,
      url: entry.url,
      origin,
      targetOrigin,
      verdict,
      reasons,
      allowOrigin,
      allowCredentials,
      preflightEntryId: preflight?.id ?? null,
    })
  }
  return {
    evaluated: results.length,
    failures: results.filter((result) => result.verdict === 'fail').length,
    warnings: results.filter((result) => result.verdict === 'warn').length,
    results: results
      .sort((a, b) => Number(b.verdict === 'fail') - Number(a.verdict === 'fail'))
      .slice(0, 500),
  }
}

function directiveForType(resourceType: string): string {
  switch (resourceType) {
    case 'script':
      return 'script-src'
    case 'stylesheet':
      return 'style-src'
    case 'image':
      return 'img-src'
    case 'font':
      return 'font-src'
    case 'xhr':
    case 'fetch':
    case 'websocket':
      return 'connect-src'
    case 'media':
      return 'media-src'
    case 'manifest':
      return 'manifest-src'
    default:
      return 'default-src'
  }
}

function normalizeSource(source: string): string {
  return source.trim().toLowerCase()
}

function sourceMatches(source: string, targetUrl: string, documentOrigin: string): 'match' | 'no' | 'unsure' {
  const value = normalizeSource(source)
  if (!value) return 'no'
  if (value === "'none'") return 'no'
  if (value === '*') return 'match'
  if (value === "'self'") return originOf(targetUrl) === documentOrigin ? 'match' : 'no'
  if (value === 'data:' || value === 'blob:') {
    return targetUrl.startsWith(value) ? 'match' : 'no'
  }
  if (/^[a-z][a-z0-9+.-]*:$/.test(value)) {
    return targetUrl.startsWith(value) ? 'match' : 'no'
  }
  const target = safeParseUrl(targetUrl)
  if (!target) return 'unsure'
  if (value.includes('://')) {
    try {
      const sourceUrl = new URL(value)
      const hostMatch =
        sourceUrl.hostname.startsWith('*.')
          ? target.hostname.endsWith(sourceUrl.hostname.slice(1))
          : target.hostname === sourceUrl.hostname
      const schemeMatch = sourceUrl.protocol === target.protocol
      const portMatch = !sourceUrl.port || sourceUrl.port === target.port
      const pathMatch =
        !sourceUrl.pathname ||
        sourceUrl.pathname === '/' ||
        target.pathname.startsWith(sourceUrl.pathname)
      return hostMatch && schemeMatch && portMatch && pathMatch ? 'match' : 'no'
    } catch {
      return 'unsure'
    }
  }
  const cleaned = value.startsWith('.') ? value.slice(1) : value
  const hostMatch = cleaned.startsWith('*.')
    ? target.hostname.endsWith(cleaned.slice(1))
    : target.hostname === cleaned
  return hostMatch ? 'match' : 'no'
}

function evaluateCsp(
  entries: NormalizedEntry[],
  primaryOrigin: string | null,
): CspReport {
  const documents = entries.filter(
    (entry) =>
      (entry.resourceType === 'document' || entry.mimeType.includes('text/html')) &&
      entry.status >= 200 &&
      entry.status < 300,
  )
  const byPage = new Map<string, NormalizedEntry>()
  for (const documentEntry of documents) {
    if (documentEntry.pageRef && !byPage.has(documentEntry.pageRef)) {
      byPage.set(documentEntry.pageRef, documentEntry)
    }
  }
  const defaultDocument = documents[0] ?? null
  let documentsWithPolicy = 0
  let evaluated = 0
  const results: CspSimulation[] = []
  for (const documentEntry of documents) {
    const cspHeader = getHeaderValue(documentEntry.response.headers, 'content-security-policy')
    if (!cspHeader) continue
    documentsWithPolicy += 1
    const csp = parseCsp(cspHeader)
    const documentOrigin = originOf(documentEntry.url) ?? primaryOrigin ?? ''
    for (const entry of entries) {
      if (entry.id === documentEntry.id || entry.resourceType === 'document') continue
      if (entry.pageRef && documentEntry.pageRef && entry.pageRef !== documentEntry.pageRef) continue
      if (!entry.pageRef && defaultDocument && documentEntry.id !== defaultDocument.id) continue
      const directiveName = directiveForType(entry.resourceType)
      const sources = csp.directives.get(directiveName) ?? csp.directives.get('default-src')
      if (!sources) continue
      evaluated += 1
      const matches = sources.map((source) => sourceMatches(source, entry.url, documentOrigin))
      const verdict: SimulationVerdict =
        matches.includes('match') ? 'pass' : matches.includes('unsure') ? 'warn' : 'fail'
      results.push({
        entryId: entry.id,
        documentId: documentEntry.id,
        url: entry.url,
        resourceType: entry.resourceType,
        directive: directiveName,
        policy: cspHeader.slice(0, 240),
        verdict,
        reason:
          verdict === 'pass'
            ? `Allowed by ${directiveName}.`
            : verdict === 'warn'
              ? `Could not fully resolve ${directiveName}; inspect the source expression manually.`
              : `Blocked by ${directiveName}: no source matches this URL.`,
      })
    }
  }
  const violations = results.filter((result) => result.verdict === 'fail').length
  return {
    documentsWithPolicy,
    subresourcesEvaluated: evaluated,
    violations,
    results: results
      .sort((a, b) => Number(a.verdict === 'fail') - Number(b.verdict === 'fail'))
      .slice(0, 300),
  }
}

function cookieKey(cookie: Pick<NormalizedCookie, 'name' | 'domain' | 'path'>): string {
  return `${cookie.name}|${cookie.domain ?? ''}|${cookie.path ?? '/'}`
}

function cookieMatches(
  cookie: NormalizedCookie,
  requestHost: string,
  requestPath: string,
): boolean {
  const domain = (cookie.domain ?? requestHost).replace(/^\./, '')
  const domainMatch = requestHost === domain || requestHost.endsWith(`.${domain}`)
  const path = cookie.path ?? '/'
  const pathMatch = requestPath === path || requestPath.startsWith(path.endsWith('/') ? path : `${path}/`)
  return domainMatch && pathMatch
}

function evaluateCookies(entries: NormalizedEntry[], now: number): CookieJarReport {
  const sorted = [...entries].sort(
    (a, b) => (a.startedAtMs ?? Number.MAX_SAFE_INTEGER) - (b.startedAtMs ?? Number.MAX_SAFE_INTEGER),
  )
  const jar = new Map<string, CookieJarSimulation & { cookie: NormalizedCookie }>()
  const issues: CookieJarReport['issues'] = []
  for (const entry of sorted) {
    const requestUrl = safeParseUrl(entry.url)
    const path = requestUrl?.pathname ?? '/'
    const host = requestUrl?.hostname ?? entry.host
    for (const requestCookie of entry.request.cookies) {
      const candidates = [...jar.values()].filter(
        (candidate) =>
          candidate.name === requestCookie.name && cookieMatches(candidate.cookie, host, path),
      )
      const active = candidates[candidates.length - 1]
      if (!active) {
        issues.push({
          entryId: entry.id,
          name: requestCookie.name,
          message: 'Cookie was sent but no matching Set-Cookie was observed earlier in this capture.',
          severity: 'info',
        })
        continue
      }
      active.sent += 1
      if (
        active.cookie.secure &&
        entry.scheme === 'http'
      ) {
        issues.push({
          entryId: entry.id,
          name: requestCookie.name,
          message: 'Secure cookie appears on a plaintext HTTP request; browsers will not send it there.',
          severity: 'warn',
        })
      }
    }
    for (const responseCookie of entry.response.cookies) {
      const expires = responseCookie.expires ? Date.parse(responseCookie.expires) : null
      if (expires !== null && Number.isFinite(expires) && expires <= now) {
        issues.push({
          entryId: entry.id,
          name: responseCookie.name,
          message: 'Cookie was already expired when the response was captured.',
          severity: 'warn',
        })
      }
      if (!responseCookie.secure && entry.scheme === 'https') {
        issues.push({
          entryId: entry.id,
          name: responseCookie.name,
          message: 'Cookie is not Secure on an HTTPS response; it could travel over HTTP.',
          severity: 'warn',
        })
      }
      if (isSensitiveCookieName(responseCookie.name) && !responseCookie.httpOnly) {
        issues.push({
          entryId: entry.id,
          name: responseCookie.name,
          message: 'Session-like cookie is missing HttpOnly.',
          severity: 'warn',
        })
      }
      const key = cookieKey({
        name: responseCookie.name,
        domain: responseCookie.domain ?? entry.host,
        path: responseCookie.path ?? '/',
      })
      const cookieIssues: string[] = []
      if (!responseCookie.secure) cookieIssues.push('missing Secure')
      if (!responseCookie.httpOnly) cookieIssues.push('missing HttpOnly')
      if (!responseCookie.sameSite) cookieIssues.push('missing SameSite')
      if (expires !== null && Number.isFinite(expires) && expires <= now) cookieIssues.push('expired')
      jar.set(key, {
        name: responseCookie.name,
        domain: responseCookie.domain ?? entry.host,
        path: responseCookie.path ?? '/',
        setAtEntryId: entry.id,
        sent: 0,
        issues: cookieIssues,
        cookie: responseCookie,
      })
    }
  }
  const cookies = [...jar.values()].map((value) => ({
    name: value.name,
    domain: value.domain,
    path: value.path,
    setAtEntryId: value.setAtEntryId,
    sent: value.sent,
    issues: value.issues,
  }))
  const neverSent = cookies.filter((cookie) => cookie.sent === 0).length
  return {
    defined: cookies.length,
    sent: cookies.reduce((sum, cookie) => sum + cookie.sent, 0),
    neverSent,
    cookies: cookies.sort((a, b) => b.sent - a.sent).slice(0, 100),
    issues: issues.slice(0, 200),
  }
}

function cachePolicy(entry: NormalizedEntry): {
  cacheable: boolean
  mustRevalidate: boolean
  maxAge: number | null
  noStore: boolean
  etag: boolean
  lastModified: boolean
} {
  const cacheControl = getHeaderValue(entry.response.headers, 'cache-control')
  const directives = parseCacheControl(cacheControl)
  const maxAge = parseMaxAge(cacheControl)
  return {
    cacheable:
      !directives.has('no-store') &&
      !directives.has('private') &&
      !directives.has('no-cache') &&
      ((maxAge !== null && maxAge > 0) ||
        directives.has('public') ||
        directives.has('immutable') ||
        Boolean(getHeaderValue(entry.response.headers, 'expires'))),
    mustRevalidate: directives.has('no-cache') || (!maxAge && Boolean(directives.get('max-age'))),
    maxAge,
    noStore: directives.has('no-store'),
    etag: Boolean(getHeaderValue(entry.response.headers, 'etag')),
    lastModified: Boolean(getHeaderValue(entry.response.headers, 'last-modified')),
  }
}

function evaluateCache(entries: NormalizedEntry[]): CacheReport {
  const groups = new Map<string, NormalizedEntry[]>()
  for (const entry of entries) {
    if (entry.method !== 'GET' && entry.method !== 'HEAD') continue
    const key = `${entry.method} ${entry.url}`
    const list = groups.get(key)
    if (list) list.push(entry)
    else groups.set(key, [entry])
  }
  const results: CacheSimulation[] = []
  let savings = 0
  for (const group of groups.values()) {
    if (group.length < 2) continue
    const first = group[0]
    if (!first) continue
    const policy = cachePolicy(first)
    const observedHit = group.some((entry) => entry.cache.hit || entry.cache.revalidated)
    const later = group[1]
    if (!later) continue
    let verdict: SimulationVerdict = 'info'
    let explanation =
      policy.noStore
        ? 'Response is no-store; refetching is expected.'
        : policy.mustRevalidate
          ? 'Response requires revalidation; a refetch is expected.'
          : policy.cacheable
            ? 'Response is cacheable; a repeat request may be avoidable.'
            : 'No explicit cache policy; browser may use heuristic caching.'
    if (observedHit) {
      verdict = 'pass'
      explanation = 'Browser observed a cache hit or 304 revalidation.'
    } else if (policy.cacheable && !policy.noStore && !policy.mustRevalidate) {
      verdict = 'warn'
      explanation = 'Response appears cacheable but the repeat request was not served from cache/304.'
      savings += first.sizes.transferBytes
    } else if (policy.etag || policy.lastModified) {
      verdict = 'info'
      explanation = 'Validators exist; a conditional revalidation would reduce body transfer.'
    }
    results.push({
      url: first.url,
      requests: group.length,
      verdict,
      policy: getHeaderValue(first.response.headers, 'cache-control') ?? 'no Cache-Control',
      observed: observedHit ? 'cache/304 observed' : 'network fetch observed',
      explanation,
      entryIds: group.map((entry) => entry.id),
    })
  }
  results.sort((a, b) => Number(b.verdict === 'warn') - Number(a.verdict === 'warn'))
  return {
    repeatedUrls: results.length,
    possibleSavings: savings,
    results: results.slice(0, 200),
  }
}

export function simulateBrowserBehavior(
  entries: NormalizedEntry[],
  primaryOrigin: string | null,
  now = Date.now(),
): SimulatorReport {
  return {
    cors: evaluateCors(entries),
    csp: evaluateCsp(entries, primaryOrigin),
    cookies: evaluateCookies(entries, now),
    cache: evaluateCache(entries),
  }
}

import type {
  AnalysisConfig,
  CacheSummary,
  CompressionSummary,
  Distributions,
  Finding,
  FindingCategory,
  FindingSeverity,
  PassedCheck,
  Scores,
  SecurityAudit,
  Summary,
  TimingStats,
} from './types'
import type { NormalizedEntry, NormalizedPage } from '../har/types'
import {
  formatBytes,
  formatDuration,
  formatPercent,
  normalizeProtocol,
} from '../format'
import {
  getHeaderValue,
  isCompressedEncoding,
  isTextMimeType,
  parseAuthScheme,
  parseCacheControl,
  parseMaxAge,
} from '../http'
import { analyzeCspValue, isDocumentEntry, parseCsp, parseHsts } from '../security/audit'
import { sanitizeUrlForReport } from '../url'

export interface RuleContext {
  entries: NormalizedEntry[]
  pages: NormalizedPage[]
  summary: Summary
  distributions: Distributions
  timing: TimingStats
  cache: CacheSummary
  compression: CompressionSummary
  security: SecurityAudit
  config: AnalysisConfig
}

export interface RuleResult {
  findings: Finding[]
  passedChecks: PassedCheck[]
  scores: Scores
}

interface FindingInput {
  id: string
  category: FindingCategory
  severity: FindingSeverity
  title: string
  summary: string
  impact: string
  recommendation: string
  affected: NormalizedEntry[]
  tags: string[]
  detail?: string
}

const SEVERITY_PENALTY: Record<FindingSeverity, number> = {
  critical: 18,
  warning: 6,
  info: 1,
}

const SCORE_WEIGHTS: Record<keyof Omit<Scores, 'overall'>, number> = {
  performance: 0.3,
  security: 0.3,
  reliability: 0.2,
  caching: 0.1,
  privacy: 0.1,
}

function evidence(
  affected: NormalizedEntry[],
  detail?: string,
): Finding['evidence'] {
  return {
    entryIds: affected.slice(0, 100).map((entry) => entry.id),
    sampleUrls: affected.slice(0, 5).map((entry) => sanitizeUrlForReport(entry.url)),
    count: affected.length,
    ...(detail ? { detail } : {}),
  }
}

export function computeScores(findings: Finding[]): Scores {
  const penalties: Record<keyof Omit<Scores, 'overall'>, number> = {
    performance: 0,
    security: 0,
    reliability: 0,
    caching: 0,
    privacy: 0,
  }
  for (const finding of findings) {
    const category: keyof Omit<Scores, 'overall'> =
      finding.category === 'content' ? 'performance' : finding.category
    penalties[category] += SEVERITY_PENALTY[finding.severity]
  }
  const categoryScore = (value: number): number => Math.max(0, 100 - Math.min(100, value))
  const scores = {
    performance: categoryScore(penalties.performance),
    security: categoryScore(penalties.security),
    reliability: categoryScore(penalties.reliability),
    caching: categoryScore(penalties.caching),
    privacy: categoryScore(penalties.privacy),
  }
  const overall = Math.round(
    scores.performance * SCORE_WEIGHTS.performance +
      scores.security * SCORE_WEIGHTS.security +
      scores.reliability * SCORE_WEIGHTS.reliability +
      scores.caching * SCORE_WEIGHTS.caching +
      scores.privacy * SCORE_WEIGHTS.privacy,
  )
  return { overall, ...scores }
}

function statusDetail(entries: NormalizedEntry[]): string {
  const counts = new Map<number, number>()
  for (const entry of entries) counts.set(entry.status, (counts.get(entry.status) ?? 0) + 1)
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([status, count]) => `${status === 0 ? 'failed' : status} x${count}`)
    .join(', ')
}

function locationHeader(entry: NormalizedEntry): string | null {
  return getHeaderValue(entry.response.headers, 'location') ?? (entry.response.redirectUrl || null)
}

function resolveLocation(entry: NormalizedEntry, location: string): string | null {
  try {
    return new URL(location, entry.url).href
  } catch {
    return null
  }
}

function findRedirectLoops(entries: NormalizedEntry[]): {
  loops: NormalizedEntry[][]
  longChains: NormalizedEntry[][]
} {
  const byUrl = new Map<string, NormalizedEntry>()
  for (const entry of entries) {
    if (!byUrl.has(entry.url)) byUrl.set(entry.url, entry)
  }
  const loops: NormalizedEntry[][] = []
  const longChains: NormalizedEntry[][] = []
  const seenStarts = new Set<number>()
  for (const entry of entries) {
    if (!(entry.status >= 300 && entry.status < 400)) continue
    if (seenStarts.has(entry.id)) continue
    const chain: NormalizedEntry[] = []
    const positions = new Map<string, number>()
    let current: NormalizedEntry | undefined = entry
    while (current && chain.length <= 15) {
      const previous = positions.get(current.url)
      if (previous !== undefined) {
        loops.push(chain.slice(previous))
        for (const item of chain) seenStarts.add(item.id)
        break
      }
      positions.set(current.url, chain.length)
      chain.push(current)
      const location = locationHeader(current)
      if (!location) break
      const nextUrl = resolveLocation(current, location)
      if (!nextUrl) break
      current = byUrl.get(nextUrl)
    }
    if (!seenStarts.has(entry.id) && chain.length >= 5) {
      longChains.push(chain)
      for (const item of chain) seenStarts.add(item.id)
    }
  }
  return { loops, longChains }
}

export function buildRules(context: RuleContext): RuleResult {
  const findings: Finding[] = []
  const passedChecks: PassedCheck[] = []
  const {
    entries,
    summary,
    security,
    config,
    cache,
    compression,
    timing,
  } = context

  const add = (input: FindingInput): void => {
    findings.push({
      id: input.id,
      ruleId: input.id,
      category: input.category,
      severity: input.severity,
      title: input.title,
      summary: input.summary,
      impact: input.impact,
      recommendation: input.recommendation,
      evidence: evidence(input.affected, input.detail),
      tags: input.tags,
    })
  }

  const pass = (
    id: string,
    category: FindingCategory,
    title: string,
    description: string,
  ): void => {
    passedChecks.push({ id, category, title, description })
  }

  const httpEntries = entries.filter((entry) => entry.scheme === 'http')
  const networkErrors = entries.filter((entry) => entry.status === 0 || entry.error !== null)
  const serverErrors = entries.filter((entry) => entry.status >= 500)
  const clientErrors = entries.filter(
    (entry) => entry.status >= 400 && entry.status < 500 && ![401, 403, 429].includes(entry.status),
  )
  const authErrors = entries.filter((entry) => entry.status === 401 || entry.status === 403)
  const rateLimited = entries.filter((entry) => entry.status === 429)
  const documents = entries.filter(
    (entry) => isDocumentEntry(entry) && entry.status >= 200 && entry.status < 300,
  )
  const httpsDocuments = documents.filter((entry) => entry.scheme === 'https')

  // -------------------------------------------------------------------------
  // Reliability
  // -------------------------------------------------------------------------
  if (networkErrors.length > 0) {
    add({
      id: 'reliability.network-errors',
      category: 'reliability',
      severity: 'critical',
      title: `${networkErrors.length.toLocaleString()} request${networkErrors.length === 1 ? '' : 's'} failed before a response`,
      summary:
        'The HAR contains status 0 entries or HAR error markers. These indicate DNS failures, TLS errors, connection resets, timeouts or offline periods rather than an HTTP error page.',
      impact:
        'The browser never received a usable response, so downstream application logs may have no matching request. Correlate timestamps with network and proxy logs.',
      recommendation:
        'Check DNS resolution, proxy/VPN state, TLS interception, CORS preflight failures and connection resets. Reproduce with DevTools open and compare the failed attempt to a successful one.',
      affected: networkErrors,
      tags: ['dns', 'tls', 'connection', 'timeout'],
      detail: summary.networkErrorCount > 0 ? `${summary.networkErrorCount} network-level failures` : undefined,
    })
  } else {
    pass(
      'reliability.network-errors',
      'reliability',
      'No network-level failures',
      'Every captured request received an HTTP response or an explicit HAR error marker.',
    )
  }

  if (serverErrors.length > 0) {
    add({
      id: 'reliability.server-errors',
      category: 'reliability',
      severity: 'critical',
      title: `${serverErrors.length.toLocaleString()} server error${serverErrors.length === 1 ? '' : 's'} (5xx)`,
      summary: 'The origin or an upstream service returned a server-side error.',
      impact:
        '5xx responses often indicate application exceptions, overloaded workers, bad gateway targets or timeouts between services.',
      recommendation:
        'Open the affected request and copy the response body and request ID. Search server logs around the exact start time, check upstream health and verify whether the error is deterministic or intermittent.',
      affected: serverErrors,
      tags: ['5xx', 'server', 'upstream'],
      detail: statusDetail(serverErrors),
    })
  } else {
    pass(
      'reliability.server-errors',
      'reliability',
      'No 5xx responses',
      'No server-side error status codes were observed.',
    )
  }

  if (clientErrors.length > 0) {
    add({
      id: 'reliability.client-errors',
      category: 'reliability',
      severity: 'warning',
      title: `${clientErrors.length.toLocaleString()} client error${clientErrors.length === 1 ? '' : 's'} (4xx)`,
      summary:
        'The client sent a request the server rejected, or a resource was missing. Authentication and rate-limit responses are counted separately.',
      impact:
        'A 404 can break a page silently; a 400 often points at schema/validation drift; 405/415 point at routing or content-type mismatches.',
      recommendation:
        'Inspect the response body and the request URL/headers. Check whether a recent deploy changed a path, method, content type or required parameter.',
      affected: clientErrors,
      tags: ['4xx', 'client', 'validation'],
      detail: statusDetail(clientErrors),
    })
  } else {
    pass(
      'reliability.client-errors',
      'reliability',
      'No unexpected 4xx responses',
      'No 400/404/405/415-style client errors were captured.',
    )
  }

  if (authErrors.length > 0) {
    add({
      id: 'reliability.auth-errors',
      category: 'reliability',
      severity: 'warning',
      title: `${authErrors.length.toLocaleString()} authentication or authorization failure${authErrors.length === 1 ? '' : 's'}`,
      summary: 'The captured session received 401 Unauthorized or 403 Forbidden responses.',
      impact:
        'This can be an expired or malformed token, a missing cookie, improper CORS credentials, a scope problem or server-side policy denial.',
      recommendation:
        'Inspect Authorization/Cookie headers and token expiry, then compare the failed request with a working one. Confirm the browser actually sends cookies (SameSite/Secure/Domain) and that CORS preflight allows the credentials.',
      affected: authErrors,
      tags: ['401', '403', 'auth', 'cors', 'cookies'],
      detail: statusDetail(authErrors),
    })
  } else {
    pass(
      'reliability.auth-errors',
      'reliability',
      'No authentication failures',
      'No 401 or 403 responses were observed.',
    )
  }

  if (rateLimited.length > 0) {
    add({
      id: 'reliability.rate-limited',
      category: 'reliability',
      severity: 'warning',
      title: `${rateLimited.length.toLocaleString()} request${rateLimited.length === 1 ? '' : 's'} rate-limited (429)`,
      summary: 'The server rejected traffic because a rate limit was exceeded.',
      impact:
        'Retry storms and missing backoff can turn a transient throttle into a prolonged outage. Check Retry-After and whether retries are visible as duplicate requests.',
      recommendation:
        'Inspect Retry-After/X-RateLimit headers, add exponential backoff with jitter, and deduplicate parallel requests for the same resource.',
      affected: rateLimited,
      tags: ['429', 'rate-limit', 'retry'],
    })
  } else {
    pass(
      'reliability.rate-limited',
      'reliability',
      'No rate limiting observed',
      'No 429 responses were captured.',
    )
  }

  const { loops, longChains } = findRedirectLoops(entries)
  if (loops.length > 0) {
    add({
      id: 'reliability.redirect-loop',
      category: 'reliability',
      severity: 'critical',
      title: `${loops.length} redirect loop${loops.length === 1 ? '' : 's'} detected`,
      summary: 'A chain of 3xx responses points back to a URL that was already visited.',
      impact:
        'Redirect loops can cause ERR_TOO_MANY_REDIRECTS, failed logins and broken callback flows.',
      recommendation:
        'Trace the Location headers. Common causes are an auth redirect that points back to itself, an HTTP→HTTPS mismatch behind a proxy, or a cookie that is never set because of a domain/path mismatch.',
      affected: loops.flat(),
      tags: ['redirect', 'loop', 'cookies'],
    })
  } else {
    pass(
      'reliability.redirect-loop',
      'reliability',
      'No redirect loops',
      'All captured redirect chains terminate or leave the capture.',
    )
  }
  if (longChains.length > 0) {
    add({
      id: 'reliability.long-redirect-chain',
      category: 'reliability',
      severity: 'warning',
      title: `A redirect chain is ${longChains[0]?.length ?? 5}+ hops long`,
      summary: 'Long redirect chains add round trips and obscure the final destination.',
      impact:
        'Each hop can add DNS/TLS latency, lose headers, and create fragile URLs in emails or OAuth callbacks.',
      recommendation:
        'Collapse redirects at the edge or in the application. Prefer a direct canonical URL and update stale links.',
      affected: longChains.flat(),
      tags: ['redirect', 'latency'],
    })
  }

  const expiredJwts = security.secrets.findings.filter(
    (finding) => finding.jwt?.expired === true,
  )
  if (expiredJwts.length > 0) {
    add({
      id: 'reliability.expired-jwt',
      category: 'reliability',
      severity: 'warning',
      title: `${expiredJwts.length} expired JWT${expiredJwts.length === 1 ? '' : 's'} in the capture`,
      summary:
        'A bearer token in the HAR has an exp claim in the past relative to analysis time. The server may reject it even if the rest of the request is correct.',
      impact:
        '401s that look random often come from stale tabs, clock skew, or a refresh flow that never ran.',
      recommendation:
        'Check token refresh timing and client/server clock skew. Reproduce with a fresh login and compare exp/iat claims. Never switch off expiry validation to “fix” it.',
      affected: entries.filter((entry) =>
        expiredJwts.some((finding) => finding.entryId === entry.id),
      ),
      tags: ['jwt', '401', 'token', 'clock'],
    })
  }

  // -------------------------------------------------------------------------
  // Performance
  // -------------------------------------------------------------------------
  const slowRequests = entries.filter((entry) => entry.durationMs >= config.slowRequestMs)
  if (slowRequests.length > 0) {
    add({
      id: 'performance.slow-requests',
      category: 'performance',
      severity: slowRequests.some((entry) => entry.durationMs >= 10_000) ? 'critical' : 'warning',
      title: `${slowRequests.length.toLocaleString()} request${slowRequests.length === 1 ? '' : 's'} exceeded ${formatDuration(config.slowRequestMs)}`,
      summary:
        'End-to-end request time exceeded the general-purpose budget. The timing breakdown shows whether DNS, connection, TTFB or download is responsible.',
      impact:
        'Slow requests block rendering, trigger user abandonment and can cascade into timeouts under load.',
      recommendation:
        'Open the slowest request and inspect the timing phases. If TTFB dominates, profile the server/DB; if download dominates, reduce payload size; if connect/DNS dominates, review edge/CDN and connection reuse.',
      affected: slowRequests.sort((a, b) => b.durationMs - a.durationMs),
      tags: ['latency', 'ttfb', 'performance-budget'],
      detail: `p95 ${formatDuration(summary.p95DurationMs)}, max ${formatDuration(summary.maxDurationMs)}`,
    })
  } else {
    pass(
      'performance.slow-requests',
      'performance',
      'No requests over the latency budget',
      `Every request completed under ${formatDuration(config.slowRequestMs)}.`,
    )
  }

  const slowTtfb = entries.filter(
    (entry) => entry.timings.wait !== null && entry.timings.wait >= config.slowTtfbMs,
  )
  if (slowTtfb.length > 0) {
    add({
      id: 'performance.slow-ttfb',
      category: 'performance',
      severity: 'warning',
      title: `${slowTtfb.length.toLocaleString()} request${slowTtfb.length === 1 ? '' : 's'} waited over ${formatDuration(config.slowTtfbMs)} for first byte`,
      summary:
        'Time to first byte is dominated by server processing and network round-trip after the request is sent.',
      impact:
        'A high TTFB makes every dependent request later. It is usually server, database, cache or upstream latency rather than browser rendering.',
      recommendation:
        'Correlate the request timestamp with server traces. Look for slow queries, cache misses, cold starts, lock contention or an upstream dependency. Check whether a CDN/edge cache would make sense.',
      affected: slowTtfb.sort((a, b) => (b.timings.wait ?? 0) - (a.timings.wait ?? 0)),
      tags: ['ttfb', 'server', 'database', 'cache'],
      detail: `p95 TTFB ${formatDuration(summary.p95TtfbMs)}`,
    })
  } else {
    pass(
      'performance.slow-ttfb',
      'performance',
      'TTFB is within budget',
      `No captured request waited more than ${formatDuration(config.slowTtfbMs)} for first byte.`,
    )
  }

  const slowDownloads = entries.filter(
    (entry) =>
      entry.timings.receive !== null &&
      entry.timings.receive >= config.slowDownloadMs &&
      entry.sizes.responseBodyBytes >= 100_000,
  )
  if (slowDownloads.length > 0) {
    add({
      id: 'performance.slow-download',
      category: 'performance',
      severity: 'warning',
      title: `${slowDownloads.length.toLocaleString()} large response${slowDownloads.length === 1 ? '' : 's'} took over ${formatDuration(config.slowDownloadMs)} to download`,
      summary:
        'The response body transfer phase is slow while other phases may be healthy.',
      impact:
        'Slow downloads delay parse/execute, especially on mobile connections.',
      recommendation:
        'Compress text assets, reduce payload size, split large JSON responses, serve images/fonts at appropriate sizes, and verify CDN/edge throughput.',
      affected: slowDownloads,
      tags: ['download', 'payload', 'compression'],
    })
  }

  const slowDns = entries.filter(
    (entry) => entry.timings.dns !== null && entry.timings.dns >= config.slowDnsMs,
  )
  if (slowDns.length > 0) {
    add({
      id: 'performance.slow-dns',
      category: 'performance',
      severity: 'warning',
      title: `${slowDns.length.toLocaleString()} DNS lookup${slowDns.length === 1 ? '' : 's'} took over ${formatDuration(config.slowDnsMs)}`,
      summary: 'DNS resolution is consuming a meaningful part of request time.',
      impact:
        'Slow DNS delays every new connection and can look like random page slowness, particularly on first load or after cache expiry.',
      recommendation:
        'Check resolver latency from the capture network, reduce unique hostnames, enable DNS prefetch where appropriate and verify the CDN/authoritative DNS provider.',
      affected: slowDns.sort((a, b) => (b.timings.dns ?? 0) - (a.timings.dns ?? 0)),
      tags: ['dns', 'network'],
    })
  }

  const slowConnect = entries.filter(
    (entry) => entry.timings.connect !== null && entry.timings.connect >= config.slowConnectMs,
  )
  if (slowConnect.length > 0) {
    add({
      id: 'performance.slow-connect',
      category: 'performance',
      severity: 'info',
      title: `${slowConnect.length.toLocaleString()} connection${slowConnect.length === 1 ? '' : 's'} took over ${formatDuration(config.slowConnectMs)}`,
      summary:
        'TCP/TLS setup is slow. In the HAR format, connect time usually includes TLS handshake time.',
      impact:
        'New connections are expensive; many distinct origins or disabled keep-alive amplify this cost.',
      recommendation:
        'Reuse connections, consolidate origins, verify TLS termination latency and inspect SSL timing separately for certificate/OCSP issues.',
      affected: slowConnect.sort(
        (a, b) => (b.timings.connect ?? 0) - (a.timings.connect ?? 0),
      ),
      tags: ['connect', 'tls', 'keep-alive'],
    })
  }

  const blocked = entries.filter(
    (entry) => entry.timings.blocked !== null && entry.timings.blocked >= config.blockedMs,
  )
  if (blocked.length > 0) {
    add({
      id: 'performance.request-blocking',
      category: 'performance',
      severity: 'info',
      title: `${blocked.length.toLocaleString()} request${blocked.length === 1 ? '' : 's'} were queued/blocked`,
      summary:
        'The browser delayed requests before sending them, often due to connection limits, priority or a busy main thread.',
      impact:
        'Blocking inflates wall-clock time without showing up in server logs, which makes it easy to misdiagnose as backend latency.',
      recommendation:
        'Reduce concurrent requests to the same origin, review connection limits and priorities, and move non-critical work out of the critical path.',
      affected: blocked,
      tags: ['queueing', 'priority', 'browser'],
    })
  }

  if (summary.transferredBytes >= config.heavyPageBytes) {
    add({
      id: 'performance.heavy-page',
      category: 'performance',
      severity: 'warning',
      title: `The capture transferred ${formatBytes(summary.transferredBytes)}`,
      summary:
        'Total transferred bytes exceed the general-purpose page-weight budget.',
      impact:
        'Heavy captures increase mobile cost, time-to-interactive and the chance of failed loads on constrained networks.',
      recommendation:
        'Sort requests by transfer size. Look for oversized images, uncompressed JSON/JS, duplicate bundles, fonts and third-party tags. Set a budget in CI.',
      affected: summary.largest,
      tags: ['page-weight', 'payload', 'budget'],
      detail: `${formatBytes(summary.transferredBytes)} transferred, ${formatBytes(summary.contentBytes)} decoded`,
    })
  } else {
    pass(
      'performance.heavy-page',
      'performance',
      'Page weight within budget',
      `Transferred ${formatBytes(summary.transferredBytes)}, under ${formatBytes(config.heavyPageBytes)}.`,
    )
  }

  const largeResponses = entries.filter(
    (entry) => entry.sizes.transferBytes >= config.largeResponseBytes,
  )
  if (largeResponses.length > 0) {
    add({
      id: 'performance.large-responses',
      category: 'performance',
      severity: largeResponses.some((entry) => entry.sizes.transferBytes >= 10_000_000)
        ? 'warning'
        : 'info',
      title: `${largeResponses.length.toLocaleString()} response${largeResponses.length === 1 ? '' : 's'} larger than ${formatBytes(config.largeResponseBytes)}`,
      summary: 'Individual responses exceed the large-response budget.',
      impact:
        'Large payloads cost bandwidth and parse time, and can hide data-fetching patterns that should be paginated.',
      recommendation:
        'Paginate or stream large JSON, compress text, resize images, subset fonts and check whether the app fetches fields it never uses.',
      affected: largeResponses.sort((a, b) => b.sizes.transferBytes - a.sizes.transferBytes),
      tags: ['large-response', 'payload'],
    })
  }

  const uncompressed = entries.filter(
    (entry) =>
      isTextMimeType(entry.mimeType) &&
      entry.response.content.size >= config.minCompressibleBytes &&
      !isCompressedEncoding(getHeaderValue(entry.response.headers, 'content-encoding')),
  )
  if (uncompressed.length > 0) {
    add({
      id: 'performance.uncompressed-text',
      category: 'performance',
      severity: 'warning',
      title: `${uncompressed.length.toLocaleString()} large text response${uncompressed.length === 1 ? '' : 's'} without compression`,
      summary:
        'Text-like responses above the compression threshold have no Content-Encoding header.',
      impact:
        'Gzip/Brotli commonly removes 60–90% of HTML, JSON, JS and CSS bytes. Missing compression directly increases transfer time and bandwidth cost.',
      recommendation:
        'Enable Brotli or gzip at the origin/CDN for text MIME types. Exclude already-compressed media and do not double-compress. Verify with the Content-Encoding header in the response.',
      affected: uncompressed.sort(
        (a, b) => b.response.content.size - a.response.content.size,
      ),
      tags: ['compression', 'gzip', 'brotli'],
      detail: `Compression summary: ${compression.uncompressedResponses} uncompressed text responses, ${formatBytes(compression.uncompressedBytes)} on the wire`,
    })
  } else {
    pass(
      'performance.uncompressed-text',
      'performance',
      'Compression looks configured',
      'No large uncompressed text responses were identified.',
    )
  }

  const urlGroups = new Map<string, NormalizedEntry[]>()
  for (const entry of entries) {
    const key = `${entry.method} ${entry.url}`
    const group = urlGroups.get(key)
    if (group) group.push(entry)
    else urlGroups.set(key, [entry])
  }
  const duplicates = [...urlGroups.values()].filter((group) => group.length >= 3)
  if (duplicates.length > 0) {
    add({
      id: 'performance.duplicate-requests',
      category: 'performance',
      severity: 'warning',
      title: `${duplicates.length} URL${duplicates.length === 1 ? '' : 's'} requested 3+ times`,
      summary:
        'The same method and URL appear repeatedly. Some may be polling or retries, but duplicates often reveal missing deduplication or cache oversights.',
      impact:
        'Duplicate requests multiply backend load and can create race conditions or wasted bandwidth.',
      recommendation:
        'Check whether the calls are polling, parallel components mounting twice, retries after errors, or a cache that is not being used. Deduplicate in-flight requests and add sane polling intervals.',
      affected: duplicates.flat().sort((a, b) => (a.startedAtMs ?? 0) - (b.startedAtMs ?? 0)),
      tags: ['duplicates', 'polling', 'retry'],
      detail: `${duplicates.slice(0, 3).map((group) => `${group.length}×`).join(', ')} repeated URL groups`,
    })
  } else {
    pass(
      'performance.duplicate-requests',
      'performance',
      'No obvious request fan-out',
      'No method/URL pair was captured three or more times.',
    )
  }

  if (entries.length > config.manyRequests) {
    add({
      id: 'performance.many-requests',
      category: 'performance',
      severity: 'info',
      title: `${entries.length.toLocaleString()} requests in one capture`,
      summary: 'A high request count increases connection contention and main-thread work.',
      impact:
        'Each request has scheduling, header and TLS/connection overhead. Many small requests can be slower than fewer well-batched ones.',
      recommendation:
        'Group by domain and type. Look for redundant bundles, polling, sequential waterfalls and third-party tags. Batch API calls where the backend supports it.',
      affected: entries.slice(0, 100),
      tags: ['request-count', 'waterfall'],
    })
  }

  const http1 = entries.filter((entry) => normalizeProtocol(entry.httpVersion) === 'HTTP/1.1')
  if (http1.length > config.highRequestCount) {
    add({
      id: 'performance.http1',
      category: 'performance',
      severity: 'info',
      title: `${http1.length.toLocaleString()} HTTP/1.1 requests`,
      summary: 'A large part of the capture uses HTTP/1.1 rather than HTTP/2 or HTTP/3.',
      impact:
        'HTTP/1.1 has per-origin connection limits and head-of-line blocking at the connection level. Multiplexed protocols can reduce queueing.',
      recommendation:
        'Enable HTTP/2 or HTTP/3 at the edge for HTTPS traffic. Verify that proxies and load balancers negotiate the expected protocol.',
      affected: http1.slice(0, 100),
      tags: ['http2', 'http3', 'multiplexing'],
    })
  }

  // -------------------------------------------------------------------------
  // Caching
  // -------------------------------------------------------------------------
  const staticTypes = new Set(['script', 'stylesheet', 'image', 'font', 'media'])
  const staticWithoutCache = entries.filter(
    (entry) =>
      staticTypes.has(entry.resourceType) &&
      entry.status >= 200 &&
      entry.status < 300 &&
      !getHeaderValue(entry.response.headers, 'cache-control') &&
      !getHeaderValue(entry.response.headers, 'expires'),
  )
  if (staticWithoutCache.length > 0) {
    add({
      id: 'caching.static-no-cache-control',
      category: 'caching',
      severity: 'warning',
      title: `${staticWithoutCache.length.toLocaleString()} static asset${staticWithoutCache.length === 1 ? '' : 's'} without cache headers`,
      summary:
        'Scripts, styles, images or fonts were served without Cache-Control or Expires.',
      impact:
        'Browsers fall back to heuristic caching, which behaves inconsistently and can force repeated downloads or stale assets.',
      recommendation:
        'Use content-hashed filenames and `Cache-Control: public, max-age=31536000, immutable` for immutable assets. Use a short max-age or revalidation for HTML entry points.',
      affected: staticWithoutCache,
      tags: ['cache-control', 'immutable', 'static-assets'],
    })
  } else if (entries.some((entry) => staticTypes.has(entry.resourceType))) {
    pass(
      'caching.static-no-cache-control',
      'caching',
      'Static assets have cache headers',
      'Captured scripts, styles, images and fonts declare Cache-Control or Expires.',
    )
  }

  const noStoreStatic = entries.filter((entry) => {
    if (!staticTypes.has(entry.resourceType)) return false
    const directives = parseCacheControl(
      getHeaderValue(entry.response.headers, 'cache-control'),
    )
    return directives.has('no-store') || directives.has('no-cache')
  })
  if (noStoreStatic.length > 0) {
    add({
      id: 'caching.static-no-store',
      category: 'caching',
      severity: 'warning',
      title: `${noStoreStatic.length.toLocaleString()} static asset${noStoreStatic.length === 1 ? '' : 's'} marked no-store/no-cache`,
      summary:
        'Static assets are explicitly prevented from being reused. This is often a global middleware default applied too broadly.',
      impact:
        'Every navigation can redownload the same JS/CSS/fonts, wasting bandwidth and delaying repeat visits.',
      recommendation:
        'Scope no-store to sensitive HTML/API responses. Serve fingerprinted static assets with a long max-age and immutable.',
      affected: noStoreStatic,
      tags: ['no-store', 'cache-control', 'static-assets'],
    })
  }

  const repeatedStatic = [...urlGroups.entries()]
    .filter(([, group]) => {
      const first = group[0]
      return (
        first !== undefined &&
        staticTypes.has(first.resourceType) &&
        group.length > 1 &&
        group.every((entry) => !entry.cache.hit && !entry.cache.revalidated)
      )
    })
    .flatMap(([, group]) => group)
  if (repeatedStatic.length > 0) {
    add({
      id: 'caching.repeated-static',
      category: 'caching',
      severity: 'info',
      title: `${repeatedStatic.length} repeated static asset downloads were not served from cache`,
      summary:
        'The same static URL appears more than once and no entry is marked as a cache hit or 304 revalidation.',
      impact:
        'Repeat navigation may be paying for assets that should be cached.',
      recommendation:
        'Inspect Cache-Control, Vary and CDN cache status. Confirm the HAR was captured with cache enabled and that the asset is not cache-busted on every build.',
      affected: repeatedStatic,
      tags: ['cache-hit', 'revalidation', 'static-assets'],
    })
  } else {
    pass(
      'caching.repeated-static',
      'caching',
      'No repeated uncached static downloads',
      'Repeated static URLs were served from cache or revalidated.',
    )
  }

  if (cache.sensitiveCacheable > 0) {
    const affected = entries.filter((entry) => {
      if (entry.response.cookies.length === 0) return false
      const directives = parseCacheControl(
        getHeaderValue(entry.response.headers, 'cache-control'),
      )
      const maxAge = parseMaxAge(getHeaderValue(entry.response.headers, 'cache-control'))
      return (
        !directives.has('no-store') &&
        !directives.has('private') &&
        !directives.has('no-cache') &&
        ((maxAge !== null && maxAge > 0) || directives.has('public'))
      )
    })
    add({
      id: 'caching.sensitive-cacheable',
      category: 'caching',
      severity: 'warning',
      title: `${cache.sensitiveCacheable} response${cache.sensitiveCacheable === 1 ? '' : 's'} set cookies and allow caching`,
      summary:
        'A response that sets cookies is marked cacheable without private/no-store protection.',
      impact:
        'Shared caches can replay personalized content or Set-Cookie headers to other users, which is both a privacy and session-security risk.',
      recommendation:
        'Add `Cache-Control: private, no-store` (or the narrowest safe policy) to authenticated/personalized responses. Confirm CDN behavior for Set-Cookie.',
      affected,
      tags: ['cache', 'cookies', 'privacy', 'cdn'],
    })
  } else {
    pass(
      'caching.sensitive-cacheable',
      'caching',
      'No obvious cookie-setting cache risk',
      'No cacheable response with Set-Cookie was identified.',
    )
  }

  // -------------------------------------------------------------------------
  // Security
  // -------------------------------------------------------------------------
  if (httpEntries.length > 0) {
    const active = httpEntries.filter((entry) =>
      ['document', 'script', 'stylesheet', 'xhr', 'fetch', 'websocket'].includes(
        entry.resourceType,
      ),
    )
    add({
      id: 'security.plaintext-http',
      category: 'security',
      severity: active.length > 0 || httpEntries.some((entry) => entry.request.cookies.length > 0)
        ? 'critical'
        : 'warning',
      title: `${httpEntries.length.toLocaleString()} request${httpEntries.length === 1 ? '' : 's'} used plaintext HTTP`,
      summary: 'Unencrypted HTTP exposes URLs, headers, cookies and bodies to interception.',
      impact:
        'On hostile networks an attacker can read or modify traffic. Cookies and bearer tokens sent over HTTP should be treated as compromised.',
      recommendation:
        'Redirect all HTTP to HTTPS at the edge, set HSTS only after HTTPS is reliable, and mark cookies Secure. Update hard-coded http:// resource URLs.',
      affected: httpEntries,
      tags: ['http', 'tls', 'transport'],
      detail: `${summary.httpRequests} of ${summary.requestCount} requests were plaintext`,
    })
  } else {
    pass(
      'security.plaintext-http',
      'security',
      'All HTTP traffic is encrypted',
      'Every captured request used HTTPS.',
    )
  }

  if (security.transport.activeMixedContentEntries > 0) {
    const affected = entries.filter(
      (entry) =>
        entry.scheme === 'http' &&
        ['script', 'stylesheet', 'xhr', 'fetch', 'websocket'].includes(
          entry.resourceType,
        ),
    )
    add({
      id: 'security.mixed-content',
      category: 'security',
      severity: 'critical',
      title: `${security.transport.activeMixedContentEntries} active mixed-content request${security.transport.activeMixedContentEntries === 1 ? '' : 's'}`,
      summary:
        'An HTTPS page loaded active content (script, style, fetch, XHR or WebSocket) over HTTP.',
      impact:
        'Browsers block or upgrade some mixed content, while other cases fail silently. When allowed, the HTTP resource can be modified by a network attacker and run in the HTTPS origin.',
      recommendation:
        'Change mixed resources to https:// or protocol-relative URLs, enforce `upgrade-insecure-requests` in CSP, and check for stale third-party embeds.',
      affected,
      tags: ['mixed-content', 'https', 'csp'],
    })
  } else {
    pass(
      'security.mixed-content',
      'security',
      'No active mixed content',
      'HTTPS pages did not load active resources over HTTP.',
    )
    if (security.transport.mixedContentEntries > 0) {
      add({
        id: 'security.passive-mixed-content',
        category: 'security',
        severity: 'info',
        title: `${security.transport.mixedContentEntries} passive mixed-content request${security.transport.mixedContentEntries === 1 ? '' : 's'}`,
        summary:
          'Images or other passive resources were loaded over HTTP from an HTTPS page.',
        impact:
          'The page loses full transport integrity and browsers may show warnings or block the content.',
        recommendation:
          'Serve every subresource over HTTPS and add CSP `upgrade-insecure-requests` while migrating.',
        affected: entries.filter(
          (entry) =>
            entry.scheme === 'http' &&
            !['document', 'script', 'stylesheet', 'xhr', 'fetch', 'websocket'].includes(
              entry.resourceType,
            ),
        ),
        tags: ['mixed-content', 'https'],
      })
    }
  }

  if (security.transport.sensitiveOverHttp > 0) {
    const affected = httpEntries.filter(
      (entry) =>
        getHeaderValue(entry.request.headers, 'authorization') ||
        entry.request.cookies.some((cookie) => cookie.sensitive) ||
        entry.query.some((query) => query.sensitive && query.value.length > 0),
    )
    add({
      id: 'security.sensitive-over-http',
      category: 'security',
      severity: 'critical',
      title: 'Credentials were sent over plaintext HTTP',
      summary:
        'At least one HTTP request carried an Authorization header, a sensitive cookie, or a secret-looking query parameter.',
      impact:
        'Any observer on the path can capture and replay the credential. HTTPS is mandatory for anything that authenticates a user or service.',
      recommendation:
        'Rotate exposed credentials, enforce HTTPS, and verify redirects happen before secrets are sent. Never rely on a client-side check alone.',
      affected,
      tags: ['credentials', 'http', 'tls'],
    })
  } else {
    pass(
      'security.sensitive-over-http',
      'security',
      'No credentials over plaintext HTTP',
      'No sensitive authentication material was observed on HTTP requests.',
    )
  }

  const sensitiveSecretCount =
    security.secrets.severityCounts.critical + security.secrets.severityCounts.warning
  if (sensitiveSecretCount > 0) {
    const secretFindings = security.secrets.findings.filter(
      (finding) => finding.severity !== 'info' && finding.category !== 'cookie',
    )
    const affected = entries.filter((entry) =>
      secretFindings.some((finding) => finding.entryId === entry.id),
    )
    add({
      id: 'security.secrets',
      category: 'security',
      severity: security.secrets.severityCounts.critical > 0 ? 'critical' : 'warning',
      title: `${sensitiveSecretCount.toLocaleString()} credential or sensitive value detection${sensitiveSecretCount === 1 ? '' : 's'}`,
      summary:
        'The local scanner found authentication headers, tokens, API keys, private keys or other sensitive fields inside the capture.',
      impact:
        'A HAR file is a credential dump by default. Sharing it on a ticket, chat or cloud drive can lead to account takeover.',
      recommendation:
        'Open the Security view, inspect the masked findings, then export a redacted HAR before sharing. Rotate any live credential that has already left your control.',
      affected,
      tags: ['secrets', 'credentials', 'redaction'],
      detail: `${security.secrets.severityCounts.critical} critical, ${security.secrets.severityCounts.warning} warning detections; ${security.secrets.findings.filter((finding) => finding.severity !== 'info').slice(0, 5).map((finding) => finding.label).join(', ')}`,
    })
  } else {
    pass(
      'security.secrets',
      'security',
      'No live credentials detected',
      `Scanned ${security.secrets.scannedEntries.toLocaleString()} requests for common token, key and authorization patterns.`,
    )
  }

  const piiTotal =
    security.secrets.pii.cards + security.secrets.pii.ssns + security.secrets.pii.emails
  if (piiTotal > 0) {
    const piiFindings = security.secrets.findings.filter((finding) => finding.piiType !== null)
    const affected = entries.filter((entry) =>
      piiFindings.some((finding) => finding.entryId === entry.id),
    )
    add({
      id: 'privacy.pii',
      category: 'privacy',
      severity: security.secrets.pii.cards > 0 || security.secrets.pii.ssns > 0
        ? 'critical'
        : 'warning',
      title: 'Personal data is present in the capture',
      summary: `Detected ${security.secrets.pii.emails.toLocaleString()} email patterns, ${security.secrets.pii.cards.toLocaleString()} Luhn-valid card numbers and ${security.secrets.pii.ssns.toLocaleString()} SSN-shaped values.`,
      impact:
        'HAR files often contain customer data. Sharing or retaining them may violate privacy policy or regulations.',
      recommendation:
        'Use the redaction export, remove request/response bodies where possible, define a retention period, and never attach raw HARs to public issues.',
      affected,
      tags: ['pii', 'privacy', 'redaction', 'compliance'],
    })
  } else {
    pass(
      'privacy.pii',
      'privacy',
      'No common PII patterns detected',
      'No email, Luhn-valid card number or SSN-shaped values were found in scanned text.',
    )
  }

  const cookieIssues = security.cookies.filter(
    (cookie) =>
      cookie.attributesKnown > 0 &&
      (cookie.missingSecure > 0 || cookie.missingHttpOnly > 0 || cookie.missingSameSite > 0),
  )
  if (cookieIssues.length > 0) {
    const affected = entries.filter((entry) =>
      entry.response.cookies.some(
        (cookie) =>
          cookie.attributesKnown && (!cookie.secure || !cookie.httpOnly || !cookie.sameSite),
      ),
    )
    const sensitiveMissing = cookieIssues.filter(
      (cookie) => cookie.sensitive && (cookie.missingSecure > 0 || cookie.missingHttpOnly > 0),
    )
    add({
      id: 'security.insecure-cookies',
      category: 'security',
      severity: sensitiveMissing.length > 0 ? 'critical' : 'warning',
      title: `${cookieIssues.length} cookie definition${cookieIssues.length === 1 ? '' : 's'} missing security attributes`,
      summary:
        'Cookies are missing Secure, HttpOnly and/or SameSite. Some captures do not retain cookie attributes, so only cookies with known attributes are counted.',
      impact:
        'Missing HttpOnly exposes the cookie to XSS; missing Secure allows leakage over HTTP; missing SameSite enables cross-site request abuse in some flows.',
      recommendation:
        'Set `Secure`, `HttpOnly` and an explicit `SameSite=Lax` or `Strict` for session cookies. Use `SameSite=None; Secure` only when cross-site delivery is required. Verify the Set-Cookie header at the edge.',
      affected,
      tags: ['cookies', 'samesite', 'httponly', 'xss'],
      detail: `${sensitiveMissing.length} sensitive cookie definitions have missing Secure/HttpOnly attributes`,
    })
  } else {
    pass(
      'security.insecure-cookies',
      'security',
      'Cookie flags look healthy',
      'Known cookie attributes include Secure, HttpOnly and SameSite.',
    )
  }

  const totalDocuments = security.documents
  const cspMissingOrWeak = security.csp.missing > 0 || security.csp.weak > 0
  const cspAffected = documents.filter((entry) => {
    const header = getHeaderValue(entry.response.headers, 'content-security-policy')
    return !header || analyzeCspValue(header).weak
  })
  if (totalDocuments > 0 && cspMissingOrWeak) {
    add({
      id: 'security.csp',
      category: 'security',
      severity: 'warning',
      title:
        security.csp.present === 0
          ? 'No Content-Security-Policy on HTML documents'
          : 'Content-Security-Policy is weak or incomplete',
      summary:
        security.csp.present === 0
          ? `${security.csp.missing} of ${totalDocuments} HTML document responses had no enforcing CSP.`
          : `${security.csp.weak} CSP response${security.csp.weak === 1 ? '' : 's'} use unsafe-inline, unsafe-eval, wildcard sources or omit a script policy.`,
      impact:
        'CSP is a defence-in-depth control against XSS and malicious third-party script injection. A weak policy provides little protection.',
      recommendation:
        'Start in report-only mode, eliminate inline script (use nonces/hashes), remove unsafe-eval, restrict script-src to first-party/CDN origins, and add object-src/base-uri/frame-ancestors directives. Then enforce.',
      affected: cspAffected,
      tags: ['csp', 'xss', 'headers'],
      detail: `unsafe-inline: ${security.csp.unsafeInline}, unsafe-eval: ${security.csp.unsafeEval}, wildcard/data: ${security.csp.wildcard}, report-only: ${security.csp.reportOnly}`,
    })
  } else if (totalDocuments > 0) {
    pass(
      'security.csp',
      'security',
      'Content-Security-Policy present',
      'Every captured HTML document response has an enforcing CSP without the most common weak directives.',
    )
  }

  if (httpsDocuments.length > 0) {
    const hstsAffected = httpsDocuments.filter((entry) => {
      const header = getHeaderValue(entry.response.headers, 'strict-transport-security')
      if (!header) return true
      const parsed = parseHsts(header)
      return parsed.maxAge === null || parsed.maxAge < 15_552_000
    })
    const missingHsts = httpsDocuments.filter(
      (entry) => !getHeaderValue(entry.response.headers, 'strict-transport-security'),
    )
    if (hstsAffected.length > 0) {
      add({
        id: 'security.hsts',
        category: 'security',
        severity: 'warning',
        title:
          missingHsts.length > 0
            ? 'Strict-Transport-Security is missing on HTTPS documents'
            : 'HSTS max-age is shorter than six months',
        summary:
          missingHsts.length > 0
            ? `${missingHsts.length} of ${httpsDocuments.length} HTTPS document responses did not include HSTS.`
            : `HSTS was present but ${security.hsts.weak} response${security.hsts.weak === 1 ? '' : 's'} use a short max-age.`,
        impact:
          'Without HSTS, a first visit over HTTP or a downgrade attempt can be intercepted before the browser upgrades.',
        recommendation:
          'Roll out `Strict-Transport-Security: max-age=31536000; includeSubDomains` (add preload only when the whole domain estate is ready). Ensure HTTP redirects to HTTPS first.',
        affected: hstsAffected,
        tags: ['hsts', 'https', 'headers'],
        detail: `HSTS present on ${security.hsts.present} document responses; ${security.hsts.includeSubDomains} includeSubDomains; ${security.hsts.preload} preload`,
      })
    } else {
      pass(
        'security.hsts',
        'security',
        'HSTS present on HTTPS documents',
        'HTTPS documents instruct browsers to use HTTPS with a sufficiently long max-age.',
      )
    }
  }

  if (totalDocuments > 0) {
    const xctoWeak = security.headers.find((header) => header.key === 'xcto')
    const xctoMissingDocs = documents.filter(
      (entry) => !getHeaderValue(entry.response.headers, 'x-content-type-options'),
    )
    const xctoInvalidDocs = documents.filter((entry) => {
      const value = getHeaderValue(entry.response.headers, 'x-content-type-options')
      return value !== null && value.trim().toLowerCase() !== 'nosniff'
    })
    if (xctoWeak && xctoWeak.present < xctoWeak.total) {
      add({
        id: 'security.xcto',
        category: 'security',
        severity: 'info',
        title: 'X-Content-Type-Options is missing on some documents',
        summary: `${xctoWeak.total - xctoWeak.present} of ${xctoWeak.total} document responses lack the nosniff header.`,
        impact:
          'Without nosniff, some browsers may interpret a response as a different content type, increasing XSS risk in edge cases.',
        recommendation: 'Send `X-Content-Type-Options: nosniff` on all responses.',
        affected: xctoMissingDocs,
        tags: ['xcto', 'mime-sniffing', 'headers'],
      })
    }
    if (xctoWeak && xctoWeak.weak > 0) {
      add({
        id: 'security.xcto-value',
        category: 'security',
        severity: 'warning',
        title: 'X-Content-Type-Options has an invalid value',
        summary:
          'The header is present but is not exactly `nosniff`, so browsers may ignore it.',
        impact: 'The protection is not applied.',
        recommendation: 'Set the value to exactly `nosniff`.',
        affected: xctoInvalidDocs,
        tags: ['xcto', 'headers'],
      })
    }
    if (xctoWeak && xctoWeak.present === xctoWeak.total && xctoWeak.weak === 0) {
      pass(
        'security.xcto',
        'security',
        'X-Content-Type-Options present',
        'All captured document responses use nosniff.',
      )
    }

    const frame = security.headers.find((header) => header.key === 'frame')
    const frameMissingDocs = documents.filter((entry) => {
      const cspValue = getHeaderValue(entry.response.headers, 'content-security-policy')
      const hasFrameAncestors = cspValue
        ? parseCsp(cspValue).directives.has('frame-ancestors')
        : false
      return !getHeaderValue(entry.response.headers, 'x-frame-options') && !hasFrameAncestors
    })
    if (frame && frame.present < frame.total) {
      add({
        id: 'security.frame-protection',
        category: 'security',
        severity: 'warning',
        title: 'Frame protection is missing on some documents',
        summary: `${frame.total - frame.present} of ${frame.total} document responses use neither X-Frame-Options nor CSP frame-ancestors.`,
        impact: 'The pages may be embeddable in a hostile origin, enabling clickjacking.',
        recommendation:
          'Set `X-Frame-Options: DENY` or, preferably, CSP `frame-ancestors \'none\'` (or a narrow allowlist).',
        affected: frameMissingDocs,
        tags: ['clickjacking', 'frame-ancestors', 'headers'],
      })
    } else if (frame) {
      pass(
        'security.frame-protection',
        'security',
        'Frame protection present',
        'Captured documents prevent framing or restrict it via CSP.',
      )
    }

    const referrer = security.headers.find((header) => header.key === 'referrer')
    const referrerMissingDocs = documents.filter(
      (entry) => !getHeaderValue(entry.response.headers, 'referrer-policy'),
    )
    if (referrer && referrer.present < referrer.total) {
      add({
        id: 'security.referrer-policy',
        category: 'security',
        severity: 'info',
        title: 'Referrer-Policy is missing on some documents',
        summary: `${referrer.total - referrer.present} of ${referrer.total} document responses do not declare a referrer policy.`,
        impact:
          'URLs—including query parameters—may leak to third parties and analytics through the Referer header.',
        recommendation:
          'Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer` if the product does not need referrer data.',
        affected: referrerMissingDocs,
        tags: ['referrer', 'privacy', 'headers'],
      })
    }

    const permissions = security.headers.find((header) => header.key === 'permissions')
    const permissionsMissingDocs = documents.filter(
      (entry) => !getHeaderValue(entry.response.headers, 'permissions-policy'),
    )
    if (permissions && permissions.present < permissions.total) {
      add({
        id: 'security.permissions-policy',
        category: 'security',
        severity: 'info',
        title: 'Permissions-Policy is missing on some documents',
        summary: `${permissions.total - permissions.present} of ${permissions.total} document responses do not restrict powerful browser features.`,
        impact:
          'Third-party or injected code may request camera, microphone, geolocation or other capabilities.',
        recommendation:
          'Disable unused features explicitly, for example `camera=(), microphone=(), geolocation=()`, and allowlist only what the app needs.',
        affected: permissionsMissingDocs,
        tags: ['permissions-policy', 'headers'],
      })
    }
  }

  if (security.serverDisclosure.server > 0 || security.serverDisclosure.poweredBy > 0) {
    const affected = entries.filter(
      (entry) =>
        getHeaderValue(entry.response.headers, 'server') ||
        getHeaderValue(entry.response.headers, 'x-powered-by'),
    )
    add({
      id: 'security.server-disclosure',
      category: 'security',
      severity: 'info',
      title: 'Server software banners are exposed',
      summary:
        'Responses include Server and/or X-Powered-By headers. Version banners make targeted exploitation easier.',
      impact: 'Attackers can fingerprint framework/server versions without active scanning.',
      recommendation:
        'Remove X-Powered-By and minimize Server banners at the proxy/application layer. Keep the underlying software patched; obscurity is not a substitute.',
      affected: affected.slice(0, 100),
      tags: ['fingerprinting', 'headers', 'hardening'],
      detail: security.serverDisclosure.samples.join(' · '),
    })
  }

  if (security.corsWildcard.length > 0) {
    const affected = entries.filter((entry) =>
      security.corsWildcard.some((finding) => finding.entryId === entry.id),
    )
    add({
      id: 'security.cors-wildcard',
      category: 'security',
      severity: security.corsCredentialsWildcard > 0 ? 'critical' : 'warning',
      title:
        security.corsCredentialsWildcard > 0
          ? 'CORS wildcard is combined with credentials'
          : 'CORS wildcard allows any origin',
      summary:
        security.corsCredentialsWildcard > 0
          ? 'Access-Control-Allow-Origin: * appears with Access-Control-Allow-Credentials: true. Browsers reject this combination, and it indicates confused CORS configuration.'
          : 'At least one response allows any origin via Access-Control-Allow-Origin: *. If the endpoint is not intentionally public, this over-shares data.',
      impact:
        'Overly broad CORS can let hostile origins read authenticated API responses when combined with cookie/proxy misconfigurations.',
      recommendation:
        'Reflect only an explicit allowlist of origins, avoid credentials with wildcard hosts, and keep preflight responses minimal. Test the real browser behavior, not just curl.',
      affected,
      tags: ['cors', 'allow-origin', 'api'],
      detail: `${security.corsWildcard.length} wildcard responses, ${security.corsCredentialsWildcard} with credentials`,
    })
  } else {
    pass(
      'security.cors-wildcard',
      'security',
      'No wildcard CORS observed',
      'Access-Control-Allow-Origin: * was not found.',
    )
  }

  if (security.basicAuth > 0) {
    const affected = entries.filter(
      (entry) => parseAuthScheme(getHeaderValue(entry.request.headers, 'authorization')) === 'basic',
    )
    add({
      id: 'security.basic-auth',
      category: 'security',
      severity: 'warning',
      title: `${security.basicAuth} Basic authentication request${security.basicAuth === 1 ? '' : 's'}`,
      summary:
        'HTTP Basic credentials are base64-encoded, not encrypted. They are only safe inside TLS and still expose reusable credentials in the HAR.',
      impact: 'Anyone with the HAR can decode and replay the credentials.',
      recommendation:
        'Prefer short-lived bearer tokens or mTLS for service auth. If Basic is required, enforce HTTPS and remove the Authorization header before sharing.',
      affected,
      tags: ['basic-auth', 'credentials', 'authorization'],
    })
  }

  const missingContentType = entries.filter(
    (entry) =>
      entry.response.content.size > 0 &&
      entry.status !== 204 &&
      entry.status !== 304 &&
      !getHeaderValue(entry.response.headers, 'content-type'),
  )
  if (missingContentType.length > 0) {
    add({
      id: 'content.missing-content-type',
      category: 'content',
      severity: 'info',
      title: `${missingContentType.length} response${missingContentType.length === 1 ? '' : 's'} without Content-Type`,
      summary: 'Bodies were returned without a media type, forcing browsers to sniff.',
      impact:
        'Sniffing can lead to incorrect rendering and, in edge cases, content confusion vulnerabilities.',
      recommendation: 'Always send an explicit Content-Type with a charset for text.',
      affected: missingContentType,
      tags: ['content-type', 'headers'],
    })
  }

  const cookieHeaderTooLarge = entries.filter((entry) => {
    const cookieHeader = getHeaderValue(entry.request.headers, 'cookie')
    return cookieHeader !== null && cookieHeader.length > 4_096
  })
  if (cookieHeaderTooLarge.length > 0) {
    add({
      id: 'performance.large-cookie-header',
      category: 'performance',
      severity: 'warning',
      title: 'Cookie header exceeds 4 KiB',
      summary:
        'Large cookies are sent with every matching request and can exceed header limits at proxies.',
      impact:
        'This adds upload bandwidth to every request and can cause 431 Request Header Fields Too Large errors.',
      recommendation:
        'Store only a session identifier client-side. Keep other state server-side or in localStorage when appropriate, and remove stale cookies.',
      affected: cookieHeaderTooLarge,
      tags: ['cookies', 'headers', '431'],
    })
  }

  const missingBodies = entries.filter(
    (entry) =>
      isTextMimeType(entry.mimeType) &&
      entry.response.content.size > 0 &&
      entry.response.content.text === null,
  )
  if (missingBodies.length > 0) {
    add({
      id: 'content.missing-bodies',
      category: 'content',
      severity: 'info',
      title: `${missingBodies.length} text response${missingBodies.length === 1 ? '' : 's'} without captured body`,
      summary:
        'The HAR records a body size but does not include the body text. Many browser extensions deliberately omit bodies.',
      impact:
        'Body-dependent analysis (error messages, API payloads, secret scanning) is incomplete for these requests.',
      recommendation:
        'Re-capture with response bodies preserved if you need to inspect payloads, then redact and handle the file as sensitive.',
      affected: missingBodies,
      tags: ['capture-settings', 'bodies'],
    })
  }

  const thirdPartyCookieRequests = entries.filter(
    (entry) => entry.thirdParty && entry.request.cookies.length > 0,
  )
  if (thirdPartyCookieRequests.length > 0) {
    add({
      id: 'privacy.third-party-cookies',
      category: 'privacy',
      severity: 'info',
      title: `${thirdPartyCookieRequests.length.toLocaleString()} third-party request${thirdPartyCookieRequests.length === 1 ? '' : 's'} sent cookies`,
      summary:
        'Cookies were attached to requests whose registrable domain differs from the page’s first-party domain.',
      impact:
        'Third-party cookies enable cross-site tracking and can break under modern browser privacy restrictions, causing hard-to-reproduce errors.',
      recommendation:
        'Audit third-party embeds/cookie domains, prefer first-party or cookieless integrations, and verify behavior in browsers that block third-party cookies.',
      affected: thirdPartyCookieRequests,
      tags: ['cookies', 'third-party', 'tracking'],
    })
  }

  const thirdPartyShare = summary.thirdPartyRatio
  if (thirdPartyShare > config.thirdPartyRatio && summary.thirdPartyRequests >= 5) {
    const affected = entries.filter((entry) => entry.thirdParty)
    add({
      id: 'privacy.third-party-share',
      category: 'privacy',
      severity: thirdPartyShare > 0.5 ? 'warning' : 'info',
      title: `${formatPercent(thirdPartyShare)} of requests go to third parties`,
      summary: `${summary.thirdPartyRequests} of ${summary.requestCount} requests target a different registrable domain from the primary document.`,
      impact:
        'Third-party requests add latency, privacy exposure and failure modes outside your control. They also complicate CSP and caching.',
      recommendation:
        'Group requests by domain. Remove unused analytics/tags, self-host critical fonts/scripts, set strict connect-src, and consider privacy-preserving alternatives.',
      affected,
      tags: ['third-party', 'privacy', 'latency'],
      detail: `Approximate first-party domain: ${context.pages[0]?.primaryDomain ?? 'unknown'}`,
    })
  } else {
    pass(
      'privacy.third-party-share',
      'privacy',
      'Third-party traffic is limited',
      `Third-party requests account for ${formatPercent(thirdPartyShare)} of the capture.`,
    )
  }

  // -------------------------------------------------------------------------
  // Additional useful context (not scored)
  // -------------------------------------------------------------------------
  if (timing.phases.ssl.known > 0) {
    const tlsTotal = timing.phases.ssl.total
    if (tlsTotal > 0) {
      pass(
        'timing.tls-observed',
        'performance',
        'TLS timing is available',
        `TLS setup time was observed across ${timing.phases.ssl.known} requests (${formatDuration(tlsTotal)} total).`,
      )
    }
  }
  if (security.secrets.truncatedEntries > 0) {
    add({
      id: 'security.secret-scan-truncated',
      category: 'content',
      severity: 'info',
      title: 'Secret scan skipped part of some large bodies',
      summary: `${security.secrets.truncatedEntries} body${security.secrets.truncatedEntries === 1 ? '' : 's'} exceeded the 1 MB scan window.`,
      impact:
        'A secret after the first megabyte may not be detected. The file is still treated as sensitive.',
      recommendation:
        'Treat the entire HAR as sensitive. Redact whole bodies for sharing instead of relying on pattern matches.',
      affected: entries.slice(0, 100),
      tags: ['scan-limit', 'redaction'],
    })
  }

  findings.sort((a, b) => {
    const order = { critical: 0, warning: 1, info: 2 }
    return (
      order[a.severity] - order[b.severity] ||
      a.category.localeCompare(b.category) ||
      a.title.localeCompare(b.title)
    )
  })

  return {
    findings,
    passedChecks,
    scores: computeScores(findings),
  }
}

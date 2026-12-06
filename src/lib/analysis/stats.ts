import type {
  CountItem,
  CacheSummary,
  CompressionSummary,
  Distributions,
  DomainStat,
  HistogramBucket,
  PageStat,
  PhaseStat,
  Summary,
  TimeBucket,
  TimingStats,
} from './types'
import type { AnalysisConfig } from './types'
import type { NormalizedEntry, NormalizedPage, ResourceType } from '../har/types'
import { registrableDomain } from '../domain'
import { getHeaderValue, isCompressedEncoding, isTextMimeType, parseCacheControl, parseMaxAge } from '../http'
import { normalizeProtocol, statusClass } from '../format'

export function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0
  if (sorted.length === 1) return sorted[0] ?? 0
  const clamped = Math.min(1, Math.max(0, p))
  const index = (sorted.length - 1) * clamped
  const lower = Math.floor(index)
  const upper = Math.ceil(index)
  const low = sorted[lower] ?? 0
  const high = sorted[upper] ?? low
  return low + (high - low) * (index - lower)
}

function minOf(values: number[]): number | null {
  if (values.length === 0) return null
  let min = values[0] ?? 0
  for (const value of values) if (value < min) min = value
  return min
}

function maxOf(values: number[]): number | null {
  if (values.length === 0) return null
  let max = values[0] ?? 0
  for (const value of values) if (value > max) max = value
  return max
}

function isDocument(entry: NormalizedEntry): boolean {
  return entry.resourceType === 'document' || entry.mimeType.includes('text/html')
}

export function buildSummary(entries: NormalizedEntry[], pageCount: number): Summary {
  const durations = entries.map((entry) => entry.durationMs).sort((a, b) => a - b)
  const ttfb = entries
    .map((entry) => entry.timings.wait)
    .filter((value): value is number => value !== null)
    .sort((a, b) => a - b)
  const starts = entries
    .map((entry) => entry.startedAtMs)
    .filter((value): value is number => value !== null)
  const ends = entries
    .filter((entry) => entry.startedAtMs !== null)
    .map((entry) => (entry.startedAtMs ?? 0) + entry.durationMs)
  const startMs = minOf(starts)
  const endMs = maxOf(ends)
  const spanMs = startMs !== null && endMs !== null ? Math.max(0, endMs - startMs) : 0
  const totalDuration = entries.reduce((sum, entry) => sum + entry.durationMs, 0)
  const transferredBytes = entries.reduce((sum, entry) => sum + entry.sizes.transferBytes, 0)
  const contentBytes = entries.reduce((sum, entry) => sum + entry.sizes.contentBytes, 0)
  const requestHeaderBytes = entries.reduce(
    (sum, entry) => sum + entry.sizes.requestHeaderBytes,
    0,
  )
  const requestBodyBytes = entries.reduce(
    (sum, entry) => sum + entry.sizes.requestBodyBytes,
    0,
  )
  const responseHeaderBytes = entries.reduce(
    (sum, entry) => sum + entry.sizes.responseHeaderBytes,
    0,
  )
  const responseBodyBytes = entries.reduce(
    (sum, entry) => sum + entry.sizes.responseBodyBytes,
    0,
  )
  const requestBytes = requestHeaderBytes + requestBodyBytes
  const compressionSavedBytes = entries.reduce(
    (sum, entry) => sum + entry.sizes.compressionSavedBytes,
    0,
  )
  const networkErrorCount = entries.filter((entry) => entry.status === 0 || entry.error).length
  const serverErrorCount = entries.filter((entry) => entry.status >= 500).length
  const clientErrorCount = entries.filter((entry) => entry.status >= 400 && entry.status < 500).length
  const failedCount = entries.filter((entry) => entry.failed).length
  const redirectCount = entries.filter((entry) => entry.status >= 300 && entry.status < 400).length
  const cacheHits = entries.filter((entry) => entry.cache.hit).length
  const cacheRevalidated = entries.filter((entry) => entry.cache.revalidated).length
  const thirdPartyEntries = entries.filter((entry) => entry.thirdParty)
  const thirdPartyBytes = thirdPartyEntries.reduce(
    (sum, entry) => sum + entry.sizes.transferBytes,
    0,
  )
  const hosts = new Set(entries.map((entry) => entry.host).filter(Boolean))
  const domains = new Set(
    entries.map((entry) => registrableDomain(entry.host)).filter(Boolean),
  )
  const urls = new Set(entries.map((entry) => `${entry.method} ${entry.url}`))
  const httpsRequests = entries.filter((entry) => entry.scheme === 'https').length
  const httpRequests = entries.filter((entry) => entry.scheme === 'http').length
  const compressedTextBytes = entries
    .filter(
      (entry) =>
        isTextMimeType(entry.mimeType) &&
        isCompressedEncoding(getHeaderValue(entry.response.headers, 'content-encoding')),
    )
    .reduce((sum, entry) => sum + entry.response.content.size, 0)
  const uncompressedTextBytes = entries
    .filter(
      (entry) =>
        isTextMimeType(entry.mimeType) &&
        !isCompressedEncoding(getHeaderValue(entry.response.headers, 'content-encoding')) &&
        entry.response.content.size > 0,
    )
    .reduce((sum, entry) => sum + entry.response.content.size, 0)
  const slowest = [...entries]
    .sort((a, b) => b.durationMs - a.durationMs)
    .slice(0, 10)
  const largest = [...entries]
    .sort((a, b) => b.sizes.transferBytes - a.sizes.transferBytes)
    .slice(0, 10)

  return {
    requestCount: entries.length,
    failedCount,
    errorRate: entries.length > 0 ? failedCount / entries.length : 0,
    networkErrorCount,
    clientErrorCount,
    serverErrorCount,
    redirectCount,
    successCount: entries.filter((entry) => entry.status >= 200 && entry.status < 300).length,
    cacheHits,
    cacheRevalidated,
    cacheHitRate:
      entries.length > 0 ? (cacheHits + cacheRevalidated) / entries.length : 0,
    transferredBytes,
    contentBytes,
    requestBytes,
    requestHeaderBytes,
    requestBodyBytes,
    responseHeaderBytes,
    responseBodyBytes,
    compressionSavedBytes,
    startMs,
    endMs,
    spanMs,
    requestsPerSecond: spanMs > 0 ? entries.length / (spanMs / 1000) : 0,
    averageDurationMs: entries.length > 0 ? totalDuration / entries.length : 0,
    medianDurationMs: percentile(durations, 0.5),
    p75DurationMs: percentile(durations, 0.75),
    p90DurationMs: percentile(durations, 0.9),
    p95DurationMs: percentile(durations, 0.95),
    p99DurationMs: percentile(durations, 0.99),
    maxDurationMs: durations.length > 0 ? (durations[durations.length - 1] ?? 0) : 0,
    averageTtfbMs:
      ttfb.length > 0 ? ttfb.reduce((sum, value) => sum + value, 0) / ttfb.length : 0,
    p95TtfbMs: percentile(ttfb, 0.95),
    thirdPartyRequests: thirdPartyEntries.length,
    thirdPartyBytes,
    thirdPartyRatio: entries.length > 0 ? thirdPartyEntries.length / entries.length : 0,
    uniqueHosts: hosts.size,
    uniqueDomains: domains.size,
    uniqueUrls: urls.size,
    httpsRequests,
    httpRequests,
    websocketRequests: entries.filter(
      (entry) => entry.resourceType === 'websocket' || entry.websocketMessages.length > 0,
    ).length,
    documentRequests: entries.filter(isDocument).length,
    pages: pageCount,
    compressedTextBytes,
    uncompressedTextBytes,
    slowest,
    largest,
  }
}

function aggregate(
  values: Array<{ label: string; bytes: number }>,
  limit?: number,
): CountItem[] {
  const map = new Map<string, CountItem>()
  for (const item of values) {
    const label = item.label || 'unknown'
    const existing = map.get(label)
    if (existing) {
      existing.count += 1
      existing.bytes += item.bytes
    } else {
      map.set(label, { label, count: 1, bytes: item.bytes })
    }
  }
  let items = [...map.values()].sort((a, b) => b.count - a.count)
  if (limit && items.length > limit) {
    const kept = items.slice(0, limit - 1)
    const rest = items.slice(limit - 1)
    const other: CountItem = {
      label: 'other',
      count: rest.reduce((sum, item) => sum + item.count, 0),
      bytes: rest.reduce((sum, item) => sum + item.bytes, 0),
    }
    items = [...kept, other]
  }
  return items
}

export function buildDistributions(entries: NormalizedEntry[]): Distributions {
  const statuses = new Map<number, CountItem>()
  for (const entry of entries) {
    const existing = statuses.get(entry.status)
    if (existing) {
      existing.count += 1
      existing.bytes += entry.sizes.transferBytes
    } else {
      statuses.set(entry.status, {
        label: entry.status === 0 ? 'failed' : String(entry.status),
        count: 1,
        bytes: entry.sizes.transferBytes,
      })
    }
  }
  const statusOrder = ['2xx', '3xx', '4xx', '5xx', '1xx', 'failed']
  const statusClassMap = new Map<string, CountItem>()
  for (const entry of entries) {
    const label = statusClass(entry.status)
    const existing = statusClassMap.get(label)
    if (existing) {
      existing.count += 1
      existing.bytes += entry.sizes.transferBytes
    } else {
      statusClassMap.set(label, { label, count: 1, bytes: entry.sizes.transferBytes })
    }
  }
  const statusClasses = [...statusClassMap.values()].sort(
    (a, b) => statusOrder.indexOf(a.label) - statusOrder.indexOf(b.label),
  )

  return {
    statuses: [...statuses.entries()]
      .sort(([a], [b]) => a - b)
      .map(([, value]) => value),
    statusClasses,
    methods: aggregate(
      entries.map((entry) => ({
        label: entry.method,
        bytes: entry.sizes.requestBodyBytes,
      })),
    ),
    resourceTypes: aggregate(
      entries.map((entry) => ({
        label: entry.resourceType,
        bytes: entry.sizes.transferBytes,
      })),
    ),
    mimeTypes: aggregate(
      entries.map((entry) => ({
        label: entry.mimeType.split(';')[0]?.trim() || 'unknown',
        bytes: entry.sizes.transferBytes,
      })),
      12,
    ),
    protocols: aggregate(
      entries.map((entry) => ({
        label: normalizeProtocol(entry.httpVersion),
        bytes: entry.sizes.transferBytes,
      })),
    ),
    schemes: aggregate(
      entries.map((entry) => ({
        label: entry.scheme || 'none',
        bytes: entry.sizes.transferBytes,
      })),
    ),
    initiators: aggregate(
      entries.map((entry) => ({
        label: entry.initiator?.type ?? 'unknown',
        bytes: entry.sizes.transferBytes,
      })),
    ),
    priorities: aggregate(
      entries.map((entry) => ({
        label: entry.priority ?? 'unknown',
        bytes: entry.sizes.transferBytes,
      })),
    ),
  }
}

function phaseStat(values: number[]): PhaseStat {
  if (values.length === 0) return { average: 0, p95: 0, total: 0, known: 0 }
  const sorted = [...values].sort((a, b) => a - b)
  return {
    average: values.reduce((sum, value) => sum + value, 0) / values.length,
    p95: percentile(sorted, 0.95),
    total: values.reduce((sum, value) => sum + value, 0),
    known: values.length,
  }
}

const DURATION_BUCKETS: Array<{ label: string; max: number }> = [
  { label: '<50 ms', max: 50 },
  { label: '50-100 ms', max: 100 },
  { label: '100-250 ms', max: 250 },
  { label: '250-500 ms', max: 500 },
  { label: '0.5-1 s', max: 1_000 },
  { label: '1-2 s', max: 2_000 },
  { label: '2-5 s', max: 5_000 },
  { label: '5-10 s', max: 10_000 },
  { label: '10 s+', max: Number.POSITIVE_INFINITY },
]

const TTFB_BUCKETS: Array<{ label: string; max: number }> = [
  { label: '<100 ms', max: 100 },
  { label: '100-300 ms', max: 300 },
  { label: '300-800 ms', max: 800 },
  { label: '0.8-1.5 s', max: 1_500 },
  { label: '1.5-3 s', max: 3_000 },
  { label: '3-10 s', max: 10_000 },
  { label: '10 s+', max: Number.POSITIVE_INFINITY },
]

function histogram(values: number[], buckets: Array<{ label: string; max: number }>): HistogramBucket[] {
  const result = buckets.map((bucket) => ({ label: bucket.label, count: 0 }))
  for (const value of values) {
    for (const [index, bucket] of buckets.entries()) {
      if (value < bucket.max) {
        const target = result[index]
        if (target) target.count += 1
        break
      }
    }
  }
  return result
}

export function buildTimingStats(entries: NormalizedEntry[]): TimingStats {
  const values = (key: keyof NormalizedEntry['timings']): number[] =>
    entries
      .map((entry) => entry.timings[key])
      .filter((value): value is number => value !== null)
  return {
    phases: {
      blocked: phaseStat(values('blocked')),
      dns: phaseStat(values('dns')),
      connect: phaseStat(values('connect')),
      ssl: phaseStat(values('ssl')),
      send: phaseStat(values('send')),
      wait: phaseStat(values('wait')),
      receive: phaseStat(values('receive')),
    },
    durationHistogram: histogram(
      entries.map((entry) => entry.durationMs),
      DURATION_BUCKETS,
    ),
    ttfbHistogram: histogram(values('wait'), TTFB_BUCKETS),
  }
}

const SIZE_BUCKETS: Array<{ label: string; max: number }> = [
  { label: '<10 KiB', max: 10 * 1024 },
  { label: '10-50 KiB', max: 50 * 1024 },
  { label: '50-100 KiB', max: 100 * 1024 },
  { label: '100-500 KiB', max: 500 * 1024 },
  { label: '0.5-1 MiB', max: 1024 * 1024 },
  { label: '1-5 MiB', max: 5 * 1024 * 1024 },
  { label: '5-10 MiB', max: 10 * 1024 * 1024 },
  { label: '10 MiB+', max: Number.POSITIVE_INFINITY },
]

export function buildSizeHistogram(entries: NormalizedEntry[]): HistogramBucket[] {
  return histogram(
    entries.map((entry) => entry.sizes.transferBytes),
    SIZE_BUCKETS,
  )
}

export function buildDomains(entries: NormalizedEntry[]): DomainStat[] {
  const map = new Map<string, { entries: NormalizedEntry[]; types: Map<ResourceType, number> }>()
  for (const entry of entries) {
    const key = entry.host || '(no host)'
    let group = map.get(key)
    if (!group) {
      group = { entries: [], types: new Map() }
      map.set(key, group)
    }
    group.entries.push(entry)
    group.types.set(entry.resourceType, (group.types.get(entry.resourceType) ?? 0) + 1)
  }
  const result: DomainStat[] = []
  for (const [host, group] of map) {
    const durations = group.entries.map((entry) => entry.durationMs).sort((a, b) => a - b)
    const resourceTypes: Partial<Record<ResourceType, number>> = {}
    for (const [type, count] of group.types) resourceTypes[type] = count
    result.push({
      host,
      domain: host === '(no host)' ? host : registrableDomain(host),
      requests: group.entries.length,
      transferBytes: group.entries.reduce((sum, entry) => sum + entry.sizes.transferBytes, 0),
      contentBytes: group.entries.reduce((sum, entry) => sum + entry.sizes.contentBytes, 0),
      errors: group.entries.filter((entry) => entry.failed).length,
      thirdParty: group.entries.some((entry) => entry.thirdParty),
      averageDurationMs:
        durations.length > 0
          ? durations.reduce((sum, value) => sum + value, 0) / durations.length
          : 0,
      p95DurationMs: percentile(durations, 0.95),
      resourceTypes,
    })
  }
  return result.sort((a, b) => b.transferBytes - a.transferBytes || b.requests - a.requests)
}

export function buildPages(pages: NormalizedPage[], entries: NormalizedEntry[]): PageStat[] {
  return pages.map((page) => {
    const pageEntries = entries.filter((entry) => entry.pageRef === page.id)
    const starts = pageEntries
      .map((entry) => entry.startedAtMs)
      .filter((value): value is number => value !== null)
    const endValues = pageEntries
      .filter((entry) => entry.startedAtMs !== null)
      .map((entry) => (entry.startedAtMs ?? 0) + entry.durationMs)
    const startMs = minOf(starts)
    const endMs = maxOf(endValues)
    return {
      id: page.id,
      title: page.title,
      requests: pageEntries.length,
      transferBytes: pageEntries.reduce((sum, entry) => sum + entry.sizes.transferBytes, 0),
      contentBytes: pageEntries.reduce((sum, entry) => sum + entry.sizes.contentBytes, 0),
      errors: pageEntries.filter((entry) => entry.failed).length,
      startMs,
      endMs,
      spanMs: startMs !== null && endMs !== null ? Math.max(0, endMs - startMs) : 0,
      slowestMs: pageEntries.reduce((max, entry) => Math.max(max, entry.durationMs), 0),
      onLoadMs: page.onLoadMs,
      onContentLoadMs: page.onContentLoadMs,
    }
  })
}

export function buildTimeSeries(entries: NormalizedEntry[], buckets = 40): TimeBucket[] {
  const valid = entries.filter(
    (entry): entry is NormalizedEntry & { startedAtMs: number } =>
      entry.startedAtMs !== null,
  )
  if (valid.length === 0) return []
  const starts = valid.map((entry) => entry.startedAtMs)
  const min = minOf(starts) ?? 0
  const max = maxOf(valid.map((entry) => entry.startedAtMs + entry.durationMs)) ?? min
  const span = Math.max(1, max - min)
  const width = span / buckets
  const result: TimeBucket[] = Array.from({ length: buckets }, (_, index) => ({
    startMs: min + index * width,
    requests: 0,
    errors: 0,
    bytes: 0,
  }))
  for (const entry of valid) {
    const rawIndex = Math.floor((entry.startedAtMs - min) / width)
    const index = Math.min(buckets - 1, Math.max(0, rawIndex))
    const bucket = result[index]
    if (!bucket) continue
    bucket.requests += 1
    bucket.bytes += entry.sizes.transferBytes
    if (entry.failed) bucket.errors += 1
  }
  return result
}

function cacheableWithSetCookie(entry: NormalizedEntry): boolean {
  if (entry.response.cookies.length === 0) return false
  const cacheControl = getHeaderValue(entry.response.headers, 'cache-control')
  const directives = parseCacheControl(cacheControl)
  if (directives.has('no-store') || directives.has('private') || directives.has('no-cache')) {
    return false
  }
  const maxAge = parseMaxAge(cacheControl)
  return (maxAge !== null && maxAge > 0) || directives.has('public')
}

export function buildCacheSummary(entries: NormalizedEntry[]): CacheSummary {
  const staticTypes = new Set<ResourceType>(['script', 'stylesheet', 'image', 'font', 'media'])
  const staticEntries = entries.filter((entry) => staticTypes.has(entry.resourceType))
  const hits = entries.filter((entry) => entry.cache.hit)
  const revalidated = entries.filter((entry) => entry.cache.revalidated)
  let cacheControlResponses = 0
  let noStore = 0
  let noCache = 0
  let immutable = 0
  for (const entry of entries) {
    const header = getHeaderValue(entry.response.headers, 'cache-control')
    if (!header) continue
    cacheControlResponses += 1
    const directives = parseCacheControl(header)
    if (directives.has('no-store')) noStore += 1
    if (directives.has('no-cache')) noCache += 1
    if (directives.has('immutable')) immutable += 1
  }
  const staticWithoutCacheControl = staticEntries.filter(
    (entry) =>
      entry.status > 0 &&
      entry.status < 400 &&
      !getHeaderValue(entry.response.headers, 'cache-control') &&
      !getHeaderValue(entry.response.headers, 'expires'),
  ).length
  return {
    hits: hits.length,
    revalidated: revalidated.length,
    misses: Math.max(0, entries.length - hits.length - revalidated.length),
    hitRate: entries.length > 0 ? (hits.length + revalidated.length) / entries.length : 0,
    cacheControlResponses,
    noStore,
    noCache,
    immutable,
    staticAssets: staticEntries.length,
    staticWithoutCacheControl,
    sensitiveCacheable: entries.filter(cacheableWithSetCookie).length,
    estimatedSavedBytes: hits.reduce((sum, entry) => sum + entry.sizes.contentBytes, 0),
  }
}

export function buildCompressionSummary(
  entries: NormalizedEntry[],
  config: AnalysisConfig,
): CompressionSummary {
  const byEncoding = new Map<string, CountItem>()
  let encodedResponses = 0
  let compressibleResponses = 0
  let uncompressedResponses = 0
  let uncompressedBytes = 0
  let compressedBytes = 0
  let estimatedSavedBytes = 0
  for (const entry of entries) {
    const encoding = getHeaderValue(entry.response.headers, 'content-encoding')
    const compressed = isCompressedEncoding(encoding)
    if (compressed) {
      encodedResponses += 1
      compressedBytes += entry.sizes.responseBodyBytes
      estimatedSavedBytes += entry.sizes.compressionSavedBytes
      const label = encoding?.trim().toLowerCase() ?? 'unknown'
      const existing = byEncoding.get(label)
      if (existing) {
        existing.count += 1
        existing.bytes += entry.sizes.responseBodyBytes
      } else {
        byEncoding.set(label, {
          label,
          count: 1,
          bytes: entry.sizes.responseBodyBytes,
        })
      }
    }
    if (isTextMimeType(entry.mimeType) && entry.response.content.size > 0) {
      compressibleResponses += 1
      if (!compressed) {
        uncompressedResponses += 1
        uncompressedBytes += entry.sizes.responseBodyBytes
      }
    }
    if (
      isTextMimeType(entry.mimeType) &&
      entry.response.content.size >= config.minCompressibleBytes &&
      !compressed
    ) {
      estimatedSavedBytes += Math.round(entry.response.content.size * 0.65)
    }
  }
  return {
    encodedResponses,
    compressibleResponses,
    uncompressedResponses,
    uncompressedBytes,
    compressedBytes,
    estimatedSavedBytes,
    byEncoding: [...byEncoding.values()].sort((a, b) => b.count - a.count),
  }
}

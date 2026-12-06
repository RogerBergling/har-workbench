import type { NormalizedEntry, NormalizedPage, ResourceType } from '../har/types'
import type { SecretsResult } from '../security/secrets'

export type FindingCategory =
  | 'security'
  | 'privacy'
  | 'performance'
  | 'reliability'
  | 'caching'
  | 'content'

export type FindingSeverity = 'critical' | 'warning' | 'info'

export interface FindingEvidence {
  entryIds: number[]
  sampleUrls: string[]
  count: number
  detail?: string
}

export interface Finding {
  id: string
  ruleId: string
  category: FindingCategory
  severity: FindingSeverity
  title: string
  summary: string
  impact: string
  recommendation: string
  evidence: FindingEvidence
  tags: string[]
}

export interface PassedCheck {
  id: string
  category: FindingCategory
  title: string
  description: string
}

export interface Scores {
  overall: number
  performance: number
  security: number
  reliability: number
  caching: number
  privacy: number
}

export interface CountItem {
  label: string
  count: number
  bytes: number
}

export interface HistogramBucket {
  label: string
  count: number
}

export interface PhaseStat {
  average: number
  p95: number
  total: number
  known: number
}

export interface TimingStats {
  phases: {
    blocked: PhaseStat
    dns: PhaseStat
    connect: PhaseStat
    ssl: PhaseStat
    send: PhaseStat
    wait: PhaseStat
    receive: PhaseStat
  }
  durationHistogram: HistogramBucket[]
  ttfbHistogram: HistogramBucket[]
}

export interface Summary {
  requestCount: number
  failedCount: number
  errorRate: number
  networkErrorCount: number
  clientErrorCount: number
  serverErrorCount: number
  redirectCount: number
  successCount: number
  cacheHits: number
  cacheRevalidated: number
  cacheHitRate: number
  transferredBytes: number
  contentBytes: number
  requestBytes: number
  requestHeaderBytes: number
  requestBodyBytes: number
  responseHeaderBytes: number
  responseBodyBytes: number
  compressionSavedBytes: number
  startMs: number | null
  endMs: number | null
  spanMs: number
  requestsPerSecond: number
  averageDurationMs: number
  medianDurationMs: number
  p75DurationMs: number
  p90DurationMs: number
  p95DurationMs: number
  p99DurationMs: number
  maxDurationMs: number
  averageTtfbMs: number
  p95TtfbMs: number
  thirdPartyRequests: number
  thirdPartyBytes: number
  thirdPartyRatio: number
  uniqueHosts: number
  uniqueDomains: number
  uniqueUrls: number
  httpsRequests: number
  httpRequests: number
  websocketRequests: number
  documentRequests: number
  pages: number
  compressedTextBytes: number
  uncompressedTextBytes: number
  slowest: NormalizedEntry[]
  largest: NormalizedEntry[]
}

export interface DomainStat {
  host: string
  domain: string
  requests: number
  transferBytes: number
  contentBytes: number
  errors: number
  thirdParty: boolean
  averageDurationMs: number
  p95DurationMs: number
  resourceTypes: Partial<Record<ResourceType, number>>
}

export interface PageStat {
  id: string
  title: string
  requests: number
  transferBytes: number
  contentBytes: number
  errors: number
  startMs: number | null
  endMs: number | null
  spanMs: number
  slowestMs: number
  onLoadMs: number | null
  onContentLoadMs: number | null
}

export interface TimeBucket {
  startMs: number
  requests: number
  errors: number
  bytes: number
}

export interface CacheSummary {
  hits: number
  revalidated: number
  misses: number
  hitRate: number
  cacheControlResponses: number
  noStore: number
  noCache: number
  immutable: number
  staticAssets: number
  staticWithoutCacheControl: number
  sensitiveCacheable: number
  estimatedSavedBytes: number
}

export interface CompressionSummary {
  encodedResponses: number
  compressibleResponses: number
  uncompressedResponses: number
  uncompressedBytes: number
  compressedBytes: number
  estimatedSavedBytes: number
  byEncoding: CountItem[]
}

export interface HeaderCoverage {
  key: 'csp' | 'hsts' | 'xcto' | 'frame' | 'referrer' | 'permissions'
  label: string
  description: string
  present: number
  weak: number
  total: number
  rate: number
}

export interface CspSummary {
  missing: number
  present: number
  reportOnly: number
  weak: number
  unsafeInline: number
  unsafeEval: number
  wildcard: number
  missingObjectSrc: number
  missingBaseUri: number
  missingFrameAncestors: number
}

export interface HstsSummary {
  missing: number
  present: number
  weak: number
  minMaxAge: number | null
  includeSubDomains: number
  preload: number
}

export interface CookieStat {
  name: string
  domain: string
  path: string
  count: number
  missingSecure: number
  missingHttpOnly: number
  missingSameSite: number
  session: number
  sensitive: boolean
  attributesKnown: number
}

export interface TransportSummary {
  httpsRequests: number
  httpRequests: number
  httpsDocuments: number
  httpDocuments: number
  mixedContentEntries: number
  activeMixedContentEntries: number
  sensitiveOverHttp: number
}

export interface ServerDisclosure {
  server: number
  poweredBy: number
  samples: string[]
}

export interface CorsFinding {
  entryId: number
  url: string
  origin: string
  credentials: boolean
}

export interface SecurityAudit {
  documents: number
  headers: HeaderCoverage[]
  cookies: CookieStat[]
  transport: TransportSummary
  csp: CspSummary
  hsts: HstsSummary
  secrets: SecretsResult
  serverDisclosure: ServerDisclosure
  corsWildcard: CorsFinding[]
  corsCredentialsWildcard: number
  basicAuth: number
  cacheableWithSetCookie: number
  missingContentType: number
}

export interface Distributions {
  statuses: CountItem[]
  statusClasses: CountItem[]
  methods: CountItem[]
  resourceTypes: CountItem[]
  mimeTypes: CountItem[]
  protocols: CountItem[]
  schemes: CountItem[]
  initiators: CountItem[]
  priorities: CountItem[]
}

export interface AnalysisConfig {
  slowRequestMs: number
  slowTtfbMs: number
  slowDownloadMs: number
  slowDnsMs: number
  slowConnectMs: number
  blockedMs: number
  largeResponseBytes: number
  heavyPageBytes: number
  manyRequests: number
  thirdPartyRatio: number
  longCacheSeconds: number
  minCompressibleBytes: number
  highRequestCount: number
}

export interface Analysis {
  generatedAt: string
  config: AnalysisConfig
  summary: Summary
  scores: Scores
  findings: Finding[]
  passedChecks: PassedCheck[]
  distributions: Distributions
  timing: TimingStats
  sizeHistogram: HistogramBucket[]
  domains: DomainStat[]
  pages: PageStat[]
  timeSeries: TimeBucket[]
  cache: CacheSummary
  compression: CompressionSummary
  security: SecurityAudit
  warnings: string[]
  thresholds: {
    slowRequests: number
    slowTtfb: number
    largeResponses: number
    heavyPage: number
  }
}

export interface AnalysisDocument {
  pages: NormalizedPage[]
  entries: NormalizedEntry[]
}

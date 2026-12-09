export interface AiStatus {
  enabled: boolean
  configured: boolean
  authenticated: boolean
  user: string | null
  csrf: string | null
  allowRaw: boolean
  defaultModel: string | null
  loginRequired: boolean
  reason: string | null
}

export interface AiModel {
  id: string
  name: string
  provider: string
  protocol: string
  context: number | null
  output: number | null
  default: boolean
}

export interface AiAnswer {
  answer: string
  model: string
  provider: string
  usage: unknown
}

export interface AiCase {
  har: {
    fileName: string
    requests: number
    hosts: string[]
    failed: number
    thirdParty: number
  }
  insights: Array<{
    id: string
    title: string
    summary: string
    why: string
    next: string
    entryIds: number[]
  }>
  console: Array<{
    timestamp: string | null
    level: string
    message: string
    sourceUrl: string | null
    raw?: string
  }>
  requests: Array<{
    number: number
    method: string
    host: string
    path: string
    queryNames: string[]
    status: number
    statusText: string
    mimeType: string
    resourceType: string
    durationMs: number
    transferBytes: number
    redirect: string | null
    initiator: string | null
    page: string | null
    failed: boolean
  }>
  onegate: Array<{
    timestamp: string | null
    host: string | null
    method: string | null
    uri: string | null
    status: number | null
    vhostId: string | null
    autostartResource: string | null
    location: string | null
    messages: string[]
    raw?: string
  }>
  report: {
    generatedAt: string
    scores: {
      overall: number
      performance: number
      security: number
      reliability: number
      caching: number
      privacy: number
    }
    counts: {
      findings: number
      securityFindings: number
      privacyFindings: number
      secretRiskDetections: number
    }
    security: {
      score: number
      documents: number
      secrets: {
        total: number
        critical: number
        warning: number
        info: number
        kinds: Array<{
          kind: string
          label: string
          severity: string
          category: string
          count: number
        }>
        pii: { emails: number; cards: number; ssns: number }
      }
      transport: {
        httpsRequests: number
        httpRequests: number
        httpsDocuments: number
        httpDocuments: number
        mixedContentEntries: number
        activeMixedContentEntries: number
        sensitiveOverHttp: number
      }
      headerCoverage: Array<{
        label: string
        present: number
        weak: number
        total: number
      }>
      csp: {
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
      hsts: {
        missing: number
        present: number
        weak: number
        minMaxAge: number | null
        includeSubDomains: number
        preload: number
      }
      cookieHygiene: Array<{
        name: string
        domain: string
        count: number
        missingSecure: number
        missingHttpOnly: number
        missingSameSite: number
        sensitive: boolean
      }>
      corsWildcard: number
      corsCredentialsWildcard: number
      basicAuth: number
      cacheableWithSetCookie: number
    }
    findings: Array<{
      id: string
      ruleId: string
      category: string
      severity: string
      title: string
      summary: string
      impact: string
      recommendation: string
      count: number
      entryIds: number[]
    }>
  }
  mode: 'summary' | 'raw'
}

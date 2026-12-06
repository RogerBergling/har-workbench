import type { HarDocument } from '../har/types'
import type { Analysis, AnalysisConfig } from './types'
import { DEFAULT_ANALYSIS_CONFIG } from './config'
import {
  buildCacheSummary,
  buildCompressionSummary,
  buildDistributions,
  buildDomains,
  buildPages,
  buildSizeHistogram,
  buildSummary,
  buildTimeSeries,
  buildTimingStats,
} from './stats'
import { buildRules } from './rules'
import { buildSecurityAudit } from '../security/audit'
import { scanSecrets } from '../security/secrets'

export function analyzeHar(
  document: HarDocument,
  config: AnalysisConfig = DEFAULT_ANALYSIS_CONFIG,
  now = Date.now(),
): Analysis {
  const summary = buildSummary(document.entries, document.pages.length)
  const distributions = buildDistributions(document.entries)
  const timing = buildTimingStats(document.entries)
  const sizeHistogram = buildSizeHistogram(document.entries)
  const domains = buildDomains(document.entries)
  const pages = buildPages(document.pages, document.entries)
  const timeSeries = buildTimeSeries(document.entries)
  const cache = buildCacheSummary(document.entries)
  const compression = buildCompressionSummary(document.entries, config)
  const secrets = scanSecrets(document.entries, now)
  const security = buildSecurityAudit(document.entries, {
    pages: document.pages,
    primaryOrigin: document.primaryOrigin,
    secrets,
  })
  const rules = buildRules({
    entries: document.entries,
    pages: document.pages,
    summary,
    distributions,
    timing,
    cache,
    compression,
    security,
    config,
  })

  return {
    generatedAt: new Date(now).toISOString(),
    config,
    summary,
    scores: rules.scores,
    findings: rules.findings,
    passedChecks: rules.passedChecks,
    distributions,
    timing,
    sizeHistogram,
    domains,
    pages,
    timeSeries,
    cache,
    compression,
    security,
    warnings: document.warnings.map((warning) => warning.message),
    thresholds: {
      slowRequests: config.slowRequestMs,
      slowTtfb: config.slowTtfbMs,
      largeResponses: config.largeResponseBytes,
      heavyPage: config.heavyPageBytes,
    },
  }
}

export { DEFAULT_ANALYSIS_CONFIG }
export type * from './types'

import type { AnalysisConfig } from './types'

/**
 * Deliberately conservative thresholds for a general-purpose workflow tool.
 * They are surfaced in the UI and documented so a finding is explainable,
 * rather than pretending there is one universal performance budget.
 */
export const DEFAULT_ANALYSIS_CONFIG: AnalysisConfig = {
  slowRequestMs: 2_000,
  slowTtfbMs: 800,
  slowDownloadMs: 1_000,
  slowDnsMs: 200,
  slowConnectMs: 300,
  blockedMs: 500,
  largeResponseBytes: 1_000_000,
  heavyPageBytes: 5_000_000,
  manyRequests: 150,
  thirdPartyRatio: 0.3,
  longCacheSeconds: 86_400,
  minCompressibleBytes: 50_000,
  highRequestCount: 10,
}

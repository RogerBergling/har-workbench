import type { Analysis, FindingSeverity } from './analysis/types'
import type { HarDocument, NormalizedEntry } from './har/types'
import { diffEntryBodies, type EntryBodyDiff } from './bodyDiff'
import { formatBytes, formatDuration, formatNumber, formatPercent } from './format'

export type MetricUnit = 'count' | 'bytes' | 'ms' | 'percent' | 'score'

export interface ComparisonMetric {
  key: string
  label: string
  unit: MetricUnit
  baseline: number
  current: number
  delta: number
  deltaPercent: number | null
  lowerIsBetter: boolean
  better: 'better' | 'worse' | 'same' | 'unknown'
}

export interface EntryDiff {
  key: string
  method: string
  url: string
  baseline: NormalizedEntry
  current: NormalizedEntry
  durationDelta: number
  ttfbDelta: number
  transferDelta: number
  contentDelta: number
  statusChanged: boolean
  cacheChanged: boolean
  headerChanges: string[]
  verdict: 'regression' | 'improvement' | 'changed' | 'same'
}

export interface FindingChange {
  ruleId: string
  title: string
  severity: FindingSeverity
  baselineCount: number
  currentCount: number
}

export interface CaptureComparison {
  baseline: { fileName: string; importedAt: string; requestCount: number }
  current: { fileName: string; importedAt: string; requestCount: number }
  matchedCount: number
  changedCount: number
  addedCount: number
  removedCount: number
  metrics: ComparisonMetric[]
  topDurationRegressions: EntryDiff[]
  topSizeRegressions: EntryDiff[]
  statusChanges: EntryDiff[]
  added: NormalizedEntry[]
  removed: NormalizedEntry[]
  findingsAdded: FindingChange[]
  findingsResolved: FindingChange[]
  findingChanges: FindingChange[]
  bodyDiffs: EntryBodyDiff[]
}

const EMPTY_DELTA_THRESHOLD_MS = 100
const EMPTY_DELTA_THRESHOLD_BYTES = 20_000

function percentDelta(baseline: number, current: number): number | null {
  if (baseline === 0) return current === 0 ? 0 : null
  return (current - baseline) / baseline
}

function metric(
  key: string,
  label: string,
  unit: MetricUnit,
  baseline: number,
  current: number,
  lowerIsBetter: boolean,
): ComparisonMetric {
  const delta = current - baseline
  const deltaPercent = percentDelta(baseline, current)
  const better: ComparisonMetric['better'] =
    delta === 0
      ? 'same'
      : !Number.isFinite(delta)
        ? 'unknown'
        : lowerIsBetter
          ? delta < 0
            ? 'better'
            : 'worse'
          : delta > 0
            ? 'better'
            : 'worse'
  return {
    key,
    label,
    unit,
    baseline,
    current,
    delta,
    deltaPercent,
    lowerIsBetter,
    better,
  }
}

function headerNames(entry: NormalizedEntry): Map<string, string> {
  const result = new Map<string, string>()
  for (const header of entry.response.headers) {
    const name = header.name.trim().toLowerCase()
    result.set(name, `${result.get(name) ?? ''}\n${header.value}`)
  }
  return result
}

function changedHeaderNames(baseline: NormalizedEntry, current: NormalizedEntry): string[] {
  const before = headerNames(baseline)
  const after = headerNames(current)
  const volatile = new Set([
    'date',
    'age',
    'x-request-id',
    'request-id',
    'x-correlation-id',
    'traceparent',
    'tracestate',
  ])
  const names = new Set([...before.keys(), ...after.keys()])
  const changed: string[] = []
  for (const name of names) {
    if (volatile.has(name)) continue
    if (before.get(name) !== after.get(name)) changed.push(name)
  }
  return changed.slice(0, 12)
}

function findingCounts(analysis: Analysis): Map<string, { title: string; severity: FindingSeverity; count: number }> {
  const result = new Map<string, { title: string; severity: FindingSeverity; count: number }>()
  for (const finding of analysis.findings) {
    const existing = result.get(finding.ruleId)
    if (existing) existing.count += 1
    else result.set(finding.ruleId, {
      title: finding.title,
      severity: finding.severity,
      count: 1,
    })
  }
  return result
}

function findingChanges(baseline: Analysis, current: Analysis): {
  added: FindingChange[]
  resolved: FindingChange[]
  all: FindingChange[]
} {
  const before = findingCounts(baseline)
  const after = findingCounts(current)
  const ids = new Set([...before.keys(), ...after.keys()])
  const all: FindingChange[] = []
  for (const ruleId of ids) {
    const b = before.get(ruleId)
    const c = after.get(ruleId)
    if (b?.count === c?.count) continue
    all.push({
      ruleId,
      title: c?.title ?? b?.title ?? ruleId,
      severity: c?.severity ?? b?.severity ?? 'info',
      baselineCount: b?.count ?? 0,
      currentCount: c?.count ?? 0,
    })
  }
  return {
    added: all.filter((change) => change.baselineCount === 0 && change.currentCount > 0),
    resolved: all.filter((change) => change.currentCount === 0 && change.baselineCount > 0),
    all,
  }
}

function compareMatched(baseline: NormalizedEntry, current: NormalizedEntry): EntryDiff {
  const durationDelta = current.durationMs - baseline.durationMs
  const ttfbDelta = (current.timings.wait ?? 0) - (baseline.timings.wait ?? 0)
  const transferDelta = current.sizes.transferBytes - baseline.sizes.transferBytes
  const contentDelta = current.sizes.contentBytes - baseline.sizes.contentBytes
  const statusChanged = current.status !== baseline.status
  const cacheChanged =
    current.cache.hit !== baseline.cache.hit ||
    current.cache.revalidated !== baseline.cache.revalidated
  const headerChanges = changedHeaderNames(baseline, current)
  const regression =
    statusChanged ||
    durationDelta > Math.max(EMPTY_DELTA_THRESHOLD_MS, baseline.durationMs * 0.2) ||
    transferDelta > Math.max(EMPTY_DELTA_THRESHOLD_BYTES, baseline.sizes.transferBytes * 0.25)
  const improvement =
    !regression &&
    (durationDelta < -Math.max(EMPTY_DELTA_THRESHOLD_MS, baseline.durationMs * 0.2) ||
      transferDelta < -Math.max(EMPTY_DELTA_THRESHOLD_BYTES, baseline.sizes.transferBytes * 0.25))
  return {
    key: `${baseline.method} ${baseline.url}`,
    method: current.method,
    url: current.url,
    baseline,
    current,
    durationDelta,
    ttfbDelta,
    transferDelta,
    contentDelta,
    statusChanged,
    cacheChanged,
    headerChanges,
    verdict: regression ? 'regression' : improvement ? 'improvement' : headerChanges.length > 0 || cacheChanged ? 'changed' : 'same',
  }
}

export function compareCaptures(
  baselineDocument: HarDocument,
  baselineAnalysis: Analysis,
  currentDocument: HarDocument,
  currentAnalysis: Analysis,
): CaptureComparison {
  const baselineBuckets = new Map<string, NormalizedEntry[]>()
  for (const entry of baselineDocument.entries) {
    const key = `${entry.method} ${entry.url}`
    const list = baselineBuckets.get(key)
    if (list) list.push(entry)
    else baselineBuckets.set(key, [entry])
  }
  const matched: EntryDiff[] = []
  const added: NormalizedEntry[] = []
  for (const entry of currentDocument.entries) {
    const key = `${entry.method} ${entry.url}`
    const bucket = baselineBuckets.get(key)
    const baselineEntry = bucket?.shift()
    if (!baselineEntry) {
      added.push(entry)
      continue
    }
    matched.push(compareMatched(baselineEntry, entry))
  }
  const removed = [...baselineBuckets.values()].flat()
  const changed = matched.filter((diff) => diff.verdict !== 'same')
  const topDurationRegressions = [...changed]
    .filter((diff) => diff.durationDelta > 0)
    .sort((a, b) => b.durationDelta - a.durationDelta)
    .slice(0, 20)
  const topSizeRegressions = [...changed]
    .filter((diff) => diff.transferDelta > 0)
    .sort((a, b) => b.transferDelta - a.transferDelta)
    .slice(0, 20)
  const statusChanges = matched
    .filter((diff) => diff.statusChanged)
    .sort((a, b) => Math.abs(b.durationDelta) - Math.abs(a.durationDelta))
    .slice(0, 50)
  const bodyDiffs = changed
    .slice(0, 80)
    .map((diff) => diffEntryBodies(diff.baseline, diff.current))
    .filter((diff): diff is EntryBodyDiff => diff !== null)
  const findings = findingChanges(baselineAnalysis, currentAnalysis)

  const metrics: ComparisonMetric[] = [
    metric('requests', 'Requests', 'count', baselineAnalysis.summary.requestCount, currentAnalysis.summary.requestCount, true),
    metric('transfer', 'Transferred', 'bytes', baselineAnalysis.summary.transferredBytes, currentAnalysis.summary.transferredBytes, true),
    metric('content', 'Decoded content', 'bytes', baselineAnalysis.summary.contentBytes, currentAnalysis.summary.contentBytes, true),
    metric('p95', 'p95 duration', 'ms', baselineAnalysis.summary.p95DurationMs, currentAnalysis.summary.p95DurationMs, true),
    metric('ttfb', 'p95 TTFB', 'ms', baselineAnalysis.summary.p95TtfbMs, currentAnalysis.summary.p95TtfbMs, true),
    metric('errorRate', 'Error rate', 'percent', baselineAnalysis.summary.errorRate, currentAnalysis.summary.errorRate, true),
    metric('cache', 'Cache reuse', 'percent', baselineAnalysis.summary.cacheHitRate, currentAnalysis.summary.cacheHitRate, false),
    metric('thirdParty', 'Third-party share', 'percent', baselineAnalysis.summary.thirdPartyRatio, currentAnalysis.summary.thirdPartyRatio, true),
    metric('critical', 'Critical findings', 'count', baselineAnalysis.findings.filter((finding) => finding.severity === 'critical').length, currentAnalysis.findings.filter((finding) => finding.severity === 'critical').length, true),
    metric('security', 'Security score', 'score', baselineAnalysis.scores.security, currentAnalysis.scores.security, false),
    metric('overall', 'Overall score', 'score', baselineAnalysis.scores.overall, currentAnalysis.scores.overall, false),
  ]

  return {
    baseline: {
      fileName: baselineDocument.fileName,
      importedAt: baselineDocument.importedAt,
      requestCount: baselineDocument.entries.length,
    },
    current: {
      fileName: currentDocument.fileName,
      importedAt: currentDocument.importedAt,
      requestCount: currentDocument.entries.length,
    },
    matchedCount: matched.length,
    changedCount: changed.length,
    addedCount: added.length,
    removedCount: removed.length,
    metrics,
    topDurationRegressions,
    topSizeRegressions,
    statusChanges,
    added: added.slice(0, 100),
    removed: removed.slice(0, 100),
    findingsAdded: findings.added.slice(0, 50),
    findingsResolved: findings.resolved.slice(0, 50),
    findingChanges: findings.all.slice(0, 100),
    bodyDiffs,
  }
}

export function formatMetricValue(metric: ComparisonMetric): string {
  switch (metric.unit) {
    case 'bytes':
      return formatBytes(metric.current)
    case 'ms':
      return formatDuration(metric.current)
    case 'percent':
      return formatPercent(metric.current)
    case 'score':
      return `${Math.round(metric.current)}`
    case 'count':
    default:
      return formatNumber(metric.current)
  }
}

export function formatMetricDelta(metric: ComparisonMetric): string {
  const sign = metric.delta > 0 ? '+' : metric.delta < 0 ? '-' : ''
  const absolute = Math.abs(metric.delta)
  switch (metric.unit) {
    case 'bytes':
      return `${sign}${formatBytes(absolute)}`
    case 'ms':
      return `${sign}${formatDuration(absolute)}`
    case 'percent':
      return `${sign}${(absolute * 100).toFixed(1)} pp`
    case 'score':
      return `${sign}${Math.round(absolute)} pts`
    case 'count':
    default:
      return `${sign}${formatNumber(absolute)}`
  }
}

export function headerDeltaSummary(entry: EntryDiff): string {
  if (entry.headerChanges.length === 0) return 'no captured response-header changes'
  return entry.headerChanges.join(', ')
}

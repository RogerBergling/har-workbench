import type { HarDocument, NormalizedEntry } from '../har/types'
import type {
  ConsoleEvidenceEntry,
  EvidenceBundle,
  OneGateEvidenceEntry,
} from './types'

export type EvidenceConfidence = 'exact' | 'likely' | 'approximate'

export interface EvidenceLink {
  entryId: number
  confidence: EvidenceConfidence
  reason: string
}

export interface ConsoleMatch {
  item: ConsoleEvidenceEntry
  link: EvidenceLink
}

export interface OneGateMatch {
  item: OneGateEvidenceEntry
  link: EvidenceLink
}

export interface EntryEvidence {
  console: ConsoleEvidenceEntry[]
  onegate: OneGateEvidenceEntry[]
}

export interface EvidenceCorrelation {
  console: ConsoleMatch[]
  onegate: OneGateMatch[]
  byEntry: Record<number, EntryEvidence>
  unlinkedConsole: ConsoleEvidenceEntry[]
  unlinkedOneGate: OneGateEvidenceEntry[]
  stats: {
    consoleLinked: number
    onegateLinked: number
    consoleUnlinked: number
    onegateUnlinked: number
  }
}

interface Candidate {
  entry: NormalizedEntry
  score: number
  reasons: string[]
}

function pathOf(value: string): string {
  try {
    return new URL(value, 'https://local.invalid').pathname || '/'
  } catch {
    return value.split('?')[0] || '/'
  }
}

function normalizePath(value: string): string {
  const path = value.split('?')[0] || '/'
  return path.length > 1 ? path.replace(/\/+$/, '') : path
}

function hostOf(value: string): string {
  try {
    return new URL(value, 'https://local.invalid').hostname.toLowerCase()
  } catch {
    return ''
  }
}

function timeScore(diffMs: number | null): number {
  if (diffMs === null) return 0
  if (diffMs <= 1_500) return 5
  if (diffMs <= 5_000) return 3
  if (diffMs <= 30_000) return 1
  return 0
}

function confidenceFor(score: number, reasons: string[]): EvidenceConfidence {
  if (
    score >= 16 &&
    (reasons.some((reason) => reason.includes('URL')) ||
      (reasons.some((reason) => reason.includes('gateway host')) &&
        reasons.some((reason) => reason.includes('gateway path')) &&
        reasons.some((reason) => reason.includes('timestamps'))))
  ) {
    return 'exact'
  }
  if (score >= 8) return 'likely'
  return 'approximate'
}

function addEntryEvidence(
  byEntry: Record<number, EntryEvidence>,
  entryId: number,
  kind: 'console' | 'onegate',
  item: ConsoleEvidenceEntry | OneGateEvidenceEntry,
): void {
  const current = byEntry[entryId] ?? { console: [], onegate: [] }
  if (kind === 'console') current.console.push(item as ConsoleEvidenceEntry)
  else current.onegate.push(item as OneGateEvidenceEntry)
  byEntry[entryId] = current
}

function consoleCandidate(
  entry: NormalizedEntry,
  item: ConsoleEvidenceEntry,
): Candidate | null {
  const reasons: string[] = []
  let score = 0
  const message = item.message.toLowerCase()
  const entryPath = normalizePath(entry.path)
  const sourceHost = item.sourceUrl ? hostOf(item.sourceUrl) : ''
  const sourcePath = item.sourceUrl ? normalizePath(pathOf(item.sourceUrl)) : ''
  const entryUrlKey = `${entry.host.toLowerCase()}${entryPath}`.toLowerCase()

  if (item.sourceUrl && sourceHost === entry.host.toLowerCase() && sourcePath === entryPath) {
    score += 12
    reasons.push('console source URL matches the request URL')
  } else if (item.sourceUrl && sourceHost === entry.host.toLowerCase()) {
    score += 3
    reasons.push('console source host matches')
  }

  if (message.includes(entryUrlKey)) {
    score += 10
    reasons.push('the message contains host + path')
  } else if (entry.host && message.includes(entry.host.toLowerCase())) {
    score += 2
    reasons.push('the message mentions the host')
  }
  if (entryPath.length > 1 && message.includes(entryPath.toLowerCase())) {
    score += 4
    reasons.push('the message mentions the path')
  }
  if (message.includes(entry.method.toLowerCase())) score += 1

  const diff =
    item.timestampMs !== null && entry.startedAtMs !== null
      ? Math.abs(item.timestampMs - entry.startedAtMs)
      : null
  score += timeScore(diff)
  if (diff !== null && diff <= 5_000) reasons.push('timestamps are close')
  if (diff !== null && diff > 30_000) score -= 2

  if (score < 4) return null
  if (reasons.length === 0) reasons.push('nearest timestamp')
  return { entry, score, reasons }
}

function oneGateCandidate(
  entry: NormalizedEntry,
  item: OneGateEvidenceEntry,
): Candidate | null {
  const reasons: string[] = []
  let score = 0
  if (!item.host || !item.uri) return null

  const itemPath = normalizePath(pathOf(item.uri))
  const entryPath = normalizePath(entry.path)
  const hostMatches = item.host.toLowerCase() === entry.host.toLowerCase()
  const pathMatches = itemPath === entryPath
  const methodMatches = !item.method || item.method.toUpperCase() === entry.method.toUpperCase()

  if (hostMatches) {
    score += 3
    reasons.push('gateway host matches')
  }
  if (pathMatches) {
    score += 10
    reasons.push('gateway path matches')
  }
  if (methodMatches) {
    score += 2
    reasons.push('HTTP method matches')
  }

  const diff =
    item.timestampMs !== null && entry.startedAtMs !== null
      ? Math.abs(item.timestampMs - entry.startedAtMs)
      : null
  score += timeScore(diff)
  if (diff !== null && diff <= 5_000) reasons.push('timestamps are close')

  if (!hostMatches && !pathMatches && (diff === null || diff > 5_000)) return null
  if (score < 4) return null
  if (reasons.length === 0) reasons.push('nearest timestamp')
  return { entry, score, reasons }
}

function bestCandidate<T extends ConsoleEvidenceEntry | OneGateEvidenceEntry>(
  entries: NormalizedEntry[],
  item: T,
  build: (entry: NormalizedEntry, item: T) => Candidate | null,
): Candidate | null {
  let best: Candidate | null = null
  for (const entry of entries) {
    const candidate = build(entry, item)
    if (!candidate) continue
    if (!best || candidate.score > best.score) best = candidate
  }
  return best
}

/**
 * Correlates evidence to HAR requests without hiding uncertainty. URL and
 * request-id matches are preferred; time-only links are labelled approximate.
 */
export function correlateEvidence(
  document: HarDocument,
  evidence: EvidenceBundle | null | undefined,
): EvidenceCorrelation {
  const byEntry: Record<number, EntryEvidence> = {}
  const consoleMatches: ConsoleMatch[] = []
  const oneGateMatches: OneGateMatch[] = []
  const unlinkedConsole: ConsoleEvidenceEntry[] = []
  const unlinkedOneGate: OneGateEvidenceEntry[] = []

  if (!evidence) {
    return {
      console: [],
      onegate: [],
      byEntry,
      unlinkedConsole,
      unlinkedOneGate,
      stats: {
        consoleLinked: 0,
        onegateLinked: 0,
        consoleUnlinked: 0,
        onegateUnlinked: 0,
      },
    }
  }

  for (const item of evidence.console) {
    const candidate = bestCandidate(document.entries, item, consoleCandidate)
    if (!candidate) {
      unlinkedConsole.push(item)
      continue
    }
    const link: EvidenceLink = {
      entryId: candidate.entry.id,
      confidence: confidenceFor(candidate.score, candidate.reasons),
      reason: candidate.reasons.join('; '),
    }
    consoleMatches.push({ item, link })
    addEntryEvidence(byEntry, candidate.entry.id, 'console', item)
  }

  for (const item of evidence.onegate) {
    const candidate = bestCandidate(document.entries, item, oneGateCandidate)
    if (!candidate) {
      unlinkedOneGate.push(item)
      continue
    }
    const link: EvidenceLink = {
      entryId: candidate.entry.id,
      confidence: confidenceFor(candidate.score, candidate.reasons),
      reason: candidate.reasons.join('; '),
    }
    oneGateMatches.push({ item, link })
    addEntryEvidence(byEntry, candidate.entry.id, 'onegate', item)
  }

  return {
    console: consoleMatches,
    onegate: oneGateMatches,
    byEntry,
    unlinkedConsole,
    unlinkedOneGate,
    stats: {
      consoleLinked: consoleMatches.length,
      onegateLinked: oneGateMatches.length,
      consoleUnlinked: unlinkedConsole.length,
      onegateUnlinked: unlinkedOneGate.length,
    },
  }
}

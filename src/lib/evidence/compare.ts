import type { EvidenceBundle } from './types'

export interface EvidenceChange {
  key: string
  label: string
  count: number
}

export interface EvidenceDiff {
  baseline: {
    console: number
    consoleErrors: number
    onegate: number
    onegateErrors: number
  }
  current: {
    console: number
    consoleErrors: number
    onegate: number
    onegateErrors: number
  }
  consoleAdded: EvidenceChange[]
  consoleResolved: EvidenceChange[]
  onegateAdded: EvidenceChange[]
  onegateResolved: EvidenceChange[]
}

function counts(evidence: EvidenceBundle | null | undefined): EvidenceDiff['current'] {
  return {
    console: evidence?.console.length ?? 0,
    consoleErrors: evidence?.console.filter((entry) => entry.level === 'error').length ?? 0,
    onegate: evidence?.onegate.length ?? 0,
    onegateErrors:
      evidence?.onegate.filter(
        (entry) => entry.responseStatus !== null && entry.responseStatus >= 400,
      ).length ?? 0,
  }
}

function normalize(value: string): string {
  return value.toLowerCase().replace(/\s+/g, ' ').trim().slice(0, 500)
}

function consoleSignature(entry: EvidenceBundle['console'][number]): string {
  return `${entry.level}:${normalize(entry.message)}`
}

function oneGateSignature(entry: EvidenceBundle['onegate'][number]): string {
  return [
    entry.method ?? '',
    entry.host ?? '',
    entry.uri?.split('?')[0] ?? '',
    entry.responseStatus ?? '',
    entry.vhostId ?? '',
    entry.autostartResource ?? '',
  ].join('|')
}

function countSignatures<T>(
  items: T[],
  signature: (item: T) => string,
  label: (item: T) => string,
): Map<string, { label: string; count: number }> {
  const map = new Map<string, { label: string; count: number }>()
  for (const item of items) {
    const key = signature(item)
    const current = map.get(key)
    if (current) current.count += 1
    else map.set(key, { label: label(item), count: 1 })
  }
  return map
}

function changes(
  baseline: Map<string, { label: string; count: number }>,
  current: Map<string, { label: string; count: number }>,
  direction: 'added' | 'resolved',
): EvidenceChange[] {
  const output: EvidenceChange[] = []
  const keys = new Set([...baseline.keys(), ...current.keys()])
  for (const key of keys) {
    const before = baseline.get(key)?.count ?? 0
    const after = current.get(key)?.count ?? 0
    const delta = direction === 'added' ? after - before : before - after
    if (delta <= 0) continue
    const label = current.get(key)?.label ?? baseline.get(key)?.label ?? key
    output.push({ key, label, count: delta })
  }
  return output.sort((a, b) => b.count - a.count).slice(0, 20)
}

export function diffEvidence(
  baselineEvidence: EvidenceBundle | null | undefined,
  currentEvidence: EvidenceBundle | null | undefined,
): EvidenceDiff {
  const baselineConsole = countSignatures(
    baselineEvidence?.console ?? [],
    consoleSignature,
    (entry) => `${entry.level}: ${entry.message}`,
  )
  const currentConsole = countSignatures(
    currentEvidence?.console ?? [],
    consoleSignature,
    (entry) => `${entry.level}: ${entry.message}`,
  )
  const baselineOneGate = countSignatures(
    baselineEvidence?.onegate ?? [],
    oneGateSignature,
    (entry) =>
      `${entry.method ?? '?'} ${entry.host ?? '?'}${entry.uri ?? ''}${entry.responseStatus !== null ? ` → ${entry.responseStatus}` : ''}`,
  )
  const currentOneGate = countSignatures(
    currentEvidence?.onegate ?? [],
    oneGateSignature,
    (entry) =>
      `${entry.method ?? '?'} ${entry.host ?? '?'}${entry.uri ?? ''}${entry.responseStatus !== null ? ` → ${entry.responseStatus}` : ''}`,
  )

  return {
    baseline: counts(baselineEvidence),
    current: counts(currentEvidence),
    consoleAdded: changes(baselineConsole, currentConsole, 'added'),
    consoleResolved: changes(baselineConsole, currentConsole, 'resolved'),
    onegateAdded: changes(baselineOneGate, currentOneGate, 'added'),
    onegateResolved: changes(baselineOneGate, currentOneGate, 'resolved'),
  }
}

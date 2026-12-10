export type EvidenceKind = 'console' | 'onegate' | 'netlog'

export type ConsoleLevel = 'error' | 'warning' | 'info' | 'debug' | 'log' | 'unknown'

export type NetlogLevel = 'error' | 'warning' | 'info' | 'debug'

export interface EvidenceHeader {
  name: string
  value: string
  sensitive: boolean
}

export interface ConsoleEvidenceEntry {
  id: string
  source: 'console'
  timestampMs: number | null
  timestampLabel: string | null
  level: ConsoleLevel
  message: string
  sourceUrl: string | null
  sourceLine: number | null
  sourceColumn: number | null
  stack: string[]
  raw: string
  lineNumber: number
}

export interface OneGateEvidenceEntry {
  id: string
  source: 'onegate'
  timestampMs: number | null
  timestampLabel: string | null
  thread: string | null
  sessionRef: string | null
  requestId: string | null
  method: string | null
  uri: string | null
  host: string | null
  requestHeaders: EvidenceHeader[]
  cookies: EvidenceHeader[]
  vhostId: string | null
  responseStatus: number | null
  responseHeaders: EvidenceHeader[]
  location: string | null
  setCookies: string[]
  autostartResource: string | null
  autostartUri: string | null
  autostartFormFill: boolean | null
  autostartTopNav: boolean | null
  messages: string[]
  raw: string
  lineStart: number
  lineEnd: number
}

export interface EvidenceFile {
  kind: EvidenceKind
  name: string
  bytes: number
  importedAt: string
  entries: number
  truncated: boolean
  note: string | null
}

export interface NetlogEvidenceEntry {
  id: string
  source: 'netlog'
  timestampMs: number | null
  timestampLabel: string | null
  eventType: string
  phase: string
  sourceType: string | null
  sourceId: string | null
  level: NetlogLevel
  message: string
  raw: string
  eventIndex: number
}

export interface EvidenceBundle {
  version: 1
  files: EvidenceFile[]
  console: ConsoleEvidenceEntry[]
  onegate: OneGateEvidenceEntry[]
  netlog?: NetlogEvidenceEntry[]
  warnings: string[]
}

export const EVIDENCE_MAX_BUNDLE_BYTES = 8_000_000
export const EVIDENCE_MAX_CONSOLE_ENTRIES = 20_000
export const EVIDENCE_MAX_ONEGATE_ENTRIES = (() => {
  const configured = Number(import.meta.env.VITE_EVIDENCE_MAX_ONEGATE_ENTRIES)
  return Number.isFinite(configured) && configured > 0
    ? Math.min(100_000, Math.floor(configured))
    : 10_000
})()
export const EVIDENCE_MAX_NETLOG_ENTRIES = 20_000
export const EVIDENCE_MESSAGE_LIMIT = 4_000
export const EVIDENCE_RAW_LIMIT = 12_000

export function emptyEvidenceBundle(): EvidenceBundle {
  return {
    version: 1,
    files: [],
    console: [],
    onegate: [],
    netlog: [],
    warnings: [],
  }
}

export function evidenceIsEmpty(evidence: EvidenceBundle | null | undefined): boolean {
  if (!evidence) return true
  return (
    evidence.console.length === 0 &&
    evidence.onegate.length === 0 &&
    (evidence.netlog?.length ?? 0) === 0
  )
}

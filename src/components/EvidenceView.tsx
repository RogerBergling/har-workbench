import { useMemo, useRef, useState } from 'react'
import type { HarDocument } from '../lib/har/types'
import type { Analysis } from '../lib/analysis/types'
import type { WorkspaceStatus } from '../hooks/useWorkspace'
import type {
  EvidenceBundle,
  EvidenceKind,
  ConsoleLevel,
} from '../lib/evidence/types'
import type { EvidenceCorrelation } from '../lib/evidence/correlate'
import type { EvidenceInsight, EvidenceInsightSeverity } from '../lib/evidence/insights'
import { parseTimeBound, type TimeZoneMode } from '../lib/evidence/timeRange'
import { formatBytes, formatDuration, formatNumber, formatTime } from '../lib/format'
import { DEFAULT_REDACTION_OPTIONS, redactText } from '../lib/security/redact'
import { Badge, Card, EmptyPanel, MethodBadge, Metric, SectionHeading, StatusBadge } from './ui'
import { Icon } from './Icons'
import { AiAssistant } from './AiAssistant'

type SourceName = 'har' | 'console' | 'onegate' | 'netlog'

const SOURCE_NAMES: SourceName[] = ['har', 'console', 'onegate', 'netlog']
const SOURCE_LABELS: Record<SourceName, string> = {
  har: 'HAR',
  console: 'Console',
  onegate: 'OneGate',
  netlog: 'Net-export',
}

function sourceLabel(source: SourceName): string {
  return SOURCE_LABELS[source]
}
type LevelFilter = 'all' | ConsoleLevel | 'gateway-error' | 'network-error'
type MethodFilter = 'all' | 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS' | 'HEAD'

const PAGE_SIZE_OPTIONS = [10, 20, 30, 50, 100, 250, 500, 1_000, 2_500, 5_000]
const PAGE_SIZE_KEY = 'har-workbench.evidence-page-size'

function initialPageSize(): number {
  try {
    const stored = Number(window.localStorage.getItem(PAGE_SIZE_KEY))
    if (PAGE_SIZE_OPTIONS.includes(stored)) return stored
  } catch {
    // localStorage can be unavailable; use the default.
  }
  return 50
}

function pageItems(current: number, total: number): Array<number | 'ellipsis'> {
  if (total <= 7) return Array.from({ length: total }, (_, index) => index + 1)
  const candidates = new Set<number>([
    1,
    total,
    current,
    current - 1,
    current + 1,
    current - 2,
    current + 2,
  ])
  const pages = [...candidates].filter((page) => page >= 1 && page <= total).sort((a, b) => a - b)
  const items: Array<number | 'ellipsis'> = []
  let previous = 0
  for (const page of pages) {
    if (page - previous > 1) items.push('ellipsis')
    items.push(page)
    previous = page
  }
  return items
}

function Pagination({
  page,
  pageCount,
  onChange,
  label,
}: {
  page: number
  pageCount: number
  onChange: (page: number) => void
  label: string
}): React.ReactElement {
  return (
    <div className="inline-actions evidence-pagination" role="navigation" aria-label={label}>
      <button
        type="button"
        className="button button-quiet button-sm"
        onClick={() => onChange(0)}
        disabled={page === 0}
      >
        First
      </button>
      <button
        type="button"
        className="button button-quiet button-sm"
        onClick={() => onChange(Math.max(0, page - 1))}
        disabled={page === 0}
      >
        Previous
      </button>
      {pageItems(page + 1, pageCount).map((item, index) =>
        item === 'ellipsis' ? (
          <span className="muted small" key={`ellipsis-${index}`}>…</span>
        ) : (
          <button
            type="button"
            className={`button button-sm ${item === page + 1 ? 'button-primary' : 'button-quiet'}`}
            key={item}
            onClick={() => onChange(item - 1)}
            aria-current={item === page + 1 ? 'page' : undefined}
          >
            {item}
          </button>
        ),
      )}
      <button
        type="button"
        className="button button-quiet button-sm"
        onClick={() => onChange(Math.min(pageCount - 1, page + 1))}
        disabled={page >= pageCount - 1}
      >
        Next
      </button>
      <button
        type="button"
        className="button button-quiet button-sm"
        onClick={() => onChange(pageCount - 1)}
        disabled={page >= pageCount - 1}
      >
        Last
      </button>
    </div>
  )
}

interface TimelineRow {
  id: string
  source: 'console' | 'onegate' | 'netlog' | 'har'
  timestampMs: number | null
  timestampLabel: string | null
  order: number
  level: string
  levelTone: 'bad' | 'warn' | 'info' | 'neutral' | 'good'
  title: string
  detail: string
  raw: string
  entryId: number | null
  confidence: string | null
  status: number | null
  method: string | null
  lineNumber: number
  searchText: string
}

function severityTone(severity: EvidenceInsightSeverity): 'bad' | 'warn' | 'info' {
  return severity === 'critical' ? 'bad' : severity === 'warning' ? 'warn' : 'info'
}

function consoleTone(level: ConsoleLevel): 'bad' | 'warn' | 'info' | 'neutral' {
  return level === 'error'
    ? 'bad'
    : level === 'warning'
      ? 'warn'
      : level === 'info'
        ? 'info'
        : 'neutral'
}

function short(value: string, length = 260): string {
  const cleaned = value.replace(/\s+/g, ' ').trim()
  return cleaned.length > length ? `${cleaned.slice(0, length)}…` : cleaned
}

function rowMatches(row: TimelineRow, query: string): boolean {
  if (!query) return true
  const haystack = `#${row.lineNumber} ${row.lineNumber} ${row.searchText}`.toLowerCase()
  return query.toLowerCase().split(/\s+/).filter(Boolean).every((term) => haystack.includes(term))
}

function matchesLevel(row: TimelineRow, filter: LevelFilter): boolean {
  if (filter === 'all') return true
  if (filter === 'gateway-error') return row.source === 'onegate' && (row.status === 0 || (row.status !== null && row.status >= 400))
  if (filter === 'network-error') {
    return (
      (row.source === 'netlog' && row.level === 'error') ||
      (row.source === 'har' && row.status !== null && row.status >= 400)
    )
  }
  return row.source === 'console' && row.level === filter
}

function matchesMethod(row: TimelineRow, filter: MethodFilter): boolean {
  if (filter === 'all') return true
  return row.method?.toUpperCase() === filter
}

function matchesTimeRange(row: TimelineRow, from: number | null, to: number | null): boolean {
  if (from === null && to === null) return true
  if (row.timestampMs === null) return false
  if (from !== null && row.timestampMs < from) return false
  if (to !== null && row.timestampMs > to) return false
  return true
}

function parseLineBound(value: string): number | null {
  if (!value) return null
  const parsed = Number(value)
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null
}

function matchesLineRange(row: TimelineRow, from: number | null, to: number | null): boolean {
  if (from === null && to === null) return true
  if (from !== null && row.lineNumber < from) return false
  if (to !== null && row.lineNumber > to) return false
  return true
}

function buildRows(
  document: HarDocument,
  evidence: EvidenceBundle,
  correlation: EvidenceCorrelation | null,
): TimelineRow[] {
  const consoleLinks = new Map(
    (correlation?.console ?? []).map((match) => [match.item.id, match.link]),
  )
  const oneGateLinks = new Map(
    (correlation?.onegate ?? []).map((match) => [match.item.id, match.link]),
  )
  const rows: TimelineRow[] = []

  for (const entry of document.entries) {
    rows.push({
      id: `har-${entry.id}`,
      source: 'har',
      timestampMs: entry.startedAtMs,
      timestampLabel: entry.startedDateTime,
      order: entry.index,
      level: entry.failed ? 'failed' : String(entry.status),
      levelTone: entry.failed
        ? 'bad'
        : entry.status >= 500
          ? 'bad'
          : entry.status >= 400
            ? 'warn'
            : entry.status >= 300
              ? 'info'
              : 'good',
      title: `${entry.method} ${entry.host}${entry.path}`,
      detail: `${entry.failed ? 'failed' : `${entry.status} ${entry.statusText}`} · ${entry.mimeType || 'unknown type'} · ${formatDuration(entry.durationMs)}`,
      raw: `${entry.method} ${entry.url}\n${entry.failed ? 'failed' : `${entry.status} ${entry.statusText}`}\n${formatDuration(entry.durationMs)} · ${formatBytes(entry.sizes.transferBytes)}`,
      entryId: entry.id,
      confidence: 'HAR',
      status: entry.status,
      method: entry.method,
      lineNumber: 0,
      searchText: `${entry.method} ${entry.url} ${entry.host}${entry.path} ${entry.status} ${entry.mimeType}`,
    })
  }

  for (const entry of evidence.console) {
    const link = consoleLinks.get(entry.id)
    rows.push({
      id: entry.id,
      source: 'console',
      timestampMs: entry.timestampMs,
      timestampLabel: entry.timestampLabel,
      order: entry.lineNumber,
      level: entry.level,
      levelTone: consoleTone(entry.level),
      title: short(entry.message),
      detail: entry.sourceUrl
        ? `${entry.sourceUrl}${entry.sourceLine !== null ? `:${entry.sourceLine}${entry.sourceColumn !== null ? `:${entry.sourceColumn}` : ''}` : ''}`
        : 'No source URL in the log',
      raw: entry.raw,
      entryId: link?.entryId ?? null,
      confidence: link?.confidence ?? null,
      status: null,
      method: null,
      lineNumber: 0,
      searchText: `${entry.level} ${entry.message} ${entry.sourceUrl ?? ''} ${entry.raw}`,
    })
  }

  for (const entry of evidence.onegate) {
    const link = oneGateLinks.get(entry.id)
    const request = `${entry.method ?? '?'} ${entry.host ?? 'unknown host'}${entry.uri ?? ''}`
    const details = [
      entry.vhostId ? `vhid ${entry.vhostId}` : '',
      entry.autostartResource ? `autostart ${entry.autostartResource} → ${entry.autostartUri ?? '/'}` : '',
      entry.location ? `Location ${entry.location}` : '',
      entry.sessionRef ? `session ${entry.sessionRef}` : '',
      entry.requestId ? `request ${entry.requestId}` : '',
    ].filter(Boolean)
    rows.push({
      id: entry.id,
      source: 'onegate',
      timestampMs: entry.timestampMs,
      timestampLabel: entry.timestampLabel,
      order: entry.lineStart,
      level: entry.responseStatus === null ? 'gateway' : String(entry.responseStatus),
      levelTone:
        entry.responseStatus === null
          ? 'neutral'
          : entry.responseStatus >= 500
            ? 'bad'
            : entry.responseStatus >= 400
              ? 'warn'
              : entry.responseStatus >= 300
                ? 'info'
                : 'good',
      title: request,
      detail: details.join(' · ') || 'No gateway fields parsed',
      raw: entry.raw,
      entryId: link?.entryId ?? null,
      confidence: link?.confidence ?? null,
      status: entry.responseStatus,
      method: entry.method,
      lineNumber: 0,
      searchText: `${entry.method ?? ''} https://${entry.host ?? ''}${entry.uri ?? ''} http://${entry.host ?? ''}${entry.uri ?? ''} ${entry.host ?? ''} ${entry.uri ?? ''} ${entry.raw}`,
    })
  }

  for (const entry of evidence.netlog ?? []) {
    rows.push({
      id: entry.id,
      source: 'netlog',
      timestampMs: entry.timestampMs,
      timestampLabel: entry.timestampLabel,
      order: entry.eventIndex,
      level: entry.level,
      levelTone:
        entry.level === 'error'
          ? 'bad'
          : entry.level === 'warning'
            ? 'warn'
            : entry.level === 'info'
              ? 'info'
              : 'neutral',
      title: entry.eventType,
      detail: [entry.phase, entry.sourceType, entry.sourceId ? `source ${entry.sourceId}` : '', entry.message]
        .filter(Boolean)
        .join(' · '),
      raw: entry.raw,
      entryId: null,
      confidence: null,
      status: null,
      method: null,
      lineNumber: 0,
      searchText: `${entry.eventType} ${entry.phase} ${entry.message} ${entry.raw}`,
    })
  }

  return rows
    .sort((a, b) => {
      if (a.timestampMs === null && b.timestampMs === null) return a.order - b.order
      if (a.timestampMs === null) return 1
      if (b.timestampMs === null) return -1
      return a.timestampMs - b.timestampMs
    })
    .map((row, index) => ({ ...row, lineNumber: index + 1 }))
}

export function EvidenceView({
  document,
  analysis,
  evidence,
  insights,
  correlation,
  workspaceStatus,
  workspaceEncrypted,
  revealSensitive,
  busy,
  error,
  rawLogs,
  onImport,
  onClear,
  onSave,
  onOpenEntry,
}: {
  document: HarDocument
  analysis: Analysis
  evidence: EvidenceBundle | null
  insights: EvidenceInsight[]
  correlation: EvidenceCorrelation | null
  workspaceStatus: WorkspaceStatus
  workspaceEncrypted: boolean
  revealSensitive: boolean
  busy: boolean
  error: string | null
  rawLogs: Array<{ name: string; kind: EvidenceKind; text: string }>
  onImport: (kind: EvidenceKind, file: File) => Promise<void>
  onClear: () => Promise<void>
  onSave: (allowPlaintext: boolean) => Promise<void>
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  const consoleInputRef = useRef<HTMLInputElement>(null)
  const oneGateInputRef = useRef<HTMLInputElement>(null)
  const netlogInputRef = useRef<HTMLInputElement>(null)
  const [selectedSources, setSelectedSources] = useState<SourceName[]>([...SOURCE_NAMES])
  const [levelFilter, setLevelFilter] = useState<LevelFilter>('all')
  const [methodFilter, setMethodFilter] = useState<MethodFilter>('all')
  const [query, setQuery] = useState('')
  const [timeFrom, setTimeFrom] = useState('')
  const [timeTo, setTimeTo] = useState('')
  const [timeZoneMode, setTimeZoneMode] = useState<TimeZoneMode>('utc')
  const [lineFrom, setLineFrom] = useState('')
  const [lineTo, setLineTo] = useState('')
  const [rawLineFrom, setRawLineFrom] = useState('')
  const [rawLineTo, setRawLineTo] = useState('')
  const [rawQuery, setRawQuery] = useState('')
  const [pageSize, setPageSize] = useState(initialPageSize)
  const [timelinePage, setTimelinePage] = useState(0)
  const [rawPage, setRawPage] = useState(0)

  const rows = useMemo(
    () => (evidence ? buildRows(document, evidence, correlation) : []),
    [document, evidence, correlation],
  )
  const oneGatePairs = useMemo(() => {
    if (!correlation) return []
    const entries = new Map(document.entries.map((entry) => [entry.id, entry]))
    return correlation.onegate
      .flatMap((match) => {
        const entry = entries.get(match.link.entryId)
        return entry ? [{ entry, match }] : []
      })
      .sort((left, right) => left.entry.index - right.entry.index)
      .slice(0, 100)
  }, [correlation, document.entries])
  const filtered = rows.filter(
    (row) =>
      selectedSources.includes(row.source) &&
      matchesLevel(row, levelFilter) &&
      matchesMethod(row, methodFilter) &&
      matchesTimeRange(row, parseTimeBound(timeFrom, timeZoneMode), parseTimeBound(timeTo, timeZoneMode)) &&
      matchesLineRange(row, parseLineBound(lineFrom), parseLineBound(lineTo)) &&
      rowMatches(row, query),
  )
  const rawLineFromValue = parseLineBound(rawLineFrom)
  const rawLineToValue = parseLineBound(rawLineTo)
  const rawMatches = useMemo(() => {
    const terms = rawQuery
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean)
      .map((term) => term.replace(/^https?:\/\//i, ''))
    if (terms.length === 0) return []
    const matches: Array<{ name: string; kind: EvidenceKind; line: number; lineEnd?: number; text: string }> = []
    const windowSize = 8
    const multiTerm = terms.length > 1
    for (const log of rawLogs) {
      const lines = log.text.split('\n')
      for (let index = 0; index < lines.length; index += 1) {
        const lineNumber = index + 1
        if (rawLineFromValue !== null && lineNumber < rawLineFromValue) continue
        if (rawLineToValue !== null && lineNumber > rawLineToValue) continue
        if (multiTerm) {
          const end = Math.min(index + windowSize, rawLineToValue ?? lines.length)
          const windowLines = lines.slice(index, end)
          const haystack = windowLines.join(' ').toLowerCase()
          if (windowLines.length > 0 && terms.every((term) => haystack.includes(term))) {
            matches.push({
              name: log.name,
              kind: log.kind,
              line: lineNumber,
              lineEnd: lineNumber + windowLines.length - 1,
              text: short(windowLines.filter((line) => line.trim()).join(' ⏎ '), 500),
            })
            if (matches.length >= 20_000) return matches
            index += windowLines.length - 1
          }
          continue
        }
        const line = lines[index] ?? ''
        const lower = line.toLowerCase()
        if (line.trim() && terms.every((term) => lower.includes(term))) {
          matches.push({
            name: log.name,
            kind: log.kind,
            line: lineNumber,
            text: short(line, 300),
          })
          if (matches.length >= 20_000) return matches
        }
      }
    }
    return matches
  }, [rawLogs, rawQuery, rawLineFromValue, rawLineToValue])

  const timelinePageCount = Math.max(1, Math.ceil(filtered.length / pageSize))
  const safeTimelinePage = Math.min(timelinePage, timelinePageCount - 1)
  const timelineStart = safeTimelinePage * pageSize
  const timelineRows = filtered.slice(timelineStart, timelineStart + pageSize)
  const rawPageCount = Math.max(1, Math.ceil(rawMatches.length / pageSize))
  const safeRawPage = Math.min(rawPage, rawPageCount - 1)
  const rawStart = safeRawPage * pageSize
  const rawRows = rawMatches.slice(rawStart, rawStart + pageSize)

  const changePageSize = (value: number): void => {
    setPageSize(value)
    setTimelinePage(0)
    setRawPage(0)
    try {
      window.localStorage.setItem(PAGE_SIZE_KEY, String(value))
    } catch {
      // localStorage can be unavailable; the in-memory value still applies.
    }
  }

  const toggleSource = (source: SourceName, isolate = false): void => {
    setTimelinePage(0)
    setSelectedSources((current) => {
      if (isolate && current.length === SOURCE_NAMES.length) return [source]
      if (current.includes(source)) {
        const next = current.filter((item) => item !== source)
        return next.length === 0 ? [...SOURCE_NAMES] : next
      }
      return [...current, source]
    })
  }

  const selectAllSources = (): void => {
    setSelectedSources([...SOURCE_NAMES])
    setTimelinePage(0)
  }
  const consoleErrors = evidence?.console.filter((entry) => entry.level === 'error').length ?? 0
  const consoleWarnings = evidence?.console.filter((entry) => entry.level === 'warning').length ?? 0
  const gatewayErrors =
    evidence?.onegate.filter(
      (entry) => entry.responseStatus !== null && entry.responseStatus >= 400,
    ).length ?? 0
  const linked = (correlation?.stats.consoleLinked ?? 0) + (correlation?.stats.onegateLinked ?? 0)
  const evidenceBytes = evidence
    ? evidence.files.reduce((sum, file) => sum + file.bytes, 0)
    : 0

  const importFile = (kind: EvidenceKind, file: File | undefined): void => {
    if (!file) return
    void onImport(kind, file)
  }

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">multi-source investigation</span>
          <h1>Evidence</h1>
          <p>
            Correlate the HAR with browser console output, OneGate debug logs and Chrome net-export. The HAR shows what
            the browser exchanged; the other sources explain why the browser or gateway made that decision.
            AI assist works with the HAR alone; console, OneGate and net-export logs are optional.
          </p>
        </div>
        <div className="view-title-meta">
          <Badge tone="accent"><Icon name="lock" size={12} /> local only</Badge>
          {evidence ? <Badge tone="neutral">{evidence.files.length} file{evidence.files.length === 1 ? '' : 's'}</Badge> : null}
        </div>
      </div>

      <div className="security-banner">
        <span className="security-banner-icon"><Icon name="shield" size={20} /></span>
        <div>
          <strong>Evidence is more sensitive than the HAR.</strong>
          <p>
            Console output and OneGate debug logs can contain cookies, bearer tokens, internal hostnames and
            personal data. They are parsed locally. Save them to the workspace only when it is encrypted, or
            delete them when the investigation ends.
          </p>
        </div>
      </div>

      <input
        ref={consoleInputRef}
        type="file"
        className="visually-hidden"
        accept=".log,.txt,text/plain"
        aria-label="Import browser console log"
        onChange={(event) => {
          importFile('console', event.target.files?.[0])
          event.target.value = ''
        }}
      />
      <input
        ref={oneGateInputRef}
        type="file"
        className="visually-hidden"
        accept=".log,.txt,text/plain"
        aria-label="Import OneGate debug log"
        onChange={(event) => {
          importFile('onegate', event.target.files?.[0])
          event.target.value = ''
        }}
      />
      <input
        ref={netlogInputRef}
        type="file"
        className="visually-hidden"
        accept=".json,application/json"
        aria-label="Import Chrome net-export log"
        onChange={(event) => {
          importFile('netlog', event.target.files?.[0])
          event.target.value = ''
        }}
      />

      <Card>
        <SectionHeading
          title="Capture evidence"
          subtitle="Import the browser console and OneGate debug output from the same reproduction. More overlap means better correlation."
          icon="file"
          actions={
            evidence ? (
              <button
                type="button"
                className="button button-quiet button-sm"
                onClick={() => {
                  if (window.confirm('Delete all imported console, OneGate and Chrome net-export evidence from this workspace?')) {
                    void onClear()
                  }
                }}
                disabled={busy}
              >
                <Icon name="x" size={14} /> Clear evidence
              </button>
            ) : null
          }
        />
        <div className="evidence-import-grid">
          <div className="evidence-import-card">
            <Icon name="terminal" size={20} />
            <div>
              <strong>Browser console</strong>
              <p>Save the DevTools console as a .log file. Timestamps are optional, but improve correlation.</p>
              <button
                type="button"
                className="button button-secondary button-sm"
                onClick={() => consoleInputRef.current?.click()}
                disabled={busy || workspaceStatus === 'locked'}
              >
                <Icon name="upload" size={14} /> {busy ? 'Working…' : 'Add console .log'}
              </button>
            </div>
          </div>
          <div className="evidence-import-card">
            <Icon name="layers" size={20} />
            <div>
              <strong>OneGate debug log</strong>
              <p>Paste or save the gateway debug output. Request blocks, vhost IDs, autostart and redirects are parsed.</p>
              <button
                type="button"
                className="button button-secondary button-sm"
                onClick={() => oneGateInputRef.current?.click()}
                disabled={busy || workspaceStatus === 'locked'}
              >
                <Icon name="upload" size={14} /> {busy ? 'Working…' : 'Add OneGate .log'}
              </button>
            </div>
          </div>
          <div className="evidence-import-card">
            <Icon name="globe" size={20} />
            <div>
              <strong>Chrome net-export</strong>
              <p>chrome://net-export JSON. DNS, connection, TLS, HTTP/2, QUIC and request events are decoded and searchable.</p>
              <button
                type="button"
                className="button button-secondary button-sm"
                onClick={() => netlogInputRef.current?.click()}
                disabled={busy || workspaceStatus === 'locked'}
              >
                <Icon name="upload" size={14} /> {busy ? 'Working…' : 'Add net-export .json'}
              </button>
            </div>
          </div>
        </div>
        {workspaceStatus === 'locked' ? (
          <p className="notice notice-warn compact-notice">
            <Icon name="lock" size={15} /> Unlock the workspace before importing evidence, so it can be encrypted and correlated with the workspace state.
          </p>
        ) : null}
        {error ? <p className="notice notice-warn compact-notice"><Icon name="alert" size={15} /> {error}</p> : null}
        {evidence ? (
          <div className="evidence-file-list">
            {evidence.files.map((file) => (
              <div className="evidence-file" key={`${file.kind}-${file.name}-${file.importedAt}`}>
                <Icon name={file.kind === 'console' ? 'terminal' : file.kind === 'netlog' ? 'globe' : 'layers'} size={14} />
                <strong>{file.name}</strong>
                <span>{formatBytes(file.bytes)} · {formatNumber(file.entries)} entries</span>
                {file.truncated ? <Badge tone="warn">truncated</Badge> : null}
                {file.note ? <small>{file.note}</small> : null}
              </div>
            ))}
          </div>
        ) : null}
        {evidence?.warnings.length ? (
          <ul className="evidence-warnings">
            {evidence.warnings.map((warning, index) => <li key={`${warning}-${index}`}>{warning}</li>)}
          </ul>
        ) : null}
        <div className="inline-actions evidence-persistence">
          {workspaceStatus === 'ready' ? (
            workspaceEncrypted ? (
              <>
                <Badge tone="good"><Icon name="lock" size={11} /> encrypted workspace</Badge>
                <button type="button" className="button button-quiet button-sm" onClick={() => void onSave(false)} disabled={busy || !evidence}>
                  Save evidence
                </button>
              </>
            ) : (
              <>
                <Badge tone="warn">workspace is plaintext</Badge>
                <span className="muted small">Evidence stays in memory unless you explicitly save it.</span>
                <button
                  type="button"
                  className="button button-quiet button-sm"
                  onClick={() => {
                    if (window.confirm('Save console, OneGate and Chrome net-export evidence as plaintext in this browser? Logs can contain credentials and personal data.')) {
                      void onSave(true)
                    }
                  }}
                  disabled={busy || !evidence}
                >
                  Save anyway
                </button>
              </>
            )
          ) : workspaceStatus === 'locked' ? (
            <span className="muted small"><Icon name="lock" size={13} /> Unlock the workspace to persist evidence across reloads.</span>
          ) : workspaceStatus === 'unavailable' ? (
            <span className="muted small">IndexedDB is unavailable; evidence is memory-only.</span>
          ) : null}
        </div>
      </Card>

      <Card>
        <SectionHeading
          title="Raw log search"
          subtitle="Search every line imported in this session, including OneGate lines outside request blocks and Chrome net-export metadata."
          icon="search"
        />
        {rawLogs.length === 0 ? (
          <p className="muted small">Import a console, OneGate or Chrome net-export log to search its raw text.</p>
        ) : (
          <>
            <label className="search-field">
              <Icon name="search" size={16} />
              <input
                type="search"
                value={rawQuery}
                onChange={(event) => {
                  setRawQuery(event.target.value)
                  setRawPage(0)
                }}
                placeholder="Search raw console, OneGate and net-export lines…"
                aria-label="Search raw imported logs"
              />
            </label>
            <div className="inline-actions">
              <label className="muted small">
                Rows per page{' '}
                <select
                  value={pageSize}
                  onChange={(event) => changePageSize(Number(event.target.value))}
                  aria-label="Raw search rows per page"
                >
                  {PAGE_SIZE_OPTIONS.map((size) => (
                    <option value={size} key={size}>{size}</option>
                  ))}
                </select>
              </label>
              <label className="muted small">
                Lines{' '}
                <input
                  type="number"
                  min="1"
                  value={rawLineFrom}
                  onChange={(event) => {
                    setRawLineFrom(event.target.value)
                    setRawPage(0)
                  }}
                  placeholder="From"
                  aria-label="Raw search line from"
                />
              </label>
              <label className="muted small">
                to{' '}
                <input
                  type="number"
                  min="1"
                  value={rawLineTo}
                  onChange={(event) => {
                    setRawLineTo(event.target.value)
                    setRawPage(0)
                  }}
                  placeholder="To"
                  aria-label="Raw search line to"
                />
              </label>
              {rawLineFrom || rawLineTo ? (
                <button
                  type="button"
                  className="text-button"
                  onClick={() => {
                    setRawLineFrom('')
                    setRawLineTo('')
                    setRawPage(0)
                  }}
                >
                  Clear lines
                </button>
              ) : null}
              <span className="muted small">
                {rawQuery
                  ? `${formatNumber(rawMatches.length)} match${rawMatches.length === 1 ? '' : 'es'}${rawMatches.length >= 20_000 ? ' (first 20 000 shown)' : ''}`
                  : `${formatNumber(rawLogs.length)} raw file${rawLogs.length === 1 ? '' : 's'} available in this session`}
              </span>
            </div>
            {rawQuery && rawMatches.length === 0 ? (
              <p className="muted">No raw lines match that search.</p>
            ) : null}
            {rawMatches.length > 0 ? (
              <div className="table-scroll table-tall">
                <table className="data-table">
                  <thead>
                    <tr><th>File</th><th>Kind</th><th>Line</th><th>Text</th></tr>
                  </thead>
                  <tbody>
                    {rawRows.map((match, index) => (
                      <tr key={`${match.name}-${match.line}-${index}`}>
                        <td className="mono small">{match.name}</td>
                        <td><Badge tone="neutral">{match.kind}</Badge></td>
                        <td className="mono small">{match.lineEnd && match.lineEnd !== match.line ? `${match.line}–${match.lineEnd}` : match.line}</td>
                        <td className="evidence-event"><span>{match.text}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
            {rawMatches.length > 0 ? (
              <>
                <p className="muted small">
                  Showing {formatNumber(rawStart + 1)}–{formatNumber(Math.min(rawStart + pageSize, rawMatches.length))} of {formatNumber(rawMatches.length)}
                </p>
                <Pagination
                  page={safeRawPage}
                  pageCount={rawPageCount}
                  onChange={setRawPage}
                  label="Raw search pages"
                />
              </>
            ) : null}
            <p className="muted small">
              Multi-term raw search matches across up to 8 lines, so a method and host on separate
              lines still match. Raw search is available for files imported in this session; saved
              workspace evidence keeps parsed events only.
            </p>
          </>
        )}
      </Card>

      {!evidence ? (
        <Card>
          <EmptyPanel
            title="Add optional evidence beside the HAR"
            description="AI assist works with the HAR alone. Add a browser console log or OneGate debug log when you want request correlation and gateway or authentication explanations."
            icon="file"
          >
            <button type="button" className="button button-primary" onClick={() => consoleInputRef.current?.click()} disabled={workspaceStatus === 'locked'}>
              <Icon name="upload" size={16} /> Add console log
            </button>
          </EmptyPanel>
        </Card>
      ) : (
        <>
          <div className="metric-grid metric-grid-5">
            <Metric label="Console errors" value={formatNumber(consoleErrors)} sub={`${consoleWarnings} warnings`} icon="terminal" tone={consoleErrors > 0 ? 'bad' : 'default'} />
            <Metric label="OneGate requests" value={formatNumber(evidence.onegate.length)} sub={`${gatewayErrors} HTTP errors`} icon="layers" tone={gatewayErrors > 0 ? 'warn' : 'default'} />
            <Metric label="Linked evidence" value={formatNumber(linked)} sub={`${correlation?.stats.consoleUnlinked ?? 0} console / ${correlation?.stats.onegateUnlinked ?? 0} gateway unlinked`} icon="activity" />
            <Metric label="Explanations" value={formatNumber(insights.length)} sub="cross-source findings" icon="diagnostics" tone={insights.some((insight) => insight.severity !== 'info') ? 'warn' : 'default'} />
            <Metric label="Evidence size" value={formatBytes(evidenceBytes)} sub={`${document.entries.length} HAR requests`} icon="database" />
          </div>

          <Card>
            <SectionHeading
              title="What the combined evidence suggests"
              subtitle="These are deterministic explanations, not AI guesses. Open a linked request to inspect the raw headers, cookies and body."
              icon="diagnostics"
              actions={<Badge tone={insights.length > 0 ? 'warn' : 'neutral'}>{insights.length} insight{insights.length === 1 ? '' : 's'}</Badge>}
            />
            {insights.length === 0 ? (
              <EmptyPanel
                title="No high-confidence cross-source explanation yet"
                description="The evidence was imported, but it did not match a known pattern. Use the timeline below, then compare the same flow with a working baseline."
                icon="search"
              />
            ) : (
              <div className="evidence-insights">
                {insights.map((insight) => (
                  <article className={`evidence-insight evidence-insight-${insight.severity}`} key={insight.id}>
                    <div className="evidence-insight-head">
                      <Badge tone={severityTone(insight.severity)}>{insight.severity}</Badge>
                      <strong>{insight.title}</strong>
                      {insight.sources.map((source) => <Badge tone="neutral" key={source}>{source}</Badge>)}
                    </div>
                    <p>{insight.summary}</p>
                    <div className="evidence-explanation">
                      <div><span>Why this can happen</span><p>{insight.why}</p></div>
                      <div><span>What to check next</span><p>{insight.next}</p></div>
                    </div>
                    {insight.entryIds.length > 0 ? (
                      <div className="inline-actions">
                        <span className="muted small">Linked request:</span>
                        {insight.entryIds.slice(0, 5).map((id) => (
                          <button type="button" className="text-button" key={id} onClick={() => onOpenEntry(id)}>
                            Open request #{id + 1}
                          </button>
                        ))}
                      </div>
                    ) : null}
                  </article>
                ))}
              </div>
            )}
          </Card>

          {evidence.onegate.length > 0 ? (
            <Card>
              <SectionHeading
                title="HAR ↔ OneGate correlation"
                subtitle="Each pair shows the HAR request and the gateway log block matched to it. Open the HAR request or inspect the OneGate raw block."
                icon="layers"
                actions={<Badge tone={oneGatePairs.length > 0 ? 'good' : 'neutral'}>{formatNumber(oneGatePairs.length)} pair{oneGatePairs.length === 1 ? '' : 's'}</Badge>}
              />
              {oneGatePairs.length === 0 ? (
                <EmptyPanel
                  title="No HAR ↔ OneGate matches"
                  description="The OneGate log was imported, but no request block matched a HAR request by host, path, method or time. Use the combined timeline to inspect unlinked entries."
                  icon="search"
                />
              ) : (
                <div className="correlation-list">
                  {oneGatePairs.map(({ entry, match }) => {
                    const oneGate = match.item
                    const gatewayDetails = [
                      oneGate.vhostId ? `vhid ${oneGate.vhostId}` : '',
                      oneGate.sessionRef ? `session ${oneGate.sessionRef}` : '',
                      oneGate.requestId ? `request ${oneGate.requestId}` : '',
                      oneGate.location ? `Location ${oneGate.location}` : '',
                      oneGate.autostartResource ? `autostart ${oneGate.autostartResource}` : '',
                    ].filter(Boolean).join(' · ')
                    return (
                      <article className="correlation-pair" key={oneGate.id}>
                        <div className="correlation-side">
                          <div className="correlation-head">
                            <Badge tone="good">HAR</Badge>
                            <span className="mono small">#{entry.index + 1}</span>
                            <Badge tone="neutral">{match.link.confidence}</Badge>
                          </div>
                          <div className="correlation-line">
                            <MethodBadge method={entry.method} />
                            <StatusBadge status={entry.status} />
                            <strong>{entry.host}{entry.path}</strong>
                          </div>
                          <p className="muted small">
                            {formatDuration(entry.durationMs)} · {formatBytes(entry.sizes.transferBytes)} · {entry.mimeType || 'unknown type'}
                          </p>
                          <p className="muted small">{entry.method} {revealSensitive ? entry.url : redactText(entry.url, DEFAULT_REDACTION_OPTIONS)}</p>
                          <div className="inline-actions">
                            <button type="button" className="text-button" onClick={() => onOpenEntry(entry.id)}>
                              Open HAR request
                            </button>
                            <span className="muted small">{match.link.reason}</span>
                          </div>
                        </div>
                        <div className="correlation-side">
                          <div className="correlation-head">
                            <Badge tone="accent">OneGate</Badge>
                            <span className="mono small">{oneGate.requestId ? `request ${oneGate.requestId}` : 'request —'}</span>
                          </div>
                          <div className="correlation-line">
                            <MethodBadge method={oneGate.method ?? '?'} />
                            {oneGate.responseStatus !== null ? <StatusBadge status={oneGate.responseStatus} /> : null}
                            <strong>{revealSensitive ? `${oneGate.host ?? 'unknown host'}${oneGate.uri ?? ''}` : redactText(`${oneGate.host ?? 'unknown host'}${oneGate.uri ?? ''}`, DEFAULT_REDACTION_OPTIONS)}</strong>
                          </div>
                          <p className="muted small">{gatewayDetails || 'No gateway fields parsed'}</p>
                          <p className="muted small">
                            {oneGate.messages.slice(0, 3).map((message) => revealSensitive ? message : redactText(message, DEFAULT_REDACTION_OPTIONS)).join(' · ') || 'No OneGate messages'}
                          </p>
                          <details>
                            <summary>OneGate raw block</summary>
                            <pre className="code-preview small-code">
                              {revealSensitive ? short(oneGate.raw, 4_000) : redactText(short(oneGate.raw, 4_000), DEFAULT_REDACTION_OPTIONS)}
                            </pre>
                          </details>
                        </div>
                      </article>
                    )
                  })}
                </div>
              )}
            </Card>
          ) : null}
        </>
      )}

      <AiAssistant document={document} analysis={analysis} evidence={evidence} insights={insights} />

      {evidence ? (
        <Card>
          <SectionHeading title="Combined timeline" subtitle="HAR requests, console, OneGate and Chrome net-export events ordered by timestamp. Missing timestamps are kept in file order." icon="list" />
            <div className="evidence-filters">
              <label className="search-field">
                <Icon name="search" size={16} />
                <input
                  type="search"
                  value={query}
                  onChange={(event) => {
                    setQuery(event.target.value)
                    setTimelinePage(0)
                  }}
                  placeholder="Search method, message, host, URI, status or raw text…"
                  aria-label="Search evidence"
                />
              </label>
              <div className="evidence-source-toggles" role="group" aria-label="Evidence source filter">
                <button
                  type="button"
                  className={`button button-sm ${selectedSources.length === SOURCE_NAMES.length ? 'button-primary' : 'button-quiet'}`}
                  onClick={selectAllSources}
                  aria-pressed={selectedSources.length === SOURCE_NAMES.length}
                >
                  All
                </button>
                {SOURCE_NAMES.map((source) => {
                  const active = selectedSources.includes(source)
                  return (
                    <button
                      type="button"
                      key={source}
                      className={`button button-sm ${active ? 'button-primary' : 'button-quiet'}`}
                      onClick={() => toggleSource(source)}
                      aria-pressed={active}
                    >
                      {sourceLabel(source)}
                    </button>
                  )
                })}
              </div>
              <select
                value={methodFilter}
                onChange={(event) => {
                  setMethodFilter(event.target.value as MethodFilter)
                  setTimelinePage(0)
                }}
                aria-label="HTTP method filter"
              >
                <option value="all">All methods</option>
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="PATCH">PATCH</option>
                <option value="DELETE">DELETE</option>
                <option value="OPTIONS">OPTIONS</option>
                <option value="HEAD">HEAD</option>
              </select>
              <label className="muted small">
                From{' '}
                <input
                  type="datetime-local"
                  step="1"
                  value={timeFrom}
                  onChange={(event) => {
                    setTimeFrom(event.target.value)
                    setTimelinePage(0)
                  }}
                  aria-label="Timeline from time"
                />
              </label>
              <label className="muted small">
                To{' '}
                <input
                  type="datetime-local"
                  step="1"
                  value={timeTo}
                  onChange={(event) => {
                    setTimeTo(event.target.value)
                    setTimelinePage(0)
                  }}
                  aria-label="Timeline to time"
                />
              </label>
              <label className="muted small">
                Zone{' '}
                <select
                  value={timeZoneMode}
                  onChange={(event) => {
                    setTimeZoneMode(event.target.value as TimeZoneMode)
                    setTimelinePage(0)
                  }}
                  aria-label="Timeline time zone"
                >
                  <option value="utc">UTC</option>
                  <option value="local">Local</option>
                </select>
              </label>
              {timeFrom || timeTo ? (
                <button
                  type="button"
                  className="text-button"
                  onClick={() => {
                    setTimeFrom('')
                    setTimeTo('')
                    setTimelinePage(0)
                  }}
                >
                  Clear time
                </button>
              ) : null}
              <span className="muted small">
                From/To use {timeZoneMode === 'utc' ? 'UTC' : 'browser local time'}.
              </span>
              <label className="muted small">
                Lines{' '}
                <input
                  type="number"
                  min="1"
                  value={lineFrom}
                  onChange={(event) => {
                    setLineFrom(event.target.value)
                    setTimelinePage(0)
                  }}
                  placeholder="From"
                  aria-label="Timeline line from"
                />
              </label>
              <label className="muted small">
                to{' '}
                <input
                  type="number"
                  min="1"
                  value={lineTo}
                  onChange={(event) => {
                    setLineTo(event.target.value)
                    setTimelinePage(0)
                  }}
                  placeholder="To"
                  aria-label="Timeline line to"
                />
              </label>
              {lineFrom || lineTo ? (
                <button
                  type="button"
                  className="text-button"
                  onClick={() => {
                    setLineFrom('')
                    setLineTo('')
                    setTimelinePage(0)
                  }}
                >
                  Clear lines
                </button>
              ) : null}
              <select
                value={levelFilter}
                onChange={(event) => {
                  setLevelFilter(event.target.value as LevelFilter)
                  setTimelinePage(0)
                }}
                aria-label="Evidence level filter"
              >
                <option value="all">All levels</option>
                <option value="error">Console errors</option>
                <option value="warning">Console warnings</option>
                <option value="info">Console info</option>
                <option value="log">Console log</option>
                <option value="gateway-error">Gateway HTTP errors</option>
                <option value="network-error">HAR / net-export errors</option>
              </select>
              <label className="muted small">
                Rows per page{' '}
                <select
                  value={pageSize}
                  onChange={(event) => changePageSize(Number(event.target.value))}
                  aria-label="Timeline rows per page"
                >
                  {PAGE_SIZE_OPTIONS.map((size) => (
                    <option value={size} key={size}>{size}</option>
                  ))}
                </select>
              </label>
              <span className="muted small">{formatNumber(filtered.length)} of {formatNumber(rows.length)} events</span>
            </div>
            {filtered.length > 0 ? (
              <>
                <p className="muted small">
                  Showing {formatNumber(timelineStart + 1)}–{formatNumber(Math.min(timelineStart + pageSize, filtered.length))} of {formatNumber(filtered.length)}
                  {timeFrom || timeTo ? ' · rows without timestamps are hidden' : ''}
                </p>
                <Pagination
                  page={safeTimelinePage}
                  pageCount={timelinePageCount}
                  onChange={setTimelinePage}
                  label="Timeline pages"
                />
              </>
            ) : null}
            {filtered.length === 0 ? (
              <p className="muted">No evidence events match the filters.</p>
            ) : (
              <div className="table-scroll table-tall">
                <table className="data-table evidence-table">
                  <thead>
                    <tr><th>#</th><th>Time</th><th>Source</th><th>Level</th><th>Event</th><th>Request</th></tr>
                  </thead>
                  <tbody>
                    {timelineRows.map((row) => (
                      <tr key={`${row.source}-${row.id}`}>
                        <td className="mono small evidence-line">{row.lineNumber}</td>
                        <td className="mono small evidence-time">{row.timestampLabel ?? formatTime(row.timestampMs)}</td>
                        <td>
                          <button
                            type="button"
                            className="evidence-source-button"
                            onClick={() => toggleSource(row.source, true)}
                            aria-label={`Show only ${sourceLabel(row.source)}`}
                            title={`Show only ${sourceLabel(row.source)}`}
                          >
                            <Badge tone={row.source === 'onegate' ? 'accent' : row.source === 'har' ? 'good' : 'neutral'}>
                              {sourceLabel(row.source)}
                            </Badge>
                          </button>
                        </td>
                        <td><Badge tone={row.levelTone}>{row.level}</Badge></td>
                        <td className="evidence-event">
                          <strong>{revealSensitive ? row.title : redactText(row.title, DEFAULT_REDACTION_OPTIONS)}</strong>
                          <span>{revealSensitive ? row.detail : redactText(row.detail, DEFAULT_REDACTION_OPTIONS)}</span>
                          <details>
                            <summary>Raw</summary>
                            {revealSensitive ? (
                              <pre className="code-preview small-code">{row.raw}</pre>
                            ) : (
                              <p className="muted small">Reveal secrets to inspect raw console/gateway output; it can contain cookies and tokens.</p>
                            )}
                          </details>
                        </td>
                        <td>
                          {row.entryId !== null ? (
                            <button type="button" className="table-link" onClick={() => onOpenEntry(row.entryId!)}>
                              <span className="table-host">Open request</span>
                              <span className="table-path">{row.confidence ?? 'linked'}</span>
                            </button>
                          ) : <span className="muted small">not matched</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        ) : null}
    </div>
  )
}

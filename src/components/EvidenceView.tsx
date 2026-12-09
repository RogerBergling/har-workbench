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
import { formatBytes, formatNumber, formatTime } from '../lib/format'
import { DEFAULT_REDACTION_OPTIONS, redactText } from '../lib/security/redact'
import { Badge, Card, EmptyPanel, Metric, SectionHeading } from './ui'
import { Icon } from './Icons'
import { AiAssistant } from './AiAssistant'

type SourceFilter = 'all' | EvidenceKind
type LevelFilter = 'all' | ConsoleLevel | 'gateway-error'

interface TimelineRow {
  id: string
  source: EvidenceKind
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
  const haystack = `${row.title} ${row.detail} ${row.raw}`.toLowerCase()
  return query.toLowerCase().split(/\s+/).filter(Boolean).every((term) => haystack.includes(term))
}

function matchesLevel(row: TimelineRow, filter: LevelFilter): boolean {
  if (filter === 'all') return true
  if (filter === 'gateway-error') return row.source === 'onegate' && (row.status === 0 || (row.status !== null && row.status >= 400))
  return row.source === 'console' && row.level === filter
}

function buildRows(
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
    })
  }

  return rows.sort((a, b) => {
    if (a.timestampMs === null && b.timestampMs === null) return a.order - b.order
    if (a.timestampMs === null) return 1
    if (b.timestampMs === null) return -1
    return a.timestampMs - b.timestampMs
  })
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
  onImport: (kind: EvidenceKind, file: File) => Promise<void>
  onClear: () => Promise<void>
  onSave: (allowPlaintext: boolean) => Promise<void>
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  const consoleInputRef = useRef<HTMLInputElement>(null)
  const oneGateInputRef = useRef<HTMLInputElement>(null)
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>('all')
  const [levelFilter, setLevelFilter] = useState<LevelFilter>('all')
  const [query, setQuery] = useState('')

  const rows = useMemo(
    () => (evidence ? buildRows(evidence, correlation) : []),
    [evidence, correlation],
  )
  const filtered = rows.filter(
    (row) =>
      (sourceFilter === 'all' || row.source === sourceFilter) &&
      matchesLevel(row, levelFilter) &&
      rowMatches(row, query),
  )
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
            Correlate the HAR with browser console output and OneGate debug logs. The HAR shows what
            the browser exchanged; the other sources explain why the browser or gateway made that decision.
            AI assist works with the HAR alone; console and OneGate logs are optional.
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
                  if (window.confirm('Delete all imported console and OneGate evidence from this workspace?')) {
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
                <Icon name={file.kind === 'console' ? 'terminal' : 'layers'} size={14} />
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
                    if (window.confirm('Save console/OneGate evidence as plaintext in this browser? Logs can contain credentials and personal data.')) {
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
        </>
      )}

      <AiAssistant document={document} analysis={analysis} evidence={evidence} insights={insights} />

      {evidence ? (
        <Card>
          <SectionHeading title="Combined timeline" subtitle="Console messages and gateway request blocks ordered by timestamp. Missing timestamps are kept in file order." icon="list" />
            <div className="evidence-filters">
              <label className="search-field">
                <Icon name="search" size={16} />
                <input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search message, host, URI, status or raw text…" aria-label="Search evidence" />
              </label>
              <select value={sourceFilter} onChange={(event) => setSourceFilter(event.target.value as SourceFilter)} aria-label="Evidence source filter">
                <option value="all">All sources</option>
                <option value="console">Browser console</option>
                <option value="onegate">OneGate</option>
              </select>
              <select value={levelFilter} onChange={(event) => setLevelFilter(event.target.value as LevelFilter)} aria-label="Evidence level filter">
                <option value="all">All levels</option>
                <option value="error">Console errors</option>
                <option value="warning">Console warnings</option>
                <option value="info">Console info</option>
                <option value="log">Console log</option>
                <option value="gateway-error">Gateway HTTP errors</option>
              </select>
              <span className="muted small">{formatNumber(filtered.length)} of {formatNumber(rows.length)} events</span>
            </div>
            {filtered.length === 0 ? (
              <p className="muted">No evidence events match the filters.</p>
            ) : (
              <div className="table-scroll table-tall">
                <table className="data-table evidence-table">
                  <thead>
                    <tr><th>Time</th><th>Source</th><th>Level</th><th>Event</th><th>Request</th></tr>
                  </thead>
                  <tbody>
                    {filtered.slice(0, 500).map((row) => (
                      <tr key={`${row.source}-${row.id}`}>
                        <td className="mono small evidence-time">{row.timestampLabel ?? formatTime(row.timestampMs)}</td>
                        <td><Badge tone={row.source === 'console' ? 'neutral' : 'accent'}>{row.source === 'console' ? 'console' : 'OneGate'}</Badge></td>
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
            {filtered.length > 500 ? <p className="muted small">Showing the first 500 matching events. Narrow the search to inspect more.</p> : null}
          </Card>
        ) : null}
    </div>
  )
}

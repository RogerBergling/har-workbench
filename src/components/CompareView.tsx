import { useMemo, useRef } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument, NormalizedEntry } from '../lib/har/types'
import type { HarWorkspaceState } from '../hooks/useHarWorkspace'
import {
  compareCaptures,
  formatMetricDelta,
  formatMetricValue,
  headerDeltaSummary,
  type EntryDiff,
} from '../lib/compare'
import { bodyDiffChanged, type BodyDiff } from '../lib/bodyDiff'
import { diffEvidence } from '../lib/evidence/compare'
import type { EvidenceBundle } from '../lib/evidence/types'
import type { WorkspaceStatus } from '../hooks/useWorkspace'
import { formatBytes, formatDate, formatDuration, formatNumber, formatPercent } from '../lib/format'
import { safeParseUrl } from '../lib/url'
import { Badge, Card, EmptyPanel, ProgressBar, SectionHeading, SeverityBadge, StatusBadge } from './ui'
import { SnapshotHistory } from './SnapshotHistory'
import type { SnapshotHook } from '../hooks/useSnapshots'
import { Icon } from './Icons'

function shortPath(entry: NormalizedEntry): string {
  const query = entry.query.length > 0 ? `?${entry.query.map((item) => item.name).join('&')}` : ''
  return `${entry.path || '/'}${query}`
}

function DiffTable({
  diffs,
  metric,
  onOpenEntry,
}: {
  diffs: EntryDiff[]
  metric: 'duration' | 'size' | 'status'
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  return (
    <div className="table-scroll">
      <table className="data-table compare-table compare-diff-table">
        <thead>
          <tr>
            <th>Status</th>
            <th>Request</th>
            <th className="numeric">Baseline</th>
            <th className="numeric">Current</th>
            <th className="numeric">Delta</th>
            <th>Headers</th>
          </tr>
        </thead>
        <tbody>
          {diffs.map((diff) => (
            <tr key={diff.key}>
              <td>
                {metric === 'status' && diff.statusChanged
                  ? <span className="status-change"><StatusBadge status={diff.baseline.status} /> → <StatusBadge status={diff.current.status} /></span>
                  : <StatusBadge status={diff.current.status} />}
              </td>
              <td>
                <button type="button" className="table-link" onClick={() => onOpenEntry(diff.current.id)}>
                  <span className="table-host">{diff.current.host}</span>
                  <span className="table-path">{shortPath(diff.current)}</span>
                </button>
              </td>
              <td className="numeric mono">
                {metric === 'duration'
                  ? formatDuration(diff.baseline.durationMs)
                  : metric === 'size'
                    ? formatBytes(diff.baseline.sizes.transferBytes)
                    : <StatusBadge status={diff.baseline.status} />}
              </td>
              <td className="numeric mono">
                {metric === 'duration'
                  ? formatDuration(diff.current.durationMs)
                  : metric === 'size'
                    ? formatBytes(diff.current.sizes.transferBytes)
                    : <StatusBadge status={diff.current.status} />}
              </td>
              <td className={`numeric mono ${metric === 'duration' ? (diff.durationDelta > 0 ? 'delta-bad' : 'delta-good') : metric === 'size' ? (diff.transferDelta > 0 ? 'delta-bad' : 'delta-good') : 'muted'}`}>
                {metric === 'duration'
                  ? `${diff.durationDelta > 0 ? '+' : ''}${formatDuration(diff.durationDelta)}`
                  : metric === 'size'
                    ? `${diff.transferDelta > 0 ? '+' : '-'}${formatBytes(Math.abs(diff.transferDelta))}`
                    : diff.statusChanged ? 'changed' : '—'}
              </td>
              <td className="compare-headers">{headerDeltaSummary(diff)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function EntryTable({
  entries,
  mode,
  onOpenEntry,
}: {
  entries: NormalizedEntry[]
  mode: 'added' | 'removed'
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  if (entries.length === 0) return <p className="muted">None.</p>
  return (
    <div className="table-scroll">
      <table className="data-table compare-table compare-entry-table">
        <thead>
          <tr>
            <th>Status</th>
            <th>Request</th>
            <th>Type</th>
            <th className="numeric">Transfer</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((entry) => (
            <tr key={entry.id}>
              <td><StatusBadge status={entry.status} /></td>
              <td>
                {mode === 'added' ? (
                  <button type="button" className="table-link" onClick={() => onOpenEntry(entry.id)}>
                    <span className="table-host">{entry.host}</span>
                    <span className="table-path">{shortPath(entry)}</span>
                  </button>
                ) : (
                  <>
                    <span className="table-host">{entry.host}</span>
                    <span className="table-path">{shortPath(entry)}</span>
                  </>
                )}
              </td>
              <td><span className="type-pill">{entry.resourceType}</span></td>
              <td className="numeric mono">{formatBytes(entry.sizes.transferBytes)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function BodyDiffDetails({ label, diff }: { label: string; diff: BodyDiff | null }): React.ReactElement | null {
  if (!bodyDiffChanged(diff) || !diff) return null
  return (
    <details className="body-diff">
      <summary>{label}: {diff.added.length} added · {diff.removed.length} removed · {diff.changed.length} changed · {diff.typeChanges.length} type changes</summary>
      <div className="body-diff-lists">
        {diff.added.length > 0 ? <div><strong>Added</strong><ul>{diff.added.slice(0, 12).map((path) => <li key={path}><code>{path}</code></li>)}</ul></div> : null}
        {diff.removed.length > 0 ? <div><strong>Removed</strong><ul>{diff.removed.slice(0, 12).map((path) => <li key={path}><code>{path}</code></li>)}</ul></div> : null}
        {diff.changed.length > 0 ? <div><strong>Changed</strong><ul>{diff.changed.slice(0, 12).map((path) => <li key={path}><code>{path}</code></li>)}</ul></div> : null}
        {diff.typeChanges.length > 0 ? <div><strong>Type changes</strong><ul>{diff.typeChanges.slice(0, 8).map((path) => <li key={path}><code>{path}</code></li>)}</ul></div> : null}
      </div>
    </details>
  )
}

export function CompareView({
  currentDocument,
  currentAnalysis,
  baselineState,
  baselineAnalysis,
  onLoadBaseline,
  onResetBaseline,
  onOpenEntry,
  snapshots,
  currentEvidence,
  baselineEvidence,
  baselineEvidenceStatus,
}: {
  currentDocument: HarDocument
  currentAnalysis: Analysis
  baselineState: HarWorkspaceState
  baselineAnalysis: Analysis | null
  onLoadBaseline: (file: File) => void
  onResetBaseline: () => void
  onOpenEntry: (id: number) => void
  snapshots: SnapshotHook
  currentEvidence?: EvidenceBundle | null
  baselineEvidence?: EvidenceBundle | null
  baselineEvidenceStatus?: WorkspaceStatus
}): React.ReactElement {
  const inputRef = useRef<HTMLInputElement>(null)
  const baselineDocument = baselineState.status === 'ready' ? baselineState.document : null
  const comparison = useMemo(
    () =>
      baselineDocument && baselineAnalysis
        ? compareCaptures(baselineDocument, baselineAnalysis, currentDocument, currentAnalysis)
        : null,
    [baselineDocument, baselineAnalysis, currentDocument, currentAnalysis],
  )
  const bodyDiffs = comparison?.bodyDiffs.filter(
    (diff) => bodyDiffChanged(diff.request) || bodyDiffChanged(diff.response),
  ) ?? []
  const evidenceDiff = useMemo(
    () => diffEvidence(baselineEvidence, currentEvidence),
    [baselineEvidence, currentEvidence],
  )

  return (
    <div className="view-stack">
      <input
        ref={inputRef}
        type="file"
        className="visually-hidden"
        aria-label="Open baseline HAR, JSON or ZIP capture"
        accept=".har,.json,.zip,.har.zip,application/json,application/zip"
        onChange={(event) => {
          const file = event.target.files?.[0]
          if (file) onLoadBaseline(file)
          event.target.value = ''
        }}
      />
      <div className="view-title">
        <div>
          <span className="eyebrow-small">baseline vs incident</span>
          <h1>Compare captures</h1>
          <p>Find what changed in status, latency, transfer size, cache behavior and findings.</p>
        </div>
        <div className="view-title-meta">
          {baselineDocument ? (
            <>
              <Badge tone="neutral">baseline: {baselineDocument.fileName}</Badge>
              <button type="button" className="button button-quiet button-sm" onClick={() => inputRef.current?.click()}>
                Replace baseline
              </button>
              <button type="button" className="icon-button" onClick={onResetBaseline} aria-label="Clear baseline">
                <Icon name="x" size={16} />
              </button>
            </>
          ) : null}
        </div>
      </div>

      {!comparison ? (
        <Card>
          {baselineState.status === 'loading' ? (
            <div className="compare-load">
              <h2>Reading baseline capture</h2>
              <p>{baselineState.fileName} · {formatBytes(baselineState.fileSize)}</p>
              <ProgressBar percent={baselineState.progress.percent} label={baselineState.progress.message} />
            </div>
          ) : baselineState.status === 'error' ? (
            <div className="compare-load">
              <EmptyPanel title="Baseline could not be loaded" description={baselineState.message} icon="alert">
                <button type="button" className="button button-primary button-sm" onClick={() => inputRef.current?.click()}>
                  Choose another baseline
                </button>
              </EmptyPanel>
            </div>
          ) : (
            <EmptyPanel
              title="Add a baseline capture"
              description="Load a known-good or earlier HAR. HAR Workbench matches requests by method and URL, then shows per-request deltas and new/resolved findings."
              icon="layers"
            >
              <button type="button" className="button button-primary" onClick={() => inputRef.current?.click()}>
                <Icon name="upload" size={16} /> Load baseline HAR
              </button>
            </EmptyPanel>
          )}
        </Card>
      ) : (
        <>
          <div className="compare-caption">
            <span><Icon name="layers" size={15} /> <strong>Current:</strong> {comparison.current.fileName}</span>
            <span><Icon name="file" size={15} /> <strong>Baseline:</strong> {comparison.baseline.fileName}</span>
            <span className="muted">Current imported {formatDate(comparison.current.importedAt)}</span>
          </div>

          <div className="metric-grid metric-grid-4">
            {comparison.metrics.map((metric) => (
              <div className={`metric compare-metric compare-${metric.better}`} key={metric.key}>
                <div className="metric-top"><span>{metric.label}</span><Icon name={metric.better === 'better' ? 'activity' : metric.better === 'worse' ? 'alert' : 'chart'} size={16} /></div>
                <strong>{formatMetricValue(metric)}</strong>
                <small>
                  from {metric.unit === 'bytes' ? formatBytes(metric.baseline) : metric.unit === 'ms' ? formatDuration(metric.baseline) : metric.unit === 'percent' ? formatPercent(metric.baseline) : formatNumber(metric.baseline)}
                  {' · '}<span className={metric.better === 'better' ? 'delta-good' : metric.better === 'worse' ? 'delta-bad' : ''}>{formatMetricDelta(metric)}</span>
                </small>
              </div>
            ))}
          </div>

          <div className="compare-counts">
            <div><strong>{formatNumber(comparison.matchedCount)}</strong><span>matched</span></div>
            <div><strong>{formatNumber(comparison.changedCount)}</strong><span>changed</span></div>
            <div><strong>{formatNumber(comparison.addedCount)}</strong><span>added current</span></div>
            <div><strong>{formatNumber(comparison.removedCount)}</strong><span>missing current</span></div>
          </div>

          <div className="compare-grid">
            <Card>
              <SectionHeading title="Slowest regressions" subtitle="Largest duration increases, matched by method + URL." icon="clock" />
              {comparison.topDurationRegressions.length === 0 ? <p className="muted">No duration regressions above threshold.</p> : <DiffTable diffs={comparison.topDurationRegressions.slice(0, 10)} metric="duration" onOpenEntry={onOpenEntry} />}
            </Card>
            <Card>
              <SectionHeading title="Largest size regressions" subtitle="Wire-transfer increases, including headers where available." icon="database" />
              {comparison.topSizeRegressions.length === 0 ? <p className="muted">No transfer-size regressions above threshold.</p> : <DiffTable diffs={comparison.topSizeRegressions.slice(0, 10)} metric="size" onOpenEntry={onOpenEntry} />}
            </Card>
          </div>

          <Card>
            <SectionHeading title="Status changes" subtitle="Matched requests whose HTTP status or network failure state changed." icon="alert" />
            {comparison.statusChanges.length === 0 ? <p className="muted">No status changes.</p> : <DiffTable diffs={comparison.statusChanges} metric="status" onOpenEntry={onOpenEntry} />}
          </Card>

          <Card>
            <SectionHeading
              title="Evidence changes"
              subtitle="Console and OneGate signatures added or resolved between the baseline and current capture. Matching is normalized by message/request shape, not exact timestamps."
              icon="file"
              actions={<Badge tone={evidenceDiff.consoleAdded.length + evidenceDiff.onegateAdded.length > 0 ? 'warn' : 'neutral'}>{formatNumber(evidenceDiff.current.console)} console · {formatNumber(evidenceDiff.current.onegate)} gateway</Badge>}
            />
            {!currentEvidence ? (
              <p className="muted">No console or OneGate evidence is loaded for the current capture.</p>
            ) : !baselineEvidence ? (
              <p className="muted">
                Baseline evidence is not available
                {baselineEvidenceStatus === 'locked' ? ' because its workspace is locked' : ''}. Import console/OneGate logs while that capture is loaded, save them in its workspace, then compare again.
              </p>
            ) : (
              <div className="compare-grid evidence-compare-grid">
                <div>
                  <h3 className="detail-subtitle">New in current <Badge tone="warn">{evidenceDiff.consoleAdded.length + evidenceDiff.onegateAdded.length}</Badge></h3>
                  {evidenceDiff.consoleAdded.length + evidenceDiff.onegateAdded.length === 0 ? <p className="muted">No new console/gateway signatures.</p> : (
                    <ul className="compare-findings">
                      {evidenceDiff.consoleAdded.slice(0, 8).map((item) => <li key={`console-${item.key}`}><Badge tone="neutral">console</Badge><span>{item.label}</span><Badge tone="warn">{item.count}</Badge></li>)}
                      {evidenceDiff.onegateAdded.slice(0, 8).map((item) => <li key={`onegate-${item.key}`}><Badge tone="accent">OneGate</Badge><span>{item.label}</span><Badge tone="warn">{item.count}</Badge></li>)}
                    </ul>
                  )}
                </div>
                <div>
                  <h3 className="detail-subtitle">Resolved from baseline <Badge tone="good">{evidenceDiff.consoleResolved.length + evidenceDiff.onegateResolved.length}</Badge></h3>
                  {evidenceDiff.consoleResolved.length + evidenceDiff.onegateResolved.length === 0 ? <p className="muted">No resolved console/gateway signatures.</p> : (
                    <ul className="compare-findings">
                      {evidenceDiff.consoleResolved.slice(0, 8).map((item) => <li key={`console-${item.key}`}><Badge tone="neutral">console</Badge><span>{item.label}</span><Badge tone="good">{item.count}</Badge></li>)}
                      {evidenceDiff.onegateResolved.slice(0, 8).map((item) => <li key={`onegate-${item.key}`}><Badge tone="accent">OneGate</Badge><span>{item.label}</span><Badge tone="good">{item.count}</Badge></li>)}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </Card>

          <div className="compare-grid">
            <Card>
              <SectionHeading title="New in current capture" subtitle="Method + URL present now but absent from baseline." icon="arrowRight" />
              <EntryTable entries={comparison.added} mode="added" onOpenEntry={onOpenEntry} />
              {comparison.addedCount > comparison.added.length ? <p className="muted small">Showing first {comparison.added.length} of {comparison.addedCount}.</p> : null}
            </Card>
            <Card>
              <SectionHeading title="Missing from current capture" subtitle="Present in baseline, absent now. Could be removed, renamed or skipped." icon="x" />
              <EntryTable entries={comparison.removed} mode="removed" onOpenEntry={onOpenEntry} />
              {comparison.removedCount > comparison.removed.length ? <p className="muted small">Showing first {comparison.removed.length} of {comparison.removedCount}.</p> : null}
            </Card>
          </div>

          <Card>
            <SectionHeading
              title="Structural body changes"
              subtitle="JSON-aware request/response diffs for the first 80 changed matches. Field paths only; values are never shown in this diff."
              icon="code"
              actions={<Badge tone={bodyDiffs.length > 0 ? 'warn' : 'good'}>{bodyDiffs.length} body changes</Badge>}
            />
            {bodyDiffs.length === 0 ? (
              <p className="muted">No structural JSON body changes among the changed requests.</p>
            ) : (
              <div className="table-scroll table-tall">
                <table className="data-table compact-table body-diff-table">
                  <thead><tr><th>Request</th><th>Body</th></tr></thead>
                  <tbody>
                    {bodyDiffs.slice(0, 30).map((diff) => (
                      <tr key={diff.entryId}>
                        <td>
                          <button type="button" className="table-link" onClick={() => onOpenEntry(diff.entryId)}>
                            <span className="table-host">{diff.method} {safeParseUrl(diff.url)?.host ?? 'unknown host'}</span>
                            <span className="table-path">{safeParseUrl(diff.url)?.pathname ?? diff.url}</span>
                          </button>
                        </td>
                        <td>
                          <BodyDiffDetails label="request" diff={diff.request} />
                          <BodyDiffDetails label="response" diff={diff.response} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <Card>
            <SectionHeading
              title="Regression history"
              subtitle="Pin aggregate snapshots across multiple captures. This is the multi-capture baseline; the active baseline above powers request-level diffs."
              icon="chart"
              actions={
                baselineDocument && baselineAnalysis ? (
                  <button
                    type="button"
                    className="button button-quiet button-sm"
                    onClick={() => void snapshots.add(baselineDocument, baselineAnalysis, `${baselineDocument.fileName} (baseline)`)}
                  >
                    Pin baseline
                  </button>
                ) : null
              }
            />
            <SnapshotHistory
              snapshots={snapshots.snapshots}
              loading={snapshots.loading}
              error={snapshots.error}
              onAdd={() => void snapshots.add(currentDocument, currentAnalysis, currentDocument.fileName)}
              addLabel="Pin current capture"
              addDisabled={snapshots.loading}
              onRemove={(id) => void snapshots.remove(id)}
              onClear={() => {
                if (window.confirm('Clear all local regression snapshots? This cannot be undone.')) {
                  void snapshots.clear()
                }
              }}
            />
          </Card>

          <div className="compare-grid">
            <Card>
              <SectionHeading title="New findings" subtitle="Rules that appeared or got worse in the current capture." icon="diagnostics" />
              {comparison.findingsAdded.length === 0 ? <p className="muted">No new findings.</p> : (
                <ul className="compare-findings">
                  {comparison.findingsAdded.map((finding) => (
                    <li key={finding.ruleId}>
                      <SeverityBadge severity={finding.severity} />
                      <span>{finding.title}</span>
                      <Badge tone="warn">{finding.currentCount}</Badge>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card>
              <SectionHeading title="Resolved findings" subtitle="Rules present in baseline but gone from the current capture." icon="check" />
              {comparison.findingsResolved.length === 0 ? <p className="muted">No resolved findings.</p> : (
                <ul className="compare-findings">
                  {comparison.findingsResolved.map((finding) => (
                    <li key={finding.ruleId}>
                      <SeverityBadge severity={finding.severity} />
                      <span>{finding.title}</span>
                      <Badge tone="good">resolved</Badge>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>

          <p className="small-print">
            <Icon name="info" size={14} />
            Matching is exact on HTTP method + URL and pairs duplicates by occurrence. Query values are not normalized. Thresholds for regression: status change, or &gt;20% / 100 ms duration, or &gt;25% / 20 KB transfer.
          </p>
        </>
      )}
    </div>
  )
}

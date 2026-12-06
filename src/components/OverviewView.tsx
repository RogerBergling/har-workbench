import type { Analysis } from '../lib/analysis/types'
import type { HarDocument, NormalizedEntry } from '../lib/har/types'
import type { TabId } from '../uiTypes'
import {
  formatBytes,
  formatDate,
  formatDuration,
  formatNumber,
  formatPercent,
  formatTime,
} from '../lib/format'
import { Badge, BarList, Card, ChartLegend, DonutChart, Metric, ScoreBreakdown, ScoreRing, SectionHeading, SeverityBadge, StatusBadge, TimelineChart } from './ui'
import { CHART_COLORS } from './chartColors'
import { Icon } from './Icons'

function pathLabel(entry: NormalizedEntry): string {
  const query = entry.query.length > 0 ? `?${entry.query.map((item) => item.name).join('&')}` : ''
  return `${entry.path || '/'}${query}`
}

function RequestMiniTable({
  entries,
  onOpenEntry,
}: {
  entries: NormalizedEntry[]
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  return (
    <div className="table-scroll">
      <table className="data-table compact-table">
        <thead>
          <tr>
            <th>Status</th>
            <th>Path</th>
            <th className="numeric">Time</th>
            <th className="numeric">Size</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((entry) => (
            <tr key={entry.id}>
              <td><StatusBadge status={entry.status} /></td>
              <td>
                <button type="button" className="table-link" onClick={() => onOpenEntry(entry.id)}>
                  <span className="table-host">{entry.host}</span>
                  <span className="table-path">{pathLabel(entry)}</span>
                </button>
              </td>
              <td className="numeric mono">{formatDuration(entry.durationMs)}</td>
              <td className="numeric mono">{formatBytes(entry.sizes.transferBytes)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function OverviewView({
  document,
  analysis,
  onOpenEntry,
  onNavigate,
}: {
  document: HarDocument
  analysis: Analysis
  onOpenEntry: (id: number) => void
  onNavigate: (tab: TabId) => void
}): React.ReactElement {
  const critical = analysis.findings.filter((finding) => finding.severity === 'critical')
  const warnings = analysis.findings.filter((finding) => finding.severity === 'warning')
  const info = analysis.findings.filter((finding) => finding.severity === 'info')
  const priorities = analysis.findings
    .filter((finding) => finding.severity !== 'info')
    .slice(0, 4)
  const resourceItems = analysis.distributions.resourceTypes.slice(0, 6).map((item, index) => ({
    label: item.label,
    value: item.count,
    color: CHART_COLORS[index % CHART_COLORS.length],
  }))
  if (analysis.distributions.resourceTypes.length > 6) {
    const rest = analysis.distributions.resourceTypes.slice(6)
    resourceItems.push({
      label: 'other',
      value: rest.reduce((sum, item) => sum + item.count, 0),
      color: CHART_COLORS[6],
    })
  }
  const statusItems = analysis.distributions.statuses.slice(0, 8).map((item) => ({
    ...item,
    label: item.label === 'failed' ? 'failed' : `HTTP ${item.label}`,
  }))
  const errorTone = analysis.summary.errorRate > 0.1 ? 'bad' : analysis.summary.errorRate > 0.02 ? 'warn' : 'good'
  const thirdPartyTone = analysis.summary.thirdPartyRatio > 0.5 ? 'warn' : 'default'

  return (
    <div className="view-stack">
      <div className="capture-title">
        <div>
          <span className="eyebrow-small">analysis workspace</span>
          <h1>{document.fileName}</h1>
          <p>
            {formatNumber(document.entries.length)} requests · {formatBytes(document.fileSize)} file
            {' · '}imported {formatDate(document.importedAt)}
            {document.browser ? ` · ${document.browser}` : ''}
          </p>
        </div>
        <div className="capture-meta">
          <Badge tone="neutral"><Icon name="globe" size={13} /> {document.primaryOrigin ?? 'no primary origin'}</Badge>
          <Badge tone="neutral"><Icon name="layers" size={13} /> HAR {document.logVersion}</Badge>
          <Badge tone="accent"><Icon name="lock" size={13} /> local only</Badge>
        </div>
      </div>

      {analysis.warnings.length > 0 ? (
        <div className="notice notice-warn">
          <Icon name="alert" size={18} />
          <div>
            <strong>Capture quality notes</strong>
            <ul>
              {analysis.warnings.map((warning) => <li key={warning}>{warning}</li>)}
            </ul>
          </div>
        </div>
      ) : null}

      <div className="overview-grid">
        <Card className="health-card">
          <div className="health-ring-wrap">
            <ScoreRing score={analysis.scores.overall} size={156} />
            <div>
              <h2>Investigation health</h2>
              <p>A weighted signal from reliability, performance, security, caching and privacy findings.</p>
              <div className="severity-counts">
                <span className="severity-count critical"><strong>{critical.length}</strong> critical</span>
                <span className="severity-count warning"><strong>{warnings.length}</strong> warnings</span>
                <span className="severity-count info"><strong>{info.length}</strong> notes</span>
              </div>
              <button type="button" className="text-button" onClick={() => onNavigate('diagnostics')}>
                Review all findings <Icon name="arrowRight" size={14} />
              </button>
            </div>
          </div>
          <ScoreBreakdown scores={analysis.scores} />
        </Card>

        <Card className="priorities-card">
          <SectionHeading
            title="Priority triage"
            subtitle="The symptoms most likely to explain a broken or slow capture."
            icon="diagnostics"
            actions={
              priorities.length > 0 ? (
                <button type="button" className="button button-quiet button-sm" onClick={() => onNavigate('diagnostics')}>
                  All diagnostics
                </button>
              ) : null
            }
          />
          {priorities.length === 0 ? (
            <div className="all-clear">
              <span className="all-clear-icon"><Icon name="check" size={20} /></span>
              <div>
                <strong>No critical or warning findings</strong>
                <p>The capture looks healthy against the built-in checks. Review the passed checks for coverage.</p>
              </div>
            </div>
          ) : (
            <ul className="priority-list">
              {priorities.map((finding) => (
                <li key={finding.id}>
                  <div className="priority-line">
                    <SeverityBadge severity={finding.severity} />
                    <span>{finding.title}</span>
                  </div>
                  <p>{finding.summary}</p>
                  <button type="button" className="text-button" onClick={() => onNavigate('diagnostics')}>
                    Investigate <Icon name="arrowRight" size={13} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="metric-grid metric-grid-4">
        <Metric
          label="Requests"
          value={formatNumber(analysis.summary.requestCount)}
          sub={`${formatNumber(analysis.summary.uniqueUrls)} unique · ${formatNumber(analysis.summary.uniqueHosts)} hosts`}
          icon="list"
        />
        <Metric
          label="Transferred"
          value={formatBytes(analysis.summary.transferredBytes)}
          sub={`${formatBytes(analysis.summary.contentBytes)} decoded · ${formatBytes(analysis.summary.compressionSavedBytes)} compressed away`}
          icon="database"
        />
        <Metric
          label="Capture window"
          value={formatDuration(analysis.summary.spanMs)}
          sub={`${analysis.summary.requestsPerSecond.toFixed(1)} req/s · p95 ${formatDuration(analysis.summary.p95DurationMs)}`}
          icon="clock"
        />
        <Metric
          label="Error rate"
          value={formatPercent(analysis.summary.errorRate)}
          sub={`${formatNumber(analysis.summary.failedCount)} failed · ${analysis.summary.serverErrorCount} server · ${analysis.summary.networkErrorCount} network`}
          icon="alert"
          tone={errorTone}
        />
        <Metric
          label="TTFB p95"
          value={formatDuration(analysis.summary.p95TtfbMs)}
          sub={`average ${formatDuration(analysis.summary.averageTtfbMs)}`}
          icon="activity"
        />
        <Metric
          label="Cache reuse"
          value={formatPercent(analysis.summary.cacheHitRate)}
          sub={`${analysis.summary.cacheHits} hits · ${analysis.summary.cacheRevalidated} revalidated`}
          icon="database"
          tone={analysis.summary.cacheHitRate > 0.2 ? 'good' : 'default'}
        />
        <Metric
          label="Third party"
          value={formatPercent(analysis.summary.thirdPartyRatio)}
          sub={`${analysis.summary.thirdPartyRequests} requests · ${analysis.summary.uniqueDomains} registrable domains`}
          icon="globe"
          tone={thirdPartyTone}
        />
        <Metric
          label="WebSockets"
          value={formatNumber(analysis.summary.websocketRequests)}
          sub={`${formatNumber(analysis.summary.documentRequests)} document requests · ${formatNumber(analysis.summary.pages)} pages`}
          icon="zap"
        />
      </div>

      <div className="overview-chart-grid">
        <Card>
          <SectionHeading title="Traffic mix" subtitle="Requests by inferred resource type." icon="chart" />
          <div className="donut-row">
            <DonutChart items={resourceItems} centerLabel="requests" />
            <ChartLegend items={resourceItems} />
          </div>
        </Card>
        <Card>
          <SectionHeading title="Status distribution" subtitle="HTTP response classes and individual codes." icon="layers" />
          <div className="status-summary">
            <div className="status-classes">
              {analysis.distributions.statusClasses.map((item) => (
                <div className={`status-class status-class-${item.label}`} key={item.label}>
                  <strong>{formatNumber(item.count)}</strong>
                  <span>{item.label}</span>
                </div>
              ))}
            </div>
            <BarList items={statusItems} maxItems={8} />
          </div>
        </Card>
      </div>

      <Card>
        <SectionHeading
          title="Requests over time"
          subtitle="When traffic happened. Red marks show failed requests. Hover the chart for context."
          icon="activity"
        />
        <TimelineChart buckets={analysis.timeSeries} />
      </Card>

      <div className="overview-chart-grid">
        <Card>
          <SectionHeading title="Slowest requests" subtitle="End-to-end browser timing." icon="clock" />
          {analysis.summary.slowest.length > 0 ? (
            <RequestMiniTable entries={analysis.summary.slowest.slice(0, 6)} onOpenEntry={onOpenEntry} />
          ) : <p className="muted">No requests.</p>}
        </Card>
        <Card>
          <SectionHeading title="Largest responses" subtitle="Wire transfer size, including headers where available." icon="database" />
          {analysis.summary.largest.length > 0 ? (
            <RequestMiniTable entries={analysis.summary.largest.slice(0, 6)} onOpenEntry={onOpenEntry} />
          ) : <p className="muted">No bodies.</p>}
        </Card>
      </div>

      {analysis.pages.length > 0 ? (
        <Card>
          <SectionHeading title="Pages in this capture" subtitle="HAR page records and their observed request windows." icon="layers" />
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Page</th>
                  <th className="numeric">Requests</th>
                  <th className="numeric">Transfer</th>
                  <th className="numeric">Window</th>
                  <th className="numeric">Load</th>
                  <th className="numeric">Errors</th>
                </tr>
              </thead>
              <tbody>
                {analysis.pages.map((page) => (
                  <tr key={page.id}>
                    <td>
                      <strong>{page.title}</strong>
                      <small className="table-sub">{page.id}</small>
                    </td>
                    <td className="numeric mono">{formatNumber(page.requests)}</td>
                    <td className="numeric mono">{formatBytes(page.transferBytes)}</td>
                    <td className="numeric mono">{formatDuration(page.spanMs)}</td>
                    <td className="numeric mono">{page.onLoadMs !== null ? formatDuration(page.onLoadMs) : 'n/a'}</td>
                    <td className="numeric mono">{formatNumber(page.errors)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      <div className="small-print">
        <Icon name="info" size={14} />
        <span>
          Analysis generated locally at {formatDate(analysis.generatedAt)}. Times are browser-observed;
          server timing can differ. Tier thresholds are shown in Diagnostics.
        </span>
        <span className="mono">span starts {formatTime(analysis.summary.startMs)}</span>
      </div>
    </div>
  )
}

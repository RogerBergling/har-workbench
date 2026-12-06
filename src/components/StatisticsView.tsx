import { useState } from 'react'
import type { Analysis } from '../lib/analysis/types'
import {
  formatBytes,
  formatDate,
  formatDuration,
  formatNumber,
  formatPercent,
} from '../lib/format'
import {
  Badge,
  BarList,
  Card,
  ChartLegend,
  DonutChart,
  HistogramChart,
  Metric,
  SectionHeading,
} from './ui'
import { CHART_COLORS } from './chartColors'
import { Icon } from './Icons'

export function StatisticsView({
  analysis,
  onExport,
}: {
  analysis: Analysis
  onExport: () => void
}): React.ReactElement {
  const [domainScope, setDomainScope] = useState<'all' | 'first' | 'third'>('all')
  const summary = analysis.summary
  const timing = analysis.timing
  const cache = analysis.cache
  const compression = analysis.compression
  const domains = analysis.domains.filter((domain) =>
    domainScope === 'all' ? true : domainScope === 'third' ? domain.thirdParty : !domain.thirdParty,
  )
  const visibleDomains = domains.slice(0, 500)
  const statusDonut = analysis.distributions.statusClasses.map((item, index) => ({
    label: item.label,
    value: item.count,
    color: ['#34d399', '#38bdf8', '#fbbf24', '#fb923c', '#f87171', '#94a3b8'][index] ?? CHART_COLORS[index % CHART_COLORS.length],
  }))
  const typeItems = analysis.distributions.resourceTypes.map((item) => ({
    label: item.label,
    value: item.count,
    color: CHART_COLORS[analysis.distributions.resourceTypes.indexOf(item) % CHART_COLORS.length],
  }))
  const phases = [
    ['Blocked', timing.phases.blocked],
    ['DNS', timing.phases.dns],
    ['Connect', timing.phases.connect],
    ['TLS (inside connect)', timing.phases.ssl],
    ['Send', timing.phases.send],
    ['Wait / TTFB', timing.phases.wait],
    ['Receive', timing.phases.receive],
  ] as const
  const maxPhase = phases.reduce((max, [, phase]) => Math.max(max, phase.p95), 1)
  const protocolCounts = analysis.distributions.protocols
  const totalProtocols = protocolCounts.reduce((sum, item) => sum + item.count, 0)

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">distribution lab</span>
          <h1>Statistics</h1>
          <p>Every number available from the normalized capture, with its definition nearby.</p>
        </div>
        <div className="view-title-meta">
          <Badge tone="neutral">generated {formatDate(analysis.generatedAt)}</Badge>
          <button type="button" className="button button-secondary button-sm" onClick={onExport}>
            <Icon name="download" size={15} /> Export statistics
          </button>
        </div>
      </div>

      <Card>
        <SectionHeading title="Volume and capture scale" subtitle="Wire bytes versus decoded bytes matter; compare accordingly." icon="database" />
        <div className="metric-grid metric-grid-6">
          <Metric label="Requests" value={formatNumber(summary.requestCount)} sub={`${formatNumber(summary.uniqueUrls)} unique method+URL`} icon="list" />
          <Metric label="Transferred" value={formatBytes(summary.transferredBytes)} sub="response wire size estimate" icon="download" />
          <Metric label="Decoded content" value={formatBytes(summary.contentBytes)} sub="uncompressed body size" icon="file" />
          <Metric label="Request overhead" value={formatBytes(summary.requestBytes)} sub="captured request headers + bodies" icon="upload" />
          <Metric label="Compression saved" value={formatBytes(summary.compressionSavedBytes)} sub={`${formatNumber(compression.encodedResponses)} encoded responses`} icon="zap" />
          <Metric label="Capture window" value={formatDuration(summary.spanMs)} sub={`${summary.requestsPerSecond.toFixed(2)} req/s`} icon="clock" />
          <Metric label="Average duration" value={formatDuration(summary.averageDurationMs)} sub="all requests" icon="activity" />
          <Metric label="Median duration" value={formatDuration(summary.medianDurationMs)} sub="p50" icon="activity" />
          <Metric label="p90 duration" value={formatDuration(summary.p90DurationMs)} sub="tail latency" icon="activity" />
          <Metric label="p95 duration" value={formatDuration(summary.p95DurationMs)} sub="tail latency" icon="activity" />
          <Metric label="p99 duration" value={formatDuration(summary.p99DurationMs)} sub="worst tail" icon="activity" />
          <Metric label="Maximum duration" value={formatDuration(summary.maxDurationMs)} sub="slowest request" icon="clock" />
          <Metric label="Average TTFB" value={formatDuration(summary.averageTtfbMs)} sub="HAR wait phase" icon="clock" />
          <Metric label="p95 TTFB" value={formatDuration(summary.p95TtfbMs)} sub="server + round trip" icon="clock" />
          <Metric label="Success (2xx)" value={formatNumber(summary.successCount)} sub={`${formatPercent(summary.successCount / Math.max(1, summary.requestCount))} of requests`} icon="check" tone="good" />
          <Metric label="Failures" value={formatNumber(summary.failedCount)} sub={`${formatPercent(summary.errorRate)} error rate`} icon="alert" tone={summary.failedCount > 0 ? 'bad' : 'good'} />
          <Metric label="Redirects" value={formatNumber(summary.redirectCount)} sub="3xx responses" icon="globe" />
          <Metric label="Cache hits" value={formatNumber(summary.cacheHits)} sub={`${formatNumber(summary.cacheRevalidated)} revalidated with 304`} icon="database" />
        </div>
      </Card>

      <div className="stats-two-col">
        <Card>
          <SectionHeading title="Timing phases" subtitle="HAR phases are browser-observed. Connect includes TLS; this table also shows the TLS subset." icon="activity" />
          <div className="phase-stats">
            {phases.map(([label, phase]) => (
              <div className="phase-stat-row" key={label}>
                <span className="phase-stat-label">{label}</span>
                <span className="phase-stat-track">
                  <span className="phase-stat-fill" style={{ width: `${Math.max(2, (phase.p95 / maxPhase) * 100)}%` }} />
                </span>
                <span className="phase-stat-values">
                  <strong>{formatDuration(phase.average)}</strong>
                  <small>avg · p95 {formatDuration(phase.p95)} · n={phase.known}</small>
                </span>
              </div>
            ))}
          </div>
          <div className="inset-card">
            <h4><Icon name="info" size={14} /> Reading the phases</h4>
            <p className="muted small">
              <strong>wait</strong> is time to first byte. Large <strong>receive</strong> time usually means a big or slow download.
              Large <strong>dns/connect</strong> suggests routing, cold connections or TLS setup. <strong>blocked</strong> is browser scheduling, not server time.
            </p>
          </div>
        </Card>

        <Card>
          <SectionHeading title="Latency distribution" subtitle="Requests grouped by end-to-end duration." icon="chart" />
          <HistogramChart items={timing.durationHistogram} />
          <SectionHeading title="TTFB distribution" subtitle="Wait phase buckets. This is where server latency usually hides." icon="clock" />
          <HistogramChart items={timing.ttfbHistogram} label="responses" />
        </Card>
      </div>

      <Card>
        <SectionHeading title="Transfer-size distribution" subtitle="Wire bytes per response. Large bodies are not automatically bad, but they need intent." icon="database" />
        <HistogramChart items={analysis.sizeHistogram} />
      </Card>

      <div className="stats-three-col">
        <Card>
          <SectionHeading title="Status classes" subtitle="Donut by response class." icon="layers" />
          <div className="donut-row donut-row-stacked">
            <DonutChart items={statusDonut} centerLabel="responses" />
            <ChartLegend items={statusDonut} />
          </div>
          <div className="inset-card">
            <h4>Exact codes</h4>
            <BarList items={analysis.distributions.statuses} maxItems={12} />
          </div>
        </Card>
        <Card>
          <SectionHeading title="Resource types" subtitle="Inferred from _resourceType, MIME and path." icon="file" />
          <div className="donut-row donut-row-stacked">
            <DonutChart items={typeItems} centerLabel="requests" />
            <ChartLegend items={typeItems} />
          </div>
        </Card>
        <Card>
          <SectionHeading title="Methods" subtitle="Request mix by HTTP method." icon="terminal" />
          <BarList items={analysis.distributions.methods} />
          <SectionHeading title="Protocols" subtitle="HTTP version mix; HTTP/1.1 has connection-level head-of-line blocking." icon="globe" />
          <BarList items={protocolCounts} />
          <p className="muted small">
            {protocolCounts.map((item) => `${item.label}: ${formatPercent(item.count / Math.max(1, totalProtocols))}`).join(' · ')}
          </p>
        </Card>
      </div>

      <div className="stats-two-col">
        <Card>
          <SectionHeading title="Cache and revalidation" subtitle="HAR cache markers plus response Cache-Control directives." icon="database" />
          <div className="metric-grid metric-grid-3">
            <Metric label="Hits" value={formatNumber(cache.hits)} sub={`${formatPercent(cache.hitRate)} hit + 304 rate`} icon="database" tone={cache.hitRate > 0.2 ? 'good' : 'default'} />
            <Metric label="Revalidated" value={formatNumber(cache.revalidated)} sub="304 Not Modified" icon="refresh" />
            <Metric label="Misses" value={formatNumber(cache.misses)} sub={`${formatNumber(cache.cacheControlResponses)} have Cache-Control`} icon="alert" />
            <Metric label="No-store" value={formatNumber(cache.noStore)} sub="responses explicitly not cached" icon="lock" />
            <Metric label="No-cache" value={formatNumber(cache.noCache)} sub="must revalidate" icon="refresh" />
            <Metric label="Immutable" value={formatNumber(cache.immutable)} sub="safe long-lived assets" icon="check" tone="good" />
            <Metric label="Static without cache headers" value={formatNumber(cache.staticWithoutCacheControl)} sub={`of ${cache.staticAssets} static assets`} icon="alert" tone={cache.staticWithoutCacheControl > 0 ? 'warn' : 'good'} />
            <Metric label="Cacheable + Set-Cookie" value={formatNumber(cache.sensitiveCacheable)} sub="shared-cache risk" icon="cookie" tone={cache.sensitiveCacheable > 0 ? 'bad' : 'good'} />
            <Metric label="Estimated cache savings" value={formatBytes(cache.estimatedSavedBytes)} sub="decoded bytes on cache hits" icon="zap" />
          </div>
        </Card>
        <Card>
          <SectionHeading title="Compression" subtitle="Content-Encoding and HAR compression fields; savings are estimates." icon="zap" />
          <div className="metric-grid metric-grid-3">
            <Metric label="Encoded responses" value={formatNumber(compression.encodedResponses)} sub={`of ${formatNumber(compression.compressibleResponses)} text responses`} icon="zap" />
            <Metric label="Uncompressed text" value={formatNumber(compression.uncompressedResponses)} sub={formatBytes(compression.uncompressedBytes)} icon="alert" tone={compression.uncompressedResponses > 0 ? 'warn' : 'good'} />
            <Metric label="Compressed bytes" value={formatBytes(compression.compressedBytes)} sub="on the wire" icon="download" />
            <Metric label="Savings opportunity" value={formatBytes(compression.estimatedSavedBytes)} sub="actual + estimated Brotli/gzip upside" icon="sparkles" />
          </div>
          <div className="inset-card">
            <h4>Encodings observed</h4>
            <BarList items={compression.byEncoding} valueKey="bytes" valueFormatter={formatBytes} />
          </div>
        </Card>
      </div>

      <Card>
        <SectionHeading
          title="Domains"
          subtitle="Registrable-domain grouping is approximate; see limitations below."
          icon="globe"
          actions={
            <div className="filter-row filter-row-inline">
              {(['all', 'first', 'third'] as const).map((scope) => (
                <button type="button" key={scope} className={`filter-chip ${domainScope === scope ? 'active' : ''}`} onClick={() => setDomainScope(scope)} aria-pressed={domainScope === scope}>
                  {scope === 'all' ? 'All' : scope === 'first' ? 'First party' : 'Third party'}
                </button>
              ))}
            </div>
          }
        />
        <div className="table-scroll table-tall">
          <table className="data-table">
            <thead>
              <tr>
                <th>Host</th>
                <th>Group</th>
                <th className="numeric">Requests</th>
                <th className="numeric">Transfer</th>
                <th className="numeric">Decoded</th>
                <th className="numeric">Avg</th>
                <th className="numeric">p95</th>
                <th className="numeric">Errors</th>
              </tr>
            </thead>
            <tbody>
              {visibleDomains.map((domain) => (
                <tr key={domain.host}>
                  <td><strong>{domain.host}</strong></td>
                  <td>
                    <span className="table-sub">{domain.domain}</span>
                    {domain.thirdParty ? <span className="tag tag-third">3rd</span> : <span className="tag">1st</span>}
                  </td>
                  <td className="numeric mono">{formatNumber(domain.requests)}</td>
                  <td className="numeric mono">{formatBytes(domain.transferBytes)}</td>
                  <td className="numeric mono">{formatBytes(domain.contentBytes)}</td>
                  <td className="numeric mono">{formatDuration(domain.averageDurationMs)}</td>
                  <td className="numeric mono">{formatDuration(domain.p95DurationMs)}</td>
                  <td className="numeric mono">{formatNumber(domain.errors)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {domains.length > visibleDomains.length ? (
          <p className="muted small">Showing the first {visibleDomains.length} of {domains.length} hosts. Filter by scope to narrow the view.</p>
        ) : null}
      </Card>

      <div className="stats-two-col">
        <Card>
          <SectionHeading title="MIME types" subtitle="Top media types by request count." icon="file" />
          <BarList items={analysis.distributions.mimeTypes} maxItems={12} />
          <SectionHeading title="Initiators" subtitle="Chrome-style initiator categories when present." icon="zap" />
          <BarList items={analysis.distributions.initiators} />
        </Card>
        <Card>
          <SectionHeading title="Pages" subtitle="HAR page records and their load timings." icon="layers" />
          {analysis.pages.length === 0 ? (
            <p className="muted">No page records in this HAR.</p>
          ) : (
            <div className="table-scroll">
              <table className="data-table compact-table">
                <thead>
                  <tr>
                    <th>Page</th>
                    <th className="numeric">Req</th>
                    <th className="numeric">Transfer</th>
                    <th className="numeric">Window</th>
                    <th className="numeric">OnLoad</th>
                  </tr>
                </thead>
                <tbody>
                  {analysis.pages.slice(0, 100).map((page) => (
                    <tr key={page.id}>
                      <td><strong>{page.title}</strong><small className="table-sub">{page.id}</small></td>
                      <td className="numeric mono">{page.requests}</td>
                      <td className="numeric mono">{formatBytes(page.transferBytes)}</td>
                      <td className="numeric mono">{formatDuration(page.spanMs)}</td>
                      <td className="numeric mono">{page.onLoadMs !== null ? formatDuration(page.onLoadMs) : 'n/a'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      <Card>
        <SectionHeading title="Document and protocol facts" subtitle="Small but important denominators." icon="info" />
        <div className="metric-grid metric-grid-6">
          <Metric label="HTML documents" value={formatNumber(summary.documentRequests)} sub={`${summary.pages} HAR pages`} icon="file" />
          <Metric label="HTTPS shrink" value={formatPercent(summary.httpsRequests / Math.max(1, summary.requestCount))} sub={`${summary.httpsRequests} encrypted`} icon="lock" tone={summary.httpRequests > 0 ? 'warn' : 'good'} />
          <Metric label="HTTP plaintext" value={formatNumber(summary.httpRequests)} sub="transport exposure" icon="alert" tone={summary.httpRequests > 0 ? 'bad' : 'good'} />
          <Metric label="WebSocket" value={formatNumber(summary.websocketRequests)} sub="101 / WS frames" icon="zap" />
          <Metric label="Unique hosts" value={formatNumber(summary.uniqueHosts)} sub={`${summary.uniqueDomains} registrable domains`} icon="globe" />
          <Metric label="Unique URLs" value={formatNumber(summary.uniqueUrls)} sub="method + URL pairs" icon="list" />
          <Metric label="Third-party requests" value={formatNumber(summary.thirdPartyRequests)} sub={`${formatBytes(summary.thirdPartyBytes)} transfer`} icon="globe" />
          <Metric label="Third-party share" value={formatPercent(summary.thirdPartyRatio)} sub="heuristic, eTLD+1" icon="eyeOff" />
          <Metric label="Uncompressed text" value={formatBytes(summary.uncompressedTextBytes)} sub="wire bytes by summary" icon="alert" />
          <Metric label="Compressed text" value={formatBytes(summary.compressedTextBytes)} sub="wire bytes by summary" icon="zap" />
          <Metric label="Response header bytes" value={formatBytes(summary.responseHeaderBytes)} sub={`${formatBytes(summary.responseBodyBytes)} response bodies`} icon="sliders" />
          <Metric label="Analysis checks" value={formatNumber(analysis.findings.length + analysis.passedChecks.length)} sub={`${analysis.findings.length} findings`} icon="diagnostics" />
        </div>
      </Card>

      <p className="small-print">
        <Icon name="info" size={14} />
        Transfer size prefers Chrome’s <code>_transferSize</code> and falls back to response body + header sizes. Percentiles use linear interpolation.
        Decompressed size is <code>content.size</code>; compressed-body fields can be missing in third-party HAR producers.
      </p>
    </div>
  )
}

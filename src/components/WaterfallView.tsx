import { useMemo, useState } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument, NormalizedEntry } from '../lib/har/types'
import { formatDuration, formatNumber } from '../lib/format'
import { Badge, Card, EmptyPanel, MethodBadge, StatusBadge } from './ui'
import { Icon } from './Icons'

const MAX_ROWS = 400

function pathLabel(entry: NormalizedEntry): string {
  const query = entry.query.length > 0 ? `?${entry.query.map((item) => item.name).join('&')}` : ''
  return `${entry.path || '/'}${query}`
}

interface PhaseWidths {
  blocked: number
  dns: number
  connect: number
  ssl: number
  send: number
  wait: number
  receive: number
  other: number
}

function phaseWidths(entry: NormalizedEntry): PhaseWidths {
  const connect = Math.max(0, (entry.timings.connect ?? 0) - (entry.timings.ssl ?? 0))
  const phases = {
    blocked: entry.timings.blocked ?? 0,
    dns: entry.timings.dns ?? 0,
    connect,
    ssl: entry.timings.ssl ?? 0,
    send: entry.timings.send ?? 0,
    wait: entry.timings.wait ?? 0,
    receive: entry.timings.receive ?? 0,
  }
  const total = Object.values(phases).reduce((sum, value) => sum + value, 0)
  const denominator = Math.max(entry.durationMs, total, 1)
  const percentage = (value: number): number => (value / denominator) * 100
  return {
    blocked: percentage(phases.blocked),
    dns: percentage(phases.dns),
    connect: percentage(phases.connect),
    ssl: percentage(phases.ssl),
    send: percentage(phases.send),
    wait: percentage(phases.wait),
    receive: percentage(phases.receive),
    other: percentage(Math.max(0, entry.durationMs - total)),
  }
}

export function WaterfallView({
  document,
  analysis,
  onOpenEntry,
}: {
  document: HarDocument
  analysis: Analysis
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  const [query, setQuery] = useState('')
  const [errorsOnly, setErrorsOnly] = useState(false)
  const [thirdPartyOnly, setThirdPartyOnly] = useState(false)
  const [slowOnly, setSlowOnly] = useState(false)
  const [pageFilter, setPageFilter] = useState('all')

  const filtered = useMemo(() => {
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean)
    return document.entries
      .filter((entry) => {
        if (errorsOnly && !entry.failed) return false
        if (thirdPartyOnly && !entry.thirdParty) return false
        if (slowOnly && entry.durationMs < analysis.thresholds.slowRequests) return false
        if (pageFilter !== 'all' && entry.pageRef !== pageFilter) return false
        if (terms.length === 0) return true
        const haystack = `${entry.method} ${entry.url} ${entry.host} ${entry.path} ${entry.status} ${entry.resourceType}`.toLowerCase()
        return terms.every((term) => haystack.includes(term))
      })
      .sort((a, b) => (a.startedAtMs ?? 0) - (b.startedAtMs ?? 0))
  }, [document.entries, errorsOnly, thirdPartyOnly, slowOnly, pageFilter, query, analysis.thresholds.slowRequests])

  const timed = filtered.filter((entry) => entry.startedAtMs !== null)
  const start = timed.reduce((min, entry) => Math.min(min, entry.startedAtMs ?? 0), Number.POSITIVE_INFINITY)
  const end = timed.reduce(
    (max, entry) => Math.max(max, (entry.startedAtMs ?? 0) + entry.durationMs),
    Number.NEGATIVE_INFINITY,
  )
  const span = Number.isFinite(start) && Number.isFinite(end) ? Math.max(1, end - start) : 1
  const visible = filtered.slice(0, MAX_ROWS)
  const ticks = [0, 0.25, 0.5, 0.75, 1]

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">critical path</span>
          <h1>Waterfall</h1>
          <p>Phase-level view of when each request started and where its time went.</p>
        </div>
        <div className="view-title-meta">
          <Badge tone="neutral">{formatNumber(filtered.length)} requests · {formatDuration(span === 1 && timed.length === 0 ? 0 : span)}</Badge>
        </div>
      </div>

      <Card className="toolbar-card">
        <div className="toolbar-row">
          <label className="search-field">
            <Icon name="search" size={16} />
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Filter by URL, host, status or type…"
              aria-label="Filter waterfall"
            />
          </label>
          {document.pages.length > 0 ? (
            <select value={pageFilter} onChange={(event) => setPageFilter(event.target.value)} aria-label="Page">
              <option value="all">All pages</option>
              {document.pages.map((page) => <option value={page.id} key={page.id}>{page.title}</option>)}
            </select>
          ) : null}
          <div className="filter-row filter-row-inline">
            <button type="button" className={`filter-chip ${errorsOnly ? 'active' : ''}`} onClick={() => setErrorsOnly((value) => !value)} aria-pressed={errorsOnly}>
              <Icon name="alert" size={13} /> Failures
            </button>
            <button type="button" className={`filter-chip ${thirdPartyOnly ? 'active' : ''}`} onClick={() => setThirdPartyOnly((value) => !value)} aria-pressed={thirdPartyOnly}>
              <Icon name="globe" size={13} /> Third-party
            </button>
            <button type="button" className={`filter-chip ${slowOnly ? 'active' : ''}`} onClick={() => setSlowOnly((value) => !value)} aria-pressed={slowOnly}>
              <Icon name="clock" size={13} /> Slow
            </button>
          </div>
        </div>
      </Card>

      <Card className="waterfall-card">
        {filtered.length === 0 ? (
          <EmptyPanel
            title="Nothing in this view"
            description="No requests match the current waterfall filters. Clear them to see the full capture again."
            icon="waterfall"
          />
        ) : (
          <>
            <div className="waterfall-legend">
              <span><i className="phase-swatch phase-blocked" /> blocked</span>
              <span><i className="phase-swatch phase-dns" /> DNS</span>
              <span><i className="phase-swatch phase-connect" /> connect</span>
              <span><i className="phase-swatch phase-ssl" /> TLS</span>
              <span><i className="phase-swatch phase-send" /> send</span>
              <span><i className="phase-swatch phase-wait" /> wait / TTFB</span>
              <span><i className="phase-swatch phase-receive" /> receive</span>
              <span><i className="phase-swatch phase-other" /> unaccounted</span>
            </div>
            <div className="waterfall-scroll">
              <div className="waterfall-inner">
                <div className="waterfall-axis">
                  <div className="waterfall-axis-label">request</div>
                  <div className="waterfall-axis-track">
                    {ticks.map((tick) => (
                      <span key={tick} style={{ left: `${tick * 100}%` }}>
                        {tick === 0 ? '0' : `+${formatDuration(span * tick)}`}
                      </span>
                    ))}
                  </div>
                </div>
                {visible.map((entry) => {
                  const left = entry.startedAtMs !== null ? ((entry.startedAtMs - start) / span) * 100 : 0
                  const width = Math.max(0.25, (entry.durationMs / span) * 100)
                  const phases = phaseWidths(entry)
                  return (
                    <button
                      type="button"
                      className="waterfall-row"
                      key={entry.id}
                      onClick={() => onOpenEntry(entry.id)}
                      title={`${entry.method} ${entry.url}\n${formatDuration(entry.durationMs)} total`}
                    >
                      <span className="waterfall-label">
                        <span className="waterfall-label-top">
                          <MethodBadge method={entry.method} />
                          <StatusBadge status={entry.status} />
                          {entry.thirdParty ? <span className="tag tag-third">3rd</span> : null}
                          {entry.cache.hit ? <span className="tag tag-cache">cache</span> : null}
                        </span>
                        <span className="waterfall-host">{entry.host}</span>
                        <span className="waterfall-path">{pathLabel(entry)}</span>
                      </span>
                      <span className="waterfall-track">
                        {ticks.map((tick) => (
                          <span key={tick} className="waterfall-gridline" style={{ left: `${tick * 100}%` }} />
                        ))}
                        <span
                          className="waterfall-bar"
                          style={{ left: `${Math.min(99.75, Math.max(0, left))}%`, width: `${Math.min(100, width)}%` }}
                        >
                          <span className="phase phase-blocked" style={{ width: `${phases.blocked}%` }} />
                          <span className="phase phase-dns" style={{ width: `${phases.dns}%` }} />
                          <span className="phase phase-connect" style={{ width: `${phases.connect}%` }} />
                          <span className="phase phase-ssl" style={{ width: `${phases.ssl}%` }} />
                          <span className="phase phase-send" style={{ width: `${phases.send}%` }} />
                          <span className="phase phase-wait" style={{ width: `${phases.wait}%` }} />
                          <span className="phase phase-receive" style={{ width: `${phases.receive}%` }} />
                          <span className="phase phase-other" style={{ width: `${phases.other}%` }} />
                        </span>
                        <span className="waterfall-duration">{formatDuration(entry.durationMs)}</span>
                      </span>
                    </button>
                  )
                })}
              </div>
            </div>
            {filtered.length > MAX_ROWS ? (
              <p className="waterfall-limit">
                <Icon name="info" size={14} /> Showing the first {MAX_ROWS} rows to keep the DOM responsive. Filter by page, host or failure to narrow {formatNumber(filtered.length)} matches.
              </p>
            ) : null}
          </>
        )}
      </Card>
      <p className="small-print">
        <Icon name="info" size={14} />
        HAR connect time includes TLS; this view splits TLS out for readability. Zero-length or missing timings are shown as unaccounted time.
      </p>
    </div>
  )
}

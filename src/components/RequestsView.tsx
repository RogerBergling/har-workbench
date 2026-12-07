import { useEffect, useMemo, useRef, useState } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument, NormalizedEntry } from '../lib/har/types'
import {
  formatBytes,
  formatDuration,
  formatNumber,
  formatTime,
} from '../lib/format'
import { Badge, Card, EmptyPanel, MethodBadge, StatusBadge } from './ui'
import { Icon } from './Icons'
import type {
  SavedView,
  SavedViewFilters,
} from '../lib/workspace/types'

type StatusFilter = SavedViewFilters['statusFilter']
type SortMode = SavedViewFilters['sortMode']

const PAGE_SIZE = 100

function pathLabel(entry: NormalizedEntry): string {
  const query = entry.query.length > 0 ? `?${entry.query.map((item) => item.name).join('&')}` : ''
  return `${entry.path || '/'}${query}`
}

function matchesSearch(entry: NormalizedEntry, query: string): boolean {
  if (!query) return true
  const haystack = [
    entry.method,
    entry.url,
    entry.host,
    entry.path,
    String(entry.status),
    entry.statusText,
    entry.mimeType,
    entry.resourceType,
    entry.pageRef ?? '',
    entry.initiator?.type ?? '',
  ]
    .join(' ')
    .toLowerCase()
  return query.toLowerCase().split(/\s+/).filter(Boolean).every((term) => haystack.includes(term))
}

export function RequestsView({
  document,
  analysis,
  onOpenEntry,
  focusSignal,
  savedViews = [],
  onSaveView,
  onDeleteView,
}: {
  document: HarDocument
  analysis: Analysis
  onOpenEntry: (id: number) => void
  focusSignal: number
  savedViews?: SavedView[]
  onSaveView?: (name: string, filters: SavedViewFilters) => Promise<SavedView>
  onDeleteView?: (id: string) => Promise<void>
}): React.ReactElement {
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [typeFilter, setTypeFilter] = useState('all')
  const [pageFilter, setPageFilter] = useState('all')
  const [sortMode, setSortMode] = useState<SortMode>('start-asc')
  const [thirdPartyOnly, setThirdPartyOnly] = useState(false)
  const [cachedOnly, setCachedOnly] = useState(false)
  const [slowOnly, setSlowOnly] = useState(false)
  const [viewName, setViewName] = useState('')
  const [savedViewError, setSavedViewError] = useState<string | null>(null)
  const [page, setPage] = useState(1)
  const searchRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (focusSignal > 0) searchRef.current?.focus()
  }, [focusSignal])

  const types = useMemo(
    () =>
      [...new Set(document.entries.map((entry) => entry.resourceType))].sort((a, b) =>
        a.localeCompare(b),
      ),
    [document.entries],
  )

  const filtered = useMemo(() => {
    const result = document.entries.filter((entry) => {
      if (!matchesSearch(entry, query)) return false
      if (pageFilter !== 'all' && entry.pageRef !== pageFilter) return false
      if (typeFilter !== 'all' && entry.resourceType !== typeFilter) return false
      if (thirdPartyOnly && !entry.thirdParty) return false
      if (cachedOnly && !entry.cache.hit && !entry.cache.revalidated) return false
      if (slowOnly && entry.durationMs < analysis.thresholds.slowRequests) return false
      if (statusFilter === 'errors' && !entry.failed) return false
      if (statusFilter === 'failed' && entry.status !== 0) return false
      if (['2xx', '3xx', '4xx', '5xx'].includes(statusFilter)) {
        const start = Number(statusFilter[0]) * 100
        if (entry.status < start || entry.status >= start + 100) return false
      }
      return true
    })
    result.sort((a, b) => {
      switch (sortMode) {
        case 'duration-desc':
          return b.durationMs - a.durationMs
        case 'size-desc':
          return b.sizes.transferBytes - a.sizes.transferBytes
        case 'status-asc':
          return a.status - b.status || (a.startedAtMs ?? 0) - (b.startedAtMs ?? 0)
        case 'url-asc':
          return a.url.localeCompare(b.url)
        case 'start-asc':
        default:
          return (a.startedAtMs ?? 0) - (b.startedAtMs ?? 0)
      }
    })
    return result
  }, [document.entries, query, pageFilter, typeFilter, thirdPartyOnly, cachedOnly, slowOnly, statusFilter, sortMode, analysis.thresholds.slowRequests])

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)
  const hasFilters =
    query.length > 0 ||
    statusFilter !== 'all' ||
    typeFilter !== 'all' ||
    pageFilter !== 'all' ||
    thirdPartyOnly ||
    cachedOnly ||
    slowOnly
  const counts = {
    all: document.entries.length,
    '2xx': document.entries.filter((entry) => entry.status >= 200 && entry.status < 300).length,
    '3xx': document.entries.filter((entry) => entry.status >= 300 && entry.status < 400).length,
    '4xx': document.entries.filter((entry) => entry.status >= 400 && entry.status < 500).length,
    '5xx': document.entries.filter((entry) => entry.status >= 500).length,
    failed: document.entries.filter((entry) => entry.status === 0).length,
    errors: document.entries.filter((entry) => entry.failed).length,
  }

  const currentFilters = (): SavedViewFilters => ({
    query,
    statusFilter,
    typeFilter,
    pageFilter,
    sortMode,
    thirdPartyOnly,
    cachedOnly,
    slowOnly,
  })

  const applyView = (view: SavedView): void => {
    setQuery(view.filters.query)
    setStatusFilter(view.filters.statusFilter)
    setTypeFilter(view.filters.typeFilter)
    setPageFilter(view.filters.pageFilter)
    setSortMode(view.filters.sortMode)
    setThirdPartyOnly(view.filters.thirdPartyOnly)
    setCachedOnly(view.filters.cachedOnly)
    setSlowOnly(view.filters.slowOnly)
    setPage(1)
    setSavedViewError(null)
  }

  const saveCurrentView = (): void => {
    const name = viewName.trim()
    if (!name || !onSaveView) return
    setSavedViewError(null)
    void onSaveView(name, currentFilters())
      .then(() => setViewName(''))
      .catch((error: unknown) =>
        setSavedViewError(error instanceof Error ? error.message : 'Could not save this view.'),
      )
  }

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">request inventory</span>
          <h1>Requests</h1>
          <p>Every captured request, with quick filters for the investigation path.</p>
        </div>
        <div className="view-title-meta">
          <Badge tone="neutral">{formatNumber(filtered.length)} of {formatNumber(document.entries.length)} shown</Badge>
        </div>
      </div>

      <Card className="toolbar-card">
        <div className="toolbar-row">
          <label className="search-field">
            <Icon name="search" size={16} />
            <input
              ref={searchRef}
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search URL, host, status, MIME, method…"
              aria-label="Search requests"
            />
            {query ? (
              <button type="button" className="search-clear" onClick={() => setQuery('')} aria-label="Clear search">
                <Icon name="x" size={14} />
              </button>
            ) : null}
          </label>
          <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value as StatusFilter)} aria-label="Status filter">
            <option value="all">All statuses ({counts.all})</option>
            <option value="errors">All failures ({counts.errors})</option>
            <option value="2xx">2xx ({counts['2xx']})</option>
            <option value="3xx">3xx ({counts['3xx']})</option>
            <option value="4xx">4xx ({counts['4xx']})</option>
            <option value="5xx">5xx ({counts['5xx']})</option>
            <option value="failed">Network failed ({counts.failed})</option>
          </select>
          <select value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)} aria-label="Resource type filter">
            <option value="all">All types</option>
            {types.map((type) => <option value={type} key={type}>{type}</option>)}
          </select>
          {document.pages.length > 0 ? (
            <select value={pageFilter} onChange={(event) => setPageFilter(event.target.value)} aria-label="Page filter">
              <option value="all">All pages</option>
              {document.pages.map((pageItem) => <option value={pageItem.id} key={pageItem.id}>{pageItem.title}</option>)}
            </select>
          ) : null}
          <select value={sortMode} onChange={(event) => setSortMode(event.target.value as SortMode)} aria-label="Sort requests">
            <option value="start-asc">Sort: start time</option>
            <option value="duration-desc">Sort: slowest first</option>
            <option value="size-desc">Sort: largest first</option>
            <option value="status-asc">Sort: status</option>
            <option value="url-asc">Sort: URL</option>
          </select>
        </div>
        <div className="filter-row">
          <button type="button" className={`filter-chip ${thirdPartyOnly ? 'active' : ''}`} onClick={() => setThirdPartyOnly((value) => !value)} aria-pressed={thirdPartyOnly}>
            <Icon name="globe" size={13} /> Third-party
          </button>
          <button type="button" className={`filter-chip ${cachedOnly ? 'active' : ''}`} onClick={() => setCachedOnly((value) => !value)} aria-pressed={cachedOnly}>
            <Icon name="database" size={13} /> Cache hit / 304
          </button>
          <button type="button" className={`filter-chip ${slowOnly ? 'active' : ''}`} onClick={() => setSlowOnly((value) => !value)} aria-pressed={slowOnly}>
            <Icon name="clock" size={13} /> Over {formatDuration(analysis.thresholds.slowRequests)}
          </button>
          {hasFilters ? (
            <button
              type="button"
              className="text-button filter-clear"
              onClick={() => {
                setQuery('')
                setStatusFilter('all')
                setTypeFilter('all')
                setPageFilter('all')
                setThirdPartyOnly(false)
                setCachedOnly(false)
                setSlowOnly(false)
              }}
            >
              Clear filters
            </button>
          ) : null}
        </div>
        {savedViews.length > 0 || onSaveView ? (
          <div className="saved-view-row">
            <span className="saved-view-label"><Icon name="book" size={13} /> Saved views</span>
            {savedViews.map((view) => (
              <span className="saved-view-chip" key={view.id}>
                <button
                  type="button"
                  className="saved-view-apply"
                  onClick={() => applyView(view)}
                  title={`Apply saved view ${view.name}`}
                >
                  {view.name}
                </button>
                {onDeleteView ? (
                  <button
                    type="button"
                    className="icon-button"
                    aria-label={`Delete saved view ${view.name}`}
                    onClick={() => {
                      if (!window.confirm(`Delete the saved view "${view.name}"?`)) return
                      void onDeleteView(view.id).catch((error: unknown) =>
                        setSavedViewError(
                          error instanceof Error ? error.message : 'Could not delete this view.',
                        ),
                      )
                    }}
                  >
                    <Icon name="x" size={11} />
                  </button>
                ) : null}
              </span>
            ))}
            {onSaveView ? (
              <form
                className="saved-view-form"
                onSubmit={(event) => {
                  event.preventDefault()
                  saveCurrentView()
                }}
              >
                <input
                  type="text"
                  value={viewName}
                  onChange={(event) => setViewName(event.target.value)}
                  placeholder="Name this filter set"
                  aria-label="Saved view name"
                />
                <button
                  type="submit"
                  className="button button-quiet button-sm"
                  disabled={!viewName.trim()}
                >
                  Save view
                </button>
              </form>
            ) : null}
            {savedViewError ? (
              <span className="delta-bad small" role="status">{savedViewError}</span>
            ) : null}
          </div>
        ) : null}
      </Card>

      <Card className="table-card">
        {visible.length === 0 ? (
          <EmptyPanel
            title="No requests match the filters"
            description="Try a broader search, clear a status/type filter, or switch pages. The original capture still has all entries."
            icon="search"
          >
            <button
              type="button"
              className="button button-secondary button-sm"
              onClick={() => {
                setQuery('')
                setStatusFilter('all')
                setTypeFilter('all')
                setPageFilter('all')
                setThirdPartyOnly(false)
                setCachedOnly(false)
                setSlowOnly(false)
              }}
            >
              Reset filters
            </button>
          </EmptyPanel>
        ) : (
          <>
            <div className="table-scroll">
              <table className="data-table requests-table">
                <thead>
                  <tr>
                    <th className="numeric">#</th>
                    <th>Status</th>
                    <th>Method</th>
                    <th>Request</th>
                    <th>Type</th>
                    <th className="numeric">Transfer</th>
                    <th className="numeric">Time</th>
                    <th className="numeric">TTFB</th>
                    <th className="numeric">Started</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((entry) => (
                    <tr
                      key={entry.id}
                      className="request-row"
                      tabIndex={0}
                      onClick={() => onOpenEntry(entry.id)}
                      onKeyDown={(event) => {
                        if (event.key === 'Enter' || event.key === ' ') {
                          event.preventDefault()
                          onOpenEntry(entry.id)
                        }
                      }}
                      aria-label={`Open request ${entry.method} ${entry.url}`}
                    >
                      <td className="numeric mono muted">{entry.index + 1}</td>
                      <td><StatusBadge status={entry.status} /></td>
                      <td><MethodBadge method={entry.method} /></td>
                      <td className="request-cell">
                        <div className="request-hostline">
                          <span className="table-host">{entry.host || 'no host'}</span>
                          {entry.thirdParty ? <span className="tag tag-third">3rd</span> : null}
                          {entry.cache.hit ? <span className="tag tag-cache"><Icon name="database" size={10} /> cache</span> : null}
                          {entry.cache.revalidated ? <span className="tag tag-cache">304</span> : null}
                          {entry.error ? <span className="tag tag-error">{entry.error}</span> : null}
                        </div>
                        <span className="table-path" title={pathLabel(entry)}>{pathLabel(entry)}</span>
                        <span className="table-mime">{entry.mimeType || 'no content type'}</span>
                      </td>
                      <td><span className={`type-pill`}>{entry.resourceType}</span></td>
                      <td className="numeric mono">{formatBytes(entry.sizes.transferBytes)}</td>
                      <td className="numeric mono">
                        <span className={entry.durationMs >= analysis.thresholds.slowRequests ? 'value-warn' : ''}>
                          {formatDuration(entry.durationMs)}
                        </span>
                      </td>
                      <td className="numeric mono">{formatDuration(entry.timings.wait)}</td>
                      <td className="numeric mono muted">{formatTime(entry.startedAtMs)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pagination">
              <span>
                Showing {formatNumber((currentPage - 1) * PAGE_SIZE + 1)}–{formatNumber(Math.min(currentPage * PAGE_SIZE, filtered.length))} of {formatNumber(filtered.length)}
              </span>
              <div className="pagination-buttons">
                <button type="button" className="button button-quiet button-sm" disabled={currentPage <= 1} onClick={() => setPage((value) => Math.max(1, value - 1))}>
                  Previous
                </button>
                <span className="pagination-page">{currentPage} / {totalPages}</span>
                <button type="button" className="button button-quiet button-sm" disabled={currentPage >= totalPages} onClick={() => setPage((value) => Math.min(totalPages, value + 1))}>
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </Card>
      <p className="small-print">
        <Icon name="info" size={14} />
        Row timing is browser-observed. TTFB is the HAR <code>wait</code> phase. Sizes use <code>_transferSize</code> when present and are marked as estimates elsewhere.
      </p>
    </div>
  )
}

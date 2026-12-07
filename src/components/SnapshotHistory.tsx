import type { RegressionSnapshot } from '../lib/workspace/types'
import { formatBytes, formatDate, formatDuration, formatPercent, formatNumber } from '../lib/format'
import { Badge, EmptyPanel } from './ui'
import { Icon } from './Icons'

export function SnapshotHistory({
  snapshots,
  loading,
  error,
  onAdd,
  addLabel,
  addDisabled = false,
  onRemove,
  onClear,
}: {
  snapshots: RegressionSnapshot[]
  loading: boolean
  error: string | null
  onAdd?: () => void
  addLabel?: string
  addDisabled?: boolean
  onRemove: (id: string) => void
  onClear: () => void
}): React.ReactElement {
  return (
    <div className="snapshot-history">
      <div className="snapshot-toolbar">
        <p>
          Aggregate-only regression snapshots are stored locally for 90 days. They contain no headers,
          bodies, cookies or query values.
        </p>
        <div className="inline-actions">
          {onAdd ? (
            <button type="button" className="button button-quiet button-sm" onClick={onAdd} disabled={addDisabled}>
              <Icon name="database" size={14} /> {addLabel ?? 'Capture snapshot'}
            </button>
          ) : null}
          {snapshots.length > 0 ? (
            <button type="button" className="button button-quiet button-sm" onClick={onClear}>
              Clear history
            </button>
          ) : null}
        </div>
      </div>
      {error ? (
        <p className="notice notice-warn compact-notice"><Icon name="alert" size={15} /> {error}</p>
      ) : null}
      {loading ? (
        <p className="muted">Loading local snapshots…</p>
      ) : snapshots.length === 0 ? (
        <EmptyPanel
          title="No regression snapshots yet"
          description="Pin a capture to compare p95, transfer, cache, error rate and security scores over time. Snapshots are aggregate metadata only."
          icon="chart"
        />
      ) : (
        <div className="table-scroll table-tall">
          <table className="data-table snapshot-table">
            <thead>
              <tr>
                <th>Snapshot</th>
                <th className="numeric">Requests</th>
                <th className="numeric">Transfer</th>
                <th className="numeric">p95</th>
                <th className="numeric">TTFB p95</th>
                <th className="numeric">Errors</th>
                <th className="numeric">Cache</th>
                <th className="numeric">3rd party</th>
                <th className="numeric">Security</th>
                <th className="numeric">Overall</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {snapshots.map((snapshot) => (
                <tr key={snapshot.id}>
                  <td>
                    <strong>{snapshot.name}</strong>
                    <span className="table-sub">{formatDate(snapshot.createdAt)} · {snapshot.fileName}</span>
                  </td>
                  <td className="numeric mono">{formatNumber(snapshot.requestCount)}</td>
                  <td className="numeric mono">{formatBytes(snapshot.transferredBytes)}</td>
                  <td className="numeric mono">{formatDuration(snapshot.p95DurationMs)}</td>
                  <td className="numeric mono">{formatDuration(snapshot.p95TtfbMs)}</td>
                  <td className={`numeric mono ${snapshot.errorRate > 0.1 ? 'delta-bad' : ''}`}>{formatPercent(snapshot.errorRate)}</td>
                  <td className="numeric mono">{formatPercent(snapshot.cacheHitRate)}</td>
                  <td className="numeric mono">{formatPercent(snapshot.thirdPartyRatio)}</td>
                  <td className="numeric mono"><Badge tone={snapshot.securityScore >= 85 ? 'good' : snapshot.securityScore >= 65 ? 'warn' : 'bad'}>{snapshot.securityScore}</Badge></td>
                  <td className="numeric mono">{snapshot.overallScore}</td>
                  <td>
                    <button type="button" className="icon-button" onClick={() => onRemove(snapshot.id)} aria-label={`Delete snapshot ${snapshot.name}`}>
                      <Icon name="x" size={15} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

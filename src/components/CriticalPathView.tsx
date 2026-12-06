import { useMemo } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument, NormalizedEntry } from '../lib/har/types'
import { buildCriticalPath, type DependencyNode } from '../lib/critical'
import { formatBytes, formatDuration, formatNumber, formatTime } from '../lib/format'
import { Badge, Card, Metric, SectionHeading, StatusBadge, MethodBadge } from './ui'
import { Icon } from './Icons'

function pathLabel(entry: NormalizedEntry): string {
  const query = entry.query.length > 0 ? `?${entry.query.map((item) => item.name).join('&')}` : ''
  return `${entry.path || '/'}${query}`
}

function flattenTree(
  roots: DependencyNode[],
  map: Map<number, DependencyNode>,
  limit = 400,
  maxDepth = 12,
): Array<{ node: DependencyNode; depth: number; hiddenChildren: number }> {
  const result: Array<{ node: DependencyNode; depth: number; hiddenChildren: number }> = []
  const stack = [...roots].reverse().map((node) => ({ node, depth: 0 }))
  while (stack.length > 0 && result.length < limit) {
    const current = stack.pop()
    if (!current) break
    const hiddenChildren =
      current.depth >= maxDepth ? current.node.children.length : 0
    result.push({ node: current.node, depth: current.depth, hiddenChildren })
    if (current.depth >= maxDepth) continue
    const children = current.node.children
      .map((id) => map.get(id))
      .filter((node): node is DependencyNode => Boolean(node))
      .sort((a, b) => (a.entry.startedAtMs ?? 0) - (b.entry.startedAtMs ?? 0))
    for (let index = children.length - 1; index >= 0; index -= 1) {
      const child = children[index]
      if (child) stack.push({ node: child, depth: current.depth + 1 })
    }
  }
  return result
}

export function CriticalPathView({
  document,
  analysis,
  onOpenEntry,
}: {
  document: HarDocument
  analysis: Analysis
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  const critical = useMemo(() => buildCriticalPath(document.entries), [document.entries])
  const nodeMap = useMemo(
    () => new Map(critical.nodes.map((node) => [node.entry.id, node])),
    [critical.nodes],
  )
  const rows = useMemo(
    () => flattenTree(critical.roots, nodeMap),
    [critical.roots, nodeMap],
  )
  const entryMap = useMemo(
    () => new Map(document.entries.map((entry) => [entry.id, entry])),
    [document.entries],
  )
  const thirdPartyCount = critical.thirdPartyImpact.filter((impact) => impact.thirdParty).length

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">dependency and connection map</span>
          <h1>Critical path</h1>
          <p>Initiator chains, likely render blockers, third-party cost and connection reuse.</p>
        </div>
        <div className="view-title-meta">
          <Badge tone="neutral">{formatNumber(analysis.summary.requestCount)} requests · {formatNumber(critical.nodeCount)} nodes · depth {critical.maxDepth}</Badge>
          <Badge tone={critical.renderBlocking.length > 0 ? 'warn' : 'good'}>{critical.renderBlocking.length} likely blockers</Badge>
        </div>
      </div>

      <div className="metric-grid metric-grid-6">
        <Metric label="Dependency nodes" value={formatNumber(critical.nodeCount)} sub={`${critical.rootCount} roots · max depth ${critical.maxDepth}`} icon="layers" />
        <Metric label="Likely render blockers" value={formatNumber(critical.renderBlocking.length)} sub="CSS + parser-initiated scripts (heuristic)" icon="alert" tone={critical.renderBlocking.length > 0 ? 'warn' : 'good'} />
        <Metric label="Third-party domains" value={formatNumber(thirdPartyCount)} sub={`${critical.thirdPartyImpact.length} registrable domains total`} icon="globe" />
        <Metric label="Connections seen" value={formatNumber(critical.connections.knownConnections)} sub={`${critical.connections.reusedConnections} reused · ${critical.connections.entriesWithoutConnection} unknown`} icon="database" />
        <Metric label="Requests on reused connections" value={formatNumber(critical.connections.requestsOnReusedConnections)} sub={`${critical.connections.knownConnections} known connections`} icon="refresh" tone={critical.connections.reusedConnections > 0 ? 'good' : 'default'} />
        <Metric label="Hosts with connection churn" value={formatNumber(critical.connections.hostsWithMultipleConnections.length)} sub="more than one connection id" icon="activity" tone={critical.connections.hostsWithMultipleConnections.length > 0 ? 'warn' : 'good'} />
      </div>

      <div className="critical-grid">
        <Card>
          <SectionHeading
            title="Initiator dependency tree"
            subtitle="Parent links use Chrome-style initiator URLs, then the page document as fallback."
            icon="layers"
            actions={<Badge tone="neutral">{rows.length}{critical.nodeCount > rows.length ? ` of ${critical.nodeCount}` : ''} shown</Badge>}
          />
          {rows.length === 0 ? (
            <p className="muted">No requests.</p>
          ) : (
            <div className="dep-tree">
              {rows.map(({ node, depth, hiddenChildren }) => {
                const entry = node.entry
                return (
                  <div className="dep-row" key={entry.id} style={{ paddingLeft: `${depth * 16}px` }}>
                    {depth > 0 ? <span className="dep-branch">└</span> : <span className="dep-root">◆</span>}
                    <button type="button" className="dep-main" onClick={() => onOpenEntry(entry.id)}>
                      <span className="dep-top">
                        <MethodBadge method={entry.method} />
                        <StatusBadge status={entry.status} />
                        <span className="table-host">{entry.host}</span>
                        <span className="type-pill">{entry.resourceType}</span>
                        {entry.thirdParty ? <span className="tag tag-third">3rd</span> : null}
                        {hiddenChildren > 0 ? <span className="tag">+{hiddenChildren} children</span> : null}
                      </span>
                      <span className="dep-path">{pathLabel(entry)}</span>
                      <span className="dep-meta">
                        {formatDuration(entry.durationMs)} · {formatBytes(entry.sizes.transferBytes)} · initiator {entry.initiator?.type ?? 'unknown'}
                      </span>
                    </button>
                  </div>
                )
              })}
            </div>
          )}
          {critical.nodeCount > rows.length ? <p className="muted small">Tree rendering capped at 400 rows. Use the request inventory for the complete set.</p> : null}
        </Card>

        <Card>
          <SectionHeading title="Longest dependency chains" subtitle="Leaf-to-root chains ranked by transferred bytes." icon="activity" />
          {critical.chains.length === 0 ? <p className="muted">No chains.</p> : (
            <ol className="chain-list">
              {critical.chains.slice(0, 8).map((chain) => (
                <li key={chain.entryIds.join('-')}>
                  <div className="chain-head">
                    <Badge tone="neutral">{chain.length} hops</Badge>
                    <span>{formatBytes(chain.bytes)}</span>
                    <span className="muted">max {formatDuration(chain.maxDurationMs)}</span>
                  </div>
                  <div className="chain-path">
                    {chain.entryIds.slice(0, 8).map((id) => {
                      const entry = entryMap.get(id)
                      return entry ? (
                        <button type="button" key={id} className="chain-node" onClick={() => onOpenEntry(id)}>
                          {entry.method} {entry.path || '/'}
                        </button>
                      ) : null
                    })}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </Card>
      </div>

      <Card>
        <SectionHeading
          title="Likely render-blocking requests"
          subtitle="Heuristic: CSS and parser-initiated scripts. HAR does not reliably expose async/defer or parser insertion mode."
          icon="alert"
          actions={<Badge tone={critical.renderBlocking.length > 0 ? 'warn' : 'good'}>{critical.renderBlocking.length}</Badge>}
        />
        {critical.renderBlocking.length === 0 ? <p className="muted">No likely render blockers.</p> : (
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>Status</th><th>Type</th><th>Request</th><th className="numeric">Time</th><th className="numeric">Transfer</th></tr></thead>
              <tbody>
                {critical.renderBlocking.slice(0, 50).map((entry) => (
                  <tr key={entry.id}>
                    <td><StatusBadge status={entry.status} /></td>
                    <td><span className="type-pill">{entry.resourceType}</span></td>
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
        )}
      </Card>

      <div className="critical-grid">
        <Card>
          <SectionHeading title="Third-party impact" subtitle="Aggregated transfer, observed duration and blocking assets by registrable domain." icon="globe" />
          <div className="table-scroll table-tall">
            <table className="data-table">
              <thead><tr><th>Domain</th><th className="numeric">Requests</th><th className="numeric">Transfer</th><th className="numeric">Time sum</th><th className="numeric">Errors</th><th className="numeric">Blocking</th></tr></thead>
              <tbody>
                {critical.thirdPartyImpact.slice(0, 100).map((impact) => (
                  <tr key={impact.domain}>
                    <td><strong>{impact.domain}</strong>{impact.thirdParty ? <span className="tag tag-third">3rd</span> : <span className="tag">1st</span>}</td>
                    <td className="numeric mono">{impact.requests}</td>
                    <td className="numeric mono">{formatBytes(impact.bytes)}</td>
                    <td className="numeric mono">{formatDuration(impact.durationMs)}</td>
                    <td className="numeric mono">{impact.errors}</td>
                    <td className="numeric mono">{impact.blockingRequests}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card>
          <SectionHeading title="Connection reuse" subtitle="HAR connection ids are browser-specific. Reuse reduces DNS/TCP/TLS cost." icon="database" />
          <div className="hardening-list">
            <div><span>Known connections</span><strong>{critical.connections.knownConnections}</strong><small>{critical.connections.entriesWithoutConnection} requests lacked a connection id</small></div>
            <div><span>Reused connections</span><strong>{critical.connections.reusedConnections}</strong><small>{critical.connections.requestsOnReusedConnections} requests share a connection</small></div>
            {critical.connections.hostsWithMultipleConnections.slice(0, 6).map((host) => (
              <div key={host.host}><span>{host.host}</span><strong>{host.connections}</strong><small>connection ids observed</small></div>
            ))}
          </div>
          {critical.connections.topConnections.length > 0 ? (
            <div className="table-scroll">
              <table className="data-table compact-table">
                <thead><tr><th>ID</th><th>Hosts</th><th className="numeric">Requests</th><th className="numeric">First seen</th></tr></thead>
                <tbody>
                  {critical.connections.topConnections.slice(0, 12).map((connection) => (
                    <tr key={connection.id}>
                      <td className="mono">{connection.id}</td>
                      <td className="mono small">{connection.hosts.slice(0, 3).join(', ') || 'unknown'}</td>
                      <td className="numeric mono">{connection.requests}</td>
                      <td className="numeric mono">{formatTime(connection.firstStartMs)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <p className="muted small">The capture did not include connection identifiers.</p>}
        </Card>
      </div>

      <p className="small-print">
        <Icon name="info" size={14} />
        The dependency tree is reconstructed from initiator URLs and the page document. Chrome HAR does not include parser insertion mode, async/defer flags or main-thread CPU time, so render-blocking labels are evidence-led heuristics, not proof.
      </p>
    </div>
  )
}

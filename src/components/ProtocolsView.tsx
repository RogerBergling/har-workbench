import { useMemo } from 'react'
import type { HarDocument } from '../lib/har/types'
import { analyzeProtocols } from '../lib/protocols'
import { formatBytes, formatDuration, formatNumber } from '../lib/format'
import { safeParseUrl, sanitizeUrlForReport } from '../lib/url'
import { DEFAULT_REDACTION_OPTIONS, redactText } from '../lib/security/redact'
import { Badge, Card, Metric, SectionHeading, StatusBadge } from './ui'
import { Icon } from './Icons'

export function ProtocolsView({
  document,
  onOpenEntry,
  revealSensitive,
}: {
  document: HarDocument
  onOpenEntry: (id: number) => void
  revealSensitive: boolean
}): React.ReactElement {
  const protocols = useMemo(() => analyzeProtocols(document.entries), [document.entries])
  const graphQlErrors = protocols.graphql.filter((operation) => operation.responseErrors > 0).length
  const grpcErrors = protocols.grpc.filter((call) => call.grpcStatus && call.grpcStatus !== '0').length

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">payload protocol lab</span>
          <h1>Protocols</h1>
          <p>GraphQL operations, gRPC calls, server-sent events, WebSockets and binary payloads.</p>
        </div>
        <div className="view-title-meta">
          <Badge tone="neutral">schema-independent extraction</Badge>
        </div>
      </div>

      <div className="metric-grid metric-grid-5">
        <Metric label="GraphQL operations" value={formatNumber(protocols.counts.graphql)} sub={`${graphQlErrors} responses contained errors`} icon="terminal" tone={graphQlErrors > 0 ? 'warn' : 'default'} />
        <Metric label="gRPC calls" value={formatNumber(protocols.counts.grpc)} sub={`${grpcErrors} non-zero gRPC status`} icon="layers" />
        <Metric label="SSE streams" value={formatNumber(protocols.counts.sse)} sub="text/event-stream responses" icon="activity" />
        <Metric label="WebSocket frames" value={formatNumber(protocols.counts.websocketFrames)} sub={`${protocols.websockets.length} connections`} icon="zap" />
        <Metric label="Binary payloads" value={formatNumber(protocols.counts.binary)} sub="not decoded without a schema" icon="file" />
      </div>

      <Card>
        <SectionHeading title="GraphQL" subtitle="Detected from JSON body query fields or application/graphql requests." icon="terminal" actions={<Badge tone={graphQlErrors > 0 ? 'warn' : 'good'}>{protocols.graphql.length} operations</Badge>} />
        {protocols.graphql.length === 0 ? <p className="muted">No GraphQL operations detected.</p> : (
          <div className="table-scroll table-tall">
            <table className="data-table">
              <thead><tr><th>Operation</th><th>Name</th><th>Request</th><th>Status</th><th className="numeric">Vars</th><th className="numeric">Query chars</th><th className="numeric">Errors</th><th className="numeric">Time</th></tr></thead>
              <tbody>
                {protocols.graphql.slice(0, 300).map((operation) => (
                  <tr key={operation.entryId}>
                    <td><Badge tone={operation.operationType === 'mutation' ? 'warn' : operation.operationType === 'subscription' ? 'info' : 'neutral'}>{operation.operationType}</Badge></td>
                    <td className="mono">{operation.operationName}</td>
                    <td>
                      <button type="button" className="table-link" onClick={() => onOpenEntry(operation.entryId)}>
                        <span className="table-host">{safeParseUrl(operation.url)?.host ?? 'unknown host'}</span>
                        <span className="table-path">{sanitizeUrlForReport(operation.url)}</span>
                      </button>
                    </td>
                    <td><StatusBadge status={operation.status} /></td>
                    <td className="numeric mono">{operation.hasVariables ? 'yes' : 'no'}</td>
                    <td className="numeric mono">{formatNumber(operation.queryLength)}</td>
                    <td className={`numeric mono ${operation.responseErrors > 0 ? 'delta-bad' : ''}`}>{operation.responseErrors}</td>
                    <td className="numeric mono">{formatDuration(operation.durationMs)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card>
          <SectionHeading title="gRPC" subtitle="application/grpc* calls, status trailers and service paths." icon="layers" />
          {protocols.grpc.length === 0 ? <p className="muted">No gRPC calls detected.</p> : (
            <div className="table-scroll table-tall">
              <table className="data-table">
                <thead><tr><th>Service</th><th>Method</th><th>Status</th><th>gRPC</th><th className="numeric">Time</th></tr></thead>
                <tbody>
                  {protocols.grpc.slice(0, 200).map((call) => (
                    <tr key={call.entryId}>
                      <td className="mono small">{call.service}</td>
                      <td><button type="button" className="table-link" onClick={() => onOpenEntry(call.entryId)}>{call.operation || '—'}</button></td>
                      <td><StatusBadge status={call.status} /></td>
                      <td><Badge tone={call.grpcStatus && call.grpcStatus !== '0' ? 'bad' : call.grpcStatus === '0' ? 'good' : 'neutral'}>{call.grpcStatus ?? 'missing'}</Badge>{call.grpcMessage ? <span className="muted small"> {call.grpcMessage}</span> : null}</td>
                      <td className="numeric mono">{formatDuration(call.durationMs)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="muted small">Protobuf bodies are not decoded because the HAR does not contain the schema. Safe binary preview is available in request details.</p>
      </Card>

      <Card>
          <SectionHeading title="WebSockets" subtitle="Upgrade connections and captured frame summaries." icon="zap" />
          {protocols.websockets.length === 0 ? <p className="muted">No WebSocket upgrades detected.</p> : (
            <div className="table-scroll">
              <table className="data-table">
                <thead><tr><th>URL</th><th>Status</th><th className="numeric">Frames</th><th className="numeric">Sent</th><th className="numeric">Received</th><th className="numeric">Time</th></tr></thead>
                <tbody>
                  {protocols.websockets.map((socket) => (
                    <tr key={socket.entryId}>
                      <td><button type="button" className="table-link mono small" onClick={() => onOpenEntry(socket.entryId)}>{sanitizeUrlForReport(socket.url)}</button></td>
                      <td><StatusBadge status={socket.status} /></td>
                      <td className="numeric mono">{socket.frames}</td>
                      <td className="numeric mono">{socket.sent}</td>
                      <td className="numeric mono">{socket.received}</td>
                      <td className="numeric mono">{formatDuration(socket.durationMs)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </Card>

      <Card>
        <SectionHeading title="Server-sent events" subtitle="Parsed event/id/data fields from captured event streams." icon="activity" actions={<Badge tone={revealSensitive ? 'bad' : 'neutral'}>{revealSensitive ? 'raw event data' : 'masked event data'}</Badge>} />
        {protocols.sse.length === 0 ? <p className="muted">No text/event-stream responses detected.</p> : (
          <div className="sse-grid">
            {protocols.sse.slice(0, 30).map((stream) => (
              <div className="sse-card" key={stream.entryId}>
                <div className="sse-head">
                  <button type="button" className="table-link mono small" onClick={() => onOpenEntry(stream.entryId)}>{sanitizeUrlForReport(stream.url)}</button>
                  <Badge tone="neutral">{stream.eventCount} events</Badge>
                  <StatusBadge status={stream.status} />
                </div>
                {stream.events.length === 0 ? <p className="muted small">No parseable events.</p> : (
                  <ul className="sse-events">
                    {stream.events.slice(0, 8).map((event, index) => (
                      <li key={index}>
                        <span className="mono small">{event.event ?? 'message'}{event.id ? ` #${event.id}` : ''}</span>
                        <code>{revealSensitive ? event.dataPreview : redactText(event.dataPreview, DEFAULT_REDACTION_OPTIONS)}</code>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card>
        <SectionHeading title="Binary payloads" subtitle="MIME types that need a schema or dedicated decoder." icon="file" actions={<Badge tone="neutral">{protocols.binary.length}</Badge>} />
        {protocols.binary.length === 0 ? <p className="muted">No binary bodies captured.</p> : (
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>Status</th><th>MIME</th><th>Request</th><th className="numeric">Bytes</th><th>Encoding</th></tr></thead>
              <tbody>
                {protocols.binary.slice(0, 200).map((payload) => (
                  <tr key={payload.entryId}>
                    <td><StatusBadge status={payload.status} /></td>
                    <td className="mono small">{payload.mimeType}</td>
                    <td><button type="button" className="table-link" onClick={() => onOpenEntry(payload.entryId)}><span className="table-host">{safeParseUrl(payload.url)?.host ?? 'unknown host'}</span><span className="table-path">{sanitizeUrlForReport(payload.url)}</span></button></td>
                    <td className="numeric mono">{formatBytes(payload.bytes)}</td>
                    <td className="mono small">{payload.encoding ?? 'raw'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted small">Binary/hex previews are available in the request detail. Use “Reveal secrets” to inspect potential embedded text; images and protobuf are never executed.</p>
      </Card>

      <p className="small-print">
        <Icon name="info" size={14} />
        Protocol extraction is schema-independent. GraphQL operation names and gRPC service paths come from captured text; protobuf field decoding, GraphQL schema validation and gRPC status semantics require external contracts.
      </p>
    </div>
  )
}

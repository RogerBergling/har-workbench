import { useEffect, useMemo, useRef, useState } from 'react'
import type { HarDocument } from '../lib/har/types'
import { analyzeProtocols } from '../lib/protocols'
import {
  matchOpenApi,
  validateGraphQlQuery,
  type GraphQlValidation,
  type SchemaKind,
  type SchemaLibrary,
} from '../lib/schema'
import { formatBytes, formatDuration, formatNumber } from '../lib/format'
import { safeParseUrl, sanitizeUrlForReport } from '../lib/url'
import { DEFAULT_REDACTION_OPTIONS, redactText } from '../lib/security/redact'
import { Badge, Card, Metric, SectionHeading, StatusBadge } from './ui'
import { Icon } from './Icons'

export function ProtocolsView({
  document,
  onOpenEntry,
  revealSensitive,
  schemas,
  onLoadSchema,
  onClearSchema,
}: {
  document: HarDocument
  onOpenEntry: (id: number) => void
  revealSensitive: boolean
  schemas: SchemaLibrary
  onLoadSchema: (file: File) => Promise<void>
  onClearSchema: (kind: SchemaKind) => void
}): React.ReactElement {
  const protocols = useMemo(() => analyzeProtocols(document.entries), [document.entries])
  const graphQlErrors = protocols.graphql.filter((operation) => operation.responseErrors > 0).length
  const grpcErrors = protocols.grpc.filter((call) => call.grpcStatus && call.grpcStatus !== '0').length
  const schemaInputRef = useRef<HTMLInputElement>(null)
  const [schemaBusy, setSchemaBusy] = useState(false)
  const [schemaError, setSchemaError] = useState<string | null>(null)
  const [graphqlValidation, setGraphqlValidation] = useState<Record<number, GraphQlValidation>>({})

  useEffect(() => {
    if (!schemas.graphql || protocols.graphql.length === 0) return
    let cancelled = false
    const schema = schemas.graphql
    void Promise.all(
      protocols.graphql.slice(0, 100).map(async (operation) => {
        const result = await validateGraphQlQuery(schema, operation.query)
        return [operation.entryId, result] as const
      }),
    ).then((entries) => {
      if (!cancelled) setGraphqlValidation(Object.fromEntries(entries))
    })
    return () => {
      cancelled = true
    }
  }, [schemas.graphql, protocols.graphql])

  const openApiMatches = useMemo(() => {
    if (!schemas.openapi) return []
    return document.entries
      .map((entry) => ({ entry, match: matchOpenApi(schemas.openapi!, entry) }))
      .filter((item): item is { entry: (typeof document.entries)[number]; match: NonNullable<ReturnType<typeof matchOpenApi>> } => Boolean(item.match))
  }, [schemas.openapi, document])

  const loadedSchemaCount = Number(Boolean(schemas.proto)) + Number(Boolean(schemas.graphql)) + Number(Boolean(schemas.openapi))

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
        <Metric label="Binary payloads" value={formatNumber(protocols.counts.binary)} sub="schema-assisted where available" icon="file" />
      </div>

      <Card>
        <SectionHeading
          title="Schema-assisted decoding"
          subtitle="Load local schemas once per session. They are parsed in this tab and never uploaded."
          icon="code"
          actions={<Badge tone={loadedSchemaCount > 0 ? 'good' : 'neutral'}>{loadedSchemaCount} loaded</Badge>}
        />
        <input
          ref={schemaInputRef}
          type="file"
          className="visually-hidden"
          accept=".proto,.graphql,.graphqls,.gql,.json,.yaml,.yml"
          aria-label="Load a protobuf, GraphQL SDL or OpenAPI schema"
          onChange={(event) => {
            const file = event.target.files?.[0]
            if (file) {
              setSchemaBusy(true)
              setSchemaError(null)
              void onLoadSchema(file)
                .catch((error: unknown) => {
                  setSchemaError(error instanceof Error ? error.message : 'Could not load schema.')
                })
                .finally(() => setSchemaBusy(false))
            }
            event.target.value = ''
          }}
        />
        <div className="schema-toolbar">
          <button type="button" className="button button-secondary button-sm" onClick={() => schemaInputRef.current?.click()} disabled={schemaBusy}>
            <Icon name="upload" size={14} /> {schemaBusy ? 'Parsing schema…' : 'Load schema file'}
          </button>
          <span className="muted small">.proto · GraphQL SDL · OpenAPI JSON/YAML · max 2 MB</span>
        </div>
        {schemas.error || schemaError ? (
          <p className="notice notice-warn compact-notice"><Icon name="alert" size={15} /> {schemaError ?? schemas.error}</p>
        ) : null}
        <div className="schema-chips">
          {schemas.proto ? (
            <span className="schema-chip">
              <Icon name="layers" size={13} />
              <strong>{schemas.proto.name}</strong>
              <small>protobuf · {schemas.proto.services.length} service{schemas.proto.services.length === 1 ? '' : 's'}</small>
              <button type="button" className="icon-button" aria-label="Clear protobuf schema" onClick={() => onClearSchema('proto')}><Icon name="x" size={13} /></button>
            </span>
          ) : null}
          {schemas.graphql ? (
            <span className="schema-chip">
              <Icon name="terminal" size={13} />
              <strong>{schemas.graphql.name}</strong>
              <small>GraphQL SDL</small>
              <button type="button" className="icon-button" aria-label="Clear GraphQL schema" onClick={() => onClearSchema('graphql')}><Icon name="x" size={13} /></button>
            </span>
          ) : null}
          {schemas.openapi ? (
            <span className="schema-chip">
              <Icon name="globe" size={13} />
              <strong>{schemas.openapi.name}</strong>
              <small>OpenAPI · {openApiMatches.length} matched</small>
              <button type="button" className="icon-button" aria-label="Clear OpenAPI schema" onClick={() => onClearSchema('openapi')}><Icon name="x" size={13} /></button>
            </span>
          ) : null}
          {loadedSchemaCount === 0 ? <span className="muted small">No schema loaded. GraphQL validation, gRPC field decoding and OpenAPI parameter checks stay disabled.</span> : null}
        </div>
      </Card>

      <Card>
        <SectionHeading title="GraphQL" subtitle="Detected from JSON body query fields or application/graphql requests." icon="terminal" actions={<Badge tone={graphQlErrors > 0 ? 'warn' : 'good'}>{protocols.graphql.length} operations</Badge>} />
        {protocols.graphql.length === 0 ? <p className="muted">No GraphQL operations detected.</p> : (
          <div className="table-scroll table-tall">
            <table className="data-table">
              <thead><tr><th>Operation</th><th>Name</th><th>Request</th><th>Status</th><th>Schema</th><th className="numeric">Vars</th><th className="numeric">Query chars</th><th className="numeric">Errors</th><th className="numeric">Time</th></tr></thead>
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
                    <td>
                      {schemas.graphql ? (
                        graphqlValidation[operation.entryId] ? (
                          <span title={graphqlValidation[operation.entryId]?.errors.join('\n')}>
                            <Badge tone={graphqlValidation[operation.entryId]?.valid ? 'good' : 'bad'}>
                              {graphqlValidation[operation.entryId]?.valid ? 'valid' : 'invalid'}
                            </Badge>
                          </span>
                        ) : <span className="muted small">checking…</span>
                      ) : <span className="muted">—</span>}
                    </td>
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
          <p className="muted small">
            {schemas.proto
              ? 'Protobuf schema loaded. Open a gRPC request and enable Reveal secrets to decode request/response fields.'
              : 'Load a .proto schema above, then open a gRPC request and enable Reveal secrets to decode protobuf fields.'}
            {' '}Safe binary preview is available in request details.
          </p>
      </Card>

      {schemas.openapi ? (
        <Card>
          <SectionHeading
            title="OpenAPI matches"
            subtitle="Captured requests matched to loaded OpenAPI path/method templates; required query/header parameters are checked."
            icon="globe"
            actions={<Badge tone={openApiMatches.some((item) => item.match.missingRequired.length > 0) ? 'warn' : 'good'}>{openApiMatches.length} matched</Badge>}
          />
          {openApiMatches.length === 0 ? <p className="muted">No captured request matched the OpenAPI paths.</p> : (
            <div className="table-scroll table-tall">
              <table className="data-table">
                <thead><tr><th>Method</th><th>OpenAPI path</th><th>Operation</th><th>Request</th><th>Missing required</th></tr></thead>
                <tbody>
                  {openApiMatches.slice(0, 200).map(({ entry, match }) => (
                    <tr key={entry.id}>
                      <td><Badge tone="neutral">{match.method}</Badge></td>
                      <td className="mono small">{match.path}</td>
                      <td><button type="button" className="table-link" onClick={() => onOpenEntry(entry.id)}>{match.operationId ?? match.summary ?? '—'}</button></td>
                      <td className="mono small" title={entry.url}>{sanitizeUrlForReport(entry.url)}</td>
                      <td>{match.missingRequired.length > 0 ? <span className="delta-bad small">{match.missingRequired.join(', ')}</span> : <Badge tone="good">complete</Badge>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      ) : null}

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

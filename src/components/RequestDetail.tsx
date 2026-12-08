import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import type { Analysis } from '../lib/analysis/types'
import type { NormalizedCookie, NormalizedEntry, NormalizedHeader } from '../lib/har/types'
import { decodedBody, decodedPostData, prettyPrintBody } from '../lib/content'
import { formatBytes, formatDate, formatDuration, formatEpochSeconds, formatPhase, formatRelativeExpiry, formatTime } from '../lib/format'
import { analyzeCspValue, parseCsp } from '../lib/security/audit'
import { bearerToken, inspectJwt, looksLikeJwt } from '../lib/security/jwt'
import { DEFAULT_REDACTION_OPTIONS, redactBody, redactText } from '../lib/security/redact'
import { getHeaderValue, parseAuthScheme } from '../lib/http'
import { statusAdvice } from '../lib/statusCodes'
import { maskUrlSecrets, safeExternalHref } from '../lib/url'
import { analyzeProtocols, binaryPreview } from '../lib/protocols'
import { decodeGrpcEntry, type GrpcDecoded, type SchemaLibrary } from '../lib/schema'
import type { EntryEvidence } from '../lib/evidence/correlate'
import type { EvidenceInsight } from '../lib/evidence/insights'
import {
  Badge,
  CategoryBadge,
  CopyButton,
  MethodBadge,
  SeverityBadge,
  SizeMeter,
  StatusBadge,
} from './ui'
import { Icon } from './Icons'

type DetailTab = 'summary' | 'headers' | 'content' | 'cookies' | 'timing' | 'security' | 'evidence' | 'raw'

const TABS: Array<{ id: DetailTab; label: string }> = [
  { id: 'summary', label: 'Summary' },
  { id: 'headers', label: 'Headers' },
  { id: 'content', label: 'Content' },
  { id: 'cookies', label: 'Cookies' },
  { id: 'timing', label: 'Timing' },
  { id: 'security', label: 'Security' },
  { id: 'evidence', label: 'Evidence' },
  { id: 'raw', label: 'Raw' },
]

function maskValue(value: string): string {
  if (value.length <= 10) return '••••••'
  return `${value.slice(0, 4)}…${value.slice(-4)}`
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

function buildCurl(entry: NormalizedEntry): string {
  const parts = [`curl -X ${entry.method}`, shellQuote(entry.url)]
  for (const header of entry.request.headers) {
    parts.push(`-H ${shellQuote(`${header.name}: ${header.value}`)}`)
  }
  if (entry.request.postData) {
    const decoded = decodedPostData(entry.request.postData, 2_000_000)
    if (decoded.text) {
      parts.push(`--data-raw ${shellQuote(decoded.text)}`)
    } else if (entry.request.postData.params.length > 0) {
      const form = new URLSearchParams()
      for (const param of entry.request.postData.params) form.append(param.name, param.value)
      parts.push(`--data ${shellQuote(form.toString())}`)
    }
  }
  return parts.join(' \\\n  ')
}

function HeaderTable({
  headers,
  reveal,
}: {
  headers: NormalizedHeader[]
  reveal: boolean
}): React.ReactElement {
  if (headers.length === 0) return <p className="muted">No headers captured.</p>
  return (
    <div className="table-scroll">
      <table className="data-table header-table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Value</th>
          </tr>
        </thead>
        <tbody>
          {headers.map((header, index) => (
            <tr key={`${header.name}-${index}`}>
              <td className="header-name">
                {header.name}
                {header.sensitive ? <span className="tag tag-sensitive">sensitive</span> : null}
              </td>
              <td>
                <code className="header-value">
                  {header.sensitive && !reveal ? maskValue(header.value) : header.value || '—'}
                </code>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function CookieTable({
  cookies,
  reveal,
  title,
}: {
  cookies: NormalizedCookie[]
  reveal: boolean
  title: string
}): React.ReactElement {
  if (cookies.length === 0) return <p className="muted">No {title.toLowerCase()} cookies.</p>
  return (
    <div className="table-scroll">
      <table className="data-table cookie-detail-table">
        <thead>
          <tr>
            <th>Name / value</th>
            <th>Scope</th>
            <th>Flags</th>
          </tr>
        </thead>
        <tbody>
          {cookies.map((cookie, index) => (
            <tr key={`${cookie.name}-${index}`}>
              <td>
                <strong>{cookie.name}</strong>
                <code className="cookie-value">{reveal ? cookie.value || '—' : maskValue(cookie.value)}</code>
              </td>
              <td className="cookie-scope">
                {cookie.domain ?? 'host-only'}{cookie.path ?? '/'}
                <small>{cookie.expires ?? 'session cookie'}</small>
              </td>
              <td>
                <div className="flag-row">
                  {cookie.secure ? <Badge tone="good">Secure</Badge> : <Badge tone="bad">no Secure</Badge>}
                  {cookie.httpOnly ? <Badge tone="good">HttpOnly</Badge> : <Badge tone="warn">no HttpOnly</Badge>}
                  {cookie.sameSite ? <Badge tone="good">SameSite={cookie.sameSite}</Badge> : <Badge tone="warn">no SameSite</Badge>}
                  {!cookie.attributesKnown ? <Badge tone="neutral">attributes unknown</Badge> : null}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function timingSegments(
  entry: NormalizedEntry,
): Array<{ label: string; value: number; raw: number | null; className: string }> {
  return [
    { label: 'Blocked', value: entry.timings.blocked ?? 0, raw: entry.timings.blocked, className: 'phase-blocked' },
    { label: 'DNS', value: entry.timings.dns ?? 0, raw: entry.timings.dns, className: 'phase-dns' },
    {
      label: 'Connect',
      value: Math.max(0, (entry.timings.connect ?? 0) - (entry.timings.ssl ?? 0)),
      raw: entry.timings.connect,
      className: 'phase-connect',
    },
    { label: 'TLS', value: entry.timings.ssl ?? 0, raw: entry.timings.ssl, className: 'phase-ssl' },
    { label: 'Send', value: entry.timings.send ?? 0, raw: entry.timings.send, className: 'phase-send' },
    { label: 'Wait', value: entry.timings.wait ?? 0, raw: entry.timings.wait, className: 'phase-wait' },
    { label: 'Receive', value: entry.timings.receive ?? 0, raw: entry.timings.receive, className: 'phase-receive' },
  ]
}

function JwtPanel({
  entry,
  reveal,
}: {
  entry: NormalizedEntry
  reveal: boolean
}): React.ReactElement | null {
  const tokens = useMemo(() => {
    const found = new Set<string>()
    const authorization = getHeaderValue(entry.request.headers, 'authorization')
    const fromHeader = bearerToken(authorization)
    if (fromHeader && looksLikeJwt(fromHeader)) found.add(fromHeader)
    for (const cookie of [...entry.request.cookies, ...entry.response.cookies]) {
      if (looksLikeJwt(cookie.value)) found.add(cookie.value)
    }
    return [...found].slice(0, 4)
  }, [entry])
  if (tokens.length === 0) return null
  return (
    <div className="inset-card">
      <h4><Icon name="code" size={14} /> JWT inspection</h4>
      <p className="muted small">Signature verification is not possible here; only claims and timing are decoded.</p>
      <div className="jwt-list">
        {tokens.map((token, index) => {
          const jwt = inspectJwt(token)
          if (!jwt) return null
          return (
            <div className="jwt-item" key={`${token.slice(0, 12)}-${index}`}>
              <div className="jwt-head">
                <Badge tone={jwt.algorithmNone ? 'bad' : 'neutral'}>{(jwt.algorithm ?? 'unknown').toUpperCase()}</Badge>
                {jwt.expired === true ? <Badge tone="bad">expired</Badge> : jwt.expired === false ? <Badge tone="good">not expired</Badge> : <Badge tone="neutral">no exp</Badge>}
                {jwt.hasSignature ? <Badge tone="neutral">signature present</Badge> : <Badge tone="warn">no signature</Badge>}
                {jwt.expiresAt !== null ? <span className="muted small">exp {formatEpochSeconds(jwt.expiresAt / 1000)} ({formatRelativeExpiry(jwt.expiresAt)})</span> : null}
              </div>
              {reveal ? (
                <>
                  <div className="jwt-raw-head">
                    <span className="muted small">Raw token</span>
                    <CopyButton text={token} label="Copy raw JWT" compact />
                  </div>
                  <pre className="code-preview small-code secret-raw-block">{token}</pre>
                  <pre className="code-preview small-code">{JSON.stringify({ header: jwt.header, payload: jwt.payload }, null, 2)}</pre>
                </>
              ) : (
                <p className="muted small">Reveal secrets to inspect the raw token and decoded claims. Masked mode never puts the raw token in the DOM.</p>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}

export function RequestDetail({
  entry,
  analysis,
  onClose,
  revealSensitive,
  onRevealSensitiveChange,
  annotation = '',
  annotationDisabled = false,
  annotationMessage,
  onSaveAnnotation,
  schemas,
  evidenceMatches,
  evidenceInsights = [],
}: {
  entry: NormalizedEntry | null
  analysis: Analysis
  onClose: () => void
  revealSensitive: boolean
  onRevealSensitiveChange: (value: boolean) => void
  annotation?: string
  annotationDisabled?: boolean
  annotationMessage?: string
  onSaveAnnotation?: (text: string) => Promise<void>
  schemas?: SchemaLibrary | null
  evidenceMatches?: EntryEvidence
  evidenceInsights?: EvidenceInsight[]
}): React.ReactElement | null {
  const [tab, setTab] = useState<DetailTab>('summary')
  const reveal = revealSensitive
  const [pretty, setPretty] = useState(true)
  const [note, setNote] = useState(annotation)
  const [noteState, setNoteState] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle')
  const [grpcDecoded, setGrpcDecoded] = useState<GrpcDecoded | null>(null)
  const closeRef = useRef<HTMLButtonElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!entry) return
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    closeRef.current?.focus()
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault()
        onClose()
        return
      }
      if (event.key !== 'Tab' || !panelRef.current) return
      const focusables = panelRef.current.querySelectorAll<HTMLElement>(
        'button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
      )
      if (focusables.length === 0) return
      const first = focusables[0]
      const last = focusables[focusables.length - 1]
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault()
        last?.focus()
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first?.focus()
      }
    }
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.body.style.overflow = previousOverflow
      document.removeEventListener('keydown', onKeyDown)
      previousFocus?.focus()
    }
  }, [entry, onClose])

  const protocols = useMemo(
    () => (entry ? analyzeProtocols([entry]) : null),
    [entry],
  )
  const binary = useMemo(
    () => (entry ? binaryPreview(entry.response.content) : null),
    [entry],
  )

  useEffect(() => {
    if (
      !entry ||
      !schemas?.proto ||
      !revealSensitive ||
      !entry.response.content.mimeType.toLowerCase().startsWith('application/grpc')
    ) {
      return
    }
    let cancelled = false
    void decodeGrpcEntry(entry, schemas.proto).then((decoded) => {
      if (!cancelled) setGrpcDecoded(decoded)
    })
    return () => {
      cancelled = true
    }
  }, [entry, schemas?.proto, revealSensitive])

  if (!entry) return null

  const relatedFindings = analysis.findings.filter((finding) =>
    finding.evidence.entryIds.includes(entry.id),
  )
  const graphQl = protocols?.graphql[0]
  const grpc = protocols?.grpc[0]
  const sse = protocols?.sse[0]
  const advice = statusAdvice(entry.status)
  const responseDecoded = decodedBody(entry.response.content, 2_000_000)
  const requestDecoded = entry.request.postData
    ? decodedPostData(entry.request.postData, 2_000_000)
    : null
  const displayOptions = DEFAULT_REDACTION_OPTIONS
  const evidence = evidenceMatches ?? { console: [], onegate: [] }
  const displayUrl = reveal
    ? entry.url
    : redactText(maskUrlSecrets(entry.url), displayOptions)
  const responseBodyDisplay =
    responseDecoded.text === null
      ? null
      : reveal
        ? responseDecoded.text
        : redactBody(
            responseDecoded.text,
            entry.response.content.mimeType,
            displayOptions,
          )
  const requestBodyDisplay =
    requestDecoded?.text === null || !requestDecoded
      ? null
      : reveal
        ? requestDecoded.text
        : redactBody(
            requestDecoded.text,
            entry.request.postData?.mimeType ?? '',
            displayOptions,
          )
  const externalHref = safeExternalHref(entry.url)
  const curl = buildCurl(entry)
  const authScheme = parseAuthScheme(getHeaderValue(entry.request.headers, 'authorization'))
  const cspHeader = entry.response.headers
    .filter((header) => header.name.toLowerCase() === 'content-security-policy')
    .map((header) => header.value)[0]
  const csp = cspHeader ? analyzeCspValue(cspHeader) : null
  const hasFrameAncestors = cspHeader ? parseCsp(cspHeader).directives.has('frame-ancestors') : false
  const entrySecrets = analysis.security.secrets.findings.filter(
    (finding) => finding.entryId === entry.id,
  )
  const segments = timingSegments(entry)
  const phaseTotal = segments.reduce((sum, segment) => sum + segment.value, 0)
  const denominator = Math.max(entry.durationMs, phaseTotal, 1)
  const unaccounted = Math.max(0, entry.durationMs - phaseTotal)
  const debugPayload = {
    id: entry.id,
    index: entry.index,
    pageRef: entry.pageRef,
    startedDateTime: entry.startedDateTime,
    startedAtMs: entry.startedAtMs,
    timeReportedMs: entry.timeReportedMs,
    durationMs: entry.durationMs,
    method: entry.method,
    url: reveal ? entry.url : maskUrlSecrets(entry.url),
    scheme: entry.scheme,
    host: entry.host,
    status: entry.status,
    statusText: entry.statusText,
    httpVersion: entry.httpVersion,
    mimeType: entry.mimeType,
    resourceType: entry.resourceType,
    rawResourceType: entry.rawResourceType,
    thirdParty: entry.thirdParty,
    primaryDomain: entry.primaryDomain,
    timings: entry.timings,
    sizes: entry.sizes,
    cache: entry.cache,
    serverIPAddress: entry.serverIPAddress,
    connection: entry.connection,
    initiator: entry.initiator,
    priority: entry.priority,
    error: entry.error,
    extensions: entry.extensions,
    websocketMessages: entry.websocketMessages.map((message) => ({
      ...message,
      dataPreview: reveal ? message.dataPreview : '•••• (reveal to inspect)',
    })),
  }

  return createPortal(
    <div
      className="drawer-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div
        ref={panelRef}
        className="request-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={`Request ${entry.method} ${entry.url}`}
      >
        <header className="drawer-header">
          <div className="drawer-title">
            <div className="drawer-title-line">
              <MethodBadge method={entry.method} />
              <StatusBadge status={entry.status} />
              <span className="drawer-status-text">{entry.statusText || advice.title}</span>
              {entry.thirdParty ? <Badge tone="warn">third-party</Badge> : null}
              {entry.error ? <Badge tone="bad">{entry.error}</Badge> : null}
            </div>
            {externalHref ? (
              <a
                className="drawer-url"
                href={externalHref}
                target="_blank"
                rel="noreferrer noopener"
                title="Open in a new tab (this makes a network request)"
              >
                {displayUrl}
              </a>
            ) : (
              <span className="drawer-url">{displayUrl}</span>
            )}
          </div>
          <div className="drawer-actions">
            <button
              type="button"
              className={`button button-sm ${reveal ? 'reveal-toggle-active' : 'button-quiet'}`}
              onClick={() => onRevealSensitiveChange(!reveal)}
              aria-pressed={reveal}
              title="Unmask sensitive values in this tab only. Resets on reload."
            >
              <Icon name={reveal ? 'eyeOff' : 'eye'} size={15} /> {reveal ? 'Mask secrets' : 'Reveal secrets'}
            </button>
            <CopyButton text={entry.url} label="Copy URL" compact />
            <CopyButton text={curl} label="Copy cURL" compact />
            <button ref={closeRef} type="button" className="icon-button" onClick={onClose} aria-label="Close request details">
              <Icon name="x" size={19} />
            </button>
          </div>
        </header>

        <nav className="detail-tabs" aria-label="Request detail sections" role="tablist">
          {TABS.map((item) => (
            <button
              type="button"
              key={item.id}
              className={tab === item.id ? 'active' : ''}
              onClick={() => setTab(item.id)}
              aria-selected={tab === item.id}
              role="tab"
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div className="drawer-body">
          {tab === 'summary' ? (
            <div className="detail-stack">
              <div className={`status-advice status-advice-${entry.failed ? 'bad' : 'good'}`}>
                <Icon name={entry.failed ? 'alert' : 'check'} size={18} />
                <div>
                  <strong>{advice.title}</strong>
                  <p>{advice.advice}</p>
                </div>
              </div>

              <div className="detail-facts">
                <div><span>Type</span><strong>{entry.resourceType}{entry.rawResourceType && entry.rawResourceType !== entry.resourceType ? ` (raw: ${entry.rawResourceType})` : ''}</strong></div>
                <div><span>MIME</span><strong>{entry.mimeType || 'unknown'}</strong></div>
                <div><span>Protocol</span><strong>{entry.httpVersion || 'unknown'}</strong></div>
                <div><span>Started</span><strong>{formatTime(entry.startedAtMs)}</strong><small>{formatDate(entry.startedDateTime)}</small></div>
                <div><span>Duration</span><strong>{formatDuration(entry.durationMs)}</strong>{entry.timeReportedMs !== null ? <small>reported {formatDuration(entry.timeReportedMs)}</small> : null}</div>
                <div><span>TTFB</span><strong>{formatDuration(entry.timings.wait)}</strong><small>HAR wait phase</small></div>
                <div><span>Transfer</span><strong>{formatBytes(entry.sizes.transferBytes)}</strong>{entry.sizes.transferEstimated ? <small>estimated</small> : null}</div>
                <div><span>Decoded</span><strong>{formatBytes(entry.sizes.contentBytes)}</strong></div>
                <div><span>Cache</span><strong>{entry.cache.hit ? `hit${entry.cache.fromCache ? ` (${entry.cache.fromCache})` : ''}` : entry.cache.revalidated ? 'revalidated 304' : 'miss'}</strong><small>{entry.cache.responseCacheControl ?? entry.cache.requestCacheControl ?? 'no directive'}</small></div>
                <div><span>Party</span><strong>{entry.thirdParty ? 'third party' : 'first party'}</strong><small>{entry.primaryDomain ?? 'unknown primary domain'}</small></div>
                <div><span>Page</span><strong>{entry.pageRef ?? 'none'}</strong></div>
                <div><span>Priority</span><strong>{entry.priority ?? 'unknown'}</strong></div>
                <div><span>Server IP</span><strong className="mono">{entry.serverIPAddress ?? 'not captured'}</strong></div>
                <div><span>Connection</span><strong className="mono">{entry.connection ?? 'not captured'}</strong></div>
                <div><span>Initiator</span><strong>{entry.initiator?.type ?? 'unknown'}</strong>{entry.initiator?.url ? <small title={entry.initiator.url}>{entry.initiator.url}</small> : null}</div>
                <div><span>Auth scheme</span><strong>{authScheme ?? 'none'}</strong></div>
              </div>

              <SizeMeter transfer={entry.sizes.transferBytes} content={entry.sizes.contentBytes} />

              {entry.query.length > 0 ? (
                <div>
                  <h3 className="detail-subtitle">Query parameters</h3>
                  <div className="table-scroll">
                    <table className="data-table compact-table">
                      <thead><tr><th>Name</th><th>Value</th></tr></thead>
                      <tbody>
                        {entry.query.map((query, index) => (
                          <tr key={`${query.name}-${index}`}>
                            <td className="mono">{query.name}{query.sensitive ? <span className="tag tag-sensitive">sensitive</span> : null}</td>
                            <td><code>{!reveal ? query.sensitive ? maskValue(query.value) : redactText(query.value, displayOptions) || '—' : query.value || '—'}</code></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : null}

              {entry.response.redirectUrl ? (
                <div className="detail-callout">
                  <Icon name="arrowRight" size={16} />
                  <div>
                    <strong>Redirect target</strong>
                    <code>{reveal ? entry.response.redirectUrl : maskUrlSecrets(entry.response.redirectUrl)}</code>
                  </div>
                </div>
              ) : null}

              {relatedFindings.length > 0 ? (
                <div>
                  <h3 className="detail-subtitle">Related findings</h3>
                  <ul className="related-findings">
                    {relatedFindings.map((finding) => (
                      <li key={finding.id}>
                        <SeverityBadge severity={finding.severity} />
                        <span>{finding.title}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {onSaveAnnotation ? (
                <div className="inset-card workspace-note">
                  <h4><Icon name="book" size={14} /> Workspace note</h4>
                  <p className="muted small">Stored locally in IndexedDB with the capture workspace. Never uploaded.</p>
                  <textarea
                    value={note}
                    onChange={(event) => {
                      setNote(event.target.value)
                      setNoteState('idle')
                    }}
                    rows={3}
                    disabled={annotationDisabled}
                    placeholder="What did you observe on this request?"
                    aria-label="Workspace note for this request"
                  />
                  <div className="inline-actions">
                    <button
                      type="button"
                      className="button button-secondary button-sm"
                      disabled={annotationDisabled || noteState === 'saving'}
                      onClick={() => {
                        setNoteState('saving')
                        void onSaveAnnotation(note)
                          .then(() => setNoteState('saved'))
                          .catch(() => setNoteState('error'))
                      }}
                    >
                      <Icon name="check" size={14} /> {noteState === 'saving' ? 'Saving…' : noteState === 'saved' ? 'Saved' : 'Save note'}
                    </button>
                    {annotationDisabled && annotationMessage ? <span className="muted small">{annotationMessage}</span> : null}
                    {noteState === 'error' ? <span className="delta-bad small">Could not save note.</span> : null}
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}

          {tab === 'headers' ? (
            <div className="detail-stack">
              <div className="detail-section-head">
                <h3>Request headers <Badge tone="neutral">{entry.request.headers.length}</Badge></h3>
                <CopyButton
                  text={entry.request.headers.map((header) => `${header.name}: ${header.value}`).join('\n')}
                  label="Copy request headers"
                  compact
                />
              </div>
              <HeaderTable headers={entry.request.headers} reveal={reveal} />
              <div className="detail-section-head">
                <h3>Response headers <Badge tone="neutral">{entry.response.headers.length}</Badge></h3>
                <CopyButton
                  text={entry.response.headers.map((header) => `${header.name}: ${header.value}`).join('\n')}
                  label="Copy response headers"
                  compact
                />
              </div>
              <HeaderTable headers={entry.response.headers} reveal={reveal} />
              <p className="small-print">
                <Icon name="lock" size={14} /> Sensitive values are masked by default. “Reveal secrets” affects this drawer only and never leaves the tab.
              </p>
            </div>
          ) : null}

          {tab === 'content' ? (
            <div className="detail-stack">
              <div className={`notice compact-notice ${reveal ? 'notice-warn' : 'notice-info'}`}>
                <Icon name={reveal ? 'alert' : 'shield'} size={15} />
                <span>
                  {reveal
                    ? 'Raw mode is on. Bodies can contain live credentials and personal data. Rendered as text, never injected into the DOM.'
                    : 'Bodies are masked by default. Use “Reveal secrets” to inspect the raw payload. Rendered as text, never injected into the DOM.'}
                </span>
              </div>
              {graphQl ? (
                <div className="inset-card">
                  <h4><Icon name="terminal" size={14} /> GraphQL operation</h4>
                  <div className="mini-facts">
                    <span><strong>{graphQl.operationType}</strong> type</span>
                    <span><strong>{graphQl.operationName}</strong> name</span>
                    <span><strong>{graphQl.queryLength}</strong> query chars</span>
                    <span><strong>{graphQl.hasVariables ? 'yes' : 'no'}</strong> variables</span>
                    <span><strong>{graphQl.responseErrors}</strong> GraphQL errors</span>
                  </div>
                </div>
              ) : null}
              {grpc ? (
                <div className="inset-card">
                  <h4><Icon name="layers" size={14} /> gRPC call</h4>
                  <div className="mini-facts">
                    <span><strong>{grpc.service}</strong> service</span>
                    <span><strong>{grpc.operation}</strong> method</span>
                    <span><strong>{grpc.grpcStatus ?? 'missing'}</strong> grpc-status</span>
                    {grpc.grpcMessage ? <span><strong>{grpc.grpcMessage}</strong> message</span> : null}
                  </div>
                  {schemas?.proto ? (
                    reveal ? (
                      grpcDecoded ? (
                        grpcDecoded.error ? (
                          <p className="notice notice-warn compact-notice">{grpcDecoded.error}</p>
                        ) : (
                          <pre className="code-preview small-code">
                            {JSON.stringify(
                              { request: grpcDecoded.request, responses: grpcDecoded.responses },
                              null,
                              2,
                            )}
                          </pre>
                        )
                      ) : (
                        <p className="muted small">Decoding protobuf fields…</p>
                      )
                    ) : (
                      <p className="muted small">A .proto schema is loaded. Reveal secrets to decode request and response fields.</p>
                    )
                  ) : (
                    <p className="muted small">Protobuf payloads are not decoded without a schema. Load a .proto file in Protocols.</p>
                  )}
                </div>
              ) : null}
              <div className="detail-section-head">
                <h3>Request body</h3>
                {requestBodyDisplay ? (
                  <div className="inline-actions">
                    <button type="button" className="button button-quiet button-sm" onClick={() => setPretty((value) => !value)}>
                      {pretty ? 'Raw' : 'Pretty'}
                    </button>
                    <CopyButton text={requestBodyDisplay} label="Copy request body" compact />
                  </div>
                ) : null}
              </div>
              {!entry.request.postData ? (
                <p className="muted">No request body captured.</p>
              ) : (
                <>
                  <div className="body-meta">
                    <Badge tone="neutral">{entry.request.postData.mimeType || 'unknown MIME'}</Badge>
                    <Badge tone="neutral">{entry.request.postData.kind}</Badge>
                    <Badge tone="neutral">{formatBytes(entry.sizes.requestBodyBytes)}</Badge>
                    {entry.request.postData.encoding ? <Badge tone="neutral">{entry.request.postData.encoding}</Badge> : null}
                  </div>
                  {entry.request.postData.params.length > 0 ? (
                    <div className="table-scroll">
                      <table className="data-table compact-table">
                        <thead><tr><th>Name</th><th>Value</th><th>File</th></tr></thead>
                        <tbody>
                          {entry.request.postData.params.map((param, index) => (
                            <tr key={`${param.name}-${index}`}>
                              <td className="mono">{param.name}</td>
                              <td><code>{reveal ? param.value || '—' : redactText(param.value, displayOptions) || '—'}</code></td>
                              <td className="mono small">{param.fileName ?? '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : null}
                  {requestBodyDisplay ? (
                    <pre className="body-preview">{pretty ? prettyPrintBody(requestBodyDisplay, entry.request.postData.kind) : requestBodyDisplay}</pre>
                  ) : (
                    <p className="muted">The request body was not captured or is binary.</p>
                  )}
                </>
              )}

              <div className="detail-section-head">
                <h3>Response body</h3>
                {responseBodyDisplay ? (
                  <div className="inline-actions">
                    <button type="button" className="button button-quiet button-sm" onClick={() => setPretty((value) => !value)}>
                      {pretty ? 'Raw' : 'Pretty'}
                    </button>
                    <CopyButton text={responseBodyDisplay} label="Copy response body" compact />
                  </div>
                ) : null}
              </div>
              <div className="body-meta">
                <Badge tone="neutral">{entry.response.content.mimeType || 'unknown MIME'}</Badge>
                <Badge tone="neutral">{entry.response.content.kind}</Badge>
                <Badge tone="neutral">{formatBytes(entry.response.content.size)}</Badge>
                {entry.response.content.encoding ? <Badge tone="neutral">{entry.response.content.encoding}</Badge> : null}
                {responseDecoded.truncated ? <Badge tone="warn">preview truncated</Badge> : null}
              </div>
              {responseBodyDisplay ? (
                <pre className="body-preview">{pretty ? prettyPrintBody(responseBodyDisplay, entry.response.content.kind) : responseBodyDisplay}</pre>
              ) : binary ? (
                reveal ? (
                  <div className="inset-card">
                    <h4><Icon name="file" size={14} /> Binary preview</h4>
                    <p className="muted small">{binary.bytes.toLocaleString()} bytes · first {Math.min(binary.bytes, 256)} bytes shown as hex/ASCII{binary.truncated ? ' (truncated preview)' : ''}</p>
                    <pre className="code-preview small-code">{binary.ascii}</pre>
                    <pre className="code-preview small-code">{binary.hex}</pre>
                  </div>
                ) : (
                  <div className="inset-card">
                    <h4><Icon name="file" size={14} /> Binary content</h4>
                    <p className="muted small">{binary.bytes.toLocaleString()} binary bytes are not decoded. Use “Reveal secrets” to inspect a bounded hex/ASCII preview.</p>
                  </div>
                )
              ) : (
                <p className="muted">
                  {responseDecoded.binary
                    ? 'Binary response content is not decoded or rendered.'
                    : 'No response body captured. This may be a 204/304, a binary payload, or a capture setting that excludes bodies.'}
                </p>
              )}

              {sse ? (
                <div className="inset-card">
                  <h4><Icon name="activity" size={14} /> Server-sent events <Badge tone="neutral">{sse.eventCount}</Badge></h4>
                  <ul className="sse-events">
                    {sse.events.map((event, index) => (
                      <li key={index}>
                        <span className="mono small">{event.event ?? 'message'}{event.id ? ` #${event.id}` : ''}</span>
                        <code>{reveal ? event.dataPreview : redactText(event.dataPreview, displayOptions)}</code>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {entry.websocketMessages.length > 0 ? (
                <div>
                  <h3 className="detail-subtitle">WebSocket messages <Badge tone="neutral">{entry.websocketMessages.length}</Badge></h3>
                  <div className="ws-list">
                    {entry.websocketMessages.map((message, index) => (
                      <div className="ws-message" key={index}>
                        <div className="ws-head">
                          <Badge tone={message.type === 'send' ? 'info' : 'accent'}>{message.type}</Badge>
                          <span className="mono small">{message.dataLength} chars</span>
                          {message.opcode !== null ? <span className="mono small">opcode {message.opcode}</span> : null}
                          {message.timeMs !== null ? <span className="mono small">{formatTime(message.timeMs)}</span> : null}
                        </div>
                        <pre className="code-preview small-code">
                          {reveal
                            ? message.dataPreview || '—'
                            : redactText(message.dataPreview, displayOptions) || '—'}
                        </pre>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}

          {tab === 'cookies' ? (
            <div className="detail-stack">
              <div className="detail-section-head"><h3>Request cookies <Badge tone="neutral">{entry.request.cookies.length}</Badge></h3></div>
              <CookieTable cookies={entry.request.cookies} reveal={reveal} title="request" />
              <div className="detail-section-head"><h3>Response cookies <Badge tone="neutral">{entry.response.cookies.length}</Badge></h3></div>
              <CookieTable cookies={entry.response.cookies} reveal={reveal} title="response" />
              <p className="small-print"><Icon name="info" size={14} /> Cookie attributes are only flagged when the capture retained them. “host-only” means no explicit Domain attribute.</p>
            </div>
          ) : null}

          {tab === 'timing' ? (
            <div className="detail-stack">
              <div className="phase-stack">
                <div className="phase-stack-labels">
                  <span>Reported duration</span>
                  <strong>{formatDuration(entry.durationMs)}</strong>
                </div>
                <div className="phase-stack-track">
                  {segments.map((segment) => (
                    <span
                      key={segment.label}
                      className={`phase ${segment.className}`}
                      style={{ width: `${Math.max(0, (segment.value / denominator) * 100)}%` }}
                      title={`${segment.label}: ${formatPhase(segment.value)}`}
                    />
                  ))}
                  <span className="phase phase-other" style={{ width: `${(unaccounted / denominator) * 100}%` }} title={`Unaccounted: ${formatDuration(unaccounted)}`} />
                </div>
              </div>
              <div className="table-scroll">
                <table className="data-table compact-table">
                  <thead><tr><th>Phase</th><th className="numeric">Milliseconds</th><th>Share</th></tr></thead>
                  <tbody>
                    {segments.map((segment) => (
                      <tr key={segment.label}>
                        <td><span className={`phase-swatch ${segment.className}`} /> {segment.label}</td>
                        <td className="numeric mono">{formatPhase(segment.raw)}</td>
                        <td className="mono small">{formatPercentSafe(segment.value, denominator)}</td>
                      </tr>
                    ))}
                    <tr>
                      <td><span className="phase-swatch phase-other" /> Unaccounted</td>
                      <td className="numeric mono">{formatDuration(unaccounted)}</td>
                      <td className="mono small">{formatPercentSafe(unaccounted, denominator)}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
              <div className="notice notice-info compact-notice">
                <Icon name="info" size={15} />
                <span>Connect time includes TLS. The table’s Connect row and bar exclude TLS; TLS is shown separately. Reported duration can differ from the sum of phases.</span>
              </div>
              <div className="detail-facts">
                <div><span>Blocked</span><strong>{formatPhase(entry.timings.blocked)}</strong></div>
                <div><span>DNS</span><strong>{formatPhase(entry.timings.dns)}</strong></div>
                <div><span>Connect (incl. TLS)</span><strong>{formatPhase(entry.timings.connect)}</strong></div>
                <div><span>TLS</span><strong>{formatPhase(entry.timings.ssl)}</strong></div>
                <div><span>Send</span><strong>{formatPhase(entry.timings.send)}</strong></div>
                <div><span>Wait</span><strong>{formatPhase(entry.timings.wait)}</strong></div>
                <div><span>Receive</span><strong>{formatPhase(entry.timings.receive)}</strong></div>
                <div><span>Reported time</span><strong>{formatPhase(entry.timeReportedMs)}</strong></div>
              </div>
              <div className="detail-facts">
                <div><span>Cache hit</span><strong>{entry.cache.hit ? 'yes' : 'no'}</strong></div>
                <div><span>From cache</span><strong>{entry.cache.fromCache ?? 'n/a'}</strong></div>
                <div><span>Revalidated</span><strong>{entry.cache.revalidated ? 'yes (304)' : 'no'}</strong></div>
                <div><span>Age</span><strong>{entry.cache.ageSeconds !== null ? `${entry.cache.ageSeconds}s` : 'n/a'}</strong></div>
                <div><span>ETag</span><strong className="mono">{entry.cache.etag ?? 'n/a'}</strong></div>
                <div><span>Last-Modified</span><strong>{entry.cache.lastModified ?? 'n/a'}</strong></div>
              </div>
            </div>
          ) : null}

          {tab === 'security' ? (
            <div className="detail-stack">
              <div className={`status-advice ${entry.scheme === 'https' ? 'status-advice-good' : entry.scheme === 'http' ? 'status-advice-bad' : 'status-advice-neutral'}`}>
                <Icon name={entry.scheme === 'https' ? 'lock' : 'alert'} size={18} />
                <div>
                  <strong>{entry.scheme === 'https' ? 'Encrypted transport' : entry.scheme === 'http' ? 'Plaintext HTTP' : 'Non-HTTP scheme'}</strong>
                  <p>
                    {entry.scheme === 'https'
                      ? 'TLS was used. A HAR cannot prove certificate validity or server-side authorization.'
                      : entry.scheme === 'http'
                        ? 'Headers, cookies and bodies may be readable by any network observer. Treat credentials as exposed.'
                        : 'This request is not HTTP(S), so transport checks do not apply.'}
                  </p>
                </div>
              </div>

              <div className="security-check-grid">
                <div><span>HTTPS</span><Badge tone={entry.scheme === 'https' ? 'good' : 'bad'}>{entry.scheme || 'n/a'}</Badge></div>
                <div><span>Authorization</span><Badge tone={authScheme ? 'warn' : 'neutral'}>{authScheme ?? 'none'}</Badge></div>
                <div><span>HSTS</span><Badge tone={getHeaderValue(entry.response.headers, 'strict-transport-security') ? 'good' : 'warn'}>{getHeaderValue(entry.response.headers, 'strict-transport-security') ? 'present' : 'missing'}</Badge></div>
                <div><span>X-Content-Type-Options</span><Badge tone={getHeaderValue(entry.response.headers, 'x-content-type-options') === 'nosniff' ? 'good' : 'warn'}>{getHeaderValue(entry.response.headers, 'x-content-type-options') ?? 'missing'}</Badge></div>
                <div><span>Frame protection</span><Badge tone={getHeaderValue(entry.response.headers, 'x-frame-options') || hasFrameAncestors ? 'good' : 'warn'}>{getHeaderValue(entry.response.headers, 'x-frame-options') ?? (hasFrameAncestors ? 'frame-ancestors' : 'missing')}</Badge></div>
                <div><span>Referrer-Policy</span><Badge tone={getHeaderValue(entry.response.headers, 'referrer-policy') ? 'good' : 'warn'}>{getHeaderValue(entry.response.headers, 'referrer-policy') ?? 'missing'}</Badge></div>
                <div><span>Permissions-Policy</span><Badge tone={getHeaderValue(entry.response.headers, 'permissions-policy') ? 'good' : 'neutral'}>{getHeaderValue(entry.response.headers, 'permissions-policy') ? 'present' : 'missing'}</Badge></div>
                <div><span>Content-Type</span><Badge tone={getHeaderValue(entry.response.headers, 'content-type') ? 'good' : 'warn'}>{getHeaderValue(entry.response.headers, 'content-type') ? 'present' : 'missing'}</Badge></div>
              </div>

              {cspHeader ? (
                <div className="inset-card">
                  <h4><Icon name="code" size={14} /> Content-Security-Policy</h4>
                  <div className="mini-facts">
                    <span><strong>{csp?.weak ? 'weak' : 'enforced'}</strong> policy</span>
                    <span><strong>{csp?.unsafeInline ? 'yes' : 'no'}</strong> unsafe-inline</span>
                    <span><strong>{csp?.unsafeEval ? 'yes' : 'no'}</strong> unsafe-eval</span>
                    <span><strong>{csp?.wildcard ? 'yes' : 'no'}</strong> wildcard</span>
                    <span><strong>{csp?.missingObjectSrc ? 'missing' : 'present'}</strong> object-src</span>
                    <span><strong>{csp?.missingFrameAncestors ? 'missing' : 'present'}</strong> frame-ancestors</span>
                  </div>
                  <pre className="code-preview small-code">{cspHeader}</pre>
                </div>
              ) : null}

              <JwtPanel entry={entry} reveal={reveal} />

              {entrySecrets.length > 0 ? (
                <div>
                  <h3 className="detail-subtitle">Sensitive detections in this request</h3>
                  <div className="secret-sample-list">
                    {entrySecrets.map((finding) => (
                      <div className="secret-sample-row" key={finding.id}>
                        <SeverityBadge severity={finding.severity} />
                        <span>{finding.label}</span>
                        <code className={reveal ? 'secret-raw' : ''} title={reveal ? finding.rawValue : finding.maskedValue}>
                          {reveal ? finding.rawValue : finding.maskedValue}
                        </code>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <p className="muted">No credential patterns were detected in this request. This does not prove it is safe.</p>
              )}

              {relatedFindings.length > 0 ? (
                <div>
                  <h3 className="detail-subtitle">Related findings</h3>
                  <ul className="related-findings">
                    {relatedFindings.map((finding) => (
                      <li key={finding.id}>
                        <SeverityBadge severity={finding.severity} />
                        <CategoryBadge category={finding.category} />
                        <span>{finding.title}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </div>
          ) : null}

          {tab === 'evidence' ? (
            <div className="detail-stack">
              <div className="notice notice-info compact-notice">
                <Icon name="layers" size={15} />
                <span>
                  Browser console and OneGate evidence are matched to this request by URL, host, path,
                  method and time. “Approximate” means the link is useful but not exact.
                </span>
              </div>

              {evidenceInsights.length > 0 ? (
                <div className="evidence-insights">
                  {evidenceInsights.map((insight) => (
                    <article className={`evidence-insight evidence-insight-${insight.severity}`} key={insight.id}>
                      <div className="evidence-insight-head">
                        <Badge tone={insight.severity === 'critical' ? 'bad' : insight.severity === 'warning' ? 'warn' : 'info'}>
                          {insight.severity}
                        </Badge>
                        <strong>{insight.title}</strong>
                      </div>
                      <p>{reveal ? insight.summary : redactText(insight.summary, displayOptions)}</p>
                      <div className="evidence-explanation">
                        <div><span>Why this can happen</span><p>{insight.why}</p></div>
                        <div><span>What to check next</span><p>{insight.next}</p></div>
                      </div>
                    </article>
                  ))}
                </div>
              ) : null}

              <div className="detail-section-head">
                <h3>Browser console <Badge tone="neutral">{evidence.console.length}</Badge></h3>
              </div>
              {evidence.console.length === 0 ? (
                <p className="muted">No console messages were correlated to this request.</p>
              ) : (
                <div className="evidence-detail-list">
                  {evidence.console.map((item) => (
                    <div className="evidence-detail-row" key={item.id}>
                      <div className="evidence-detail-head">
                        <Badge tone={item.level === 'error' ? 'bad' : item.level === 'warning' ? 'warn' : 'neutral'}>
                          {item.level}
                        </Badge>
                        <span className="mono small">{item.timestampLabel ?? 'no timestamp'}</span>
                        {item.sourceUrl ? <span className="muted small">{item.sourceUrl}</span> : null}
                      </div>
                      <p>{reveal ? item.message : redactText(item.message, displayOptions)}</p>
                      <details>
                        <summary>Raw console line</summary>
                        {reveal ? (
                          <pre className="code-preview small-code">{item.raw}</pre>
                        ) : (
                          <p className="muted small">Reveal secrets to inspect raw console output; it can contain tokens and personal data.</p>
                        )}
                      </details>
                    </div>
                  ))}
                </div>
              )}

              <div className="detail-section-head">
                <h3>OneGate <Badge tone="neutral">{evidence.onegate.length}</Badge></h3>
              </div>
              {evidence.onegate.length === 0 ? (
                <p className="muted">No OneGate request block was correlated to this request.</p>
              ) : (
                <div className="evidence-detail-list">
                  {evidence.onegate.map((item) => (
                    <div className="evidence-detail-row" key={item.id}>
                      <div className="evidence-detail-head">
                        <Badge tone="accent">{item.method ?? 'request'}</Badge>
                        {item.responseStatus !== null ? <Badge tone={item.responseStatus >= 400 ? 'bad' : 'neutral'}>{item.responseStatus}</Badge> : null}
                        <span className="mono small">{item.timestampLabel ?? 'no timestamp'}</span>
                        {item.vhostId ? <Badge tone="neutral">vhid {item.vhostId}</Badge> : null}
                      </div>
                      <p className="mono small">
                        {reveal ? `${item.host ?? ''}${item.uri ?? ''}` : redactText(`${item.host ?? ''}${item.uri ?? ''}`, displayOptions)}
                      </p>
                      {item.autostartResource ? (
                        <p className="small"><strong>Autostart:</strong> resource={item.autostartResource}, uri={reveal ? item.autostartUri ?? '/' : redactText(item.autostartUri ?? '/', displayOptions)}</p>
                      ) : null}
                      {item.location ? (
                        <p className="small"><strong>Location:</strong> {reveal ? item.location : redactText(item.location, displayOptions)}</p>
                      ) : null}
                      {item.messages.length > 0 ? (
                        <p className="muted small">
                          {reveal
                            ? item.messages.slice(0, 3).join(' · ')
                            : redactText(item.messages.slice(0, 3).join(' · '), displayOptions)}
                        </p>
                      ) : null}
                      <details>
                        <summary>Raw OneGate block</summary>
                        {reveal ? (
                          <pre className="code-preview small-code">{item.raw}</pre>
                        ) : (
                          <p className="muted small">Reveal secrets to inspect the raw gateway block; it can contain cookies, tokens and internal hostnames.</p>
                        )}
                      </details>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : null}

          {tab === 'raw' ? (
            <div className="detail-stack">
              <div className="notice notice-warn compact-notice">
                <Icon name="alert" size={15} />
                <span>Debug metadata only. Headers and bodies live in their own tabs. Copying cURL includes live credentials.</span>
              </div>
              <div className="inline-actions">
                <CopyButton text={curl} label="Copy as cURL" />
                <CopyButton text={JSON.stringify(debugPayload, null, 2)} label="Copy debug JSON" />
              </div>
              <pre className="body-preview">{JSON.stringify(debugPayload, null, 2)}</pre>
            </div>
          ) : null}
        </div>
      </div>
    </div>,
    document.body,
  )
}

function formatPercentSafe(value: number, total: number): string {
  return total > 0 ? `${((value / total) * 100).toFixed(1)}%` : '0%'
}

import { useEffect, useMemo, useState } from 'react'
import type { HarDocument } from '../lib/har/types'
import { analyzeIdentity } from '../lib/identity/analyze'
import type {
  IdentityAnalysis,
  IdentityFlow,
  IdentityIssue,
  IdentityMessage,
  IdentityOutcome,
  IdentityProtocol,
  IdentitySeverity,
  OidcJwt,
  SamlMessage,
} from '../lib/identity/types'
import { formatDuration, formatNumber, formatTime } from '../lib/format'
import { Badge, Card, EmptyPanel, MethodBadge, Metric, SectionHeading, StatusBadge } from './ui'
import { Icon } from './Icons'

type ProtocolFilter = 'all' | IdentityProtocol

function protocolLabel(protocol: IdentityProtocol): string {
  if (protocol === 'saml') return 'SAML'
  if (protocol === 'oidc') return 'OIDC'
  return 'OAuth 2'
}

function protocolTone(protocol: IdentityProtocol): 'bad' | 'accent' | 'warn' | 'neutral' {
  if (protocol === 'saml') return 'accent'
  if (protocol === 'oidc') return 'bad'
  return 'warn'
}

function outcomeTone(outcome: IdentityOutcome): 'good' | 'warn' | 'bad' | 'neutral' {
  if (outcome === 'success') return 'good'
  if (outcome === 'failure') return 'bad'
  if (outcome === 'warning') return 'warn'
  return 'neutral'
}

function severityTone(severity: IdentitySeverity): 'bad' | 'warn' | 'info' {
  return severity === 'critical' ? 'bad' : severity === 'warning' ? 'warn' : 'info'
}

function kindLabel(kind: IdentityMessage['kind']): string {
  const labels: Record<string, string> = {
    'authn-request': 'AuthnRequest',
    'authn-response': 'Response',
    'logout-request': 'LogoutRequest',
    'logout-response': 'LogoutResponse',
    'unknown-request': 'SAML request',
    'unknown-response': 'SAML response',
    discovery: 'Discovery',
    jwks: 'JWKS',
    'authorization-request': 'Authorization request',
    'authorization-response': 'Authorization response',
    token: 'Token exchange',
    userinfo: 'UserInfo',
    logout: 'Logout',
    'oauth2-request': 'OAuth request',
    'oauth2-response': 'OAuth response',
  }
  return labels[kind] ?? kind
}

function maskValue(value: string | null | undefined, reveal: boolean): string {
  if (!value) return '—'
  if (reveal) return value
  if (value.length <= 8) return '••••••'
  return `${value.slice(0, 2)}…${value.slice(-2)}`
}

function sum(values: string[]): string {
  return values.length ? values.join(', ') : '—'
}

function messageEndpoint(message: IdentityMessage): string {
  return `${message.host}${message.path}`
}

function flowIssueCount(flow: IdentityFlow, severity?: IdentitySeverity): number {
  return flow.issues.filter((issue) => !severity || issue.severity === severity).length
}

function messageIssues(analysis: IdentityAnalysis, message: IdentityMessage): IdentityIssue[] {
  return analysis.issues.filter((issue) => issue.entryIds.includes(message.entryId))
}

function StatementList({ lines }: { lines: string[] }): React.ReactElement {
  return (
    <ul className="identity-explanations">
      {lines.map((line, index) => <li key={`${line}-${index}`}>{line}</li>)}
    </ul>
  )
}

function SamlFields({
  message,
  revealSensitive,
}: {
  message: SamlMessage
  revealSensitive: boolean
}): React.ReactElement {
  const fields: Array<[string, string]> = []
  if (message.binding !== 'unknown') fields.push(['Binding', `HTTP ${message.binding === 'post' ? 'POST' : 'Redirect'}`])
  if (message.compression !== 'unknown') fields.push(['Decoding', message.compression === 'none' ? 'Base64 only' : message.compression === 'raw-deflate' ? 'Base64 + raw DEFLATE' : 'Base64 + zlib DEFLATE'])
  if (message.id) fields.push(['ID', message.id])
  if (message.issuer) fields.push(['Issuer (entityID)', message.issuer])
  if (message.destination) fields.push(['Destination', message.destination])
  if (message.acsUrl) fields.push(['Assertion Consumer Service', message.acsUrl])
  if (message.protocolBinding) fields.push(['Protocol binding', message.protocolBinding])
  if (message.inResponseTo) fields.push(['InResponseTo', message.inResponseTo])
  if (message.relayState) fields.push(['RelayState', message.relayState])
  if (message.statusCode) fields.push(['Status', `${message.statusCode.split(':').pop() ?? message.statusCode}${message.statusMessage ? ` — ${message.statusMessage}` : ''}`])
  if (message.subStatusCode) fields.push(['Sub-status', message.subStatusCode.split(':').pop() ?? message.subStatusCode])
  if (message.nameId) fields.push(['NameID', maskValue(message.nameId, revealSensitive)])
  if (message.nameIdFormat) fields.push(['NameID format', message.nameIdFormat])
  if (message.sessionIndex) fields.push(['SessionIndex', message.sessionIndex])
  if (message.authnInstant) fields.push(['AuthnInstant', message.authnInstant])
  if (message.authnContextClassRef) fields.push(['Authn context', message.authnContextClassRef])
  if (message.authnContextDeclRef) fields.push(['Authn context declaration', message.authnContextDeclRef])
  if (message.audiences.length) fields.push(['Audience', sum(message.audiences)])
  if (message.notBefore) fields.push(['NotBefore', message.notBefore])
  if (message.notOnOrAfter) fields.push(['NotOnOrAfter', message.notOnOrAfter])
  if (message.subjectConfirmationMethod) fields.push(['Subject confirmation', message.subjectConfirmationMethod])
  if (message.subjectRecipient) fields.push(['Subject recipient', message.subjectRecipient])
  if (message.subjectInResponseTo) fields.push(['Subject InResponseTo', message.subjectInResponseTo])
  if (message.attributes.length) {
    fields.push([
      'Attributes',
      message.attributes
        .map((attribute) => `${attribute.name}: ${attribute.values.map((value) => maskValue(value, revealSensitive)).join(', ')}`)
        .join(' | '),
    ])
  }
  if (message.hasEncryptedAssertion) fields.push(['EncryptedAssertion', 'yes — plaintext assertion not available'])
  if (message.assertionCount) fields.push(['Assertions', String(message.assertionCount)])
  if (message.signature) {
    fields.push(['XML signature', `${message.signature.method?.split('#').pop() ?? 'present'}${message.signature.certificate ? ' · embedded certificate' : ''} (not verified)`])
  } else if (message.querySignature?.signaturePresent) {
    fields.push(['Query signature', `${message.querySignature.sigAlg ?? 'present'} (not verified)`])
  }
  if (message.decodeError) fields.push(['Decode error', message.decodeError])
  return (
    <>
      <dl className="identity-fields">
        {fields.map(([label, value]) => (
          <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
        ))}
      </dl>
      {message.xml ? (
        <details className="identity-raw">
          <summary>Decoded SAML XML</summary>
          {revealSensitive ? (
            <pre className="code-preview small-code">{message.xml}</pre>
          ) : (
            <p className="muted small">Enable <strong>Reveal secrets</strong> to inspect the decoded XML, which can contain identity attributes and personal data.</p>
          )}
        </details>
      ) : null}
    </>
  )
}

function OidcClaims({ token, revealSensitive }: { token: OidcJwt; revealSensitive: boolean }): React.ReactElement {
  if (token.decodeError) return <p className="muted small">ID token error: {token.decodeError}</p>
  const payload = token.payload
  const header = token.header
  const fields: Array<[string, string]> = []
  if (typeof header.alg === 'string') fields.push(['JWT alg', header.alg])
  if (typeof header.kid === 'string') fields.push(['JWT kid', header.kid])
  if (typeof payload.iss === 'string') fields.push(['iss', payload.iss])
  if (typeof payload.sub === 'string') fields.push(['sub', maskValue(payload.sub, revealSensitive)])
  if (payload.aud !== undefined) fields.push(['aud', Array.isArray(payload.aud) ? payload.aud.join(', ') : String(payload.aud)])
  if (typeof payload.exp === 'number') fields.push(['exp', new Date(payload.exp * 1000).toISOString()])
  if (typeof payload.iat === 'number') fields.push(['iat', new Date(payload.iat * 1000).toISOString()])
  if (typeof payload.nonce === 'string') fields.push(['nonce', maskValue(payload.nonce, revealSensitive)])
  if (typeof payload.azp === 'string') fields.push(['azp', payload.azp])
  if (typeof payload.at_hash === 'string') fields.push(['at_hash', 'present'])
  if (typeof payload.acr === 'string') fields.push(['acr', payload.acr])
  if (Array.isArray(payload.amr)) fields.push(['amr', payload.amr.map(String).join(', ')])
  if (typeof payload.email === 'string') fields.push(['email', maskValue(payload.email, revealSensitive)])
  if (typeof payload.name === 'string') fields.push(['name', maskValue(payload.name, revealSensitive)])
  fields.push(['Signature segment', token.signaturePresent ? 'present — not cryptographically verified' : 'missing'])
  return (
    <dl className="identity-fields">
      {fields.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
    </dl>
  )
}

function OidcFields({
  message,
  revealSensitive,
}: {
  message: NonNullable<IdentityMessage['oidc']>
  revealSensitive: boolean
}): React.ReactElement {
  const fields: Array<[string, string]> = []
  if (message.clientId) fields.push(['client_id', message.clientId])
  if (message.redirectUri) fields.push(['redirect_uri', message.redirectUri])
  if (message.responseType) fields.push(['response_type', message.responseType])
  if (message.responseMode) fields.push(['response_mode', message.responseMode])
  if (message.scope) fields.push(['scope', message.scope])
  if (message.state) fields.push(['state', maskValue(message.state, revealSensitive)])
  if (message.nonce) fields.push(['nonce', maskValue(message.nonce, revealSensitive)])
  if (message.code) fields.push(['code', maskValue(message.code, revealSensitive)])
  if (message.codeChallenge) fields.push(['PKCE challenge', `${message.codeChallenge}${message.codeChallengeMethod ? ` (${message.codeChallengeMethod})` : ''}`])
  if (message.grantType) fields.push(['grant_type', message.grantType])
  if (message.error) fields.push(['error', `${message.error}${message.errorDescription ? ` — ${message.errorDescription}` : ''}`])
  if (message.tokenType) fields.push(['token_type', message.tokenType])
  if (message.expiresIn !== null) fields.push(['expires_in', `${message.expiresIn}s`])
  if (message.hasAccessToken) fields.push(['access_token', 'present in response'])
  if (message.hasRefreshToken) fields.push(['refresh_token', 'present in response'])
  if (message.hasClientSecret) fields.push(['client_secret', 'present in request body'])
  if (message.hasClientAssertion) fields.push(['client_assertion', 'present in request'])
  if (message.issuer) fields.push(['issuer', message.issuer])
  if (message.discovery) {
    const d = message.discovery
    if (d.authorizationEndpoint) fields.push(['authorization_endpoint', d.authorizationEndpoint])
    if (d.tokenEndpoint) fields.push(['token_endpoint', d.tokenEndpoint])
    if (d.userinfoEndpoint) fields.push(['userinfo_endpoint', d.userinfoEndpoint])
    if (d.jwksUri) fields.push(['jwks_uri', d.jwksUri])
    if (d.responseTypesSupported.length) fields.push(['response_types_supported', d.responseTypesSupported.join(', ')])
    if (d.codeChallengeMethodsSupported.length) fields.push(['code_challenge_methods_supported', d.codeChallengeMethodsSupported.join(', ')])
    if (d.idTokenSigningAlgs.length) fields.push(['id_token_signing_alg_values_supported', d.idTokenSigningAlgs.join(', ')])
  }
  return (
    <>
      <dl className="identity-fields">
        {fields.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
      </dl>
      {message.idToken ? (
        <div className="identity-token">
          <h4>ID token</h4>
          <OidcClaims token={message.idToken} revealSensitive={revealSensitive} />
        </div>
      ) : null}
    </>
  )
}

function IdentityMessageCard({
  message,
  analysis,
  revealSensitive,
  onOpenEntry,
}: {
  message: IdentityMessage
  analysis: IdentityAnalysis
  revealSensitive: boolean
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  const issues = messageIssues(analysis, message)
  const explanation = message.saml?.explanation ?? message.oidc?.explanation ?? []
  return (
    <article className="identity-message">
      <div className="identity-message-head">
        <Badge tone={protocolTone(message.protocol)}>{protocolLabel(message.protocol)}</Badge>
        <Badge tone="neutral">{kindLabel(message.kind)}</Badge>
        <span className="mono small">{message.timestampLabel ?? formatTime(message.timestampMs)}</span>
        <button type="button" className="table-link" onClick={() => onOpenEntry(message.entryId)}>
          <span className="table-host">{messageEndpoint(message)}</span>
          <span className="table-path">request #{message.entryId + 1}</span>
        </button>
        <span className="identity-message-status">
          <MethodBadge method={message.method} />
          <StatusBadge status={message.status} />
        </span>
      </div>
      {explanation.length > 0 ? <StatementList lines={explanation} /> : null}
      {message.saml ? <SamlFields message={message.saml} revealSensitive={revealSensitive} /> : null}
      {message.oidc ? <OidcFields message={message.oidc} revealSensitive={revealSensitive} /> : null}
      {issues.length > 0 ? (
        <div className="identity-message-issues">
          {issues.map((issue) => (
            <span key={issue.id} title={issue.title}>
              <Badge tone={severityTone(issue.severity)}>{issue.severity}: {issue.code}</Badge>
            </span>
          ))}
        </div>
      ) : null}
    </article>
  )
}

function FlowCard({
  flow,
  analysis,
  onOpenEntry,
}: {
  flow: IdentityFlow
  analysis: IdentityAnalysis
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  return (
    <article className="identity-flow">
      <div className="identity-flow-head">
        <div>
          <div className="identity-flow-title">
            <Badge tone={protocolTone(flow.protocol)}>{protocolLabel(flow.protocol)}</Badge>
            <Badge tone={outcomeTone(flow.outcome)}>{flow.outcome}</Badge>
            <strong>{flow.title}</strong>
          </div>
          <p className="muted small">
            {flow.participants.join(' → ') || 'No participants detected'}
            {flow.durationMs !== null ? ` · ${formatDuration(flow.durationMs)}` : ''}
            {flowIssueCount(flow, 'critical') > 0 ? ` · ${flowIssueCount(flow, 'critical')} critical` : ''}
            {flowIssueCount(flow, 'warning') > 0 ? ` · ${flowIssueCount(flow, 'warning')} warning` : ''}
          </p>
        </div>
        <div className="identity-correlation">
          {flow.correlation.clientId ? <Badge tone="neutral">client {flow.correlation.clientId}</Badge> : null}
          {flow.correlation.state ? <Badge tone="neutral">state {maskValue(flow.correlation.state, false)}</Badge> : null}
          {flow.correlation.nonce ? <Badge tone="neutral">nonce {maskValue(flow.correlation.nonce, false)}</Badge> : null}
          {flow.correlation.requestId ? <Badge tone="neutral">request ID {flow.correlation.requestId}</Badge> : null}
          {flow.correlation.inResponseTo ? <Badge tone="neutral">answers {flow.correlation.inResponseTo}</Badge> : null}
          {flow.correlation.relayState ? <Badge tone="neutral">RelayState {maskValue(flow.correlation.relayState, false)}</Badge> : null}
          {flow.correlation.issuer ? <Badge tone="neutral">issuer {flow.correlation.issuer}</Badge> : null}
        </div>
      </div>
      <ol className="identity-steps">
        {flow.messages.map((message) => (
          <li key={message.id}>
            <span className="mono small">{message.timestampLabel ?? formatTime(message.timestampMs)}</span>
            <Badge tone={protocolTone(message.protocol)}>{kindLabel(message.kind)}</Badge>
            <MethodBadge method={message.method} />
            <StatusBadge status={message.status} />
            <span className="identity-step-title">{messageEndpoint(message)}</span>
            <button type="button" className="text-button" onClick={() => onOpenEntry(message.entryId)}>
              Open request
            </button>
          </li>
        ))}
      </ol>
      {flow.issues.length > 0 ? (
        <div className="identity-flow-issues">
          {flow.issues.map((issue) => (
            <span key={issue.id}>
              <Badge tone={severityTone(issue.severity)}>{issue.severity}</Badge> {issue.title}
            </span>
          ))}
        </div>
      ) : null}
      <div className="identity-flow-meta muted small">
        {analysis.messages.filter((message) => flow.messages.some((item) => item.id === message.id)).length} decoded message(s)
      </div>
    </article>
  )
}

export function IdentityView({
  document,
  onOpenEntry,
  revealSensitive,
}: {
  document: HarDocument
  onOpenEntry: (id: number) => void
  revealSensitive: boolean
}): React.ReactElement {
  const [analysis, setAnalysis] = useState<IdentityAnalysis | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [protocolFilter, setProtocolFilter] = useState<ProtocolFilter>('all')

  useEffect(() => {
    let cancelled = false
    void analyzeIdentity(document)
      .then((result) => {
        if (!cancelled) setAnalysis(result)
      })
      .catch((reason: unknown) => {
        if (!cancelled) setError(reason instanceof Error ? reason.message : 'Could not analyze identity flows.')
      })
    return () => {
      cancelled = true
    }
  }, [document])

  const flows = useMemo(
    () => (analysis ? analysis.flows.filter((flow) => protocolFilter === 'all' || flow.protocol === protocolFilter) : []),
    [analysis, protocolFilter],
  )
  const messages = useMemo(
    () => (analysis ? analysis.messages.filter((message) => protocolFilter === 'all' || message.protocol === protocolFilter) : []),
    [analysis, protocolFilter],
  )
  const issues = useMemo(() => {
    if (!analysis) return []
    if (protocolFilter === 'all') return analysis.issues
    const flowIds = new Set(analysis.flows.filter((flow) => flow.protocol === protocolFilter).flatMap((flow) => flow.issues.map((issue) => issue.id)))
    return analysis.issues.filter((issue) => flowIds.has(issue.id))
  }, [analysis, protocolFilter])

  if (error) {
    return (
      <div className="view-stack">
        <div className="view-title"><div><span className="eyebrow-small">identity &amp; SSO diagnostics</span><h1>Identity</h1></div></div>
        <Card><p className="notice notice-warn compact-notice"><Icon name="alert" size={15} /> {error}</p></Card>
      </div>
    )
  }

  if (!analysis) {
    return (
      <div className="view-stack">
        <div className="view-title">
          <div>
            <span className="eyebrow-small">identity &amp; SSO diagnostics</span>
            <h1>Identity</h1>
            <p>Decoding SAML, OpenID Connect and OAuth 2 messages from the capture…</p>
          </div>
        </div>
        <Card><p className="muted">Decoding SAML XML, Redirect deflate payloads, OIDC parameters and JWT claims locally.</p></Card>
      </div>
    )
  }

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">identity &amp; SSO diagnostics</span>
          <h1>Identity</h1>
          <p>
            Decode SAML requests and responses, OpenID Connect/OAuth 2 authorization and token messages, inspect JWT claims and follow SSO flows.
          </p>
        </div>
        <div className="view-title-meta">
          <Badge tone="accent"><Icon name="lock" size={12} /> local only</Badge>
          <Badge tone="warn">signatures decoded, not verified</Badge>
        </div>
      </div>

      <div className="notice notice-info compact-notice">
        <Icon name="info" size={15} />
        <span>
          XML signatures, Redirect query signatures and JWT signatures are decoded for inspection, not cryptographically verified in the browser.
          Validate them at the SP, gateway or IdP. Enable <strong>Reveal secrets</strong> only when you need raw XML, attributes or token values.
        </span>
      </div>

      <div className="metric-grid metric-grid-5">
        <Metric label="SAML messages" value={formatNumber(analysis.counts.saml)} sub="requests + responses" icon="shield" tone={analysis.counts.saml > 0 ? 'default' : 'default'} />
        <Metric label="OIDC messages" value={formatNumber(analysis.counts.oidc)} sub="OpenID Connect" icon="lock" />
        <Metric label="OAuth 2 messages" value={formatNumber(analysis.counts.oauth2)} sub="non-OIDC or inferred" icon="layers" />
        <Metric label="Flows" value={formatNumber(analysis.counts.flows)} sub="request → response groups" icon="activity" />
        <Metric label="Diagnostics" value={formatNumber(analysis.counts.critical + analysis.counts.warning)} sub={`${analysis.counts.critical} critical · ${analysis.counts.warning} warning · ${analysis.counts.info} info`} icon="diagnostics" tone={analysis.counts.critical > 0 ? 'bad' : analysis.counts.warning > 0 ? 'warn' : 'good'} />
      </div>

      <div className="identity-protocol-filter" role="group" aria-label="Identity protocol filter">
        {(['all', 'saml', 'oidc', 'oauth2'] as ProtocolFilter[]).map((protocol) => (
          <button
            key={protocol}
            type="button"
            className={`button button-sm ${protocolFilter === protocol ? 'button-primary' : 'button-quiet'}`}
            onClick={() => setProtocolFilter(protocol)}
            aria-pressed={protocolFilter === protocol}
          >
            {protocol === 'all' ? 'All protocols' : protocolLabel(protocol)}
          </button>
        ))}
      </div>

      {analysis.messages.length === 0 ? (
        <Card>
          <EmptyPanel
            title="No SAML or OpenID Connect messages detected"
            description="Import a HAR captured with Preserve log enabled. SAML Redirect binding uses SAMLRequest/SAMLResponse query parameters; POST binding uses form fields; OIDC uses authorize/token endpoints, callbacks with code/state/id_token and .well-known/openid-configuration."
            icon="shield"
          >
            <div className="identity-capture-hints">
              <span><Badge tone="neutral">SAML</Badge> SAMLRequest / SAMLResponse in query or form body</span>
              <span><Badge tone="neutral">OIDC</Badge> client_id + response_type + redirect_uri + state/nonce</span>
              <span><Badge tone="neutral">OIDC</Badge> POST /token with grant_type and id_token</span>
            </div>
          </EmptyPanel>
        </Card>
      ) : (
        <>
          <Card>
            <SectionHeading
              title="Identity flow diagnostics"
              subtitle="Deterministic checks for SAML status, audiences, time windows, signatures, OIDC state/nonce, PKCE, tokens and JWT claims."
              icon="diagnostics"
              actions={<Badge tone={analysis.counts.critical > 0 ? 'bad' : analysis.counts.warning > 0 ? 'warn' : 'good'}>{issues.length} checks</Badge>}
            />
            {issues.length === 0 ? (
              <p className="muted">No identity diagnostics were raised for the detected flows.</p>
            ) : (
              <div className="identity-issues">
                {issues.slice(0, 200).map((issue) => {
                  const flow = analysis.flows.find((item) => item.issues.some((candidate) => candidate.id === issue.id))
                  return (
                    <article className={`identity-issue identity-issue-${issue.severity}`} key={issue.id}>
                      <div className="identity-issue-head">
                        <Badge tone={severityTone(issue.severity)}>{issue.severity}</Badge>
                        <strong>{issue.title}</strong>
                        {flow ? <span className="muted small">{flow.title}</span> : null}
                      </div>
                      <p>{issue.detail}</p>
                      <div className="evidence-explanation">
                        <div><span>Why it matters</span><p>{issue.why}</p></div>
                        <div><span>What to check next</span><p>{issue.next}</p></div>
                      </div>
                      {issue.entryIds.length > 0 ? (
                        <div className="inline-actions">
                          {issue.entryIds.slice(0, 3).map((entryId) => (
                            <button type="button" className="text-button" key={entryId} onClick={() => onOpenEntry(entryId)}>
                              Open request #{entryId + 1}
                            </button>
                          ))}
                        </div>
                      ) : null}
                    </article>
                  )
                })}
              </div>
            )}
          </Card>

          <Card>
            <SectionHeading
              title="Identity flows"
              subtitle="Requests grouped into SAML SSO/logout or OIDC/OAuth authorization flows by request ID, InResponseTo, RelayState, state, nonce and code."
              icon="layers"
              actions={<Badge tone="neutral">{flows.length} flow{flows.length === 1 ? '' : 's'}</Badge>}
            />
            {flows.length === 0 ? (
              <p className="muted">No flows match this protocol filter.</p>
            ) : (
              <div className="identity-flow-list">
                {flows.slice(0, 100).map((flow) => (
                  <FlowCard key={flow.id} flow={flow} analysis={analysis} onOpenEntry={onOpenEntry} />
                ))}
              </div>
            )}
          </Card>

          <Card>
            <SectionHeading
              title="Decoded identity messages"
              subtitle="SAML XML and Redirect deflate payloads, OIDC/OAuth parameters, discovery metadata and JWT claims with plain-language explanations."
              icon="code"
              actions={<Badge tone="neutral">{messages.length} message{messages.length === 1 ? '' : 's'}</Badge>}
            />
            {messages.length === 0 ? (
              <p className="muted">No messages match this protocol filter.</p>
            ) : (
              <div className="identity-message-list">
                {messages.slice(0, 200).map((message) => (
                  <IdentityMessageCard
                    key={message.id}
                    message={message}
                    analysis={analysis}
                    revealSensitive={revealSensitive}
                    onOpenEntry={onOpenEntry}
                  />
                ))}
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  )
}

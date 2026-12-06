import { useMemo } from 'react'
import type { Analysis } from '../lib/analysis/types'
import { formatNumber, formatPercent, formatDuration } from '../lib/format'
import {
  Badge,
  Card,
  EmptyPanel,
  Metric,
  ScoreBreakdown,
  ScoreRing,
  SectionHeading,
  SeverityBadge,
} from './ui'
import { Icon } from './Icons'

const LOCATION_LABELS: Record<string, string> = {
  'request-header': 'request header',
  'response-header': 'response header',
  cookie: 'cookie',
  query: 'query',
  'request-body': 'request body',
  'response-body': 'response body',
  url: 'URL',
}

function secretKinds(analysis: Analysis): Array<{
  kind: string
  label: string
  severity: 'critical' | 'warning' | 'info'
  category: string
  count: number
}> {
  return Object.entries(analysis.security.secrets.kindCounts)
    .map(([kind, value]) => ({ kind, ...value }))
    .sort((a, b) => {
      const order = { critical: 0, warning: 1, info: 2 }
      return order[a.severity] - order[b.severity] || b.count - a.count
    })
}

export function SecurityView({
  analysis,
  onOpenEntry,
  onExport,
  revealSensitive,
  onRevealSensitiveChange,
}: {
  analysis: Analysis
  onOpenEntry: (id: number) => void
  onExport: () => void
  revealSensitive: boolean
  onRevealSensitiveChange: (value: boolean) => void
}): React.ReactElement {
  const security = analysis.security
  const secrets = security.secrets
  const kinds = useMemo(() => secretKinds(analysis), [analysis])
  const sampleFindings = secrets.findings.slice(0, 30)
  const expiredJwts = secrets.findings.filter((finding) => finding.jwt?.expired === true)
  const algorithmNone = secrets.findings.filter((finding) => finding.jwt?.algorithmNone === true)
  const criticalKinds = kinds.filter((kind) => kind.severity === 'critical')
  const missingDocs = security.documents === 0

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">capture security review</span>
          <h1>Security</h1>
          <p>Secrets, transport, cookie hygiene, response headers and browser-visible exposure.</p>
        </div>
        <div className="view-title-meta">
          <button
            type="button"
            className={`button button-sm ${revealSensitive ? 'reveal-toggle reveal-toggle-active' : 'button-quiet'}`}
            onClick={() => onRevealSensitiveChange(!revealSensitive)}
            aria-pressed={revealSensitive}
          >
            <Icon name={revealSensitive ? 'eyeOff' : 'eye'} size={15} />
            {revealSensitive ? 'Mask secrets' : 'Reveal secrets'}
          </button>
          <button type="button" className="button button-primary" onClick={onExport}>
            <Icon name="shield" size={16} /> Redact &amp; export
          </button>
        </div>
      </div>

      <div className={`security-banner ${revealSensitive ? 'security-banner-revealed' : ''}`}>
        <span className="security-banner-icon">
          <Icon name={revealSensitive ? 'eye' : 'lock'} size={20} />
        </span>
        <div>
          <strong>
            {revealSensitive
              ? 'Sensitive values are unmasked in this tab.'
              : 'This file is processed entirely in your browser.'}
          </strong>
          <p>
            {revealSensitive
              ? 'Headers, cookies, tokens, PII and body previews are visible. Do not screen-share, screenshot or export this state. Redacted reports and HAR exports remain redacted.'
              : 'No capture data, secret or URL leaves this tab. Network access is blocked by the production CSP. Use “Reveal secrets” to unmask every value in this tab; reload returns to protected mode.'}
          </p>
        </div>
        <Badge tone={revealSensitive ? 'bad' : 'accent'}>{revealSensitive ? 'unmasked' : 'offline'}</Badge>
      </div>

      <div className="security-top-grid">
        <Card className="security-score-card">
          <div className="diagnostics-score-main">
            <ScoreRing score={analysis.scores.security} size={132} label="security" />
            <div>
              <h2>Security posture</h2>
              <p>
                {security.documents > 0
                  ? `${security.documents} HTML document responses reviewed for headers and cookie policy.`
                  : 'No HTML document responses were captured; header checks are skipped.'}
              </p>
              <div className="severity-counts">
                <span className="severity-count critical"><strong>{secrets.severityCounts.critical}</strong> critical</span>
                <span className="severity-count warning"><strong>{secrets.severityCounts.warning}</strong> warnings</span>
                <span className="severity-count info"><strong>{secrets.severityCounts.info}</strong> inventory</span>
              </div>
            </div>
          </div>
          <ScoreBreakdown scores={analysis.scores} />
          <p className="muted small">
            A HAR cannot prove TLS certificate validity, server-side authorization or actual browser CSP enforcement.
          </p>
        </Card>

        <Card>
          <SectionHeading
            title="Sensitive data inventory"
            subtitle={revealSensitive ? 'Raw values are visible in this session.' : 'Masked detections only. Use Reveal secrets to inspect raw values.'}
            icon={revealSensitive ? 'eye' : 'eyeOff'}
          />
          <div className="security-metrics">
            <Metric label="Auth headers" value={formatNumber(secrets.kindCounts['authorization-header']?.count ?? 0)} sub="Authorization / Proxy-Authorization" icon="lock" tone={secrets.severityCounts.critical > 0 ? 'bad' : 'default'} />
            <Metric label="Tokens / keys" value={formatNumber((secrets.kindCounts['jwt']?.count ?? 0) + (secrets.kindCounts['github-token']?.count ?? 0) + (secrets.kindCounts['aws-access-key']?.count ?? 0) + (secrets.kindCounts['private-key']?.count ?? 0) + (secrets.kindCounts['stripe-key']?.count ?? 0) + (secrets.kindCounts['google-api-key']?.count ?? 0) + (secrets.kindCounts['slack-token']?.count ?? 0))} sub={`${expiredJwts.length} expired JWT samples`} icon="code" tone={criticalKinds.length > 0 ? 'bad' : 'default'} />
            <Metric label="Session cookies" value={formatNumber(secrets.kindCounts['session-cookie']?.count ?? 0)} sub="request + Set-Cookie samples" icon="cookie" />
            <Metric label="PII patterns" value={formatNumber(secrets.pii.emails + secrets.pii.cards + secrets.pii.ssns)} sub={`${secrets.pii.emails} email · ${secrets.pii.cards} card · ${secrets.pii.ssns} SSN`} icon="file" tone={secrets.pii.cards + secrets.pii.ssns > 0 ? 'bad' : 'default'} />
          </div>
          {secrets.truncatedEntries > 0 ? (
            <div className="notice notice-warn compact-notice">
              <Icon name="alert" size={15} />
              <span>{secrets.truncatedEntries} body sample(s) exceeded the 1 MB scan window. Treat the whole capture as sensitive.</span>
            </div>
          ) : null}
        </Card>
      </div>

      <div className="security-metrics-row">
        <Metric label="HTTPS requests" value={formatNumber(security.transport.httpsRequests)} sub={`${security.transport.httpRequests} plaintext`} icon="shield" tone={security.transport.httpRequests > 0 ? 'bad' : 'good'} />
        <Metric label="Mixed content" value={formatNumber(security.transport.mixedContentEntries)} sub={`${security.transport.activeMixedContentEntries} active`} icon="globe" tone={security.transport.activeMixedContentEntries > 0 ? 'bad' : 'good'} />
        <Metric label="Credentialed HTTP" value={formatNumber(security.transport.sensitiveOverHttp)} sub="auth/cookies/secrets over HTTP" icon="lock" tone={security.transport.sensitiveOverHttp > 0 ? 'bad' : 'good'} />
        <Metric label="CORS wildcard" value={formatNumber(security.corsWildcard.length)} sub={`${security.corsCredentialsWildcard} with credentials`} icon="code" tone={security.corsCredentialsWildcard > 0 ? 'bad' : security.corsWildcard.length > 0 ? 'warn' : 'good'} />
        <Metric label="Basic auth" value={formatNumber(security.basicAuth)} sub="base64 is not encryption" icon="terminal" tone={security.basicAuth > 0 ? 'warn' : 'good'} />
      </div>

      <div className="security-two-col">
        <Card>
          <SectionHeading title="Response header coverage" subtitle="HTML document responses with successful status." icon="shield" />
          {missingDocs ? (
            <EmptyPanel title="No HTML documents" description="Header coverage only applies to document responses. APIs and assets are evaluated separately." icon="file" />
          ) : (
            <div className="coverage-list">
              {security.headers.map((header) => (
                <div className="coverage-row" key={header.key}>
                  <div className="coverage-head">
                    <span>
                      <strong>{header.label}</strong>
                      <small>{header.description}</small>
                    </span>
                    <span className="coverage-numbers">
                      {header.present}/{header.total} <Badge tone={header.weak > 0 ? 'warn' : header.present === header.total ? 'good' : 'bad'}>{header.weak > 0 ? `${header.weak} weak` : formatPercent(header.rate)}</Badge>
                    </span>
                  </div>
                  <div className="coverage-track">
                    <span className={`coverage-fill ${header.present === header.total && header.weak === 0 ? 'good' : header.present > 0 ? 'warn' : 'bad'}`} style={{ width: `${header.rate * 100}%` }} />
                  </div>
                </div>
              ))}
            </div>
          )}
          <div className="inset-card">
            <h4><Icon name="code" size={14} /> CSP details</h4>
            <div className="mini-facts">
              <span><strong>{security.csp.present}</strong> present</span>
              <span><strong>{security.csp.missing}</strong> missing</span>
              <span><strong>{security.csp.reportOnly}</strong> report-only</span>
              <span><strong>{security.csp.unsafeInline}</strong> unsafe-inline</span>
              <span><strong>{security.csp.unsafeEval}</strong> unsafe-eval</span>
              <span><strong>{security.csp.wildcard}</strong> wildcard/data</span>
              <span><strong>{security.csp.missingObjectSrc}</strong> no object-src</span>
              <span><strong>{security.csp.missingFrameAncestors}</strong> no frame-ancestors</span>
            </div>
          </div>
          <div className="inset-card">
            <h4><Icon name="lock" size={14} /> HSTS details</h4>
            <div className="mini-facts">
              <span><strong>{security.hsts.present}</strong> present</span>
              <span><strong>{security.hsts.missing}</strong> missing</span>
              <span><strong>{security.hsts.weak}</strong> short max-age</span>
              <span><strong>{security.hsts.includeSubDomains}</strong> includeSubDomains</span>
              <span><strong>{security.hsts.preload}</strong> preload</span>
              <span><strong>{security.hsts.minMaxAge !== null ? formatDuration(security.hsts.minMaxAge * 1000) : 'n/a'}</strong> min max-age</span>
            </div>
          </div>
        </Card>

        <Card>
          <SectionHeading title="Cookie hygiene" subtitle="Set-Cookie definitions captured in responses. Missing attributes are flagged only when known." icon="cookie" />
          {security.cookies.length === 0 ? (
            <EmptyPanel title="No response cookies" description="No Set-Cookie cookies were captured. Request cookies may still exist in request details." icon="cookie" />
          ) : (
            <div className="table-scroll">
              <table className="data-table cookie-table">
                <thead>
                  <tr>
                    <th>Cookie</th>
                    <th>Scope</th>
                    <th className="numeric">Count</th>
                    <th>Flags</th>
                  </tr>
                </thead>
                <tbody>
                  {security.cookies.slice(0, 100).map((cookie) => (
                    <tr key={`${cookie.name}-${cookie.domain}-${cookie.path}`}>
                      <td>
                        <strong>{cookie.name}</strong>
                        {cookie.sensitive ? <span className="tag tag-third">sensitive</span> : null}
                        {cookie.session > 0 ? <span className="tag">session</span> : null}
                      </td>
                      <td className="cookie-scope">{cookie.domain}{cookie.path}</td>
                      <td className="numeric mono">{cookie.count}</td>
                      <td>
                        <div className="flag-row">
                          {cookie.attributesKnown === 0 ? <Badge tone="neutral">unknown</Badge> : null}
                          {cookie.missingSecure > 0 ? <Badge tone="bad">no Secure</Badge> : null}
                          {cookie.missingHttpOnly > 0 ? <Badge tone="bad">no HttpOnly</Badge> : null}
                          {cookie.missingSameSite > 0 ? <Badge tone="warn">no SameSite</Badge> : null}
                          {cookie.missingSecure === 0 && cookie.missingHttpOnly === 0 && cookie.missingSameSite === 0 && cookie.attributesKnown > 0 ? <Badge tone="good">flags set</Badge> : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {security.cookies.length > 100 ? (
            <p className="muted small">Showing 100 of {security.cookies.length} cookie definitions.</p>
          ) : null}
        </Card>
      </div>

      <Card>
        <SectionHeading
          title="Credential and secret detections"
          subtitle={
            revealSensitive
              ? 'Raw values are shown in this tab only. They are never included in safe reports or redacted HAR exports.'
              : 'Values are masked by default. Use the Reveal secrets control to inspect raw values locally.'
          }
          icon="code"
          actions={<Badge tone={secrets.severityCounts.critical > 0 ? 'bad' : 'neutral'}>{secrets.total} detections</Badge>}
        />
        {kinds.length === 0 ? (
          <EmptyPanel title="No credential patterns detected" description="The scanner found no known token/key patterns, auth headers or sensitive fields. This is not proof that the capture is safe to share." icon="check" />
        ) : (
          <div className="secret-grid">
            {kinds.slice(0, 12).map((kind) => (
              <div className="secret-kind" key={kind.kind}>
                <div className="secret-kind-head">
                  <SeverityBadge severity={kind.severity} />
                  <strong>{kind.label}</strong>
                  <span className="secret-kind-count">{formatNumber(kind.count)}</span>
                </div>
                <p>{kind.kind.replace(/-/g, ' ')} · {kind.category}</p>
                <div className="secret-samples">
                  {secrets.findings
                    .filter((finding) => finding.kind === kind.kind)
                    .slice(0, 2)
                    .map((finding) => (
                      <button
                        type="button"
                        className="secret-sample"
                        key={finding.id}
                        onClick={() => onOpenEntry(finding.entryId)}
                        title="Open the affected request"
                      >
                        <span>{LOCATION_LABELS[finding.location] ?? finding.location} · {finding.field}</span>
                        <code className={revealSensitive ? 'secret-raw' : ''} title={revealSensitive ? finding.rawValue : finding.maskedValue}>
                          {revealSensitive ? finding.rawValue : finding.maskedValue}
                        </code>
                      </button>
                    ))}
                </div>
              </div>
            ))}
          </div>
        )}
        {algorithmNone.length > 0 || expiredJwts.length > 0 ? (
          <div className="notice notice-warn compact-notice">
            <Icon name="alert" size={16} />
            <span>
              JWT observations: {algorithmNone.length} algorithm-none token sample(s), {expiredJwts.length} expired sample(s).
              Signature verification is not possible from the capture alone.
            </span>
          </div>
        ) : null}
      </Card>

      <div className="security-two-col">
        <Card>
          <SectionHeading
            title="Sample findings"
            subtitle={revealSensitive ? 'Maximum 30 raw samples, sorted by discovery.' : 'Maximum 30 masked samples, sorted by discovery.'}
            icon="list"
          />
          {sampleFindings.length === 0 ? (
            <p className="muted">No samples.</p>
          ) : (
            <div className="table-scroll">
              <table className="data-table compact-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Where</th>
                    <th>{revealSensitive ? 'Value (raw)' : 'Masked value'}</th>
                  </tr>
                </thead>
                <tbody>
                  {sampleFindings.map((finding) => (
                    <tr key={finding.id}>
                      <td><SeverityBadge severity={finding.severity} /></td>
                      <td>
                        <button type="button" className="table-link" onClick={() => onOpenEntry(finding.entryId)}>
                          {finding.label}
                        </button>
                        <small className="table-sub">{finding.hint ?? ''}</small>
                      </td>
                      <td className="mono small">{LOCATION_LABELS[finding.location] ?? finding.location} · {finding.field}</td>
                      <td>
                        <code className={revealSensitive ? 'secret-raw' : ''}>
                          {revealSensitive ? finding.rawValue : finding.maskedValue}
                        </code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card>
          <SectionHeading title="Browser-visible hardening" subtitle="Signals that are useful but not a full server audit." icon="shield" />
          <div className="hardening-list">
            <div>
              <span>Server banners</span>
              <strong>{security.serverDisclosure.server + security.serverDisclosure.poweredBy}</strong>
              <small>{security.serverDisclosure.samples.join(' · ') || 'none captured'}</small>
            </div>
            <div>
              <span>Cacheable + Set-Cookie</span>
              <strong>{security.cacheableWithSetCookie}</strong>
              <small>potential shared-cache risk</small>
            </div>
            <div>
              <span>Missing Content-Type</span>
              <strong>{security.missingContentType}</strong>
              <small>responses with bodies</small>
            </div>
            <div>
              <span>Basic auth</span>
              <strong>{security.basicAuth}</strong>
              <small>base64 is reversible</small>
            </div>
            <div>
              <span>Third-party cookies</span>
              <strong>{analysis.findings.find((finding) => finding.ruleId === 'privacy.third-party-cookies')?.evidence.count ?? 0}</strong>
              <small>requests with cookies</small>
            </div>
            <div>
              <span>Expired JWTs</span>
              <strong>{expiredJwts.length}</strong>
              <small>sample findings</small>
            </div>
          </div>
          {security.corsWildcard.length > 0 ? (
            <div className="inset-card">
              <h4><Icon name="code" size={14} /> CORS wildcard samples</h4>
              <ul className="compact-list">
                {security.corsWildcard.slice(0, 6).map((cors) => (
                  <li key={cors.entryId}>
                    <button type="button" className="table-link" onClick={() => onOpenEntry(cors.entryId)}>
                      {cors.origin || 'unknown origin'} → {cors.credentials ? 'credentials + wildcard' : 'wildcard'}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </Card>
      </div>

      <Card className="redaction-cta">
        <div className="redaction-cta-icon"><Icon name="shield" size={28} /></div>
        <div>
          <h2>Share the evidence, not the credentials</h2>
          <p>
            Build a sanitized HAR with auth headers, cookies, query values, PII and server IPs removed.
            Or export a Markdown/JSON/CSV report that never includes headers or bodies.
          </p>
        </div>
        <button type="button" className="button button-primary" onClick={onExport}>
          Open safe export <Icon name="arrowRight" size={16} />
        </button>
      </Card>

      <div className="limitations">
        <Icon name="info" size={16} />
        <p>
          <strong>Limitations:</strong> HAR records browser observations, not server internals. TLS certificate validity,
          HSTS enforcement, CSP execution, authorization policy and real user data exposure require server-side or
          browser-level review. Secret detection is pattern-based; unknown formats can be missed. Remove bodies
          entirely before sharing if you have any doubt.
        </p>
      </div>
    </div>
  )
}

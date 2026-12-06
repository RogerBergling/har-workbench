import { useMemo } from 'react'
import type { HarDocument } from '../lib/har/types'
import { simulateBrowserBehavior, type SimulationVerdict } from '../lib/simulators'
import { formatBytes, formatNumber } from '../lib/format'
import { sanitizeUrlForReport } from '../lib/url'
import { Badge, Card, Metric, SectionHeading } from './ui'
import { Icon } from './Icons'

function VerdictBadge({ verdict }: { verdict: SimulationVerdict }): React.ReactElement {
  const tone =
    verdict === 'pass'
      ? 'good'
      : verdict === 'fail'
        ? 'bad'
        : verdict === 'warn'
          ? 'warn'
          : 'neutral'
  return <Badge tone={tone}>{verdict}</Badge>
}

export function SimulatorsView({ document }: { document: HarDocument }): React.ReactElement {
  const report = useMemo(
    () => simulateBrowserBehavior(document.entries, document.primaryOrigin),
    [document.entries, document.primaryOrigin],
  )
  const cspFailures = report.csp.results.filter((result) => result.verdict === 'fail')
  const corsFailures = report.cors.results.filter((result) => result.verdict === 'fail')
  const cookieWarnings = report.cookies.issues.filter((issue) => issue.severity === 'warn')

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">browser policy lab</span>
          <h1>Simulators</h1>
          <p>Explain CORS, CSP, cookie-jar and cache behavior from the captured evidence.</p>
        </div>
        <div className="view-title-meta">
          <Badge tone="neutral">heuristic replay, not a browser</Badge>
        </div>
      </div>

      <div className="metric-grid metric-grid-4">
        <Metric label="CORS requests evaluated" value={formatNumber(report.cors.evaluated)} sub={`${report.cors.failures} fail · ${report.cors.warnings} warn`} icon="globe" tone={report.cors.failures > 0 ? 'bad' : 'good'} />
        <Metric label="CSP subresources" value={formatNumber(report.csp.subresourcesEvaluated)} sub={`${report.csp.violations} blocked · ${report.csp.documentsWithPolicy} docs with policy`} icon="shield" tone={report.csp.violations > 0 ? 'bad' : 'good'} />
        <Metric label="Cookie definitions" value={formatNumber(report.cookies.defined)} sub={`${report.cookies.sent} sent · ${report.cookies.neverSent} never observed sent`} icon="cookie" />
        <Metric label="Repeated URLs" value={formatNumber(report.cache.repeatedUrls)} sub={`${formatBytes(report.cache.possibleSavings)} potential transfer savings`} icon="database" tone={report.cache.possibleSavings > 0 ? 'warn' : 'good'} />
      </div>

      <Card>
        <SectionHeading title="CORS simulator" subtitle="Cross-origin XHR/fetch only. Preflight matching uses an OPTIONS request for the same URL." icon="globe" actions={<Badge tone={corsFailures.length > 0 ? 'bad' : 'good'}>{corsFailures.length} failures</Badge>} />
        {report.cors.results.length === 0 ? (
          <p className="muted">No cross-origin XHR/fetch requests with an Origin header were captured.</p>
        ) : (
          <div className="table-scroll table-tall">
            <table className="data-table">
              <thead><tr><th>Verdict</th><th>Request</th><th>Origin → target</th><th>ACAO</th><th>Reason</th></tr></thead>
              <tbody>
                {report.cors.results.slice(0, 200).map((result) => (
                  <tr key={result.entryId}>
                    <td><VerdictBadge verdict={result.verdict} /></td>
                    <td className="mono small">{result.method} <span title={result.url}>{sanitizeUrlForReport(result.url)}</span></td>
                    <td className="mono small">{result.origin} → {result.targetOrigin}</td>
                    <td className="mono small">{result.allowOrigin ?? '—'}{result.allowCredentials ? ' + credentials' : ''}</td>
                    <td className="small">{result.reasons.join(' ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted small">A pass here does not prove the server will accept future requests; it explains how the captured response headers interact with the captured Origin.</p>
      </Card>

      <Card>
        <SectionHeading title="CSP simulator" subtitle="Evaluates captured subresource URLs against the document’s script/style/img/font/connect/media directives." icon="shield" actions={<Badge tone={cspFailures.length > 0 ? 'bad' : 'good'}>{cspFailures.length} blocked</Badge>} />
        {report.csp.results.length === 0 ? (
          <p className="muted">No CSP-controlled subresources could be evaluated.</p>
        ) : (
          <div className="table-scroll table-tall">
            <table className="data-table">
              <thead><tr><th>Verdict</th><th>Directive</th><th>Resource</th><th>Reason</th></tr></thead>
              <tbody>
                {report.csp.results
                  .sort((a, b) => Number(b.verdict === 'fail') - Number(a.verdict === 'fail'))
                  .slice(0, 200)
                  .map((result) => (
                    <tr key={`${result.entryId}-${result.directive}`}>
                      <td><VerdictBadge verdict={result.verdict} /></td>
                      <td className="mono small">{result.directive}</td>
                      <td className="mono small" title={result.url}>{sanitizeUrlForReport(result.url)}</td>
                      <td className="small">{result.reason}</td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="muted small">The simulator matches URL sources and schemes only. Nonces, hashes, trusted types, inline script behavior and browser implementation differences are outside a HAR’s visibility.</p>
      </Card>

      <Card>
          <SectionHeading title="Cookie jar replay" subtitle="Tracks Set-Cookie definitions forward through the capture and checks later requests." icon="cookie" actions={<Badge tone={cookieWarnings.length > 0 ? 'warn' : 'good'}>{cookieWarnings.length} warnings</Badge>} />
          {report.cookies.cookies.length === 0 ? <p className="muted">No response cookies.</p> : (
            <div className="table-scroll table-tall">
              <table className="data-table">
                <thead><tr><th>Cookie</th><th>Domain / path</th><th className="numeric">Sent</th><th>Issues</th></tr></thead>
                <tbody>
                  {report.cookies.cookies.slice(0, 100).map((cookie) => (
                    <tr key={`${cookie.name}-${cookie.domain}-${cookie.path}`}>
                      <td><strong>{cookie.name}</strong></td>
                      <td className="mono small">{cookie.domain}{cookie.path}</td>
                      <td className="numeric mono">{cookie.sent}</td>
                      <td className="small">{cookie.issues.join('; ') || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {report.cookies.issues.length > 0 ? (
            <div className="inset-card">
              <h4><Icon name="alert" size={14} /> Cookie findings</h4>
              <ul className="compact-list">
                {report.cookies.issues.slice(0, 20).map((issue, index) => (
                  <li key={`${issue.entryId}-${issue.name}-${index}`}>
                    <Badge tone={issue.severity === 'warn' ? 'warn' : 'neutral'}>{issue.name}</Badge> {issue.message}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
      </Card>

      <Card>
          <SectionHeading title="Cache simulator" subtitle="Explains whether repeated URLs should have been reusable, revalidated or refetched." icon="database" actions={<Badge tone={report.cache.possibleSavings > 0 ? 'warn' : 'good'}>{formatBytes(report.cache.possibleSavings)} potential</Badge>} />
          {report.cache.results.length === 0 ? <p className="muted">No repeated URLs.</p> : (
            <div className="table-scroll table-tall">
              <table className="data-table">
                <thead><tr><th>Verdict</th><th>URL</th><th className="numeric">Reqs</th><th>Policy</th><th>Explanation</th></tr></thead>
                <tbody>
                  {report.cache.results.slice(0, 100).map((result) => (
                    <tr key={result.url}>
                      <td><VerdictBadge verdict={result.verdict} /></td>
                      <td className="mono small" title={result.url}>{sanitizeUrlForReport(result.url)}</td>
                      <td className="numeric mono">{result.requests}</td>
                      <td className="mono small">{result.policy}</td>
                      <td className="small">{result.explanation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="muted small">Potential savings is an estimate based only on captured repeats and headers; browser cache partitioning, private mode and eviction are not visible in HAR.</p>
      </Card>

      <p className="small-print">
        <Icon name="info" size={14} />
        These are explanatory simulations. Real CORS, CSP, cookie and cache decisions depend on browser version, redirects, partitioned storage, service workers and server state not represented in a HAR.
      </p>
    </div>
  )
}

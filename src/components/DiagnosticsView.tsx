import { useMemo, useState } from 'react'
import type { Analysis, Finding, FindingCategory, FindingSeverity } from '../lib/analysis/types'
import { formatDuration, formatNumber, formatPercent } from '../lib/format'
import {
  Badge,
  Card,
  CategoryBadge,
  CopyButton,
  EmptyPanel,
  ScoreBreakdown,
  ScoreRing,
  SectionHeading,
  SeverityBadge,
} from './ui'
import { Icon, type IconName } from './Icons'

const CATEGORIES: Array<{ value: 'all' | FindingCategory; label: string }> = [
  { value: 'all', label: 'All categories' },
  { value: 'reliability', label: 'Reliability' },
  { value: 'performance', label: 'Performance' },
  { value: 'security', label: 'Security' },
  { value: 'privacy', label: 'Privacy' },
  { value: 'caching', label: 'Caching' },
  { value: 'content', label: 'Content / capture' },
]

const CATEGORY_ICONS: Record<FindingCategory, IconName> = {
  reliability: 'zap',
  performance: 'activity',
  security: 'shield',
  privacy: 'eyeOff',
  caching: 'database',
  content: 'file',
}

function matchesFinding(finding: Finding, search: string): boolean {
  if (!search) return true
  const haystack = [
    finding.title,
    finding.summary,
    finding.impact,
    finding.recommendation,
    finding.category,
    ...finding.tags,
  ]
    .join(' ')
    .toLowerCase()
  return search.toLowerCase().split(/\s+/).filter(Boolean).every((term) => haystack.includes(term))
}

function FindingCard({
  finding,
  onOpenEntry,
}: {
  finding: Finding
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  return (
    <details className={`finding-card finding-${finding.severity}`}>
      <summary>
        <span className="finding-summary-main">
          <SeverityBadge severity={finding.severity} />
          <CategoryBadge category={finding.category} />
          <span className="finding-title">{finding.title}</span>
        </span>
        <span className="finding-summary-side">
          <span className="finding-count">{formatNumber(finding.evidence.count)} affected</span>
          <Icon name="chevronDown" size={16} className="details-caret" />
        </span>
      </summary>
      <div className="finding-body">
        <div className="finding-summary-text">
          <p>{finding.summary}</p>
          {finding.evidence.detail ? <p className="muted">{finding.evidence.detail}</p> : null}
        </div>
        <div className="finding-advice-grid">
          <div>
            <h4><Icon name="info" size={14} /> Why it matters</h4>
            <p>{finding.impact}</p>
          </div>
          <div>
            <h4><Icon name="diagnostics" size={14} /> What to try</h4>
            <p>{finding.recommendation}</p>
          </div>
        </div>
        {finding.evidence.sampleUrls.length > 0 ? (
          <div className="finding-evidence">
            <h4>Evidence</h4>
            <ul>
              {finding.evidence.sampleUrls.map((url, index) => (
                <li key={`${url}-${index}`}><code>{url}</code></li>
              ))}
            </ul>
            {finding.evidence.entryIds.length > 0 ? (
              <button
                type="button"
                className="text-button"
                onClick={() => {
                  const first = finding.evidence.entryIds[0]
                  if (first !== undefined) onOpenEntry(first)
                }}
              >
                Open first affected request <Icon name="arrowRight" size={13} />
              </button>
            ) : null}
          </div>
        ) : null}
        <div className="tag-row">
          {finding.tags.map((tag) => <span className="tag" key={tag}>{tag}</span>)}
        </div>
      </div>
    </details>
  )
}

export function DiagnosticsView({
  analysis,
  onOpenEntry,
}: {
  analysis: Analysis
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  const [severity, setSeverity] = useState<'all' | FindingSeverity>('all')
  const [category, setCategory] = useState<'all' | FindingCategory>('all')
  const [search, setSearch] = useState('')

  const filtered = useMemo(
    () =>
      analysis.findings.filter(
        (finding) =>
          (severity === 'all' || finding.severity === severity) &&
          (category === 'all' || finding.category === category) &&
          matchesFinding(finding, search),
      ),
    [analysis.findings, severity, category, search],
  )
  const counts = {
    critical: analysis.findings.filter((finding) => finding.severity === 'critical').length,
    warning: analysis.findings.filter((finding) => finding.severity === 'warning').length,
    info: analysis.findings.filter((finding) => finding.severity === 'info').length,
  }
  const triage = analysis.findings
    .filter((finding) => finding.severity !== 'info')
    .slice(0, 3)
  const copyTitles = analysis.findings
    .map((finding) => `[${finding.severity}] ${finding.title} (${finding.evidence.count} affected)`)
    .join('\n')

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">guided troubleshooting</span>
          <h1>Diagnostics</h1>
          <p>Rule-based findings with evidence, impact and concrete next steps.</p>
        </div>
        <div className="view-title-meta">
          <CopyButton text={copyTitles} label="Copy finding list" className="button button-quiet button-sm" />
        </div>
      </div>

      <div className="diagnostics-top">
        <Card className="diagnostics-score">
          <div className="diagnostics-score-main">
            <ScoreRing score={analysis.scores.overall} size={138} />
            <div>
              <h2>Overall health</h2>
              <p>
                {analysis.findings.length} finding{analysis.findings.length === 1 ? '' : 's'} from{' '}
                {analysis.findings.length + analysis.passedChecks.length} checks. The score is a triage aid,
                not a compliance certificate.
              </p>
              <div className="severity-counts">
                <span className="severity-count critical"><strong>{counts.critical}</strong> critical</span>
                <span className="severity-count warning"><strong>{counts.warning}</strong> warnings</span>
                <span className="severity-count info"><strong>{counts.info}</strong> notes</span>
              </div>
            </div>
          </div>
          <ScoreBreakdown scores={analysis.scores} />
        </Card>

        <Card className="triage-card">
          <SectionHeading title="Triage plan" subtitle="Work top-down; fix evidence before guessing." icon="sparkles" />
          {triage.length === 0 ? (
            <div className="all-clear">
              <span className="all-clear-icon"><Icon name="check" size={20} /></span>
              <div>
                <strong>No critical or warning issues</strong>
                <p>Review the notes and the passed checks. A clean rule engine cannot prove the app is healthy, so keep the capture context in mind.</p>
              </div>
            </div>
          ) : (
            <ol className="triage-list">
              {triage.map((finding, index) => (
                <li key={finding.id}>
                  <span className="triage-number">{index + 1}</span>
                  <div>
                    <div className="triage-title"><SeverityBadge severity={finding.severity} /> {finding.title}</div>
                    <p>{finding.recommendation}</p>
                  </div>
                </li>
              ))}
            </ol>
          )}
          <div className="triage-tip">
            <Icon name="book" size={15} />
            <span>
              Correlate the exact <code>startedDateTime</code>, host and request ID with server/proxy traces.
              Browser observations explain symptoms; they rarely prove the backend cause alone.
            </span>
          </div>
        </Card>
      </div>

      <Card className="toolbar-card">
        <div className="toolbar-row">
          <label className="search-field">
            <Icon name="search" size={16} />
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search findings, tags or advice…"
              aria-label="Search findings"
            />
          </label>
          <select value={category} onChange={(event) => setCategory(event.target.value as 'all' | FindingCategory)} aria-label="Finding category">
            {CATEGORIES.map((item) => <option value={item.value} key={item.value}>{item.label}</option>)}
          </select>
          <div className="filter-row filter-row-inline">
            {(['all', 'critical', 'warning', 'info'] as const).map((value) => (
              <button
                type="button"
                key={value}
                className={`filter-chip ${severity === value ? 'active' : ''}`}
                onClick={() => setSeverity(value)}
                aria-pressed={severity === value}
              >
                {value === 'all' ? `All (${analysis.findings.length})` : `${value} (${counts[value]})`}
              </button>
            ))}
          </div>
        </div>
      </Card>

      <div className="findings-list">
        {filtered.length === 0 ? (
          <Card>
            <EmptyPanel
              title={analysis.findings.length === 0 ? 'No findings — keep your guard up' : 'No findings match'}
              description={
                analysis.findings.length === 0
                  ? 'The built-in rules found no symptoms. This does not prove the app is healthy; inspect the request details, compare with a working capture, and check server-side telemetry.'
                  : 'Adjust the severity, category or search filters. The full rule result is still available.'
              }
              icon={analysis.findings.length === 0 ? 'check' : 'search'}
            />
          </Card>
        ) : (
          filtered.map((finding) => (
            <FindingCard key={finding.id} finding={finding} onOpenEntry={onOpenEntry} />
          ))
        )}
      </div>

      <div className="diagnostics-bottom">
        <Card>
          <SectionHeading title="Thresholds used" subtitle="Findings are explainable against these general-purpose budgets." icon="sliders" />
          <dl className="threshold-list">
            <div><dt>Slow request</dt><dd>{formatDuration(analysis.config.slowRequestMs)}</dd></div>
            <div><dt>Slow TTFB</dt><dd>{formatDuration(analysis.config.slowTtfbMs)}</dd></div>
            <div><dt>Slow download</dt><dd>{formatDuration(analysis.config.slowDownloadMs)}</dd></div>
            <div><dt>Slow DNS</dt><dd>{formatDuration(analysis.config.slowDnsMs)}</dd></div>
            <div><dt>Large response</dt><dd>{formatNumber(Math.round(analysis.config.largeResponseBytes / 1024))} KiB</dd></div>
            <div><dt>Page-weight budget</dt><dd>{formatNumber(Math.round(analysis.config.heavyPageBytes / 1024))} KiB</dd></div>
            <div><dt>Third-party share</dt><dd>{formatPercent(analysis.config.thirdPartyRatio)}</dd></div>
          </dl>
          <p className="muted">Replace these with product-specific budgets once you have baseline captures.</p>
        </Card>

        <Card>
          <SectionHeading
            title={`Passed checks (${analysis.passedChecks.length})`}
            subtitle="Coverage that did not produce a finding. Absence of evidence is not evidence of absence."
            icon="check"
          />
          <div className="passed-grid">
            {analysis.passedChecks.map((check) => (
              <div className="passed-item" key={check.id}>
                <span className={`passed-icon passed-${check.category}`}>
                  <Icon name={CATEGORY_ICONS[check.category]} size={15} />
                </span>
                <div>
                  <strong>{check.title}</strong>
                  <p>{check.description}</p>
                </div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <p className="small-print">
        <Icon name="info" size={14} />
        Findings are heuristics. Use the evidence links, request details and server telemetry before changing production behavior.
        <Badge tone="neutral">{analysis.findings.length + analysis.passedChecks.length} checks evaluated</Badge>
      </p>
    </div>
  )
}

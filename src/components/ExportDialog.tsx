import { useMemo, useState } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument } from '../lib/har/types'
import { DEFAULT_REDACTION_OPTIONS, type RedactionOptions } from '../lib/security/redact'
import {
  REDACTION_PROFILES,
  auditRedaction,
  auditSummary,
  profileFor,
} from '../lib/security/redactionAudit'
import { downloadText, reportBaseName } from '../lib/export'
import type { ExportKind } from '../lib/exportActions'
import { useExportEngine } from '../hooks/useExportEngine'
import { Badge, Modal } from './ui'
import { Icon } from './Icons'

interface OptionMeta {
  key: keyof RedactionOptions
  label: string
  description: string
  severity: 'strong' | 'normal'
}

const OPTIONS: OptionMeta[] = [
  {
    key: 'removeAuthHeaders',
    label: 'Remove authentication headers',
    description: 'Drops Authorization, Proxy-Authorization, API-key and CSRF token headers.',
    severity: 'strong',
  },
  {
    key: 'removeCookies',
    label: 'Remove cookies',
    description: 'Drops Cookie / Set-Cookie headers and empties both structured cookie arrays.',
    severity: 'strong',
  },
  {
    key: 'redactQueryValues',
    label: 'Redact all query values',
    description: 'Keeps parameter names and replaces every value with [redacted].',
    severity: 'strong',
  },
  {
    key: 'removeBodies',
    label: 'Remove request and response bodies',
    description: 'Strongest option. Replaces bodies with [redacted] and never carries binary content.',
    severity: 'strong',
  },
  {
    key: 'maskBodySecrets',
    label: 'Mask known secrets inside bodies',
    description: 'Replaces JWTs, keys, tokens and sensitive JSON/form fields when bodies are kept.',
    severity: 'normal',
  },
  {
    key: 'maskPersonalData',
    label: 'Mask personal data patterns',
    description: 'Masks emails, Luhn-valid card numbers and SSN-shaped values.',
    severity: 'normal',
  },
  {
    key: 'anonymizeHosts',
    label: 'Pseudonymize hostnames',
    description: 'Rewrites hosts to stable site-N.example names while preserving first/third-party relationships.',
    severity: 'normal',
  },
  {
    key: 'stripServerIps',
    label: 'Strip server IP addresses',
    description: 'Removes serverIPAddress metadata from every HAR entry.',
    severity: 'normal',
  },
]

export function ExportDialog({
  open,
  onClose,
  document,
  analysis,
}: {
  open: boolean
  onClose: () => void
  document: HarDocument
  analysis: Analysis
}): React.ReactElement {
  const [options, setOptions] = useState<RedactionOptions>(DEFAULT_REDACTION_OPTIONS)
  const [note, setNote] = useState<string | null>(null)
  const [preview, setPreview] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const base = reportBaseName(document)
  const profile = profileFor(options)
  const audit = useMemo(() => auditRedaction(document, options), [document, options])
  const exportEngine = useExportEngine(document, analysis, open)
  const risky =
    !options.removeAuthHeaders ||
    !options.removeCookies ||
    !options.redactQueryValues ||
    !options.maskBodySecrets ||
    !options.maskPersonalData

  const toggle = (key: keyof RedactionOptions): void => {
    setOptions((current) => ({ ...current, [key]: !current[key] }))
    setPreview(null)
    setNote(null)
  }

  const applyProfile = (id: string): void => {
    const selected = REDACTION_PROFILES.find((candidate) => candidate.id === id)
    if (!selected) return
    setOptions({ ...selected.options })
    setPreview(null)
    setNote(null)
  }

  const togglePreview = (): void => {
    if (preview !== null) {
      setPreview(null)
      return
    }
    setBusy(true)
    void exportEngine
      .run('preview', options)
      .then((artifact) => {
        setPreview(artifact.text)
        setNote('Preview generated in the export worker. The downloaded file contains the full redacted HAR.')
      })
      .catch(() => setNote('The browser could not generate a preview.'))
      .finally(() => setBusy(false))
  }

  const downloadManifest = async (): Promise<void> => {
    setBusy(true)
    try {
      const artifact = await exportEngine.run('manifest', options)
      downloadText(artifact.text, artifact.fileName, artifact.mimeType)
      setNote(`Audit manifest generated. SHA-256 ${artifact.sha256?.slice(0, 20) ?? ''}…`)
    } catch {
      setNote('The browser could not generate the audit manifest.')
    } finally {
      setBusy(false)
    }
  }

  const run = async (kind: 'har' | 'json' | 'md' | 'csv'): Promise<void> => {
    const exportKind: ExportKind =
      kind === 'har'
        ? 'redacted-har'
        : kind === 'json'
          ? 'analysis-json'
          : kind === 'md'
            ? 'markdown'
            : 'csv'
    setBusy(true)
    try {
      const artifact = await exportEngine.run(exportKind, options)
      downloadText(artifact.text, artifact.fileName, artifact.mimeType)
      setNote(
        kind === 'har'
          ? 'Redacted HAR generated in the export worker. Review it before sharing.'
          : kind === 'json'
            ? 'Sanitized JSON report generated in the export worker.'
            : kind === 'md'
              ? 'Markdown report generated in the export worker.'
              : 'CSV generated in the export worker. URLs have query values removed.',
      )
    } catch {
      setNote('The browser could not build this export. Try again with a smaller capture or fewer bodies.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Safe export"
      subtitle="Everything is generated in this tab. Choose what may leave it."
      wide
    >
      <div className="export-stack">
        <div className="notice notice-warn">
          <Icon name="alert" size={18} />
          <div>
            <strong>A HAR is a credential dump by default.</strong>
            <span>Redaction is pattern-based and cannot prove that every secret is gone. When in doubt, remove bodies and review the file before sharing.</span>
          </div>
        </div>

        <section>
          <div className="export-section-head">
            <div>
              <h3>Redacted HAR</h3>
              <p>Rebuilt as HAR 1.2 with common Chrome fields. Exported structure remains analyzable.</p>
            </div>
            <Badge tone="accent">recommended</Badge>
          </div>
          <div className="redaction-profile">
            <label>
              <span>Policy profile</span>
              <select value={profile} onChange={(event) => applyProfile(event.target.value)} aria-label="Redaction policy profile">
                {REDACTION_PROFILES.map((candidate) => (
                  <option value={candidate.id} key={candidate.id}>{candidate.label}</option>
                ))}
                {profile === 'custom' ? <option value="custom">Custom</option> : null}
              </select>
            </label>
            <p>
              {REDACTION_PROFILES.find((candidate) => candidate.id === profile)?.description ??
                'Custom combination of the protections below.'}
            </p>
          </div>
          <div className="redaction-options">
            {OPTIONS.map((option) => (
              <label className={`redaction-option ${options[option.key] ? 'active' : ''}`} key={option.key}>
                <input
                  type="checkbox"
                  checked={options[option.key]}
                  onChange={() => toggle(option.key)}
                />
                <span>
                  <strong>{option.label}</strong>
                  <small>{option.description}</small>
                </span>
              </label>
            ))}
          </div>
          {risky ? (
            <div className="notice notice-warn compact-notice">
              <Icon name="alert" size={15} />
              <span>Some strong protections are disabled. Do not share this export outside a trusted incident context.</span>
            </div>
          ) : null}

          <div className="redaction-audit">
            <div className="redaction-audit-head">
              <div>
                <h4><Icon name="shield" size={14} /> What will change</h4>
                <p>{auditSummary(audit)}</p>
              </div>
              <Badge tone="neutral">{audit.changeCount} operations</Badge>
            </div>
            <div className="audit-grid">
              <div><strong>{audit.counts.headersRemoved}</strong><span>headers removed</span></div>
              <div><strong>{audit.counts.headerValuesRedacted}</strong><span>header values redacted</span></div>
              <div><strong>{audit.counts.cookiesRemoved}</strong><span>cookies removed</span></div>
              <div><strong>{audit.counts.queryValuesRedacted}</strong><span>query values redacted</span></div>
              <div><strong>{audit.counts.bodiesRemoved + audit.counts.bodiesRedacted}</strong><span>bodies changed</span></div>
              <div><strong>{audit.counts.serverIpsRemoved}</strong><span>server IPs removed</span></div>
              <div><strong>{audit.counts.hostsAnonymized}</strong><span>hosts anonymized</span></div>
              <div><strong>{document.entries.length}</strong><span>entries reviewed</span></div>
            </div>
            {audit.changes.length > 0 ? (
              <details className="audit-changes">
                <summary>Show change log ({audit.changes.length}{audit.changeCount > audit.changes.length ? ` of ${audit.changeCount}` : ''})</summary>
                <div className="table-scroll">
                  <table className="data-table compact-table">
                    <thead><tr><th>Entry</th><th>Kind</th><th>Field</th><th>Action</th><th className="numeric">Count</th></tr></thead>
                    <tbody>
                      {audit.changes.map((change, index) => (
                        <tr key={`${change.entryIndex}-${change.kind}-${change.field}-${index}`}>
                          <td className="mono">{change.entryIndex ?? '—'}</td>
                          <td className="mono small">{change.kind}</td>
                          <td className="mono small" title={change.url ?? ''}>{change.field}</td>
                          <td><Badge tone={change.action === 'removed' ? 'bad' : change.action === 'anonymized' ? 'info' : 'warn'}>{change.action}</Badge></td>
                          <td className="numeric mono">{change.count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            ) : (
              <p className="muted small">This policy leaves the capture unchanged.</p>
            )}
            <div className="inline-actions">
              <button type="button" className="button button-quiet button-sm" onClick={togglePreview}>
                <Icon name={preview ? 'x' : 'code'} size={14} /> {preview ? 'Hide preview' : 'Preview redacted JSON'}
              </button>
              <button type="button" className="button button-quiet button-sm" onClick={() => void downloadManifest()} disabled={busy}>
                <Icon name="download" size={14} /> {busy ? 'Building manifest…' : 'Download audit manifest'}
              </button>
            </div>
            {preview ? (
              <>
                <div className="notice notice-warn compact-notice">
                  <Icon name="alert" size={15} />
                  <span>Preview is generated locally and may still contain data allowed by the selected policy. Review before sharing.</span>
                </div>
                <pre className="body-preview audit-preview">{preview}</pre>
              </>
            ) : null}
          </div>

          <button type="button" className="button button-primary" onClick={() => void run('har')} disabled={busy}>
            <Icon name="download" size={16} /> {busy ? 'Working…' : 'Download redacted HAR'}
          </button>
        </section>

        <section>
          <div className="export-section-head">
            <div>
              <h3>Sanitized reports</h3>
              <p>Reports intentionally omit headers, bodies and all query values. They include statistics, findings, masked evidence and remediation guidance.</p>
            </div>
          </div>
          <div className="export-grid">
            <button type="button" className="export-card" onClick={() => void run('json')} disabled={busy}>
              <Icon name="code" size={22} />
              <strong>Analysis JSON</strong>
              <span>Machine-readable findings, scores, distributions, timeline and masked security inventory.</span>
              <small>{base}-analysis.json</small>
            </button>
            <button type="button" className="export-card" onClick={() => void run('md')} disabled={busy}>
              <Icon name="book" size={22} />
              <strong>Markdown report</strong>
              <span>Human-readable triage summary, top findings, timings, security posture and limitations.</span>
              <small>{base}-report.md</small>
            </button>
            <button type="button" className="export-card" onClick={() => void run('csv')} disabled={busy}>
              <Icon name="list" size={22} />
              <strong>Requests CSV</strong>
              <span>One row per request with sanitized URL, status, timings, sizes, cache and party flags.</span>
              <small>{base}-requests.csv</small>
            </button>
          </div>
        </section>

        <section className="export-facts">
          <div><strong>{analysis.summary.requestCount.toLocaleString()}</strong><span>requests</span></div>
          <div><strong>{analysis.findings.length.toLocaleString()}</strong><span>findings</span></div>
          <div><strong>{analysis.security.secrets.total.toLocaleString()}</strong><span>secret detections</span></div>
          <div><strong>{analysis.security.secrets.pii.emails + analysis.security.secrets.pii.cards + analysis.security.secrets.pii.ssns}</strong><span>PII patterns</span></div>
        </section>

        {note ? (
          <div className="notice notice-info compact-notice" role="status">
            <Icon name="check" size={15} />
            <span>{note}</span>
          </div>
        ) : null}

        <p className="small-print">
          <Icon name="lock" size={14} />
          Downloads use an in-memory Blob and a temporary object URL. Nothing is uploaded. Redaction cannot recover
          data after download; verify the file before attaching it to a ticket or chat.
        </p>
      </div>
    </Modal>
  )
}

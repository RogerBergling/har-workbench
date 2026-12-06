import { useState } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument } from '../lib/har/types'
import { DEFAULT_REDACTION_OPTIONS, type RedactionOptions } from '../lib/security/redact'
import {
  buildAnalysisJson,
  buildMarkdownReport,
  buildRequestsCsv,
  downloadText,
  redactedHarText,
  reportBaseName,
} from '../lib/export'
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
  const base = reportBaseName(document)
  const risky =
    !options.removeAuthHeaders ||
    !options.removeCookies ||
    !options.redactQueryValues ||
    !options.maskBodySecrets ||
    !options.maskPersonalData

  const toggle = (key: keyof RedactionOptions): void => {
    setOptions((current) => ({ ...current, [key]: !current[key] }))
    setNote(null)
  }

  const run = (kind: 'har' | 'json' | 'md' | 'csv'): void => {
    try {
      if (kind === 'har') {
        downloadText(
          redactedHarText(document, options),
          `${base}-redacted.har`,
          'application/json',
        )
        setNote('Redacted HAR generated locally. Review it before sharing.')
      } else if (kind === 'json') {
        downloadText(
          buildAnalysisJson(document, analysis),
          `${base}-analysis.json`,
          'application/json',
        )
        setNote('Sanitized JSON report generated. It contains no headers, bodies or query values.')
      } else if (kind === 'md') {
        downloadText(
          buildMarkdownReport(document, analysis),
          `${base}-report.md`,
          'text/markdown',
        )
        setNote('Markdown report generated. It contains no headers, bodies or query values.')
      } else {
        downloadText(buildRequestsCsv(document.entries), `${base}-requests.csv`, 'text/csv')
        setNote('CSV generated. URLs have query values removed, but hostnames remain.')
      }
    } catch {
      setNote('The browser could not build this export. Try again with a smaller capture or fewer bodies.')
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
          <button type="button" className="button button-primary" onClick={() => run('har')}>
            <Icon name="download" size={16} /> Download redacted HAR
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
            <button type="button" className="export-card" onClick={() => run('json')}>
              <Icon name="code" size={22} />
              <strong>Analysis JSON</strong>
              <span>Machine-readable findings, scores, distributions, timeline and masked security inventory.</span>
              <small>{base}-analysis.json</small>
            </button>
            <button type="button" className="export-card" onClick={() => run('md')}>
              <Icon name="book" size={22} />
              <strong>Markdown report</strong>
              <span>Human-readable triage summary, top findings, timings, security posture and limitations.</span>
              <small>{base}-report.md</small>
            </button>
            <button type="button" className="export-card" onClick={() => run('csv')}>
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

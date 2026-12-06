import type { HarDocument, NormalizedEntry } from './har/types'
import type { Analysis } from './analysis/types'
import { formatBytes, formatDate, formatDuration, formatPercent, statusClass } from './format'
import { sanitizeUrlForReport } from './url'
import {
  DEFAULT_REDACTION_OPTIONS,
  redactHar,
  redactText,
  type RedactionOptions,
} from './security/redact'

const LIMITATIONS = [
  'HAR files describe what the browser observed; they cannot prove server-side causes.',
  'TLS certificate validity, HSTS enforcement, CSP browser behavior and actual rendering are not re-executed.',
  'Cookie attributes may be missing in captures produced by some tools; only known attributes are audited.',
  'Third-party classification uses a compact registrable-domain heuristic, not the full Public Suffix List.',
  'Secret and PII detection is pattern-based and can produce false positives or miss unknown formats.',
]

function safeBaseName(fileName: string): string {
  const withoutExtension = fileName.replace(/\.[^.]+$/, '')
  const safe = withoutExtension
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60)
  return safe || 'capture'
}

function mdInline(value: string): string {
  return value
    .replace(/\r?\n/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
}

function csvCell(value: string | number | boolean | null): string {
  let text = value === null ? '' : String(value)
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`
  if (/[",\r\n]/.test(text)) text = `"${text.replace(/"/g, '""')}"`
  return text
}

function reportEntryUrl(entry: NormalizedEntry): string {
  return sanitizeUrlForReport(entry.url)
}

export function redactedHarText(
  document: HarDocument,
  options: Partial<RedactionOptions>,
): string {
  return JSON.stringify(redactHar(document, options), null, 2)
}

function reportRequest(entry: NormalizedEntry): Record<string, unknown> {
  return {
    index: entry.index + 1,
    method: entry.method,
    status: entry.status,
    host: entry.host,
    url: sanitizeUrlForReport(entry.url),
    resourceType: entry.resourceType,
    mimeType: entry.mimeType,
    durationMs: Math.round(entry.durationMs),
    transferBytes: entry.sizes.transferBytes,
    contentBytes: entry.sizes.contentBytes,
    cacheHit: entry.cache.hit,
    thirdParty: entry.thirdParty,
  }
}

export function buildAnalysisJson(document: HarDocument, analysis: Analysis): string {
  const { slowest, largest, ...summary } = analysis.summary
  const payload = {
    report: {
      application: 'HAR Workbench',
      generatedAt: analysis.generatedAt,
      schemaVersion: 1,
      limitations: LIMITATIONS,
    },
    capture: {
      fileName: document.fileName,
      fileSize: document.fileSize,
      importedAt: document.importedAt,
      harVersion: document.logVersion,
      creator: document.creator,
      browser: document.browser,
      primaryOrigin: document.primaryOrigin,
      primaryDomain: document.primaryDomain,
      pages: document.pages.map((page) => ({
        id: page.id,
        title: redactText(page.title, DEFAULT_REDACTION_OPTIONS),
        startedDateTime: page.startedDateTime,
        onLoadMs: page.onLoadMs,
        onContentLoadMs: page.onContentLoadMs,
      })),
      warnings: document.warnings,
    },
    scores: analysis.scores,
    summary: {
      ...summary,
      slowest: slowest.map(reportRequest),
      largest: largest.map(reportRequest),
    },
    thresholds: analysis.thresholds,
    findings: analysis.findings.map((finding) => ({
      ...finding,
      evidence: {
        ...finding.evidence,
        sampleUrls: finding.evidence.sampleUrls.map(sanitizeUrlForReport),
        ...(finding.evidence.detail
          ? { detail: redactText(finding.evidence.detail, DEFAULT_REDACTION_OPTIONS) }
          : {}),
      },
    })),
    passedChecks: analysis.passedChecks,
    distributions: analysis.distributions,
    timing: analysis.timing,
    sizeHistogram: analysis.sizeHistogram,
    domains: analysis.domains,
    pages: analysis.pages,
    cache: analysis.cache,
    compression: analysis.compression,
    security: {
      documents: analysis.security.documents,
      headers: analysis.security.headers,
      cookies: analysis.security.cookies,
      transport: analysis.security.transport,
      csp: analysis.security.csp,
      hsts: analysis.security.hsts,
      serverDisclosure: {
        ...analysis.security.serverDisclosure,
        samples: analysis.security.serverDisclosure.samples.map((sample) =>
          redactText(sample, DEFAULT_REDACTION_OPTIONS),
        ),
      },
      corsWildcardCount: analysis.security.corsWildcard.length,
      corsCredentialsWildcard: analysis.security.corsCredentialsWildcard,
      basicAuth: analysis.security.basicAuth,
      cacheableWithSetCookie: analysis.security.cacheableWithSetCookie,
      missingContentType: analysis.security.missingContentType,
      secrets: {
        total: analysis.security.secrets.total,
        severityCounts: analysis.security.secrets.severityCounts,
        kindCounts: analysis.security.secrets.kindCounts,
        pii: analysis.security.secrets.pii,
        scannedEntries: analysis.security.secrets.scannedEntries,
        truncatedEntries: analysis.security.secrets.truncatedEntries,
      },
    },
    timeSeries: analysis.timeSeries,
    warnings: analysis.warnings,
  }
  return JSON.stringify(payload, null, 2)
}

export function buildRequestsCsv(entries: NormalizedEntry[]): string {
  const header = [
    'index',
    'started_at',
    'method',
    'status',
    'status_class',
    'host',
    'url_sanitized',
    'resource_type',
    'mime_type',
    'http_version',
    'transfer_bytes',
    'content_bytes',
    'duration_ms',
    'ttfb_ms',
    'cache_hit',
    'revalidated',
    'third_party',
    'failed',
    'error',
  ]
  const rows = entries.map((entry) => [
    entry.index + 1,
    entry.startedDateTime ?? '',
    entry.method,
    entry.status,
    statusClass(entry.status),
    entry.host,
    reportEntryUrl(entry),
    entry.resourceType,
    entry.mimeType,
    entry.httpVersion,
    entry.sizes.transferBytes,
    entry.sizes.contentBytes,
    Math.round(entry.durationMs),
    entry.timings.wait === null ? '' : Math.round(entry.timings.wait),
    entry.cache.hit,
    entry.cache.revalidated,
    entry.thirdParty,
    entry.failed,
    entry.error ?? '',
  ])
  return `\uFEFF${[header, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`
}

export function buildMarkdownReport(document: HarDocument, analysis: Analysis): string {
  const lines: string[] = []
  lines.push('# HAR Workbench report')
  lines.push('')
  lines.push(`Generated: ${mdInline(formatDate(analysis.generatedAt))}`)
  lines.push('')
  lines.push(`Capture: \`${mdInline(document.fileName)}\` · ${formatBytes(document.fileSize)} · HAR ${mdInline(document.logVersion)} · captured with ${mdInline(`${document.creator.name} ${document.creator.version}`.trim())}`)
  lines.push('')
  lines.push(`Primary origin: \`${mdInline(document.primaryOrigin ?? 'unknown')}\``)
  lines.push('')
  lines.push('> Reports intentionally omit headers, bodies and query values. Use the redacted HAR export when you need capture structure.')
  lines.push('')
  lines.push('## Health scores')
  lines.push('')
  lines.push('| Score | Value |')
  lines.push('| --- | ---: |')
  lines.push(`| Overall | ${analysis.scores.overall}/100 |`)
  lines.push(`| Performance | ${analysis.scores.performance}/100 |`)
  lines.push(`| Security | ${analysis.scores.security}/100 |`)
  lines.push(`| Reliability | ${analysis.scores.reliability}/100 |`)
  lines.push(`| Caching | ${analysis.scores.caching}/100 |`)
  lines.push(`| Privacy | ${analysis.scores.privacy}/100 |`)
  lines.push('')
  lines.push('## Summary')
  lines.push('')
  lines.push('| Metric | Value |')
  lines.push('| --- | ---: |')
  lines.push(`| Requests | ${analysis.summary.requestCount} |`)
  lines.push(`| Failures | ${analysis.summary.failedCount} (${formatPercent(analysis.summary.errorRate)}) |`)
  lines.push(`| Transfer | ${formatBytes(analysis.summary.transferredBytes)} |`)
  lines.push(`| Decoded content | ${formatBytes(analysis.summary.contentBytes)} |`)
  lines.push(`| Window | ${formatDuration(analysis.summary.spanMs)} |`)
  lines.push(`| p95 duration | ${formatDuration(analysis.summary.p95DurationMs)} |`)
  lines.push(`| p95 TTFB | ${formatDuration(analysis.summary.p95TtfbMs)} |`)
  lines.push(`| Cache / revalidated | ${analysis.summary.cacheHits} / ${analysis.summary.cacheRevalidated} |`)
  lines.push(`| Third-party requests | ${analysis.summary.thirdPartyRequests} (${formatPercent(analysis.summary.thirdPartyRatio)}) |`)
  lines.push('')
  lines.push('## Priority findings')
  lines.push('')
  if (analysis.findings.length === 0) {
    lines.push('No diagnostic findings were generated.')
  } else {
    for (const finding of analysis.findings) {
      lines.push(`### [${finding.severity.toUpperCase()}] ${mdInline(finding.title)}`)
      lines.push('')
      lines.push(`- Category: ${finding.category}`)
      lines.push(`- Affected: ${finding.evidence.count} request(s)`)
      lines.push('')
      lines.push(mdInline(finding.summary))
      lines.push('')
      lines.push(`**Why it matters:** ${mdInline(finding.impact)}`)
      lines.push('')
      lines.push(`**What to try:** ${mdInline(finding.recommendation)}`)
      if (finding.evidence.sampleUrls.length > 0) {
        lines.push('')
        lines.push('Examples:')
        for (const url of finding.evidence.sampleUrls.slice(0, 3)) {
          lines.push(`- \`${mdInline(sanitizeUrlForReport(url))}\``)
        }
      }
      lines.push('')
    }
  }
  lines.push('## Performance')
  lines.push('')
  lines.push('| Phase | Average | p95 | Known requests |')
  lines.push('| --- | ---: | ---: | ---: |')
  const phases = [
    ['Blocked', analysis.timing.phases.blocked],
    ['DNS', analysis.timing.phases.dns],
    ['Connect', analysis.timing.phases.connect],
    ['TLS (inside connect)', analysis.timing.phases.ssl],
    ['Send', analysis.timing.phases.send],
    ['TTFB (wait)', analysis.timing.phases.wait],
    ['Receive', analysis.timing.phases.receive],
  ] as const
  for (const [label, phase] of phases) {
    lines.push(`| ${label} | ${formatDuration(phase.average)} | ${formatDuration(phase.p95)} | ${phase.known} |`)
  }
  lines.push('')
  lines.push('### Slowest requests')
  lines.push('')
  lines.push('| # | Method | Status | Duration | URL |')
  lines.push('| ---: | --- | ---: | ---: | --- |')
  for (const entry of analysis.summary.slowest.slice(0, 10)) {
    lines.push(`| ${entry.index + 1} | ${entry.method} | ${entry.status} | ${formatDuration(entry.durationMs)} | \`${mdInline(reportEntryUrl(entry))}\` |`)
  }
  lines.push('')
  lines.push('### Largest responses')
  lines.push('')
  lines.push('| # | Type | Transfer | URL |')
  lines.push('| ---: | --- | ---: | --- |')
  for (const entry of analysis.summary.largest.slice(0, 10)) {
    lines.push(`| ${entry.index + 1} | ${entry.resourceType} | ${formatBytes(entry.sizes.transferBytes)} | \`${mdInline(reportEntryUrl(entry))}\` |`)
  }
  lines.push('')
  lines.push('## Security posture')
  lines.push('')
  lines.push('| Header | Coverage | Weak |')
  lines.push('| --- | ---: | ---: |')
  for (const header of analysis.security.headers) {
    lines.push(`| ${mdInline(header.label)} | ${header.present}/${header.total} | ${header.weak} |`)
  }
  lines.push('')
  lines.push(`Transport: ${analysis.security.transport.httpsRequests} HTTPS / ${analysis.security.transport.httpRequests} HTTP requests; ${analysis.security.transport.mixedContentEntries} mixed-content requests; ${analysis.security.transport.sensitiveOverHttp} credentialed HTTP requests.`)
  lines.push('')
  lines.push(`Sensitive detections: ${analysis.security.secrets.severityCounts.critical} critical, ${analysis.security.secrets.severityCounts.warning} warning, ${analysis.security.secrets.severityCounts.info} info. PII patterns: ${analysis.security.secrets.pii.emails} emails, ${analysis.security.secrets.pii.cards} cards, ${analysis.security.secrets.pii.ssns} SSNs.`)
  lines.push('')
  lines.push('### Cookie hygiene')
  lines.push('')
  if (analysis.security.cookies.length === 0) {
    lines.push('No response cookies were captured.')
  } else {
    lines.push('| Cookie | Domain | Missing Secure | Missing HttpOnly | Missing SameSite |')
    lines.push('| --- | --- | ---: | ---: | ---: |')
    for (const cookie of analysis.security.cookies.slice(0, 25)) {
      lines.push(`| ${mdInline(cookie.name)} | ${mdInline(cookie.domain)} | ${cookie.missingSecure} | ${cookie.missingHttpOnly} | ${cookie.missingSameSite} |`)
    }
  }
  lines.push('')
  lines.push('## Third-party domains')
  lines.push('')
  lines.push('| Domain | Requests | Transfer | Third-party | Errors |')
  lines.push('| --- | ---: | ---: | --- | ---: |')
  for (const domain of analysis.domains.slice(0, 25)) {
    lines.push(`| ${mdInline(domain.domain)} | ${domain.requests} | ${formatBytes(domain.transferBytes)} | ${domain.thirdParty ? 'yes' : 'no'} | ${domain.errors} |`)
  }
  lines.push('')
  lines.push('## Checks that passed')
  lines.push('')
  if (analysis.passedChecks.length === 0) {
    lines.push('No positive checks were recorded.')
  } else {
    for (const check of analysis.passedChecks) {
      lines.push(`- **${mdInline(check.title)}** — ${mdInline(check.description)}`)
    }
  }
  lines.push('')
  lines.push('## Limitations')
  lines.push('')
  for (const limitation of LIMITATIONS) lines.push(`- ${limitation}`)
  lines.push('')
  lines.push('Generated locally by HAR Workbench. No capture data was uploaded.')
  lines.push('')
  return lines.join('\n')
}

export function reportBaseName(document: HarDocument): string {
  return safeBaseName(document.fileName)
}

export function downloadText(
  content: string,
  fileName: string,
  mimeType: string,
): void {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const anchor = documentCreateAnchor()
  anchor.href = url
  anchor.download = fileName
  anchor.rel = 'noopener'
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1_000)
}

function documentCreateAnchor(): HTMLAnchorElement {
  return document.createElement('a')
}

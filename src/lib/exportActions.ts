import type { Analysis } from './analysis/types'
import type { HarDocument } from './har/types'
import { DEFAULT_REDACTION_OPTIONS, type RedactionOptions } from './security/redact'
import {
  buildAnalysisJson,
  buildMarkdownReport,
  buildRequestsCsv,
  redactedHarText,
  reportBaseName,
} from './export'
import {
  auditRedaction,
  profileFor,
} from './security/redactionAudit'
import { sha256Hex } from './hash'

export type ExportKind =
  | 'redacted-har'
  | 'analysis-json'
  | 'markdown'
  | 'csv'
  | 'manifest'
  | 'preview'

export interface ExportArtifact {
  kind: ExportKind
  text: string
  fileName: string
  mimeType: string
  sha256?: string
}

export async function buildExportArtifact(
  kind: ExportKind,
  document: HarDocument,
  analysis: Analysis,
  options: Partial<RedactionOptions>,
  now = Date.now(),
): Promise<ExportArtifact> {
  const base = reportBaseName(document)
  if (kind === 'redacted-har') {
    return {
      kind,
      text: redactedHarText(document, options),
      fileName: `${base}-redacted.har`,
      mimeType: 'application/json',
    }
  }
  if (kind === 'analysis-json') {
    return {
      kind,
      text: buildAnalysisJson(document, analysis),
      fileName: `${base}-analysis.json`,
      mimeType: 'application/json',
    }
  }
  if (kind === 'markdown') {
    return {
      kind,
      text: buildMarkdownReport(document, analysis),
      fileName: `${base}-report.md`,
      mimeType: 'text/markdown',
    }
  }
  if (kind === 'csv') {
    return {
      kind,
      text: buildRequestsCsv(document.entries),
      fileName: `${base}-requests.csv`,
      mimeType: 'text/csv',
    }
  }
  if (kind === 'preview') {
    return {
      kind,
      text: redactedHarText(document, options).slice(0, 20_000),
      fileName: '',
      mimeType: 'application/json',
    }
  }

  const redacted = redactedHarText(document, options)
  const hash = await sha256Hex(redacted)
  const audit = auditRedaction(document, options)
  const manifest = {
    schemaVersion: 1,
    generatedAt: new Date(now).toISOString(),
    capture: {
      fileName: document.fileName,
      fileSize: document.fileSize,
      entries: document.entries.length,
      primaryOrigin: document.primaryOrigin,
    },
    policy: {
      profile: profileFor({ ...DEFAULT_REDACTION_OPTIONS, ...options }),
      options: { ...DEFAULT_REDACTION_OPTIONS, ...options },
    },
    summary: audit.counts,
    changes: audit.changes,
    redactedHar: {
      fileName: `${base}-redacted.har`,
      bytes: new TextEncoder().encode(redacted).byteLength,
      sha256: hash,
    },
    note: 'Contains field names and counts only. Raw secret values are intentionally excluded.',
  }
  return {
    kind,
    text: JSON.stringify(manifest, null, 2),
    fileName: `${base}-redaction-manifest.json`,
    mimeType: 'application/json',
    sha256: hash,
  }
}

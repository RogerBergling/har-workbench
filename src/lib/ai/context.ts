import type { HarDocument } from '../har/types'
import type { EvidenceBundle } from '../evidence/types'
import type { EvidenceInsight } from '../evidence/insights'
import { DEFAULT_REDACTION_OPTIONS, redactText } from '../security/redact'
import type { AiCase } from './types'

const MAX_CONSOLE = 30
const MAX_ONEGATE = 15
const MAX_INSIGHTS = 15

function clean(value: string): string {
  return redactText(value, DEFAULT_REDACTION_OPTIONS).replace(/\s+/g, ' ').trim()
}

function short(value: string, max = 2_000): string {
  return value.length > max ? `${value.slice(0, max)}…` : value
}

export function buildAiCase(
  document: HarDocument,
  evidence: EvidenceBundle | null,
  insights: EvidenceInsight[],
  raw: boolean,
): AiCase {
  const hosts = [...new Set(document.entries.map((entry) => entry.host).filter(Boolean))]
    .slice(0, 20)
  const failed = document.entries.filter((entry) => entry.failed).length
  const thirdParty = document.entries.filter((entry) => entry.thirdParty).length

  const consoleEntries = (evidence?.console ?? []).slice(0, MAX_CONSOLE).map((entry) => ({
    timestamp: entry.timestampLabel,
    level: entry.level,
    message: raw ? short(entry.message) : short(clean(entry.message)),
    sourceUrl: entry.sourceUrl ? (raw ? entry.sourceUrl : clean(entry.sourceUrl)) : null,
    ...(raw ? { raw: short(entry.raw, 2_000) } : {}),
  }))

  const oneGateEntries = (evidence?.onegate ?? []).slice(0, MAX_ONEGATE).map((entry) => ({
    timestamp: entry.timestampLabel,
    host: entry.host,
    method: entry.method,
    uri: entry.uri ? (raw ? entry.uri : clean(entry.uri)) : null,
    status: entry.responseStatus,
    vhostId: entry.vhostId,
    autostartResource: entry.autostartResource,
    location: entry.location ? (raw ? entry.location : clean(entry.location)) : null,
    messages: entry.messages.slice(0, 4).map((message) => raw ? short(message, 1_000) : short(clean(message), 1_000)),
    ...(raw ? { raw: short(entry.raw, 4_000) } : {}),
  }))

  return {
    har: {
      fileName: document.fileName,
      requests: document.entries.length,
      hosts,
      failed,
      thirdParty,
    },
    insights: insights.slice(0, MAX_INSIGHTS).map((insight) => ({
      id: insight.id,
      title: insight.title,
      summary: raw ? insight.summary : clean(insight.summary),
      why: insight.why,
      next: insight.next,
      entryIds: insight.entryIds,
    })),
    console: consoleEntries,
    onegate: oneGateEntries,
    mode: raw ? 'raw' : 'summary',
  }
}

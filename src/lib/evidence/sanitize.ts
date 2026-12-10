import {
  EVIDENCE_MAX_CONSOLE_ENTRIES,
  EVIDENCE_MAX_NETLOG_ENTRIES,
  EVIDENCE_MAX_ONEGATE_ENTRIES,
  EVIDENCE_MESSAGE_LIMIT,
  EVIDENCE_RAW_LIMIT,
  type ConsoleEvidenceEntry,
  type ConsoleLevel,
  type EvidenceBundle,
  type EvidenceFile,
  type EvidenceHeader,
  type NetlogEvidenceEntry,
  type NetlogLevel,
  type OneGateEvidenceEntry,
} from './types'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function asString(value: unknown, limit = 2_000): string {
  return typeof value === 'string' ? value.slice(0, limit) : ''
}

function asStringOrNull(value: unknown, limit = 2_000): string | null {
  return typeof value === 'string' ? value.slice(0, limit) : null
}

function asNumberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function asBooleanOrNull(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null
}

function asStringArray(value: unknown, limit = 100): string[] {
  if (!Array.isArray(value)) return []
  return value
    .filter((item): item is string => typeof item === 'string')
    .slice(0, limit)
    .map((item) => item.slice(0, EVIDENCE_RAW_LIMIT))
}

function sanitizeHeaders(value: unknown): EvidenceHeader[] {
  if (!Array.isArray(value)) return []
  return value.slice(0, 200).flatMap((item): EvidenceHeader[] => {
    if (!isRecord(item)) return []
    const name = asString(item.name, 200).trim()
    if (!name) return []
    return [
      {
        name,
        value: asString(item.value, 8_000),
        sensitive: item.sensitive === true,
      },
    ]
  })
}

function sanitizeConsole(value: unknown): ConsoleEvidenceEntry[] {
  if (!Array.isArray(value)) return []
  const levels: ConsoleLevel[] = ['error', 'warning', 'info', 'debug', 'log', 'unknown']
  return value.slice(0, EVIDENCE_MAX_CONSOLE_ENTRIES).flatMap((item, index): ConsoleEvidenceEntry[] => {
    if (!isRecord(item)) return []
    return [
      {
        id: asString(item.id, 80) || `console-${index}`,
        source: 'console',
        timestampMs: asNumberOrNull(item.timestampMs),
        timestampLabel: asStringOrNull(item.timestampLabel, 80),
        level: levels.includes(item.level as ConsoleLevel)
          ? (item.level as ConsoleLevel)
          : 'unknown',
        message: asString(item.message, EVIDENCE_MESSAGE_LIMIT),
        sourceUrl: asStringOrNull(item.sourceUrl, 2_000),
        sourceLine: asNumberOrNull(item.sourceLine),
        sourceColumn: asNumberOrNull(item.sourceColumn),
        stack: asStringArray(item.stack, 200),
        raw: asString(item.raw, EVIDENCE_RAW_LIMIT),
        lineNumber: asNumberOrNull(item.lineNumber) ?? index + 1,
      },
    ]
  })
}

function sanitizeOneGate(value: unknown): OneGateEvidenceEntry[] {
  if (!Array.isArray(value)) return []
  return value.slice(0, EVIDENCE_MAX_ONEGATE_ENTRIES).flatMap((item, index): OneGateEvidenceEntry[] => {
    if (!isRecord(item)) return []
    return [
      {
        id: asString(item.id, 80) || `onegate-${index}`,
        source: 'onegate',
        timestampMs: asNumberOrNull(item.timestampMs),
        timestampLabel: asStringOrNull(item.timestampLabel, 80),
        thread: asStringOrNull(item.thread, 80),
        sessionRef: asStringOrNull(item.sessionRef, 80),
        requestId: asStringOrNull(item.requestId, 80),
        method: asStringOrNull(item.method, 20),
        uri: asStringOrNull(item.uri, 4_000),
        host: asStringOrNull(item.host, 300),
        requestHeaders: sanitizeHeaders(item.requestHeaders),
        cookies: sanitizeHeaders(item.cookies),
        vhostId: asStringOrNull(item.vhostId, 80),
        responseStatus: asNumberOrNull(item.responseStatus),
        responseHeaders: sanitizeHeaders(item.responseHeaders),
        location: asStringOrNull(item.location, 4_000),
        setCookies: asStringArray(item.setCookies, 100),
        autostartResource: asStringOrNull(item.autostartResource, 200),
        autostartUri: asStringOrNull(item.autostartUri, 4_000),
        autostartFormFill: asBooleanOrNull(item.autostartFormFill),
        autostartTopNav: asBooleanOrNull(item.autostartTopNav),
        messages: asStringArray(item.messages, 300),
        raw: asString(item.raw, EVIDENCE_RAW_LIMIT),
        lineStart: asNumberOrNull(item.lineStart) ?? 0,
        lineEnd: asNumberOrNull(item.lineEnd) ?? 0,
      },
    ]
  })
}

function sanitizeFiles(value: unknown): EvidenceFile[] {
  if (!Array.isArray(value)) return []
  return value.slice(0, 20).flatMap((item): EvidenceFile[] => {
    if (!isRecord(item)) return []
    const kind =
      item.kind === 'console' || item.kind === 'onegate' || item.kind === 'netlog'
        ? item.kind
        : null
    if (!kind) return []
    return [
      {
        kind,
        name: asString(item.name, 300) || 'evidence.log',
        bytes: asNumberOrNull(item.bytes) ?? 0,
        importedAt: asString(item.importedAt, 80) || new Date().toISOString(),
        entries: asNumberOrNull(item.entries) ?? 0,
        truncated: item.truncated === true,
        note: asStringOrNull(item.note, 500),
      },
    ]
  })
}

function sanitizeNetlog(value: unknown): NetlogEvidenceEntry[] {
  if (!Array.isArray(value)) return []
  const levels: NetlogLevel[] = ['error', 'warning', 'info', 'debug']
  return value.slice(0, EVIDENCE_MAX_NETLOG_ENTRIES).flatMap((item, index): NetlogEvidenceEntry[] => {
    if (!isRecord(item)) return []
    return [
      {
        id: asString(item.id, 80) || `netlog-${index}`,
        source: 'netlog',
        timestampMs: asNumberOrNull(item.timestampMs),
        timestampLabel: asStringOrNull(item.timestampLabel, 80),
        eventType: asString(item.eventType, 300) || 'unknown-event',
        phase: asString(item.phase, 80) || 'unknown-phase',
        sourceType: asStringOrNull(item.sourceType, 80),
        sourceId: asStringOrNull(item.sourceId, 80),
        level: levels.includes(item.level as NetlogLevel)
          ? (item.level as NetlogLevel)
          : 'info',
        message: asString(item.message, EVIDENCE_MESSAGE_LIMIT),
        raw: asString(item.raw, EVIDENCE_RAW_LIMIT),
        eventIndex: asNumberOrNull(item.eventIndex) ?? index + 1,
      },
    ]
  })
}

/** Re-validates decrypted/imported evidence before it reaches React. */
export function sanitizeEvidenceBundle(value: unknown): EvidenceBundle | undefined {
  if (!isRecord(value) || value.version !== 1) return undefined
  return {
    version: 1,
    files: sanitizeFiles(value.files),
    console: sanitizeConsole(value.console),
    onegate: sanitizeOneGate(value.onegate),
    netlog: sanitizeNetlog(value.netlog),
    warnings: asStringArray(value.warnings, 50),
  }
}

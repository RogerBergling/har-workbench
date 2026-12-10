import {
  EVIDENCE_MAX_NETLOG_ENTRIES,
  EVIDENCE_MESSAGE_LIMIT,
  type EvidenceFile,
  type NetlogEvidenceEntry,
  type NetlogLevel,
} from './types'
import { stableEvidenceId } from './id'

export interface ParsedNetlogLog {
  entries: NetlogEvidenceEntry[]
  file: EvidenceFile
  warnings: string[]
}

type UnknownRecord = Record<string, unknown>

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function reverseMap(value: unknown): Map<number, string> {
  const result = new Map<number, string>()
  if (!isRecord(value)) return result
  for (const [name, number] of Object.entries(value)) {
    if (typeof number === 'number' && Number.isFinite(number)) result.set(number, name)
  }
  return result
}

function firstString(...values: unknown[]): string | null {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value
  }
  return null
}

function numeric(value: unknown): number | null {
  const parsed = Number(value)
  return Number.isFinite(parsed) ? parsed : null
}

function summarize(typeName: string, params: UnknownRecord | null): string {
  if (!params) return typeName
  const url = firstString(params.url)
  if (url) {
    const method = firstString(params.method)
    return `${method ? `${method} ` : ''}${url}`
  }
  const pieces: string[] = []
  for (const key of [
    'host',
    'remote_address',
    'local_address',
    'address',
    'net_error',
    'error_code',
    'status_code',
    'http_version',
    'reason',
    'description',
  ]) {
    const value = params[key]
    if (typeof value === 'string' || typeof value === 'number') {
      pieces.push(`${key}=${String(value)}`)
    }
  }
  return pieces.length > 0 ? `${typeName} · ${pieces.join(' · ')}` : typeName
}

function levelFor(typeName: string, params: UnknownRecord | null): NetlogLevel {
  const text = typeName.toUpperCase()
  if (
    /ERROR|FAILED|TIMED_OUT|REFUSED|RESET|ABORTED|CERT.*(INVALID|ERROR)|QUIC.*(ERROR|FAIL)|DNS.*(ERROR|FAIL)|CONNECTION.*(CLOSED|FAIL)/.test(
      text,
    )
  ) {
    return 'error'
  }
  if (params) {
    const netError = params.net_error
    if (typeof netError === 'number' && netError !== 0) return 'error'
  }
  if (/WARN|BLOCKED|REJECTED|STALLED|CORS|PROXY|AUTH|CERT|SSL|GOAWAY|RST_STREAM/.test(text)) {
    return 'warning'
  }
  if (/DEBUG|VERBOSE|TRACE/.test(text)) return 'debug'
  return 'info'
}

function compactParams(params: UnknownRecord | null): UnknownRecord | null {
  if (!params) return null
  const output: UnknownRecord = {}
  for (const [key, value] of Object.entries(params)) {
    if (key === '__proto__' || key === 'constructor') continue
    if (key === 'bytes' && typeof value === 'string') {
      output.bytes = `[${value.length} base64 characters]`
      continue
    }
    if (typeof value === 'string' && value.length > EVIDENCE_MESSAGE_LIMIT) {
      output[key] = `${value.slice(0, EVIDENCE_MESSAGE_LIMIT)}…`
      continue
    }
    if (
      typeof value === 'string' ||
      typeof value === 'number' ||
      typeof value === 'boolean' ||
      value === null
    ) {
      output[key] = value
      continue
    }
    if (Array.isArray(value)) {
      output[key] = value.slice(0, 20)
      continue
    }
    if (isRecord(value)) {
      output[key] = Object.fromEntries(Object.entries(value).slice(0, 20))
    }
  }
  return output
}

export function parseNetlog(text: string, fileName: string, bytes?: number): ParsedNetlogLog {
  let parsed: unknown
  try {
    parsed = JSON.parse(text) as unknown
  } catch {
    throw new Error('This file is not valid JSON. Chrome net-export files are JSON.')
  }
  if (!isRecord(parsed) || !isRecord(parsed.constants) || !Array.isArray(parsed.events)) {
    throw new Error(
      'This JSON is not a Chrome net-export log. Expected top-level "constants" and "events".',
    )
  }

  const warnings: string[] = []
  const constants = parsed.constants
  const eventTypes = reverseMap(constants.logEventTypes)
  const phases = reverseMap(constants.logEventPhase)
  const sourceTypes = reverseMap(constants.logSourceType)
  const timeTickOffset = numeric(constants.timeTickOffset)
  const events = parsed.events
  const entries: NetlogEvidenceEntry[] = []
  let truncated = false

  for (let index = 0; index < events.length; index += 1) {
    if (entries.length >= EVIDENCE_MAX_NETLOG_ENTRIES) {
      truncated = true
      break
    }
    const raw = events[index]
    let time: unknown
    let type: unknown
    let phase: unknown
    let source: unknown
    let params: unknown
    if (Array.isArray(raw)) {
      ;[time, type, phase, source, params] = raw
    } else if (isRecord(raw)) {
      time = raw.time
      type = raw.type
      phase = raw.phase
      source = raw.source
      params = raw.params
    } else {
      continue
    }

    const typeNumber = numeric(type)
    const phaseNumber = numeric(phase)
    const typeName = typeNumber !== null ? eventTypes.get(typeNumber) ?? `event-${typeNumber}` : 'unknown-event'
    const phaseName = phaseNumber !== null ? phases.get(phaseNumber) ?? String(phaseNumber) : 'unknown-phase'
    const sourceRecord = isRecord(source) ? source : null
    const sourceTypeNumber = numeric(sourceRecord?.type)
    const sourceType =
      sourceTypeNumber !== null ? sourceTypes.get(sourceTypeNumber) ?? String(sourceTypeNumber) : null
    const sourceId = sourceRecord && typeof sourceRecord.id === 'number' ? String(sourceRecord.id) : null
    const paramsRecord = isRecord(params) ? params : null
    const relative = numeric(time)
    const timestampMs =
      timeTickOffset !== null && relative !== null ? timeTickOffset + relative : null
    const timestampLabel = timestampMs !== null ? new Date(timestampMs).toISOString() : null
    const message = summarize(typeName, paramsRecord)
    const cleanParams = compactParams(paramsRecord)
    const rawJson = JSON.stringify({
      time,
      type,
      phase,
      source,
      params: cleanParams,
    })

    entries.push({
      id: stableEvidenceId('netlog', `${index}|${typeNumber ?? ''}|${relative ?? ''}|${sourceId ?? ''}`),
      source: 'netlog',
      timestampMs,
      timestampLabel,
      eventType: typeName,
      phase: phaseName,
      sourceType,
      sourceId,
      level: levelFor(typeName, paramsRecord),
      message: message.length > EVIDENCE_MESSAGE_LIMIT ? `${message.slice(0, EVIDENCE_MESSAGE_LIMIT)}…` : message,
      raw: rawJson.length > 12_000 ? `${rawJson.slice(0, 12_000)}…` : rawJson,
      eventIndex: index + 1,
    })
  }

  if (events.length === 0) {
    warnings.push('The Chrome net-export file contains no events.')
  }
  if (truncated) {
    warnings.push(
      `Chrome net-export was truncated to ${EVIDENCE_MAX_NETLOG_ENTRIES.toLocaleString()} events or the display limit.`,
    )
  }

  const file: EvidenceFile = {
    kind: 'netlog',
    name: fileName,
    bytes: bytes ?? new TextEncoder().encode(text).byteLength,
    importedAt: new Date().toISOString(),
    entries: entries.length,
    truncated,
    note: `${events.length.toLocaleString()} net-export events; ${entries.length.toLocaleString()} imported.`,
  }

  return { entries, file, warnings }
}

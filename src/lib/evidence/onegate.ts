import {
  EVIDENCE_MAX_ONEGATE_ENTRIES,
  EVIDENCE_RAW_LIMIT,
  type EvidenceFile,
  type EvidenceHeader,
  type OneGateEvidenceEntry,
} from './types'
import { stableEvidenceId } from './id'

export interface ParsedOneGateLog {
  entries: OneGateEvidenceEntry[]
  file: EvidenceFile
  warnings: string[]
}

interface LogLine {
  timestampLabel: string
  naiveMs: number | null
  logger: string
  thread: string
  ref: string | null
  message: string
}

const LINE_PREFIX =
  /^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})\s+(\S+)\s+(\d+)\s+(?:\(([^)]*)\)\s+)?(.*)$/
const REQUEST_LINE = /Request line: \(([A-Z]+) (\S+) ([^)]+)\)/
const REQUEST_HEADER = /^Request: ([^:]+):\s*(.*)$/
const REQUEST_LIST = /RequestList\.add: Host: (.*?), URI: (.*?) \((\d+)\)/
const COMPLETED_REQUEST = /Completed request Host: (.*?), URI: (.*?) \((\d+)\)/
const VHOST_COOKIE = /Found vhostname from Cookie, vhid: (\d+)/
const VHOST_ID = /Virtual host ID: (\d+)/
const AUTOSTART =
  /Setting AutoStartInfo: Resource: ([^,]+), URI: ([^,]+), FormFill: (true|false), TopNav: (true|false)/
const HTTP_STATUS = /^HTTP\/1\.[01] (\d{3})\b/
const HTTP_HEADER = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):\s*(.*)$/
const SENSITIVE_HEADER = /authorization|cookie|token|secret|api[-_]?key|x-api|proxy-authorization/i
const MEANINGFUL_MESSAGE =
  /Request line:|Request: (?:host|cookie|user-agent):|Found vhostname|Virtual host ID|AutoStartInfo|autostart request|Set vhost|Redirect|Sending headers with new Session ID|Completed request|New session ID|No available methods|No Reject|Request was an autostart|Got request for virtual host/i

function parseNaiveUtc(value: string): number | null {
  const match = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\.(\d{3})$/.exec(value)
  if (!match) return null
  const [, year, month, day, hour, minute, second, millis] = match
  const ms = Date.UTC(
    Number(year),
    Number(month) - 1,
    Number(day),
    Number(hour),
    Number(minute),
    Number(second),
    Number(millis),
  )
  return Number.isFinite(ms) ? ms : null
}

function parseLine(raw: string): LogLine | null {
  const match = LINE_PREFIX.exec(raw)
  if (!match) return null
  const [, timestampLabel, logger, thread, ref, message] = match
  if (!timestampLabel || !logger || !thread || message === undefined) return null
  return {
    timestampLabel,
    naiveMs: parseNaiveUtc(timestampLabel),
    logger,
    thread,
    ref: ref && ref !== '????-????' ? ref : null,
    message,
  }
}

function parseCookieHeader(value: string): EvidenceHeader[] {
  return value
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean)
    .flatMap((part): EvidenceHeader[] => {
      const equals = part.indexOf('=')
      if (equals < 1) return []
      const name = part.slice(0, equals).trim()
      if (!name) return []
      return [{ name, value: part.slice(equals + 1).trim(), sensitive: true }]
    })
}

function headerName(value: string): string {
  return value.trim().toLowerCase()
}

function pushHeader(target: EvidenceHeader[], name: string, value: string): void {
  target.push({
    name: name.trim(),
    value: value.trim(),
    sensitive: SENSITIVE_HEADER.test(name),
  })
}

function appendRaw(entry: OneGateEvidenceEntry, line: string, markTruncated: () => void): void {
  if (entry.raw.length >= EVIDENCE_RAW_LIMIT) {
    markTruncated()
    return
  }
  entry.raw = `${entry.raw}${entry.raw ? '\n' : ''}${line}`.slice(0, EVIDENCE_RAW_LIMIT)
}

function parseResponseLine(
  entry: OneGateEvidenceEntry,
  line: string,
  onDate: (value: string) => void,
): void {
  const status = HTTP_STATUS.exec(line)
  if (status) {
    entry.responseStatus = Number(status[1])
    return
  }
  const header = HTTP_HEADER.exec(line)
  if (!header) return
  const [, name, value] = header
  if (!name || value === undefined) return
  pushHeader(entry.responseHeaders, name, value)
  if (headerName(name) === 'location') entry.location = value.trim()
  if (headerName(name) === 'set-cookie') entry.setCookies.push(value.trim())
  if (headerName(name) === 'date') onDate(value.trim())
}

function parseMessage(entry: OneGateEvidenceEntry, message: string): void {
  const requestLine = REQUEST_LINE.exec(message)
  if (requestLine) {
    entry.method = requestLine[1] ?? null
    entry.uri = requestLine[2] ?? null
    return
  }

  const requestHeader = REQUEST_HEADER.exec(message)
  if (requestHeader) {
    const name = requestHeader[1] ?? ''
    const value = requestHeader[2] ?? ''
    pushHeader(entry.requestHeaders, name, value)
    const lower = headerName(name)
    if (lower === 'host') entry.host = value.trim()
    if (lower === 'cookie') entry.cookies = parseCookieHeader(value)
    return
  }

  const requestList = REQUEST_LIST.exec(message)
  if (requestList) {
    if (!entry.host) entry.host = requestList[1]?.trim() ?? null
    if (!entry.uri) entry.uri = requestList[2]?.trim() ?? null
    entry.requestId = requestList[3] ?? null
    return
  }

  const vhostCookie = VHOST_COOKIE.exec(message)
  if (vhostCookie) {
    entry.vhostId = vhostCookie[1] ?? null
    return
  }
  const vhostId = VHOST_ID.exec(message)
  if (vhostId) {
    entry.vhostId = entry.vhostId ?? vhostId[1] ?? null
    return
  }

  const autostart = AUTOSTART.exec(message)
  if (autostart) {
    entry.autostartResource = autostart[1]?.trim() ?? null
    entry.autostartUri = autostart[2]?.trim() ?? null
    entry.autostartFormFill = autostart[3] === 'true'
    entry.autostartTopNav = autostart[4] === 'true'
  }
}

function formatOffset(offsetMinutes: number): string {
  const sign = offsetMinutes >= 0 ? '+' : '-'
  const absolute = Math.abs(offsetMinutes)
  const hours = Math.floor(absolute / 60)
  const minutes = absolute % 60
  return `UTC${sign}${String(hours).padStart(2, '0')}:${String(minutes).padStart(2, '0')}`
}

function newEntry(line: LogLine, lineNumber: number): OneGateEvidenceEntry {
  return {
    id: stableEvidenceId(
      'onegate',
      `${line.timestampLabel}|${line.ref ?? ''}|${lineNumber}|${line.message.slice(0, 200)}`,
    ),
    source: 'onegate',
    timestampMs: line.naiveMs,
    timestampLabel: line.timestampLabel,
    thread: line.thread,
    sessionRef: line.ref,
    requestId: null,
    method: null,
    uri: null,
    host: null,
    requestHeaders: [],
    cookies: [],
    vhostId: null,
    responseStatus: null,
    responseHeaders: [],
    location: null,
    setCookies: [],
    autostartResource: null,
    autostartUri: null,
    autostartFormFill: null,
    autostartTopNav: null,
    messages: [],
    raw: '',
    lineStart: lineNumber,
    lineEnd: lineNumber,
  }
}

/**
 * Parses the block-structured OneGate debug log. Request blocks begin at a
 * "Request line:" message; un-prefixed HTTP response lines are attached to the
 * active request. The raw block is retained even when field parsing fails.
 */
export function parseOneGateLog(text: string, fileName: string, bytes?: number): ParsedOneGateLog {
  const entries: OneGateEvidenceEntry[] = []
  const warnings: string[] = []
  let current: OneGateEvidenceEntry | null = null
  let truncated = false
  let ignoredLines = 0
  let observedOffsetMinutes: number | null = null
  let dateHeaderSeen = false

  const markTruncated = (): void => {
    truncated = true
  }
  const onDate = (value: string): void => {
    if (dateHeaderSeen || !current?.timestampMs) return
    const parsed = Date.parse(value)
    if (!Number.isFinite(parsed)) return
    dateHeaderSeen = true
    const offset = Math.round((current.timestampMs - parsed) / 60_000)
    if (Math.abs(offset) <= 14 * 60) observedOffsetMinutes = offset
  }
  const finish = (): void => {
    if (!current) return
    current.lineEnd = Math.max(current.lineEnd, current.lineStart)
    entries.push(current)
    current = null
  }

  const lines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n')
  for (let index = 0; index < lines.length; index += 1) {
    if (entries.length >= EVIDENCE_MAX_ONEGATE_ENTRIES) {
      truncated = true
      break
    }
    const rawLine = lines[index] ?? ''
    if (rawLine.trim() === '') continue
    const parsed = parseLine(rawLine)

    if (!parsed) {
      if (current) {
        current.lineEnd = index + 1
        appendRaw(current, rawLine, markTruncated)
        parseResponseLine(current, rawLine, onDate)
      }
      continue
    }

    if (parsed.message.includes('Request line:')) {
      finish()
      current = newEntry(parsed, index + 1)
    } else if (!current) {
      ignoredLines += 1
      continue
    }

    if (!current) continue
    current.lineEnd = index + 1
    appendRaw(current, rawLine, markTruncated)
    if (current.messages.length < 300 && MEANINGFUL_MESSAGE.test(parsed.message)) {
      current.messages.push(parsed.message)
    }
    parseMessage(current, parsed.message)
    if (parsed.ref && !current.sessionRef) current.sessionRef = parsed.ref
    const completed = COMPLETED_REQUEST.exec(parsed.message)
    if (
      parsed.message.includes('Completed request') &&
      completed &&
      (!current.requestId || completed[3] === current.requestId)
    ) {
      finish()
    }
  }
  finish()

  if (entries.length === 0) {
    warnings.push('No OneGate request blocks were found. Expected a line containing "Request line:".')
  }
  if (ignoredLines > 0) {
    warnings.push(
      `${ignoredLines.toLocaleString()} OneGate lines outside request blocks were ignored.`,
    )
  }
  if (truncated) {
    warnings.push(
      `OneGate log was truncated to ${EVIDENCE_MAX_ONEGATE_ENTRIES.toLocaleString()} request blocks or the display limit.`,
    )
  }

  const effectiveOffset =
    observedOffsetMinutes ?? -new Date().getTimezoneOffset()
  for (const entry of entries) {
    if (entry.timestampMs !== null) {
      entry.timestampMs -= effectiveOffset * 60_000
    }
  }

  const note = dateHeaderSeen
    ? `Timestamps normalized using ${formatOffset(effectiveOffset)} inferred from HTTP Date headers.`
    : `No HTTP Date header was found; timestamps assume the browser timezone (${formatOffset(effectiveOffset)}).`

  const file: EvidenceFile = {
    kind: 'onegate',
    name: fileName,
    bytes: bytes ?? new TextEncoder().encode(text).byteLength,
    importedAt: new Date().toISOString(),
    entries: entries.length,
    truncated,
    note: `${note}  Debug-only lines stay in the raw block but are not shown as events.`,
  }

  return { entries, file, warnings }
}

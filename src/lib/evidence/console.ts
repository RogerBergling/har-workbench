import {
  EVIDENCE_MAX_CONSOLE_ENTRIES,
  EVIDENCE_MESSAGE_LIMIT,
  EVIDENCE_RAW_LIMIT,
  type ConsoleEvidenceEntry,
  type ConsoleLevel,
  type EvidenceFile,
} from './types'
import { stableEvidenceId } from './id'

export interface ParsedConsoleLog {
  entries: ConsoleEvidenceEntry[]
  file: EvidenceFile
  warnings: string[]
}

interface LinePrefix {
  timestampLabel: string | null
  timestampMs: number | null
  rest: string
}

const ISO_PREFIX =
  /^\[?(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,3}))?(Z|[+-]\d{2}:?\d{2})?\]?\s+(.*)$/
const TIME_PREFIX = /^\[?(\d{2}:\d{2}:\d{2}(?:[.,]\d{1,3})?)\]?\s+(.*)$/
const LEVEL_PREFIX = /^\[?(error|warn|warning|info|debug|log|trace)\]?[:\s-]+/i

function parseMillis(value: string | undefined): number {
  if (!value) return 0
  return Number(value.length === 1 ? `${value}00` : value.length === 2 ? `${value}0` : value)
}

function parseLinePrefix(line: string): LinePrefix {
  const iso = ISO_PREFIX.exec(line)
  if (iso) {
    const [, date, time, millis, zone, rest] = iso
    if (!date || !time || rest === undefined) {
      return { timestampLabel: null, timestampMs: null, rest: line }
    }
    const [year, month, day] = date.split('-').map(Number)
    const [hour, minute, second] = time.split(':').map(Number)
    if (
      year === undefined ||
      month === undefined ||
      day === undefined ||
      hour === undefined ||
      minute === undefined ||
      second === undefined
    ) {
      return { timestampLabel: null, timestampMs: null, rest: line }
    }
    const ms = parseMillis(millis)
    let timestampMs: number | null = null
    if (
      zone &&
      Number.isFinite(year) &&
      Number.isFinite(month) &&
      Number.isFinite(day) &&
      Number.isFinite(hour) &&
      Number.isFinite(minute) &&
      Number.isFinite(second)
    ) {
      const milliseconds = millis ? `.${String(ms).padStart(3, '0')}` : ''
      timestampMs = Date.parse(`${date}T${time}${milliseconds}${zone}`)
    } else if (
      Number.isFinite(year) &&
      Number.isFinite(month) &&
      Number.isFinite(day) &&
      Number.isFinite(hour) &&
      Number.isFinite(minute) &&
      Number.isFinite(second)
    ) {
      timestampMs = new Date(year, month - 1, day, hour, minute, second, ms).getTime()
    }
    return {
      timestampLabel: `${date} ${time}${millis ? `.${millis}` : ''}`,
      timestampMs: Number.isFinite(timestampMs) ? timestampMs : null,
      rest,
    }
  }

  const time = TIME_PREFIX.exec(line)
  if (time) {
    const [, label, rest] = time
    if (!label || rest === undefined) {
      return { timestampLabel: null, timestampMs: null, rest: line }
    }
    return { timestampLabel: label, timestampMs: null, rest }
  }

  return { timestampLabel: null, timestampMs: null, rest: line }
}

function detectLevel(line: string): { level: ConsoleLevel; message: string } {
  const prefixed = LEVEL_PREFIX.exec(line)
  if (prefixed) {
    const rawLevel = (prefixed[1] ?? '').toLowerCase()
    const level: ConsoleLevel =
      rawLevel === 'error'
        ? 'error'
        : rawLevel === 'warn' || rawLevel === 'warning'
          ? 'warning'
          : rawLevel === 'info'
            ? 'info'
            : rawLevel === 'debug'
              ? 'debug'
              : rawLevel === 'trace'
                ? 'debug'
                : 'log'
    return { level, message: line.slice(prefixed[0].length) }
  }
  if (/^uncaught\b|^failed to load\b|^refused to\b|\bnet::err_|\btypeerror\b|\breferenceerror\b|\bsyntaxerror\b/i.test(line)) {
    return { level: 'error', message: line }
  }
  if (/^warn(?:ing)?\b|\bdeprecated\b|\bmixed content\b|\bcookie\b.*\breject/i.test(line)) {
    return { level: 'warning', message: line }
  }
  return { level: 'log', message: line }
}

function extractSource(line: string): {
  sourceUrl: string | null
  sourceLine: number | null
  sourceColumn: number | null
} {
  const withPosition = /(https?:\/\/[^\s()'"]+?):(\d+):(\d+)/.exec(line)
  if (withPosition) {
    return {
      sourceUrl: (withPosition[1] ?? '').replace(/[.,;]+$/, ''),
      sourceLine: Number(withPosition[2]) || null,
      sourceColumn: Number(withPosition[3]) || null,
    }
  }
  const plain = /(https?:\/\/[^\s()'"]+)/.exec(line)
  if (plain) {
    return {
      sourceUrl: (plain[1] ?? '').replace(/[.,;)]+$/, ''),
      sourceLine: null,
      sourceColumn: null,
    }
  }
  return { sourceUrl: null, sourceLine: null, sourceColumn: null }
}

function appendRaw(entry: ConsoleEvidenceEntry, line: string, truncated: () => void): void {
  if (entry.raw.length < EVIDENCE_RAW_LIMIT) {
    entry.raw = `${entry.raw}\n${line}`
  } else {
    truncated()
  }
}

/**
 * Parses a browser console export. Chrome/Firefox exports are not standardized,
 * so timestamps and levels are best-effort while the raw lines are always kept.
 */
export function parseConsoleLog(text: string, fileName: string, bytes?: number): ParsedConsoleLog {
  const warnings: string[] = []
  const entries: ConsoleEvidenceEntry[] = []
  let truncated = false
  let sawTimestamp = false
  let sawMissingTimestamp = false
  let previous: ConsoleEvidenceEntry | null = null
  const noteTruncated = (): void => {
    truncated = true
  }

  const lines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n')
  for (let index = 0; index < lines.length; index += 1) {
    if (entries.length >= EVIDENCE_MAX_CONSOLE_ENTRIES) {
      truncated = true
      break
    }
    const rawLine = lines[index] ?? ''
    if (rawLine.trim() === '') {
      if (previous) appendRaw(previous, rawLine, noteTruncated)
      continue
    }

    const prefix = parseLinePrefix(rawLine)
    const hasTimestamp = prefix.timestampLabel !== null
    if (hasTimestamp) sawTimestamp = true

    if (!hasTimestamp && previous) {
      if (/^\s/.test(rawLine) || /^\s*at\s|^Caused by:/i.test(rawLine)) {
        previous.stack.push(rawLine.trim())
        appendRaw(previous, rawLine, noteTruncated)
        continue
      }
      // Non-indented lines without timestamps are separate console messages,
      // not continuations. This keeps order-only exports usable.
    }

    if (!hasTimestamp) sawMissingTimestamp = true
    const detected = detectLevel(prefix.rest)
    const source = extractSource(prefix.rest)
    const message =
      detected.message.length > EVIDENCE_MESSAGE_LIMIT
        ? `${detected.message.slice(0, EVIDENCE_MESSAGE_LIMIT)}…`
        : detected.message
    const entry: ConsoleEvidenceEntry = {
      id: stableEvidenceId(
        'console',
        `${index}|${prefix.timestampLabel ?? ''}|${prefix.rest.slice(0, 300)}`,
      ),
      source: 'console',
      timestampMs: prefix.timestampMs,
      timestampLabel: prefix.timestampLabel,
      level: detected.level,
      message,
      sourceUrl: source.sourceUrl,
      sourceLine: source.sourceLine,
      sourceColumn: source.sourceColumn,
      stack: [],
      raw: rawLine.slice(0, EVIDENCE_RAW_LIMIT),
      lineNumber: index + 1,
    }
    entries.push(entry)
    previous = entry
  }

  if (truncated) {
    warnings.push(
      `Console log was truncated to ${EVIDENCE_MAX_CONSOLE_ENTRIES.toLocaleString()} entries or the display limit.`,
    )
  }
  if (!sawTimestamp) {
    warnings.push(
      'No console timestamps were found. Correlation to HAR requests will rely on URLs, order and manual linking.',
    )
  } else if (sawMissingTimestamp) {
    warnings.push('Some console entries have no timestamp; their correlation is approximate.')
  }

  const file: EvidenceFile = {
    kind: 'console',
    name: fileName,
    bytes: bytes ?? new TextEncoder().encode(text).byteLength,
    importedAt: new Date().toISOString(),
    entries: entries.length,
    truncated,
    note: sawTimestamp
      ? `${sawMissingTimestamp ? 'Some entries have timestamps. ' : ''}Timestamp values without a zone are interpreted in the browser timezone.`
      : 'No timestamps found.',
  }

  return { entries, file, warnings }
}

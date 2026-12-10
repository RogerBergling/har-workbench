import { DEFAULT_REDACTION_OPTIONS, redactText } from '../security/redact'

export interface SensitiveFinding {
  path: string
  count: number
}

type UnknownRecord = Record<string, unknown>

const PASSWORD_FIELD =
  /(?:password|passwd|pwd|l[oö]senord)\s*["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^&\s,;]+)/gi

function redactString(text: string): { text: string; changed: boolean } {
  const fields: string[] = []
  const masked = text.replace(PASSWORD_FIELD, (match) => {
    fields.push(match)
    return `__HAR_WORKBENCH_PASSWORD_${fields.length - 1}__`
  })
  const redacted = redactText(masked, DEFAULT_REDACTION_OPTIONS)
  const restored = redacted.replace(
    /__HAR_WORKBENCH_PASSWORD_(\d+)__/g,
    (_, index: string) => fields[Number(index)] ?? '',
  )
  return { text: restored, changed: restored !== text }
}

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function walk(
  value: unknown,
  path: string,
  visit: (text: string, path: string) => void,
): void {
  if (typeof value === 'string') {
    visit(value, path)
    return
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => walk(item, `${path}[${index}]`, visit))
    return
  }
  if (!isRecord(value)) return
  for (const [key, item] of Object.entries(value)) {
    if (key === '__proto__' || key === 'constructor') continue
    walk(item, path ? `${path}.${key}` : key, visit)
  }
}

/** Finds strings that the redaction engine would change. */
export function findSensitiveValues(value: unknown): SensitiveFinding[] {
  const findings: SensitiveFinding[] = []
  walk(value, '', (text, path) => {
    const redacted = redactString(text)
    if (!redacted.changed) return
    findings.push({ path: path || 'payload', count: 1 })
  })
  return findings
}

/** Redacts every string in the payload. Source evidence is not modified. */
export function redactSensitiveValues<T>(value: T): { value: T; count: number } {
  let count = 0
  const map = (item: unknown, path: string): unknown => {
    if (typeof item === 'string') {
      const redacted = redactString(item)
      if (redacted.changed) count += 1
      return redacted.text
    }
    if (Array.isArray(item)) {
      return item.map((entry, index) => map(entry, `${path}[${index}]`))
    }
    if (!isRecord(item)) return item
    const next: UnknownRecord = {}
    for (const [key, entry] of Object.entries(item)) {
      if (key === '__proto__' || key === 'constructor') continue
      next[key] = map(entry, path ? `${path}.${key}` : key)
    }
    return next
  }
  return { value: map(value, '') as T, count }
}

export interface PasswordFinding {
  path: string
  field: string
  length: number
}

type UnknownRecord = Record<string, unknown>

const PASSWORD_VALUE =
  /(\b(?:password|passwd|pwd|l[oö]senord)\b\s*["']?\s*[:=]\s*)(?:"([^"]*)"|'([^']*)'|([^&\s,;]+))/gi

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function normalizeField(value: string): string {
  return value.toLowerCase().replace('ö', 'o')
}

function shouldReplace(value: string | undefined): boolean {
  if (!value) return false
  return value !== 'password' && value !== '[redacted]'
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

export function findPasswords(value: unknown): PasswordFinding[] {
  const findings: PasswordFinding[] = []
  walk(value, '', (text, path) => {
    for (const match of text.matchAll(PASSWORD_VALUE)) {
      const fieldMatch = /(password|passwd|pwd|l[oö]senord)/i.exec(match[1] ?? '')
      const field = normalizeField(fieldMatch?.[1] ?? 'password')
      const password = match[2] ?? match[3] ?? match[4]
      if (!password || !shouldReplace(password)) continue
      findings.push({
        path: path || 'payload',
        field,
        length: password.length,
      })
    }
  })
  return findings
}

function replaceInText(text: string): { text: string; count: number } {
  let count = 0
  const replaced = text.replace(
    PASSWORD_VALUE,
    (
      full: string,
      prefix: string,
      doubleQuoted: string | undefined,
      singleQuoted: string | undefined,
      bare: string | undefined,
    ) => {
      const password = doubleQuoted ?? singleQuoted ?? bare
      if (!shouldReplace(password)) return full
      count += 1
      const placeholder = doubleQuoted !== undefined
        ? '"password"'
        : singleQuoted !== undefined
          ? "'password'"
          : 'password'
      return `${prefix}${placeholder}`
    },
  )
  return { text: replaced, count }
}

function cloneAndReplace(value: unknown): { value: unknown; count: number } {
  if (typeof value === 'string') {
    const result = replaceInText(value)
    return { value: result.text, count: result.count }
  }
  if (Array.isArray(value)) {
    let count = 0
    const next = value.map((item) => {
      const result = cloneAndReplace(item)
      count += result.count
      return result.value
    })
    return { value: next, count }
  }
  if (!isRecord(value)) return { value, count: 0 }
  let count = 0
  const next: UnknownRecord = {}
  for (const [key, item] of Object.entries(value)) {
    if (key === '__proto__' || key === 'constructor') continue
    const result = cloneAndReplace(item)
    count += result.count
    next[key] = result.value
  }
  return { value: next, count }
}

/** Replaces every password value with the literal word `password`. */
export function replacePasswords<T>(value: T): { value: T; count: number } {
  const result = cloneAndReplace(value)
  return { value: result.value as T, count: result.count }
}

import type { NormalizedEntry } from './har/types'
import { decodedBody, decodedPostData } from './content'

export interface BodyDiff {
  added: string[]
  removed: string[]
  changed: string[]
  typeChanges: string[]
  truncated: boolean
}

export interface EntryBodyDiff {
  entryId: number
  method: string
  url: string
  request: BodyDiff | null
  response: BodyDiff | null
}

type FlatValue = { type: string; value: string }

function flatType(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  return typeof value
}

function stringValue(value: unknown): string {
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return ''
}

function flatten(
  value: unknown,
  path: string,
  target: Map<string, FlatValue>,
  depth: number,
): void {
  if (target.size >= 600 || depth > 20) return
  if (Array.isArray(value)) {
    if (value.length === 0) {
      target.set(path, { type: 'array', value: '[]' })
      return
    }
    for (const [index, item] of value.entries()) {
      flatten(item, `${path}[${index}]`, target, depth + 1)
    }
    return
  }
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value)
    if (entries.length === 0) {
      target.set(path, { type: 'object', value: '{}' })
      return
    }
    for (const [key, item] of entries) {
      if (key === '__proto__' || key === 'constructor') continue
      flatten(item, `${path}.${key}`, target, depth + 1)
    }
    return
  }
  target.set(path, { type: flatType(value), value: stringValue(value) })
}

function parse(text: string): unknown | null {
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}

export function diffJsonTexts(baseline: string, current: string): BodyDiff | null {
  const beforeValue = parse(baseline)
  const afterValue = parse(current)
  if (beforeValue === null || afterValue === null) return null
  const before = new Map<string, FlatValue>()
  const after = new Map<string, FlatValue>()
  flatten(beforeValue, '$', before, 0)
  flatten(afterValue, '$', after, 0)
  const added: string[] = []
  const removed: string[] = []
  const changed: string[] = []
  const typeChanges: string[] = []
  for (const [path, value] of after) {
    const previous = before.get(path)
    if (!previous) {
      added.push(path)
    } else if (previous.type !== value.type) {
      typeChanges.push(`${path}: ${previous.type} → ${value.type}`)
    } else if (previous.value !== value.value) {
      changed.push(path)
    }
  }
  for (const path of before.keys()) {
    if (!after.has(path)) removed.push(path)
  }
  const truncated = added.length + removed.length + changed.length + typeChanges.length > 500
  return {
    added: added.slice(0, 200),
    removed: removed.slice(0, 200),
    changed: changed.slice(0, 200),
    typeChanges: typeChanges.slice(0, 100),
    truncated,
  }
}

export function diffEntryBodies(
  baseline: NormalizedEntry,
  current: NormalizedEntry,
): EntryBodyDiff | null {
  const baselineRequest = baseline.request.postData
    ? decodedPostData(baseline.request.postData, 1_000_000)
    : null
  const currentRequest = current.request.postData
    ? decodedPostData(current.request.postData, 1_000_000)
    : null
  const request =
    baselineRequest?.text && currentRequest?.text
      ? diffJsonTexts(baselineRequest.text, currentRequest.text)
      : null
  const baselineResponse = decodedBody(baseline.response.content, 1_000_000)
  const currentResponse = decodedBody(current.response.content, 1_000_000)
  const response =
    baselineResponse.text && currentResponse.text
      ? diffJsonTexts(baselineResponse.text, currentResponse.text)
      : null
  if (!request && !response) return null
  return {
    entryId: current.id,
    method: current.method,
    url: current.url,
    request,
    response,
  }
}

export function bodyDiffChanged(diff: BodyDiff | null): boolean {
  return Boolean(
    diff &&
      (diff.added.length > 0 ||
        diff.removed.length > 0 ||
        diff.changed.length > 0 ||
        diff.typeChanges.length > 0),
  )
}

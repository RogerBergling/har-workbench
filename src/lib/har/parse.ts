import type {
  CacheInfo,
  HarDocument,
  InitiatorInfo,
  NormalizedContent,
  NormalizedCookie,
  NormalizedEntry,
  NormalizedHeader,
  NormalizedPage,
  NormalizedPostData,
  ParseProgress,
  ParseWarning,
  PostDataParam,
  QueryParam,
  ResourceType,
  SizeBreakdown,
  TimingBreakdown,
  WebSocketMessage,
} from './types'
import { MAX_ENTRIES, MAX_FILE_BYTES, STREAMING_THRESHOLD_BYTES } from './types'
import { bodyKindFromMime } from '../content'
import {
  getContentType,
  getHeaderValue,
  isCompressedEncoding,
  isSensitiveCookieName,
  parseSetCookieHeader,
  headerValueLooksSecret,
  headerToNormalized,
} from '../http'
import { isSensitiveName } from '../url'
import { isSameSite, registrableDomain } from '../domain'

export type HarParseErrorCode =
  | 'FILE_TOO_LARGE'
  | 'EMPTY_FILE'
  | 'READ_FAILED'
  | 'INVALID_JSON'
  | 'NOT_HAR'
  | 'NO_ENTRIES'
  | 'TOO_MANY_ENTRIES'

export class HarParseError extends Error {
  readonly code: HarParseErrorCode

  constructor(code: HarParseErrorCode, message: string) {
    super(message)
    this.name = 'HarParseError'
    this.code = code
  }
}

export interface ParseInput {
  name: string
  size: number
  text(): Promise<string>
  stream?(): ReadableStream<Uint8Array>
}

type UnknownRecord = Record<string, unknown>

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function textValue(value: unknown): string | null {
  return typeof value === 'string' ? value : null
}

function numberValue(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function nonNegative(value: unknown): number | null {
  const parsed = numberValue(value)
  return parsed !== null && parsed >= 0 ? parsed : null
}

function normalizeHeaders(value: unknown): NormalizedHeader[] {
  if (!Array.isArray(value)) return []
  const headers: NormalizedHeader[] = []
  for (const item of value) {
    if (!isRecord(item)) continue
    const name = textValue(item.name)?.trim()
    if (!name) continue
    const headerValue = textValue(item.value) ?? ''
    headers.push(headerToNormalized({ name, value: headerValue }))
  }
  return headers
}

function normalizeCookies(value: unknown): NormalizedCookie[] {
  if (!Array.isArray(value)) return []
  const cookies: NormalizedCookie[] = []
  for (const item of value) {
    if (!isRecord(item)) continue
    const name = textValue(item.name)?.trim()
    if (!name) continue
    const cookieValue = textValue(item.value) ?? ''
    const expires = textValue(item.expires)
    cookies.push({
      name,
      value: cookieValue,
      domain: textValue(item.domain),
      path: textValue(item.path),
      expires: expires || null,
      httpOnly: item.httpOnly === true,
      secure: item.secure === true,
      sameSite: textValue(item.sameSite),
      session: !expires,
      sensitive: isSensitiveCookieName(name) || headerValueLooksSecret(cookieValue),
      attributesKnown: true,
    })
  }
  return cookies
}

function cookieHeaderFallback(headers: NormalizedHeader[]): NormalizedCookie[] {
  const header = getHeaderValue(headers, 'cookie')
  if (!header) return []
  return header
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const equals = part.indexOf('=')
      const name = equals > 0 ? part.slice(0, equals).trim() : part
      const value = equals > 0 ? part.slice(equals + 1).trim() : ''
      return {
        name,
        value,
        domain: null,
        path: null,
        expires: null,
        httpOnly: false,
        secure: false,
        sameSite: null,
        session: true,
        sensitive: isSensitiveCookieName(name) || headerValueLooksSecret(value),
        attributesKnown: false,
      }
    })
}

function setCookieFallback(headers: NormalizedHeader[]): NormalizedCookie[] {
  const result: NormalizedCookie[] = []
  for (const header of headers) {
    if (header.name.trim().toLowerCase() !== 'set-cookie') continue
    const parsed = parseSetCookieHeader(header.value)
    if (parsed) result.push(parsed)
  }
  return result
}

function normalizeParams(value: unknown): PostDataParam[] {
  if (!Array.isArray(value)) return []
  const params: PostDataParam[] = []
  for (const item of value) {
    if (!isRecord(item)) continue
    const name = textValue(item.name) ?? ''
    if (!name) continue
    params.push({
      name,
      value: textValue(item.value) ?? '',
      sensitive: isSensitiveName(name),
      fileName: textValue(item.fileName),
      contentType: textValue(item.contentType),
    })
  }
  return params
}

function queryFromRaw(value: unknown): QueryParam[] {
  if (!Array.isArray(value)) return []
  const result: QueryParam[] = []
  for (const item of value) {
    if (!isRecord(item)) continue
    const name = textValue(item.name) ?? ''
    if (!name) continue
    result.push({
      name,
      value: textValue(item.value) ?? '',
      sensitive: isSensitiveName(name),
    })
  }
  return result
}

function queryFromUrl(url: URL | null): QueryParam[] {
  if (!url) return []
  const result: QueryParam[] = []
  for (const [name, value] of url.searchParams) {
    result.push({ name, value, sensitive: isSensitiveName(name) })
  }
  return result
}

function normalizePostData(value: unknown): NormalizedPostData | null {
  if (!isRecord(value)) return null
  const mimeType = textValue(value.mimeType) ?? ''
  const text = textValue(value.text)
  const encoding = textValue(value.encoding)
  const base64 = encoding?.toLowerCase() === 'base64'
  return {
    mimeType,
    text,
    encoding,
    params: normalizeParams(value.params),
    kind: bodyKindFromMime(mimeType, text, base64),
    base64,
  }
}

function normalizeTimings(value: unknown): TimingBreakdown {
  const raw = isRecord(value) ? value : {}
  const timing = (key: string): number | null => nonNegative(raw[key])
  return {
    blocked: timing('blocked'),
    dns: timing('dns'),
    connect: timing('connect'),
    ssl: timing('ssl'),
    send: timing('send'),
    wait: timing('wait'),
    receive: timing('receive'),
  }
}

function sumTimings(timings: TimingBreakdown): number {
  return [
    timings.blocked,
    timings.dns,
    timings.connect,
    timings.send,
    timings.wait,
    timings.receive,
  ].reduce<number>((total, value) => total + (value ?? 0), 0)
}

function utf8Length(value: string): number {
  if (!value) return 0
  return new TextEncoder().encode(value).length
}

function estimateBase64Bytes(value: string): number {
  const normalized = value.replace(/\s+/g, '')
  const padding = normalized.endsWith('==') ? 2 : normalized.endsWith('=') ? 1 : 0
  return Math.max(0, Math.floor((normalized.length * 3) / 4) - padding)
}

function normalizeContent(
  value: unknown,
  fallbackMime: string,
): { content: NormalizedContent; contentBytes: number } {
  const raw = isRecord(value) ? value : {}
  const mimeType = (textValue(raw.mimeType) ?? fallbackMime).toLowerCase()
  const text = textValue(raw.text)
  const encoding = textValue(raw.encoding)
  const base64 = encoding?.toLowerCase() === 'base64'
  const declaredSize = nonNegative(raw.size)
  const declaredCompression = nonNegative(raw.compression)
  const fallbackBytes = text ? (base64 ? estimateBase64Bytes(text) : utf8Length(text)) : 0
  const contentBytes = declaredSize ?? fallbackBytes
  return {
    content: {
      mimeType,
      text,
      encoding,
      size: contentBytes,
      compression: declaredCompression,
      kind: bodyKindFromMime(mimeType, text, base64),
      base64,
    },
    contentBytes,
  }
}

function normalizeCache(
  requestHeaders: NormalizedHeader[],
  responseHeaders: NormalizedHeader[],
  status: number,
  transferSize: number | null,
  fromCacheValue: unknown,
): CacheInfo {
  let fromCache: string | null = null
  if (typeof fromCacheValue === 'boolean' && fromCacheValue) fromCache = 'cache'
  else if (typeof fromCacheValue === 'string' && fromCacheValue) fromCache = fromCacheValue
  const xCache = (getHeaderValue(responseHeaders, 'x-cache') ?? '').toLowerCase()
  const cfCache = (getHeaderValue(responseHeaders, 'cf-cache-status') ?? '').toLowerCase()
  const headerHit = /\bhit\b|\btcp_hit\b/.test(xCache) || cfCache === 'hit'
  const ageValue = getHeaderValue(responseHeaders, 'age')
  const ageSeconds = ageValue && /^\d+$/.test(ageValue.trim()) ? Number(ageValue.trim()) : null
  const requestCacheControl = getHeaderValue(requestHeaders, 'cache-control')
  const responseCacheControl = getHeaderValue(responseHeaders, 'cache-control')
  return {
    fromCache,
    hit: fromCache !== null || headerHit || (transferSize === 0 && status === 200 && ageSeconds !== null),
    revalidated: status === 304,
    requestCacheControl,
    responseCacheControl,
    ageSeconds,
    etag: getHeaderValue(responseHeaders, 'etag'),
    lastModified: getHeaderValue(responseHeaders, 'last-modified'),
    expires: getHeaderValue(responseHeaders, 'expires'),
  }
}

function normalizeInitiator(value: unknown): InitiatorInfo | null {
  if (!isRecord(value)) return null
  let url = textValue(value.url)
  let lineNumber = numberValue(value.lineNumber)
  const stack = isRecord(value.stack) ? value.stack : null
  if ((!url || lineNumber === null) && stack && Array.isArray(stack.callFrames)) {
    const first = stack.callFrames[0]
    if (isRecord(first)) {
      url = url ?? textValue(first.url)
      lineNumber = lineNumber ?? numberValue(first.lineNumber)
    }
  }
  return {
    type: textValue(value.type) ?? 'unknown',
    url,
    lineNumber,
  }
}

function normalizeWebSocketMessages(value: unknown): WebSocketMessage[] {
  if (!Array.isArray(value)) return []
  const result: WebSocketMessage[] = []
  for (const item of value) {
    if (!isRecord(item)) continue
    const data = textValue(item.data)
    result.push({
      type: textValue(item.type) ?? 'unknown',
      timeMs: numberValue(item.time),
      opcode: numberValue(item.opcode),
      dataLength: data?.length ?? 0,
      dataPreview: data?.slice(0, 1000) ?? '',
    })
  }
  return result
}

const RESOURCE_TYPES = new Set<ResourceType>([
  'document',
  'stylesheet',
  'script',
  'image',
  'font',
  'xhr',
  'fetch',
  'websocket',
  'media',
  'manifest',
  'wasm',
  'other',
])

function rawResourceType(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null
}

function inferResourceType(mimeType: string, rawType: string | null, path: string): ResourceType {
  if (rawType && RESOURCE_TYPES.has(rawType as ResourceType)) return rawType as ResourceType
  const mime = mimeType.toLowerCase()
  if (mime.includes('text/html') || mime.includes('application/xhtml')) return 'document'
  if (mime === 'text/css') return 'stylesheet'
  if (mime.includes('javascript') || mime.includes('ecmascript')) return 'script'
  if (mime.startsWith('image/')) return 'image'
  if (mime.startsWith('font/') || mime.includes('font-')) return 'font'
  if (mime === 'application/json' || mime.endsWith('+json') || mime === 'application/xml') return 'xhr'
  if (mime.startsWith('audio/') || mime.startsWith('video/')) return 'media'
  if (mime === 'application/manifest+json') return 'manifest'
  if (mime === 'application/wasm') return 'wasm'
  if (mime === 'text/event-stream') return 'fetch'
  if (/\.m?js(?:$|\?)/.test(path)) return 'script'
  if (/\.css(?:$|\?)/.test(path)) return 'stylesheet'
  if (/\.(?:png|jpe?g|gif|webp|avif|svg|ico)(?:$|\?)/.test(path)) return 'image'
  if (/\.(?:woff2?|ttf|otf|eot)(?:$|\?)/.test(path)) return 'font'
  if (/\.wasm(?:$|\?)/.test(path)) return 'wasm'
  return 'other'
}

function normalizeExtensions(entry: UnknownRecord): Record<string, string | number | boolean> {
  const known = new Set([
    '_fromCache',
    '_transferSize',
    '_resourceType',
    '_initiator',
    '_priority',
    '_error',
    '_webSocketMessages',
  ])
  const result: Record<string, string | number | boolean> = {}
  let count = 0
  for (const [key, value] of Object.entries(entry)) {
    if (!key.startsWith('_') || known.has(key)) continue
    if (typeof value === 'string') result[key] = value.slice(0, 300)
    else if (typeof value === 'number' || typeof value === 'boolean') result[key] = value
    else continue
    count += 1
    if (count >= 20) break
  }
  return result
}

function normalizeEntry(raw: UnknownRecord, index: number): NormalizedEntry | null {
  const rawRequest = raw.request
  if (!isRecord(rawRequest)) return null
  const rawResponse = isRecord(raw.response) ? raw.response : null

  const method = (textValue(rawRequest.method) ?? 'GET').toUpperCase()
  const url = textValue(rawRequest.url) ?? ''
  let parsedUrl: URL | null = null
  try {
    parsedUrl = new URL(url)
  } catch {
    parsedUrl = null
  }

  const requestHeaders = normalizeHeaders(rawRequest.headers)
  const responseHeaders = normalizeHeaders(rawResponse?.headers)
  let requestCookies = normalizeCookies(rawRequest.cookies)
  if (requestCookies.length === 0) requestCookies = cookieHeaderFallback(requestHeaders)
  let responseCookies = normalizeCookies(rawResponse?.cookies)
  if (responseCookies.length === 0) responseCookies = setCookieFallback(responseHeaders)

  const rawQuery = queryFromRaw(rawRequest.queryString)
  const query = rawQuery.length > 0 ? rawQuery : queryFromUrl(parsedUrl)

  const responseMime = textValue(isRecord(rawResponse?.content) ? rawResponse.content.mimeType : null)
  const headerMime = getContentType(responseHeaders)
  const mimeType = (responseMime ?? headerMime ?? '').toLowerCase()
  const contentNormalized = normalizeContent(rawResponse?.content, mimeType)
  const postData = normalizePostData(rawRequest.postData)
  const requestHeaderSize = nonNegative(rawRequest.headersSize) ?? 0
  const requestBodySize =
    nonNegative(rawRequest.bodySize) ??
    (postData?.text ? utf8Length(postData.text) : 0)
  const responseHeaderSize = nonNegative(rawResponse?.headersSize) ?? 0
  const rawTransfer = nonNegative(raw?._transferSize)
  const contentBytes = contentNormalized.contentBytes
  const responseBodyBytes = nonNegative(rawResponse?.bodySize) ?? contentBytes
  const transferSize = rawTransfer ?? responseBodyBytes + responseHeaderSize
  const compressionSaved =
    isCompressedEncoding(getHeaderValue(responseHeaders, 'content-encoding')) ||
    (contentNormalized.content.compression ?? 0) > 0
      ? Math.max(0, contentNormalized.content.compression ?? contentBytes - responseBodyBytes)
      : 0

  const sizes: SizeBreakdown = {
    transferBytes: transferSize,
    transferEstimated: rawTransfer === null,
    contentBytes,
    requestHeaderBytes: requestHeaderSize,
    requestBodyBytes: requestBodySize,
    responseHeaderBytes: responseHeaderSize,
    responseBodyBytes,
    compressionSavedBytes: compressionSaved,
  }

  const timings = normalizeTimings(raw.timings)
  const reportedTime = numberValue(raw.time)
  const durationMs =
    reportedTime !== null && reportedTime >= 0 ? reportedTime : sumTimings(timings)
  const startedDateTime = textValue(raw.startedDateTime)
  const startedAtMs = startedDateTime ? Date.parse(startedDateTime) : Number.NaN
  const status = numberValue(rawResponse?.status) ?? 0
  const error =
    textValue(rawResponse?._error) ?? textValue(raw?._error) ?? null
  const failed = status >= 400 || status === 0 || error !== null
  const statusText = textValue(rawResponse?.statusText) ?? ''
  const redirectUrl = textValue(rawResponse?.redirectURL) ?? ''
  const host = parsedUrl?.hostname.toLowerCase() ?? ''
  const scheme = parsedUrl?.protocol.replace(/:$/, '').toLowerCase() ?? ''
  const origin = parsedUrl?.origin ?? ''
  const rawType = rawResourceType(raw._resourceType)
  const path = parsedUrl?.pathname ?? ''
  const cacheInfo = normalizeCache(
    requestHeaders,
    responseHeaders,
    status,
    rawTransfer,
    raw._fromCache,
  )
  const wsMessages = normalizeWebSocketMessages(raw._webSocketMessages)

  return {
    id: index,
    index,
    pageRef: textValue(raw.pageref),
    startedDateTime,
    startedAtMs: Number.isFinite(startedAtMs) ? startedAtMs : null,
    timeReportedMs: reportedTime !== null && reportedTime >= 0 ? reportedTime : null,
    durationMs: Math.max(0, durationMs),
    method,
    url,
    scheme,
    host,
    origin,
    path,
    query,
    status,
    statusText,
    failed,
    httpVersion:
      textValue(rawResponse?.httpVersion) ?? textValue(rawRequest.httpVersion) ?? '',
    mimeType,
    resourceType: inferResourceType(mimeType, rawType, path || url),
    rawResourceType: rawType,
    thirdParty: false,
    primaryDomain: null,
    request: {
      headers: requestHeaders,
      cookies: requestCookies,
      headersSize: requestHeaderSize,
      bodySize: requestBodySize,
      postData,
    },
    response: {
      headers: responseHeaders,
      cookies: responseCookies,
      headersSize: responseHeaderSize,
      bodySize: responseBodyBytes,
      content: contentNormalized.content,
      redirectUrl,
    },
    timings,
    sizes,
    cache: cacheInfo,
    serverIPAddress: textValue(raw.serverIPAddress),
    connection: textValue(raw.connection),
    initiator: normalizeInitiator(raw._initiator),
    priority: textValue(raw._priority),
    error,
    websocketMessages: wsMessages,
    extensions: normalizeExtensions(raw),
  }
}

function normalizePages(value: unknown, warnings: ParseWarning[]): NormalizedPage[] {
  if (!Array.isArray(value)) return []
  const pages: NormalizedPage[] = []
  for (const [index, item] of value.entries()) {
    if (!isRecord(item)) continue
    const id = textValue(item.id)
    if (!id) {
      warnings.push({
        code: 'PAGE_MISSING_ID',
        message: `Page at index ${index} has no id and was ignored.`,
      })
      continue
    }
    const startedDateTime = textValue(item.startedDateTime)
    const startedAtMs = startedDateTime ? Date.parse(startedDateTime) : Number.NaN
    const pageTimings = isRecord(item.pageTimings) ? item.pageTimings : {}
    pages.push({
      id,
      title: textValue(item.title) ?? id,
      startedDateTime,
      startedAtMs: Number.isFinite(startedAtMs) ? startedAtMs : null,
      onContentLoadMs: nonNegative(pageTimings.onContentLoad),
      onLoadMs: nonNegative(pageTimings.onLoad),
      primaryOrigin: null,
      primaryDomain: null,
    })
  }
  return pages
}

function findDocument(entries: NormalizedEntry[]): NormalizedEntry | null {
  return (
    entries.find(
      (entry) =>
        entry.resourceType === 'document' || entry.mimeType.startsWith('text/html'),
    ) ?? entries[0] ?? null
  )
}

function byStart(a: NormalizedEntry, b: NormalizedEntry): number {
  return (a.startedAtMs ?? Number.MAX_SAFE_INTEGER) - (b.startedAtMs ?? Number.MAX_SAFE_INTEGER)
}

interface FinalizeInput {
  fileName: string
  fileSize: number
  logVersion: string
  creatorName: string
  creatorVersion: string
  browser: string | null
  pages: NormalizedPage[]
  entries: NormalizedEntry[]
  warnings: ParseWarning[]
}

function finalizeDocument(input: FinalizeInput): HarDocument {
  const { pages, entries } = input
  for (const page of pages) {
    const pageEntries = entries.filter((entry) => entry.pageRef === page.id).sort(byStart)
    const documentEntry = pageEntries.length > 0 ? findDocument(pageEntries) : null
    page.primaryOrigin = documentEntry?.origin || null
    page.primaryDomain = documentEntry?.host ? registrableDomain(documentEntry.host) : null
  }
  const globalDocument = findDocument([...entries].sort(byStart))
  const primaryOrigin = globalDocument?.origin || null
  const primaryDomain = globalDocument?.host
    ? registrableDomain(globalDocument.host)
    : null
  const pageDomains = new Map(pages.map((page) => [page.id, page.primaryDomain]))

  for (const entry of entries) {
    const entryPrimary = (entry.pageRef ? pageDomains.get(entry.pageRef) : null) ?? primaryDomain
    entry.primaryDomain = entryPrimary
    entry.thirdParty =
      entry.host.length > 0 && entryPrimary !== null && !isSameSite(entry.host, entryPrimary)
  }

  return {
    fileName: input.fileName,
    fileSize: input.fileSize,
    importedAt: new Date().toISOString(),
    logVersion: input.logVersion,
    creator: { name: input.creatorName, version: input.creatorVersion },
    browser: input.browser,
    primaryOrigin,
    primaryDomain,
    pages,
    entries,
    warnings: input.warnings,
  }
}

function extractJsonValue(text: string, key: string): unknown {
  let inString = false
  let escape = false
  let index = 0
  while (index < text.length) {
    const char = text[index]
    if (inString) {
      if (escape) escape = false
      else if (char === '\\') escape = true
      else if (char === '"') inString = false
      index += 1
      continue
    }
    if (char !== '"') {
      index += 1
      continue
    }
    const start = index + 1
    let cursor = start
    let localEscape = false
    while (cursor < text.length) {
      const inner = text[cursor]
      if (localEscape) localEscape = false
      else if (inner === '\\') localEscape = true
      else if (inner === '"') break
      cursor += 1
    }
    if (cursor >= text.length) return null
    const token = text.slice(start, cursor)
    let parsedKey = token
    try {
      parsedKey = JSON.parse(`"${token}"`) as string
    } catch {
      // Keep the raw token for malformed escapes.
    }
    index = cursor + 1
    if (parsedKey !== key) {
      inString = false
      continue
    }
    let valueStart = index
    while (valueStart < text.length && /\s/.test(text[valueStart] ?? '')) valueStart += 1
    if (text[valueStart] !== ':') continue
    valueStart += 1
    while (valueStart < text.length && /\s/.test(text[valueStart] ?? '')) valueStart += 1
    const first = text[valueStart]
    if (first === '"') {
      let end = valueStart + 1
      let valueEscape = false
      while (end < text.length) {
        const inner = text[end]
        if (valueEscape) valueEscape = false
        else if (inner === '\\') valueEscape = true
        else if (inner === '"') break
        end += 1
      }
      try {
        return JSON.parse(text.slice(valueStart, end + 1)) as unknown
      } catch {
        return null
      }
    }
    if (first === '{' || first === '[') {
      const opened = first
      const closed = opened === '{' ? '}' : ']'
      let depth = 0
      let valueInString = false
      let valueEscape = false
      for (let end = valueStart; end < text.length; end += 1) {
        const inner = text[end]
        if (valueInString) {
          if (valueEscape) valueEscape = false
          else if (inner === '\\') valueEscape = true
          else if (inner === '"') valueInString = false
          continue
        }
        if (inner === '"') {
          valueInString = true
          continue
        }
        if (inner === opened) depth += 1
        else if (inner === closed) {
          depth -= 1
          if (depth === 0) {
            try {
              return JSON.parse(text.slice(valueStart, end + 1)) as unknown
            } catch {
              return null
            }
          }
        }
      }
      return null
    }
    let end = valueStart
    while (end < text.length && !/[,}\]]/.test(text[end] ?? '')) end += 1
    try {
      return JSON.parse(text.slice(valueStart, end).trim()) as unknown
    } catch {
      return null
    }
  }
  return null
}

interface StreamMetadata {
  logVersion: string
  creatorName: string
  creatorVersion: string
  browser: string | null
  pages: NormalizedPage[]
}

function metadataFromPrefix(prefix: string, warnings: ParseWarning[]): StreamMetadata {
  const version = extractJsonValue(prefix, 'version')
  const creator = extractJsonValue(prefix, 'creator')
  const browser = extractJsonValue(prefix, 'browser')
  const pagesRaw = extractJsonValue(prefix, 'pages')
  const logVersion = typeof version === 'string' ? version : 'unknown'
  const creatorRecord = isRecord(creator) ? creator : {}
  const browserRecord = isRecord(browser) ? browser : null
  const browserName = browserRecord ? textValue(browserRecord.name) : null
  const browserVersion = browserRecord ? textValue(browserRecord.version) : null
  return {
    logVersion,
    creatorName: textValue(creatorRecord.name) ?? 'unknown',
    creatorVersion: textValue(creatorRecord.version) ?? '',
    browser:
      browserName !== null
        ? `${browserName}${browserVersion ? ` ${browserVersion}` : ''}`
        : null,
    pages: normalizePages(pagesRaw, warnings),
  }
}

interface EntriesLocation {
  keyIndex: number
  bracketIndex: number | null
}

function findEntriesKey(text: string): EntriesLocation | null {
  let inString = false
  let escape = false
  let stringStart = -1
  let index = 0
  while (index < text.length) {
    const char = text[index]
    if (inString) {
      if (escape) escape = false
      else if (char === '\\') escape = true
      else if (char === '"') {
        inString = false
        const token = text.slice(stringStart + 1, index)
        let parsed = token
        try {
          parsed = JSON.parse(`"${token}"`) as string
        } catch {
          // Ignore escape errors while scanning.
        }
        if (parsed === 'entries') {
          let cursor = index + 1
          while (cursor < text.length && /\s/.test(text[cursor] ?? '')) cursor += 1
          if (text[cursor] === ':') {
            cursor += 1
            while (cursor < text.length && /\s/.test(text[cursor] ?? '')) cursor += 1
            return {
              keyIndex: stringStart,
              bracketIndex: text[cursor] === '[' ? cursor : null,
            }
          }
        }
      }
      index += 1
      continue
    }
    if (char === '"') {
      inString = true
      stringStart = index
    }
    index += 1
  }
  return null
}

class JsonEntryArrayReader {
  private depth = 0
  private inString = false
  private escape = false
  private capture: string | null = null
  private end = false
  count = 0

  constructor(private readonly onEntry: (json: string) => void) {}

  get sawEnd(): boolean {
    return this.end
  }

  get hasPartialEntry(): boolean {
    return this.capture !== null
  }

  consume(text: string): void {
    if (this.end) return
    for (let index = 0; index < text.length; index += 1) {
      const char = text[index] ?? ''
      if (this.capture !== null) {
        this.capture += char
        if (this.inString) {
          if (this.escape) this.escape = false
          else if (char === '\\') this.escape = true
          else if (char === '"') this.inString = false
          continue
        }
        if (char === '"') {
          this.inString = true
        } else if (char === '{' || char === '[') {
          this.depth += 1
        } else if (char === '}' || char === ']') {
          this.depth -= 1
          if (this.depth === 0) {
            const entry = this.capture
            this.capture = null
            this.inString = false
            this.count += 1
            this.onEntry(entry)
          }
        }
        continue
      }
      if (this.inString) {
        if (this.escape) this.escape = false
        else if (char === '\\') this.escape = true
        else if (char === '"') this.inString = false
        continue
      }
      if (char === '"') {
        this.inString = true
      } else if (char === '{') {
        this.capture = '{'
        this.depth = 1
        this.escape = false
      } else if (char === ']') {
        this.end = true
        break
      }
    }
  }
}

export async function parseHarStreaming(
  input: ParseInput,
  onProgress: (progress: ParseProgress) => void = () => undefined,
): Promise<HarDocument> {
  if (input.size > MAX_FILE_BYTES) {
    throw new HarParseError(
      'FILE_TOO_LARGE',
      `This file is ${(input.size / 1024 / 1024).toFixed(1)} MiB. The browser safety limit is ${MAX_FILE_BYTES / 1024 / 1024} MiB.`,
    )
  }
  if (!input.stream) {
    throw new HarParseError('READ_FAILED', 'This browser cannot stream large files.')
  }
  onProgress({ stage: 'reading', message: 'Streaming large HAR entries', percent: 8 })
  let reader: ReadableStreamDefaultReader<Uint8Array>
  try {
    reader = input.stream().getReader()
  } catch {
    throw new HarParseError('READ_FAILED', 'The browser could not open the file stream.')
  }
  const decoder = new TextDecoder('utf-8')
  const warnings: ParseWarning[] = []
  const pages: NormalizedPage[] = []
  let pagesLoaded = false
  let metadata: StreamMetadata = {
    logVersion: 'unknown',
    creatorName: 'unknown',
    creatorVersion: '',
    browser: null,
    pages,
  }
  let searchTail = ''
  let prefix = ''
  let prefixTruncated = false
  let foundEntries = false
  let entriesStarted = false
  let bytesRead = 0
  let lastPercent = 0
  let invalidEntries = 0
  let invalidDates = 0
  let unknownPageRefs = 0
  const entries: NormalizedEntry[] = []
  let pageIds = new Set<string>()
  let finishedArray = false
  let streamError: unknown = null

  const entryReader = new JsonEntryArrayReader((json) => {
    if (entries.length >= MAX_ENTRIES) return
    let raw: unknown
    try {
      raw = JSON.parse(json) as unknown
    } catch {
      invalidEntries += 1
      return
    }
    if (!isRecord(raw)) {
      invalidEntries += 1
      return
    }
    const entry = normalizeEntry(raw, entries.length)
    if (!entry) {
      invalidEntries += 1
      return
    }
    if (entry.startedAtMs === null) invalidDates += 1
    if (entry.pageRef && !pageIds.has(entry.pageRef)) unknownPageRefs += 1
    entries.push(entry)
  })

  const processText = (text: string): void => {
    if (entriesStarted) {
      entryReader.consume(text)
      if (entryReader.sawEnd) finishedArray = true
      return
    }
    if (!text) return
    if (!foundEntries) {
      const scan = searchTail + text
      const located = findEntriesKey(scan)
      if (!located) {
        searchTail = scan.slice(-160)
        return
      }
      if (located.bracketIndex === null) {
        searchTail = scan.slice(Math.max(0, located.keyIndex - 8))
        return
      }
      foundEntries = true
      searchTail = ''
      if (!pagesLoaded) {
        metadata = metadataFromPrefix(prefix, warnings)
        pages.push(...metadata.pages)
        pageIds = new Set(pages.map((page) => page.id))
        pagesLoaded = true
      }
      entriesStarted = true
      entryReader.consume(scan.slice(located.bracketIndex + 1))
      if (entryReader.sawEnd) finishedArray = true
    }
  }

  try {
    while (!finishedArray) {
      const chunk = await reader.read()
      if (chunk.done) break
      const value = chunk.value
      if (!value) continue
      bytesRead += value.byteLength
      const text = decoder.decode(value, { stream: true })
      if (!foundEntries && prefix.length < 16 * 1024 * 1024) {
        prefix += text
        if (prefix.length >= 16 * 1024 * 1024) prefixTruncated = true
      }
      processText(text)
      const percent =
        input.size > 0
          ? Math.min(88, Math.max(10, Math.floor((bytesRead / input.size) * 78)))
          : 30
      if (percent - lastPercent >= 2) {
        lastPercent = percent
        onProgress({
          stage: 'normalizing',
          message: `Streaming and normalizing entries (${entries.length.toLocaleString()} loaded)`,
          percent,
        })
      }
      if (entries.length >= MAX_ENTRIES) {
        await reader.cancel().catch(() => undefined)
        throw new HarParseError(
          'TOO_MANY_ENTRIES',
          `This HAR exceeds the ${MAX_ENTRIES.toLocaleString()} entry browser safety limit.`,
        )
      }
    }
    const tail = decoder.decode()
    if (tail && !finishedArray) processText(tail)
  } catch (error) {
    streamError = error
  } finally {
    try {
      reader.releaseLock()
    } catch {
      // Reader may already be released/cancelled.
    }
  }

  if (streamError instanceof HarParseError) throw streamError
  if (streamError) throw new HarParseError('READ_FAILED', 'The browser could not finish reading this file.')

  if (!foundEntries) {
    throw new HarParseError('NOT_HAR', 'The HAR "log.entries" array could not be found while streaming.')
  }
  if (!finishedArray) {
    throw new HarParseError('INVALID_JSON', 'The HAR entries array ended unexpectedly. The file may be truncated.')
  }
  if (entries.length === 0) {
    throw new HarParseError('NO_ENTRIES', 'This HAR file contains no network requests.')
  }
  if (invalidEntries > 0) {
    warnings.push({
      code: 'INVALID_ENTRIES',
      message: `Skipped ${invalidEntries.toLocaleString()} malformed ${invalidEntries === 1 ? 'entry' : 'entries'} while streaming.`,
    })
  }
  if (invalidDates > 0) {
    warnings.push({
      code: 'INVALID_DATES',
      message: `${invalidDates.toLocaleString()} entries have a missing or invalid start time.`,
    })
  }
  if (unknownPageRefs > 0) {
    warnings.push({
      code: 'UNKNOWN_PAGE_REF',
      message: `${unknownPageRefs.toLocaleString()} entries reference a page id not found before log.entries.`,
    })
  }
  if (pages.length === 0) {
    warnings.push({
      code: 'STREAMING_PAGES',
      message: 'Large-file streaming mode did not find page records before log.entries; page-level filters may be limited.',
    })
  }
  if (metadata.logVersion !== '1.2') {
    warnings.push({
      code: 'HAR_VERSION',
      message: `HAR version is "${metadata.logVersion}". This workbench targets HAR 1.2 and applies best-effort normalization.`,
    })
  }
  if (prefixTruncated) {
    warnings.push({
      code: 'STREAMING_METADATA_TRUNCATED',
      message: 'The pre-entries metadata exceeded 16 MiB; only page records found before that point were loaded.',
    })
  }
  onProgress({ stage: 'finishing', message: 'Finalizing streamed capture', percent: 95 })
  return finalizeDocument({
    fileName: input.name,
    fileSize: input.size > 0 ? input.size : bytesRead,
    logVersion: metadata.logVersion,
    creatorName: metadata.creatorName,
    creatorVersion: metadata.creatorVersion,
    browser: metadata.browser,
    pages,
    entries,
    warnings,
  })
}

export async function parseHarFile(
  input: ParseInput,
  onProgress: (progress: ParseProgress) => void = () => undefined,
): Promise<HarDocument> {
  if (input.stream && input.size > STREAMING_THRESHOLD_BYTES) {
    return parseHarStreaming(input, onProgress)
  }
  if (input.size > MAX_FILE_BYTES) {
    throw new HarParseError(
      'FILE_TOO_LARGE',
      `This file is ${(input.size / 1024 / 1024).toFixed(1)} MiB. The browser safety limit is ${MAX_FILE_BYTES / 1024 / 1024} MiB.`,
    )
  }

  onProgress({ stage: 'reading', message: 'Reading file into this browser tab', percent: 10 })
  let rawText: string
  try {
    rawText = await input.text()
  } catch {
    throw new HarParseError('READ_FAILED', 'The browser could not read this file.')
  }

  if (rawText.charCodeAt(0) === 0xfeff) rawText = rawText.slice(1)
  if (!rawText.trim()) throw new HarParseError('EMPTY_FILE', 'The file is empty.')
  if (rawText.length > MAX_FILE_BYTES) {
    throw new HarParseError('FILE_TOO_LARGE', 'The file exceeds the browser safety limit.')
  }

  onProgress({ stage: 'parsing', message: 'Parsing HAR JSON', percent: 35 })
  let root: unknown
  try {
    root = JSON.parse(rawText) as unknown
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'Unknown JSON error'
    throw new HarParseError(
      'INVALID_JSON',
      `This is not valid JSON (${detail}). The capture may be truncated or corrupted.`,
    )
  }

  if (!isRecord(root) || !isRecord(root.log)) {
    throw new HarParseError(
      'NOT_HAR',
      'This JSON does not look like a HAR file: the top-level "log" object is missing.',
    )
  }

  const log = root.log
  const rawEntries = log.entries
  if (!Array.isArray(rawEntries)) {
    throw new HarParseError('NOT_HAR', 'The HAR "log.entries" array is missing.')
  }
  if (rawEntries.length === 0) {
    throw new HarParseError('NO_ENTRIES', 'This HAR file contains no network requests.')
  }
  if (rawEntries.length > MAX_ENTRIES) {
    throw new HarParseError(
      'TOO_MANY_ENTRIES',
      `This HAR contains ${rawEntries.length.toLocaleString()} entries. The browser safety limit is ${MAX_ENTRIES.toLocaleString()}.`,
    )
  }

  onProgress({ stage: 'normalizing', message: 'Normalizing requests and timings', percent: 60 })
  const warnings: ParseWarning[] = []
  const pages = normalizePages(log.pages, warnings)
  const pageIds = new Set(pages.map((page) => page.id))
  const entries: NormalizedEntry[] = []
  let invalidEntries = 0
  let invalidDates = 0
  let unknownPageRefs = 0

  for (const raw of rawEntries) {
    if (!isRecord(raw)) {
      invalidEntries += 1
      continue
    }
    const entry = normalizeEntry(raw, entries.length)
    if (!entry) {
      invalidEntries += 1
      continue
    }
    if (entry.startedAtMs === null) invalidDates += 1
    if (entry.pageRef && !pageIds.has(entry.pageRef)) unknownPageRefs += 1
    entries.push(entry)
  }

  if (entries.length === 0) {
    throw new HarParseError('NOT_HAR', 'No usable requests were found in this HAR file.')
  }
  if (invalidEntries > 0) {
    warnings.push({
      code: 'INVALID_ENTRIES',
      message: `Skipped ${invalidEntries.toLocaleString()} malformed ${invalidEntries === 1 ? 'entry' : 'entries'}.`,
    })
  }
  if (invalidDates > 0) {
    warnings.push({
      code: 'INVALID_DATES',
      message: `${invalidDates.toLocaleString()} ${invalidDates === 1 ? 'entry has' : 'entries have'} a missing or invalid start time; they are excluded from the timeline scale.`,
    })
  }
  if (unknownPageRefs > 0) {
    warnings.push({
      code: 'UNKNOWN_PAGE_REF',
      message: `${unknownPageRefs.toLocaleString()} ${unknownPageRefs === 1 ? 'entry references' : 'entries reference'} a page id that is not declared in log.pages.`,
    })
  }

  const logVersion = textValue(log.version) ?? 'unknown'
  if (logVersion !== '1.2') {
    warnings.push({
      code: 'HAR_VERSION',
      message: `HAR version is "${logVersion}". This workbench targets HAR 1.2 and applies best-effort normalization.`,
    })
  }
  const creatorObj = isRecord(log.creator) ? log.creator : {}
  const browserObj = isRecord(log.browser) ? log.browser : null
  const creatorName = textValue(creatorObj.name) ?? 'unknown'
  const creatorVersion = textValue(creatorObj.version) ?? ''
  const browserName = browserObj ? textValue(browserObj.name) : null
  const browserVersion = browserObj ? textValue(browserObj.version) : null
  const browser =
    browserName !== null ? `${browserName}${browserVersion ? ` ${browserVersion}` : ''}` : null

  onProgress({ stage: 'finishing', message: 'Preparing analysis workspace', percent: 95 })
  return finalizeDocument({
    fileName: input.name,
    fileSize: input.size > 0 ? input.size : rawText.length,
    logVersion,
    creatorName,
    creatorVersion,
    browser,
    pages,
    entries,
    warnings,
  })
}

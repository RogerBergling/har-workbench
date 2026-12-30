/**
 * Minimal HAR 1.2 types plus the normalized model used by the workbench.
 *
 * The raw types are intentionally permissive: HAR files in the wild contain
 * missing, negative and oddly typed values. Normalization is the only place
 * that trusts input, and it never throws for a single malformed entry.
 */

export interface RawHeader {
  name?: unknown
  value?: unknown
  comment?: unknown
}

export interface RawCookie {
  name?: unknown
  value?: unknown
  path?: unknown
  domain?: unknown
  expires?: unknown
  httpOnly?: unknown
  secure?: unknown
  sameSite?: unknown
  comment?: unknown
}

export interface RawPostDataParam {
  name?: unknown
  value?: unknown
  fileName?: unknown
  contentType?: unknown
  comment?: unknown
}

export interface RawPostData {
  mimeType?: unknown
  params?: unknown
  text?: unknown
  encoding?: unknown
  comment?: unknown
}

export interface RawContent {
  size?: unknown
  compression?: unknown
  mimeType?: unknown
  text?: unknown
  encoding?: unknown
  comment?: unknown
}

export interface RawTimings {
  blocked?: unknown
  dns?: unknown
  connect?: unknown
  send?: unknown
  wait?: unknown
  receive?: unknown
  ssl?: unknown
  comment?: unknown
}

export interface RawRequest {
  method?: unknown
  url?: unknown
  httpVersion?: unknown
  cookies?: unknown
  headers?: unknown
  queryString?: unknown
  postData?: unknown
  headersSize?: unknown
  bodySize?: unknown
  comment?: unknown
}

export interface RawResponse {
  status?: unknown
  statusText?: unknown
  httpVersion?: unknown
  cookies?: unknown
  headers?: unknown
  content?: unknown
  redirectURL?: unknown
  headersSize?: unknown
  bodySize?: unknown
  comment?: unknown
  _error?: unknown
}

export interface RawCacheEntry {
  expires?: unknown
  lastAccess?: unknown
  eTag?: unknown
  hitCount?: unknown
  comment?: unknown
}

export interface RawCache {
  beforeRequest?: RawCacheEntry | null
  afterRequest?: RawCacheEntry | null
  comment?: unknown
}

export interface RawEntry {
  pageref?: unknown
  startedDateTime?: unknown
  time?: unknown
  request?: unknown
  response?: unknown
  cache?: unknown
  timings?: unknown
  serverIPAddress?: unknown
  connection?: unknown
  comment?: unknown
  _initiator?: unknown
  _priority?: unknown
  _resourceType?: unknown
  _fromCache?: unknown
  _transferSize?: unknown
  _error?: unknown
  _webSocketMessages?: unknown
}

export interface RawPageTimings {
  onContentLoad?: unknown
  onLoad?: unknown
  comment?: unknown
}

export interface RawPage {
  startedDateTime?: unknown
  id?: unknown
  title?: unknown
  pageTimings?: unknown
  comment?: unknown
}

export interface RawCreator {
  name?: unknown
  version?: unknown
  comment?: unknown
}

export interface RawLog {
  version?: unknown
  creator?: unknown
  browser?: unknown
  pages?: unknown
  entries?: unknown
  comment?: unknown
}

export interface RawHar {
  log?: unknown
}

export type ResourceType =
  | 'document'
  | 'stylesheet'
  | 'script'
  | 'image'
  | 'font'
  | 'xhr'
  | 'fetch'
  | 'websocket'
  | 'media'
  | 'manifest'
  | 'wasm'
  | 'other'

export type BodyKind =
  | 'json'
  | 'xml'
  | 'html'
  | 'css'
  | 'javascript'
  | 'text'
  | 'form'
  | 'graphql'
  | 'binary'
  | 'empty'

export interface NormalizedHeader {
  name: string
  value: string
  sensitive: boolean
}

export interface NormalizedCookie {
  name: string
  value: string
  domain: string | null
  path: string | null
  expires: string | null
  httpOnly: boolean
  secure: boolean
  sameSite: string | null
  session: boolean
  sensitive: boolean
  attributesKnown: boolean
}

export interface QueryParam {
  name: string
  value: string
  sensitive: boolean
}

export interface PostDataParam extends QueryParam {
  fileName: string | null
  contentType: string | null
}

export interface NormalizedContent {
  mimeType: string
  text: string | null
  encoding: string | null
  size: number
  compression: number | null
  kind: BodyKind
  base64: boolean
}

export interface NormalizedPostData {
  mimeType: string
  text: string | null
  encoding: string | null
  params: PostDataParam[]
  kind: BodyKind
  base64: boolean
}

export interface TimingBreakdown {
  blocked: number | null
  dns: number | null
  connect: number | null
  ssl: number | null
  send: number | null
  wait: number | null
  receive: number | null
}

export interface SizeBreakdown {
  transferBytes: number
  transferEstimated: boolean
  contentBytes: number
  requestHeaderBytes: number
  requestBodyBytes: number
  responseHeaderBytes: number
  responseBodyBytes: number
  compressionSavedBytes: number
}

export interface CacheInfo {
  fromCache: string | null
  hit: boolean
  revalidated: boolean
  requestCacheControl: string | null
  responseCacheControl: string | null
  ageSeconds: number | null
  etag: string | null
  lastModified: string | null
  expires: string | null
}

export interface InitiatorInfo {
  type: string
  url: string | null
  lineNumber: number | null
}

export interface WebSocketMessage {
  type: string
  timeMs: number | null
  opcode: number | null
  dataLength: number
  dataPreview: string
}

export interface NormalizedPage {
  id: string
  title: string
  startedDateTime: string | null
  startedAtMs: number | null
  onContentLoadMs: number | null
  onLoadMs: number | null
  primaryOrigin: string | null
  primaryDomain: string | null
}

export interface NormalizedEntry {
  id: number
  index: number
  pageRef: string | null
  startedDateTime: string | null
  startedAtMs: number | null
  timeReportedMs: number | null
  durationMs: number
  method: string
  url: string
  scheme: string
  host: string
  origin: string
  path: string
  query: QueryParam[]
  status: number
  statusText: string
  failed: boolean
  httpVersion: string
  mimeType: string
  resourceType: ResourceType
  rawResourceType: string | null
  thirdParty: boolean
  primaryDomain: string | null
  request: {
    headers: NormalizedHeader[]
    cookies: NormalizedCookie[]
    headersSize: number
    bodySize: number
    postData: NormalizedPostData | null
  }
  response: {
    headers: NormalizedHeader[]
    cookies: NormalizedCookie[]
    headersSize: number
    bodySize: number
    content: NormalizedContent
    redirectUrl: string
  }
  timings: TimingBreakdown
  sizes: SizeBreakdown
  cache: CacheInfo
  serverIPAddress: string | null
  connection: string | null
  initiator: InitiatorInfo | null
  priority: string | null
  error: string | null
  websocketMessages: WebSocketMessage[]
  extensions: Record<string, string | number | boolean>
}

export interface HarCreator {
  name: string
  version: string
}

export interface HarDocument {
  fileName: string
  fileSize: number
  importedAt: string
  logVersion: string
  creator: HarCreator
  browser: string | null
  primaryOrigin: string | null
  primaryDomain: string | null
  pages: NormalizedPage[]
  entries: NormalizedEntry[]
  warnings: ParseWarning[]
}

export interface ParseWarning {
  code: string
  message: string
  entryIndex?: number
}

export interface ParseProgress {
  stage: 'reading' | 'parsing' | 'normalizing' | 'analyzing' | 'finishing'
  message: string
  percent: number
}

function envPositiveNumber(name: string, fallback: number, max: number): number {
  const raw = (import.meta.env as Record<string, unknown>)[name]
  const parsed = Number(raw)
  return Number.isFinite(parsed) && parsed > 0 ? Math.min(max, Math.floor(parsed)) : fallback
}

export const STREAMING_THRESHOLD_BYTES = 32 * 1024 * 1024
export const MAX_FILE_BYTES = envPositiveNumber('VITE_HAR_MAX_FILE_MB', 2048, 32_768) * 1024 * 1024
export const MAX_ARCHIVE_BYTES = envPositiveNumber('VITE_HAR_MAX_ARCHIVE_MB', 1024, 32_768) * 1024 * 1024
export const MAX_ENTRIES = envPositiveNumber('VITE_HAR_MAX_ENTRIES', 500_000, 2_000_000)

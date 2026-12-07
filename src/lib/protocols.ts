import type { NormalizedContent, NormalizedEntry } from './har/types'
import { decodedBody, decodedPostData } from './content'

export interface GraphQLOperation {
  entryId: number
  method: string
  url: string
  operationType: string
  operationName: string
  query: string
  queryLength: number
  hasVariables: boolean
  status: number
  durationMs: number
  responseErrors: number
}

export interface GrpcCall {
  entryId: number
  method: string
  url: string
  service: string
  operation: string
  status: number
  grpcStatus: string | null
  grpcMessage: string | null
  contentType: string
  durationMs: number
}

export interface SseEvent {
  event: string | null
  id: string | null
  dataPreview: string
}

export interface SseStream {
  entryId: number
  url: string
  status: number
  eventCount: number
  events: SseEvent[]
  durationMs: number
}

export interface WebSocketStream {
  entryId: number
  url: string
  status: number
  frames: number
  sent: number
  received: number
  durationMs: number
}

export interface BinaryPayload {
  entryId: number
  method: string
  url: string
  status: number
  mimeType: string
  bytes: number
  encoding: string | null
}

export interface ProtocolAnalysis {
  graphql: GraphQLOperation[]
  grpc: GrpcCall[]
  sse: SseStream[]
  websockets: WebSocketStream[]
  binary: BinaryPayload[]
  counts: {
    graphql: number
    grpc: number
    sse: number
    websocketFrames: number
    binary: number
  }
}

function parseGraphQlQuery(
  query: string,
): { type: string; name: string } {
  const match = /^\s*(query|mutation|subscription)\b\s*([A-Za-z_][A-Za-z0-9_]*)?/.exec(query)
  return {
    type: match?.[1] ?? 'query',
    name: match?.[2] ?? '(anonymous)',
  }
}

function graphQlFromEntry(entry: NormalizedEntry): GraphQLOperation | null {
  const postData = entry.request.postData
  let query: string | null = null
  let hasVariables = false
  let responseErrors = 0
  if (postData?.text) {
    const contentType = postData.mimeType.toLowerCase()
    if (contentType.includes('graphql')) {
      query = postData.text
    } else if (contentType.includes('json')) {
      try {
        const parsed = JSON.parse(postData.text) as unknown
        if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
          const payload = parsed as Record<string, unknown>
          if (typeof payload.query === 'string') {
            query = payload.query
            hasVariables = typeof payload.variables === 'object' && payload.variables !== null
          }
        }
      } catch {
        // Fall through to query-string detection.
      }
    }
  }
  if (!query) {
    const queryParam = entry.query.find((param) => param.name === 'query')
    if (queryParam) {
      query = queryParam.value
      hasVariables = entry.query.some((param) => param.name === 'variables')
    }
  }
  if (!query) return null
  const response = decodedBody(entry.response.content, 500_000)
  if (response.text) {
    try {
      const parsed = JSON.parse(response.text) as unknown
      if (
        typeof parsed === 'object' &&
        parsed !== null &&
        !Array.isArray(parsed) &&
        Array.isArray((parsed as Record<string, unknown>).errors)
      ) {
        responseErrors = ((parsed as Record<string, unknown>).errors as unknown[]).length
      }
    } catch {
      // Non-JSON GraphQL responses are still valid operations; just no error count.
    }
  }
  const parsedQuery = parseGraphQlQuery(query)
  return {
    entryId: entry.id,
    method: entry.method,
    url: entry.url,
    operationType: parsedQuery.type,
    operationName: parsedQuery.name,
    query,
    queryLength: query.length,
    hasVariables,
    status: entry.status,
    durationMs: entry.durationMs,
    responseErrors,
  }
}

function grpcFromEntry(entry: NormalizedEntry): GrpcCall | null {
  const mime = entry.response.content.mimeType.toLowerCase()
  if (!mime.startsWith('application/grpc')) return null
  const pathname = (() => {
    try {
      return new URL(entry.url).pathname
    } catch {
      return entry.path
    }
  })()
  const parts = pathname.split('/').filter(Boolean)
  const operation = parts[parts.length - 1] ?? ''
  const service = parts.slice(0, -1).join('/') || '(unknown service)'
  return {
    entryId: entry.id,
    method: entry.method,
    url: entry.url,
    service,
    operation,
    status: entry.status,
    grpcStatus: getResponseHeader(entry, 'grpc-status'),
    grpcMessage: getResponseHeader(entry, 'grpc-message'),
    contentType: entry.response.content.mimeType,
    durationMs: entry.durationMs,
  }
}

function getResponseHeader(entry: NormalizedEntry, name: string): string | null {
  const header = entry.response.headers.find(
    (candidate) => candidate.name.trim().toLowerCase() === name.toLowerCase(),
  )
  return header?.value ?? null
}

function parseSse(text: string): SseEvent[] {
  const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
  const events: SseEvent[] = []
  for (const block of normalized.split('\n\n')) {
    if (!block.trim()) continue
    let event: string | null = null
    let id: string | null = null
    const data: string[] = []
    for (const line of block.split('\n')) {
      if (line.startsWith(':')) continue
      const colon = line.indexOf(':')
      const field = colon === -1 ? line : line.slice(0, colon)
      const value = colon === -1 ? '' : line.slice(colon + 1).replace(/^ /, '')
      if (field === 'event') event = value
      else if (field === 'id') id = value
      else if (field === 'data') data.push(value)
    }
    if (data.length === 0 && event === null && id === null) continue
    events.push({
      event,
      id,
      dataPreview: data.join('\n').slice(0, 500),
    })
    if (events.length >= 100) break
  }
  return events
}

function sseFromEntry(entry: NormalizedEntry): SseStream | null {
  const mime = entry.response.content.mimeType.toLowerCase()
  const resourceType = entry.resourceType
  if (!mime.includes('text/event-stream') && resourceType !== 'fetch') return null
  if (!mime.includes('text/event-stream')) return null
  const body = decodedBody(entry.response.content, 1_000_000)
  if (!body.text) return null
  const events = parseSse(body.text)
  return {
    entryId: entry.id,
    url: entry.url,
    status: entry.status,
    eventCount: events.length,
    events,
    durationMs: entry.durationMs,
  }
}

function websocketFromEntry(entry: NormalizedEntry): WebSocketStream | null {
  if (entry.resourceType !== 'websocket' && entry.websocketMessages.length === 0) return null
  const sent = entry.websocketMessages.filter((message) => message.type === 'send').length
  const received = entry.websocketMessages.filter((message) => message.type === 'receive').length
  return {
    entryId: entry.id,
    url: entry.url,
    status: entry.status,
    frames: entry.websocketMessages.length,
    sent,
    received,
    durationMs: entry.durationMs,
  }
}

function binaryFromEntry(entry: NormalizedEntry): BinaryPayload | null {
  const content = entry.response.content
  if (
    content.kind !== 'binary' ||
    content.text === null ||
    content.size === 0 ||
    entry.resourceType === 'websocket' ||
    entry.status === 204 ||
    entry.status === 304 ||
    entry.status === 101
  ) {
    return null
  }
  return {
    entryId: entry.id,
    method: entry.method,
    url: entry.url,
    status: entry.status,
    mimeType: content.mimeType || 'unknown',
    bytes: content.size,
    encoding: content.encoding,
  }
}

export function analyzeProtocols(entries: NormalizedEntry[]): ProtocolAnalysis {
  const graphql: GraphQLOperation[] = []
  const grpc: GrpcCall[] = []
  const sse: SseStream[] = []
  const websockets: WebSocketStream[] = []
  const binary: BinaryPayload[] = []
  for (const entry of entries) {
    const graphQl = graphQlFromEntry(entry)
    if (graphQl) graphql.push(graphQl)
    const grpcCall = grpcFromEntry(entry)
    if (grpcCall) grpc.push(grpcCall)
    const stream = sseFromEntry(entry)
    if (stream) sse.push(stream)
    const socket = websocketFromEntry(entry)
    if (socket) websockets.push(socket)
    const payload = binaryFromEntry(entry)
    if (payload) binary.push(payload)
  }
  return {
    graphql,
    grpc,
    sse,
    websockets,
    binary,
    counts: {
      graphql: graphql.length,
      grpc: grpc.length,
      sse: sse.length,
      websocketFrames: websockets.reduce((sum, socket) => sum + socket.frames, 0),
      binary: binary.length,
    },
  }
}

export interface BinaryPreview {
  hex: string
  ascii: string
  bytes: number
  truncated: boolean
}

export function binaryPreview(
  content: Pick<NormalizedContent, 'text' | 'encoding'>,
  maxBytes = 256,
): BinaryPreview | null {
  if (!content.text || content.encoding?.toLowerCase() !== 'base64') return null
  try {
    const normalized = content.text.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/')
    const padding = normalized.endsWith('==') ? 2 : normalized.endsWith('=') ? 1 : 0
    const total = Math.max(0, Math.floor((normalized.length * 3) / 4) - padding)
    const sampleLength = Math.min(normalized.length, Math.ceil(maxBytes / 3) * 4)
    const sample = normalized
      .slice(0, sampleLength)
      .padEnd(Math.ceil(sampleLength / 4) * 4, '=')
    const binary = atob(sample)
    const count = Math.min(binary.length, maxBytes)
    const bytes: number[] = []
    for (let i = 0; i < count; i += 1) bytes.push(binary.charCodeAt(i))
    const hex = bytes
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join(' ')
    const ascii = bytes
      .map((byte) => (byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : '.'))
      .join('')
    return { hex, ascii, bytes: total, truncated: total > maxBytes }
  } catch {
    return null
  }
}

// Re-exported for the protocol detail view without duplicating body decoding.
export { decodedBody, decodedPostData }

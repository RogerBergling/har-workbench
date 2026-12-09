export interface AiStatus {
  enabled: boolean
  configured: boolean
  authenticated: boolean
  user: string | null
  csrf: string | null
  allowRaw: boolean
  defaultModel: string | null
  loginRequired: boolean
  reason: string | null
}

export interface AiModel {
  id: string
  name: string
  provider: string
  protocol: string
  context: number | null
  output: number | null
  default: boolean
}

export interface AiAnswer {
  answer: string
  model: string
  provider: string
  usage: unknown
}

export interface AiCase {
  har: {
    fileName: string
    requests: number
    hosts: string[]
    failed: number
    thirdParty: number
  }
  insights: Array<{
    id: string
    title: string
    summary: string
    why: string
    next: string
    entryIds: number[]
  }>
  console: Array<{
    timestamp: string | null
    level: string
    message: string
    sourceUrl: string | null
    raw?: string
  }>
  requests: Array<{
    number: number
    method: string
    host: string
    path: string
    queryNames: string[]
    status: number
    statusText: string
    mimeType: string
    resourceType: string
    durationMs: number
    transferBytes: number
    redirect: string | null
    initiator: string | null
    page: string | null
    failed: boolean
  }>
  onegate: Array<{
    timestamp: string | null
    host: string | null
    method: string | null
    uri: string | null
    status: number | null
    vhostId: string | null
    autostartResource: string | null
    location: string | null
    messages: string[]
    raw?: string
  }>
  mode: 'summary' | 'raw'
}

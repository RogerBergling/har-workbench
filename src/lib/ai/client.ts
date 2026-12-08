import type { AiAnswer, AiCase, AiModel, AiStatus } from './types'

export class AiClientError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, code: string, message: string) {
    super(message)
    this.name = 'AiClientError'
    this.status = status
    this.code = code
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response
  try {
    response = await fetch(path, {
      credentials: 'same-origin',
      cache: 'no-store',
      ...init,
      headers: {
        Accept: 'application/json',
        ...(init.headers ?? {}),
      },
    })
  } catch {
    throw new AiClientError(0, 'network', 'The AI companion is unreachable.')
  }
  const text = await response.text()
  let body: unknown = null
  try {
    body = text ? JSON.parse(text) : null
  } catch {
    body = null
  }
  if (!response.ok) {
    const record = body && typeof body === 'object' ? body as Record<string, unknown> : {}
    throw new AiClientError(
      response.status,
      typeof record.code === 'string' ? record.code : 'http_error',
      typeof record.error === 'string' ? record.error : `AI request failed (HTTP ${response.status}).`,
    )
  }
  return (body ?? {}) as T
}

function jsonHeaders(csrf: string): HeadersInit {
  return {
    'Content-Type': 'application/json',
    'X-CSRF-Token': csrf,
  }
}

export function getAiStatus(): Promise<AiStatus> {
  return request<AiStatus>('/api/ai/status').then((status) => {
    if (!status || typeof status.enabled !== 'boolean') {
      throw new AiClientError(502, 'invalid_status', 'The AI companion returned an invalid status.')
    }
    return status
  })
}

export function loginAi(username: string, password: string, csrf: string): Promise<AiStatus> {
  return request<AiStatus>('/api/auth/login', {
    method: 'POST',
    headers: jsonHeaders(csrf),
    body: JSON.stringify({ username, password }),
  })
}

export function logoutAi(csrf: string): Promise<AiStatus> {
  return request<AiStatus>('/api/auth/logout', {
    method: 'POST',
    headers: jsonHeaders(csrf),
    body: JSON.stringify({}),
  })
}

export function getAiModels(csrf: string | null): Promise<{
  models: AiModel[]
  defaultModel: string | null
  allowRaw: boolean
}> {
  return request('/api/ai/models', {
    headers: csrf ? { 'X-CSRF-Token': csrf } : undefined,
  })
}

export function askAi(input: {
  csrf: string
  question: string
  model: string
  rawEvidence: boolean
  caseData: AiCase
}): Promise<AiAnswer> {
  return request<AiAnswer>('/api/ai/explain', {
    method: 'POST',
    headers: jsonHeaders(input.csrf),
    body: JSON.stringify({
      question: input.question,
      model: input.model,
      rawEvidence: input.rawEvidence,
      consent: {
        accepted: true,
        sendEvidence: true,
        rawLogs: input.rawEvidence,
        acceptedAt: new Date().toISOString(),
      },
      case: input.caseData,
    }),
  })
}

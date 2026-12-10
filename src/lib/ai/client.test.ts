import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  AiClientError,
  askAi,
  getAiModels,
  getAiStatus,
  loginAi,
  logoutAi,
} from './client'
import type { AiCase } from './types'

const report = {} as AiCase['report']

const caseData: AiCase = {
  har: { fileName: 'x.har', requests: 1, hosts: ['example.com'], failed: 0, thirdParty: 0 },
  insights: [],
  console: [],
  requests: [],
  onegate: [],
  netlog: [],
  report,
  mode: 'summary',
}

afterEach(() => {
  vi.unstubAllGlobals()
})

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('AI client', () => {
  it('loads status and models with same-origin credentials', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      void init
      if (String(url).endsWith('/status')) {
        return jsonResponse({ enabled: true, authenticated: false, csrf: 'c1' })
      }
      return jsonResponse({ models: [], defaultModel: null, allowRaw: false })
    })
    vi.stubGlobal('fetch', fetchMock)
    await expect(getAiStatus()).resolves.toMatchObject({ enabled: true, csrf: 'c1' })
    await expect(getAiModels('c1')).resolves.toMatchObject({ defaultModel: null })
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({
      credentials: 'same-origin',
      cache: 'no-store',
    })
    const modelsCall = fetchMock.mock.calls.find(([url]) => String(url).endsWith('/models'))
    expect(modelsCall?.[1]?.headers).toMatchObject({ 'X-CSRF-Token': 'c1' })
  })

  it('rejects an invalid status document instead of treating HTML as AI', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('<html>login</html>', { status: 200 })))
    await expect(getAiStatus()).rejects.toMatchObject({
      code: 'invalid_status',
      status: 502,
    })
  })

  it('sends login, logout and ask requests with CSRF and consent', async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      void url
      void init
      return jsonResponse({ ok: true, answer: 'yes' })
    })
    vi.stubGlobal('fetch', fetchMock)
    await loginAi('analyst', 'password', 'csrf-login')
    await logoutAi('csrf-logout')
    await askAi({
      csrf: 'csrf-ask',
      question: 'Why?',
      model: 'deepseek-v4.1-flash',
      rawEvidence: false,
      caseData,
    })
    const calls = fetchMock.mock.calls
    expect(calls[0]?.[0]).toBe('/api/auth/login')
    expect(calls[0]?.[1]?.headers).toMatchObject({ 'X-CSRF-Token': 'csrf-login' })
    expect(calls[1]?.[0]).toBe('/api/auth/logout')
    expect(calls[2]?.[0]).toBe('/api/ai/explain')
    const body = JSON.parse(String(calls[2]?.[1]?.body))
    expect(body.consent).toMatchObject({ accepted: true, sendEvidence: true, rawLogs: false })
    expect(body.case).toMatchObject({ mode: 'summary' })
  })

  it('surfaces server errors and network failures', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(jsonResponse({ error: 'raw evidence disabled', code: 'raw_not_allowed' }, 403)),
    )
    await expect(
      askAi({ csrf: 'c', question: 'q', model: 'm', rawEvidence: true, caseData }),
    ).rejects.toMatchObject({ status: 403, code: 'raw_not_allowed' })
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')))
    await expect(getAiStatus()).rejects.toBeInstanceOf(AiClientError)
  })
})

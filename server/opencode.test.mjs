import { afterEach, describe, expect, it, vi } from 'vitest'
import { getConsoleModels, inferWithOpenCode, publicModels } from './opencode.mjs'

function config() {
  return {
    enabled: true,
    openCode: {
      apiKey: 'oc_sk_test',
      modelsUrl: 'https://opencode.test/console/api/v1/models',
      defaultModel: 'deepseek-v4.1-flash',
      inferenceBase: 'https://opencode.test',
    },
    timeoutMs: 2_000,
    modelsCacheMs: 60_000,
  }
}

function modelPayload() {
  return {
    opencode: {
      id: 'opencode',
      name: 'OpenCode',
      models: {
        'deepseek-v4.1-flash': {
          id: 'deepseek-v4.1-flash',
          name: 'DeepSeek V4.1 Flash',
          type: 'chat',
          limit: { context: 1_000_000, output: 384_000 },
          api: {
            'chat-completions': {
              base_url: 'https://opencode.test/inference/openai/v1',
            },
          },
        },
        embedding: {
          id: 'embedding',
          name: 'Embedding',
          type: 'embedding',
          api: {},
        },
      },
    },
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('OpenCode client', () => {
  it('flattens supported chat models and hides internal API details', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(modelPayload()), { status: 200 }),
    )
    vi.stubGlobal('fetch', fetchMock)
    const models = await getConsoleModels(config(), { force: true })
    expect(models).toHaveLength(1)
    expect(models[0].id).toBe('deepseek-v4.1-flash')
    expect(models[0].default).toBe(true)
    expect(publicModels(models)[0]).not.toHaveProperty('internal')
    expect(fetchMock).toHaveBeenCalledWith(
      'https://opencode.test/console/api/v1/models',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer oc_sk_test' }),
      }),
    )
  })

  it('calls the model protocol endpoint and extracts the answer', async () => {
    const fetchMock = vi.fn(async (url) => {
      if (String(url).endsWith('/models')) {
        return new Response(JSON.stringify(modelPayload()), { status: 200 })
      }
      return new Response(
        JSON.stringify({
          choices: [{ message: { content: 'The gateway autostarted resource=blis.' } }],
          usage: { prompt_tokens: 10, completion_tokens: 5 },
        }),
        { status: 200 },
      )
    })
    vi.stubGlobal('fetch', fetchMock)
    const result = await inferWithOpenCode(config(), {
      modelId: 'deepseek-v4.1-flash',
      prompt: { system: 'system', user: 'user' },
      sessionId: 'session-test-1',
    })
    expect(result.answer).toContain('resource=blis')
    expect(result.model).toBe('deepseek-v4.1-flash')
    const inferenceCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith('/chat/completions'),
    )
    expect(inferenceCall).toBeTruthy()
    const body = JSON.parse(inferenceCall[1].body)
    expect(body.messages[0]).toMatchObject({ role: 'system', content: 'system' })
    expect(body.model).toBe('deepseek-v4.1-flash')
    expect(inferenceCall[1].headers).toMatchObject({
      'x-opencode-session': 'session-test-1',
      'User-Agent': expect.stringMatching(/^har-workbench\//),
    })
  })

  it('uses a generated session header when none is supplied', async () => {
    const fetchMock = vi.fn(async (url) => {
      if (String(url).endsWith('/models')) {
        return new Response(JSON.stringify(modelPayload()), { status: 200 })
      }
      return new Response(
        JSON.stringify({ choices: [{ message: { content: 'ok' } }] }),
        { status: 200 },
      )
    })
    vi.stubGlobal('fetch', fetchMock)
    await inferWithOpenCode(config(), {
      modelId: 'deepseek-v4.1-flash',
      prompt: { system: 'system', user: 'user' },
    })
    const inferenceCall = fetchMock.mock.calls.find(([url]) =>
      String(url).endsWith('/chat/completions'),
    )
    expect(inferenceCall[1].headers['x-opencode-session']).toMatch(/[A-Za-z0-9_-]{20,}/)
  })

  it('surfaces nested OpenCode errors instead of a bare HTTP status', async () => {
    const fetchMock = vi.fn(async (url) => {
      if (String(url).endsWith('/models')) {
        return new Response(JSON.stringify(modelPayload()), { status: 200 })
      }
      return new Response(
        JSON.stringify({
          type: 'error',
          error: {
            type: 'MissingSessionID',
            message: 'Request is missing x-opencode-session.',
          },
        }),
        { status: 400 },
      )
    })
    vi.stubGlobal('fetch', fetchMock)
    await expect(
      inferWithOpenCode(config(), {
        modelId: 'deepseek-v4.1-flash',
        prompt: { system: 'system', user: 'user' },
        sessionId: 'session-test-1',
      }),
    ).rejects.toMatchObject({
      code: 'opencode_error',
      message: expect.stringContaining('MissingSessionID'),
    })
  })

  it('reports a clear timeout instead of a generic network failure', async () => {
    const fetchMock = vi.fn(async (url) => {
      if (String(url).endsWith('/models')) {
        return new Response(JSON.stringify(modelPayload()), { status: 200 })
      }
      const error = new Error('The operation was aborted due to timeout')
      error.name = 'TimeoutError'
      throw error
    })
    vi.stubGlobal('fetch', fetchMock)
    await expect(
      inferWithOpenCode(config(), {
        modelId: 'deepseek-v4.1-flash',
        prompt: { system: 'system', user: 'user' },
        sessionId: 'session-test-1',
      }),
    ).rejects.toMatchObject({
      code: 'opencode_timeout',
      message: expect.stringContaining('AI_TIMEOUT_MS'),
    })
  })

  it('rejects unknown models instead of silently using another model', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response(JSON.stringify(modelPayload()), { status: 200 })),
    )
    await expect(
      inferWithOpenCode(config(), {
        modelId: 'does-not-exist',
        prompt: { system: 's', user: 'u' },
      }),
    ).rejects.toMatchObject({ code: 'model_not_found' })
  })
})

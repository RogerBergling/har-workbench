import { createServer } from 'node:http'
import { afterEach, describe, expect, it } from 'vitest'
import { createApp } from './app.mjs'
import { hashPassword } from './auth.mjs'

const servers = []

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      if (!address || typeof address !== 'object') {
        reject(new Error('No ephemeral port'))
        return
      }
      servers.push(server)
      resolve(`http://127.0.0.1:${address.port}`)
    })
  })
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
      },
    },
  }
}

afterEach(async () => {
  while (servers.length > 0) {
    const server = servers.pop()
    await new Promise((resolve) => server.close(resolve))
  }
})

describe('AI API companion', () => {
  it('enforces login, CSRF, model selection and consent', async () => {
    const upstream = createServer((req, res) => {
      const path = req.url ?? ''
      if (path.endsWith('/console/api/v1/models')) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(payload))
        return
      }
      if (path.endsWith('/inference/openai/v1/chat/completions')) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            choices: [{ message: { content: 'The gateway autostarted blis.' } }],
            usage: { prompt_tokens: 10, completion_tokens: 5 },
          }),
        )
        return
      }
      res.writeHead(404).end()
    })
    const upstreamUrl = await listen(upstream)
    const payload = modelPayload()
    payload.opencode.models['deepseek-v4.1-flash'].api['chat-completions'].base_url = `${upstreamUrl}/inference/openai/v1`
    const config = {
      enabled: true,
      host: '127.0.0.1',
      port: 0,
      localUser: 'analyst',
      localPasswordHash: hashPassword('local-password-123'),
      sessionSecret: 's'.repeat(64),
      cookieSecure: false,
      sessionTtlMs: 60_000,
      allowRaw: false,
      maxInputBytes: 200_000,
      timeoutMs: 2_000,
      modelsCacheMs: 60_000,
      loginMaxAttempts: 5,
      loginWindowMs: 60_000,
      aiRateLimit: 20,
      publicOrigin: '',
      trustProxy: false,
      openCode: {
        apiKey: 'oc_sk_test',
        modelsUrl: `${upstreamUrl}/console/api/v1/models`,
        defaultModel: 'deepseek-v4.1-flash',
        inferenceBase: upstreamUrl,
      },
    }
    const app = createApp(config)
    const appUrl = await listen(app)

    const statusResponse = await fetch(`${appUrl}/api/ai/status`)
    expect(statusResponse.status).toBe(200)
    const status = await statusResponse.json()
    expect(status).toMatchObject({ enabled: true, authenticated: false })
    const cookie = statusResponse.headers.get('set-cookie')?.split(';')[0] ?? ''
    expect(cookie).toContain('har_ai_session=')

    const unauthorized = await fetch(`${appUrl}/api/ai/models`, {
      headers: { cookie },
    })
    expect(unauthorized.status).toBe(401)

    const badCsrf = await fetch(`${appUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', cookie, 'x-csrf-token': 'wrong' },
      body: JSON.stringify({ username: 'analyst', password: 'local-password-123' }),
    })
    expect(badCsrf.status).toBe(403)

    const loginResponse = await fetch(`${appUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        cookie,
        'x-csrf-token': status.csrf,
      },
      body: JSON.stringify({ username: 'analyst', password: 'local-password-123' }),
    })
    expect(loginResponse.status).toBe(200)
    const loggedIn = await loginResponse.json()
    expect(loggedIn.authenticated).toBe(true)
    expect(loggedIn.user).toBe('analyst')
    const csrf = loggedIn.csrf

    const models = await fetch(`${appUrl}/api/ai/models`, { headers: { cookie } })
    expect(models.status).toBe(200)
    expect((await models.json()).models[0].id).toBe('deepseek-v4.1-flash')

    const noConsent = await fetch(`${appUrl}/api/ai/explain`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        cookie,
        'x-csrf-token': csrf,
      },
      body: JSON.stringify({
        model: 'deepseek-v4.1-flash',
        question: 'Why?',
        case: { har: { requests: 1 } },
        consent: { accepted: true, sendEvidence: false },
      }),
    })
    expect(noConsent.status).toBe(400)

    const rawDenied = await fetch(`${appUrl}/api/ai/explain`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        cookie,
        'x-csrf-token': csrf,
      },
      body: JSON.stringify({
        model: 'deepseek-v4.1-flash',
        question: 'Why?',
        rawEvidence: true,
        case: { har: { requests: 1 } },
        consent: { accepted: true, sendEvidence: true, rawLogs: true },
      }),
    })
    expect(rawDenied.status).toBe(403)

    const answer = await fetch(`${appUrl}/api/ai/explain`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        cookie,
        'x-csrf-token': csrf,
      },
      body: JSON.stringify({
        model: 'deepseek-v4.1-flash',
        question: 'Why?',
        case: { har: { requests: 1 } },
        consent: { accepted: true, sendEvidence: true, rawLogs: false },
      }),
    })
    expect(answer.status).toBe(200)
    expect((await answer.json()).answer).toContain('autostarted blis')
  })
})

import { createServer } from 'node:http'
import { randomBytes } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { loadConfig } from './config.mjs'
import {
  SessionStore,
  FixedWindowLimiter,
  clientIp,
  csrfMatches,
  sameOrigin,
  verifyPassword,
} from './auth.mjs'
import { buildPrompt } from './prompt.mjs'
import { AiError, getConsoleModels, inferWithOpenCode, publicModels } from './opencode.mjs'

const MAX_BODY_BYTES = 1_000_000

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.headersSent) return
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders,
  })
  res.end(JSON.stringify(payload))
}

function sendError(res, error) {
  if (error instanceof AiError) {
    sendJson(res, error.status, { error: error.message, code: error.code })
    return
  }
  console.error('AI API error:', error instanceof Error ? error.message : String(error))
  sendJson(res, 500, { error: 'AI request failed.', code: 'internal_error' })
}

async function readJson(req, limit = MAX_BODY_BYTES) {
  const contentType = req.headers['content-type'] ?? ''
  if (!String(contentType).toLowerCase().includes('application/json')) {
    throw new AiError(415, 'content_type', 'Content-Type must be application/json.')
  }
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > limit) throw new AiError(413, 'too_large', 'The request body is too large.')
    chunks.push(chunk)
  }
  if (size === 0) throw new AiError(400, 'empty_body', 'A JSON body is required.')
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    throw new AiError(400, 'invalid_json', 'The request body is not valid JSON.')
  }
}

function requireActive(config, problems) {
  if (!config.enabled) {
    throw new AiError(503, 'ai_disabled', 'AI assist is disabled on this deployment.')
  }
  if (problems.length > 0) {
    throw new AiError(503, 'ai_unconfigured', 'AI assist is not fully configured.')
  }
}

function requireSession(session) {
  if (!session?.authenticated) {
    throw new AiError(401, 'auth_required', 'Local AI account login is required.')
  }
}

function requireCsrf(req, session) {
  if (!csrfMatches(session, req.headers['x-csrf-token'])) {
    throw new AiError(403, 'csrf', 'CSRF validation failed.')
  }
}

function statusPayload(config, session, active, reason = null) {
  return {
    enabled: active,
    configured: active,
    authenticated: Boolean(session?.authenticated),
    user: session?.authenticated ? session.user : null,
    csrf: session?.csrf ?? null,
    allowRaw: config.allowRaw,
    defaultModel: config.openCode.defaultModel,
    loginRequired: true,
    reason,
  }
}

function checkPostOrigin(req, config) {
  if (!sameOrigin(req, config.publicOrigin)) {
    throw new AiError(403, 'origin', 'Request origin is not allowed.')
  }
}

export function createApp(config, problems = []) {
  const active = config.enabled && problems.length === 0
  if (config.enabled && problems.length > 0) {
    console.error('AI companion disabled:', problems.join(' '))
  }
  const sessions = new SessionStore({
    ttlMs: config.sessionTtlMs,
    secure: config.cookieSecure,
    secret: config.sessionSecret,
  })
  const loginLimiter = new FixedWindowLimiter(config.loginMaxAttempts, config.loginWindowMs)
  const aiLimiter = new FixedWindowLimiter(config.aiRateLimit, 60_000)

  const handler = async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const path = url.pathname
      const method = req.method ?? 'GET'

      if (method === 'OPTIONS') {
        sendJson(res, 204, {})
        return
      }

      if (method === 'GET' && path === '/api/health') {
        sendJson(res, 200, { ok: true, aiEnabled: active })
        return
      }

      if (method === 'GET' && (path === '/api/ai/status' || path === '/api/auth/me')) {
        if (!active) {
          sendJson(res, 200, statusPayload(config, null, false, config.enabled ? 'AI configuration is incomplete.' : 'AI is disabled.'))
          return
        }
        const session = sessions.getOrCreate(req, res)
        sendJson(res, 200, statusPayload(config, session, true))
        return
      }

      if (!active) {
        requireActive(config, problems)
      }

      if (method === 'POST' && path === '/api/auth/login') {
        checkPostOrigin(req, config)
        const session = sessions.getOrCreate(req, res)
        requireCsrf(req, session)
        const ip = clientIp(req, config.trustProxy)
        if (!loginLimiter.check(ip)) {
          throw new AiError(429, 'rate_limited', 'Too many AI login attempts. Try again later.')
        }
        const body = await readJson(req)
        const username = typeof body.username === 'string' ? body.username : ''
        const password = typeof body.password === 'string' ? body.password : ''
        const validUser = username === config.localUser
        const validPassword = verifyPassword(password, config.localPasswordHash)
        if (!validUser || !validPassword) {
          throw new AiError(401, 'invalid_credentials', 'Invalid local AI account credentials.')
        }
        loginLimiter.reset(ip)
        session.authenticated = true
        session.user = config.localUser
        session.csrf = randomBytes(24).toString('base64url')
        sendJson(res, 200, statusPayload(config, session, true))
        return
      }

      if (method === 'POST' && path === '/api/auth/logout') {
        checkPostOrigin(req, config)
        const session = sessions.getOrCreate(req, res)
        requireCsrf(req, session)
        session.authenticated = false
        session.user = null
        session.csrf = randomBytes(24).toString('base64url')
        sendJson(res, 200, statusPayload(config, session, true))
        return
      }

      if (method === 'GET' && path === '/api/ai/models') {
        const session = sessions.getOrCreate(req, res)
        requireSession(session)
        const models = await getConsoleModels(config)
        sendJson(res, 200, {
          models: publicModels(models),
          defaultModel: config.openCode.defaultModel,
          allowRaw: config.allowRaw,
        })
        return
      }

      if (method === 'POST' && path === '/api/ai/explain') {
        checkPostOrigin(req, config)
        const session = sessions.getOrCreate(req, res)
        requireSession(session)
        requireCsrf(req, session)
        if (!aiLimiter.check(session.user ?? clientIp(req, config.trustProxy))) {
          throw new AiError(429, 'rate_limited', 'AI request rate limit reached.')
        }
        const body = await readJson(req, config.maxInputBytes + 10_000)
        if (body.consent?.accepted !== true || body.consent?.sendEvidence !== true) {
          throw new AiError(400, 'consent_required', 'Explicit evidence consent is required.')
        }
        const includeRaw = body.rawEvidence === true
        if (includeRaw && !config.allowRaw) {
          throw new AiError(403, 'raw_not_allowed', 'Raw evidence is disabled by server policy.')
        }
        if (includeRaw && body.consent?.rawLogs !== true) {
          throw new AiError(400, 'raw_consent_required', 'Raw-log consent is required.')
        }
        const modelId = typeof body.model === 'string' ? body.model.slice(0, 200) : ''
        const question = typeof body.question === 'string' ? body.question : ''
        if (!body.case || typeof body.case !== 'object') {
          throw new AiError(400, 'invalid_case', 'The evidence payload is required.')
        }
        let prompt
        try {
          prompt = buildPrompt(question, body.case, includeRaw)
        } catch (error) {
          throw new AiError(
            400,
            'invalid_case',
            error instanceof Error ? error.message : 'The evidence payload is invalid.',
          )
        }
        const startedAt = Date.now()
        const result = await inferWithOpenCode(config, {
          modelId,
          prompt,
          sessionId: session.id,
        })
        console.log(
          `AI explain ok: model=${result.model} mode=${includeRaw ? 'raw' : 'summary'} durationMs=${Date.now() - startedAt}`,
        )
        sendJson(res, 200, result)
        return
      }

      if (method !== 'GET' && method !== 'HEAD' && path.startsWith('/api/')) {
        throw new AiError(405, 'method', 'Method not allowed.')
      }
      throw new AiError(404, 'not_found', 'Not found.')
    } catch (error) {
      sendError(res, error)
    }
  }

  return createServer(handler)
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href

if (isMain) {
  const { config, problems } = loadConfig()
  if (!config.enabled) {
    console.log('AI companion is disabled (AI_ENABLED is not true).')
  } else if (problems.length > 0) {
    console.error('AI companion configuration is incomplete; AI will stay disabled.')
  } else {
    console.log(`AI companion listening on ${config.host}:${config.port}; raw evidence ${config.allowRaw ? 'allowed with consent' : 'disabled'}.`)
  }
  const server = createApp(config, problems)
  server.listen(config.port, config.host)
  const shutdown = () => server.close(() => process.exit(0))
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

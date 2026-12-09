const DEFAULT_MODELS_URL = 'https://opencode.ai/console/api/v1/models'
const DEFAULT_MODEL = 'deepseek-v4.1-flash'

function number(value, fallback, min, max) {
  const parsed = Number(value)
  if (!Number.isFinite(parsed)) return fallback
  return Math.min(max, Math.max(min, Math.round(parsed)))
}

function boolean(value, fallback) {
  if (value === undefined) return fallback
  return value === 'true' || value === '1' || value === 'yes'
}

function text(value, fallback = '') {
  return typeof value === 'string' ? value.trim() : fallback
}

export function loadConfig(env = process.env) {
  const cookieSecure = boolean(env.AI_COOKIE_SECURE, true)
  const config = {
    enabled: boolean(env.AI_ENABLED, false),
    host: text(env.AI_HOST, '0.0.0.0'),
    port: number(env.AI_PORT, 8787, 1, 65_535),
    localUser: text(env.AI_LOCAL_USER),
    localPasswordHash: text(env.AI_LOCAL_PASSWORD_HASH),
    sessionSecret: text(env.AI_SESSION_SECRET),
    cookieSecure,
    sessionTtlMs: number(env.AI_SESSION_TTL_MINUTES, 480, 5, 24 * 60) * 60_000,
    allowRaw: boolean(env.AI_ALLOW_RAW, false),
    maxInputBytes: number(env.AI_MAX_INPUT_BYTES, 200_000, 1_000, 1_000_000),
    timeoutMs: number(env.AI_TIMEOUT_MS, 120_000, 1_000, 300_000),
    modelsCacheMs: number(env.AI_MODELS_CACHE_SECONDS, 60, 5, 3_600) * 1_000,
    loginMaxAttempts: number(env.AI_LOGIN_MAX_ATTEMPTS, 8, 1, 100),
    loginWindowMs: number(env.AI_LOGIN_WINDOW_MINUTES, 15, 1, 1_440) * 60_000,
    aiRateLimit: number(env.AI_RATE_LIMIT_PER_MINUTE, 20, 1, 1_000),
    publicOrigin: text(env.AI_PUBLIC_ORIGIN),
    trustProxy: boolean(env.AI_TRUST_PROXY, false),
    openCode: {
      apiKey: text(env.OPENCODE_API_KEY),
      modelsUrl: text(env.OPENCODE_MODELS_URL, DEFAULT_MODELS_URL),
      defaultModel: text(env.OPENCODE_DEFAULT_MODEL, DEFAULT_MODEL),
      inferenceBase: text(env.OPENCODE_API_BASE, 'https://opencode.ai'),
    },
  }

  const problems = []
  if (config.enabled) {
    if (!config.localUser) problems.push('AI_LOCAL_USER is required.')
    if (!config.localPasswordHash) problems.push('AI_LOCAL_PASSWORD_HASH is required.')
    else if (!config.localPasswordHash.startsWith('scrypt$')) {
      problems.push('AI_LOCAL_PASSWORD_HASH must use the scrypt$ format.')
    }
    if (!config.sessionSecret || config.sessionSecret.length < 32) {
      problems.push('AI_SESSION_SECRET must be at least 32 characters.')
    }
    if (!config.openCode.apiKey) problems.push('OPENCODE_API_KEY is required.')
    if (!config.openCode.modelsUrl) problems.push('OPENCODE_MODELS_URL is required.')
  }

  return { config, problems }
}

export { DEFAULT_MODEL, DEFAULT_MODELS_URL }

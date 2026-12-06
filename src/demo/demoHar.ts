const BASE_TIME = Date.parse('2026-11-18T09:14:02.000Z')

interface DemoEntryOptions {
  url: string
  method?: string
  status?: number
  statusText?: string
  duration: number
  offset: number
  resourceType: string
  mimeType: string
  responseBody?: string | null
  requestHeaders?: Array<{ name: string; value: string }>
  responseHeaders?: Array<{ name: string; value: string }>
  requestCookies?: Array<Record<string, unknown>>
  responseCookies?: Array<Record<string, unknown>>
  requestPostData?: Record<string, unknown>
  contentSize?: number
  bodySize?: number
  transferSize?: number
  timings?: Record<string, number>
  redirect?: string
  error?: string
  websocketMessages?: Array<Record<string, unknown>>
  initiator?: Record<string, unknown>
  priority?: string
  fromCache?: string
}

function t(offsetMs: number): string {
  return new Date(BASE_TIME + offsetMs).toISOString()
}

function demoEntry(options: DemoEntryOptions): Record<string, unknown> {
  const {
    url,
    method = 'GET',
    status = 200,
    statusText = 'OK',
    duration,
    offset,
    resourceType,
    mimeType,
    responseBody = '',
    requestHeaders = [],
    responseHeaders = [],
    requestCookies = [],
    responseCookies = [],
    requestPostData,
    contentSize = (responseBody ?? '').length,
    bodySize = contentSize,
    transferSize = bodySize + 700,
    timings = { blocked: 1, dns: 12, connect: 18, ssl: 9, send: 1, wait: duration - 45, receive: 13 },
    redirect = '',
    error,
    websocketMessages,
    initiator,
    priority,
    fromCache,
  } = options
  return {
    pageref: 'page_1',
    startedDateTime: t(offset),
    time: duration,
    request: {
      method,
      url,
      httpVersion: 'HTTP/2',
      cookies: requestCookies,
      headers: requestHeaders,
      queryString: [],
      ...(requestPostData ? { postData: requestPostData } : {}),
      headersSize: 480,
      bodySize: requestPostData?.text ? String(requestPostData.text).length : 0,
    },
    response: {
      status,
      statusText,
      httpVersion: 'HTTP/2',
      cookies: responseCookies,
      headers: responseHeaders,
      content: {
        size: contentSize,
        mimeType,
        ...(responseBody ? { text: responseBody } : {}),
      },
      redirectURL: redirect,
      headersSize: 540,
      bodySize,
      ...(error ? { _error: error } : {}),
    },
    cache: {},
    timings,
    serverIPAddress: '203.0.113.42',
    connection: '1842',
    _resourceType: resourceType,
    _transferSize: transferSize,
    _priority: priority ?? 'High',
    ...(initiator ? { _initiator: initiator } : {}),
    ...(fromCache ? { _fromCache: fromCache } : {}),
    ...(websocketMessages ? { _webSocketMessages: websocketMessages } : {}),
  }
}

const DOC_CSP =
  "default-src * 'unsafe-inline' 'unsafe-eval'; img-src * data:; script-src * 'unsafe-inline' 'unsafe-eval'"

const HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Harbor Supply — Checkout</title>
  <link rel="stylesheet" href="/assets/app.4f31.css">
  <script src="/assets/app.8ab.js" defer></script>
</head>
<body>
  <main id="app">Loading checkout…</main>
  <script src="http://legacy.harbor.test/old-checkout.js"></script>
</body>
</html>`

const sessionCookie = {
  name: 'session',
  value: 'sess_7f3c1a9e8b2d4f60',
  domain: 'app.harbor.test',
  path: '/',
  httpOnly: false,
  secure: false,
  sameSite: null,
  expires: '2026-12-18T09:14:02.000Z',
}

const expiredJwt =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQ3MTEiLCJleHAiOjE2MDAwMDAwMDAsImlzcyI6Imh0dHBzOi8vYXV0aC5oYXJib3IudGVzdCJ9.demo-signature-not-valid'

const entries: Array<Record<string, unknown>> = [
  demoEntry({
    url: 'https://app.harbor.test/',
    duration: 384,
    offset: 0,
    resourceType: 'document',
    mimeType: 'text/html',
    responseBody: HTML,
    contentSize: 84_200,
    bodySize: 21_400,
    transferSize: 22_900,
    timings: { blocked: 2, dns: 18, connect: 42, ssl: 22, send: 1, wait: 268, receive: 53 },
    initiator: { type: 'other' },
    requestHeaders: [
      { name: 'Accept', value: 'text/html,application/xhtml+xml' },
      { name: 'User-Agent', value: 'Mozilla/5.0 (Macintosh) Chrome/141.0.0.0' },
    ],
    responseHeaders: [
      { name: 'Content-Type', value: 'text/html; charset=utf-8' },
      { name: 'Content-Encoding', value: 'br' },
      { name: 'Content-Security-Policy', value: DOC_CSP },
      { name: 'X-Content-Type-Options', value: 'nosniff' },
      { name: 'Server', value: 'nginx/1.24.0' },
      { name: 'Set-Cookie', value: 'session=sess_7f3c1a9e8b2d4f60; Path=/' },
    ],
    responseCookies: [sessionCookie],
  }),
  demoEntry({
    url: 'https://app.harbor.test/assets/app.4f31.css',
    duration: 224,
    offset: 410,
    resourceType: 'stylesheet',
    mimeType: 'text/css',
    responseBody: ':root{--brand:#0f766e}body{margin:0;font-family:system-ui}main{max-width:960px;margin:auto}',
    contentSize: 912_000,
    bodySize: 912_000,
    transferSize: 912_700,
    responseHeaders: [
      { name: 'Content-Type', value: 'text/css' },
      { name: 'Cache-Control', value: 'no-store' },
    ],
    initiator: { type: 'parser', url: 'https://app.harbor.test/', lineNumber: 5 },
    priority: 'Highest',
  }),
  demoEntry({
    url: 'https://cdn.harbor-cdn.test/vendor.9c2.js',
    duration: 624,
    offset: 620,
    resourceType: 'script',
    mimeType: 'application/javascript',
    responseBody: 'window.vendorLoaded=true;',
    contentSize: 4_200_000,
    bodySize: 1_210_000,
    transferSize: 1_212_400,
    timings: { blocked: 14, dns: 66, connect: 84, ssl: 44, send: 1, wait: 330, receive: 129 },
    responseHeaders: [
      { name: 'Content-Type', value: 'application/javascript' },
      { name: 'Content-Encoding', value: 'br' },
      { name: 'Cache-Control', value: 'public, max-age=31536000, immutable' },
      { name: 'Access-Control-Allow-Origin', value: '*' },
    ],
    initiator: { type: 'parser', url: 'https://app.harbor.test/', lineNumber: 6 },
    priority: 'High',
  }),
  demoEntry({
    url: 'https://app.harbor.test/assets/app.8ab.js',
    duration: 744,
    offset: 700,
    resourceType: 'script',
    mimeType: 'application/javascript',
    responseBody: 'import("/assets/checkout.js");',
    contentSize: 1_100_000,
    bodySize: 340_000,
    transferSize: 342_000,
    responseHeaders: [
      { name: 'Content-Type', value: 'application/javascript' },
      { name: 'Content-Encoding', value: 'br' },
      { name: 'Cache-Control', value: 'no-cache' },
    ],
    initiator: { type: 'parser', url: 'https://app.harbor.test/', lineNumber: 6 },
    priority: 'High',
  }),
  demoEntry({
    url: 'https://fonts.third-party.test/inter-latin.woff2',
    duration: 912,
    offset: 820,
    resourceType: 'font',
    mimeType: 'font/woff2',
    responseBody: 'd09GMgABAAAAAA...',
    contentSize: 98_000,
    bodySize: 98_000,
    transferSize: 98_600,
    timings: { blocked: 220, dns: 341, connect: 96, ssl: 58, send: 1, wait: 140, receive: 56 },
    responseHeaders: [{ name: 'Content-Type', value: 'font/woff2' }],
    initiator: { type: 'parser', url: 'https://app.harbor.test/assets/app.4f31.css', lineNumber: 88 },
    priority: 'High',
  }),
  demoEntry({
    url: 'https://images.third-party.test/hero-checkout.avif',
    duration: 1_342,
    offset: 920,
    resourceType: 'image',
    mimeType: 'image/avif',
    responseBody: '',
    contentSize: 2_410_000,
    bodySize: 2_410_000,
    transferSize: 2_411_200,
    timings: { blocked: 30, dns: 94, connect: 120, ssl: 60, send: 1, wait: 472, receive: 625 },
    responseHeaders: [
      { name: 'Content-Type', value: 'image/avif' },
      { name: 'Cache-Control', value: 'public, max-age=86400' },
    ],
    initiator: { type: 'parser', url: 'https://app.harbor.test/', lineNumber: 14 },
    priority: 'Low',
  }),
  demoEntry({
    url: 'https://analytics.tracker.test/t.js',
    duration: 184,
    offset: 1_000,
    resourceType: 'script',
    mimeType: 'application/javascript',
    responseBody: 'window.__tracker=1;',
    contentSize: 64_000,
    bodySize: 64_000,
    transferSize: 64_800,
    responseHeaders: [{ name: 'Content-Type', value: 'application/javascript' }],
    requestCookies: [
      {
        name: 'trk',
        value: 'visitor-88a1c9',
        domain: '.tracker.test',
        path: '/',
        httpOnly: false,
        secure: true,
        sameSite: 'None',
      },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 1820 },
    priority: 'Low',
  }),
  demoEntry({
    url: 'https://api.harbor.test/v1/session',
    method: 'GET',
    duration: 438,
    offset: 1_120,
    resourceType: 'xhr',
    mimeType: 'application/json',
    responseBody: JSON.stringify({
      user: { id: 'user-4711', email: 'jane.doe@example.com', plan: 'pro' },
      features: ['fast-checkout', 'saved-cards'],
      token: 'ghp_demo0000000000000000000000000000000000',
    }),
    contentSize: 8_100,
    bodySize: 2_200,
    transferSize: 3_100,
    timings: { blocked: 4, dns: 12, connect: 40, ssl: 20, send: 1, wait: 338, receive: 23 },
    requestHeaders: [
      { name: 'Accept', value: 'application/json' },
      { name: 'Authorization', value: `Bearer ${expiredJwt}` },
    ],
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json; charset=utf-8' },
      { name: 'Content-Encoding', value: 'gzip' },
      { name: 'Cache-Control', value: 'no-store' },
    ],
    requestCookies: [
      {
        name: 'session',
        value: 'sess_7f3c1a9e8b2d4f60',
        domain: 'app.harbor.test',
        path: '/',
        httpOnly: false,
        secure: false,
        sameSite: null,
      },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 242 },
    priority: 'High',
  }),
  demoEntry({
    url: 'https://api.harbor.test/v1/recommendations?limit=8',
    duration: 2_784,
    offset: 1_200,
    status: 500,
    statusText: 'Internal Server Error',
    resourceType: 'xhr',
    mimeType: 'application/json',
    responseBody: JSON.stringify({ error: 'upstream timeout', requestId: 'req_8fd2c1a4' }),
    contentSize: 82,
    bodySize: 82,
    transferSize: 1_020,
    timings: { blocked: 1, dns: 12, connect: 40, ssl: 20, send: 1, wait: 2_610, receive: 100 },
    requestHeaders: [{ name: 'Accept', value: 'application/json' }],
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'X-Request-Id', value: 'req_8fd2c1a4' },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 912 },
  }),
  demoEntry({
    url: 'https://api.harbor.test/v1/recommendations?limit=8',
    duration: 2_910,
    offset: 4_100,
    status: 503,
    statusText: 'Service Unavailable',
    resourceType: 'xhr',
    mimeType: 'application/json',
    responseBody: JSON.stringify({ error: 'upstream timeout', requestId: 'req_1c7d90ef' }),
    contentSize: 82,
    bodySize: 82,
    transferSize: 1_020,
    timings: { blocked: 8, dns: 12, connect: 40, ssl: 20, send: 1, wait: 2_710, receive: 119 },
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'X-Request-Id', value: 'req_1c7d90ef' },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 912 },
  }),
  demoEntry({
    url: 'https://api.harbor.test/v1/recommendations?limit=8',
    duration: 3_240,
    offset: 7_100,
    status: 500,
    statusText: 'Internal Server Error',
    resourceType: 'xhr',
    mimeType: 'application/json',
    responseBody: JSON.stringify({ error: 'upstream timeout', requestId: 'req_55aa109c' }),
    contentSize: 82,
    bodySize: 82,
    transferSize: 1_020,
    timings: { blocked: 20, dns: 12, connect: 40, ssl: 20, send: 1, wait: 3_020, receive: 127 },
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'X-Request-Id', value: 'req_55aa109c' },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 912 },
  }),
  demoEntry({
    url: 'https://api.harbor.test/v1/login',
    method: 'POST',
    status: 200,
    duration: 562,
    offset: 10_400,
    resourceType: 'xhr',
    mimeType: 'application/json',
    responseBody: JSON.stringify({ ok: true, next: '/checkout' }),
    contentSize: 32,
    bodySize: 32,
    transferSize: 900,
    timings: { blocked: 1, dns: 12, connect: 40, ssl: 20, send: 2, wait: 470, receive: 17 },
    requestHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'Origin', value: 'https://app.harbor.test' },
    ],
    requestPostData: {
      mimeType: 'application/json',
      text: JSON.stringify({
        email: 'jane.doe@example.com',
        password: 'CorrectHorseBatteryStaple!',
        remember: true,
      }),
    },
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'Set-Cookie', value: 'auth=eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyLTQ3MTEifQ.; Path=/; SameSite=Lax' },
      { name: 'Access-Control-Allow-Origin', value: '*' },
      { name: 'Access-Control-Allow-Credentials', value: 'true' },
    ],
    responseCookies: [
      {
        name: 'auth',
        value: 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyLTQ3MTEifQ.',
        domain: 'api.harbor.test',
        path: '/',
        httpOnly: false,
        secure: false,
        sameSite: 'Lax',
      },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 1402 },
  }),
  demoEntry({
    url: 'https://api.harbor.test/v1/login',
    method: 'OPTIONS',
    status: 204,
    statusText: 'No Content',
    duration: 88,
    offset: 10_280,
    resourceType: 'other',
    mimeType: '',
    responseBody: null,
    contentSize: 0,
    bodySize: 0,
    transferSize: 380,
    timings: { blocked: 2, dns: 12, connect: 40, ssl: 20, send: 1, wait: 10, receive: 3 },
    requestHeaders: [
      { name: 'Origin', value: 'https://app.harbor.test' },
      { name: 'Access-Control-Request-Method', value: 'POST' },
    ],
    responseHeaders: [
      { name: 'Access-Control-Allow-Origin', value: '*' },
      { name: 'Access-Control-Allow-Credentials', value: 'true' },
      { name: 'Access-Control-Allow-Methods', value: 'POST, OPTIONS' },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 1402 },
    priority: 'High',
  }),
  demoEntry({
    url: 'http://app.harbor.test/login',
    status: 301,
    statusText: 'Moved Permanently',
    duration: 124,
    offset: 10_800,
    resourceType: 'document',
    mimeType: 'text/html',
    responseBody: '<html><body>Moved</body></html>',
    contentSize: 180,
    bodySize: 64,
    transferSize: 620,
    redirect: 'https://app.harbor.test/login',
    responseHeaders: [
      { name: 'Location', value: 'https://app.harbor.test/login' },
      { name: 'Content-Type', value: 'text/html' },
      { name: 'Server', value: 'nginx/1.24.0' },
    ],
    initiator: { type: 'other' },
  }),
  demoEntry({
    url: 'http://legacy.harbor.test/old-checkout.js',
    duration: 214,
    offset: 11_000,
    resourceType: 'script',
    mimeType: 'application/javascript',
    responseBody: 'window.legacyCheckout=true;',
    contentSize: 42_000,
    bodySize: 42_000,
    transferSize: 42_700,
    requestCookies: [
      {
        name: 'session',
        value: 'sess_7f3c1a9e8b2d4f60',
        domain: 'app.harbor.test',
        path: '/',
        httpOnly: false,
        secure: false,
        sameSite: null,
      },
    ],
    responseHeaders: [{ name: 'Content-Type', value: 'application/javascript' }],
    initiator: { type: 'parser', url: 'https://app.harbor.test/', lineNumber: 12 },
    priority: 'High',
  }),
  demoEntry({
    url: 'http://legacy.harbor.test/badge.png',
    duration: 196,
    offset: 11_100,
    resourceType: 'image',
    mimeType: 'image/png',
    responseBody: '',
    contentSize: 18_000,
    bodySize: 18_000,
    transferSize: 18_600,
    responseHeaders: [{ name: 'Content-Type', value: 'image/png' }],
    initiator: { type: 'parser', url: 'https://app.harbor.test/', lineNumber: 16 },
    priority: 'Low',
  }),
  demoEntry({
    url: 'https://api.harbor.test/v1/me',
    status: 401,
    statusText: 'Unauthorized',
    duration: 288,
    offset: 11_400,
    resourceType: 'xhr',
    mimeType: 'application/json',
    responseBody: JSON.stringify({ error: 'token expired' }),
    contentSize: 24,
    bodySize: 24,
    transferSize: 820,
    requestHeaders: [
      { name: 'Authorization', value: `Bearer ${expiredJwt}` },
      { name: 'Content-Type', value: 'application/json' },
    ],
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'WWW-Authenticate', value: 'Bearer error="invalid_token"' },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 1224 },
  }),
  demoEntry({
    url: 'https://events.tracker.test/collect?event=purchase&value=142.50',
    status: 429,
    statusText: 'Too Many Requests',
    duration: 142,
    offset: 11_500,
    resourceType: 'xhr',
    mimeType: 'application/json',
    responseBody: '{"error":"rate_limited"}',
    contentSize: 26,
    bodySize: 26,
    transferSize: 700,
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'Retry-After', value: '30' },
    ],
    initiator: { type: 'script', url: 'https://analytics.tracker.test/t.js', lineNumber: 92 },
  }),
  demoEntry({
    url: 'https://ads.adnetwork.test/collect?uid=visitor-88a1c9',
    status: 204,
    statusText: 'No Content',
    duration: 112,
    offset: 11_700,
    resourceType: 'xhr',
    mimeType: '',
    responseBody: null,
    contentSize: 0,
    bodySize: 0,
    transferSize: 340,
    requestCookies: [
      {
        name: 'uid',
        value: 'visitor-88a1c9',
        domain: '.adnetwork.test',
        path: '/',
        httpOnly: false,
        secure: true,
        sameSite: 'None',
      },
    ],
    responseHeaders: [{ name: 'Cache-Control', value: 'no-store' }],
    initiator: { type: 'script', url: 'https://analytics.tracker.test/t.js', lineNumber: 140 },
    priority: 'Lowest',
  }),
  demoEntry({
    url: 'https://realtime.harbor.test/socket',
    status: 101,
    statusText: 'Switching Protocols',
    duration: 880,
    offset: 12_100,
    resourceType: 'websocket',
    mimeType: '',
    responseBody: null,
    contentSize: 0,
    bodySize: 0,
    transferSize: 450,
    timings: { blocked: 1, dns: 12, connect: 48, ssl: 24, send: 1, wait: 80, receive: 5 },
    responseHeaders: [{ name: 'Upgrade', value: 'websocket' }],
    websocketMessages: [
      { type: 'send', time: BASE_TIME + 12_300, opcode: 1, data: '{"type":"ping"}' },
      { type: 'receive', time: BASE_TIME + 12_500, opcode: 1, data: '{"type":"ready","price":142.5}' },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 820 },
  }),
  demoEntry({
    url: 'https://app.harbor.test/assets/theme.2a.css',
    status: 304,
    statusText: 'Not Modified',
    duration: 74,
    offset: 12_400,
    resourceType: 'stylesheet',
    mimeType: 'text/css',
    responseBody: null,
    contentSize: 24_000,
    bodySize: 0,
    transferSize: 300,
    timings: { blocked: 1, dns: 12, connect: 28, ssl: 14, send: 1, wait: 16, receive: 2 },
    responseHeaders: [
      { name: 'Cache-Control', value: 'public, max-age=31536000, immutable' },
      { name: 'ETag', value: '"theme-2a"' },
    ],
    initiator: { type: 'parser', url: 'https://app.harbor.test/', lineNumber: 7 },
    fromCache: 'disk',
  }),
  demoEntry({
    url: 'https://api.harbor.test/v1/search?q=shoes&access_token=abc123tokenvalue',
    duration: 336,
    offset: 12_600,
    resourceType: 'xhr',
    mimeType: 'application/json',
    responseBody: JSON.stringify({ results: 12, email: 'ops@example.com' }),
    contentSize: 4_200,
    bodySize: 1_090,
    transferSize: 1_900,
    responseHeaders: [
      { name: 'Content-Type', value: 'application/json' },
      { name: 'Content-Encoding', value: 'gzip' },
      { name: 'Cache-Control', value: 'no-store' },
    ],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 1502 },
  }),
  demoEntry({
    url: 'https://cdn.other-cdn.test/missing-chunk.js',
    status: 0,
    statusText: '',
    duration: 1_020,
    offset: 13_000,
    resourceType: 'script',
    mimeType: 'text/javascript',
    responseBody: null,
    contentSize: 0,
    bodySize: 0,
    transferSize: 0,
    error: 'net::ERR_CONNECTION_RESET',
    responseHeaders: [],
    initiator: { type: 'script', url: 'https://app.harbor.test/assets/app.8ab.js', lineNumber: 1904 },
  }),
]

export const DEMO_HAR_JSON = JSON.stringify({
  log: {
    version: '1.2',
    creator: { name: 'HAR Workbench demo generator', version: '0.1.0' },
    browser: { name: 'Chrome', version: '141.0.0.0' },
    pages: [
      {
        startedDateTime: t(0),
        id: 'page_1',
        title: 'Harbor Supply — Checkout',
        pageTimings: { onContentLoad: 1_420, onLoad: 3_980 },
      },
    ],
    entries,
  },
})

export const DEMO_FILE_NAME = 'har-workbench-demo.har'

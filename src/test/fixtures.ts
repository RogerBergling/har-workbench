import type { HarDocument } from '../lib/har/types'
import { parseHarFile } from '../lib/har/parse'

export const BASE_TIME = Date.parse('2026-01-01T00:00:00.000Z')

interface EntryOptions {
  url?: string
  method?: string
  status?: number
  statusText?: string
  duration?: number
  startedOffset?: number
  resourceType?: string
  mimeType?: string
  responseText?: string | null
  responseHeaders?: Array<{ name: string; value: string }>
  requestHeaders?: Array<{ name: string; value: string }>
  responseCookies?: Array<Record<string, unknown>>
  requestCookies?: Array<Record<string, unknown>>
  requestPostData?: Record<string, unknown>
  size?: number
  bodySize?: number
  transferSize?: number
  timings?: Record<string, number>
  pageRef?: string | null
  httpVersion?: string
  error?: string
  serverIPAddress?: string
  extra?: Record<string, unknown>
}

export function makeRawEntry(options: EntryOptions = {}): Record<string, unknown> {
  const {
    url = 'https://example.com/',
    method = 'GET',
    status = 200,
    statusText = 'OK',
    duration = 100,
    startedOffset = 0,
    resourceType = 'document',
    mimeType = 'text/html',
    responseText = '<html><body>ok</body></html>',
    responseHeaders = [],
    requestHeaders = [],
    responseCookies = [],
    requestCookies = [],
    requestPostData,
    size = 1_000,
    bodySize = 400,
    transferSize = 500,
    timings = { blocked: 1, dns: 5, connect: 10, ssl: 5, send: 1, wait: 70, receive: 13 },
    pageRef = 'page_1',
    httpVersion = 'HTTP/2',
    error,
    serverIPAddress = '203.0.113.10',
    extra = {},
  } = options
  return {
    pageref: pageRef ?? undefined,
    startedDateTime: new Date(BASE_TIME + startedOffset).toISOString(),
    time: duration,
    request: {
      method,
      url,
      httpVersion,
      cookies: requestCookies,
      headers: requestHeaders,
      queryString: [],
      ...(requestPostData ? { postData: requestPostData } : {}),
      headersSize: 100,
      bodySize: 0,
    },
    response: {
      status,
      statusText,
      httpVersion,
      cookies: responseCookies,
      headers: responseHeaders,
      content: {
        size,
        mimeType,
        ...(responseText !== null ? { text: responseText } : {}),
      },
      redirectURL: '',
      headersSize: 100,
      bodySize,
      ...(error ? { _error: error } : {}),
    },
    cache: {},
    timings,
    serverIPAddress,
    connection: '42',
    _resourceType: resourceType,
    _transferSize: transferSize,
    ...extra,
  }
}

export function makeRawHar(
  entries: Array<Record<string, unknown>>,
  pages: Array<Record<string, unknown>> = [
    {
      startedDateTime: new Date(BASE_TIME).toISOString(),
      id: 'page_1',
      title: 'Example',
      pageTimings: { onContentLoad: 300, onLoad: 500 },
    },
  ],
): Record<string, unknown> {
  return {
    log: {
      version: '1.2',
      creator: { name: 'har-workbench-test', version: '1.0' },
      pages,
      entries,
    },
  }
}

export async function parseHar(har: Record<string, unknown>): Promise<HarDocument> {
  const text = JSON.stringify(har)
  return parseHarFile({
    name: 'fixture.har',
    size: new TextEncoder().encode(text).length,
    text: async () => text,
  })
}

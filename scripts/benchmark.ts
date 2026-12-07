import { parseHarFile } from '../src/lib/har/parse'
import { analyzeHar } from '../src/lib/analysis/analyze'
import { formatBytes } from '../src/lib/format'

interface Args {
  entries: number
  bodyBytes: number
}

function readArgs(): Args {
  const entriesArg = process.argv.find((arg) => arg.startsWith('--entries='))
  const bodyArg = process.argv.find((arg) => arg.startsWith('--body='))
  return {
    entries: Math.max(1, Number(entriesArg?.split('=')[1] ?? 20_000)),
    bodyBytes: Math.max(0, Number(bodyArg?.split('=')[1] ?? 2_000)),
  }
}

function syntheticHar(entries: number, bodyBytes: number): string {
  const baseTime = Date.parse('2026-01-01T00:00:00.000Z')
  const body = 'x'.repeat(bodyBytes)
  const list = Array.from({ length: entries }, (_, index) => ({
    pageref: 'page_1',
    startedDateTime: new Date(baseTime + index * 20).toISOString(),
    time: 40 + (index % 500),
    request: {
      method: index % 7 === 0 ? 'POST' : 'GET',
      url: `https://example.com/api/${index % 200}?page=${index}`,
      httpVersion: 'HTTP/2',
      headers: [{ name: 'Accept', value: 'application/json' }],
      cookies: [],
      queryString: [],
      ...(index % 7 === 0
        ? {
            postData: {
              mimeType: 'application/json',
              text: `{"id":${index},"description":"${body}"}`,
            },
          }
        : {}),
      headersSize: 220,
      bodySize: index % 7 === 0 ? bodyBytes + 16 : 0,
    },
    response: {
      status: index % 37 === 0 ? 500 : 200,
      statusText: 'OK',
      httpVersion: 'HTTP/2',
      cookies: [],
      headers: [
        { name: 'Content-Type', value: 'application/json' },
        { name: 'Cache-Control', value: index % 3 === 0 ? 'no-store' : 'public, max-age=60' },
        { name: 'Content-Encoding', value: 'gzip' },
      ],
      content: {
        size: bodyBytes,
        mimeType: 'application/json',
        text: `{"id":${index},"payload":"${body}"}`,
      },
      redirectURL: '',
      headersSize: 320,
      bodySize: Math.round(bodyBytes * 0.2),
    },
    cache: {},
    timings: { blocked: 1, dns: 4, connect: 8, ssl: 4, send: 1, wait: 20 + (index % 300), receive: 10 },
    serverIPAddress: '203.0.113.10',
    connection: String(index % 12),
    _resourceType: index % 7 === 0 ? 'xhr' : 'fetch',
    _transferSize: Math.round(bodyBytes * 0.2) + 500,
  }))
  return JSON.stringify({
    log: {
      version: '1.2',
      creator: { name: 'benchmark', version: '1' },
      pages: [
        {
          startedDateTime: new Date(baseTime).toISOString(),
          id: 'page_1',
          title: 'Benchmark',
          pageTimings: { onLoad: 1000 },
        },
      ],
      entries: list,
    },
  })
}

function heapMb(): number {
  return Math.round((process.memoryUsage().heapUsed / 1024 / 1024) * 10) / 10
}

async function main(): Promise<void> {
  const args = readArgs()
  const text = syntheticHar(args.entries, args.bodyBytes)
  console.log(`Synthetic HAR: ${args.entries.toLocaleString()} entries, ${formatBytes(text.length)} JSON`)
  console.log(`Heap before: ${heapMb()} MB`)
  const parseStart = performance.now()
  const document = await parseHarFile({
    name: 'benchmark.har',
    size: new TextEncoder().encode(text).length,
    text: async () => text,
  })
  const parseMs = performance.now() - parseStart
  console.log(`parse: ${parseMs.toFixed(1)} ms · heap ${heapMb()} MB`)
  const analysisStart = performance.now()
  const analysis = analyzeHar(document)
  const analysisMs = performance.now() - analysisStart
  console.log(`analysis: ${analysisMs.toFixed(1)} ms · heap ${heapMb()} MB`)
  console.log(
    `requests=${analysis.summary.requestCount} findings=${analysis.findings.length} p95=${analysis.summary.p95DurationMs.toFixed(1)}ms transferred=${formatBytes(analysis.summary.transferredBytes)}`,
  )
  console.log(`total: ${(parseMs + analysisMs).toFixed(1)} ms · peak-ish heap ${heapMb()} MB`)
}

void main()

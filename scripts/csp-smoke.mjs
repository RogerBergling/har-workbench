import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { extname, join, normalize } from 'node:path'
import { chromium } from '@playwright/test'

/**
 * Serve the production build with the exact nginx CSP/COOP/COEP headers and
 * verify that analysis workers, export workers and lazy schema chunks still work.
 */
const root = process.cwd()
const csp =
  "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; worker-src 'self'; media-src 'none'; frame-src 'none'"
const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.webmanifest': 'application/manifest+json',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2',
}

const server = createServer(async (request, response) => {
  const pathname = decodeURIComponent(new URL(request.url ?? '/', 'http://local').pathname)
  let file = normalize(join(root, 'dist', pathname === '/' ? 'index.html' : pathname))
  if (!file.startsWith(join(root, 'dist'))) {
    response.writeHead(403).end('forbidden')
    return
  }
  let data
  try {
    data = await readFile(file)
  } catch {
    file = join(root, 'dist', 'index.html')
    data = await readFile(file)
  }
  response.writeHead(200, {
    'Content-Type': types[extname(file)] ?? 'application/octet-stream',
    'Content-Security-Policy': csp,
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
  })
  response.end(data)
})
await new Promise((resolve, reject) => {
  server.once('error', reject)
  server.listen(0, '127.0.0.1', resolve)
})
const address = server.address()
assert.ok(address && typeof address === 'object')
const origin = `http://127.0.0.1:${address.port}`

let browser
try {
  const errors = []
  browser = await chromium.launch({ headless: true })
  const context = await browser.newContext({ acceptDownloads: true })
  const page = await context.newPage()
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(`console: ${message.text()}`)
  })
  page.on('pageerror', (error) => errors.push(`pageerror: ${error.message}`))
  page.on('requestfailed', (request) =>
    errors.push(`requestfailed: ${request.url()} ${request.failure()?.errorText ?? ''}`),
  )

  await page.goto(origin, { waitUntil: 'networkidle' })
  await page.getByRole('button', { name: /Explore the demo capture/i }).click()
  await page.waitForSelector('.capture-title')
  await page.waitForSelector('.metric-grid')
  assert.ok(
    (await page.locator('.capture-title').innerText()).includes('har-workbench-demo.har'),
    'demo capture should load through the analysis worker',
  )

  // Export worker + redacted preview under CSP.
  await page.getByRole('button', { name: 'Safe export', exact: true }).click()
  await page.waitForSelector('.modal-panel')
  await page.getByRole('button', { name: 'Preview redacted JSON', exact: true }).click()
  await page.waitForSelector('.audit-preview')
  const preview = await page.locator('.audit-preview').innerText()
  assert.ok(preview.includes('"log"'), 'preview should contain a HAR log')
  assert.ok(!preview.includes('jane.doe@example.com'), 'preview must be redacted')
  await page.getByRole('button', { name: 'Close dialog', exact: true }).click()

  // Lazy schema chunks under CSP.
  await page.getByRole('button', { name: 'Protocols', exact: true }).click()
  const schemaInput = page.locator('input[type="file"][accept*=".proto"]')
  await schemaInput.setInputFiles('e2e/fixtures/shop.proto')
  await page.getByText('shop.proto', { exact: true }).waitFor()
  await schemaInput.setInputFiles('e2e/fixtures/schema.graphql')
  await page.getByText('schema.graphql', { exact: true }).waitFor()
  await schemaInput.setInputFiles('e2e/fixtures/openapi.yaml')
  await page.getByText('openapi.yaml', { exact: true }).waitFor()
  assert.ok(
    (await page.locator('.schema-chips').innerText()).includes('1 matched'),
    'OpenAPI should match the demo session request',
  )

  // Lazy identity chunk under CSP.
  await page.getByRole('button', { name: 'Identity', exact: true }).click()
  await page.getByRole('heading', { name: 'Identity', exact: true }).waitFor()

  // Export worker download under CSP.
  await page.getByRole('button', { name: 'Safe export', exact: true }).click()
  await page.waitForSelector('.modal-panel')
  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download redacted HAR', exact: true }).click()
  const download = await downloadPromise
  const path = await download.path()
  assert.ok(path, 'download should produce a file')
  const text = await readFile(path, 'utf8')
  assert.ok(text.includes('[redacted]'), 'redacted HAR should include redaction markers')
  assert.ok(!text.includes('jane.doe@example.com'), 'redacted HAR must not contain demo email')
  assert.ok(!text.includes('sess_7f3c1a9e8b2d4f60'), 'redacted HAR must not contain demo session')

  assert.deepEqual(errors, [], `browser errors under CSP:\n${errors.join('\n')}`)
  console.log(
    'CSP smoke passed: worker analysis, export preview/download, and lazy proto/GraphQL/OpenAPI/identity chunks',
  )
} finally {
  await browser?.close()
  await new Promise((resolve) => server.close(resolve))
}

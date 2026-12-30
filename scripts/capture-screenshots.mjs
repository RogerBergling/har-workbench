import { chromium } from '@playwright/test'
import { mkdir } from 'node:fs/promises'

// Run against the production preview:
//   npm run build
//   npm run preview -- --port 4173
//   npm run screenshots
const out = 'docs/screenshots'
await mkdir(out, { recursive: true })
const browser = await chromium.launch({ headless: true })
const context = await browser.newContext({
  viewport: { width: 1600, height: 1000 },
  colorScheme: 'dark',
  deviceScaleFactor: 1,
})
const page = await context.newPage()
const pause = (ms) => page.waitForTimeout(ms)

await page.goto('http://127.0.0.1:4173/', { waitUntil: 'networkidle' })
await page.getByRole('button', { name: /Explore the demo capture/i }).click()
await page.waitForSelector('.capture-title')
await page.waitForSelector('.metric-grid')
await pause(300)
await page.screenshot({ path: `${out}/overview.png` })

await page.getByRole('button', { name: 'Waterfall', exact: true }).click()
await page.waitForSelector('.waterfall-scroll')
await pause(250)
await page.screenshot({ path: `${out}/waterfall.png` })

await page.getByRole('button', { name: 'Requests', exact: true }).click()
await page.locator('.request-row').filter({ hasText: '/v1/session' }).first().click()
await page.waitForSelector('.request-drawer')
await pause(250)
await page.screenshot({ path: `${out}/request-detail.png` })
await page.getByRole('button', { name: 'Close request details', exact: true }).click().catch(async () => {
  await page.keyboard.press('Escape')
})

await page.locator('input[aria-label="Open HAR, JSON or ZIP capture"]').setInputFiles('e2e/fixtures/onegate-troubleshooting.har.json')
await page.waitForSelector('.capture-title:has-text("onegate-troubleshooting.har")')

// Mock only the local AI companion for the README screenshot. No real account,
// key, model request or customer data is used.
await page.route('**/api/ai/status', (route) => route.fulfill({
  status: 200,
  contentType: 'application/json',
  body: JSON.stringify({
    enabled: true,
    configured: true,
    authenticated: false,
    user: null,
    csrf: 'screenshot-csrf-1',
    allowRaw: true,
    defaultModel: 'deepseek-v4.1-flash',
    loginRequired: true,
    reason: null,
  }),
}))
await page.route('**/api/auth/login', (route) => route.fulfill({
  status: 200,
  contentType: 'application/json',
  body: JSON.stringify({
    enabled: true,
    configured: true,
    authenticated: true,
    user: 'analyst',
    csrf: 'screenshot-csrf-2',
    allowRaw: true,
    defaultModel: 'deepseek-v4.1-flash',
    loginRequired: true,
    reason: null,
  }),
}))
await page.route('**/api/ai/models', (route) => route.fulfill({
  status: 200,
  contentType: 'application/json',
  body: JSON.stringify({
    models: [{
      id: 'deepseek-v4.1-flash',
      name: 'DeepSeek V4.1 Flash',
      provider: 'OpenCode',
      protocol: 'chat-completions',
      context: 1_000_000,
      output: 384_000,
      default: true,
    }],
    defaultModel: 'deepseek-v4.1-flash',
    allowRaw: true,
  }),
}))
await page.route('**/api/ai/explain', (route) => route.fulfill({
  status: 200,
  contentType: 'application/json',
  body: JSON.stringify({
    answer: 'The gateway was explicitly asked to autostart resource "blis". The 302 redirect and VHNAME cookie point to the gateway session bootstrap. Changing only the hostname does not change the autostart resource. Next: verify the vhost mapping and use the target application entry URL.',
    model: 'deepseek-v4.1-flash',
    provider: 'OpenCode',
    usage: { prompt_tokens: 1200, completion_tokens: 54 },
  }),
}))

await page.getByRole('button', { name: 'Evidence', exact: true }).click()
await page.waitForSelector('.evidence-import-grid')
await page.locator('input[aria-label="Import browser console log"]').setInputFiles('src/test/evidence/console.log')
await page.locator('input[aria-label="Import OneGate debug log"]').setInputFiles('src/test/evidence/onegate.log')
await page.waitForSelector('.evidence-insight')
await page.setViewportSize({ width: 1600, height: 1300 })
await page.evaluate('window.scrollTo({ top: 0, behavior: "auto" })')
await pause(300)
await page.screenshot({ path: `${out}/evidence.png` })

await page.getByRole('checkbox', { name: /Enable AI assistance for this session/ }).check()
await page.getByLabel('Local AI username').fill('analyst')
await page.getByLabel('Local AI password').fill('synthetic-screenshot-password')
await page.getByRole('button', { name: 'Sign in to AI', exact: true }).click()
await page.getByLabel('Question', { exact: true }).fill('Why did BLIS start instead of the target application?')
await page.getByRole('checkbox', { name: /Send this evidence to OpenCode/ }).check()
await page.getByRole('button', { name: 'Ask AI', exact: true }).click()
await page.getByText('The gateway was explicitly asked to autostart resource "blis".').waitFor()
await page.locator('.ai-card').screenshot({ path: `${out}/ai-assist.png` })

await page.locator('input[aria-label="Open HAR, JSON or ZIP capture"]').first().setInputFiles('e2e/fixtures/sso-flow.har')
await page.waitForSelector('.capture-title:has-text("sso-flow.har")')
await page.getByRole('button', { name: 'Identity', exact: true }).click()
await page.waitForSelector('.identity-flow')
await page.setViewportSize({ width: 1600, height: 1500 })
await page.evaluate('window.scrollTo({ top: 0, behavior: "auto" })')
await pause(400)
await page.screenshot({ path: `${out}/identity.png` })
await page.getByRole('heading', { name: 'Decoded identity messages' }).scrollIntoViewIfNeeded()
await pause(300)
await page.screenshot({ path: `${out}/identity-messages.png` })

await browser.close()
console.log(`wrote screenshots to ${out}`)

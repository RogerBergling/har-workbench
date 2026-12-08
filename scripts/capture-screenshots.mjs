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
await page.getByRole('button', { name: 'Evidence', exact: true }).click()
await page.waitForSelector('.evidence-import-grid')
await page.locator('input[aria-label="Import browser console log"]').setInputFiles('src/test/evidence/console.log')
await page.locator('input[aria-label="Import OneGate debug log"]').setInputFiles('src/test/evidence/onegate.log')
await page.waitForSelector('.evidence-insight')
await page.setViewportSize({ width: 1600, height: 1300 })
await page.evaluate('window.scrollTo({ top: 0, behavior: "auto" })')
await pause(300)
await page.screenshot({ path: `${out}/evidence.png` })

await browser.close()
console.log(`wrote screenshots to ${out}`)

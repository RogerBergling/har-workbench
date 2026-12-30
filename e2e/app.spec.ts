import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

const fullJwt =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQ3MTEiLCJleHAiOjE2MDAwMDAwMDAsImlzcyI6Imh0dHBzOi8vYXV0aC5oYXJib3IudGVzdCJ9.demo-signature-not-valid'

async function a11y(page: Page, label: string): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa'])
    .analyze()
  expect(results.violations, `${label} accessibility violations`).toEqual([])
}

test.describe('HAR Workbench', () => {
  test('loads the demo and navigates all analysis surfaces', async ({ page }) => {
    await page.goto('/')
    await expect(page.getByRole('heading', { name: /Read the story/i })).toBeVisible()
    await expect(page.getByText(/No upload/i).first()).toBeVisible()
    await a11y(page, 'landing')

    await page.getByRole('button', { name: /Explore the demo capture/i }).click()
    await expect(page.locator('.capture-title')).toContainText('har-workbench-demo.har')
    await expect(page.locator('.metric-grid')).toBeVisible()
    await a11y(page, 'overview')

    for (const tab of ['Requests', 'Waterfall', 'Critical path', 'Diagnostics', 'Security', 'Simulators', 'Protocols', 'Identity', 'Statistics', 'Workspace', 'Compare']) {
      await page.getByRole('button', { name: tab, exact: true }).click()
      await expect(page.locator('#main-content h1')).toBeVisible()
      await a11y(page, tab)
    }
  })

  test('opens request details and respects masked/unmasked secret modes', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Explore the demo capture/i }).click()
    await page.getByRole('button', { name: 'Requests', exact: true }).click()
    await page.locator('.request-row').filter({ hasText: '/v1/session' }).first().click()
    await expect(page.locator('.request-drawer')).toBeVisible()

    await page.getByRole('tab', { name: 'Security' }).click()
    await expect(page.locator('.request-drawer')).toContainText('Sensitive detections in this request')
    const drawer = page.locator('.request-drawer')
    const maskedText = await drawer.innerText()
    expect(maskedText).not.toContain(fullJwt)

    await drawer.getByRole('button', { name: 'Reveal secrets', exact: true }).click()
    await expect(drawer).toContainText(fullJwt)
    await expect(drawer).toContainText('jane.doe@example.com')
  })

  test('downloads a redacted HAR with no demo secrets', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Explore the demo capture/i }).click()
    await page.getByRole('button', { name: 'Safe export', exact: true }).click()
    await expect(page.locator('.modal-panel')).toBeVisible()
    const downloadPromise = page.waitForEvent('download')
    await page.locator('.modal-panel').getByRole('button', { name: 'Download redacted HAR', exact: true }).click()
    const download = await downloadPromise
    const path = await download.path()
    expect(path).toBeTruthy()
    const { readFile } = await import('node:fs/promises')
    const text = await readFile(path!, 'utf8')
    expect(text).not.toContain('jane.doe@example.com')
    expect(text).not.toContain('sess_7f3c1a9e8b2d4f60')
    expect(text).not.toContain(fullJwt)
    expect(text).toContain('[redacted]')
  })

  test('encrypts, locks and unlocks a local workspace note', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Explore the demo capture/i }).click()
    await page.getByRole('button', { name: 'Workspace', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Workspace' })).toBeVisible()
    const notes = page.getByLabel('Notes')
    await notes.fill('Synthetic workspace note for E2E.')
    await page.getByPlaceholder('Leave empty to keep plaintext').fill('correct-horse-battery')
    await page.getByLabel('Confirm passphrase').fill('correct-horse-battery')
    await page.getByRole('button', { name: 'Save encrypted', exact: true }).click()
    await expect(page.getByText('encrypted', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Lock now', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'This workspace is encrypted' })).toBeVisible()
    await page.getByLabel('Workspace passphrase').fill('correct-horse-battery')
    await page.getByRole('button', { name: 'Unlock', exact: true }).click()
    await expect(page.getByLabel('Notes')).toHaveValue('Synthetic workspace note for E2E.')

    await page.getByLabel('Snapshot label').fill('Synthetic baseline')
    await page.getByRole('button', { name: 'Pin current capture', exact: true }).click()
    await expect(page.locator('.snapshot-table')).toContainText('Synthetic baseline')

    await page.getByRole('button', { name: 'Requests', exact: true }).click()
    await page.getByLabel('Search requests').fill('session')
    await page.getByLabel('Saved view name').fill('Session requests')
    await page.getByRole('button', { name: 'Save view', exact: true }).click()
    await page.getByRole('button', { name: 'Clear filters', exact: true }).click()
    await expect(page.getByLabel('Search requests')).toHaveValue('')
    await page.getByRole('button', { name: 'Session requests', exact: true }).click()
    await expect(page.getByLabel('Search requests')).toHaveValue('session')
  })

  test('loads a local .proto schema in the protocol lab', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Explore the demo capture/i }).click()
    await page.getByRole('button', { name: 'Protocols', exact: true }).click()
    await page.locator('input[type="file"][accept*=".proto"]').setInputFiles('e2e/fixtures/shop.proto')
    await expect(page.getByText('shop.proto', { exact: true })).toBeVisible()
    await expect(page.getByText(/protobuf · 2 service/)).toBeVisible()
  })

  test('imports console and OneGate evidence and explains the combined result', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Explore the demo capture/i }).click()
    await page.getByRole('button', { name: 'Evidence', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Evidence', exact: true })).toBeVisible()
    await page.locator('input[aria-label="Import browser console log"]').setInputFiles('src/test/evidence/console.log')
    await page.locator('input[aria-label="Import OneGate debug log"]').setInputFiles('src/test/evidence/onegate.log')
    await expect(page.getByText('OneGate autostarted “blis”')).toBeVisible()
    await expect(page.getByText(/Gateway cookies are scoped to/)).toBeVisible()
    await expect(page.getByRole('heading', { name: /HAR ↔ OneGate correlation/ })).toBeVisible()
    await page.getByLabel('Timeline rows per page').selectOption('10')
    await expect(page.getByText(/Showing 1–10 of/)).toBeVisible()
    await page.getByRole('button', { name: 'Next', exact: true }).click()
    await expect(page.getByRole('button', { name: '2', exact: true })).toHaveAttribute('aria-current', 'page')
    await page.getByRole('button', { name: 'Previous', exact: true }).click()
    await expect(page.getByRole('button', { name: '1', exact: true })).toHaveAttribute('aria-current', 'page')
    await expect(page.getByRole('columnheader', { name: '#' })).toBeVisible()
    await page.getByLabel('Timeline line from').fill('1')
    await page.getByLabel('Timeline line to').fill('1')
    await expect(page.getByText(/Showing 1–1 of 1/)).toBeVisible()
    await page.getByRole('button', { name: 'Clear lines', exact: true }).click()
    await page.getByRole('button', { name: 'Show only HAR' }).first().click()
    await expect(page.getByRole('button', { name: 'HAR', exact: true })).toHaveAttribute('aria-pressed', 'true')
    await page.getByRole('button', { name: 'OneGate', exact: true }).click()
    await expect(page.getByRole('button', { name: 'OneGate', exact: true })).toHaveAttribute('aria-pressed', 'true')
    await expect(page.getByRole('button', { name: 'Console', exact: true })).toHaveAttribute('aria-pressed', 'false')
    await page.getByLabel('Search evidence').fill('GET https://')
    await expect(page.getByText(/Showing \d/)).toBeVisible()
    await page.getByLabel('Search evidence').fill('')
    await page.getByLabel('Timeline from time').fill('2099-01-01T00:00:00')
    await expect(page.getByText('No evidence events match the filters.')).toBeVisible()
    await page.getByRole('button', { name: 'Clear time', exact: true }).click()
    await expect(page.getByText('No evidence events match the filters.')).not.toBeVisible()
    await a11y(page, 'evidence')
  })

  test('analyzes logs without a HAR and searches net-export raw lines', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Analyze console, OneGate or Chrome net-export/ }).click()
    await expect(page.getByRole('heading', { name: 'Evidence', exact: true })).toBeVisible()

    await page.locator('input[aria-label="Import browser console log"]').setInputFiles('src/test/evidence/console.log')
    await expect(page.getByText('console.log', { exact: true })).toBeVisible()
    await page.locator('input[aria-label="Import OneGate debug log"]').setInputFiles('src/test/evidence/onegate.log')
    await expect(page.getByText('onegate.log', { exact: true })).toBeVisible()
    await page.getByLabel('Search raw imported logs').fill('Trying to get next request')
    await expect(page.getByText(/Trying to get next request/)).toBeVisible()
    await page.getByLabel('Search raw imported logs').fill('GET blis.apputv.jordbruksverket.se')
    await expect(page.getByText(/GET \/mg-local/).first()).toBeVisible()

    await page.locator('input[aria-label="Import Chrome net-export log"]').setInputFiles('e2e/fixtures/netlog.json')
    await expect(page.getByText('netlog.json', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Show only Net-export' }).first().click()
    await expect(page.getByText('URL_REQUEST').first()).toBeVisible()
    await a11y(page, 'logs-only evidence')
  })

  test('decodes SAML and OIDC flows in the identity view', async ({ page }) => {
    await page.goto('/')
    await page.locator('input[aria-label="Open HAR, JSON or ZIP capture"]').first().setInputFiles('e2e/fixtures/sso-flow.har')
    await expect(page.locator('.capture-title')).toContainText('sso-flow.har')
    await page.getByRole('button', { name: 'Identity', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Identity', exact: true })).toBeVisible()
    await expect(page.getByText(/SAML SSO/).first()).toBeVisible()
    await expect(page.getByText(/OIDC authorization code flow/).first()).toBeVisible()
    await expect(page.getByText('Decoded identity messages', { exact: true })).toBeVisible()
    await expect(page.getByText(/AuthnRequest/).first()).toBeVisible()
    await expect(page.getByText(/ID token/).first()).toBeVisible()
    await page.getByRole('button', { name: 'OIDC', exact: true }).click()
    await expect(page.locator('.identity-flow').filter({ hasText: 'SAML SSO' })).toHaveCount(0)
    await expect(page.locator('.identity-flow').filter({ hasText: 'OIDC authorization code flow' }).first()).toBeVisible()
    await a11y(page, 'identity')
  })

  test('requires explicit AI consent and local login before asking', async ({ page }) => {
    await page.route('**/api/ai/status', (route) => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        enabled: true,
        configured: true,
        authenticated: false,
        user: null,
        csrf: 'csrf-1',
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
        csrf: 'csrf-2',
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
    interface CapturedAiPayload {
      case?: {
        console?: Array<{ message?: string; raw?: string }>
        report?: {
          counts?: { secretRiskDetections: number }
          security?: { secrets?: { total: number } }
          findings?: unknown[]
        }
      }
    }
    const captured: { payload: CapturedAiPayload | null } = { payload: null }
    await page.route('**/api/ai/explain', async (route) => {
      captured.payload = route.request().postDataJSON() as CapturedAiPayload
      await new Promise((resolve) => setTimeout(resolve, 400))
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          answer: 'The OneGate autostart explicitly requested blis.',
          model: 'deepseek-v4.1-flash',
          provider: 'OpenCode',
          usage: {},
        }),
      })
    })

    await page.goto('/')
    await page.getByRole('button', { name: /Explore the demo capture/i }).click()
    await page.getByRole('button', { name: 'Evidence', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'AI assist', exact: true })).toBeVisible()
    await page.locator('input[aria-label="Import browser console log"]').setInputFiles('e2e/fixtures/console-password.log')
    await page.locator('input[aria-label="Import OneGate debug log"]').setInputFiles('src/test/evidence/onegate.log')
    await page.getByRole('checkbox', { name: /Enable AI assistance for this session/ }).check()
    await page.getByLabel('Local AI username').fill('analyst')
    await page.getByLabel('Local AI password').fill('local-password-123')
    await page.getByRole('button', { name: 'Sign in to AI', exact: true }).click()
    await expect(page.getByText('AI account analyst')).toBeVisible()
    await page.getByLabel('Question', { exact: true }).fill('Why did BLIS start?')
    await expect(page.getByRole('button', { name: 'Ask AI', exact: true })).toBeDisabled()
    await page.getByRole('checkbox', { name: /Send this evidence to OpenCode/ }).check()
    await page.getByRole('checkbox', { name: /Include raw console and OneGate logs/ }).check()
    await page.getByRole('button', { name: 'Ask AI', exact: true }).click()
    await expect(page.getByText(/2 password values found/)).toBeVisible()
    expect(captured.payload).toBeNull()
    await page.getByRole('button', { name: 'Replace passwords and send', exact: true }).click()
    await expect(page.getByText(/sensitive values? found in the raw payload/)).toBeVisible()
    await page.getByRole('button', { name: 'Redact sensitive values and send', exact: true }).click()
    await expect(page.getByText('OpenCode is working…')).toBeVisible()
    await expect(page.getByText('The OneGate autostart explicitly requested blis.')).toBeVisible()
    await expect(page.getByText(/2 password values replaced/)).toBeVisible()

    const downloadPromise = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Export answer', exact: true }).click()
    const download = await downloadPromise
    const downloadPath = await download.path()
    expect(downloadPath).toBeTruthy()
    const { readFile } = await import('node:fs/promises')
    const exported = await readFile(downloadPath!, 'utf8')
    expect(exported).toContain('HAR Workbench AI answer')
    expect(exported).toContain('Why did BLIS start?')
    expect(exported).toContain('The OneGate autostart explicitly requested blis.')
    expect(exported).toContain('deepseek-v4.1-flash')

    const sentPayload = captured.payload
    const sentText = JSON.stringify(sentPayload)
    expect(sentText).not.toContain('hunter2')
    expect(sentText).toContain('password=password')
    expect(sentText).not.toContain('token=keep-token')
    expect(sentText).not.toContain('session=SID=keep-session')
    expect(sentPayload?.case?.console?.[0]?.message).toContain('password=password')
    expect(sentPayload?.case?.console?.[0]?.raw).toContain('password=password')
    expect(sentPayload?.case?.report?.security?.secrets?.total).toBeGreaterThan(0)
    expect(sentPayload?.case?.report?.counts?.secretRiskDetections).toBeGreaterThan(0)
    expect(sentPayload?.case?.report?.findings?.length).toBeGreaterThan(0)
    await a11y(page, 'ai assist')
  })

  test('mobile navigation remains within the viewport', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/')
    await page.getByRole('button', { name: /Explore the demo capture/i }).click()
    await expect(page.locator('.capture-title')).toBeVisible()
    const widths = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }))
    expect(widths.scrollWidth).toBeLessThanOrEqual(widths.clientWidth)
    await page.getByRole('button', { name: 'Critical path', exact: true }).click()
    await expect(page.locator('.dep-tree')).toBeVisible()
  })
})

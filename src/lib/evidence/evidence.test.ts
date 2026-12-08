import { describe, expect, it } from 'vitest'
import consoleLog from '../../test/evidence/console.log?raw'
import oneGateLog from '../../test/evidence/onegate.log?raw'
import { makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'
import { correlateEvidence } from './correlate'
import { buildEvidenceInsights } from './insights'
import { parseConsoleLog } from './console'
import { parseOneGateLog } from './onegate'
import { diffEvidence } from './compare'
import { sanitizeEvidenceBundle } from './sanitize'
import type { EvidenceBundle } from './types'

async function fixtureHar() {
  const autostart = makeRawEntry({
    url: 'https://blis.apputv.jordbruksverket.se/mg-local/autostart?resource=blis&uri=/&formfill=true',
    status: 302,
    statusText: 'Found',
    resourceType: 'document',
    responseHeaders: [
      { name: 'Location', value: 'https://blis.apputv.jordbruksverket.se/mg-local/cookie.html' },
    ],
  })
  autostart.startedDateTime = '2026-12-03T16:45:50.324Z'

  const main = makeRawEntry({
    url: 'https://blis.apputv.jordbruksverket.se/assets/main.js',
    status: 200,
    resourceType: 'script',
    mimeType: 'text/html',
    responseText: '<html><body>login</body></html>',
  })
  main.startedDateTime = '2026-12-03T16:45:50.500Z'

  const target = makeRawEntry({
    url: 'https://prod.jordbruksverket.se/',
    status: 200,
    resourceType: 'document',
    responseText: '<html><body>other app</body></html>',
  })
  target.startedDateTime = '2026-12-03T16:45:52.000Z'

  return parseHar(makeRawHar([autostart, main, target]))
}

function evidenceBundle(): EvidenceBundle {
  const consoleLogParsed = parseConsoleLog(consoleLog, 'console.log')
  const oneGateParsed = parseOneGateLog(oneGateLog, 'onegate.log')
  return {
    version: 1,
    files: [consoleLogParsed.file, oneGateParsed.file],
    console: consoleLogParsed.entries,
    onegate: oneGateParsed.entries,
    warnings: [...consoleLogParsed.warnings, ...oneGateParsed.warnings],
  }
}

describe('evidence correlation and explanations', () => {
  it('links console and gateway evidence to the closest HAR request', async () => {
    const document = await fixtureHar()
    const evidence = evidenceBundle()
    const correlation = correlateEvidence(document, evidence)
    expect(correlation.stats.consoleLinked).toBeGreaterThan(0)
    expect(correlation.stats.onegateLinked).toBe(1)
    expect(correlation.onegate[0]?.link.confidence).toBe('exact')
    expect(correlation.console[0]?.link.entryId).toBe(1)
  })

  it('produces explanations for autostart, cookie scope and module MIME failures', async () => {
    const document = await fixtureHar()
    const evidence = evidenceBundle()
    const correlation = correlateEvidence(document, evidence)
    const insights = buildEvidenceInsights(document, evidence, correlation)
    const ids = insights.map((insight) => insight.id).join(' ')
    expect(ids).toContain('onegate.autostart')
    expect(ids).toContain('console.module-mime')
    expect(ids).toContain('onegate.cookie-scope')
  })

  it('compares normalized console and gateway signatures', () => {
    const current = evidenceBundle()
    const baseline: EvidenceBundle = {
      ...current,
      console: [],
      onegate: [],
    }
    const diff = diffEvidence(baseline, current)
    expect(diff.consoleAdded.length).toBeGreaterThan(0)
    expect(diff.onegateAdded.length).toBeGreaterThan(0)
    expect(diff.current.console).toBe(current.console.length)
  })

  it('rejects malformed decrypted evidence instead of rendering it', () => {
    const current = evidenceBundle()
    const safe = sanitizeEvidenceBundle(JSON.parse(JSON.stringify(current)) as unknown)
    expect(safe?.console).toHaveLength(current.console.length)
    expect(safe?.onegate).toHaveLength(current.onegate.length)
    expect(sanitizeEvidenceBundle({ version: 2 })).toBeUndefined()
    expect(sanitizeEvidenceBundle({ version: 1, console: 'not-an-array' })?.console).toEqual([])
  })
})

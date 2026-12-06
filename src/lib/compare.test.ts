import { describe, expect, it } from 'vitest'
import { analyzeHar } from './analysis/analyze'
import { compareCaptures, formatMetricDelta } from './compare'
import { makeRawEntry, makeRawHar, parseHar } from '../test/fixtures'

describe('capture comparison', () => {
  it('matches requests, computes deltas and reports added/removed/status/finding changes', async () => {
    const baselineDocument = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://example.com/api/orders',
          method: 'POST',
          resourceType: 'xhr',
          mimeType: 'application/json',
          duration: 200,
          responseText: '{"ok":true}',
          extra: { _initiator: { type: 'script', url: 'https://example.com/app.js' } },
        }),
        makeRawEntry({
          url: 'https://example.com/legacy.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          duration: 300,
          startedOffset: 50,
        }),
        makeRawEntry({
          url: 'https://example.com/',
          startedOffset: 0,
          responseHeaders: [
            { name: 'Content-Type', value: 'text/html' },
            { name: 'Strict-Transport-Security', value: 'max-age=31536000' },
          ],
        }),
      ]),
    )
    const currentDocument = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://example.com/api/orders',
          method: 'POST',
          resourceType: 'xhr',
          mimeType: 'application/json',
          status: 500,
          duration: 1_200,
          size: 100_000,
          transferSize: 50_000,
          responseText: '{"error":"boom"}',
          extra: { _initiator: { type: 'script', url: 'https://example.com/app.js' } },
        }),
        makeRawEntry({
          url: 'https://example.com/new.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          duration: 100,
          startedOffset: 100,
        }),
        makeRawEntry({
          url: 'https://example.com/',
          startedOffset: 0,
          responseHeaders: [
            { name: 'Content-Type', value: 'text/html' },
            { name: 'X-Content-Type-Options', value: 'nosniff' },
          ],
        }),
      ]),
    )
    const baseline = analyzeHar(baselineDocument, undefined, Date.parse('2026-01-01T00:00:00Z'))
    const current = analyzeHar(currentDocument, undefined, Date.parse('2026-01-01T00:00:00Z'))
    const comparison = compareCaptures(baselineDocument, baseline, currentDocument, current)

    expect(comparison.matchedCount).toBe(2)
    expect(comparison.addedCount).toBe(1)
    expect(comparison.removedCount).toBe(1)
    expect(comparison.statusChanges).toHaveLength(1)
    expect(comparison.statusChanges[0]?.baseline.status).toBe(200)
    expect(comparison.statusChanges[0]?.current.status).toBe(500)
    expect(comparison.topDurationRegressions[0]?.durationDelta).toBe(1_000)
    expect(comparison.topSizeRegressions[0]?.transferDelta).toBeGreaterThan(0)
    expect(comparison.findingsAdded.length).toBeGreaterThan(0)
    expect(comparison.metrics.some((metric) => metric.key === 'requests')).toBe(true)
    const errorMetric = comparison.metrics.find((metric) => metric.key === 'errorRate')
    expect(errorMetric?.better).toBe('worse')
    expect(formatMetricDelta({ ...errorMetric!, unit: 'count', delta: -2 })).toBe('-2')
  })
})

import { describe, expect, it } from 'vitest'
import { buildCriticalPath } from './critical'
import { makeRawEntry, makeRawHar, parseHar } from '../test/fixtures'

describe('critical path analysis', () => {
  it('builds initiator parents, chains, blockers, third-party impact and connection reuse', async () => {
    const document = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://app.example.com/',
          startedOffset: 0,
          duration: 100,
          extra: { _initiator: { type: 'other' }, connection: '1' },
        }),
        makeRawEntry({
          url: 'https://app.example.com/app.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          startedOffset: 10,
          duration: 200,
          extra: { _initiator: { type: 'parser', url: 'https://app.example.com/' }, connection: '1' },
        }),
        makeRawEntry({
          url: 'https://cdn.third.test/styles.css',
          resourceType: 'stylesheet',
          mimeType: 'text/css',
          startedOffset: 20,
          duration: 300,
          extra: {
            _initiator: { type: 'parser', url: 'https://app.example.com/' },
            connection: '2',
          },
        }),
        makeRawEntry({
          url: 'https://api.third.test/data',
          resourceType: 'xhr',
          mimeType: 'application/json',
          startedOffset: 30,
          duration: 50,
          extra: {
            _initiator: { type: 'script', url: 'https://app.example.com/app.js' },
            connection: '3',
          },
        }),
        makeRawEntry({
          url: 'https://app.example.com/other.js',
          resourceType: 'script',
          mimeType: 'application/javascript',
          startedOffset: 40,
          duration: 20,
          extra: { _initiator: { type: 'parser', url: 'https://app.example.com/' }, connection: '1' },
        }),
      ]),
    )
    const critical = buildCriticalPath(document.entries)
    expect(critical.nodeCount).toBe(5)
    expect(critical.roots).toHaveLength(1)
    expect(critical.roots[0]?.entry.url).toBe('https://app.example.com/')
    expect(critical.maxDepth).toBeGreaterThanOrEqual(2)
    const appScript = critical.nodes.find((node) => node.entry.url.endsWith('/app.js'))
    expect(appScript?.parentId).toBe(critical.roots[0]?.entry.id)
    const xhr = critical.nodes.find((node) => node.entry.url.includes('api.third.test'))
    expect(xhr?.depth).toBe(2)
    expect(critical.renderBlocking.some((entry) => entry.resourceType === 'stylesheet')).toBe(true)
    expect(critical.renderBlocking.some((entry) => entry.resourceType === 'script')).toBe(true)
    expect(critical.thirdPartyImpact.some((impact) => impact.domain === 'third.test' && impact.thirdParty)).toBe(true)
    expect(critical.connections.knownConnections).toBe(3)
    expect(critical.connections.reusedConnections).toBe(1)
    expect(critical.connections.requestsOnReusedConnections).toBe(3)
    expect(critical.chains.length).toBeGreaterThan(0)
  })
})

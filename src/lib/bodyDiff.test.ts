import { describe, expect, it } from 'vitest'
import { bodyDiffChanged, diffEntryBodies, diffJsonTexts } from './bodyDiff'
import { makeRawEntry, makeRawHar, parseHar } from '../test/fixtures'

describe('structural body diff', () => {
  it('reports added, removed, changed and type-changed JSON paths', () => {
    const diff = diffJsonTexts(
      '{"id":1,"user":{"name":"old"},"items":[{"price":10}],"removed":true}',
      '{"id":2,"user":{"name":"new","role":"admin"},"items":[{"price":"10"}],"added":null}',
    )
    expect(diff).not.toBeNull()
    expect(diff?.added).toContain('$.user.role')
    expect(diff?.added).toContain('$.added')
    expect(diff?.removed).toContain('$.removed')
    expect(diff?.changed).toContain('$.id')
    expect(diff?.changed).toContain('$.user.name')
    expect(diff?.typeChanges.some((path) => path.startsWith('$.items[0].price'))).toBe(true)
    expect(bodyDiffChanged(diff)).toBe(true)
  })

  it('does not parse non-JSON bodies', () => {
    expect(diffJsonTexts('<html>a</html>', '<html>b</html>')).toBeNull()
  })

  it('diffs request and response bodies from normalized entries', async () => {
    const baseline = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://api.example.com/checkout',
          method: 'POST',
          resourceType: 'xhr',
          mimeType: 'application/json',
          requestPostData: { mimeType: 'application/json', text: '{"qty":1}' },
          responseText: '{"status":"new","total":10}',
        }),
      ]),
    )
    const current = await parseHar(
      makeRawHar([
        makeRawEntry({
          url: 'https://api.example.com/checkout',
          method: 'POST',
          resourceType: 'xhr',
          mimeType: 'application/json',
          requestPostData: { mimeType: 'application/json', text: '{"qty":2}' },
          responseText: '{"status":"ok","total":11,"currency":"SEK"}',
        }),
      ]),
    )
    const diff = diffEntryBodies(baseline.entries[0]!, current.entries[0]!)
    expect(diff?.request?.changed).toEqual(['$.qty'])
    expect(diff?.response?.added).toContain('$.currency')
    expect(diff?.response?.changed).toContain('$.total')
  })
})

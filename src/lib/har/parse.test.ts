import { describe, expect, it } from 'vitest'
import { HarParseError, parseHarFile } from './parse'
import { MAX_FILE_BYTES } from './types'
import { BASE_TIME, makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'

describe('parseHarFile', () => {
  it('normalizes a valid HAR and computes first-party status', async () => {
    const documentEntry = makeRawEntry({
      url: 'https://www.example.com/',
      startedOffset: 0,
      duration: 200,
    })
    const apiEntry = makeRawEntry({
      url: 'https://api.example.com/v1/data?q=test',
      resourceType: 'xhr',
      mimeType: 'application/json',
      responseText: '{"ok":true}',
      startedOffset: 100,
      duration: 50,
    })
    const thirdParty = makeRawEntry({
      url: 'https://cdn.other.test/app.js',
      resourceType: 'script',
      mimeType: 'application/javascript',
      responseText: 'console.log(1)',
      startedOffset: 150,
      duration: 75,
    })
    const document = await parseHar(makeRawHar([documentEntry, apiEntry, thirdParty]))

    expect(document.entries).toHaveLength(3)
    expect(document.primaryOrigin).toBe('https://www.example.com')
    expect(document.primaryDomain).toBe('example.com')
    expect(document.entries[0]?.host).toBe('www.example.com')
    expect(document.entries[1]?.thirdParty).toBe(false)
    expect(document.entries[2]?.thirdParty).toBe(true)
    expect(document.entries[1]?.query).toEqual([
      { name: 'q', value: 'test', sensitive: false },
    ])
    expect(document.entries[0]?.durationMs).toBe(200)
    expect(document.entries[0]?.sizes.transferBytes).toBe(500)
    expect(document.pages[0]?.primaryDomain).toBe('example.com')
  })

  it('accepts a BOM and preserves cache and cookie information', async () => {
    const har = makeRawHar([
      makeRawEntry({
        responseHeaders: [
          { name: 'Cache-Control', value: 'public, max-age=3600' },
          { name: 'Set-Cookie', value: 'session=abc; Path=/; HttpOnly' },
        ],
        responseCookies: [
          {
            name: 'session',
            value: 'abc',
            path: '/',
            httpOnly: true,
            secure: false,
            sameSite: 'Lax',
            expires: '2027-01-01T00:00:00.000Z',
          },
        ],
        extra: { _fromCache: 'disk' },
      }),
    ])
    const text = `\uFEFF${JSON.stringify(har)}`
    const document = await parseHarFile({
      name: 'bom.har',
      size: text.length,
      text: async () => text,
    })
    const entry = document.entries[0]
    expect(entry?.cache.hit).toBe(true)
    expect(entry?.cache.fromCache).toBe('disk')
    expect(entry?.response.cookies[0]?.httpOnly).toBe(true)
    expect(entry?.response.cookies[0]?.secure).toBe(false)
    expect(entry?.response.cookies[0]?.session).toBe(false)
  })

  it('falls back to Set-Cookie and Cookie headers when structured cookies are absent', async () => {
    const har = makeRawHar([
      makeRawEntry({
        requestHeaders: [{ name: 'Cookie', value: 'sid=deadbeef; theme=dark' }],
        responseHeaders: [
          { name: 'Set-Cookie', value: 'session=xyz; Path=/; Secure; SameSite=Strict' },
        ],
      }),
    ])
    const document = await parseHar(har)
    const entry = document.entries[0]
    expect(entry?.request.cookies.map((cookie) => cookie.name)).toEqual(['sid', 'theme'])
    expect(entry?.request.cookies[0]?.attributesKnown).toBe(false)
    expect(entry?.response.cookies[0]?.name).toBe('session')
    expect(entry?.response.cookies[0]?.attributesKnown).toBe(true)
    expect(entry?.response.cookies[0]?.secure).toBe(true)
  })

  it('skips malformed entries but keeps valid ones', async () => {
    const har = makeRawHar([{ startedDateTime: 'not-a-date' }, makeRawEntry()])
    const document = await parseHar(har)
    expect(document.entries).toHaveLength(1)
    expect(document.warnings.some((warning) => warning.code === 'INVALID_ENTRIES')).toBe(true)
  })

  it('reports malformed JSON with a friendly error', async () => {
    const text = '{"log":{"entries":['
    await expect(
      parseHarFile({ name: 'bad.har', size: text.length, text: async () => text }),
    ).rejects.toMatchObject({ code: 'INVALID_JSON' })
  })

  it('rejects non-HAR JSON and empty entry lists', async () => {
    await expect(
      parseHarFile({ name: 'bad.har', size: 2, text: async () => '{}' }),
    ).rejects.toBeInstanceOf(HarParseError)

    await expect(parseHar(makeRawHar([]))).rejects.toMatchObject({ code: 'NO_ENTRIES' })
  })

  it('enforces the browser file-size limit before reading', async () => {
    let read = false
    await expect(
      parseHarFile({
        name: 'huge.har',
        size: MAX_FILE_BYTES + 1,
        text: async () => {
          read = true
          return ''
        },
      }),
    ).rejects.toMatchObject({ code: 'FILE_TOO_LARGE' })
    expect(read).toBe(false)
  })

  it('uses page-specific first-party domains', async () => {
    const pages = [
      {
        startedDateTime: new Date(BASE_TIME).toISOString(),
        id: 'p1',
        title: 'One',
        pageTimings: {},
      },
      {
        startedDateTime: new Date(BASE_TIME + 1000).toISOString(),
        id: 'p2',
        title: 'Two',
        pageTimings: {},
      },
    ]
    const har = makeRawHar(
      [
        makeRawEntry({ url: 'https://one.test/', pageRef: 'p1', startedOffset: 0 }),
        makeRawEntry({ url: 'https://two.test/', pageRef: 'p2', startedOffset: 1000 }),
        makeRawEntry({
          url: 'https://api.one.test/data',
          pageRef: 'p1',
          resourceType: 'xhr',
          mimeType: 'application/json',
          startedOffset: 200,
        }),
        makeRawEntry({
          url: 'https://api.two.test/data',
          pageRef: 'p2',
          resourceType: 'xhr',
          mimeType: 'application/json',
          startedOffset: 1200,
        }),
      ],
      pages,
    )
    const document = await parseHar(har)
    expect(document.entries[2]?.thirdParty).toBe(false)
    expect(document.entries[3]?.thirdParty).toBe(false)
  })
})

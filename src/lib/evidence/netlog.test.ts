import { describe, expect, it } from 'vitest'
import { parseNetlog } from './netlog'

function netlog(events: unknown[]): string {
  return JSON.stringify({
    constants: {
      timeTickOffset: '1700000000000',
      logEventTypes: {
        URL_REQUEST: 2,
        HTTP_TRANSACTION_READ_RESPONSE_HEADERS: 3,
        ERR_FAILED: 4,
      },
      logEventPhase: { PHASE_BEGIN: 1, PHASE_END: 2 },
      logSourceType: { URL_REQUEST: 1, SOCKET: 2 },
    },
    events,
  })
}

describe('parseNetlog', () => {
  it('decodes object events, timestamps, phases and error levels', () => {
    const parsed = parseNetlog(
      netlog([
        {
          time: '100',
          type: 2,
          phase: 1,
          source: { id: 1, type: 1 },
          params: { url: 'https://example.com/', method: 'GET' },
        },
        {
          time: '150',
          type: 3,
          phase: 2,
          source: { id: 1, type: 1 },
          params: { status_code: 200 },
        },
        {
          time: '200',
          type: 4,
          phase: 2,
          source: { id: 2, type: 2 },
          params: { net_error: -100, bytes: 'AAAA' },
        },
      ]),
      'net.json',
    )
    expect(parsed.entries).toHaveLength(3)
    expect(parsed.entries[0]).toMatchObject({
      eventType: 'URL_REQUEST',
      phase: 'PHASE_BEGIN',
      sourceType: 'URL_REQUEST',
      sourceId: '1',
      message: 'GET https://example.com/',
      level: 'info',
    })
    expect(parsed.entries[0]?.timestampMs).toBe(1_700_000_000_100)
    expect(parsed.entries[2]?.level).toBe('error')
    expect(parsed.entries[2]?.raw).toContain('[4 base64 characters]')
    expect(parsed.file.entries).toBe(3)
  })

  it('accepts array-form events', () => {
    const parsed = parseNetlog(
      netlog([['300', 2, 1, { id: 7, type: 1 }, { url: 'https://example.com/app.js' }]]),
      'net.json',
    )
    expect(parsed.entries[0]).toMatchObject({
      eventType: 'URL_REQUEST',
      sourceId: '7',
      message: 'https://example.com/app.js',
    })
    expect(parsed.entries[0]?.timestampMs).toBe(1_700_000_000_300)
  })

  it('rejects JSON that is not a net-export file', () => {
    expect(() => parseNetlog('{"hello":true}', 'x.json')).toThrow(/net-export/)
    expect(() => parseNetlog('not json', 'x.json')).toThrow(/valid JSON/)
  })
})

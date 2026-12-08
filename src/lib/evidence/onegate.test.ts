import { describe, expect, it } from 'vitest'
import oneGateLog from '../../test/evidence/onegate.log?raw'
import { parseOneGateLog } from './onegate'

describe('OneGate evidence parser', () => {
  it('groups noisy lines into one request block and extracts routing fields', () => {
    const parsed = parseOneGateLog(oneGateLog, 'onegate.log')
    expect(parsed.entries).toHaveLength(1)
    const entry = parsed.entries[0]
    expect(entry).toBeDefined()
    if (!entry) return

    expect(entry.method).toBe('GET')
    expect(entry.host).toBe('blis.apputv.jordbruksverket.se')
    expect(entry.uri).toBe('/mg-local/autostart?resource=blis&uri=/&formfill=true')
    expect(entry.requestId).toBe('565169')
    expect(entry.vhostId).toBe('2')
    expect(entry.autostartResource).toBe('blis')
    expect(entry.autostartUri).toBe('/')
    expect(entry.autostartFormFill).toBe(true)
    expect(entry.responseStatus).toBe(302)
    expect(entry.location).toBe('https://blis.apputv.jordbruksverket.se/mg-local/cookie.html')
    expect(entry.setCookies).toHaveLength(2)
    expect(entry.cookies.some((cookie) => cookie.name === 'VHNAME')).toBe(true)
    expect(entry.timestampMs).toBe(Date.parse('2026-12-03T16:45:50.325Z'))
    expect(parsed.file.note).toContain('UTC+01:00')
    expect(entry.messages.join(' ')).toContain('Setting AutoStartInfo')
    expect(entry.messages.join(' ')).not.toContain('Waiting for next request')
    expect(entry.raw).toContain('Writing data to socket')
  })

  it('warns when no request blocks exist', () => {
    const parsed = parseOneGateLog('no request line here\n', 'empty.log')
    expect(parsed.entries).toHaveLength(0)
    expect(parsed.warnings.join(' ')).toMatch(/No OneGate request blocks/)
  })
})

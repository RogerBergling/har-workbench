import { describe, expect, it } from 'vitest'
import consoleLog from '../../test/evidence/console.log?raw'
import { parseConsoleLog } from './console'

describe('console evidence parser', () => {
  it('parses timestamps, levels, source locations and multiline stacks', () => {
    const parsed = parseConsoleLog(consoleLog, 'console.log')
    expect(parsed.entries.length).toBeGreaterThanOrEqual(3)
    expect(parsed.file.kind).toBe('console')
    expect(parsed.file.entries).toBe(parsed.entries.length)

    const first = parsed.entries[0]
    expect(first?.level).toBe('error')
    expect(first?.timestampMs).toBe(Date.parse('2026-12-03T16:45:50.500Z'))
    expect(first?.sourceUrl).toBe('https://blis.apputv.jordbruksverket.se/assets/main.js')
    expect(first?.sourceLine).toBe(1)
    expect(first?.sourceColumn).toBe(1)
    expect(first?.message).toContain('Failed to load module script')

    const warning = parsed.entries[1]
    expect(warning?.level).toBe('warning')
    expect(warning?.message).toContain('Cookie "SID" has been rejected')

    const stackEntry = parsed.entries[2]
    expect(stackEntry?.level).toBe('error')
    expect(stackEntry?.stack.length).toBeGreaterThanOrEqual(2)
    expect(parsed.entries[3]?.message).toContain('plain line without a timestamp')
  })

  it('keeps order-only logs and warns about missing timestamps', () => {
    const parsed = parseConsoleLog('Something failed\n    at run (https://example.com/app.js:4:2)', 'no-time.log')
    expect(parsed.entries).toHaveLength(1)
    expect(parsed.entries[0]?.timestampMs).toBeNull()
    expect(parsed.entries[0]?.stack).toHaveLength(1)
    expect(parsed.warnings.join(' ')).toMatch(/No console timestamps/)
  })

  it('infers an error level when the export has no level column', () => {
    const parsed = parseConsoleLog('Uncaught ReferenceError: x is not defined', 'raw.log')
    expect(parsed.entries[0]?.level).toBe('error')
  })
})

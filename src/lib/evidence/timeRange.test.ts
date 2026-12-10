import { describe, expect, it } from 'vitest'
import { parseTimeBound } from './timeRange'

describe('parseTimeBound', () => {
  it('interprets datetime-local values as UTC by default', () => {
    expect(parseTimeBound('2026-12-10T07:44:15', 'utc')).toBe(
      Date.UTC(2026, 11, 10, 7, 44, 15),
    )
  })

  it('supports browser-local interpretation', () => {
    expect(parseTimeBound('2026-12-10T07:44:15', 'local')).toBe(
      new Date(2026, 11, 10, 7, 44, 15).getTime(),
    )
  })

  it('does not double-apply a zone', () => {
    expect(parseTimeBound('2026-12-10T07:44:15Z', 'utc')).toBe(
      Date.UTC(2026, 11, 10, 7, 44, 15),
    )
  })

  it('returns null for empty or invalid values', () => {
    expect(parseTimeBound('', 'utc')).toBeNull()
    expect(parseTimeBound('not-a-date', 'utc')).toBeNull()
  })
})

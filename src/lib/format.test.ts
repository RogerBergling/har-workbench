import { describe, expect, it } from 'vitest'
import { formatBytes, formatDuration, formatPercent } from './format'

describe('formatting helpers', () => {
  it('formats byte sizes with binary units', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(1024)).toBe('1.0 KiB')
    expect(formatBytes(1024 * 1024 * 3.5)).toBe('3.5 MiB')
  })

  it('formats short, long and multi-day durations', () => {
    expect(formatDuration(null)).toBe('n/a')
    expect(formatDuration(0.5)).toBe('<1 ms')
    expect(formatDuration(250)).toBe('250 ms')
    expect(formatDuration(2_500)).toBe('2.50 s')
    expect(formatDuration(86_400_000 + 3_600_000 * 2)).toBe('1d 2h')
  })

  it('formats percentages safely', () => {
    expect(formatPercent(0.256)).toBe('25.6%')
    expect(formatPercent(Number.NaN)).toBe('0%')
  })
})

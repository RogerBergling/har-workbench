export type TimeZoneMode = 'utc' | 'local'

/**
 * Parses a datetime-local value. UTC mode treats the value as UTC, matching
 * ISO timestamps ending in Z. Local mode uses the browser timezone.
 */
export function parseTimeBound(value: string, mode: TimeZoneMode): number | null {
  if (!value) return null
  const normalized = value.includes('T') ? value : value.replace(' ', 'T')
  const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(normalized)
  const candidate = mode === 'utc' && !hasZone ? `${normalized}Z` : normalized
  const parsed = new Date(candidate).getTime()
  return Number.isFinite(parsed) ? parsed : null
}

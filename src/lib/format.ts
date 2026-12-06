const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const
const NUMBER_FORMAT = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 })
const DATE_FORMAT = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
})
const TIME_FORMAT = new Intl.DateTimeFormat(undefined, {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  fractionalSecondDigits: 3,
})

export function formatBytes(bytes: number, precision = 1): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const exponent = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    BYTE_UNITS.length - 1,
  )
  const value = bytes / 1024 ** exponent
  const digits = exponent === 0 || value >= 100 ? 0 : precision
  return `${value.toFixed(digits)} ${BYTE_UNITS[exponent]}`
}

export function formatNumber(value: number): string {
  if (!Number.isFinite(value)) return '0'
  return NUMBER_FORMAT.format(value)
}

export function formatPercent(value: number, precision = 1): string {
  if (!Number.isFinite(value)) return '0%'
  return `${(value * 100).toFixed(precision)}%`
}

export function formatPhase(value: number | null): string {
  return value === null ? 'n/a' : `${value.toFixed(value >= 100 ? 0 : 1)} ms`
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return 'n/a'
  if (ms < 1) return '<1 ms'
  if (ms < 1000) return `${Math.round(ms)} ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`
  if (ms >= 86_400_000) {
    const days = Math.floor(ms / 86_400_000)
    const hours = Math.floor((ms % 86_400_000) / 3_600_000)
    return `${days}d ${hours}h`
  }
  const minutes = Math.floor(ms / 60_000)
  const seconds = Math.round((ms % 60_000) / 1000)
  return `${minutes}m ${seconds}s`
}

export function formatRate(value: number, unit: string): string {
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${unit}`
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return 'n/a'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return DATE_FORMAT.format(date)
}

export function formatTime(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return 'n/a'
  return TIME_FORMAT.format(new Date(ms))
}

export function formatEpochSeconds(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return 'n/a'
  return formatDate(new Date(seconds * 1000).toISOString())
}

export function formatRelativeExpiry(expiresAtMs: number, nowMs = Date.now()): string {
  const delta = expiresAtMs - nowMs
  const absolute = formatDuration(Math.abs(delta))
  return delta >= 0 ? `in ${absolute}` : `${absolute} ago`
}

export function truncate(value: string, max = 100): string {
  return value.length <= max ? value : `${value.slice(0, max)}...`
}

export function percent(part: number, total: number): number {
  return total > 0 ? part / total : 0
}

export function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return count === 1 ? singular : pluralForm
}

export function statusClass(status: number): '1xx' | '2xx' | '3xx' | '4xx' | '5xx' | 'failed' {
  if (!Number.isFinite(status) || status <= 0) return 'failed'
  if (status < 200) return '1xx'
  if (status < 300) return '2xx'
  if (status < 400) return '3xx'
  if (status < 500) return '4xx'
  return '5xx'
}

export function normalizeProtocol(value: string): string {
  const protocol = value.trim().toLowerCase()
  if (!protocol) return 'unknown'
  if (protocol === 'h2' || protocol === 'http/2' || protocol === 'http/2.0') return 'HTTP/2'
  if (protocol === 'h3' || protocol === 'http/3' || protocol === 'http/3.0') return 'HTTP/3'
  if (protocol === 'http/1.1' || protocol === 'http/1') return 'HTTP/1.1'
  if (protocol === 'http/1.0') return 'HTTP/1.0'
  if (protocol === 'quic') return 'QUIC'
  return value.trim()
}

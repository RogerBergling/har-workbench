import {
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { createPortal } from 'react-dom'
import { Icon, type IconName } from './Icons'
import { CHART_COLORS } from './chartColors'
import { formatBytes, formatNumber, formatPercent, formatTime, statusClass } from '../lib/format'
import type { CountItem, FindingSeverity, HistogramBucket, TimeBucket } from '../lib/analysis/types'

export function Card({
  children,
  className = '',
  as = 'section',
}: {
  children: ReactNode
  className?: string
  as?: 'section' | 'div' | 'article'
}): React.ReactElement {
  const Tag = as
  return <Tag className={`card ${className}`.trim()}>{children}</Tag>
}

export function SectionHeading({
  title,
  subtitle,
  icon,
  actions,
}: {
  title: string
  subtitle?: string
  icon?: IconName
  actions?: ReactNode
}): React.ReactElement {
  return (
    <div className="section-heading">
      <div className="section-heading-text">
        <h2>
          {icon ? <Icon name={icon} size={18} /> : null}
          {title}
        </h2>
        {subtitle ? <p>{subtitle}</p> : null}
      </div>
      {actions ? <div className="section-heading-actions">{actions}</div> : null}
    </div>
  )
}

export function Metric({
  label,
  value,
  sub,
  icon,
  tone = 'default',
}: {
  label: string
  value: string
  sub?: string
  icon?: IconName
  tone?: 'default' | 'good' | 'warn' | 'bad'
}): React.ReactElement {
  return (
    <div className={`metric metric-${tone}`}>
      <div className="metric-top">
        <span>{label}</span>
        {icon ? <Icon name={icon} size={16} /> : null}
      </div>
      <strong>{value}</strong>
      {sub ? <small>{sub}</small> : null}
    </div>
  )
}

export function Badge({
  children,
  tone = 'neutral',
  className = '',
}: {
  children: ReactNode
  tone?: 'neutral' | 'good' | 'warn' | 'bad' | 'info' | 'accent'
  className?: string
}): React.ReactElement {
  return <span className={`badge badge-${tone} ${className}`.trim()}>{children}</span>
}

export function StatusBadge({ status }: { status: number }): React.ReactElement {
  const cls = statusClass(status)
  return (
    <span className={`status-badge status-${cls}`} title={status === 0 ? 'No HTTP response' : `HTTP ${status}`}>
      {status === 0 ? 'ERR' : status}
    </span>
  )
}

export function MethodBadge({ method }: { method: string }): React.ReactElement {
  const normalized = method.toUpperCase()
  const tone =
    normalized === 'GET'
      ? 'get'
      : normalized === 'POST'
        ? 'post'
        : normalized === 'PUT' || normalized === 'PATCH'
          ? 'put'
          : normalized === 'DELETE'
            ? 'delete'
            : 'other'
  return <span className={`method-badge method-${tone}`}>{normalized}</span>
}

export function SeverityBadge({ severity }: { severity: FindingSeverity }): React.ReactElement {
  return <span className={`severity severity-${severity}`}>{severity}</span>
}

export function CategoryBadge({ category }: { category: string }): React.ReactElement {
  return <span className={`category-badge category-${category}`}>{category}</span>
}

export function ScoreRing({
  score,
  size = 148,
  label = 'health',
}: {
  score: number
  size?: number
  label?: string
}): React.ReactElement {
  const stroke = 10
  const radius = (size - stroke) / 2
  const circumference = 2 * Math.PI * radius
  const normalized = Math.max(0, Math.min(100, score))
  const offset = circumference - (normalized / 100) * circumference
  const tone = normalized >= 85 ? 'good' : normalized >= 65 ? 'warn' : 'bad'
  return (
    <div
      className={`score-ring score-ring-${tone}`}
      style={{ width: size, height: size }}
      role="img"
      aria-label={`${label} score ${normalized} out of 100`}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--ring-track)"
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      <div className="score-ring-center">
        <strong>{normalized}</strong>
        <span>{label}</span>
      </div>
    </div>
  )
}

export interface DonutItem {
  label: string
  value: number
  color?: string
}

export function DonutChart({
  items,
  centerValue,
  centerLabel = 'requests',
  size = 176,
}: {
  items: DonutItem[]
  centerValue?: string
  centerLabel?: string
  size?: number
}): React.ReactElement {
  const visible = items.filter((item) => item.value > 0)
  const total = visible.reduce((sum, item) => sum + item.value, 0)
  const stroke = Math.max(13, size * 0.1)
  const radius = (size - stroke) / 2
  const circumference = 2 * Math.PI * radius
  const segments = visible.map((item, index) => {
    const previous = visible.slice(0, index).reduce((sum, entry) => sum + entry.value, 0)
    return {
      item,
      offset: total > 0 ? (previous / total) * circumference : 0,
      dash: total > 0 ? (item.value / total) * circumference : 0,
    }
  })
  return (
    <div className="donut-wrap" style={{ width: size, height: size }}>
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="donut"
        role="img"
        aria-label={visible.map((item) => `${item.label}: ${item.value}`).join(', ') || 'No data'}
      >
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--ring-track)"
          strokeWidth={stroke}
        />
        {segments.map(({ item, offset, dash }, index) => (
          <circle
            key={item.label}
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={item.color ?? CHART_COLORS[index % CHART_COLORS.length]}
            strokeWidth={stroke}
            strokeDasharray={`${Math.max(0, dash - 1.5)} ${circumference - Math.max(0, dash - 1.5)}`}
            strokeDashoffset={-offset}
            transform={`rotate(-90 ${size / 2} ${size / 2})`}
            strokeLinecap="butt"
          >
            <title>{`${item.label}: ${formatNumber(item.value)}`}</title>
          </circle>
        ))}
      </svg>
      <div className="donut-center">
        <strong>{centerValue ?? formatNumber(total)}</strong>
        <span>{centerLabel}</span>
      </div>
    </div>
  )
}

export function ChartLegend({ items }: { items: DonutItem[] }): React.ReactElement {
  const total = items.reduce((sum, item) => sum + item.value, 0)
  return (
    <ul className="chart-legend">
      {items.map((item, index) => (
        <li key={item.label}>
          <span
            className="legend-dot"
            style={{ background: item.color ?? CHART_COLORS[index % CHART_COLORS.length] }}
          />
          <span className="legend-label">{item.label}</span>
          <span className="legend-value">
            {formatNumber(item.value)}
            {total > 0 ? <small>{formatPercent(item.value / total)}</small> : null}
          </span>
        </li>
      ))}
    </ul>
  )
}

export function BarList({
  items,
  valueKey = 'count',
  valueFormatter = formatNumber,
  maxItems,
}: {
  items: CountItem[]
  valueKey?: 'count' | 'bytes'
  valueFormatter?: (value: number) => string
  maxItems?: number
}): React.ReactElement {
  const visible = (maxItems ? items.slice(0, maxItems) : items).filter(
    (item) => item[valueKey] > 0,
  )
  const max = visible.reduce((highest, item) => Math.max(highest, item[valueKey]), 1)
  if (visible.length === 0) return <p className="muted">No data.</p>
  return (
    <div className="bar-list">
      {visible.map((item, index) => (
        <div className="bar-row" key={item.label}>
          <span className="bar-label" title={item.label}>
            {item.label}
          </span>
          <span className="bar-track">
            <span
              className="bar-fill"
              style={{
                width: `${Math.max(1, (item[valueKey] / max) * 100)}%`,
                background: CHART_COLORS[index % CHART_COLORS.length],
              }}
            />
          </span>
          <span className="bar-value">{valueFormatter(item[valueKey])}</span>
        </div>
      ))}
    </div>
  )
}

export function HistogramChart({
  items,
  label = 'requests',
}: {
  items: HistogramBucket[]
  label?: string
}): React.ReactElement {
  const max = items.reduce((highest, item) => Math.max(highest, item.count), 1)
  return (
    <div className="histogram" role="img" aria-label={items.map((item) => `${item.label}: ${item.count} ${label}`).join(', ')}>
      <div className="histogram-bars">
        {items.map((item) => (
          <div className="histogram-column" key={item.label} title={`${item.label}: ${formatNumber(item.count)} ${label}`}>
            <span className="histogram-count">{item.count > 0 ? formatNumber(item.count) : ''}</span>
            <span
              className="histogram-bar"
              style={{ height: `${Math.max(item.count > 0 ? 3 : 0, (item.count / max) * 100)}%` }}
            />
          </div>
        ))}
      </div>
      <div className="histogram-labels">
        {items.map((item) => (
          <span key={item.label}>{item.label}</span>
        ))}
      </div>
    </div>
  )
}

export function TimelineChart({ buckets }: { buckets: TimeBucket[] }): React.ReactElement {
  const width = 820
  const height = 170
  const left = 8
  const right = 8
  const top = 12
  const bottom = 18
  const plotWidth = width - left - right
  const plotHeight = height - top - bottom
  const maxRequests = buckets.reduce((highest, bucket) => Math.max(highest, bucket.requests), 1)
  if (buckets.length === 0) return <p className="muted">No timeline data.</p>
  const step = buckets.length > 1 ? plotWidth / (buckets.length - 1) : plotWidth
  const points = buckets.map((bucket, index) => {
    const x = left + index * step
    const y = top + plotHeight - (bucket.requests / maxRequests) * plotHeight
    return { x, y, bucket }
  })
  const first = points[0]
  const last = points[points.length - 1]
  const area = first && last
    ? `M ${first.x} ${top + plotHeight} ${points.map((point) => `L ${point.x} ${point.y}`).join(' ')} L ${last.x} ${top + plotHeight} Z`
    : ''
  const line = points.map((point, index) => `${index === 0 ? 'M' : 'L'} ${point.x} ${point.y}`).join(' ')
  const startLabel = buckets[0]?.startMs ?? 0
  const endLabel = buckets[buckets.length - 1]?.startMs ?? 0
  return (
    <div className="timeline-chart">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`Request timeline with ${buckets.reduce((sum, bucket) => sum + bucket.requests, 0)} requests`}
      >
        <defs>
          <linearGradient id="timeline-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#5eead4" stopOpacity=".36" />
            <stop offset="1" stopColor="#5eead4" stopOpacity="0" />
          </linearGradient>
        </defs>
        {[0, 0.25, 0.5, 0.75, 1].map((fraction) => (
          <line
            key={fraction}
            x1={left}
            x2={width - right}
            y1={top + plotHeight * fraction}
            y2={top + plotHeight * fraction}
            className="timeline-grid"
          />
        ))}
        <path d={area} fill="url(#timeline-fill)" />
        <path d={line} fill="none" stroke="#5eead4" strokeWidth="2.2" strokeLinejoin="round" />
        {points.map((point) =>
          point.bucket.errors > 0 ? (
            <rect
              key={point.bucket.startMs}
              x={point.x - 2}
              y={top + plotHeight - (point.bucket.errors / maxRequests) * plotHeight}
              width="4"
              height={`${Math.max(3, (point.bucket.errors / maxRequests) * plotHeight)}`}
              fill="#f87171"
              rx="1"
            />
          ) : null,
        )}
      </svg>
      <div className="timeline-labels">
        <span>{formatTime(startLabel)}</span>
        <span>peak {formatNumber(maxRequests)} / bucket</span>
        <span>{formatTime(endLabel)}</span>
      </div>
    </div>
  )
}

export function CopyButton({
  text,
  label = 'Copy',
  className = '',
  compact = false,
}: {
  text: string
  label?: string
  className?: string
  compact?: boolean
}): React.ReactElement {
  const [state, setState] = useState<'idle' | 'copied' | 'error'>('idle')
  const timer = useRef<number | null>(null)

  useEffect(() => {
    return () => {
      if (timer.current !== null) window.clearTimeout(timer.current)
    }
  }, [])

  const copy = async (): Promise<void> => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text)
      } else {
        const textarea = document.createElement('textarea')
        textarea.value = text
        textarea.style.position = 'fixed'
        textarea.style.opacity = '0'
        document.body.append(textarea)
        textarea.select()
        const ok = document.execCommand('copy')
        textarea.remove()
        if (!ok) throw new Error('copy failed')
      }
      setState('copied')
    } catch {
      setState('error')
    }
    if (timer.current !== null) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setState('idle'), 1_600)
  }

  return (
    <button
      type="button"
      className={`copy-button ${compact ? 'copy-button-compact' : ''} ${className}`.trim()}
      onClick={() => void copy()}
      title={`${label} to clipboard`}
      aria-label={compact ? `${label} to clipboard` : undefined}
      aria-live="polite"
    >
      <Icon name={state === 'copied' ? 'check' : state === 'error' ? 'alert' : 'copy'} size={14} />
      {compact ? null : <span>{state === 'copied' ? 'Copied' : state === 'error' ? 'Copy failed' : label}</span>}
    </button>
  )
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  wide = false,
}: {
  open: boolean
  onClose: () => void
  title: string
  subtitle?: string
  children: ReactNode
  wide?: boolean
}): React.ReactElement | null {
  const titleId = useId()
  const closeRef = useRef<HTMLButtonElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    closeRef.current?.focus()
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault()
        onClose()
        return
      }
      if (event.key !== 'Tab' || !panelRef.current) return
      const focusables = panelRef.current.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])',
      )
      if (focusables.length === 0) return
      const first = focusables[0]
      const last = focusables[focusables.length - 1]
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault()
        last?.focus()
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first?.focus()
      }
    }
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.body.style.overflow = previousOverflow
      document.removeEventListener('keydown', onKeyDown)
      previousFocus?.focus()
    }
  }, [open, onClose])

  if (!open) return null

  return createPortal(
    <div
      className="modal-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div
        ref={panelRef}
        className={`modal-panel ${wide ? 'modal-wide' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <div className="modal-header">
          <div>
            <h2 id={titleId}>{title}</h2>
            {subtitle ? <p>{subtitle}</p> : null}
          </div>
          <button ref={closeRef} type="button" className="icon-button" onClick={onClose} aria-label="Close dialog">
            <Icon name="x" size={18} />
          </button>
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>,
    document.body,
  )
}

export function EmptyPanel({
  title,
  description,
  icon = 'info',
  children,
}: {
  title: string
  description: string
  icon?: IconName
  children?: ReactNode
}): React.ReactElement {
  return (
    <div className="empty-panel">
      <div className="empty-icon">
        <Icon name={icon} size={22} />
      </div>
      <h3>{title}</h3>
      <p>{description}</p>
      {children}
    </div>
  )
}

export function ProgressBar({ percent, label }: { percent: number; label?: string }): React.ReactElement {
  const clamped = Math.max(0, Math.min(100, percent))
  return (
    <div className="progress">
      <div className="progress-track">
        <div className="progress-fill" style={{ width: `${clamped}%` }} />
      </div>
      {label ? <span>{label}</span> : null}
    </div>
  )
}

export function ScoreBreakdown({
  scores,
}: {
  scores: { performance: number; security: number; reliability: number; caching: number; privacy: number }
}): React.ReactElement {
  const entries: Array<[string, number, IconName]> = [
    ['Performance', scores.performance, 'activity'],
    ['Security', scores.security, 'shield'],
    ['Reliability', scores.reliability, 'zap'],
    ['Caching', scores.caching, 'database'],
    ['Privacy', scores.privacy, 'eyeOff'],
  ]
  return (
    <div className="score-breakdown">
      {entries.map(([label, value, icon]) => (
        <div className="score-breakdown-row" key={label}>
          <span className="score-breakdown-icon">
            <Icon name={icon} size={15} />
          </span>
          <span>{label}</span>
          <span className="score-mini-track">
            <span
              className={`score-mini-fill ${value >= 85 ? 'good' : value >= 65 ? 'warn' : 'bad'}`}
              style={{ width: `${value}%` }}
            />
          </span>
          <strong>{value}</strong>
        </div>
      ))}
    </div>
  )
}

export function SizeMeter({
  transfer,
  content,
}: {
  transfer: number
  content: number
}): React.ReactElement {
  const ratio = content > 0 ? Math.min(1, transfer / content) : 0
  return (
    <div className="size-meter">
      <div className="size-meter-labels">
        <span>{formatBytes(transfer)} transferred</span>
        <span>{formatBytes(content)} decoded</span>
      </div>
      <div className="size-meter-track">
        <span className="size-meter-fill" style={{ width: `${Math.max(2, ratio * 100)}%` }} />
      </div>
    </div>
  )
}

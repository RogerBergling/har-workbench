import { useId, type ReactNode, type SVGProps } from 'react'

export type IconName =
  | 'activity'
  | 'upload'
  | 'shield'
  | 'search'
  | 'list'
  | 'waterfall'
  | 'diagnostics'
  | 'lock'
  | 'chart'
  | 'sun'
  | 'moon'
  | 'x'
  | 'chevronDown'
  | 'download'
  | 'copy'
  | 'check'
  | 'alert'
  | 'info'
  | 'clock'
  | 'globe'
  | 'cookie'
  | 'code'
  | 'file'
  | 'filter'
  | 'sparkles'
  | 'eye'
  | 'eyeOff'
  | 'refresh'
  | 'arrowRight'
  | 'book'
  | 'database'
  | 'zap'
  | 'terminal'
  | 'layers'
  | 'sliders'

const PATHS: Record<IconName, ReactNode> = {
  activity: <path d="M3 12h4l2.5-7 5 14L17 12h4" />,
  upload: (
    <>
      <path d="M12 16V4" />
      <path d="m7 9 5-5 5 5" />
      <path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3 5 6v5c0 4.4 2.9 8.4 7 10 4.1-1.6 7-5.6 7-10V6l-7-3Z" />
      <path d="m9 12 2 2 4-4" />
    </>
  ),
  search: (
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.5-3.5" />
    </>
  ),
  list: (
    <>
      <path d="M8 6h13M8 12h13M8 18h13" />
      <path d="M3 6h.01M3 12h.01M3 18h.01" />
    </>
  ),
  waterfall: (
    <>
      <path d="M3 5h7M3 12h11M3 19h5" />
      <path d="M14 5h7M18 12h3M12 19h9" opacity=".45" />
    </>
  ),
  diagnostics: (
    <>
      <path d="M4 12h3l2-5 4 10 2-5h5" />
      <path d="M4 4v3M4 17v3M20 4v3M20 17v3" opacity=".45" />
    </>
  ),
  lock: (
    <>
      <rect x="5" y="10" width="14" height="11" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3M12 15v2" />
    </>
  ),
  chart: (
    <>
      <path d="M4 19V5" />
      <path d="M4 19h16" />
      <path d="m7 15 4-5 3 3 5-7" />
    </>
  ),
  sun: (
    <>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5 19 19M19 5l-1.5 1.5M6.5 17.5 5 19" />
    </>
  ),
  moon: <path d="M20 15.5A8.5 8.5 0 0 1 8.5 4 8.5 8.5 0 1 0 20 15.5Z" />,
  x: <path d="m6 6 12 12M18 6 6 18" />,
  chevronDown: <path d="m6 9 6 6 6-6" />,
  download: (
    <>
      <path d="M12 4v12" />
      <path d="m7 11 5 5 5-5" />
      <path d="M4 20h16" />
    </>
  ),
  copy: (
    <>
      <rect x="8" y="8" width="12" height="12" rx="2" />
      <path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" />
    </>
  ),
  check: <path d="m5 12 4.5 4.5L19 6.5" />,
  alert: (
    <>
      <path d="M12 3 2.8 20h18.4L12 3Z" />
      <path d="M12 9v5M12 17h.01" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5M12 8h.01" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </>
  ),
  globe: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18" />
    </>
  ),
  cookie: (
    <>
      <path d="M20 12a8 8 0 1 1-9-8 4 4 0 0 0 5 5 4 4 0 0 0 4 3Z" />
      <path d="M9 10h.01M8 15h.01M14 15h.01" />
    </>
  ),
  code: <path d="m8 6-6 6 6 6M16 6l6 6-6 6M13 4l-2 16" />,
  file: (
    <>
      <path d="M6 2h8l4 4v16H6V2Z" />
      <path d="M14 2v5h5M9 12h6M9 16h6" />
    </>
  ),
  filter: <path d="M3 5h18l-7 8v6l-4 2v-8L3 5Z" />,
  sparkles: (
    <>
      <path d="m12 3 1.2 3.8L17 8l-3.8 1.2L12 13l-1.2-3.8L7 8l3.8-1.2L12 3Z" />
      <path d="m19 14 .7 2.3L22 17l-2.3.7L19 20l-.7-2.3L16 17l2.3-.7L19 14ZM5 3l.6 1.9L7.5 5l-1.9.6L5 7.5l-.6-1.9L2.5 5l1.9-.6L5 3Z" />
    </>
  ),
  eye: (
    <>
      <path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z" />
      <circle cx="12" cy="12" r="2.5" />
    </>
  ),
  eyeOff: (
    <>
      <path d="m3 3 18 18M10.6 6.2A11 11 0 0 1 12 6c6.5 0 10 6 10 6a16 16 0 0 1-3.2 3.7M6.1 6.1C3.4 8 2 12 2 12s3.5 6 10 6a10 10 0 0 0 4.1-.8" />
      <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
    </>
  ),
  refresh: <path d="M20 7v5h-5M4 17v-5h5M6.5 9a7 7 0 0 1 11.2-2L20 12M4 12l2.3 5a7 7 0 0 0 11.2-2" />,
  arrowRight: <path d="M4 12h16m-6-6 6 6-6 6" />,
  book: (
    <>
      <path d="M4 4h7a3 3 0 0 1 3 3v14a3 3 0 0 0-3-3H4V4Z" />
      <path d="M20 4h-3a3 3 0 0 0-3 3v14a3 3 0 0 1 3-3h3V4Z" />
    </>
  ),
  database: (
    <>
      <ellipse cx="12" cy="5" rx="8" ry="3" />
      <path d="M4 5v7c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12v7c0 1.7 3.6 3 8 3s8-1.3 8-3v-7" />
    </>
  ),
  zap: <path d="M13 2 4 14h6l-1 8 9-12h-6l1-8Z" />,
  terminal: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <path d="m7 9 3 3-3 3M13 15h4" />
    </>
  ),
  layers: (
    <>
      <path d="m12 3 9 5-9 5-9-5 9-5Z" />
      <path d="m3 12 9 5 9-5M3 16l9 5 9-5" />
    </>
  ),
  sliders: (
    <>
      <path d="M4 6h6M14 6h6M4 12h10M18 12h2M4 18h3M11 18h9" />
      <circle cx="12" cy="6" r="2" />
      <circle cx="16" cy="12" r="2" />
      <circle cx="9" cy="18" r="2" />
    </>
  ),
}

export function Icon({
  name,
  size = 18,
  className,
  ...props
}: {
  name: IconName
  size?: number
  className?: string
} & Omit<SVGProps<SVGSVGElement>, 'name' | 'width' | 'height'>): React.ReactElement {
  return (
    <svg
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      className={className}
      {...props}
    >
      {PATHS[name]}
    </svg>
  )
}

export function BrandMark({ size = 40 }: { size?: number }): React.ReactElement {
  const id = useId().replace(/:/g, '')
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      role="img"
      aria-label="HAR Workbench"
      className="brand-mark"
    >
      <defs>
        <linearGradient id={`bg-${id}`} x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
          <stop stopColor="#0f2a2e" />
          <stop offset="1" stopColor="#071017" />
        </linearGradient>
        <linearGradient id={`edge-${id}`} x1="8" y1="4" x2="56" y2="60" gradientUnits="userSpaceOnUse">
          <stop stopColor="#5eead4" />
          <stop offset=".55" stopColor="#38bdf8" />
          <stop offset="1" stopColor="#818cf8" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="15" fill={`url(#bg-${id})`} />
      <path
        d="M32 7 48 13v14c0 12.2-6.7 21.6-16 26-9.3-4.4-16-13.8-16-26V13l16-6Z"
        fill="rgba(94,234,212,.06)"
        stroke={`url(#edge-${id})`}
        strokeWidth="2.2"
      />
      <path d="M22 34h4.5l2.6-7 4.2 13 3-9 2.2 3H43" fill="none" stroke="#5eead4" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M22 43h20" stroke="rgba(148,163,184,.45)" strokeWidth="2" strokeLinecap="round" />
      <circle cx="43" cy="34" r="2.2" fill="#5eead4" />
    </svg>
  )
}

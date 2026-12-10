import { useRef, useState, type DragEvent } from 'react'
import type { HarWorkspaceState } from '../hooks/useHarWorkspace'
import { MAX_FILE_BYTES } from '../lib/har/types'
import { formatBytes } from '../lib/format'
import { BrandMark, Icon, type IconName } from './Icons'
import { Badge, Card, ProgressBar } from './ui'

const FEATURES: Array<{ icon: IconName; title: string; text: string }> = [
  {
    icon: 'diagnostics',
    title: 'Explain what broke',
    text: 'A rule engine connects 5xx, auth, CORS, caching, TTFB, DNS and payload symptoms to concrete next steps.',
  },
  {
    icon: 'shield',
    title: 'Treat the HAR as a secret',
    text: 'Local secret/PII scanning, masked evidence and a configurable redaction export before anything leaves your machine.',
  },
  {
    icon: 'chart',
    title: 'Numbers, not vibes',
    text: 'Percentiles, phase timing, cache and compression analysis, status/type/domain distributions, page weight and timelines.',
  },
  {
    icon: 'waterfall',
    title: 'See the whole load',
    text: 'A phase-aware waterfall plus per-request headers, bodies, cookies, security posture and raw timing data.',
  },
  {
    icon: 'lock',
    title: 'No upload path',
    text: 'Parsing runs in a Web Worker inside this tab. There is no backend, analytics, telemetry or runtime network access.',
  },
  {
    icon: 'sliders',
    title: 'Built for investigation',
    text: 'HAR diff, critical-path map, CORS/CSP/cookie/cache simulators, protocol inspectors, cURL copy and exportable reports.',
  },
]

export function LoadScreen({
  state,
  onFile,
  onDemo,
  onLogsOnly,
  onReset,
}: {
  state: HarWorkspaceState
  onFile: (file: File) => void
  onDemo: () => void
  onLogsOnly: () => void
  onReset: () => void
}): React.ReactElement {
  const inputRef = useRef<HTMLInputElement>(null)
  const [dragging, setDragging] = useState(false)

  const choose = (): void => inputRef.current?.click()

  const onDrop = (event: DragEvent<HTMLDivElement>): void => {
    event.preventDefault()
    setDragging(false)
    const file = event.dataTransfer.files[0]
    if (file) onFile(file)
  }

  const loading = state.status === 'loading'
  const error = state.status === 'error'

  return (
    <main className="landing">
      <section className="hero">
        <div className="hero-copy">
          <div className="eyebrow">
            <BrandMark size={38} />
            <span>Local-first HTTP forensics</span>
            <Badge tone="accent">offline by design</Badge>
          </div>
          <h1>
            Read the story
            <br />
            inside the HAR.
          </h1>
          <p className="hero-lede">
            Drop a HAR file into a workbench built for troubleshooting: diagnostics,
            security review, statistics, waterfall timing and safe redaction — all
            inside this browser tab.
          </p>
          <div className="hero-actions">
            <button type="button" className="button button-primary button-lg" onClick={choose}>
              <Icon name="upload" size={18} />
              Open a HAR file
            </button>
            <button type="button" className="button button-ghost button-lg" onClick={onDemo}>
              <Icon name="sparkles" size={17} />
              Explore the demo capture
            </button>
          </div>
          <button type="button" className="text-button landing-logs-link" onClick={onLogsOnly}>
            No HAR? Analyze console, OneGate or Chrome net-export logs →
          </button>
          <div className="privacy-chips">
            <span>
              <Icon name="lock" size={14} /> 100% in-browser
            </span>
            <span>
              <Icon name="upload" size={14} /> No upload
            </span>
            <span>
              <Icon name="eyeOff" size={14} /> No telemetry
            </span>
            <span>
              <Icon name="database" size={14} /> Streaming up to {formatBytes(MAX_FILE_BYTES, 0)}
            </span>
          </div>
        </div>

        <div className="hero-panel">
          {loading ? (
            <div className="load-progress">
              <div className="load-progress-head">
                <span className="load-file-icon">
                  <Icon name="file" size={22} />
                </span>
                <div>
                  <strong>{state.fileName}</strong>
                  <small>{formatBytes(state.fileSize)} · parsed locally</small>
                </div>
              </div>
              <ProgressBar
                percent={state.progress.percent}
                label={`${state.progress.percent}% · ${state.progress.message}`}
              />
              <div className="load-stage">
                <span className="pulse-dot" />
                {state.progress.stage === 'reading'
                  ? 'Reading from disk into this tab'
                  : state.progress.stage === 'parsing'
                    ? 'Parsing JSON (this can take a moment on large captures)'
                    : state.progress.stage === 'normalizing'
                      ? 'Normalizing entries, timings, cookies and bodies'
                      : state.progress.stage === 'analyzing'
                        ? 'Running statistics, diagnostics and security scans in the worker'
                        : 'Building the analysis workspace'}
              </div>
              <button type="button" className="button button-quiet" onClick={onReset}>
                Cancel
              </button>
            </div>
          ) : error ? (
            <div className="load-error" role="alert">
              <div className="load-error-icon">
                <Icon name="alert" size={24} />
              </div>
              <h2>Could not open this capture</h2>
              <p className="load-error-file">{state.fileName}</p>
              <p>{state.message}</p>
              <div className="load-error-tips">
                <strong>Things worth checking</strong>
                <ul>
                  <li>Export the HAR again from DevTools → Network → Export HAR.</li>
                  <li>Make sure the capture finished downloading; truncated JSON cannot parse.</li>
                  <li>HAR 1.2 JSON and ZIP archives containing a .har/.json file are supported.</li>
                </ul>
              </div>
              <div className="load-error-actions">
                <button type="button" className="button button-primary" onClick={choose}>
                  Try another file
                </button>
                <button type="button" className="button button-ghost" onClick={onDemo}>
                  Load demo instead
                </button>
              </div>
              <code className="error-code">{state.code}</code>
            </div>
          ) : (
            <div
              className={`dropzone ${dragging ? 'dropzone-active' : ''}`}
              onDragEnter={(event) => {
                event.preventDefault()
                setDragging(true)
              }}
              onDragOver={(event) => event.preventDefault()}
              onDragLeave={(event) => {
                if (event.currentTarget === event.target) setDragging(false)
              }}
              onDrop={onDrop}
            >
              <div className="dropzone-art">
                <Icon name="upload" size={28} />
              </div>
              <h2>Drop your HAR here</h2>
              <p>or choose a .har, .json or .zip file. The file is read locally and never leaves this tab.</p>
              <button type="button" className="button button-secondary" onClick={choose}>
                Choose file
              </button>
              <button type="button" className="text-button" onClick={onDemo}>
                No capture handy? Run the synthetic demo →
              </button>
              <small className="dropzone-note">
                HAR 1.2 / ZIP · streaming cap {formatBytes(MAX_FILE_BYTES, 0)} · Web Worker parser
              </small>
            </div>
          )}
          <input
            ref={inputRef}
            type="file"
            className="visually-hidden"
            aria-label="Open HAR, JSON or ZIP capture"
            accept=".har,.json,.zip,.har.zip,application/json,application/zip"
            onChange={(event) => {
              const file = event.target.files?.[0]
              if (file) onFile(file)
              event.target.value = ''
            }}
          />
        </div>
      </section>

      <section className="feature-grid" aria-label="Capabilities">
        {FEATURES.map((feature) => (
          <Card className="feature-card" key={feature.title}>
            <span className="feature-icon">
              <Icon name={feature.icon} size={20} />
            </span>
            <h3>{feature.title}</h3>
            <p>{feature.text}</p>
          </Card>
        ))}
      </section>

      <section className="landing-lower">
        <Card className="privacy-card">
          <div className="privacy-card-icon">
            <Icon name="shield" size={26} />
          </div>
          <div>
            <h2>A HAR is a credential dump. We treat it that way.</h2>
            <p>
              Captures routinely contain bearer tokens, cookies, customer records and
              internal hostnames. HAR Workbench performs all parsing, scanning and
              reporting locally. There is no server to leak to, and exports are designed
              to be redacted before sharing.
            </p>
            <div className="privacy-points">
              <span><Icon name="check" size={14} /> Strict CSP in the container</span>
              <span><Icon name="check" size={14} /> No third-party scripts</span>
              <span><Icon name="check" size={14} /> No fetch calls in app code</span>
            </div>
          </div>
        </Card>

        <Card className="howto-card">
          <h3><Icon name="book" size={17} /> Capture better data</h3>
          <ol>
            <li>Open DevTools → Network, enable <strong>Preserve log</strong> and reproduce the problem.</li>
            <li>Use “Export HAR” and, when available, include response bodies for body-level analysis.</li>
            <li>Record the exact local clock time and the failing URL next to the file.</li>
            <li>Redact before attaching the capture to a ticket, chat or support upload.</li>
          </ol>
          <p className="muted">Chrome, Edge and Firefox all export HAR 1.2. Some extensions omit response bodies by default.</p>
        </Card>
      </section>

      <footer className="landing-footer">
        <span>HAR Workbench · local-first troubleshooting</span>
        <span>No capture data is transmitted. Inspect the network tab and the container CSP.</span>
      </footer>
    </main>
  )
}

import { useCallback, useEffect, useRef, useState } from 'react'
import { useHarWorkspace } from './hooks/useHarWorkspace'
import { useTheme } from './hooks/useTheme'
import { useAccessibleScrollRegions } from './hooks/useAccessibleScrollRegions'

import { CompareView } from './components/CompareView'
import { CriticalPathView } from './components/CriticalPathView'
import { SimulatorsView } from './components/SimulatorsView'
import { ProtocolsView } from './components/ProtocolsView'
import { WorkspaceView } from './components/WorkspaceView'
import { useWorkspace } from './hooks/useWorkspace'
import { useSnapshots } from './hooks/useSnapshots'
import {
  EMPTY_SCHEMA_LIBRARY,
  addSchema,
  loadSchemaFromText,
  type SchemaKind,
  type SchemaLibrary,
} from './lib/schema'
import { DEMO_FILE_NAME, DEMO_HAR_JSON } from './demo/demoHar'
import { formatBytes, formatNumber } from './lib/format'
import type { TabId } from './uiTypes'
import { TAB_LABELS, TAB_ORDER } from './uiTypes'
import { BrandMark, Icon, type IconName } from './components/Icons'
import { Badge } from './components/ui'
import { LoadScreen } from './components/LoadScreen'
import { OverviewView } from './components/OverviewView'
import { RequestsView } from './components/RequestsView'
import { WaterfallView } from './components/WaterfallView'
import { DiagnosticsView } from './components/DiagnosticsView'
import { SecurityView } from './components/SecurityView'
import { StatisticsView } from './components/StatisticsView'
import { RequestDetail } from './components/RequestDetail'
import { ExportDialog } from './components/ExportDialog'

const TAB_ICONS: Record<TabId, IconName> = {
  overview: 'activity',
  requests: 'list',
  waterfall: 'waterfall',
  critical: 'zap',
  diagnostics: 'diagnostics',
  security: 'shield',
  simulators: 'sliders',
  protocols: 'terminal',
  statistics: 'chart',
  workspace: 'book',
  compare: 'layers',
}

export default function App(): React.ReactElement {
  const { state, loadFile, reset } = useHarWorkspace()
  const baseline = useHarWorkspace()
  const resetBaseline = baseline.reset
  const { theme, toggleTheme } = useTheme()
  useAccessibleScrollRegions()
  const [tab, setTab] = useState<TabId>('overview')
  const [selectedEntryId, setSelectedEntryId] = useState<number | null>(null)
  const [exportOpen, setExportOpen] = useState(false)
  const [focusSignal, setFocusSignal] = useState(0)
  const [revealSensitive, setRevealSensitive] = useState(false)
  const [schemas, setSchemas] = useState<SchemaLibrary>(EMPTY_SCHEMA_LIBRARY)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const previousDocument = useRef<string | null>(null)

  const document = state.status === 'ready' ? state.document : null
  const analysis = state.status === 'ready' ? state.analysis : null
  const baselineAnalysis =
    baseline.state.status === 'ready' ? baseline.state.analysis : null
  const workspace = useWorkspace(document)
  const snapshots = useSnapshots()

  const loadSchema = useCallback(async (file: File): Promise<void> => {
    try {
      const text = await file.text()
      const result = await loadSchemaFromText(file.name, text)
      setSchemas((current) => addSchema(current, result.schema))
    } catch (error) {
      setSchemas((current) => ({
        ...current,
        error: error instanceof Error ? error.message : 'Could not load the schema.',
      }))
    }
  }, [])

  const clearSchema = useCallback((kind: SchemaKind): void => {
    setSchemas((current) => ({
      ...current,
      [kind]: null,
      error: null,
    }))
  }, [])
  const selectedEntry =
    document && selectedEntryId !== null
      ? document.entries.find((entry) => entry.id === selectedEntryId) ?? null
      : null

  const openFilePicker = useCallback(() => fileInputRef.current?.click(), [])
  const closeDetail = useCallback(() => setSelectedEntryId(null), [])
  const closeExport = useCallback(() => setExportOpen(false), [])

  useEffect(() => {
    if (state.status !== 'ready') return
    if (previousDocument.current === state.document.importedAt) return
    previousDocument.current = state.document.importedAt
    setTab('overview')
    setSelectedEntryId(null)
    setExportOpen(false)
    setRevealSensitive(false)
    resetBaseline()
  }, [state, resetBaseline])

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'auto' })
  }, [tab, state.status])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target
      if (
        target instanceof HTMLElement &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return
      }
      if (event.key === '/' && state.status === 'ready') {
        event.preventDefault()
        setTab('requests')
        setFocusSignal((value) => value + 1)
      }
    }
    window.document.addEventListener('keydown', onKeyDown)
    return () => window.document.removeEventListener('keydown', onKeyDown)
  }, [state.status])

  const openDemo = (): void => {
    const file = new File([DEMO_HAR_JSON], DEMO_FILE_NAME, { type: 'application/json' })
    loadFile(file)
  }

  const counts = analysis
    ? {
        findings: analysis.findings.filter((finding) => finding.severity !== 'info').length,
        secrets:
          analysis.security.secrets.severityCounts.critical +
          analysis.security.secrets.severityCounts.warning,
      }
    : null

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      <header className="app-header">
        <div className="app-header-inner">
          <button type="button" className="brand" onClick={reset} title="Close capture and return home">
            <BrandMark size={38} />
            <span className="brand-text">
              <strong>HAR Workbench</strong>
              <small>local-first HTTP forensics</small>
            </span>
          </button>

          {document ? (
            <div className="header-file">
              <Icon name="file" size={15} />
              <span title={document.fileName}>{document.fileName}</span>
              <small>{formatBytes(document.fileSize)} · {formatNumber(document.entries.length)} req</small>
              <Badge tone="accent"><Icon name="lock" size={11} /> offline</Badge>
            </div>
          ) : (
            <div className="header-file header-file-empty">
              <Icon name="shield" size={15} />
              <span>No upload. No telemetry. No backend.</span>
            </div>
          )}

          <div className="header-actions">
            {document ? (
              <button
                type="button"
                className="button button-quiet button-sm header-search"
                onClick={() => {
                  setTab('requests')
                  setFocusSignal((value) => value + 1)
                }}
                title="Search requests (press /)"
              >
                <Icon name="search" size={15} /> <span>Search</span>
                <kbd>/</kbd>
              </button>
            ) : null}
            {document ? (
              <button
                type="button"
                className={`button button-sm reveal-toggle ${revealSensitive ? 'reveal-toggle-active' : 'button-quiet'}`}
                onClick={() => setRevealSensitive((value) => !value)}
                aria-pressed={revealSensitive}
                title={
                  revealSensitive
                    ? 'Mask sensitive values again'
                    : 'Unmask secrets, cookies, query values and body previews in this tab'
                }
              >
                <Icon name={revealSensitive ? 'eyeOff' : 'eye'} size={15} />
                <span className="header-button-label">{revealSensitive ? 'Mask secrets' : 'Reveal secrets'}</span>
              </button>
            ) : null}
            {document ? (
              <button type="button" className="button button-secondary button-sm" onClick={() => setExportOpen(true)}>
                <Icon name="download" size={15} /> <span className="header-button-label">Safe export</span>
              </button>
            ) : null}
            <button type="button" className="button button-primary button-sm" onClick={openFilePicker}>
              <Icon name="upload" size={15} /> <span className="header-button-label">Open HAR</span>
            </button>
            <button
              type="button"
              className="icon-button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            >
              <Icon name={theme === 'dark' ? 'sun' : 'moon'} size={18} />
            </button>
            {document ? (
              <button type="button" className="icon-button" onClick={reset} aria-label="Close capture" title="Close capture">
                <Icon name="x" size={18} />
              </button>
            ) : null}
          </div>
        </div>

        {document ? (
          <nav className="app-tabs" aria-label="Workspace sections">
            {TAB_ORDER.map((id) => (
              <button
                type="button"
                key={id}
                className={tab === id ? 'active' : ''}
                onClick={() => setTab(id)}
                aria-current={tab === id ? 'page' : undefined}
                aria-label={TAB_LABELS[id]}
              >
                <Icon name={TAB_ICONS[id]} size={16} />
                <span>{TAB_LABELS[id]}</span>
                {id === 'diagnostics' && counts && counts.findings > 0 ? (
                  <span className="nav-count">{counts.findings}</span>
                ) : null}
                {id === 'security' && counts && counts.secrets > 0 ? (
                  <span className="nav-count nav-count-danger">{counts.secrets}</span>
                ) : null}
              </button>
            ))}
          </nav>
        ) : null}
      </header>

      <input
        ref={fileInputRef}
        type="file"
        className="visually-hidden"
        aria-label="Open HAR, JSON or ZIP capture"
        accept=".har,.json,.zip,.har.zip,application/json,application/zip"
        onChange={(event) => {
          const file = event.target.files?.[0]
          if (file) loadFile(file)
          event.target.value = ''
        }}
      />

      {document && revealSensitive ? (
        <div className="reveal-banner" role="alert">
          <Icon name="alert" size={15} />
          <strong>Sensitive values are unmasked in this tab.</strong>
          <span>Headers, cookies, tokens, PII and body previews are visible. Do not screen-share or include this view in screenshots. Reload to return to masked mode.</span>
          <button type="button" className="text-button" onClick={() => setRevealSensitive(false)}>
            Mask again
          </button>
        </div>
      ) : null}

      <div id="main-content" className="app-main">
        {!document || !analysis ? (
          <LoadScreen state={state} onFile={loadFile} onDemo={openDemo} onReset={reset} />
        ) : (
          <>
            {tab === 'overview' ? (
              <OverviewView
                document={document}
                analysis={analysis}
                onOpenEntry={setSelectedEntryId}
                onNavigate={setTab}
              />
            ) : null}
            {tab === 'requests' ? (
              <RequestsView
                document={document}
                analysis={analysis}
                onOpenEntry={setSelectedEntryId}
                focusSignal={focusSignal}
                savedViews={workspace.payload?.savedViews ?? []}
                onSaveView={workspace.status === 'ready' ? workspace.saveSavedView : undefined}
                onDeleteView={workspace.status === 'ready' ? workspace.deleteSavedView : undefined}
              />
            ) : null}
            {tab === 'waterfall' ? (
              <WaterfallView document={document} analysis={analysis} onOpenEntry={setSelectedEntryId} />
            ) : null}
            {tab === 'critical' ? (
              <CriticalPathView
                document={document}
                analysis={analysis}
                onOpenEntry={setSelectedEntryId}
              />
            ) : null}
            {tab === 'diagnostics' ? (
              <DiagnosticsView analysis={analysis} onOpenEntry={setSelectedEntryId} />
            ) : null}
            {tab === 'security' ? (
              <SecurityView
                analysis={analysis}
                onOpenEntry={setSelectedEntryId}
                onExport={() => setExportOpen(true)}
                revealSensitive={revealSensitive}
                onRevealSensitiveChange={setRevealSensitive}
              />
            ) : null}
            {tab === 'simulators' ? (
              <SimulatorsView document={document} />
            ) : null}
            {tab === 'protocols' ? (
              <ProtocolsView
                document={document}
                onOpenEntry={setSelectedEntryId}
                revealSensitive={revealSensitive}
                schemas={schemas}
                onLoadSchema={loadSchema}
                onClearSchema={clearSchema}
              />
            ) : null}
            {tab === 'statistics' ? (
              <StatisticsView analysis={analysis} onExport={() => setExportOpen(true)} />
            ) : null}
            {tab === 'workspace' ? (
              <WorkspaceView
                document={document}
                analysis={analysis}
                workspace={workspace}
                snapshots={snapshots}
                onOpenEntry={setSelectedEntryId}
              />
            ) : null}
            {tab === 'compare' ? (
              <CompareView
                currentDocument={document}
                currentAnalysis={analysis}
                baselineState={baseline.state}
                baselineAnalysis={baselineAnalysis}
                onLoadBaseline={baseline.loadFile}
                onResetBaseline={baseline.reset}
                onOpenEntry={setSelectedEntryId}
                snapshots={snapshots}
              />
            ) : null}
          </>
        )}
      </div>

      {document && analysis ? (
        <footer className="app-footer">
          <span><Icon name="lock" size={13} /> Parsed and analyzed locally in this tab.</span>
          <span>Findings are heuristics · verify against server telemetry before changing production.</span>
          <span className="mono">v1.0.0</span>
        </footer>
      ) : null}

      {document && analysis ? (
        <RequestDetail
          key={selectedEntry?.id ?? 'none'}
          entry={selectedEntry}
          analysis={analysis}
          onClose={closeDetail}
          revealSensitive={revealSensitive}
          onRevealSensitiveChange={setRevealSensitive}
          annotation={selectedEntry ? workspace.payload?.annotations[String(selectedEntry.id)] ?? '' : ''}
          annotationDisabled={workspace.status !== 'ready' || !workspace.payload}
          annotationMessage={
            workspace.status === 'locked'
              ? 'Unlock the workspace to edit notes.'
              : workspace.status === 'unavailable'
                ? 'Local workspace storage is unavailable.'
                : undefined
          }
          onSaveAnnotation={
            selectedEntry && workspace.status === 'ready'
              ? (text) => workspace.saveAnnotation(selectedEntry.id, text)
              : undefined
          }
          schemas={schemas}
        />
      ) : null}
      {document && analysis ? (
        <ExportDialog
          open={exportOpen}
          onClose={closeExport}
          document={document}
          analysis={analysis}
        />
      ) : null}
    </div>
  )
}

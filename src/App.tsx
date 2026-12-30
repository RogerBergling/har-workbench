import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useHarWorkspace } from './hooks/useHarWorkspace'
import { useTheme } from './hooks/useTheme'
import { useAccessibleScrollRegions } from './hooks/useAccessibleScrollRegions'
import { analyzeHar } from './lib/analysis/analyze'
import type { HarDocument } from './lib/har/types'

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
import { EvidenceView } from './components/EvidenceView'
import { parseConsoleLog } from './lib/evidence/console'
import { parseOneGateLog } from './lib/evidence/onegate'
import { parseNetlog } from './lib/evidence/netlog'
import { correlateEvidence } from './lib/evidence/correlate'
import { buildEvidenceInsights } from './lib/evidence/insights'
import {
  EVIDENCE_MAX_CONSOLE_ENTRIES,
  EVIDENCE_MAX_NETLOG_ENTRIES,
  EVIDENCE_MAX_ONEGATE_ENTRIES,
  emptyEvidenceBundle,
  type EvidenceBundle,
  type EvidenceKind,
} from './lib/evidence/types'

const TAB_ICONS: Record<TabId, IconName> = {
  overview: 'activity',
  requests: 'list',
  waterfall: 'waterfall',
  critical: 'zap',
  diagnostics: 'diagnostics',
  security: 'shield',
  simulators: 'sliders',
  protocols: 'terminal',
  identity: 'shield',
  statistics: 'chart',
  evidence: 'file',
  workspace: 'book',
  compare: 'layers',
}

const IdentityView = lazy(() =>
  import('./components/IdentityView').then((module) => ({ default: module.IdentityView })),
)

const LOGS_ONLY_FILE = 'logs-only.har'
function createLogsOnlyDocument(): HarDocument {
  return {
    fileName: LOGS_ONLY_FILE,
    fileSize: 0,
    importedAt: new Date().toISOString(),
    logVersion: '1.2',
    creator: { name: 'HAR Workbench logs-only', version: '1.3.0' },
    browser: null,
    primaryOrigin: null,
    primaryDomain: null,
    pages: [],
    entries: [],
    warnings: [],
  }
}

interface RawEvidenceLog {
  name: string
  kind: EvidenceKind
  text: string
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
  const [localEvidence, setLocalEvidence] = useState<EvidenceBundle | null>(null)
  const [logsOnlyDocument, setLogsOnlyDocument] = useState<HarDocument | null>(null)
  const [logsOnlyAnalysis, setLogsOnlyAnalysis] = useState<ReturnType<typeof analyzeHar> | null>(null)
  const [rawLogs, setRawLogs] = useState<RawEvidenceLog[]>([])
  const [evidenceBusy, setEvidenceBusy] = useState(false)
  const [evidenceError, setEvidenceError] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const previousDocument = useRef<string | null>(null)

  const document = state.status === 'ready' ? state.document : logsOnlyDocument
  const analysis = state.status === 'ready' ? state.analysis : logsOnlyAnalysis
  const baselineDocument = baseline.state.status === 'ready' ? baseline.state.document : null
  const baselineAnalysis =
    baseline.state.status === 'ready' ? baseline.state.analysis : null
  const workspace = useWorkspace(document)
  const baselineWorkspace = useWorkspace(baselineDocument)
  const snapshots = useSnapshots()
  const evidence =
    workspace.status === 'locked'
      ? null
      : localEvidence ?? workspace.payload?.evidence ?? null
  const evidenceCorrelation = useMemo(
    () => (document && evidence ? correlateEvidence(document, evidence) : null),
    [document, evidence],
  )
  const evidenceInsights = useMemo(
    () =>
      document && evidence && evidenceCorrelation
        ? buildEvidenceInsights(document, evidence, evidenceCorrelation)
        : [],
    [document, evidence, evidenceCorrelation],
  )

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

  const importEvidence = useCallback(
    async (kind: EvidenceKind, file: File): Promise<void> => {
      setEvidenceBusy(true)
      setEvidenceError(null)
      try {
        const text = await file.text()
        const current = localEvidence ?? workspace.payload?.evidence ?? emptyEvidenceBundle()
        let next: EvidenceBundle
        if (kind === 'console') {
          const parsed = parseConsoleLog(text, file.name, file.size)
          next = {
            version: 1,
            files: [...current.files, parsed.file].slice(-20),
            console: [...current.console, ...parsed.entries].slice(-EVIDENCE_MAX_CONSOLE_ENTRIES),
            onegate: current.onegate,
            netlog: current.netlog ?? [],
            warnings: [...current.warnings, ...parsed.warnings].slice(-30),
          }
        } else if (kind === 'onegate') {
          const parsed = parseOneGateLog(text, file.name, file.size)
          next = {
            version: 1,
            files: [...current.files, parsed.file].slice(-20),
            console: current.console,
            onegate: [...current.onegate, ...parsed.entries].slice(-EVIDENCE_MAX_ONEGATE_ENTRIES),
            netlog: current.netlog ?? [],
            warnings: [...current.warnings, ...parsed.warnings].slice(-30),
          }
        } else {
          const parsed = parseNetlog(text, file.name, file.size)
          next = {
            version: 1,
            files: [...current.files, parsed.file].slice(-20),
            console: current.console,
            onegate: current.onegate,
            netlog: [...(current.netlog ?? []), ...parsed.entries].slice(-EVIDENCE_MAX_NETLOG_ENTRIES),
            warnings: [...current.warnings, ...parsed.warnings].slice(-30),
          }
        }
        setLocalEvidence(next)
        setRawLogs((logs) =>
          [...logs, { name: file.name, kind, text: text.slice(0, 2_000_000) }].slice(-20),
        )
        if (workspace.status === 'ready' && workspace.encrypted) {
          await workspace.saveEvidence(next)
        }
      } catch (error) {
        setEvidenceError(
          error instanceof Error ? error.message : 'Could not import the evidence file.',
        )
      } finally {
        setEvidenceBusy(false)
      }
    },
    [localEvidence, workspace],
  )

  const saveEvidenceToWorkspace = useCallback(
    async (allowPlaintext: boolean): Promise<void> => {
      if (!evidence) return
      setEvidenceBusy(true)
      setEvidenceError(null)
      try {
        await workspace.saveEvidence(evidence, allowPlaintext)
      } catch (error) {
        setEvidenceError(
          error instanceof Error ? error.message : 'Could not save evidence to the workspace.',
        )
      } finally {
        setEvidenceBusy(false)
      }
    },
    [evidence, workspace],
  )

  const clearEvidence = useCallback(async (): Promise<void> => {
    setEvidenceBusy(true)
    setEvidenceError(null)
    setLocalEvidence(null)
    setRawLogs([])
    try {
      if (workspace.status === 'ready' && workspace.payload?.evidence) {
        await workspace.saveEvidence(null, true)
      }
    } catch (error) {
      setEvidenceError(
        error instanceof Error ? error.message : 'Could not clear evidence from the workspace.',
      )
    } finally {
      setEvidenceBusy(false)
    }
  }, [workspace])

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
    setTab(state.document.fileName === LOGS_ONLY_FILE ? 'evidence' : 'overview')
    setSelectedEntryId(null)
    setExportOpen(false)
    setRevealSensitive(false)
    setEvidenceError(null)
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

  const openLogsOnly = useCallback((): void => {
    const next = createLogsOnlyDocument()
    reset()
    setLogsOnlyDocument(next)
    setLogsOnlyAnalysis(analyzeHar(next))
    setTab('evidence')
  }, [reset])

  const resetAll = useCallback((): void => {
    reset()
    setLogsOnlyDocument(null)
    setLogsOnlyAnalysis(null)
    setLocalEvidence(null)
    setRawLogs([])
    setEvidenceError(null)
    setTab('overview')
  }, [reset])

  const counts = analysis
    ? {
        findings: analysis.findings.filter((finding) => finding.severity !== 'info').length,
        secrets:
          analysis.security.secrets.severityCounts.critical +
          analysis.security.secrets.severityCounts.warning,
      }
    : null
  const logsOnly = document?.fileName === LOGS_ONLY_FILE

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      <header className="app-header">
        <div className="app-header-inner">
          <button type="button" className="brand" onClick={resetAll} title="Close capture and return home">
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
              <button type="button" className="icon-button" onClick={resetAll} aria-label="Close capture" title="Close capture">
                <Icon name="x" size={18} />
              </button>
            ) : null}
          </div>
        </div>

        {document ? (
          <nav className="app-tabs" aria-label="Workspace sections">
            {TAB_ORDER.filter((id) => !logsOnly || id === 'evidence').map((id) => (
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
          <LoadScreen state={state} onFile={loadFile} onDemo={openDemo} onLogsOnly={openLogsOnly} onReset={resetAll} />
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
            {tab === 'identity' ? (
              <Suspense fallback={<div className="view-stack"><p className="muted">Loading identity diagnostics…</p></div>}>
                <IdentityView
                  key={document.importedAt}
                  document={document}
                  onOpenEntry={setSelectedEntryId}
                  revealSensitive={revealSensitive}
                />
              </Suspense>
            ) : null}
            {tab === 'statistics' ? (
              <StatisticsView analysis={analysis} onExport={() => setExportOpen(true)} />
            ) : null}
            {tab === 'evidence' ? (
              <EvidenceView
                document={document}
                analysis={analysis}
                evidence={evidence}
                insights={evidenceInsights}
                correlation={evidenceCorrelation}
                workspaceStatus={workspace.status}
                workspaceEncrypted={workspace.encrypted}
                revealSensitive={revealSensitive}
                busy={evidenceBusy}
                error={evidenceError}
                rawLogs={rawLogs}
                onImport={importEvidence}
                onClear={clearEvidence}
                onSave={saveEvidenceToWorkspace}
                onOpenEntry={setSelectedEntryId}
              />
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
                currentEvidence={evidence}
                baselineEvidence={baselineWorkspace.payload?.evidence ?? null}
                baselineEvidenceStatus={baselineWorkspace.status}
              />
            ) : null}
          </>
        )}
      </div>

      {document && analysis ? (
        <footer className="app-footer">
          <span><Icon name="lock" size={13} /> Parsed and analyzed locally in this tab.</span>
          <span>Findings are heuristics · verify against server telemetry before changing production.</span>
          <span className="mono">v1.3.0</span>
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
          evidenceMatches={
            selectedEntry && evidenceCorrelation
              ? evidenceCorrelation.byEntry[selectedEntry.id]
              : undefined
          }
          evidenceInsights={
            selectedEntry
              ? evidenceInsights.filter((insight) => insight.entryIds.includes(selectedEntry.id))
              : []
          }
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

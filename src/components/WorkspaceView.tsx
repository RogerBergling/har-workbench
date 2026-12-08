import { useState } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument } from '../lib/har/types'
import type { WorkspaceHook } from '../hooks/useWorkspace'
import type { SnapshotHook } from '../hooks/useSnapshots'
import type { WorkspacePayload } from '../lib/workspace/types'
import { formatBytes, formatNumber } from '../lib/format'
import { Badge, Card, EmptyPanel, SectionHeading } from './ui'
import { SnapshotHistory } from './SnapshotHistory'
import { Icon } from './Icons'

function WorkspaceEditor({
  document,
  workspace,
  onOpenEntry,
}: {
  document: HarDocument
  workspace: WorkspaceHook
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  const payload = workspace.payload ?? { name: '', tags: [], notes: '', annotations: {}, savedViews: [] }
  const [name, setName] = useState(payload.name)
  const [tags, setTags] = useState(payload.tags.join(', '))
  const [notes, setNotes] = useState(payload.notes)
  const [passphrase, setPassphrase] = useState('')
  const [passphraseConfirm, setPassphraseConfirm] = useState('')
  const [message, setMessage] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const currentPayload = (): WorkspacePayload => ({
    name,
    tags: tags.split(',').map((tag) => tag.trim()).filter(Boolean),
    notes,
    annotations: payload.annotations,
    savedViews: payload.savedViews,
    evidence: payload.evidence,
  })

  const save = async (): Promise<void> => {
    const trimmed = passphrase.trim()
    if (trimmed && trimmed.length < 8) {
      setMessage('Use at least 8 characters for workspace encryption.')
      return
    }
    if (trimmed && trimmed !== passphraseConfirm.trim()) {
      setMessage('The passphrase confirmation does not match.')
      return
    }
    setSaving(true)
    setMessage(null)
    try {
      await workspace.save(currentPayload(), trimmed || undefined)
      setPassphrase('')
      setPassphraseConfirm('')
      setMessage(workspace.encrypted || trimmed ? 'Workspace saved and encrypted locally.' : 'Workspace saved locally.')
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Could not save workspace.')
    } finally {
      setSaving(false)
    }
  }

  const savePlain = async (): Promise<void> => {
    if (!window.confirm('Remove workspace encryption and store notes, annotations and any imported evidence as plaintext in this browser?')) return
    setSaving(true)
    setMessage(null)
    try {
      await workspace.saveUnencrypted(currentPayload())
      setPassphrase('')
      setPassphraseConfirm('')
      setMessage('Workspace saved without encryption.')
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Could not save workspace.')
    } finally {
      setSaving(false)
    }
  }

  const annotations = Object.entries(payload.annotations)
    .map(([entryId, note]) => ({ entry: document.entries.find((entry) => entry.id === Number(entryId)), note, entryId }))
    .filter((item) => item.entry)

  return (
    <div className="workspace-grid">
      <Card>
        <SectionHeading
          title="Investigation notes"
          subtitle="Notes and request annotations are stored only in this browser's IndexedDB."
          icon="book"
          actions={workspace.encrypted ? <Badge tone="good"><Icon name="lock" size={11} /> encrypted</Badge> : <Badge tone="warn">plaintext</Badge>}
        />
        <div className="workspace-form">
          <label>
            <span>Investigation name</span>
            <input type="text" value={name} onChange={(event) => setName(event.target.value)} placeholder={document.fileName} />
          </label>
          <label>
            <span>Tags</span>
            <input type="text" value={tags} onChange={(event) => setTags(event.target.value)} placeholder="checkout, incident-142, mobile" />
          </label>
          <label className="workspace-notes">
            <span>Notes</span>
            <textarea value={notes} onChange={(event) => setNotes(event.target.value)} rows={7} placeholder="Hypothesis, reproduction steps, suspected cause, owners…" />
          </label>
          <label>
            <span>Passphrase for encryption <small>optional, minimum 8 characters, never stored</small></span>
            <input type="password" autoComplete="new-password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} placeholder="Leave empty to keep plaintext" />
          </label>
          {passphrase ? (
            <label>
              <span>Confirm passphrase</span>
              <input type="password" autoComplete="new-password" value={passphraseConfirm} onChange={(event) => setPassphraseConfirm(event.target.value)} />
            </label>
          ) : null}
          <div className="inline-actions">
            <button type="button" className="button button-primary button-sm" onClick={() => void save()} disabled={saving}>
              <Icon name="lock" size={14} /> {saving ? 'Saving…' : passphrase ? 'Save encrypted' : 'Save locally'}
            </button>
            {workspace.encrypted ? (
              <button type="button" className="button button-quiet button-sm" onClick={() => void savePlain()} disabled={saving}>
                Remove encryption
              </button>
            ) : null}
            {workspace.encrypted ? (
              <button type="button" className="button button-quiet button-sm" onClick={workspace.lock}>
                Lock now
              </button>
            ) : null}
            <button
              type="button"
              className="text-button"
              onClick={() => {
                if (!window.confirm('Delete the saved workspace for this capture? The HAR itself is not affected.')) return
                void workspace.remove()
              }}
            >
              Delete workspace
            </button>
          </div>
          {message ? <p className="muted small" role="status">{message}</p> : null}
          {workspace.error ? <p className="notice notice-warn compact-notice">{workspace.error}</p> : null}
        </div>
      </Card>

      <Card>
        <SectionHeading title="Request annotations" subtitle="Saved from the request drawer's workspace note." icon="list" />
        {annotations.length === 0 ? (
          <EmptyPanel title="No annotations yet" description="Open a request and add a workspace note to pin an observation to this capture." icon="file" />
        ) : (
          <ul className="annotation-list">
            {annotations.map(({ entry, note, entryId }) => (
              <li key={entryId}>
                <button type="button" className="table-link" onClick={() => onOpenEntry(Number(entryId))}>
                  <span className="table-host">{entry?.method} {entry?.host}</span>
                  <span className="table-path">{entry?.path}</span>
                </button>
                <p>{note}</p>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}

export function WorkspaceView({
  document,
  analysis,
  workspace,
  snapshots,
  onOpenEntry,
}: {
  document: HarDocument
  analysis: Analysis
  workspace: WorkspaceHook
  snapshots: SnapshotHook
  onOpenEntry: (id: number) => void
}): React.ReactElement {
  const [unlockPassphrase, setUnlockPassphrase] = useState('')
  const [unlockError, setUnlockError] = useState<string | null>(null)
  const [snapshotName, setSnapshotName] = useState(document.fileName)
  const [snapshotBusy, setSnapshotBusy] = useState(false)

  const addSnapshot = async (): Promise<void> => {
    setSnapshotBusy(true)
    try {
      await snapshots.add(document, analysis, snapshotName)
    } finally {
      setSnapshotBusy(false)
    }
  }

  return (
    <div className="view-stack">
      <div className="view-title">
        <div>
          <span className="eyebrow-small">local investigation memory</span>
          <h1>Workspace</h1>
          <p>Keep notes, tags, annotations and regression snapshots in this browser. No capture body is stored.</p>
        </div>
        <div className="view-title-meta">
          <Badge tone="accent"><Icon name="lock" size={12} /> local IndexedDB</Badge>
        </div>
      </div>

      <div className="security-banner">
        <span className="security-banner-icon"><Icon name="database" size={20} /></span>
        <div>
          <strong>Workspace data does not leave this browser.</strong>
          <p>
            Notes, tags, annotations, saved views and aggregate metrics are persisted. Optional console
            and OneGate evidence logs can be stored only after you explicitly add them; they may contain
            headers, cookies or tokens, so use workspace encryption and remove evidence when the
            investigation ends. HAR bodies, headers, cookies and query values from the HAR itself are never
            written to IndexedDB.
          </p>
        </div>
      </div>

      {workspace.status === 'loading' ? (
        <Card><p className="muted">Loading local workspace…</p></Card>
      ) : workspace.status === 'unavailable' ? (
        <Card>
          <EmptyPanel
            title="Local storage is unavailable"
            description={workspace.error ?? 'This browser blocked IndexedDB, so workspace persistence is disabled.'}
            icon="alert"
          />
        </Card>
      ) : workspace.status === 'locked' ? (
        <Card className="workspace-locked">
          <div className="empty-icon"><Icon name="lock" size={22} /></div>
          <h2>This workspace is encrypted</h2>
          <p>Enter the passphrase to decrypt notes and annotations in this tab. It is never stored.</p>
          <div className="inline-actions">
            <input
              type="password"
              autoComplete="current-password"
              value={unlockPassphrase}
              onChange={(event) => setUnlockPassphrase(event.target.value)}
              placeholder="Workspace passphrase"
              aria-label="Workspace passphrase"
            />
            <button
              type="button"
              className="button button-primary button-sm"
              onClick={() => {
                setUnlockError(null)
                void workspace.unlock(unlockPassphrase).catch((error: unknown) => {
                  setUnlockError(error instanceof Error ? error.message : 'Could not unlock workspace.')
                })
              }}
            >
              Unlock
            </button>
          </div>
          {unlockError ? <p className="notice notice-warn compact-notice">{unlockError}</p> : null}
        </Card>
      ) : (
        <WorkspaceEditor key={document.importedAt} document={document} workspace={workspace} onOpenEntry={onOpenEntry} />
      )}

      <Card>
        <SectionHeading
          title="Regression snapshots"
          subtitle="Aggregate metrics across captures. Compare request-level changes in the Compare view."
          icon="chart"
        />
        <div className="snapshot-add">
          <label>
            <span>Snapshot label</span>
            <input type="text" value={snapshotName} onChange={(event) => setSnapshotName(event.target.value)} />
          </label>
          <button type="button" className="button button-secondary button-sm" onClick={() => void addSnapshot()} disabled={snapshotBusy}>
            <Icon name="database" size={14} /> {snapshotBusy ? 'Saving…' : 'Pin current capture'}
          </button>
        </div>
        <SnapshotHistory
          snapshots={snapshots.snapshots}
          loading={snapshots.loading}
          error={snapshots.error}
          onRemove={(id) => void snapshots.remove(id)}
          onClear={() => {
            if (window.confirm('Clear all local regression snapshots? This cannot be undone.')) {
              void snapshots.clear()
            }
          }}
        />
      </Card>

      <p className="small-print">
        <Icon name="info" size={14} />
        {formatNumber(document.entries.length)} requests · {formatBytes(document.fileSize)} · snapshots are pruned after 90 days.
      </p>
    </div>
  )
}

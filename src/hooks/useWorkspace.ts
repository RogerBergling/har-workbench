import { useCallback, useEffect, useRef, useState } from 'react'
import type { HarDocument } from '../lib/har/types'
import type { EvidenceBundle } from '../lib/evidence/types'
import { EVIDENCE_MAX_BUNDLE_BYTES } from '../lib/evidence/types'
import { sanitizeEvidenceBundle } from '../lib/evidence/sanitize'
import { decryptWorkspace, encryptWorkspace } from '../lib/workspace/crypto'
import {
  captureKey,
  deleteWorkspace,
  loadWorkspace,
  saveWorkspace,
} from '../lib/workspace/storage'
import {
  EMPTY_WORKSPACE,
  type SavedView,
  type SavedViewFilters,
  type StoredWorkspace,
  type WorkspacePayload,
} from '../lib/workspace/types'

export type WorkspaceStatus =
  | 'idle'
  | 'loading'
  | 'ready'
  | 'locked'
  | 'unavailable'
  | 'error'

export interface WorkspaceHook {
  status: WorkspaceStatus
  record: StoredWorkspace | null
  payload: WorkspacePayload | null
  error: string | null
  hasStoredWorkspace: boolean
  encrypted: boolean
  save: (payload: WorkspacePayload, passphrase?: string) => Promise<void>
  saveUnencrypted: (payload: WorkspacePayload) => Promise<void>
  unlock: (passphrase: string) => Promise<void>
  lock: () => void
  saveAnnotation: (entryId: number, text: string) => Promise<void>
  saveSavedView: (name: string, filters: SavedViewFilters) => Promise<SavedView>
  deleteSavedView: (id: string) => Promise<void>
  saveEvidence: (evidence: EvidenceBundle | null, allowPlaintext?: boolean) => Promise<void>
  remove: () => Promise<void>
}

export function useWorkspace(document: HarDocument | null): WorkspaceHook {
  const [status, setStatus] = useState<WorkspaceStatus>('idle')
  const [record, setRecord] = useState<StoredWorkspace | null>(null)
  const [payload, setPayload] = useState<WorkspacePayload | null>(null)
  const [error, setError] = useState<string | null>(null)
  const passphraseRef = useRef<string | null>(null)
  const recordRef = useRef<StoredWorkspace | null>(null)

  const key = document ? captureKey(document) : null

  useEffect(() => {
    let cancelled = false
    passphraseRef.current = null
    recordRef.current = null
    // This is a deliberate hydration reset when the capture key changes.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setRecord(null)
    setPayload(null)
    setError(null)
    if (!document || !key) {
      setStatus('idle')
      return
    }
    setStatus('loading')
    void loadWorkspace(key)
      .then((stored) => {
        if (cancelled) return
        if (!stored) {
          setRecord(null)
          setPayload({ ...EMPTY_WORKSPACE })
          setStatus('ready')
          return
        }
        setRecord(stored)
        recordRef.current = stored
        if (stored.encryption) {
          setPayload(null)
          setStatus('locked')
        } else {
          setPayload({
            ...(stored.payload ?? { ...EMPTY_WORKSPACE }),
            evidence: sanitizeEvidenceBundle(stored.payload?.evidence),
          })
          setStatus('ready')
        }
      })
      .catch((reason: unknown) => {
        if (cancelled) return
        setError(reason instanceof Error ? reason.message : 'Could not read local workspace.')
        setStatus('unavailable')
      })
    return () => {
      cancelled = true
    }
  }, [document, key])

  const persist = useCallback(
    async (
      nextPayload: WorkspacePayload,
      mode: 'plain' | 'auto' | 'new-passphrase',
      passphrase?: string,
    ): Promise<void> => {
      if (!document || !key) throw new Error('No capture is loaded.')
      const currentRecord = recordRef.current
      const effectivePassphrase =
        mode === 'new-passphrase' ? (passphrase ?? '') : mode === 'auto' ? passphraseRef.current : null
      const now = new Date().toISOString()
      const nextRecord: StoredWorkspace = {
        captureKey: key,
        fileName: document.fileName,
        fileSize: document.fileSize,
        entryCount: document.entries.length,
        createdAt: currentRecord?.createdAt ?? now,
        updatedAt: now,
      }
      if (effectivePassphrase) {
        nextRecord.encryption = await encryptWorkspace(nextPayload, effectivePassphrase)
        passphraseRef.current = effectivePassphrase
      } else {
        nextRecord.payload = nextPayload
        passphraseRef.current = null
      }
      await saveWorkspace(nextRecord)
      recordRef.current = nextRecord
      setRecord(nextRecord)
      setPayload(nextPayload)
      setStatus(nextRecord.encryption ? 'ready' : 'ready')
      setError(null)
    },
    [document, key],
  )

  const save = useCallback(
    async (nextPayload: WorkspacePayload, passphrase?: string): Promise<void> => {
      try {
        if (passphrase) {
          await persist(nextPayload, 'new-passphrase', passphrase)
          return
        }
        if (recordRef.current?.encryption) {
          if (!passphraseRef.current) throw new Error('Unlock the workspace before saving.')
          await persist(nextPayload, 'auto')
          return
        }
        await persist(nextPayload, 'plain')
      } catch (reason) {
        const message = reason instanceof Error ? reason.message : 'Could not save the workspace.'
        setError(message)
        throw new Error(message)
      }
    },
    [persist],
  )

  const saveUnencrypted = useCallback(
    async (nextPayload: WorkspacePayload): Promise<void> => {
      try {
        await persist(nextPayload, 'plain')
      } catch (reason) {
        const message = reason instanceof Error ? reason.message : 'Could not save the workspace.'
        setError(message)
        throw new Error(message)
      }
    },
    [persist],
  )

  const unlock = useCallback(
    async (passphrase: string): Promise<void> => {
      const encrypted = recordRef.current?.encryption
      if (!encrypted) {
        setStatus('ready')
        return
      }
      try {
        const decrypted = await decryptWorkspace(encrypted, passphrase)
        passphraseRef.current = passphrase
        setPayload(decrypted)
        setStatus('ready')
        setError(null)
      } catch (reason) {
        const message = reason instanceof Error ? reason.message : 'Could not unlock workspace.'
        setError(message)
        throw new Error(message)
      }
    },
    [],
  )

  const lock = useCallback((): void => {
    passphraseRef.current = null
    setPayload(null)
    if (recordRef.current?.encryption) setStatus('locked')
  }, [])

  const saveAnnotation = useCallback(
    async (entryId: number, text: string): Promise<void> => {
      const current = payload ?? { ...EMPTY_WORKSPACE }
      const nextAnnotations = { ...current.annotations }
      if (text.trim()) nextAnnotations[String(entryId)] = text
      else delete nextAnnotations[String(entryId)]
      await save({ ...current, annotations: nextAnnotations })
    },
    [payload, save],
  )

  const saveSavedView = useCallback(
    async (name: string, filters: SavedViewFilters): Promise<SavedView> => {
      const trimmed = name.trim().slice(0, 120)
      if (!trimmed) throw new Error('Name the saved view first.')
      const current = payload ?? { ...EMPTY_WORKSPACE }
      const existing = current.savedViews.find(
        (view) => view.name.toLowerCase() === trimmed.toLowerCase(),
      )
      const view: SavedView = existing
        ? { ...existing, name: trimmed, filters }
        : {
            id: crypto.randomUUID(),
            name: trimmed,
            createdAt: new Date().toISOString(),
            filters,
          }
      const savedViews = existing
        ? current.savedViews.map((candidate) => (candidate.id === existing.id ? view : candidate))
        : [...current.savedViews, view].slice(-20)
      await save({ ...current, savedViews })
      return view
    },
    [payload, save],
  )

  const deleteSavedView = useCallback(
    async (id: string): Promise<void> => {
      const current = payload ?? { ...EMPTY_WORKSPACE }
      await save({
        ...current,
        savedViews: current.savedViews.filter((view) => view.id !== id),
      })
    },
    [payload, save],
  )

  const saveEvidence = useCallback(
    async (evidence: EvidenceBundle | null, allowPlaintext = false): Promise<void> => {
      const current = payload ?? { ...EMPTY_WORKSPACE }
      if (evidence && !recordRef.current?.encryption && !allowPlaintext) {
        throw new Error('Encrypt the workspace before saving console or OneGate evidence.')
      }
      if (evidence) {
        const bytes = new TextEncoder().encode(JSON.stringify(evidence)).byteLength
        if (bytes > EVIDENCE_MAX_BUNDLE_BYTES) {
          throw new Error(
            `Evidence is ${(bytes / 1_000_000).toFixed(1)} MB; the workspace limit is ${(EVIDENCE_MAX_BUNDLE_BYTES / 1_000_000).toFixed(0)} MB.`,
          )
        }
      }
      await save({ ...current, evidence: evidence ?? undefined })
    },
    [payload, save],
  )

  const remove = useCallback(async (): Promise<void> => {
    if (!key) return
    try {
      await deleteWorkspace(key)
      passphraseRef.current = null
      recordRef.current = null
      setRecord(null)
      setPayload({ ...EMPTY_WORKSPACE })
      setStatus('ready')
      setError(null)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not delete the workspace.')
    }
  }, [key])

  return {
    status,
    record,
    payload,
    error,
    hasStoredWorkspace: record !== null,
    encrypted: Boolean(record?.encryption),
    save,
    saveUnencrypted,
    unlock,
    lock,
    saveAnnotation,
    saveSavedView,
    deleteSavedView,
    saveEvidence,
    remove,
  }
}

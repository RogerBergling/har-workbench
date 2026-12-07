import { useCallback, useEffect, useState } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument } from '../lib/har/types'
import {
  clearSnapshots,
  deleteSnapshot,
  listSnapshots,
  saveSnapshot,
  snapshotFromCapture,
} from '../lib/workspace/storage'
import type { RegressionSnapshot } from '../lib/workspace/types'

export interface SnapshotHook {
  snapshots: RegressionSnapshot[]
  loading: boolean
  error: string | null
  add: (document: HarDocument, analysis: Analysis, name?: string) => Promise<void>
  remove: (id: string) => Promise<void>
  clear: () => Promise<void>
}

export function useSnapshots(): SnapshotHook {
  const [snapshots, setSnapshots] = useState<RegressionSnapshot[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const refresh = useCallback(async (): Promise<void> => {
    try {
      const saved = await listSnapshots()
      setSnapshots(saved)
      setError(null)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not read regression snapshots.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    void listSnapshots()
      .then((saved) => {
        if (!cancelled) {
          setSnapshots(saved)
          setError(null)
        }
      })
      .catch((reason: unknown) => {
        if (!cancelled) {
          setError(reason instanceof Error ? reason.message : 'Could not read regression snapshots.')
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [])

  const add = useCallback(
    async (document: HarDocument, analysis: Analysis, name?: string): Promise<void> => {
      try {
        const snapshot = snapshotFromCapture(document, analysis, name ?? document.fileName)
        await saveSnapshot(snapshot)
        await refresh()
      } catch (reason) {
        const message = reason instanceof Error ? reason.message : 'Could not save snapshot.'
        setError(message)
        throw new Error(message)
      }
    },
    [refresh],
  )

  const remove = useCallback(
    async (id: string): Promise<void> => {
      await deleteSnapshot(id)
      await refresh()
    },
    [refresh],
  )

  const clear = useCallback(async (): Promise<void> => {
    await clearSnapshots()
    await refresh()
  }, [refresh])

  return { snapshots, loading, error, add, remove, clear }
}

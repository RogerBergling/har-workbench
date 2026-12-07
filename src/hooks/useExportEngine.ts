import { useCallback, useEffect, useRef } from 'react'
import type { Analysis } from '../lib/analysis/types'
import type { HarDocument } from '../lib/har/types'
import type { RedactionOptions } from '../lib/security/redact'
import {
  buildExportArtifact,
  type ExportArtifact,
  type ExportKind,
} from '../lib/exportActions'

interface Pending {
  resolve: (artifact: ExportArtifact) => void
  reject: (error: Error) => void
}

type WorkerMessage =
  | { type: 'ready' }
  | { type: 'result'; requestId: number; artifact: ExportArtifact }
  | { type: 'error'; requestId: number; message: string }

export function useExportEngine(
  document: HarDocument,
  analysis: Analysis,
  enabled: boolean,
): { run: (kind: ExportKind, options: Partial<RedactionOptions>) => Promise<ExportArtifact> } {
  const workerRef = useRef<Worker | null>(null)
  const pendingRef = useRef(new Map<number, Pending>())
  const requestIdRef = useRef(0)

  useEffect(() => {
    if (!enabled) return
    let worker: Worker
    try {
      worker = new Worker(new URL('../workers/export.worker.ts', import.meta.url), {
        type: 'module',
        name: 'har-export',
      })
    } catch {
      return
    }
    workerRef.current = worker
    worker.onmessage = (event: MessageEvent<WorkerMessage>) => {
      const message = event.data
      if (message.type === 'ready') return
      const pending = pendingRef.current.get(message.requestId)
      if (!pending) return
      pendingRef.current.delete(message.requestId)
      if (message.type === 'result') pending.resolve(message.artifact)
      else pending.reject(new Error(message.message))
    }
    worker.onerror = () => {
      for (const pending of pendingRef.current.values()) {
        pending.reject(new Error('The export worker failed.'))
      }
      pendingRef.current.clear()
    }
    worker.postMessage({ type: 'init', document, analysis })
    const pendingForCleanup = pendingRef.current
    return () => {
      worker.terminate()
      workerRef.current = null
      for (const pending of pendingForCleanup.values()) {
        pending.reject(new Error('Export worker closed.'))
      }
      pendingForCleanup.clear()
    }
  }, [document, analysis, enabled])

  return {
    run: useCallback(
      async (kind: ExportKind, options: Partial<RedactionOptions>): Promise<ExportArtifact> => {
        const worker = workerRef.current
        if (!worker) return buildExportArtifact(kind, document, analysis, options)
        const requestId = requestIdRef.current + 1
        requestIdRef.current = requestId
        return new Promise<ExportArtifact>((resolve, reject) => {
          pendingRef.current.set(requestId, { resolve, reject })
          try {
            worker.postMessage({ type: 'export', requestId, kind, options })
          } catch (error) {
            pendingRef.current.delete(requestId)
            reject(error instanceof Error ? error : new Error('Could not send export request.'))
          }
        })
      },
      [document, analysis],
    ),
  }
}

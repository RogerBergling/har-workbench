import { useCallback, useEffect, useRef, useState } from 'react'
import { HarParseError, parseHarFile } from '../lib/har/parse'
import type { HarDocument, ParseProgress } from '../lib/har/types'
import { MAX_ARCHIVE_BYTES, MAX_FILE_BYTES } from '../lib/har/types'
import { analyzeHar } from '../lib/analysis/analyze'
import type { Analysis } from '../lib/analysis/types'

export type HarWorkspaceState =
  | { status: 'idle' }
  | {
      status: 'loading'
      fileName: string
      fileSize: number
      progress: ParseProgress
    }
  | {
      status: 'error'
      fileName: string
      code: string
      message: string
    }
  | {
      status: 'ready'
      document: HarDocument
      analysis: Analysis
    }

interface WorkerProgressMessage {
  type: 'progress'
  requestId: number
  progress: ParseProgress
}
interface WorkerResultMessage {
  type: 'result'
  requestId: number
  document: HarDocument
  analysis: Analysis
}
interface WorkerErrorMessage {
  type: 'error'
  requestId: number
  code: string
  message: string
}
type WorkerMessage = WorkerProgressMessage | WorkerResultMessage | WorkerErrorMessage

const INITIAL_PROGRESS: ParseProgress = {
  stage: 'reading',
  message: 'Preparing the local parser',
  percent: 2,
}

export function useHarWorkspace(): {
  state: HarWorkspaceState
  loadFile: (file: File) => void
  reset: () => void
} {
  const [state, setState] = useState<HarWorkspaceState>({ status: 'idle' })
  const workerRef = useRef<Worker | null>(null)
  const requestIdRef = useRef(0)

  const terminateWorker = useCallback(() => {
    workerRef.current?.terminate()
    workerRef.current = null
  }, [])

  const fail = useCallback((fileName: string, code: string, message: string) => {
    setState({ status: 'error', fileName, code, message })
  }, [])

  const runFallback = useCallback(
    async (file: File, requestId: number) => {
      try {
        const document = await parseHarFile(
          {
            name: file.name,
            size: file.size,
            text: () => file.text(),
            stream: () => file.stream(),
          },
          (progress) => {
            if (requestIdRef.current !== requestId) return
            setState({
              status: 'loading',
              fileName: file.name,
              fileSize: file.size,
              progress,
            })
          },
        )
        if (requestIdRef.current !== requestId) return
        setState({
          status: 'loading',
          fileName: file.name,
          fileSize: file.size,
          progress: {
            stage: 'analyzing',
            message: 'Running statistics, diagnostics and security scans',
            percent: 94,
          },
        })
        const analysis = analyzeHar(document)
        if (requestIdRef.current !== requestId) return
        setState({ status: 'ready', document, analysis })
      } catch (error) {
        if (requestIdRef.current !== requestId) return
        const code = error instanceof HarParseError ? error.code : 'PARSE_FAILED'
        const message =
          error instanceof Error ? error.message : 'The HAR file could not be analyzed.'
        fail(file.name, code, message)
      }
    },
    [fail],
  )

  const loadFile = useCallback(
    (file: File) => {
      requestIdRef.current += 1
      const requestId = requestIdRef.current
      terminateWorker()

      if (
        (file.name.toLowerCase().endsWith('.zip') && file.size > MAX_ARCHIVE_BYTES) ||
        file.size > MAX_FILE_BYTES
      ) {
        fail(
          file.name,
          'FILE_TOO_LARGE',
          `This file is ${(file.size / 1024 / 1024).toFixed(1)} MiB. The streaming HAR limit is ${MAX_FILE_BYTES / 1024 / 1024} MiB and the ZIP archive limit is ${MAX_ARCHIVE_BYTES / 1024 / 1024} MiB.`,
        )
        return
      }

      setState({
        status: 'loading',
        fileName: file.name,
        fileSize: file.size,
        progress: INITIAL_PROGRESS,
      })

      if (typeof Worker === 'undefined') {
        void runFallback(file, requestId)
        return
      }

      let worker: Worker
      try {
        worker = new Worker(new URL('../workers/har.worker.ts', import.meta.url), {
          type: 'module',
          name: 'har-parser',
        })
      } catch {
        void runFallback(file, requestId)
        return
      }
      workerRef.current = worker

      worker.onmessage = (event: MessageEvent<WorkerMessage>) => {
        if (requestIdRef.current !== requestId) return
        const message = event.data
        if (message.type === 'progress') {
          setState({
            status: 'loading',
            fileName: file.name,
            fileSize: file.size,
            progress: message.progress,
          })
          return
        }
        if (message.type === 'result') {
          terminateWorker()
          setState({
            status: 'ready',
            document: message.document,
            analysis: message.analysis,
          })
          return
        }
        terminateWorker()
        fail(file.name, message.code, message.message)
      }

      worker.onerror = () => {
        if (requestIdRef.current !== requestId) return
        terminateWorker()
        void runFallback(file, requestId)
      }

      worker.postMessage({ type: 'parse', file, requestId })
    },
    [fail, runFallback, terminateWorker],
  )

  const reset = useCallback(() => {
    requestIdRef.current += 1
    terminateWorker()
    setState({ status: 'idle' })
  }, [terminateWorker])

  useEffect(() => {
    return () => {
      requestIdRef.current += 1
      workerRef.current?.terminate()
      workerRef.current = null
    }
  }, [])

  return { state, loadFile, reset }
}

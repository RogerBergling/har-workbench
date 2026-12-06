import { HarParseError, parseHarFile } from '../lib/har/parse'
import type { HarDocument, ParseProgress } from '../lib/har/types'

interface ParseRequest {
  type: 'parse'
  file: File
  requestId: number
}

type WorkerResponse =
  | { type: 'progress'; requestId: number; progress: ParseProgress }
  | { type: 'result'; requestId: number; document: HarDocument }
  | { type: 'error'; requestId: number; code: string; message: string }

const scope = self as unknown as DedicatedWorkerGlobalScope

scope.onmessage = (event: MessageEvent<ParseRequest>) => {
  const request = event.data
  if (!request || request.type !== 'parse') return
  const { file, requestId } = request

  const run = async (): Promise<void> => {
    try {
      const document = await parseHarFile(
        {
          name: file.name,
          size: file.size,
          text: () => file.text(),
        },
        (progress) => {
          scope.postMessage({
            type: 'progress',
            requestId,
            progress,
          } satisfies WorkerResponse)
        },
      )
      scope.postMessage({ type: 'result', requestId, document } satisfies WorkerResponse)
    } catch (error) {
      const code = error instanceof HarParseError ? error.code : 'PARSE_FAILED'
      const message =
        error instanceof Error ? error.message : 'The HAR file could not be analyzed.'
      scope.postMessage({
        type: 'error',
        requestId,
        code,
        message,
      } satisfies WorkerResponse)
    }
  }

  void run()
}

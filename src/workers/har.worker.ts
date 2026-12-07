import { HarParseError, parseHarFile } from '../lib/har/parse'
import type { HarDocument, ParseProgress } from '../lib/har/types'
import { MAX_ARCHIVE_BYTES } from '../lib/har/types'
import { analyzeHar } from '../lib/analysis/analyze'
import type { Analysis } from '../lib/analysis/types'
import { extractHarFromZip, isZipFile, ZipError } from '../lib/zip'

interface ParseRequest {
  type: 'parse'
  file: File
  requestId: number
}

type WorkerResponse =
  | { type: 'progress'; requestId: number; progress: ParseProgress }
  | { type: 'result'; requestId: number; document: HarDocument; analysis: Analysis }
  | { type: 'error'; requestId: number; code: string; message: string }

const scope = self as unknown as DedicatedWorkerGlobalScope

scope.onmessage = (event: MessageEvent<ParseRequest>) => {
  const request = event.data
  if (!request || request.type !== 'parse') return
  const { file, requestId } = request

  const run = async (): Promise<void> => {
    try {
      let inputFile = file
      const progress = (value: ParseProgress): void => {
        scope.postMessage({ type: 'progress', requestId, progress: value } satisfies WorkerResponse)
      }
      if (await isZipFile(file)) {
        if (file.size > MAX_ARCHIVE_BYTES) {
          throw new Error(
            `The ZIP archive is ${(file.size / 1024 / 1024).toFixed(1)} MiB; the archive limit is ${MAX_ARCHIVE_BYTES / 1024 / 1024} MiB.`,
          )
        }
        progress({
          stage: 'reading',
          message: 'Extracting HAR from ZIP archive',
          percent: 5,
        })
        inputFile = (await extractHarFromZip(file)).file
      }
      const document = await parseHarFile(
        {
          name: inputFile.name,
          size: inputFile.size,
          text: () => inputFile.text(),
          stream: () => inputFile.stream(),
        },
        progress,
      )
      progress({
        stage: 'analyzing',
        message: 'Running statistics, diagnostics and security scans',
        percent: 94,
      })
      const analysis = analyzeHar(document)
      scope.postMessage({ type: 'result', requestId, document, analysis } satisfies WorkerResponse)
    } catch (error) {
      const code =
        error instanceof HarParseError
          ? error.code
          : error instanceof ZipError
            ? 'ZIP_INVALID'
            : 'PARSE_FAILED'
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

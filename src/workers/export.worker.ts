import type { Analysis } from '../lib/analysis/types'
import type { HarDocument } from '../lib/har/types'
import type { RedactionOptions } from '../lib/security/redact'
import {
  buildExportArtifact,
  type ExportArtifact,
  type ExportKind,
} from '../lib/exportActions'

type ExportRequest =
  | { type: 'init'; document: HarDocument; analysis: Analysis }
  | {
      type: 'export'
      requestId: number
      kind: ExportKind
      options: Partial<RedactionOptions>
    }

type ExportResponse =
  | { type: 'ready' }
  | { type: 'result'; requestId: number; artifact: ExportArtifact }
  | { type: 'error'; requestId: number; message: string }

const scope = self as unknown as DedicatedWorkerGlobalScope
let document: HarDocument | null = null
let analysis: Analysis | null = null

scope.onmessage = (event: MessageEvent<ExportRequest>) => {
  const request = event.data
  if (!request) return
  if (request.type === 'init') {
    document = request.document
    analysis = request.analysis
    scope.postMessage({ type: 'ready' } satisfies ExportResponse)
    return
  }
  if (request.type !== 'export' || !document || !analysis) return
  const currentDocument = document
  const currentAnalysis = analysis
  void buildExportArtifact(request.kind, currentDocument, currentAnalysis, request.options)
    .then((artifact) => {
      scope.postMessage({
        type: 'result',
        requestId: request.requestId,
        artifact,
      } satisfies ExportResponse)
    })
    .catch((error: unknown) => {
      scope.postMessage({
        type: 'error',
        requestId: request.requestId,
        message: error instanceof Error ? error.message : 'Export generation failed.',
      } satisfies ExportResponse)
    })
}

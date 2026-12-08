import type { EvidenceBundle } from '../evidence/types'

export type SavedStatusFilter = 'all' | 'errors' | '2xx' | '3xx' | '4xx' | '5xx' | 'failed'
export type SavedSortMode = 'start-asc' | 'duration-desc' | 'size-desc' | 'status-asc' | 'url-asc'

export interface SavedViewFilters {
  query: string
  statusFilter: SavedStatusFilter
  typeFilter: string
  pageFilter: string
  sortMode: SavedSortMode
  thirdPartyOnly: boolean
  cachedOnly: boolean
  slowOnly: boolean
}

export interface SavedView {
  id: string
  name: string
  createdAt: string
  filters: SavedViewFilters
}

export interface WorkspacePayload {
  name: string
  tags: string[]
  notes: string
  annotations: Record<string, string>
  savedViews: SavedView[]
  evidence?: EvidenceBundle
}

export interface EncryptedWorkspace {
  salt: string
  iv: string
  ciphertext: string
  iterations: number
}

export interface StoredWorkspace {
  captureKey: string
  fileName: string
  fileSize: number
  entryCount: number
  createdAt: string
  updatedAt: string
  payload?: WorkspacePayload
  encryption?: EncryptedWorkspace
}

export interface RegressionSnapshot {
  id: string
  name: string
  createdAt: string
  fileName: string
  requestCount: number
  transferredBytes: number
  contentBytes: number
  p95DurationMs: number
  p95TtfbMs: number
  errorRate: number
  cacheHitRate: number
  thirdPartyRatio: number
  overallScore: number
  securityScore: number
  criticalFindings: number
  warningFindings: number
}

export const EMPTY_WORKSPACE: WorkspacePayload = {
  name: '',
  tags: [],
  notes: '',
  annotations: {},
  savedViews: [],
}

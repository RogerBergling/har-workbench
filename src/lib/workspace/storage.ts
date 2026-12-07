import type { Analysis } from '../analysis/types'
import type { HarDocument } from '../har/types'
import type { RegressionSnapshot, StoredWorkspace } from './types'

const DB_NAME = 'har-workbench'
const DB_VERSION = 1
const WORKSPACES = 'workspaces'
const SNAPSHOTS = 'snapshots'
const SNAPSHOT_RETENTION_DAYS = 90

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB is unavailable in this browser.'))
      return
    }
    const request = indexedDB.open(DB_NAME, DB_VERSION)
    request.onupgradeneeded = () => {
      const database = request.result
      if (!database.objectStoreNames.contains(WORKSPACES)) {
        database.createObjectStore(WORKSPACES, { keyPath: 'captureKey' })
      }
      if (!database.objectStoreNames.contains(SNAPSHOTS)) {
        database.createObjectStore(SNAPSHOTS, { keyPath: 'id' })
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('Could not open local storage.'))
  })
}

function requestToPromise<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('IndexedDB request failed.'))
  })
}

async function transaction<T>(
  stores: string[],
  mode: IDBTransactionMode,
  run: (transaction: IDBTransaction) => Promise<T> | T,
): Promise<T> {
  const database = await openDatabase()
  try {
    const tx = database.transaction(stores, mode)
    const completion = new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed.'))
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted.'))
    })
    const result = await run(tx)
    await completion
    return result
  } finally {
    database.close()
  }
}

function fnv1a(value: string): string {
  let hash = 0x811c9dc5
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193)
  }
  return (hash >>> 0).toString(16).padStart(8, '0')
}

export function captureKey(document: HarDocument): string {
  const first = document.entries[0]
  const last = document.entries[document.entries.length - 1]
  return fnv1a(
    [
      document.fileName,
      String(document.fileSize),
      String(document.entries.length),
      first?.method ?? '',
      first?.url ?? '',
      first?.startedDateTime ?? '',
      last?.url ?? '',
      last?.startedDateTime ?? '',
    ].join('|'),
  )
}

export async function loadWorkspace(key: string): Promise<StoredWorkspace | null> {
  return transaction([WORKSPACES], 'readonly', async (tx) => {
    const result = await requestToPromise<StoredWorkspace | undefined>(
      tx.objectStore(WORKSPACES).get(key),
    )
    return result ?? null
  })
}

export async function saveWorkspace(record: StoredWorkspace): Promise<void> {
  await transaction([WORKSPACES], 'readwrite', async (tx) => {
    await requestToPromise(tx.objectStore(WORKSPACES).put(record))
  })
}

export async function deleteWorkspace(key: string): Promise<void> {
  await transaction([WORKSPACES], 'readwrite', async (tx) => {
    await requestToPromise(tx.objectStore(WORKSPACES).delete(key))
  })
}

export async function clearAllLocalData(): Promise<void> {
  await transaction([WORKSPACES, SNAPSHOTS], 'readwrite', async (tx) => {
    await requestToPromise(tx.objectStore(WORKSPACES).clear())
    await requestToPromise(tx.objectStore(SNAPSHOTS).clear())
  })
}

export function snapshotFromCapture(
  document: HarDocument,
  analysis: Analysis,
  name: string,
): RegressionSnapshot {
  return {
    id: crypto.randomUUID(),
    name: name.trim() || document.fileName,
    createdAt: new Date().toISOString(),
    fileName: document.fileName,
    requestCount: analysis.summary.requestCount,
    transferredBytes: analysis.summary.transferredBytes,
    contentBytes: analysis.summary.contentBytes,
    p95DurationMs: analysis.summary.p95DurationMs,
    p95TtfbMs: analysis.summary.p95TtfbMs,
    errorRate: analysis.summary.errorRate,
    cacheHitRate: analysis.summary.cacheHitRate,
    thirdPartyRatio: analysis.summary.thirdPartyRatio,
    overallScore: analysis.scores.overall,
    securityScore: analysis.scores.security,
    criticalFindings: analysis.findings.filter((finding) => finding.severity === 'critical').length,
    warningFindings: analysis.findings.filter((finding) => finding.severity === 'warning').length,
  }
}

export async function listSnapshots(): Promise<RegressionSnapshot[]> {
  await pruneSnapshots()
  return transaction([SNAPSHOTS], 'readonly', async (tx) => {
    const result = await requestToPromise<RegressionSnapshot[]>(tx.objectStore(SNAPSHOTS).getAll())
    return result.sort((a, b) => b.createdAt.localeCompare(a.createdAt))
  })
}

export async function saveSnapshot(snapshot: RegressionSnapshot): Promise<void> {
  await transaction([SNAPSHOTS], 'readwrite', async (tx) => {
    await requestToPromise(tx.objectStore(SNAPSHOTS).put(snapshot))
  })
}

export async function deleteSnapshot(id: string): Promise<void> {
  await transaction([SNAPSHOTS], 'readwrite', async (tx) => {
    await requestToPromise(tx.objectStore(SNAPSHOTS).delete(id))
  })
}

export async function clearSnapshots(): Promise<void> {
  await transaction([SNAPSHOTS], 'readwrite', async (tx) => {
    await requestToPromise(tx.objectStore(SNAPSHOTS).clear())
  })
}

export async function pruneSnapshots(days = SNAPSHOT_RETENTION_DAYS): Promise<void> {
  const cutoff = Date.now() - days * 24 * 60 * 60 * 1000
  await transaction([SNAPSHOTS], 'readwrite', async (tx) => {
    const snapshots = await requestToPromise<RegressionSnapshot[]>(tx.objectStore(SNAPSHOTS).getAll())
    for (const snapshot of snapshots) {
      if (Date.parse(snapshot.createdAt) < cutoff) {
        await requestToPromise(tx.objectStore(SNAPSHOTS).delete(snapshot.id))
      }
    }
  })
}

export const SNAPSHOT_RETENTION = SNAPSHOT_RETENTION_DAYS

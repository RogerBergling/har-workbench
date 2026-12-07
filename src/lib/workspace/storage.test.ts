import 'fake-indexeddb/auto'
import { beforeEach, describe, expect, it } from 'vitest'
import {
  captureKey,
  clearAllLocalData,
  clearSnapshots,
  deleteSnapshot,
  deleteWorkspace,
  listSnapshots,
  loadWorkspace,
  pruneSnapshots,
  saveSnapshot,
  saveWorkspace,
} from './storage'
import type { RegressionSnapshot, StoredWorkspace } from './types'
import { makeRawEntry, makeRawHar, parseHar } from '../../test/fixtures'

function snapshot(id: string, createdAt: string): RegressionSnapshot {
  return {
    id,
    name: id,
    createdAt,
    fileName: 'fixture.har',
    requestCount: 1,
    transferredBytes: 1,
    contentBytes: 1,
    p95DurationMs: 1,
    p95TtfbMs: 1,
    errorRate: 0,
    cacheHitRate: 0,
    thirdPartyRatio: 0,
    overallScore: 100,
    securityScore: 100,
    criticalFindings: 0,
    warningFindings: 0,
  }
}

describe('workspace storage', () => {
  beforeEach(async () => {
    await clearAllLocalData()
  })

  it('computes a stable capture key', async () => {
    const document = await parseHar(makeRawHar([makeRawEntry()]))
    expect(captureKey(document)).toBe(captureKey(document))
    expect(captureKey(document)).toMatch(/^[0-9a-f]{8}$/)
  })

  it('saves, loads and deletes a workspace record', async () => {
    const key = `test-${crypto.randomUUID()}`
    const record: StoredWorkspace = {
      captureKey: key,
      fileName: 'fixture.har',
      fileSize: 100,
      entryCount: 1,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      payload: { name: 'One', tags: ['a'], notes: 'note', annotations: { '0': 'zero' }, savedViews: [] },
    }
    await saveWorkspace(record)
    await expect(loadWorkspace(key)).resolves.toMatchObject({ fileName: 'fixture.har', payload: record.payload })
    await deleteWorkspace(key)
    await expect(loadWorkspace(key)).resolves.toBeNull()
  })

  it('persists, lists, removes and prunes snapshots', async () => {
    const old = snapshot('old', new Date(Date.now() - 100 * 24 * 60 * 60 * 1000).toISOString())
    const fresh = snapshot('fresh', new Date().toISOString())
    await saveSnapshot(old)
    await saveSnapshot(fresh)
    await pruneSnapshots(90)
    const listed = await listSnapshots()
    expect(listed.map((item) => item.id)).toEqual(['fresh'])
    await deleteSnapshot('fresh')
    await expect(listSnapshots()).resolves.toEqual([])
    await saveSnapshot(fresh)
    await clearSnapshots()
    await expect(listSnapshots()).resolves.toEqual([])
  })
})

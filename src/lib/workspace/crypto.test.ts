import { describe, expect, it } from 'vitest'
import { decryptWorkspace, encryptWorkspace } from './crypto'
import { EMPTY_WORKSPACE } from './types'

describe('workspace encryption', () => {
  it('round-trips notes and annotations through AES-GCM', async () => {
    const payload = {
      ...EMPTY_WORKSPACE,
      name: 'Checkout incident',
      tags: ['checkout', 'fixture'],
      notes: 'sensitive investigation note',
      annotations: { '3': 'session cookie looked stale' },
      savedViews: [
        {
          id: 'view-1',
          name: 'Slow checkout',
          createdAt: '2026-01-01T00:00:00.000Z',
          filters: {
            query: 'checkout',
            statusFilter: '5xx' as const,
            typeFilter: 'xhr',
            pageFilter: 'all',
            sortMode: 'duration-desc' as const,
            thirdPartyOnly: false,
            cachedOnly: false,
            slowOnly: true,
          },
        },
      ],
    }
    const encrypted = await encryptWorkspace(payload, 'correct horse battery staple')
    expect(JSON.stringify(encrypted)).not.toContain('sensitive investigation note')
    await expect(decryptWorkspace(encrypted, 'correct horse battery staple')).resolves.toEqual(payload)
  })

  it('rejects short passphrases and wrong passphrases', async () => {
    await expect(encryptWorkspace(EMPTY_WORKSPACE, 'short')).rejects.toThrow(/at least 8/)
    const encrypted = await encryptWorkspace({ ...EMPTY_WORKSPACE, notes: 'private' }, 'long-enough-passphrase')
    await expect(decryptWorkspace(encrypted, 'wrong-passphrase')).rejects.toThrow(/incorrect/)
  })
})

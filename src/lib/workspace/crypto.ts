import type {
  EncryptedWorkspace,
  SavedSortMode,
  SavedStatusFilter,
  SavedView,
  WorkspacePayload,
} from './types'
import { sanitizeEvidenceBundle } from '../evidence/sanitize'

const ITERATIONS = 150_000
const SALT_BYTES = 16
const IV_BYTES = 12

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

const STATUS_FILTERS: SavedStatusFilter[] = ['all', 'errors', '2xx', '3xx', '4xx', '5xx', 'failed']
const SORT_MODES: SavedSortMode[] = ['start-asc', 'duration-desc', 'size-desc', 'status-asc', 'url-asc']

function asString(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function asBoolean(value: unknown): boolean {
  return value === true
}

/** Workspace data is untrusted after decryption/import; keep only known view shapes. */
function sanitizeSavedViews(value: unknown): SavedView[] {
  if (!Array.isArray(value)) return []
  return value.slice(0, 20).flatMap((item): SavedView[] => {
    if (typeof item !== 'object' || item === null) return []
    const record = item as Record<string, unknown>
    const filters =
      typeof record.filters === 'object' && record.filters !== null
        ? (record.filters as Record<string, unknown>)
        : {}
    const name = asString(record.name).trim().slice(0, 120)
    if (!name) return []
    const statusFilter = STATUS_FILTERS.includes(filters.statusFilter as SavedStatusFilter)
      ? (filters.statusFilter as SavedStatusFilter)
      : 'all'
    const sortMode = SORT_MODES.includes(filters.sortMode as SavedSortMode)
      ? (filters.sortMode as SavedSortMode)
      : 'start-asc'
    return [
      {
        id: asString(record.id) || crypto.randomUUID(),
        name,
        createdAt: asString(record.createdAt) || new Date().toISOString(),
        filters: {
          query: asString(filters.query).slice(0, 500),
          statusFilter,
          typeFilter: asString(filters.typeFilter) || 'all',
          pageFilter: asString(filters.pageFilter) || 'all',
          sortMode,
          thirdPartyOnly: asBoolean(filters.thirdPartyOnly),
          cachedOnly: asBoolean(filters.cachedOnly),
          slowOnly: asBoolean(filters.slowOnly),
        },
      },
    ]
  })
}

async function deriveKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  )
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: ITERATIONS,
      hash: 'SHA-256',
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

export async function encryptWorkspace(
  payload: WorkspacePayload,
  passphrase: string,
): Promise<EncryptedWorkspace> {
  if (passphrase.length < 8) throw new Error('The workspace passphrase must be at least 8 characters.')
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES))
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES))
  const key = await deriveKey(passphrase, salt)
  const plaintext = new TextEncoder().encode(JSON.stringify(payload))
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    plaintext,
  )
  return {
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    iterations: ITERATIONS,
  }
}

export async function decryptWorkspace(
  encrypted: EncryptedWorkspace,
  passphrase: string,
): Promise<WorkspacePayload> {
  const salt = base64ToBytes(encrypted.salt)
  const iv = base64ToBytes(encrypted.iv)
  const ciphertext = base64ToBytes(encrypted.ciphertext)
  const key = await deriveKey(passphrase, salt)
  let plaintext: ArrayBuffer
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      key,
      ciphertext as BufferSource,
    )
  } catch {
    throw new Error('The passphrase is incorrect or the workspace is corrupted.')
  }
  const parsed = JSON.parse(new TextDecoder().decode(plaintext)) as unknown
  if (typeof parsed !== 'object' || parsed === null) {
    throw new Error('The decrypted workspace is invalid.')
  }
  const record = parsed as Partial<WorkspacePayload>
  return {
    name: typeof record.name === 'string' ? record.name : '',
    tags: Array.isArray(record.tags) ? record.tags.filter((tag): tag is string => typeof tag === 'string') : [],
    notes: typeof record.notes === 'string' ? record.notes : '',
    annotations:
      typeof record.annotations === 'object' && record.annotations !== null
        ? Object.fromEntries(
            Object.entries(record.annotations).filter(
              (entry): entry is [string, string] => typeof entry[1] === 'string',
            ),
          )
        : {},
    savedViews: sanitizeSavedViews(record.savedViews),
    evidence: sanitizeEvidenceBundle(record.evidence),
  }
}

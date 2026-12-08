const FNV_OFFSET = 0x811c9dc5
const FNV_PRIME = 0x01000193

/** Stable id so imported evidence keeps the same identity across sessions. */
export function stableEvidenceId(prefix: string, value: string): string {
  let hash = FNV_OFFSET
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i)
    hash = Math.imul(hash, FNV_PRIME)
  }
  return `${prefix}-${(hash >>> 0).toString(16).padStart(8, '0')}`
}

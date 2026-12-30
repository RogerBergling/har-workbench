import { MAX_FILE_BYTES } from './har/types'

const EOCD_SIGNATURE = 0x06054b50
const CENTRAL_SIGNATURE = 0x02014b50
const LOCAL_SIGNATURE = 0x04034b50

export class ZipError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ZipError'
  }
}

interface ZipEntry {
  name: string
  method: number
  compressedSize: number
  uncompressedSize: number
  localOffset: number
  encrypted: boolean
}

export async function isZipFile(blob: Blob): Promise<boolean> {
  if (blob.size < 4) return false
  const prefix = new Uint8Array(await blob.slice(0, 4).arrayBuffer())
  return (
    prefix[0] === 0x50 &&
    prefix[1] === 0x4b &&
    (prefix[2] === 0x03 || prefix[2] === 0x05) &&
    (prefix[3] === 0x04 || prefix[3] === 0x06)
  )
}

async function findEocd(blob: Blob): Promise<{ tailOffset: number; centralOffset: number; centralSize: number; count: number }> {
  if (blob.size < 22) throw new ZipError('The ZIP file is too small to contain a central directory.')
  const tailLength = Math.min(blob.size, 65_557)
  const tailOffset = blob.size - tailLength
  const bytes = new Uint8Array(await blob.slice(tailOffset).arrayBuffer())
  const view = new DataView(bytes.buffer)
  for (let index = bytes.length - 22; index >= 0; index -= 1) {
    if (view.getUint32(index, true) !== EOCD_SIGNATURE) continue
    const commentLength = view.getUint16(index + 20, true)
    if (index + 22 + commentLength > bytes.length) continue
    const totalEntries = view.getUint16(index + 10, true)
    const centralSize = view.getUint32(index + 12, true)
    const centralOffset = view.getUint32(index + 16, true)
    if (totalEntries === 0xffff || centralSize === 0xffffffff || centralOffset === 0xffffffff) {
      throw new ZipError('ZIP64 archives are not supported by this browser importer.')
    }
    if (totalEntries === 0) throw new ZipError('The ZIP archive contains no files.')
    return { tailOffset, centralOffset, centralSize, count: totalEntries }
  }
  throw new ZipError('No ZIP end-of-central-directory record was found.')
}

function parseCentralDirectory(bytes: Uint8Array, count: number): ZipEntry[] {
  const view = new DataView(bytes.buffer)
  const entries: ZipEntry[] = []
  let offset = 0
  for (let index = 0; index < count; index += 1) {
    if (offset + 46 > bytes.length) throw new ZipError('The ZIP central directory is truncated.')
    if (view.getUint32(offset, true) !== CENTRAL_SIGNATURE) {
      throw new ZipError('Invalid ZIP central-directory entry signature.')
    }
    const flags = view.getUint16(offset + 8, true)
    const method = view.getUint16(offset + 10, true)
    const compressedSize = view.getUint32(offset + 20, true)
    const uncompressedSize = view.getUint32(offset + 24, true)
    const nameLength = view.getUint16(offset + 28, true)
    const extraLength = view.getUint16(offset + 30, true)
    const commentLength = view.getUint16(offset + 32, true)
    const localOffset = view.getUint32(offset + 42, true)
    const nameStart = offset + 46
    const nameEnd = nameStart + nameLength
    if (nameEnd > bytes.length) throw new ZipError('The ZIP filename record is truncated.')
    const name = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(nameStart, nameEnd))
    entries.push({
      name,
      method,
      compressedSize,
      uncompressedSize,
      localOffset,
      encrypted: (flags & 0x1) !== 0,
    })
    offset = nameEnd + extraLength + commentLength
  }
  return entries
}

async function extractEntry(blob: Blob, entry: ZipEntry): Promise<Blob> {
  if (entry.encrypted) throw new ZipError('Encrypted ZIP entries are not supported.')
  if (entry.uncompressedSize > MAX_FILE_BYTES) {
    throw new ZipError(
      `The selected ZIP entry expands to ${(entry.uncompressedSize / 1024 / 1024).toFixed(1)} MiB, above the ${MAX_FILE_BYTES / 1024 / 1024} MiB streaming limit.`,
    )
  }
  if (entry.localOffset + 30 > blob.size) throw new ZipError('A ZIP local header points outside the archive.')
  const header = new Uint8Array(
    await blob.slice(entry.localOffset, entry.localOffset + 30).arrayBuffer(),
  )
  const view = new DataView(header.buffer)
  if (view.getUint32(0, true) !== LOCAL_SIGNATURE) {
    throw new ZipError('Invalid ZIP local-file header signature.')
  }
  const nameLength = view.getUint16(26, true)
  const extraLength = view.getUint16(28, true)
  const dataStart = entry.localOffset + 30 + nameLength + extraLength
  const dataEnd = dataStart + entry.compressedSize
  if (dataEnd > blob.size) throw new ZipError('A ZIP entry points outside the archive.')
  const compressed = blob.slice(dataStart, dataEnd)
  if (entry.method === 0) {
    return compressed
  }
  if (entry.method === 8) {
    try {
      const inflated = compressed
        .stream()
        .pipeThrough(new DecompressionStream('deflate-raw'))
      const output = await new Response(inflated).blob()
      if (output.size > MAX_FILE_BYTES) {
        throw new ZipError(`The decompressed HAR entry exceeds the ${(MAX_FILE_BYTES / (1024 * 1024 * 1024)).toFixed(1)} GiB streaming limit.`)
      }
      return output
    } catch (error) {
      if (error instanceof ZipError) throw error
      throw new ZipError('The browser could not decompress the deflated HAR entry.')
    }
  }
  throw new ZipError(`Unsupported ZIP compression method ${entry.method}. Only store and deflate are supported.`)
}

export interface ExtractedHar {
  file: File
  entryName: string
  originalArchiveSize: number
}

export async function extractHarFromZip(blob: Blob): Promise<ExtractedHar> {
  const eocd = await findEocd(blob)
  const centralBytes = new Uint8Array(
    await blob.slice(eocd.centralOffset, eocd.centralOffset + eocd.centralSize).arrayBuffer(),
  )
  const entries = parseCentralDirectory(centralBytes, eocd.count)
  const candidates = entries
    .filter((entry) => !entry.name.endsWith('/') && /\.(?:har|json)$/i.test(entry.name))
    .sort((a, b) => b.uncompressedSize - a.uncompressedSize)
  const selected = candidates[0]
  if (!selected) {
    throw new ZipError('No .har or .json file was found inside the ZIP archive.')
  }
  const extracted = await extractEntry(blob, selected)
  const shortName = selected.name.split('/').pop() || 'capture.har'
  return {
    file: new File([extracted], shortName, { type: 'application/json' }),
    entryName: selected.name,
    originalArchiveSize: blob.size,
  }
}

import { describe, expect, it } from 'vitest'
import { HarParseError, parseHarFile, parseHarStreaming } from './parse'
import minimal from '../../test/corpus/minimal.har.json'
import malformed from '../../test/corpus/malformed.har.json'
import empty from '../../test/corpus/empty.har.json'
import base64 from '../../test/corpus/base64.har.json'

function input(value: unknown, name = 'corpus.har') {
  const text = JSON.stringify(value)
  return { name, size: new TextEncoder().encode(text).length, text: async () => text }
}

describe('HAR corpus', () => {
  it('parses a minimal capture', async () => {
    const document = await parseHarFile(input(minimal))
    expect(document.entries).toHaveLength(1)
    expect(document.entries[0]?.status).toBe(200)
  })

  it('normalizes malformed fields and keeps usable entries', async () => {
    const document = await parseHarFile(input(malformed))
    expect(document.entries).toHaveLength(2)
    expect(document.entries[0]?.status).toBe(0)
    expect(document.entries[0]?.failed).toBe(true)
    expect(document.entries[0]?.sizes.transferBytes).toBe(0)
    expect(document.warnings.some((warning) => warning.code === 'INVALID_ENTRIES')).toBe(true)
  })

  it('rejects an empty entries array', async () => {
    await expect(parseHarFile(input(empty))).rejects.toMatchObject({ code: 'NO_ENTRIES' })
  })

  it('preserves base64 bodies and page metadata', async () => {
    const document = await parseHarFile(input(base64))
    expect(document.entries[0]?.request.postData?.encoding).toBe('base64')
    expect(document.entries[0]?.response.content.encoding).toBe('base64')
    expect(document.entries[0]?.response.content.kind).toBe('binary')
    expect(document.pages[0]?.title).toBe('Base64 page')
  })

  it('streams the corpus across chunk boundaries', async () => {
    const value = JSON.stringify(minimal)
    const bytes = new TextEncoder().encode(value)
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        for (let offset = 0; offset < bytes.length; offset += 11) {
          controller.enqueue(bytes.slice(offset, offset + 11))
        }
        controller.close()
      },
    })
    const document = await parseHarStreaming({
      name: 'stream.har',
      size: bytes.length,
      text: async () => value,
      stream: () => stream,
    })
    expect(document.entries).toHaveLength(1)
  })

  it('wraps unknown parser failures in a HarParseError', async () => {
    await expect(
      parseHarFile({ name: 'x', size: 2, text: async () => '[]' }),
    ).rejects.toBeInstanceOf(HarParseError)
  })
})

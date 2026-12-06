import { describe, expect, it } from 'vitest'
import { parseHarStreaming } from './parse'
import { extractHarFromZip, isZipFile } from '../zip'
import { makeRawEntry, makeRawHar } from '../../test/fixtures'

function streamOfChunks(text: string, chunkSize: number): ReadableStream<Uint8Array> {
  const bytes = new TextEncoder().encode(text)
  let offset = 0
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.length) {
        controller.close()
        return
      }
      controller.enqueue(bytes.slice(offset, offset + chunkSize))
      offset += chunkSize
    },
  })
}

const ZIP_DEFLATED_BASE64 =
  'UEsDBBQAAAAIAJCthl03w5NwowEAAF0DAAALAAAAY2FwdHVyZS5oYXKVU01P3DAQ/Ssrn9nEXj4Oe6vaqqAigUrgAFpVbjzdWHXsYM8Cyyr/vTN26EIPVJVyyHy8mfdeJjvhwlosZzvxADHZ4OldqGohDmaijaAxxFz1ugcuPdthjpCQ668RYqTEoNeQKLzbiYQ6IphPGqGxBbqQi5O5VPQ0Ui7zU0kpb3mUNdzB+O+KY7ToMujWDgMYMQ2nUdavU2YU/HnQDFNSjuOKOsBjtC8EuD3Cz7dj/5MVlh4l6T3C/YZ18+oesAuZ8ZfPDTduouOoQxzSsq7hSfeDg6oNfc1lzt/szTptmss6O9yBNpRnxiygDeHXJIBDWhi3V6TJr19SE+DKPhdizOxHMNspIcfMNA3BJ8hUSTFueOIi95awgScWIi6+vsvuLzqvyO7v4WPwSL7Pm+0A+Sa02+QC0o66w96JsUjLfYXTxF5RvieLM/YN5KAE2VNwLsweQ3RGFHXGRmjx+ts5l8W/TVGKca1uu2zJWD7snztK4PMVUfpRW955nNe0YB8YcMSABJGu/ezygzFkbyqHc1jJSqnDShWzvCda+/9hNY6/AVBLAQIUAxQAAAAIAJCthl03w5NwowEAAF0DAAALAAAAAAAAAAAAAACAAQAAAABjYXB0dXJlLmhhclBLBQYAAAAAAQABADkAAADMAQAAAAA='

describe('streaming HAR parser and ZIP import', () => {
  it('parses entries and page metadata across small chunks', async () => {
    const har = makeRawHar([
      makeRawEntry({ url: 'https://example.com/', startedOffset: 0 }),
      makeRawEntry({
        url: 'https://cdn.other.test/app.js',
        resourceType: 'script',
        mimeType: 'application/javascript',
        responseText: 'app()',
        startedOffset: 50,
      }),
    ])
    const text = JSON.stringify(har)
    const document = await parseHarStreaming({
      name: 'stream.har',
      size: new TextEncoder().encode(text).length,
      text: async () => text,
      stream: () => streamOfChunks(text, 7),
    })
    expect(document.entries).toHaveLength(2)
    expect(document.pages[0]?.title).toBe('Example')
    expect(document.primaryOrigin).toBe('https://example.com')
    expect(document.entries[1]?.thirdParty).toBe(true)
    expect(document.warnings.some((warning) => warning.code === 'STREAMING_PAGES')).toBe(false)
  })

  it('detects a truncated entries array', async () => {
    const text = '{"log":{"version":"1.2","creator":{"name":"x"},"entries":[{"request":'
    await expect(
      parseHarStreaming({
        name: 'truncated.har',
        size: text.length,
        text: async () => text,
        stream: () => streamOfChunks(text, 5),
      }),
    ).rejects.toMatchObject({ code: 'INVALID_JSON' })
  })

  it('extracts a deflated HAR from a ZIP archive', async () => {
    const bytes = Uint8Array.from(atob(ZIP_DEFLATED_BASE64), (char) => char.charCodeAt(0))
    const blob = new Blob([bytes])
    expect(await isZipFile(blob)).toBe(true)
    const extracted = await extractHarFromZip(blob)
    expect(extracted.file.name).toBe('capture.har')
    const text = await extracted.file.text()
    expect(text).toContain('"hello world"')
    expect(extracted.entryName).toBe('capture.har')
  })
})

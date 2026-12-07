import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { parseHarFile, HarParseError } from './har/parse'
import { diffJsonTexts } from './bodyDiff'
import { extractHarFromZip, isZipFile, ZipError } from './zip'

describe('fuzz and property checks', () => {
  it('never throws an untyped error from arbitrary JSON-like input', async () => {
    await fc.assert(
      fc.asyncProperty(fc.string({ maxLength: 4000 }), async (value) => {
        const text = value
        try {
          await parseHarFile({
            name: 'fuzz.har',
            size: new TextEncoder().encode(text).length,
            text: async () => text,
          })
        } catch (error) {
          expect(error).toBeInstanceOf(HarParseError)
        }
      }),
      { numRuns: 60 },
    )
  })

  it('redacts arbitrary JSON text without throwing', () => {
    fc.assert(
      fc.property(fc.jsonValue(), fc.jsonValue(), (before, after) => {
        const diff = diffJsonTexts(JSON.stringify(before), JSON.stringify(after))
        expect(diff === null || typeof diff === 'object').toBe(true)
      }),
      { numRuns: 80 },
    )
  })

  it('handles arbitrary ZIP bytes as a controlled error', async () => {
    await fc.assert(
      fc.asyncProperty(fc.uint8Array({ maxLength: 600 }), async (bytes) => {
        const blob = new Blob([bytes])
        expect(typeof (await isZipFile(blob))).toBe('boolean')
        try {
          await extractHarFromZip(blob)
        } catch (error) {
          expect(error).toBeInstanceOf(ZipError)
        }
      }),
      { numRuns: 40 },
    )
  })
})

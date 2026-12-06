import type { BodyKind, NormalizedContent, NormalizedPostData } from './har/types'
import { isTextMimeType } from './http'
import { decodeBase64ToText } from './url'

export function bodyKindFromMime(
  mimeType: string,
  text: string | null,
  base64: boolean,
): BodyKind {
  const mime = mimeType.toLowerCase().split(';')[0]?.trim() ?? ''
  if (base64 && !isTextMimeType(mime)) return (text ?? '').length > 0 ? 'binary' : 'empty'
  if (mime === 'application/json' || mime.endsWith('+json')) return 'json'
  if (mime === 'application/xml' || mime.endsWith('+xml')) return 'xml'
  if (mime === 'text/html' || mime === 'application/xhtml+xml') return 'html'
  if (mime === 'text/css') return 'css'
  if (mime.includes('javascript') || mime === 'application/ecmascript') return 'javascript'
  if (mime === 'application/x-www-form-urlencoded') return 'form'
  if (mime === 'application/graphql') return 'graphql'
  if (mime.startsWith('text/')) return 'text'
  if (text && text.length > 0) {
    const trimmed = text.trimStart()
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json'
    if (trimmed.startsWith('<')) return 'xml'
    return 'text'
  }
  if (text !== null) return 'empty'
  return 'binary'
}

export interface DecodedBody {
  text: string | null
  decoded: boolean
  binary: boolean
  truncated: boolean
}

/**
 * Safely resolves displayable text. Binary payloads are never decoded into
 * DOM content; only textual MIME types are decoded from base64.
 */
export function decodedBody(
  content: Pick<NormalizedContent, 'text' | 'encoding' | 'mimeType' | 'base64' | 'kind'>,
  maxChars = 2_000_000,
): DecodedBody {
  if (content.text === null) {
    return { text: null, decoded: false, binary: content.kind === 'binary', truncated: false }
  }
  if (content.encoding?.toLowerCase() === 'base64') {
    if (!isTextMimeType(content.mimeType) || content.base64 === false) {
      return { text: null, decoded: false, binary: true, truncated: false }
    }
    const decoded = decodeBase64ToText(content.text, maxChars)
    if (decoded === null) {
      return { text: null, decoded: false, binary: false, truncated: true }
    }
    return {
      text: decoded.slice(0, maxChars),
      decoded: true,
      binary: false,
      truncated: decoded.length > maxChars,
    }
  }
  return {
    text: content.text.slice(0, maxChars),
    decoded: false,
    binary: false,
    truncated: content.text.length > maxChars,
  }
}

export function decodedPostData(
  postData: Pick<NormalizedPostData, 'text' | 'encoding' | 'mimeType' | 'base64' | 'kind'>,
  maxChars = 2_000_000,
): DecodedBody {
  return decodedBody(postData, maxChars)
}

/** Used by secret scanning with a deliberately small cap to keep analysis fast. */
export function textForScanning(content: {
  text: string | null
  encoding: string | null
  mimeType: string
  base64: boolean
  kind: BodyKind
}): { text: string | null; truncated: boolean } {
  const decoded = decodedBody(content, 1_000_000)
  return { text: decoded.text, truncated: decoded.truncated }
}

export function prettyPrintBody(text: string, kind: BodyKind, maxChars = 300_000): string {
  if (kind !== 'json') return text.slice(0, maxChars)
  try {
    const parsed: unknown = JSON.parse(text)
    return JSON.stringify(parsed, null, 2).slice(0, maxChars)
  } catch {
    return text.slice(0, maxChars)
  }
}

export function bodySizeLabel(content: NormalizedContent): string {
  if (content.text === null) return 'not captured'
  if (content.encoding?.toLowerCase() === 'base64') return 'base64 encoded'
  return `${content.text.length.toLocaleString()} characters captured`
}

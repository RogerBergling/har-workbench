export interface XmlNode {
  name: string
  localName: string
  attributes: Record<string, string>
  children: XmlNode[]
  text: string
}

const MAX_XML_BYTES = 2_000_000
const MAX_DEPTH = 64
const MAX_NODES = 50_000

function decodeEntities(value: string): string {
  return value.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (full, entity: string) => {
    const lower = entity.toLowerCase()
    if (lower === 'amp') return '&'
    if (lower === 'lt') return '<'
    if (lower === 'gt') return '>'
    if (lower === 'quot') return '"'
    if (lower === 'apos') return "'"
    if (lower.startsWith('#x')) {
      const code = Number.parseInt(lower.slice(2), 16)
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full
    }
    if (lower.startsWith('#')) {
      const code = Number.parseInt(lower.slice(1), 10)
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full
    }
    return full
  })
}

function parseAttributes(source: string): { attributes: Record<string, string>; selfClosing: boolean } {
  const attributes: Record<string, string> = {}
  let trimmed = source.trim()
  const selfClosing = trimmed.endsWith('/')
  if (selfClosing) trimmed = trimmed.slice(0, -1).trim()
  const pattern = /([^\s=/>]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g
  for (const match of trimmed.matchAll(pattern)) {
    const name = match[1]
    if (!name) continue
    const value = match[2] ?? match[3] ?? ''
    attributes[name] = decodeEntities(value)
  }
  return { attributes, selfClosing }
}

/**
 * Small, non-validating XML parser for SAML messages. It intentionally rejects
 * DOCTYPE declarations and never expands external entities.
 */
export function parseXml(xml: string): XmlNode {
  if (xml.length > MAX_XML_BYTES) throw new Error('XML message is too large to inspect.')
  if (/<!DOCTYPE/i.test(xml)) throw new Error('DOCTYPE declarations are not allowed in SAML XML.')
  const source = xml.replace(/^\uFEFF/, '')
  let root: XmlNode | null = null
  const stack: XmlNode[] = []
  let nodes = 0
  let index = 0

  const appendText = (text: string): void => {
    if (stack.length === 0) {
      if (text.trim()) throw new Error('Text appeared outside the XML root element.')
      return
    }
    stack[stack.length - 1]!.text += decodeEntities(text)
  }

  while (index < source.length) {
    const open = source.indexOf('<', index)
    if (open < 0) {
      appendText(source.slice(index))
      break
    }
    if (open > index) appendText(source.slice(index, open))

    if (source.startsWith('<!--', open)) {
      const end = source.indexOf('-->', open + 4)
      if (end < 0) throw new Error('Unterminated XML comment.')
      index = end + 3
      continue
    }
    if (source.startsWith('<![CDATA[', open)) {
      const end = source.indexOf(']]>', open + 9)
      if (end < 0) throw new Error('Unterminated CDATA section.')
      if (stack.length > 0) stack[stack.length - 1]!.text += source.slice(open + 9, end)
      index = end + 3
      continue
    }
    if (source.startsWith('<?', open)) {
      const end = source.indexOf('?>', open + 2)
      if (end < 0) throw new Error('Unterminated XML processing instruction.')
      index = end + 2
      continue
    }
    if (source.startsWith('<!', open)) {
      const end = source.indexOf('>', open + 2)
      if (end < 0) throw new Error('Unterminated XML declaration.')
      index = end + 1
      continue
    }

    let close = open + 1
    let quote: string | null = null
    while (close < source.length) {
      const character = source[close]
      if (quote) {
        if (character === quote) quote = null
      } else if (character === '"' || character === "'") {
        quote = character
      } else if (character === '>') {
        break
      }
      close += 1
    }
    if (close >= source.length) throw new Error('Unterminated XML tag.')
    const rawTag = source.slice(open + 1, close).trim()
    index = close + 1

    if (rawTag.startsWith('/')) {
      const name = rawTag.slice(1).trim()
      const node = stack.pop()
      if (!node || node.name !== name) throw new Error(`Mismatched closing tag </${name}>.`)
      continue
    }

    const space = rawTag.search(/\s/)
    const name = (space < 0 ? rawTag : rawTag.slice(0, space)).trim()
    if (!name) throw new Error('Empty XML tag name.')
    const attributesSource = space < 0 ? '' : rawTag.slice(space + 1)
    const { attributes, selfClosing } = parseAttributes(attributesSource)
    nodes += 1
    if (nodes > MAX_NODES) throw new Error('XML message contains too many elements.')
    const node: XmlNode = {
      name,
      localName: name.split(':').pop() ?? name,
      attributes,
      children: [],
      text: '',
    }
    if (stack.length === 0) {
      if (root) throw new Error('XML message has more than one root element.')
      root = node
    } else {
      if (stack.length >= MAX_DEPTH) throw new Error('XML message is nested too deeply.')
      stack[stack.length - 1]!.children.push(node)
    }
    if (!selfClosing) stack.push(node)
  }

  if (stack.length > 0) throw new Error(`Unclosed XML element <${stack[stack.length - 1]!.name}>.`)
  if (!root) throw new Error('XML message has no root element.')
  return root
}

export function child(node: XmlNode | null | undefined, localName: string): XmlNode | null {
  if (!node) return null
  return node.children.find((item) => item.localName === localName) ?? null
}

export function children(node: XmlNode | null | undefined, localName: string): XmlNode[] {
  if (!node) return []
  return node.children.filter((item) => item.localName === localName)
}

export function descendants(node: XmlNode | null | undefined, localName: string): XmlNode[] {
  if (!node) return []
  const result: XmlNode[] = []
  const stack = [...node.children]
  while (stack.length > 0) {
    const current = stack.pop()!
    if (current.localName === localName) result.push(current)
    stack.push(...current.children)
  }
  return result
}

export function firstDescendant(node: XmlNode | null | undefined, localName: string): XmlNode | null {
  if (!node) return null
  const stack = [...node.children]
  while (stack.length > 0) {
    const current = stack.shift()!
    if (current.localName === localName) return current
    stack.unshift(...current.children)
  }
  return null
}

export function textContent(node: XmlNode | null | undefined): string {
  if (!node) return ''
  return `${node.text}${node.children.map((item) => textContent(item)).join('')}`.trim()
}

export function childText(node: XmlNode | null | undefined, localName: string): string | null {
  const value = textContent(child(node, localName))
  return value || null
}

export function childTexts(node: XmlNode | null | undefined, localName: string): string[] {
  return children(node, localName).map((item) => textContent(item)).filter(Boolean)
}

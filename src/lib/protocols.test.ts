import { describe, expect, it } from 'vitest'
import { analyzeProtocols, binaryPreview } from './protocols'
import { makeRawEntry, makeRawHar, parseHar } from '../test/fixtures'

describe('protocol inspection', () => {
  it('detects GraphQL, gRPC, SSE, WebSocket and binary payloads', async () => {
    const graphQl = makeRawEntry({
      url: 'https://api.example.com/graphql',
      method: 'POST',
      resourceType: 'xhr',
      mimeType: 'application/json',
      requestPostData: {
        mimeType: 'application/json',
        text: JSON.stringify({
          query: 'mutation Checkout($id: ID!) { checkout(id: $id) { id } }',
          variables: { id: '1' },
        }),
      },
      responseText: JSON.stringify({ errors: [{ message: 'declined' }] }),
    })
    const grpc = makeRawEntry({
      url: 'https://grpc.example.com/shop.Checkout/Submit',
      resourceType: 'fetch',
      mimeType: 'application/grpc',
      responseText: '',
      responseHeaders: [
        { name: 'Content-Type', value: 'application/grpc' },
        { name: 'grpc-status', value: '3' },
        { name: 'grpc-message', value: 'invalid' },
      ],
    })
    const sse = makeRawEntry({
      url: 'https://api.example.com/events',
      resourceType: 'fetch',
      mimeType: 'text/event-stream',
      responseText: 'event: ready\ndata: {"ok":true}\n\nevent: tick\ndata: 1\n\n',
    })
    const websocket = makeRawEntry({
      url: 'wss://api.example.com/socket',
      status: 101,
      resourceType: 'websocket',
      mimeType: '',
      responseText: null,
      extra: {
        _webSocketMessages: [
          { type: 'send', time: 1, opcode: 1, data: 'ping' },
          { type: 'receive', time: 2, opcode: 1, data: 'pong' },
        ],
      },
    })
    const binary = makeRawEntry({
      url: 'https://cdn.example.com/blob.bin',
      resourceType: 'other',
      mimeType: 'application/octet-stream',
      responseText: 'AQIDBA==',
    })
    ;(binary.response as Record<string, unknown>).content = {
      size: 4,
      mimeType: 'application/octet-stream',
      text: 'AQIDBA==',
      encoding: 'base64',
    }
    const document = await parseHar(makeRawHar([graphQl, grpc, sse, websocket, binary]))
    const analysis = analyzeProtocols(document.entries)
    expect(analysis.counts.graphql).toBe(1)
    expect(analysis.graphql[0]?.operationType).toBe('mutation')
    expect(analysis.graphql[0]?.operationName).toBe('Checkout')
    expect(analysis.graphql[0]?.responseErrors).toBe(1)
    expect(analysis.counts.grpc).toBe(1)
    expect(analysis.grpc[0]?.service).toBe('shop.Checkout')
    expect(analysis.grpc[0]?.operation).toBe('Submit')
    expect(analysis.grpc[0]?.grpcStatus).toBe('3')
    expect(analysis.counts.sse).toBe(1)
    expect(analysis.sse[0]?.eventCount).toBe(2)
    expect(analysis.counts.websocketFrames).toBe(2)
    expect(analysis.websockets[0]?.sent).toBe(1)
    expect(analysis.counts.binary).toBe(1)
    const preview = binaryPreview(document.entries[4]?.response.content ?? { text: null, encoding: null })
    expect(preview?.bytes).toBe(4)
    expect(preview?.hex).toBe('01 02 03 04')
    expect(preview?.ascii).toBe('....')
  })
})

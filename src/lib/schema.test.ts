import { describe, expect, it } from 'vitest'
import protobuf from 'protobufjs'
import { decodeGrpcEntry, loadSchemaFromText, matchOpenApi, validateGraphQlQuery } from './schema'
import { makeRawEntry, makeRawHar, parseHar } from '../test/fixtures'

const PROTO = `syntax = "proto3"; package shop;
message Request { string id = 1; int32 count = 2; }
message Response { string status = 1; }
service Checkout { rpc Submit (Request) returns (Response); }`

function frame(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length)
  const view = new DataView(out.buffer)
  view.setUint32(1, payload.length)
  out.set(payload, 5)
  return out
}

describe('schema-assisted decoding', () => {
  it('loads a .proto schema and decodes gRPC request/response frames', async () => {
    const loaded = await loadSchemaFromText('shop.proto', PROTO)
    expect(loaded.kind).toBe('proto')
    if (loaded.kind !== 'proto') return
    const root = protobuf.parse(PROTO).root
    const request = frame(root.lookupType('shop.Request').encode({ id: 'abc', count: 2 }).finish())
    const response = frame(root.lookupType('shop.Response').encode({ status: 'ok' }).finish())
    const entry = makeRawEntry({
      url: 'https://grpc.example.com/shop.Checkout/Submit',
      method: 'POST',
      resourceType: 'fetch',
      mimeType: 'application/grpc',
      responseText: btoa(String.fromCharCode(...response)),
      responseHeaders: [{ name: 'Content-Type', value: 'application/grpc' }],
      requestPostData: {
        mimeType: 'application/grpc',
        text: btoa(String.fromCharCode(...request)),
        encoding: 'base64',
      },
    })
    ;(entry.response as Record<string, unknown>).content = {
      size: response.length,
      mimeType: 'application/grpc',
      text: btoa(String.fromCharCode(...response)),
      encoding: 'base64',
    }
    const document = await parseHar(makeRawHar([entry]))
    const decoded = await decodeGrpcEntry(document.entries[0]!, loaded.schema)
    expect(decoded?.service).toBe('shop.Checkout')
    expect(decoded?.operation).toBe('Submit')
    expect(decoded?.request).toMatchObject({ id: 'abc', count: 2 })
    expect(decoded?.responses[0]).toMatchObject({ status: 'ok' })
    expect(decoded?.error).toBeNull()
  })

  it('validates GraphQL operations against an SDL schema', async () => {
    const loaded = await loadSchemaFromText('schema.graphql', 'type Query { order(id: ID!): Order } type Order { id: ID! status: String }')
    expect(loaded.kind).toBe('graphql')
    if (loaded.kind !== 'graphql') return
    const valid = await validateGraphQlQuery(loaded.schema, 'query Orders($id: ID!) { order(id: $id) { id status } }')
    expect(valid.valid).toBe(true)
    expect(valid.operationName).toBe('Orders')
    const invalid = await validateGraphQlQuery(loaded.schema, 'query Bad { missing }')
    expect(invalid.valid).toBe(false)
    expect(invalid.errors.length).toBeGreaterThan(0)
  })

  it('matches an OpenAPI path and reports missing required query parameters', async () => {
    const loaded = await loadSchemaFromText(
      'openapi.json',
      JSON.stringify({
        openapi: '3.0.0',
        paths: {
          '/pets/{id}': {
            get: {
              operationId: 'getPet',
              parameters: [
                { name: 'id', in: 'path', required: true },
                { name: 'expand', in: 'query', required: true },
              ],
            },
          },
        },
      }),
    )
    expect(loaded.kind).toBe('openapi')
    if (loaded.kind !== 'openapi') return
    const document = await parseHar(makeRawHar([makeRawEntry({ url: 'https://api.example.com/pets/42' })]))
    const match = matchOpenApi(loaded.schema, document.entries[0]!)
    expect(match).toMatchObject({ path: '/pets/{id}', operationId: 'getPet' })
    expect(match?.missingRequired).toEqual(['expand'])
  })

  it('rejects invalid schema files', async () => {
    await expect(loadSchemaFromText('schema.txt', 'hello')).rejects.toThrow(/Use a/)
    await expect(loadSchemaFromText('schema.json', '{"hello":true}')).rejects.toThrow(/OpenAPI/)
  })
})

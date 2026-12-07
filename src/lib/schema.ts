import type { NormalizedEntry } from './har/types'

export type SchemaKind = 'proto' | 'graphql' | 'openapi'

export interface ProtoSchema {
  kind: 'proto'
  name: string
  source: string
  root: import('protobufjs').Root
  services: string[]
}

export interface GraphQlSchema {
  kind: 'graphql'
  name: string
  source: string
  schema: import('graphql').GraphQLSchema
}

export interface OpenApiSchema {
  kind: 'openapi'
  name: string
  source: string
  document: Record<string, unknown>
}

export type LoadedSchema = ProtoSchema | GraphQlSchema | OpenApiSchema

export interface SchemaLibrary {
  proto: ProtoSchema | null
  graphql: GraphQlSchema | null
  openapi: OpenApiSchema | null
  error: string | null
}

export const EMPTY_SCHEMA_LIBRARY: SchemaLibrary = {
  proto: null,
  graphql: null,
  openapi: null,
  error: null,
}

export interface GraphQlValidation {
  valid: boolean
  operationName: string | null
  operationType: string | null
  errors: string[]
}

export interface OpenApiMatch {
  path: string
  operationId: string | null
  summary: string | null
  method: string
  missingRequired: string[]
}

export type SchemaLoadResult =
  | { kind: 'proto'; schema: ProtoSchema }
  | { kind: 'graphql'; schema: GraphQlSchema }
  | { kind: 'openapi'; schema: OpenApiSchema }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export async function loadSchemaFromText(name: string, source: string): Promise<SchemaLoadResult> {
  const lower = name.toLowerCase()
  if (source.length > 2_000_000) throw new Error('Schema files are limited to 2 MB.')
  if (lower.endsWith('.proto')) {
    const protobuf = await import('protobufjs')
    const parsed = protobuf.parse(source)
    parsed.root.resolveAll()
    const services = [...source.matchAll(/\bservice\s+([A-Za-z_]\w*)/g)].map((match) => match[1] ?? '')
    return {
      kind: 'proto',
      schema: {
        kind: 'proto',
        name,
        source,
        root: parsed.root,
        services: services.filter(Boolean),
      },
    }
  }
  if (/\.(?:graphql|graphqls|gql)$/i.test(lower)) {
    const graphql = await import('graphql')
    return {
      kind: 'graphql',
      schema: {
        kind: 'graphql',
        name,
        source,
        schema: graphql.buildSchema(source),
      },
    }
  }
  if (/\.(?:json|ya?ml)$/i.test(lower)) {
    const YAML = await import('yaml')
    const document: unknown = YAML.parse(source)
    if (!isRecord(document) || (!('openapi' in document) && !('swagger' in document))) {
      throw new Error('The JSON/YAML file does not look like an OpenAPI document.')
    }
    return {
      kind: 'openapi',
      schema: {
        kind: 'openapi',
        name,
        source,
        document,
      },
    }
  }
  throw new Error('Use a .proto, .graphql/.gql, or .json/.yaml/.yml schema file.')
}

export function addSchema(library: SchemaLibrary, schema: LoadedSchema): SchemaLibrary {
  return {
    ...library,
    [schema.kind]: schema,
    error: null,
  }
}

export interface GrpcDecoded {
  service: string
  operation: string
  request: Record<string, unknown> | null
  responses: Array<Record<string, unknown>>
  frames: number
  error: string | null
}

function base64Bytes(value: string): Uint8Array {
  const normalized = value.replace(/\s+/g, '')
  const binary = atob(normalized)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function contentBytes(content: { text: string | null; encoding: string | null }): Uint8Array | null {
  if (!content.text) return null
  if (content.encoding?.toLowerCase() === 'base64') {
    try {
      return base64Bytes(content.text)
    } catch {
      return null
    }
  }
  return new TextEncoder().encode(content.text)
}

function grpcMessages(bytes: Uint8Array): Uint8Array[] {
  const messages: Uint8Array[] = []
  let offset = 0
  while (offset + 5 <= bytes.length && messages.length < 20) {
    const compressed = bytes[offset] ?? 0
    if (compressed !== 0) break
    const length =
      ((bytes[offset + 1] ?? 0) << 24) |
      ((bytes[offset + 2] ?? 0) << 16) |
      ((bytes[offset + 3] ?? 0) << 8) |
      (bytes[offset + 4] ?? 0)
    const start = offset + 5
    if (length < 0 || start + length > bytes.length) break
    messages.push(bytes.slice(start, start + length))
    offset = start + length
  }
  if (messages.length === 0 && bytes.length > 0) messages.push(bytes)
  return messages
}

export async function decodeGrpcEntry(
  entry: NormalizedEntry,
  schema: ProtoSchema,
): Promise<GrpcDecoded | null> {
  const mime = entry.response.content.mimeType.toLowerCase()
  if (!mime.startsWith('application/grpc')) return null
  try {
    const protobuf = await import('protobufjs')
    const path = new URL(entry.url).pathname.split('/').filter(Boolean)
    if (path.length < 2) return null
    const operation = path[path.length - 1] ?? ''
    const serviceName = path.slice(0, -1).join('.')
    let service
    try {
      service = schema.root.lookupService(serviceName)
    } catch {
      return {
        service: serviceName,
        operation,
        request: null,
        responses: [],
        frames: 0,
        error: `No protobuf service named "${serviceName}" is loaded.`,
      }
    }
    const method = service.methods[operation] ?? Object.values(service.methods).find((candidate) => candidate.name.toLowerCase() === operation.toLowerCase())
    if (!method) {
      return {
        service: service.fullName.replace(/^\./, ''),
        operation,
        request: null,
        responses: [],
        frames: 0,
        error: `The service is loaded but has no RPC named "${operation}".`,
      }
    }
    const requestType = schema.root.lookupType(method.requestType)
    const responseType = schema.root.lookupType(method.responseType)
    const requestBytes = entry.request.postData
      ? contentBytes({
          text: entry.request.postData.text,
          encoding: entry.request.postData.encoding,
        })
      : null
    const responseBytes = contentBytes(entry.response.content)
    const requestFrames = requestBytes ? grpcMessages(requestBytes) : []
    const responseFrames = responseBytes ? grpcMessages(responseBytes) : []
    const decode = (type: typeof requestType, bytes: Uint8Array): Record<string, unknown> => {
      const message = type.decode(protobuf.Reader.create(bytes))
      return type.toObject(message, {
        longs: String,
        enums: String,
        bytes: String,
        defaults: false,
        oneofs: true,
      }) as Record<string, unknown>
    }
    return {
      service: service.fullName.replace(/^\./, ''),
      operation: method.name,
      request: requestFrames[0] ? decode(requestType, requestFrames[0]) : null,
      responses: responseFrames.map((frame) => decode(responseType, frame)),
      frames: responseFrames.length,
      error: null,
    }
  } catch (error) {
    return {
      service: '',
      operation: '',
      request: null,
      responses: [],
      frames: 0,
      error: error instanceof Error ? error.message : 'Could not decode gRPC payload.',
    }
  }
}

export async function validateGraphQlQuery(
  schema: GraphQlSchema,
  query: string,
): Promise<GraphQlValidation> {
  const graphql = await import('graphql')
  try {
    const document = graphql.parse(query)
    const errors = graphql.validate(schema.schema, document).map((error) => error.message)
    const operation = graphql.getOperationAST(document, null)
    return {
      valid: errors.length === 0,
      operationName: operation?.name?.value ?? null,
      operationType: operation?.operation ?? null,
      errors,
    }
  } catch (error) {
    return {
      valid: false,
      operationName: null,
      operationType: null,
      errors: [error instanceof Error ? error.message : 'Invalid GraphQL operation.'],
    }
  }
}

function pathRegex(path: string): RegExp {
  const escaped = path
    .split('/')
    .map((segment) =>
      /^\{[^}]+\}$/.test(segment)
        ? '[^/]+'
        : segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
    )
    .join('/')
  return new RegExp(`^${escaped}/?$`)
}

export function matchOpenApi(
  schema: OpenApiSchema,
  entry: NormalizedEntry,
): OpenApiMatch | null {
  const paths = schema.document.paths
  if (!isRecord(paths)) return null
  let pathname: string
  try {
    pathname = new URL(entry.url).pathname
  } catch {
    pathname = entry.path
  }
  for (const [template, value] of Object.entries(paths)) {
    if (!isRecord(value)) continue
    if (!pathRegex(template).test(pathname)) continue
    const operation = value[entry.method.toLowerCase()]
    if (!isRecord(operation)) continue
    const parameters = [
      ...(Array.isArray(value.parameters) ? value.parameters : []),
      ...(Array.isArray(operation.parameters) ? operation.parameters : []),
    ].filter(isRecord)
    const queryNames = new Set(entry.query.map((query) => query.name))
    const missingRequired: string[] = []
    for (const parameter of parameters) {
      if (parameter.required !== true) continue
      const name = typeof parameter.name === 'string' ? parameter.name : ''
      const location = typeof parameter.in === 'string' ? parameter.in : ''
      if (!name) continue
      if (location === 'query' && !queryNames.has(name)) missingRequired.push(name)
      if (location === 'header') {
        const header = entry.request.headers.find(
          (candidate) => candidate.name.toLowerCase() === name.toLowerCase(),
        )
        if (!header) missingRequired.push(name)
      }
      if (location === 'path' && name && !pathname.split('/').some((part) => part.length > 0)) {
        missingRequired.push(name)
      }
    }
    return {
      path: template,
      operationId: typeof operation.operationId === 'string' ? operation.operationId : null,
      summary: typeof operation.summary === 'string' ? operation.summary : null,
      method: entry.method,
      missingRequired,
    }
  }
  return null
}

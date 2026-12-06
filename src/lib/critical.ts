import type { NormalizedEntry } from './har/types'
import { registrableDomain } from './domain'

export interface DependencyNode {
  entry: NormalizedEntry
  parentId: number | null
  depth: number
  children: number[]
}

export interface CriticalChain {
  entryIds: number[]
  length: number
  bytes: number
  maxDurationMs: number
  maxTtfbMs: number
}

export interface DomainImpact {
  domain: string
  requests: number
  bytes: number
  durationMs: number
  errors: number
  blockingRequests: number
  thirdParty: boolean
}

export interface ConnectionStat {
  id: string
  requests: number
  hosts: string[]
  serverIps: string[]
  firstStartMs: number | null
  lastStartMs: number | null
}

export interface ConnectionSummary {
  knownConnections: number
  reusedConnections: number
  requestsOnReusedConnections: number
  entriesWithoutConnection: number
  hostsWithMultipleConnections: Array<{ host: string; connections: number }>
  topConnections: ConnectionStat[]
}

export interface CriticalPathAnalysis {
  nodes: DependencyNode[]
  roots: DependencyNode[]
  nodeCount: number
  rootCount: number
  maxDepth: number
  chains: CriticalChain[]
  renderBlocking: NormalizedEntry[]
  thirdPartyImpact: DomainImpact[]
  connections: ConnectionSummary
}

function isRenderBlocking(entry: NormalizedEntry): boolean {
  if (entry.resourceType === 'stylesheet') return true
  if (entry.resourceType === 'script' && entry.initiator?.type === 'parser') return true
  return false
}

function startOf(entry: NormalizedEntry): number {
  return entry.startedAtMs ?? Number.MAX_SAFE_INTEGER
}

export function buildCriticalPath(entries: NormalizedEntry[]): CriticalPathAnalysis {
  const sorted = [...entries].sort((a, b) => startOf(a) - startOf(b) || a.index - b.index)
  const pageDocuments = new Map<string, NormalizedEntry>()
  const globalDocument = sorted.find(
    (entry) => entry.resourceType === 'document' || entry.mimeType.includes('text/html'),
  )
  for (const entry of sorted) {
    if (
      entry.pageRef &&
      (entry.resourceType === 'document' || entry.mimeType.includes('text/html')) &&
      !pageDocuments.has(entry.pageRef)
    ) {
      pageDocuments.set(entry.pageRef, entry)
    }
  }

  const byUrl = new Map<string, NormalizedEntry[]>()
  for (const entry of sorted) {
    const list = byUrl.get(entry.url)
    if (list) list.push(entry)
    else byUrl.set(entry.url, [entry])
  }

  const nodes = new Map<number, DependencyNode>()
  for (const entry of sorted) {
    nodes.set(entry.id, {
      entry,
      parentId: null,
      depth: 0,
      children: [],
    })
  }

  for (const entry of sorted) {
    if (entry.resourceType === 'document' || entry.mimeType.includes('text/html')) continue
    let parent: NormalizedEntry | null = null
    const initiatorUrl = entry.initiator?.url
    if (initiatorUrl) {
      const candidates = (byUrl.get(initiatorUrl) ?? []).filter(
        (candidate) => candidate.id !== entry.id && startOf(candidate) <= startOf(entry),
      )
      parent = candidates[candidates.length - 1] ?? null
    }
    if (!parent) {
      const pageDocument = entry.pageRef ? pageDocuments.get(entry.pageRef) : undefined
      const candidate = pageDocument ?? globalDocument
      if (candidate && candidate.id !== entry.id && startOf(candidate) <= startOf(entry)) {
        parent = candidate
      }
    }
    if (!parent || parent.id === entry.id) continue
    const node = nodes.get(entry.id)
    if (!node) continue
    node.parentId = parent.id
    const parentNode = nodes.get(parent.id)
    if (parentNode) parentNode.children.push(entry.id)
  }

  const roots = [...nodes.values()].filter((node) => node.parentId === null)
  let maxDepth = 0
  const depthStack: Array<{ node: DependencyNode; depth: number }> = roots.map((node) => ({
    node,
    depth: 0,
  }))
  while (depthStack.length > 0) {
    const current = depthStack.pop()
    if (!current) break
    current.node.depth = current.depth
    if (current.depth > maxDepth) maxDepth = current.depth
    for (const childId of current.node.children) {
      const child = nodes.get(childId)
      if (child) depthStack.push({ node: child, depth: current.depth + 1 })
    }
  }

  const chains: CriticalChain[] = []
  for (const node of nodes.values()) {
    if (node.children.length > 0) continue
    const chain: NormalizedEntry[] = []
    let cursor: DependencyNode | undefined = node
    const seen = new Set<number>()
    while (cursor && chain.length < 64) {
      if (seen.has(cursor.entry.id)) break
      seen.add(cursor.entry.id)
      chain.unshift(cursor.entry)
      cursor = cursor.parentId !== null ? nodes.get(cursor.parentId) : undefined
    }
    if (chain.length === 0) continue
    chains.push({
      entryIds: chain.map((entry) => entry.id),
      length: chain.length,
      bytes: chain.reduce((sum, entry) => sum + entry.sizes.transferBytes, 0),
      maxDurationMs: chain.reduce((max, entry) => Math.max(max, entry.durationMs), 0),
      maxTtfbMs: chain.reduce((max, entry) => Math.max(max, entry.timings.wait ?? 0), 0),
    })
  }
  chains.sort((a, b) => b.bytes - a.bytes || b.length - a.length)

  const blocking = sorted.filter(isRenderBlocking)
  const impact = new Map<string, DomainImpact>()
  for (const entry of sorted) {
    if (entry.resourceType === 'document' || entry.mimeType.includes('text/html')) continue
    const domain = registrableDomain(entry.host) || entry.host || '(unknown)'
    const existing = impact.get(domain)
    const blockingRequest = isRenderBlocking(entry)
    if (existing) {
      existing.requests += 1
      existing.bytes += entry.sizes.transferBytes
      existing.durationMs += entry.durationMs
      if (entry.failed) existing.errors += 1
      if (blockingRequest) existing.blockingRequests += 1
      existing.thirdParty = existing.thirdParty || entry.thirdParty
    } else {
      impact.set(domain, {
        domain,
        requests: 1,
        bytes: entry.sizes.transferBytes,
        durationMs: entry.durationMs,
        errors: entry.failed ? 1 : 0,
        blockingRequests: blockingRequest ? 1 : 0,
        thirdParty: entry.thirdParty,
      })
    }
  }

  const connectionMap = new Map<string, NormalizedEntry[]>()
  let withoutConnection = 0
  for (const entry of sorted) {
    if (!entry.connection) {
      withoutConnection += 1
      continue
    }
    const list = connectionMap.get(entry.connection)
    if (list) list.push(entry)
    else connectionMap.set(entry.connection, [entry])
  }
  const connectionStats: ConnectionStat[] = [...connectionMap.entries()].map(([id, group]) => ({
    id,
    requests: group.length,
    hosts: [...new Set(group.map((entry) => entry.host).filter(Boolean))],
    serverIps: [...new Set(group.map((entry) => entry.serverIPAddress).filter((value): value is string => Boolean(value)))],
    firstStartMs: group.reduce<number | null>((min, entry) => {
      if (entry.startedAtMs === null) return min
      return min === null ? entry.startedAtMs : Math.min(min, entry.startedAtMs)
    }, null),
    lastStartMs: group.reduce<number | null>((max, entry) => {
      if (entry.startedAtMs === null) return max
      return max === null ? entry.startedAtMs : Math.max(max, entry.startedAtMs)
    }, null),
  }))
  connectionStats.sort((a, b) => b.requests - a.requests)

  const hostConnections = new Map<string, Set<string>>()
  for (const entry of sorted) {
    if (!entry.host || !entry.connection) continue
    const existing = hostConnections.get(entry.host)
    if (existing) existing.add(entry.connection)
    else hostConnections.set(entry.host, new Set([entry.connection]))
  }
  const hostsWithMultipleConnections = [...hostConnections.entries()]
    .filter(([, connections]) => connections.size > 1)
    .map(([host, connections]) => ({ host, connections: connections.size }))
    .sort((a, b) => b.connections - a.connections)
    .slice(0, 20)

  return {
    nodes: [...nodes.values()],
    roots,
    nodeCount: nodes.size,
    rootCount: roots.length,
    maxDepth,
    chains: chains.slice(0, 12),
    renderBlocking: blocking,
    thirdPartyImpact: [...impact.values()].sort(
      (a, b) => Number(b.thirdParty) - Number(a.thirdParty) || b.bytes - a.bytes,
    ),
    connections: {
      knownConnections: connectionMap.size,
      reusedConnections: connectionStats.filter((connection) => connection.requests > 1).length,
      requestsOnReusedConnections: connectionStats
        .filter((connection) => connection.requests > 1)
        .reduce((sum, connection) => sum + connection.requests, 0),
      entriesWithoutConnection: withoutConnection,
      hostsWithMultipleConnections,
      topConnections: connectionStats.slice(0, 20),
    },
  }
}

import type { HarDocument } from '../har/types'
import { DEFAULT_REDACTION_OPTIONS, redactText } from '../security/redact'
import type {
  ConsoleEvidenceEntry,
  EvidenceBundle,
  OneGateEvidenceEntry,
} from './types'
import type { EvidenceCorrelation } from './correlate'

export type EvidenceInsightSeverity = 'critical' | 'warning' | 'info'

export interface EvidenceInsight {
  id: string
  severity: EvidenceInsightSeverity
  title: string
  summary: string
  why: string
  next: string
  sources: string[]
  entryIds: number[]
}

interface ConsoleRule {
  id: string
  title: string
  severity: EvidenceInsightSeverity
  test: RegExp
  why: string
  next: string
}

const CONSOLE_RULES: ConsoleRule[] = [
  {
    id: 'console.csp',
    title: 'The browser blocked a resource with Content Security Policy',
    severity: 'warning',
    test: /\bcontent security policy\b|\brefused to (?:load|execute|apply|connect)\b/i,
    why: 'CSP is enforced by the browser after the HTTP response arrives. The request can look successful in the HAR while the script, style, frame or connection is never used.',
    next: 'Compare the blocked URL with the target document CSP. Check whether the target app expects a different asset host, nonce or frame ancestor.',
  },
  {
    id: 'console.cors',
    title: 'A cross-origin request was blocked by CORS',
    severity: 'warning',
    test: /\bcors\b|access-control-allow-origin|blocked by cors/i,
    why: 'The server may have returned a response, but the browser rejected it because the origin, credentials or preflight headers did not match.',
    next: 'Inspect the request’s Origin, preflight OPTIONS request and Access-Control-* headers. Verify the target page origin, not only the hostname you typed.',
  },
  {
    id: 'console.module-mime',
    title: 'A JavaScript module was rejected because of its MIME type',
    severity: 'warning',
    test: /failed to load module script|strict mime type|expected a javascript module|mime type.*(?:text\/html|application\/json)/i,
    why: 'This often means the proxy returned an HTML error page, login page or JSON response for a .js request. The network status can still be 200 while the application fails to start.',
    next: 'Find the asset request in Requests, open Content and check whether the body is HTML instead of JavaScript. Compare the target host with the working environment.',
  },
  {
    id: 'console.cookie',
    title: 'The browser rejected or withheld a cookie',
    severity: 'warning',
    test: /(?:cookie|samesite|domain|secure).*(?:reject|block|invalid|withh|not sent)|samesite.*(?:lax|strict|none)/i,
    why: 'Cookie domain, path, SameSite and Secure rules are evaluated by the browser before the request leaves. A cookie visible in one environment may not be sent to another hostname.',
    next: 'Inspect the cookie’s Domain, Path, SameSite and Secure attributes in the HAR. Then repeat the target-host request in an incognito window and compare the Cookie header.',
  },
  {
    id: 'console.mixed-content',
    title: 'Mixed content was blocked',
    severity: 'warning',
    test: /mixed content/i,
    why: 'An HTTPS page attempted to load an HTTP resource. The browser blocks or upgrades it, so the HAR may show a request that never becomes usable content.',
    next: 'Find the HTTP URL and change it to HTTPS or a same-origin relative URL. Check proxy-generated HTML and redirects for hard-coded http:// links.',
  },
  {
    id: 'console.network-error',
    title: 'The browser reported a network-layer failure',
    severity: 'warning',
    test: /net::err_|err_name_not_resolved|err_cert|err_connection|err_too_many_redirects/i,
    why: 'These errors happen below HTTP: DNS, TLS, connection, redirects or proxy negotiation. A HAR may show status 0 or no response at all.',
    next: 'Check DNS, TLS/SNI and OneGate reachability for the target host. Correlate the request with the gateway log and the browser’s network error text.',
  },
  {
    id: 'console.service-worker',
    title: 'A service worker failed or interfered',
    severity: 'warning',
    test: /service ?worker/i,
    why: 'Service workers can answer requests without a network call and can keep an old application shell alive after a URL change.',
    next: 'Open DevTools → Application → Service Workers and Cache Storage. Unregister the worker, clear site data, and retry the target URL directly.',
  },
  {
    id: 'console.javascript-error',
    title: 'Uncaught JavaScript errors occurred during the capture',
    severity: 'warning',
    test: /uncaught|unhandled|typeerror|referenceerror|syntaxerror/i,
    why: 'The HTTP layer can be healthy while the client-side application fails during bootstrap. The failing request is not always the request named in the stack trace.',
    next: 'Open the console entry’s source URL and stack. Check whether the script belongs to the target app or the first app, then compare the bundle hash with the expected deployment.',
  },
]

function clean(value: string): string {
  return redactText(value, DEFAULT_REDACTION_OPTIONS).replace(/\s+/g, ' ').trim()
}

function short(value: string, max = 220): string {
  const cleaned = clean(value)
  return cleaned.length > max ? `${cleaned.slice(0, max)}…` : cleaned
}

function linkedEntryIds(
  consoleItems: ConsoleEvidenceEntry[],
  oneGateItems: OneGateEvidenceEntry[],
  correlation: EvidenceCorrelation,
): number[] {
  const ids = new Set<number>()
  const consoleIds = new Set(consoleItems.map((item) => item.id))
  const oneGateIds = new Set(oneGateItems.map((item) => item.id))
  for (const match of correlation.console) {
    if (consoleIds.has(match.item.id)) ids.add(match.link.entryId)
  }
  for (const match of correlation.onegate) {
    if (oneGateIds.has(match.item.id)) ids.add(match.link.entryId)
  }
  return [...ids]
}

function cookieDomain(setCookie: string): string | null {
  const match = /(?:^|;)\s*domain=([^;]+)/i.exec(setCookie)
  return match?.[1]?.trim().replace(/^\./, '').toLowerCase() || null
}

function domainCovers(host: string, domain: string): boolean {
  return host === domain || host.endsWith(`.${domain}`)
}

function locationHost(location: string): string | null {
  try {
    return new URL(location).hostname.toLowerCase()
  } catch {
    return null
  }
}

function documentHosts(document: HarDocument): string[] {
  const hosts = new Set<string>()
  for (const entry of document.entries) {
    if (entry.resourceType === 'document' && entry.host) hosts.add(entry.host.toLowerCase())
  }
  if (hosts.size === 0) {
    for (const entry of document.entries.slice(0, 5)) {
      if (entry.host) hosts.add(entry.host.toLowerCase())
    }
  }
  return [...hosts]
}

export function buildEvidenceInsights(
  document: HarDocument,
  evidence: EvidenceBundle | null | undefined,
  correlation: EvidenceCorrelation,
): EvidenceInsight[] {
  if (!evidence) return []
  const insights: EvidenceInsight[] = []
  const seen = new Set<string>()
  const add = (insight: EvidenceInsight): void => {
    if (seen.has(insight.id)) return
    seen.add(insight.id)
    insights.push(insight)
  }

  for (const rule of CONSOLE_RULES) {
    const items = evidence.console.filter((item) => rule.test.test(item.message))
    if (items.length === 0) continue
    const examples = items.slice(0, 2).map((item) => short(item.message)).join(' · ')
    add({
      id: rule.id,
      severity: rule.severity,
      title: rule.title,
      summary: `${items.length} console message${items.length === 1 ? '' : 's'}: ${examples}`,
      why: rule.why,
      next: rule.next,
      sources: ['Browser console'],
      entryIds: linkedEntryIds(items, [], correlation),
    })
  }

  const autostart = new Map<string, OneGateEvidenceEntry>()
  for (const entry of evidence.onegate) {
    if (!entry.autostartResource) continue
    const key = `${entry.host ?? ''}|${entry.autostartResource}|${entry.autostartUri ?? ''}`
    if (!autostart.has(key)) autostart.set(key, entry)
  }
  for (const entry of [...autostart.values()].slice(0, 3)) {
    add({
      id: `onegate.autostart.${entry.host ?? 'unknown'}.${entry.autostartResource ?? 'resource'}`,
      severity: 'info',
      title: `OneGate autostarted “${entry.autostartResource}”`,
      summary: `${entry.method ?? 'GET'} ${entry.uri ?? 'request'} on ${entry.host ?? 'unknown host'} set AutoStartInfo resource=${entry.autostartResource}, uri=${entry.autostartUri ?? '/'}${entry.autostartFormFill ? ', formfill=true' : ''}.`,
      why: 'The autostart endpoint explicitly tells OneGate which resource and URI to start. Changing only the hostname does not change that instruction.',
      next: 'Use the target application’s OneGate entry URL or change the resource/URI. If the failing URL still contains resource=…, that alone explains why the same application starts.',
      sources: ['OneGate'],
      entryIds: linkedEntryIds([], [entry], correlation),
    })
  }

  const vhosts = new Map<string, Set<string>>()
  for (const entry of evidence.onegate) {
    if (!entry.vhostId || !entry.host) continue
    const hosts = vhosts.get(entry.vhostId) ?? new Set<string>()
    hosts.add(entry.host.toLowerCase())
    vhosts.set(entry.vhostId, hosts)
  }
  for (const [vhostId, hosts] of vhosts) {
    if (hosts.size > 1) {
      add({
        id: `onegate.shared-vhost.${vhostId}`,
        severity: 'warning',
        title: `Different hostnames used the same OneGate virtual host (vhid ${vhostId})`,
        summary: [...hosts].join(', '),
        why: 'If OneGate selects a backend by virtual host ID rather than by hostname, two hostnames can land on the same application.',
        next: 'Check the OneGate vhost configuration for this ID and confirm which upstream it maps to. Repeat with a fresh cookie jar to rule out VHNAME stickiness.',
        sources: ['OneGate'],
        entryIds: linkedEntryIds([], evidence.onegate.filter((item) => item.vhostId === vhostId), correlation),
      })
    }
  }

  const vhnameEntries = evidence.onegate.filter((entry) =>
    entry.cookies.some((cookie) => cookie.name.toLowerCase() === 'vhname'),
  )
  for (const entry of vhnameEntries.slice(0, 2)) {
    const cookie = entry.cookies.find((item) => item.name.toLowerCase() === 'vhname')
    add({
      id: `onegate.vhname.${entry.id}`,
      severity: 'warning',
      title: 'OneGate selected a virtual host from the VHNAME cookie',
      summary: `Host ${entry.host ?? 'unknown'} carried VHNAME=${cookie?.value ?? '(missing)'}${entry.vhostId ? ` and resolved to vhid ${entry.vhostId}` : ''}.`,
      why: 'Cookie-based vhost selection can override or bias hostname routing. A stale or differently scoped VHNAME can keep sending you to the first application.',
      next: 'Clear VHNAME for the gateway domain, retry in incognito, and compare the OneGate log. Verify that the gateway authorizes the selected vhost for this session.',
      sources: ['OneGate'],
      entryIds: linkedEntryIds([], [entry], correlation),
    })
  }

  const hosts = documentHosts(document)
  const cookieDomains = new Map<string, string>()
  for (const entry of evidence.onegate) {
    for (const value of entry.setCookies) {
      const domain = cookieDomain(value)
      if (!domain) continue
      const uncovered = hosts.filter((host) => !domainCovers(host, domain))
      if (uncovered.length === 0) continue
      const key = `${domain}|${uncovered.sort().join(',')}`
      if (cookieDomains.has(key)) continue
      cookieDomains.set(key, entry.id)
      add({
        id: `onegate.cookie-scope.${domain}`,
        severity: 'warning',
        title: `Gateway cookies are scoped to ${domain}`,
        summary: `OneGate set cookies for .${domain}, but this capture also loaded document${uncovered.length === 1 ? '' : 's'} from ${uncovered.slice(0, 4).join(', ')}.`,
        why: 'Cookies scoped to one parent domain are not sent to a different hostname. Switching hosts can lose the SID/VHNAME state, create a new gateway session and trigger a default or autostart route.',
        next: 'Decide whether the environments should share a session. If not, expect a new login/session; if yes, fix the cookie domain only after a security review, because broadening it increases exposure.',
        sources: ['HAR', 'OneGate'],
        entryIds: linkedEntryIds([], [entry], correlation),
      })
    }
  }

  for (const entry of evidence.onegate) {
    if (entry.responseStatus === null || entry.responseStatus < 300 || entry.responseStatus >= 400) continue
    if (!entry.location) continue
    const requestHost = entry.host?.toLowerCase() ?? ''
    const targetHost = locationHost(entry.location)
    const crossHost = Boolean(targetHost && requestHost && targetHost !== requestHost)
    add({
      id: `onegate.redirect.${entry.id}`,
      severity: crossHost ? 'warning' : 'info',
      title: crossHost ? 'OneGate redirected to a different host' : 'OneGate issued a redirect',
      summary: `${entry.responseStatus} from ${entry.host ?? 'unknown host'} → ${short(entry.location, 300)}`,
      why: crossHost
        ? 'A redirect crosses hostnames. The browser will start a new request with the target host’s cookie scope and possibly a new session.'
        : 'The redirect may be normal session bootstrap (for example cookie.html), but it can also be part of a loop or a canonical-host rewrite.',
      next: crossHost
        ? 'Follow the redirect chain to its final HTML document. Check Set-Cookie domains and whether the target host is the app you expected.'
        : 'Check the request after the redirect and confirm it reaches the expected application. A single 302 is not a failure by itself.',
      sources: ['OneGate'],
      entryIds: linkedEntryIds([], [entry], correlation),
    })
  }

  if (correlation.unlinkedOneGate.length > 0) {
    add({
      id: 'onegate.unlinked',
      severity: 'info',
      title: 'Some OneGate requests had no matching HAR request',
      summary: `${correlation.unlinkedOneGate.length} gateway request${correlation.unlinkedOneGate.length === 1 ? '' : 's'} could not be matched by host, path and time.`,
      why: 'Gateway-internal endpoints, redirects, another tab, or a capture that started late can all produce this. It is not automatically an error.',
      next: 'Start the HAR capture before the navigation, include the gateway log window, and use the OneGate timestamps plus request IDs to align them.',
      sources: ['HAR', 'OneGate'],
      entryIds: [],
    })
  }

  const order: Record<EvidenceInsightSeverity, number> = { critical: 0, warning: 1, info: 2 }
  return insights.sort((a, b) => order[a.severity] - order[b.severity]).slice(0, 15)
}

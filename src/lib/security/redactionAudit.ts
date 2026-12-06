import type { HarDocument } from '../har/types'
import { isSensitiveHeaderName } from '../http'
import { isSensitiveName, sanitizeUrlForReport } from '../url'
import {
  DEFAULT_REDACTION_OPTIONS,
  redactBody,
  redactText,
  type RedactionOptions,
} from './redact'

export type RedactionProfileId = 'strict' | 'balanced' | 'internal' | 'custom'

export interface RedactionProfile {
  id: Exclude<RedactionProfileId, 'custom'>
  label: string
  description: string
  options: RedactionOptions
}

export const REDACTION_PROFILES: RedactionProfile[] = [
  {
    id: 'strict',
    label: 'Strict external share',
    description: 'Removes bodies, cookies, auth, query values, PII, hosts and server IPs.',
    options: {
      ...DEFAULT_REDACTION_OPTIONS,
      removeBodies: true,
      anonymizeHosts: true,
      stripServerIps: true,
    },
  },
  {
    id: 'balanced',
    label: 'Balanced',
    description: 'Redacts credentials, cookies, query values, known secrets, PII and server IPs; keeps structural bodies.',
    options: { ...DEFAULT_REDACTION_OPTIONS },
  },
  {
    id: 'internal',
    label: 'Internal debug',
    description: 'Redacts credentials/cookies/query values but keeps PII and hostnames for internal debugging.',
    options: {
      ...DEFAULT_REDACTION_OPTIONS,
      maskPersonalData: false,
      anonymizeHosts: false,
      stripServerIps: false,
    },
  },
]

export function profileFor(options: RedactionOptions): RedactionProfileId {
  const match = REDACTION_PROFILES.find((profile) =>
    (Object.keys(DEFAULT_REDACTION_OPTIONS) as Array<keyof RedactionOptions>).every(
      (key) => profile.options[key] === options[key],
    ),
  )
  return match?.id ?? 'custom'
}

export type RedactionChangeKind =
  | 'request-header'
  | 'response-header'
  | 'cookie'
  | 'query'
  | 'body'
  | 'host'
  | 'server-ip'
  | 'page-title'

export interface RedactionChange {
  entryIndex: number | null
  url: string | null
  kind: RedactionChangeKind
  field: string
  action: 'removed' | 'redacted' | 'anonymized'
  count: number
}

export interface RedactionAudit {
  counts: {
    headersRemoved: number
    headerValuesRedacted: number
    cookiesRemoved: number
    queryValuesRedacted: number
    bodiesRedacted: number
    bodiesRemoved: number
    serverIpsRemoved: number
    hostsAnonymized: number
    pageTitlesRedacted: number
  }
  changes: RedactionChange[]
  changeCount: number
}

const MAX_CHANGES = 250

function push(
  audit: RedactionAudit,
  change: RedactionChange,
): void {
  audit.changeCount += 1
  if (audit.changes.length < MAX_CHANGES) audit.changes.push(change)
}

function isUrlHeader(name: string): boolean {
  return ['location', 'referer', 'referrer', 'origin', 'content-location', 'access-control-allow-origin'].includes(
    name.toLowerCase(),
  )
}

function redactHeaderValue(
  name: string,
  value: string,
  entryUrl: string,
  options: RedactionOptions,
): string {
  if (isUrlHeader(name)) {
    try {
      const url = new URL(value, entryUrl)
      url.username = ''
      url.password = ''
      if (options.anonymizeHosts) {
        // Host anonymization is applied by redactHar; this audit only flags the field.
      }
      for (const key of [...url.searchParams.keys()]) {
        const values = url.searchParams.getAll(key)
        url.searchParams.delete(key)
        for (const item of values) {
          if (options.redactQueryValues || isSensitiveName(key)) {
            url.searchParams.append(key, item ? '[redacted]' : '')
          } else {
            url.searchParams.append(key, redactText(item, options))
          }
        }
      }
      return url.href
    } catch {
      return redactText(value, options)
    }
  }
  return redactText(value, options)
}

export function auditRedaction(
  document: HarDocument,
  overrides: Partial<RedactionOptions> = {},
): RedactionAudit {
  const options: RedactionOptions = { ...DEFAULT_REDACTION_OPTIONS, ...overrides }
  const audit: RedactionAudit = {
    counts: {
      headersRemoved: 0,
      headerValuesRedacted: 0,
      cookiesRemoved: 0,
      queryValuesRedacted: 0,
      bodiesRedacted: 0,
      bodiesRemoved: 0,
      serverIpsRemoved: 0,
      hostsAnonymized: 0,
      pageTitlesRedacted: 0,
    },
    changes: [],
    changeCount: 0,
  }
  const hosts = new Set<string>()
  for (const entry of document.entries) {
    if (entry.host) hosts.add(entry.host)
    if (entry.serverIPAddress && options.stripServerIps) {
      audit.counts.serverIpsRemoved += 1
      push(audit, {
        entryIndex: entry.index + 1,
        url: sanitizeUrlForReport(entry.url),
        kind: 'server-ip',
        field: 'serverIPAddress',
        action: 'removed',
        count: 1,
      })
    }
    for (const [side, headers] of [['request', entry.request.headers], ['response', entry.response.headers]] as const) {
      for (const header of headers) {
        const lower = header.name.toLowerCase()
        const cookieHeader = lower === 'cookie' || lower === 'set-cookie'
        const authHeader = isSensitiveHeaderName(header.name) && !cookieHeader
        if ((cookieHeader && options.removeCookies) || (authHeader && options.removeAuthHeaders)) {
          audit.counts.headersRemoved += 1
          push(audit, {
            entryIndex: entry.index + 1,
            url: sanitizeUrlForReport(entry.url),
            kind: side === 'request' ? 'request-header' : 'response-header',
            field: header.name,
            action: 'removed',
            count: 1,
          })
          continue
        }
        const redacted = redactHeaderValue(header.name, header.value, entry.url, options)
        if (redacted !== header.value) {
          audit.counts.headerValuesRedacted += 1
          push(audit, {
            entryIndex: entry.index + 1,
            url: sanitizeUrlForReport(entry.url),
            kind: side === 'request' ? 'request-header' : 'response-header',
            field: header.name,
            action: 'redacted',
            count: 1,
          })
        }
      }
    }
    if (options.removeCookies) {
      const count = entry.request.cookies.length + entry.response.cookies.length
      if (count > 0) {
        audit.counts.cookiesRemoved += count
        push(audit, {
          entryIndex: entry.index + 1,
          url: sanitizeUrlForReport(entry.url),
          kind: 'cookie',
          field: 'cookies',
          action: 'removed',
          count,
        })
      }
    }
    const redactedQueryValues = entry.query.filter(
      (query) =>
        query.value.length > 0 &&
        (options.redactQueryValues ||
          isSensitiveName(query.name) ||
          redactText(query.value, options) !== query.value),
    ).length
    if (redactedQueryValues > 0) {
      audit.counts.queryValuesRedacted += redactedQueryValues
      push(audit, {
        entryIndex: entry.index + 1,
        url: sanitizeUrlForReport(entry.url),
        kind: 'query',
        field: entry.query.map((query) => query.name).join(', '),
        action: 'redacted',
        count: redactedQueryValues,
      })
    }
    const requestBody = entry.request.postData
    if (requestBody?.text) {
      if (options.removeBodies) {
        audit.counts.bodiesRemoved += 1
        push(audit, {
          entryIndex: entry.index + 1,
          url: sanitizeUrlForReport(entry.url),
          kind: 'body',
          field: `request ${requestBody.mimeType || 'body'}`,
          action: 'removed',
          count: 1,
        })
      } else if (redactBody(requestBody.text, requestBody.mimeType, options) !== requestBody.text) {
        audit.counts.bodiesRedacted += 1
        push(audit, {
          entryIndex: entry.index + 1,
          url: sanitizeUrlForReport(entry.url),
          kind: 'body',
          field: `request ${requestBody.mimeType || 'body'}`,
          action: 'redacted',
          count: 1,
        })
      }
    }
    const content = entry.response.content
    if (content.text) {
      if (options.removeBodies) {
        audit.counts.bodiesRemoved += 1
        push(audit, {
          entryIndex: entry.index + 1,
          url: sanitizeUrlForReport(entry.url),
          kind: 'body',
          field: `response ${content.mimeType || 'body'}`,
          action: 'removed',
          count: 1,
        })
      } else if (redactBody(content.text, content.mimeType, options) !== content.text) {
        audit.counts.bodiesRedacted += 1
        push(audit, {
          entryIndex: entry.index + 1,
          url: sanitizeUrlForReport(entry.url),
          kind: 'body',
          field: `response ${content.mimeType || 'body'}`,
          action: 'redacted',
          count: 1,
        })
      }
    }
  }
  if (options.anonymizeHosts) {
    audit.counts.hostsAnonymized = hosts.size
    if (hosts.size > 0) {
      push(audit, {
        entryIndex: null,
        url: null,
        kind: 'host',
        field: `${hosts.size} unique host${hosts.size === 1 ? '' : 's'}`,
        action: 'anonymized',
        count: hosts.size,
      })
    }
  }
  for (const page of document.pages) {
    if (page.title && redactText(page.title, options) !== page.title) {
      audit.counts.pageTitlesRedacted += 1
      push(audit, {
        entryIndex: null,
        url: null,
        kind: 'page-title',
        field: 'page title',
        action: 'redacted',
        count: 1,
      })
    }
  }
  return audit
}

export function auditSummary(audit: RedactionAudit): string {
  return [
    `${audit.counts.headersRemoved} headers removed`,
    `${audit.counts.cookiesRemoved} cookies removed`,
    `${audit.counts.queryValuesRedacted} query values redacted`,
    `${audit.counts.bodiesRemoved} bodies removed`,
    `${audit.counts.bodiesRedacted} bodies rewritten`,
    `${audit.counts.serverIpsRemoved} server IPs removed`,
    `${audit.counts.hostsAnonymized} hosts anonymized`,
  ].join(' · ')
}

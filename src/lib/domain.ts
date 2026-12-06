/**
 * Small, dependency-free registrable-domain heuristic.
 *
 * A full Public Suffix List would add a large dependency and require regular
 * updates. This intentionally small list covers the most common multi-label
 * suffixes. Unknown suffixes fall back to the final two labels. The result is
 * only used to decide "first party vs third party" and is labelled as an
 * approximation in the UI.
 */
const MULTI_LABEL_SUFFIXES = new Set([
  'ac.uk',
  'co.in',
  'co.jp',
  'co.ke',
  'co.kr',
  'co.nz',
  'co.uk',
  'co.za',
  'com.ar',
  'com.au',
  'com.br',
  'com.cn',
  'com.co',
  'com.hk',
  'com.mx',
  'com.my',
  'com.pl',
  'com.sg',
  'com.tr',
  'com.tw',
  'edu.au',
  'gob.es',
  'gov.au',
  'gov.uk',
  'gov.us',
  'net.au',
  'net.nz',
  'org.au',
  'org.uk',
  'org.za',
  'ac.nz',
  'ne.jp',
  'or.jp',
  'go.jp',
])

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/

export function isIpAddress(hostname: string): boolean {
  return IPV4.test(hostname) || hostname.includes(':')
}

/** Returns a normalized eTLD+1-style value for simple third-party grouping. */
export function registrableDomain(hostname: string): string {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '')
  if (!host || host === 'localhost' || isIpAddress(host)) return host
  if (host.startsWith('[') && host.endsWith(']')) return host
  const labels = host.split('.').filter(Boolean)
  if (labels.length <= 2) return labels.join('.')
  const lastTwo = labels.slice(-2).join('.')
  if (MULTI_LABEL_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join('.')
  }
  return lastTwo
}

export function isSameSite(first: string | null, second: string | null): boolean {
  if (!first || !second) return false
  const a = registrableDomain(first)
  const b = registrableDomain(second)
  return a.length > 0 && a === b
}

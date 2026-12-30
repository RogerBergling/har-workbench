import type { NormalizedEntry } from '../har/types'
import { getHeaderValue } from '../http'
import { decodedBody } from '../content'
import { parseFormEncoded, queryParams, rawQueryParams, decodeJwt, parseJsonObject } from './decode'
import { buildOidcMessage } from './oidc'
import { decodeSamlMessage, samlStatusExplanation } from './saml'
import type {
  IdentityAnalysis,
  IdentityFlow,
  IdentityIssue,
  IdentityMessage,
  IdentityOutcome,
  IdentityProtocol,
  IdentitySeverity,
  OidcJwt,
  OidcMessage,
  SamlMessage,
} from './types'

const AUTH_RESPONSE_KEY = (message: IdentityMessage): string => {
  const oidc = message.oidc
  if (!oidc) return ''
  return [oidc.state ?? '', oidc.code ?? '', oidc.idToken?.raw ?? '', oidc.error ?? ''].join('|')
}

function entryTime(entry: NormalizedEntry): number | null {
  return entry.startedAtMs
}

function responseHeaders(entry: NormalizedEntry): Array<{ name: string; value: string }> {
  return entry.response.headers
}

function locationHeader(entry: NormalizedEntry): string | null {
  return getHeaderValue(responseHeaders(entry), 'location')
}

function responseText(entry: NormalizedEntry): string | null {
  const content = entry.response.content
  const decoded = decodedBody(content, 500_000)
  return decoded.text
}

function requestFormParams(entry: NormalizedEntry, plusAsSpace = true): Record<string, string> {
  const postData = entry.request.postData
  if (!postData?.text) return {}
  const mime = (postData.mimeType ?? '').toLowerCase()
  if (mime.includes('application/x-www-form-urlencoded') || postData.text.includes('=')) {
    return parseFormEncoded(postData.text, plusAsSpace)
  }
  return {}
}

function oidcResponseJson(entry: NormalizedEntry): Record<string, unknown> | null {
  const text = responseText(entry)
  if (!text) return null
  const mime = (entry.response.content.mimeType ?? '').toLowerCase()
  if (mime.includes('json') || text.trimStart().startsWith('{')) return parseJsonObject(text)
  return null
}

function baseMessage(entry: NormalizedEntry, protocol: IdentityProtocol, kind: IdentityMessage['kind'], role: IdentityMessage['role']): IdentityMessage {
  return {
    id: `${protocol}-${entry.id}-${kind}`,
    protocol,
    entryId: entry.id,
    timestampMs: entryTime(entry),
    timestampLabel: entry.startedDateTime,
    method: entry.method,
    status: entry.status,
    durationMs: entry.durationMs,
    url: entry.url,
    host: entry.host,
    path: entry.path,
    role,
    kind,
    saml: null,
    oidc: null,
  }
}

function looksLikeAuthorizePath(path: string): boolean {
  return /(?:^|\/)(?:authorize|auth)(?:\/|$)|\/openid-connect\/auth(?:\/|$)/i.test(path)
}

function looksLikeTokenPath(path: string): boolean {
  return /(?:^|\/)(?:token|token\/refresh)(?:\/|$)|\/openid-connect\/token(?:\/|$)/i.test(path)
}

function looksLikeUserInfoPath(path: string): boolean {
  return /(?:^|\/)(?:userinfo|user-info)(?:\/|$)|\/openid-connect\/userinfo(?:\/|$)/i.test(path)
}

function looksLikeDiscoveryPath(path: string): boolean {
  return /\/\.well-known\/(?:openid-configuration|oauth-authorization-server)(?:\/|$)/i.test(path)
}

function looksLikeJwksPath(path: string): boolean {
  return /(?:^|\/)(?:jwks|jwks\.json|\.well-known\/jwks\.json)(?:\/|$)/i.test(path)
}

function looksLikeLogoutPath(path: string): boolean {
  return /(?:^|\/)(?:logout|endsession|openid-connect\/logout|connect\/logout)(?:\/|$)/i.test(path)
}

function isOidcProtocol(params: Record<string, string>): boolean {
  if ((params.scope ?? '').split(/\s+/).includes('openid')) return true
  if ((params.response_type ?? '').includes('id_token')) return true
  return Boolean(params.nonce)
}

function isAuthResponseParams(params: Record<string, string>): boolean {
  if (!params) return false
  if (params.grant_type) return false
  return Boolean(params.code || params.id_token || params.access_token || params.error)
}

function isAuthRequestParams(params: Record<string, string>): boolean {
  return Boolean(params.response_type && params.client_id && !params.code && !params.id_token && !params.error && !params.grant_type)
}

function oidcMessage(
  entry: NormalizedEntry,
  protocol: IdentityProtocol,
  kind: IdentityMessage['kind'],
  role: IdentityMessage['role'],
  params: Record<string, string>,
  responseJson: Record<string, unknown> | null = null,
  responseLocationParams: Record<string, string> | null = null,
): IdentityMessage {
  const message = baseMessage(entry, protocol, kind, role)
  message.oidc = buildOidcMessage({
    kind: kind as OidcMessage['kind'],
    endpoint: entry.path || entry.url,
    params,
    responseStatus: entry.status,
    responseJson,
    responseLocationParams,
  })
  return message
}

async function detectEntryMessages(entry: NormalizedEntry): Promise<IdentityMessage[]> {
  const messages: IdentityMessage[] = []
  const rawQuery = rawQueryParams(entry.url)
  const query = queryParams(entry.url)
  const form = requestFormParams(entry)
  const samlForm = requestFormParams(entry, false)
  const oidcJson = oidcResponseJson(entry)
  const location = locationHeader(entry)
  const locationParams = location ? queryParams(location) : null
  const path = entry.path || (() => {
    try {
      return new URL(entry.url).pathname
    } catch {
      return ''
    }
  })()

  const samlQueryValue = rawQuery.SAMLRequest ?? rawQuery.SAMLResponse ?? query.SAMLRequest ?? query.SAMLResponse
  if (samlQueryValue) {
    const parameter = rawQuery.SAMLRequest || query.SAMLRequest ? 'SAMLRequest' : 'SAMLResponse'
    const relayState = rawQuery.RelayState ?? query.RelayState ?? null
    const signature = rawQuery.Signature ?? query.Signature
    const sigAlg = rawQuery.SigAlg ?? query.SigAlg ?? null
    const saml = await decodeSamlMessage({
      parameter,
      value: rawQuery[parameter] ?? query[parameter] ?? samlQueryValue,
      binding: 'redirect',
      relayState,
      querySignature: { sigAlg, signaturePresent: Boolean(signature) },
    })
    const message = baseMessage(entry, 'saml', saml.kind, parameter === 'SAMLRequest' ? 'request' : 'response')
    message.saml = saml
    messages.push(message)
    return messages
  }

  const samlFormValue = samlForm.SAMLRequest ?? samlForm.SAMLResponse
  if (samlFormValue) {
    const parameter = samlForm.SAMLRequest ? 'SAMLRequest' : 'SAMLResponse'
    const saml = await decodeSamlMessage({
      parameter,
      value: samlForm[parameter] ?? samlFormValue,
      binding: 'post',
      relayState: samlForm.RelayState ?? null,
    })
    const message = baseMessage(entry, 'saml', saml.kind, parameter === 'SAMLRequest' ? 'request' : 'response')
    message.saml = saml
    messages.push(message)
    return messages
  }

  // OIDC / OAuth 2 detection.
  if (looksLikeDiscoveryPath(path) && oidcJson) {
    messages.push(oidcMessage(entry, 'oidc', 'discovery', 'response', {}, oidcJson))
    return messages
  }
  if (looksLikeJwksPath(path) && oidcJson) {
    messages.push(oidcMessage(entry, 'oidc', 'jwks', 'response', {}, oidcJson))
    return messages
  }
  if (looksLikeLogoutPath(path) && (query.post_logout_redirect_uri || query.id_token_hint || query.client_id || form.post_logout_redirect_uri || form.id_token_hint)) {
    const params = { ...query, ...form }
    messages.push(oidcMessage(entry, 'oidc', 'logout', 'request', params))
    return messages
  }

  const allParams = { ...query, ...form }
  const authRequest = isAuthRequestParams(allParams) && (looksLikeAuthorizePath(path) || allParams.client_id)
  if (authRequest) {
    const protocol: IdentityProtocol = isOidcProtocol(allParams) ? 'oidc' : 'oauth2'
    messages.push(oidcMessage(entry, protocol, protocol === 'oidc' ? 'authorization-request' : 'oauth2-request', 'request', allParams))
    if (locationParams && isAuthResponseParams(locationParams)) {
      const responseProtocol: IdentityProtocol = isOidcProtocol(locationParams) || protocol === 'oidc' ? 'oidc' : 'oauth2'
      messages.push(
        oidcMessage(
          entry,
          responseProtocol,
          responseProtocol === 'oidc' ? 'authorization-response' : 'oauth2-response',
          'response',
          {},
          null,
          locationParams,
        ),
      )
    }
    return messages
  }

  if (looksLikeTokenPath(path) || allParams.grant_type) {
    const protocol: IdentityProtocol =
      Boolean(oidcJson?.id_token) ||
      (allParams.scope ?? '').split(/\s+/).includes('openid') ||
      Boolean(oidcJson?.refresh_token && oidcJson?.access_token)
        ? 'oidc'
        : 'oauth2'
    messages.push(oidcMessage(entry, protocol, 'token', 'both', allParams, oidcJson))
    return messages
  }

  if (looksLikeUserInfoPath(path)) {
    const params = allParams
    messages.push(oidcMessage(entry, 'oidc', 'userinfo', 'both', params, oidcJson))
    return messages
  }

  const formOrQueryAuthResponse = isAuthResponseParams(allParams)
  if (formOrQueryAuthResponse && !allParams.grant_type) {
    const protocol: IdentityProtocol = isOidcProtocol(allParams) || allParams.id_token ? 'oidc' : 'oauth2'
    messages.push(
      oidcMessage(
        entry,
        protocol,
        protocol === 'oidc' ? 'authorization-response' : 'oauth2-response',
        'response',
        allParams,
        oidcJson,
      ),
    )
    return messages
  }

  if (locationParams && isAuthResponseParams(locationParams)) {
    const protocol: IdentityProtocol = isOidcProtocol(locationParams) || locationParams.id_token ? 'oidc' : 'oauth2'
    messages.push(
      oidcMessage(
        entry,
        protocol,
        protocol === 'oidc' ? 'authorization-response' : 'oauth2-response',
        'response',
        {},
        null,
        locationParams,
      ),
    )
  }

  return messages
}

function dedupeAuthResponses(messages: IdentityMessage[]): IdentityMessage[] {
  const chosen = new Map<string, IdentityMessage>()
  for (const message of messages) {
    if (message.kind !== 'authorization-response' && message.kind !== 'oauth2-response') continue
    const key = AUTH_RESPONSE_KEY(message)
    if (key === '|||') continue
    const existing = chosen.get(key)
    if (!existing || (message.timestampMs ?? 0) >= (existing.timestampMs ?? 0)) {
      chosen.set(key, message)
    }
  }
  return messages.filter((message) => {
    if (message.kind !== 'authorization-response' && message.kind !== 'oauth2-response') return true
    const key = AUTH_RESPONSE_KEY(message)
    if (key === '|||') return true
    return chosen.get(key) === message
  })
}

function makeIssue(
  flowId: string,
  issues: IdentityIssue[],
  severity: IdentitySeverity,
  code: string,
  title: string,
  detail: string,
  why: string,
  next: string,
  entryIds: number[],
): void {
  const id = `${flowId}-${code}-${entryIds[0] ?? 'x'}`
  if (issues.some((issue) => issue.id === id)) return
  issues.push({ id, severity, code, title, detail, why, next, entryIds })
}

function statusSuccess(statusCode: string | null): boolean {
  return Boolean(statusCode && statusCode.endsWith(':Success'))
}

function urlKey(value: string | null | undefined): string | null {
  if (!value) return null
  try {
    const url = new URL(value)
    return `${url.origin}${url.pathname}`.replace(/\/+$/, '') || url.origin
  } catch {
    return value
  }
}

function hostOf(value: string | null | undefined): string | null {
  if (!value) return null
  try {
    return new URL(value, 'https://local.invalid').host.toLowerCase()
  } catch {
    return null
  }
}

function nearTime(a: number | null | undefined, b: number | null | undefined, windowMs: number): boolean {
  if (a === null || a === undefined || b === null || b === undefined) return false
  return Math.abs(a - b) <= windowMs
}

function flowId(protocol: IdentityProtocol, key: string): string {
  return `${protocol}-${key.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 80)}`
}

function pickFlowProtocol(messages: IdentityMessage[], fallback: IdentityProtocol): IdentityProtocol {
  if (messages.some((message) => message.protocol === 'saml')) return 'saml'
  if (messages.some((message) => message.protocol === 'oidc')) return 'oidc'
  return fallback
}

function makeFlow(
  protocol: IdentityProtocol,
  id: string,
  title: string,
  messages: IdentityMessage[],
): IdentityFlow {
  const sorted = [...messages].sort((a, b) => {
    if (a.timestampMs === null && b.timestampMs === null) return a.entryId - b.entryId
    if (a.timestampMs === null) return 1
    if (b.timestampMs === null) return -1
    return a.timestampMs - b.timestampMs
  })
  const timestamps = sorted.map((message) => message.timestampMs).filter((value): value is number => value !== null)
  const saml = sorted.find((message) => message.saml)?.saml ?? null
  const oidc = sorted.find((message) => message.oidc)?.oidc ?? null
  const participants = [...new Set(sorted.map((message) => message.host).filter(Boolean))]
  return {
    id,
    protocol,
    title,
    outcome: 'incomplete',
    startedAtMs: timestamps.length ? Math.min(...timestamps) : null,
    durationMs: timestamps.length > 1 ? Math.max(...timestamps) - Math.min(...timestamps) : null,
    participants,
    messages: sorted,
    issues: [],
    correlation: {
      clientId: sorted.find((message) => message.oidc?.clientId)?.oidc?.clientId ?? null,
      issuer:
        saml?.issuer ??
        oidc?.issuer ??
        (typeof sorted.find((message) => message.oidc?.idToken?.payload.iss)?.oidc?.idToken?.payload.iss === 'string'
          ? String(sorted.find((message) => message.oidc?.idToken?.payload.iss)?.oidc?.idToken?.payload.iss)
          : null),
      state: sorted.find((message) => message.oidc?.state)?.oidc?.state ?? null,
      nonce: sorted.find((message) => message.oidc?.nonce)?.oidc?.nonce ?? null,
      code: sorted.find((message) => message.oidc?.code)?.oidc?.code ?? null,
      requestId: saml?.id ?? null,
      inResponseTo: sorted.find((message) => message.saml?.inResponseTo)?.saml?.inResponseTo ?? null,
      relayState: sorted.find((message) => message.saml?.relayState)?.saml?.relayState ?? null,
      nameId: saml?.nameId ?? null,
      sessionIndex: saml?.sessionIndex ?? null,
    },
  }
}

function isSamlRequestKind(kind: IdentityMessage['kind']): boolean {
  return kind === 'authn-request' || kind === 'logout-request' || kind === 'unknown-request'
}

function isSamlResponseKind(kind: IdentityMessage['kind']): boolean {
  return kind === 'authn-response' || kind === 'logout-response' || kind === 'unknown-response'
}

function samlFlowTitle(messages: IdentityMessage[]): string {
  const request = messages.find((message) => message.saml && isSamlRequestKind(message.saml.kind))?.saml
  const response = messages.find((message) => message.saml && isSamlResponseKind(message.saml.kind))?.saml
  const issuer = request?.issuer ?? response?.issuer ?? messages[0]?.host ?? 'unknown entity'
  const destination = response?.destination ?? request?.destination ?? messages[0]?.host ?? 'unknown destination'
  const kind = response?.kind ?? request?.kind ?? 'saml'
  const label = kind.includes('logout') ? 'SAML single logout' : 'SAML SSO'
  return `${label} · ${issuer} → ${destination}`
}

function groupSamlFlows(messages: IdentityMessage[]): IdentityFlow[] {
  const samlMessages = messages.filter((message) => message.protocol === 'saml')
  const used = new Set<string>()
  const flows: IdentityFlow[] = []

  for (const requestMessage of samlMessages) {
    const request = requestMessage.saml
    if (!request || !isSamlRequestKind(request.kind) || used.has(requestMessage.id)) continue
    const matchingResponse = samlMessages.find((candidate) => {
      if (used.has(candidate.id) || !candidate.saml || !isSamlResponseKind(candidate.saml.kind)) return false
      const response = candidate.saml
      if (request.kind === 'authn-request' && response.kind !== 'authn-response' && response.kind !== 'unknown-response') return false
      if (request.kind === 'logout-request' && response.kind !== 'logout-response' && response.kind !== 'unknown-response') return false
      if (response.inResponseTo && request.id && response.inResponseTo === request.id) return true
      if (request.relayState && response.relayState && request.relayState === response.relayState) return true
      return Boolean(
        request.issuer && response.issuer && request.issuer === response.issuer &&
        nearTime(requestMessage.timestampMs, candidate.timestampMs, 15 * 60_000),
      )
    })
    const group = matchingResponse ? [requestMessage, matchingResponse] : [requestMessage]
    group.forEach((message) => used.add(message.id))
    const id = flowId('saml', `${request.id ?? requestMessage.entryId}-${matchingResponse?.entryId ?? 'request'}`)
    flows.push(makeFlow('saml', id, samlFlowTitle(group), group))
  }

  for (const message of samlMessages) {
    if (used.has(message.id)) continue
    const response = message.saml
    const id = flowId('saml', `${response?.id ?? message.entryId}-${message.entryId}`)
    flows.push(makeFlow('saml', id, samlFlowTitle([message]), [message]))
  }
  return flows
}

function oidcFlowTitle(messages: IdentityMessage[]): string {
  const request = messages.find((message) => message.oidc?.kind === 'authorization-request' || message.oidc?.kind === 'oauth2-request')?.oidc
  const token = messages.find((message) => message.oidc?.kind === 'token')?.oidc
  const client = request?.clientId ?? token?.clientId ?? messages[0]?.host ?? 'unknown client'
  const responseType = request?.responseType ?? ''
  const protocol = pickFlowProtocol(messages, 'oauth2')
  const label = protocol === 'oauth2'
    ? 'OAuth 2 flow'
    : responseType.includes('code')
      ? responseType.includes('id_token') || responseType.includes('token')
        ? 'OIDC hybrid flow'
        : 'OIDC authorization code flow'
      : responseType.includes('id_token')
        ? 'OIDC implicit flow'
        : 'OIDC flow'
  return `${label} · ${client}`
}

function groupOidcFlows(messages: IdentityMessage[]): IdentityFlow[] {
  const oidcMessages = messages.filter((message) => message.protocol === 'oidc' || message.protocol === 'oauth2')
  const used = new Set<string>()
  const flows: IdentityFlow[] = []
  const authRequests = oidcMessages.filter((message) => message.kind === 'authorization-request' || message.kind === 'oauth2-request')
  const authResponses = oidcMessages.filter((message) => message.kind === 'authorization-response' || message.kind === 'oauth2-response')
  const tokens = oidcMessages.filter((message) => message.kind === 'token')
  const userinfo = oidcMessages.filter((message) => message.kind === 'userinfo')
  const discovery = oidcMessages.filter((message) => message.kind === 'discovery')

  for (const requestMessage of authRequests) {
    if (used.has(requestMessage.id)) continue
    const request = requestMessage.oidc!
    const response = authResponses.find((candidate) => {
      if (used.has(candidate.id) || !candidate.oidc) return false
      const candidateOidc = candidate.oidc
      if (request.state && candidateOidc.state) return request.state === candidateOidc.state
      if (request.nonce && candidateOidc.nonce) return request.nonce === candidateOidc.nonce
      return Boolean(
        request.clientId && candidateOidc.clientId && request.clientId === candidateOidc.clientId &&
        nearTime(requestMessage.timestampMs, candidate.timestampMs, 15 * 60_000),
      )
    })
    const group = [requestMessage]
    if (response) group.push(response)
    const token = tokens.find((candidate) => {
      if (used.has(candidate.id) || !candidate.oidc) return false
      const code = response?.oidc?.code
      if (code && candidate.oidc.code) return code === candidate.oidc.code
      return Boolean(
        request.clientId && candidate.oidc.clientId && request.clientId === candidate.oidc.clientId &&
        (!response?.timestampMs || !candidate.timestampMs || candidate.timestampMs >= response.timestampMs - 1_000) &&
        nearTime(candidate.timestampMs, response?.timestampMs ?? requestMessage.timestampMs, 15 * 60_000),
      )
    })
    if (token) group.push(token)
    const latestTime = token?.timestampMs ?? response?.timestampMs ?? requestMessage.timestampMs
    const userInfoMessage = userinfo.find((candidate) => {
      if (used.has(candidate.id)) return false
      return !latestTime || !candidate.timestampMs || nearTime(candidate.timestampMs, latestTime, 10 * 60_000)
    })
    if (userInfoMessage) group.push(userInfoMessage)
    const issuer = token?.oidc?.idToken?.payload.iss
    const discoveryMessage = discovery.find((candidate) => {
      if (used.has(candidate.id) || !candidate.oidc?.discovery) return false
      const discoveryIssuer = candidate.oidc.discovery.issuer
      return Boolean(
        (typeof issuer === 'string' && discoveryIssuer === issuer) ||
        hostOf(discoveryIssuer) === requestMessage.host ||
        hostOf(discoveryIssuer) === token?.host,
      )
    })
    if (discoveryMessage) group.push(discoveryMessage)
    group.forEach((message) => used.add(message.id))
    const protocol = pickFlowProtocol(group, requestMessage.protocol)
    if (protocol === 'oidc') {
      for (const message of group) {
        if (message.protocol === 'oauth2') message.protocol = 'oidc'
        if (message.kind === 'oauth2-response') message.kind = 'authorization-response'
        if (message.kind === 'oauth2-request') message.kind = 'authorization-request'
      }
    }
    const id = flowId(protocol, `${request.state ?? requestMessage.entryId}-${token?.entryId ?? response?.entryId ?? 'request'}`)
    flows.push(makeFlow(protocol, id, oidcFlowTitle(group), group))
  }

  for (const message of oidcMessages) {
    if (used.has(message.id)) continue
    if (message.kind === 'discovery' || message.kind === 'jwks') {
      const id = flowId(message.protocol, `${message.kind}-${message.entryId}`)
      flows.push(makeFlow(message.protocol, id, message.kind === 'discovery' ? `OIDC discovery · ${message.oidc?.discovery?.issuer ?? message.host}` : `JWKS · ${message.host}`, [message]))
      used.add(message.id)
    }
  }
  for (const message of oidcMessages) {
    if (used.has(message.id)) continue
    const id = flowId(message.protocol, `${message.kind}-${message.entryId}`)
    flows.push(makeFlow(message.protocol, id, oidcFlowTitle([message]), [message]))
    used.add(message.id)
  }
  return flows
}

function isExpired(value: string | null, capturedAt: number | null, skewMs = 5 * 60_000): boolean {
  if (!value || capturedAt === null) return false
  const time = Date.parse(value)
  return Number.isFinite(time) && capturedAt > time + skewMs
}

function claimString(payload: Record<string, unknown>, key: string): string | null {
  const value = payload[key]
  return typeof value === 'string' && value ? value : null
}

function claimNumber(payload: Record<string, unknown>, key: string): number | null {
  const value = payload[key]
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function diagnoseSamlFlow(flow: IdentityFlow): void {
  const samlMessages = flow.messages.filter((message) => message.saml)
  const request = samlMessages.find((message) => message.saml && isSamlRequestKind(message.saml.kind))
  const response = samlMessages.find((message) => message.saml && isSamlResponseKind(message.saml.kind))
  const issues = flow.issues
  const flowIdValue = flow.id

  for (const message of samlMessages) {
    if (message.saml?.decodeError) {
      makeIssue(
        flowIdValue,
        issues,
        'critical',
        'saml.decode-failed',
        'SAML message could not be decoded',
        message.saml.decodeError,
        'A SAML Redirect binding must be URL-decoded, base64-decoded and DEFLATE-inflated (raw DEFLATE); POST binding is base64-only. A malformed or truncated parameter prevents decoding.',
        'Capture the raw query or form body again, or use a SAML tracer to obtain the decoded XML. Check URL encoding and proxies that rewrite query strings.',
        [message.entryId],
      )
    }
  }

  const req = request?.saml ?? null
  const res = response?.saml ?? null
  if (!res) {
    if (req) {
      makeIssue(flowIdValue, issues, 'info', 'saml.request-without-response', 'AuthnRequest without a captured response', 'The capture contains a SAML request but no matching response.', 'The login may not have completed, the capture ended early, or the response went to a different browser tab or host.', 'Check that the IdP response to the ACS URL is included in the same capture.', [request!.entryId])
    }
    return
  }

  if (!statusSuccess(res.statusCode)) {
    makeIssue(
      flowIdValue,
      issues,
      'critical',
      'saml.status-not-success',
      `SAML status is ${res.statusCode ?? 'missing'}`,
      `${res.statusCode ?? 'No StatusCode'}${res.subStatusCode ? ` / ${res.subStatusCode}` : ''}${res.statusMessage ? ` — ${res.statusMessage}` : ''}`,
      samlStatusExplanation(res.statusCode) ?? 'The IdP did not return a successful SAML response.',
      'Read the StatusMessage and the IdP logs for the same request ID. Check NameID policy, user lookup, MFA and IdP policy.',
      [response!.entryId],
    )
  }

  if (res.hasEncryptedAssertion) {
    makeIssue(
      flowIdValue,
      issues,
      'warning',
      'saml.encrypted-assertion',
      'EncryptedAssertion cannot be inspected',
      'The response contains an EncryptedAssertion. Only outer response fields were decoded.',
      'Encrypted assertions protect identity attributes in transit, but require the SP private key to decrypt. The browser cannot inspect them.',
      'Decrypt the assertion at the SP or export a decrypted SAML trace from the SP for assertion-level troubleshooting.',
      [response!.entryId],
    )
  } else if (statusSuccess(res.statusCode) && res.assertionCount === 0) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.no-assertion', 'Successful SAML response has no plaintext Assertion', 'StatusCode is Success, but no Assertion element was found.', 'The IdP response may be incomplete, use an encrypted assertion, or use a nonstandard structure.', 'Inspect the raw decoded XML and the IdP response signing/encryption settings.', [response!.entryId])
  }

  if (res.signature) {
    const method = res.signature.method?.toLowerCase() ?? ''
    if (method.includes('sha1')) {
      makeIssue(flowIdValue, issues, 'warning', 'saml.weak-signature', 'SAML signature uses SHA-1', res.signature.method ?? 'Unknown signature algorithm', 'SHA-1 is deprecated for XML signatures and should not be accepted for new deployments.', 'Move the IdP/SP signing configuration to SHA-256 or stronger.', [response!.entryId])
    } else {
      makeIssue(flowIdValue, issues, 'info', 'saml.signature-unverified', 'SAML XML signature not cryptographically verified', `XML signature present${res.signature.method ? ` (${res.signature.method.split('#').pop()})` : ''}.`, 'HAR Workbench decodes the signature and certificate reference but does not perform XML-DSig validation or trust-chain verification in the browser.', 'Validate the signature at the SP and verify the IdP signing certificate in metadata.', [response!.entryId])
    }
  } else if (res.querySignature?.signaturePresent) {
    makeIssue(flowIdValue, issues, 'info', 'saml.signature-unverified', 'SAML redirect query signature not cryptographically verified', `SigAlg=${res.querySignature.sigAlg ?? 'unknown'}.`, 'HAR Workbench decodes the signature parameter but does not verify the signed query string in the browser.', 'Validate the Redirect binding signature at the SP and confirm the IdP signing certificate.', [response!.entryId])
  } else if (res.kind === 'authn-response' || res.kind === 'logout-response') {
    makeIssue(flowIdValue, issues, 'warning', 'saml.unsigned', 'No signature found in this SAML response', 'Neither an XML Signature nor a Redirect query signature was found.', 'SAML responses should be signed by the IdP or protected by a trusted back channel; otherwise assertions can be forged.', 'Check the IdP signing configuration and whether the response was modified in transit.', [response!.entryId])
  }

  const capturedAt = response?.timestampMs ?? null
  if (res.notBefore && res.notOnOrAfter && Date.parse(res.notBefore) > Date.parse(res.notOnOrAfter)) {
    makeIssue(flowIdValue, issues, 'critical', 'saml.invalid-conditions', 'SAML Conditions NotBefore is after NotOnOrAfter', `NotBefore ${res.notBefore}; NotOnOrAfter ${res.notOnOrAfter}.`, 'The assertion validity window is internally inconsistent and cannot be valid.', 'Check IdP clock and assertion configuration.', [response!.entryId])
  }
  if (isExpired(res.notOnOrAfter, capturedAt) || isExpired(res.subjectNotOnOrAfter, capturedAt)) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.assertion-expired', 'SAML assertion was expired at capture time', `Assertion NotOnOrAfter ${res.notOnOrAfter ?? res.subjectNotOnOrAfter}.`, 'Expired assertions are rejected by valid SPs; clock skew or slow redirects are common causes.', 'Compare IdP, SP and browser clocks; check assertion lifetime and redirect latency.', [response!.entryId])
  }
  if (res.notBefore && capturedAt !== null) {
    const notBefore = Date.parse(res.notBefore)
    if (Number.isFinite(notBefore) && capturedAt < notBefore - 5 * 60_000) {
      makeIssue(flowIdValue, issues, 'warning', 'saml.not-yet-valid', 'SAML assertion was not yet valid at capture time', `NotBefore ${res.notBefore}; capture ${new Date(capturedAt).toISOString()}.`, 'A future NotBefore is rejected by SPs and usually indicates clock skew or assertion settings.', 'Compare IdP, SP and browser clocks.', [response!.entryId])
    }
  }
  if (res.audiences.length === 0) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.audience-missing', 'Assertion has no AudienceRestriction', 'No Audience element was found in the assertion Conditions.', 'Without an AudienceRestriction, the assertion is not restricted to a specific SP entityID and can be replayed against another SP.', 'Configure the IdP to include the SP entityID in AudienceRestriction.', [response!.entryId])
  }
  if (res.nameId === null && statusSuccess(res.statusCode) && !res.hasEncryptedAssertion) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.nameid-missing', 'Successful assertion has no NameID', 'No Subject/NameID element was found in the plaintext assertion.', 'The SP usually needs a subject identifier to establish a session.', 'Inspect the assertion and IdP NameID policy.', [response!.entryId])
  }
  if (req?.id && res.inResponseTo && req.id !== res.inResponseTo) {
    makeIssue(flowIdValue, issues, 'critical', 'saml.inresponseto-mismatch', 'InResponseTo does not match the AuthnRequest ID', `AuthnRequest ID ${req.id}; Response InResponseTo ${res.inResponseTo}.`, 'The response is answering a different request. A mismatch usually means a stale tab, concurrent login, or response injection.', 'Clear stale tabs, retry a single login flow, and compare IDs in both captured messages.', [request!.entryId, response!.entryId])
  } else if (req && !res.inResponseTo) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.inresponseto-missing', 'SAML response is missing InResponseTo', 'The captured response does not contain InResponseTo.', 'For solicited SSO, InResponseTo binds the response to the AuthnRequest and prevents unsolicited response injection.', 'Check IdP settings and capture a fresh login flow.', [response!.entryId])
  } else if (!req && res.inResponseTo) {
    makeIssue(flowIdValue, issues, 'info', 'saml.request-not-captured', 'SAML response references an AuthnRequest not in this capture', `InResponseTo ${res.inResponseTo}.`, 'The request may have happened before the capture started or in another tab.', 'Recapture starting before the SP redirect to the IdP.', [response!.entryId])
  }
  const expectedAcs = urlKey(req?.acsUrl ?? null)
  const responseDestination = urlKey(res.destination)
  if (expectedAcs && responseDestination && expectedAcs !== responseDestination) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.acs-mismatch', 'SAML Destination differs from requested ACS URL', `AuthnRequest ACS ${req!.acsUrl}; response Destination ${res.destination}.`, 'The response is being sent to a different endpoint than the SP requested; the SP may reject it or route it to the wrong tenant.', 'Compare the SP ACS configuration and the IdP reply URL.', [request!.entryId, response!.entryId])
  }
  if (res.subjectRecipient && responseDestination && urlKey(res.subjectRecipient) !== responseDestination) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.recipient-mismatch', 'SubjectConfirmationData Recipient differs from Destination', `Recipient ${res.subjectRecipient}; Destination ${res.destination}.`, 'The recipient URL must match the ACS endpoint that receives the assertion.', 'Align SP ACS URL, IdP reply URL and assertion recipient.', [response!.entryId])
  }
  if (res.subjectInResponseTo && req?.id && res.subjectInResponseTo !== req.id) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.subject-inresponseto-mismatch', 'SubjectConfirmationData InResponseTo differs from AuthnRequest ID', `AuthnRequest ID ${req.id}; SubjectConfirmationData InResponseTo ${res.subjectInResponseTo}.`, 'The subject confirmation is bound to a different request ID.', 'Compare the full response and request IDs; check for concurrent login attempts.', [request!.entryId, response!.entryId])
  }
  if (res.relayState && req?.relayState && res.relayState !== req.relayState) {
    makeIssue(flowIdValue, issues, 'warning', 'saml.relaystate-mismatch', 'RelayState changed between request and response', `Request ${req.relayState}; response ${res.relayState}.`, 'RelayState is opaque application state and should be echoed unchanged; a change can send the user to the wrong page.', 'Check IdP RelayState handling and any gateway rewriting.', [request!.entryId, response!.entryId])
  }
}

function diagnoseOidcFlow(flow: IdentityFlow): void {
  const oidcMessages = flow.messages.filter((message) => message.oidc)
  const request = oidcMessages.find((message) => message.kind === 'authorization-request' || message.kind === 'oauth2-request')
  const response = oidcMessages.find((message) => message.kind === 'authorization-response' || message.kind === 'oauth2-response')
  const token = oidcMessages.find((message) => message.kind === 'token')
  const userinfo = oidcMessages.find((message) => message.kind === 'userinfo')
  const discovery = oidcMessages.find((message) => message.kind === 'discovery')
  const issues = flow.issues
  const flowIdValue = flow.id
  const req = request?.oidc ?? null
  const res = response?.oidc ?? null
  const tok = token?.oidc ?? null
  const disc = discovery?.oidc?.discovery ?? null
  const clientId = req?.clientId ?? tok?.clientId ?? flow.correlation.clientId

  const checkHttp = (value: string | null, label: string, entryId: number): void => {
    if (!value) return
    try {
      const parsed = new URL(value, 'https://local.invalid')
      if (parsed.protocol === 'http:' && !['localhost', '127.0.0.1'].includes(parsed.hostname)) {
        makeIssue(flowIdValue, issues, 'warning', 'oidc.http-endpoint', `${label} uses plaintext HTTP`, value, 'Tokens, authorization codes and assertions sent over HTTP can be intercepted or modified.', 'Use HTTPS for all OIDC/OAuth endpoints except loopback local development.', [entryId])
      }
    } catch {
      // Ignore unparsable endpoint URLs.
    }
  }
  if (request) checkHttp(request.url, 'Authorization endpoint', request!.entryId)
  if (token) checkHttp(token.url, 'Token endpoint', token.entryId)
  if (disc?.authorizationEndpoint) checkHttp(disc.authorizationEndpoint, 'Discovered authorization endpoint', discovery!.entryId)
  if (disc?.tokenEndpoint) checkHttp(disc.tokenEndpoint, 'Discovered token endpoint', discovery!.entryId)
  if (disc?.userinfoEndpoint) checkHttp(disc.userinfoEndpoint, 'Discovered UserInfo endpoint', discovery!.entryId)

  if (req) {
    if (!req.state) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.state-missing', 'Authorization request is missing state', 'No state parameter was found in the authorization request.', 'state correlates the callback with the request and protects against login CSRF.', 'Add a random, single-use state value and verify it on the callback.', [request!.entryId])
    }
    if (req.redirectUri) {
      try {
        const parsed = new URL(req.redirectUri)
        if (parsed.protocol === 'http:' && !['localhost', '127.0.0.1'].includes(parsed.hostname)) {
          makeIssue(flowIdValue, issues, 'warning', 'oidc.redirect-uri-http', 'redirect_uri uses plaintext HTTP', req.redirectUri, 'Authorization codes and tokens can be intercepted on plaintext HTTP redirects.', 'Use an HTTPS redirect URI (except loopback development).', [request!.entryId])
        }
      } catch {
        // Ignore.
      }
    }
    const responseType = req.responseType ?? ''
    if (/\b(?:id_token|token)\b/.test(responseType)) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.implicit-flow', 'Implicit or hybrid response returns tokens in the front channel', `response_type=${responseType}`, 'Tokens or ID tokens in the URL fragment/query are exposed to browser history, referrers and scripts. Authorization Code + PKCE is preferred.', 'Use response_type=code with PKCE for browser clients.', [request!.entryId])
      if (!req.nonce) {
        makeIssue(flowIdValue, issues, 'warning', 'oidc.nonce-missing', 'Nonce is missing for an implicit/hybrid response', 'The authorization request does not include nonce.', 'For flows returning an ID token from the authorization endpoint, nonce binds the ID token to this request and helps prevent replay.', 'Generate a nonce, send it in the authorization request and verify it in the ID token.', [request!.entryId])
      }
    }
    if (flow.protocol === 'oidc' && (!req.scope || !req.scope.split(/\s+/).includes('openid'))) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.scope-missing-openid', 'OIDC request is missing the openid scope', `scope=${req.scope ?? '(none)'}`, 'An OIDC authentication request needs scope=openid to request an ID token and subject identity.', 'Add openid to the requested scopes.', [request!.entryId])
    }
    if (!req.redirectUri) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.redirect-uri-missing', 'Authorization request is missing redirect_uri', 'No redirect_uri parameter was found.', 'The authorization server needs the registered callback URI to return the code/tokens.', 'Register and send a redirect_uri in the authorization request.', [request!.entryId])
    }
    const publicClient = tok ? !tok.hasClientSecret && !tok.hasClientAssertion : false
    if ((req.responseType ?? '').includes('code') && !req.codeChallenge) {
      makeIssue(flowIdValue, issues, publicClient ? 'warning' : 'info', 'oidc.pkce-missing', 'PKCE is not used for an authorization code request', 'No code_challenge was found in the authorization request.', 'PKCE binds the authorization code to the client that started the flow and protects public clients against code interception.', 'Use S256 PKCE for browser and public clients.', [request!.entryId])
    }
    if (req.codeChallenge && req.codeChallengeMethod && req.codeChallengeMethod !== 'S256') {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.pkce-weak-method', 'PKCE uses plain code_challenge_method', `code_challenge_method=${req.codeChallengeMethod}`, 'plain only encodes the verifier; S256 hashes it and is required by current OAuth security guidance.', 'Use code_challenge_method=S256.', [request!.entryId])
    }
    if (disc?.codeChallengeMethodsSupported.length && req.codeChallenge && req.codeChallengeMethod && !disc.codeChallengeMethodsSupported.includes(req.codeChallengeMethod)) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.discovery-pkce-unsupported', 'Provider discovery does not advertise the PKCE method used', `Used ${req.codeChallengeMethod}; advertised ${disc.codeChallengeMethodsSupported.join(', ')}.`, 'The authorization server may reject or ignore the code challenge.', 'Check provider discovery metadata and use a supported PKCE method.', [discovery!.entryId, request!.entryId])
    }
  }

  if (res) {
    if (res.error) {
      makeIssue(flowIdValue, issues, 'critical', 'oidc.authorization-error', `Authorization error: ${res.error}`, `${res.error}${res.errorDescription ? ` — ${res.errorDescription}` : ''}${res.errorUri ? ` (${res.errorUri})` : ''}`, oauthErrorExplanation(res.error), 'Check the IdP/authorization-server logs for this client and redirect URI, and verify the request parameters.', [response!.entryId])
    }
    if (req?.state && res.state && req.state !== res.state) {
      makeIssue(flowIdValue, issues, 'critical', 'oidc.state-mismatch', 'OAuth/OIDC state mismatch', `Request state ${req.state}; response state ${res.state}.`, 'The callback belongs to a different authorization request or the state was modified. It must be rejected.', 'Ensure the same browser session, clear stale callback tabs and verify state storage.', [request!.entryId, response!.entryId])
    } else if (req?.state && !res.state) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.state-missing-response', 'Authorization response is missing state', 'The authorization request contained state but the response did not.', 'Without state the client cannot verify the callback belongs to its request.', 'Check the provider response and include and verify state.', [response!.entryId])
    }
    if (res.idToken && req) {
      if (res.idToken.decodeError) {
        makeIssue(flowIdValue, issues, 'warning', 'oidc.id-token-decode', 'ID token could not be decoded', res.idToken.decodeError, 'The token is malformed, encrypted or uses an unsupported format.', 'Inspect the raw token and use a token tracer or provider logs.', [response!.entryId])
      } else {
        const payload = res.idToken.payload
        const nonce = claimString(payload, 'nonce')
        if (req.nonce && nonce && req.nonce !== nonce) {
          makeIssue(flowIdValue, issues, 'critical', 'oidc.nonce-mismatch', 'ID token nonce does not match the authorization request', `Request nonce ${req.nonce}; token nonce ${nonce}.`, 'The ID token is not bound to this authorization request and may be replayed.', 'Verify the nonce saved with the authorization request before accepting the token.', [request!.entryId, response!.entryId])
        } else if (req.nonce && !nonce) {
          makeIssue(flowIdValue, issues, 'warning', 'oidc.nonce-missing-token', 'Authorization request nonce is missing from the ID token', `Request nonce ${req.nonce}.`, 'The ID token does not prove it belongs to this request.', 'Check the provider and include/validate nonce.', [response!.entryId])
        }
      }
    }
  }

  if (tok) {
    const tokenMessage = token!
    if (tokenStatusFailed(tok)) {
      makeIssue(flowIdValue, issues, 'critical', 'oidc.token-error', `Token endpoint failed (HTTP ${tok.responseStatus})`, `${tok.error ?? tok.responseJson?.error ?? 'No OAuth error code'}${tok.errorDescription ? ` — ${tok.errorDescription}` : ''}`, oauthErrorExplanation(tok.error ?? (typeof tok.responseJson?.error === 'string' ? tok.responseJson.error : null)), 'Check the authorization code, redirect_uri, PKCE verifier, client authentication and token endpoint logs.', [tokenMessage.entryId])
    }
    if (res?.code && tok.code && res.code !== tok.code) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.code-mismatch', 'Token request code differs from the authorization response code', `Authorization response ${res.code}; token request ${tok.code}.`, 'The token request is exchanging a different authorization code than the one just issued.', 'Check for concurrent flows, multiple tabs or a stale code.', [response!.entryId, tokenMessage.entryId])
    }
    if (req?.redirectUri && tok.redirectUri && req.redirectUri !== tok.redirectUri) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.redirect-uri-mismatch', 'redirect_uri differs between authorization and token requests', `Authorization request ${req.redirectUri}; token request ${tok.redirectUri}.`, 'The authorization server requires the token request redirect_uri to match the one used for the code.', 'Send the exact same redirect_uri in both requests.', [request!.entryId, tokenMessage.entryId])
    }
    if (tok.hasClientSecret) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.client-secret-in-browser', 'client_secret appears in a captured token request', 'The token request body contains client_secret.', 'A confidential client secret in browser traffic can be read by anyone with access to the HAR and is not a secret anymore.', 'Use a public client with PKCE or move the token exchange to a confidential backend.', [tokenMessage.entryId])
    }
    if (!tok.hasIdToken && (req?.scope ?? '').split(/\s+/).includes('openid')) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.id-token-missing', 'Token response has no ID token', 'The authorization request asked for openid scope, but the token response does not contain id_token.', 'OIDC code flow should return an ID token when the openid scope is requested.', 'Check the provider scope and grant configuration and the token response.', [tokenMessage.entryId])
    }
    if (tok.idToken && req) {
      const jwt = tok.idToken
      if (!jwt.decodeError) diagnoseIdToken(flow, jwt, tokenMessage.entryId, clientId, disc, req)
    }
  }

  if (userinfo) {
    const userMessage = userinfo!
    if (userMessage.status >= 400) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.userinfo-error', `UserInfo endpoint returned HTTP ${userMessage.status}`, 'The UserInfo request failed.', 'The access token may be rejected, expired or missing the userinfo scope/audience.', 'Check the access token and provider UserInfo logs.', [userMessage.entryId])
    }
    const sub = claimString(tok?.idToken?.payload ?? {}, 'sub')
    const userSub = typeof userMessage.oidc?.responseJson?.sub === 'string' ? userMessage.oidc.responseJson.sub : null
    if (sub && userSub && sub !== userSub) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.userinfo-sub-mismatch', 'UserInfo sub differs from ID token sub', `ID token sub ${sub}; UserInfo sub ${userSub}.`, 'The two endpoints describe different subjects; tokens may be mixed or the provider has an inconsistent subject mapping.', 'Check issuer/subject mapping and token binding.', [token?.entryId ?? userMessage.entryId, userMessage.entryId])
    }
  }

  if (discovery) {
    if (discovery.status >= 400) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.discovery-error', `OIDC discovery returned HTTP ${discovery.status}`, 'The discovery document request failed.', 'The client cannot discover endpoints and capabilities reliably.', 'Check the issuer URL and discovery endpoint availability.', [discovery.entryId])
    } else if (disc && (!disc.authorizationEndpoint || !disc.tokenEndpoint || !disc.jwksUri)) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.discovery-incomplete', 'OIDC discovery document is missing required endpoints', 'One or more of authorization_endpoint, token_endpoint or jwks_uri is missing.', 'Clients rely on discovery metadata to locate the provider endpoints and keys.', 'Fix the provider metadata or configure endpoints explicitly.', [discovery.entryId])
    }
    if (disc?.issuer && flow.correlation.issuer && disc.issuer !== flow.correlation.issuer) {
      makeIssue(flowIdValue, issues, 'warning', 'oidc.issuer-mismatch', 'Discovery issuer differs from token issuer', `Discovery ${disc.issuer}; token ${flow.correlation.issuer}.`, 'OIDC requires the issuer identifier in tokens to match the provider issuer exactly.', 'Check the issuer URL and provider metadata.', [discovery.entryId])
    }
  }

  if (req && !res && !tok) {
    makeIssue(flowIdValue, issues, 'info', 'oidc.incomplete-flow', 'OIDC flow is incomplete in this capture', 'An authorization request was captured without a callback or token exchange.', 'The capture may have ended before the callback or the login did not finish.', 'Capture the callback URL and token exchange together with the authorization request.', [request!.entryId])
  }
}

function tokenStatusFailed(tok: OidcMessage): boolean {
  return tok.responseStatus >= 400 || Boolean(tok.error) || typeof tok.responseJson?.error === 'string'
}

function diagnoseIdToken(
  flow: IdentityFlow,
  jwt: OidcJwt,
  entryId: number,
  clientId: string | null,
  discovery: OidcMessage['discovery'],
  request: OidcMessage,
): void {
  const issues = flow.issues
  const flowIdValue = flow.id
  const payload = jwt.payload
  const header = jwt.header
  if (jwt.decodeError) {
    makeIssue(flowIdValue, issues, 'warning', 'oidc.id-token-decode', 'ID token could not be decoded', jwt.decodeError, 'The ID token is malformed, encrypted or unsupported.', 'Inspect the raw token and provider logs.', [entryId])
    return
  }
  const alg = claimString(header, 'alg')
  if (!alg || alg.toLowerCase() === 'none') {
    makeIssue(flowIdValue, issues, 'critical', 'oidc.id-token-alg-none', 'ID token uses alg=none or has no algorithm', `JWT header alg=${alg ?? '(missing)'}.`, 'An unsigned ID token can be forged by anyone.', 'Configure the provider to sign ID tokens and reject unsigned tokens.', [entryId])
  }
  if (!jwt.signaturePresent) {
    makeIssue(flowIdValue, issues, 'critical', 'oidc.id-token-unsigned', 'ID token has no signature segment', 'The compact JWT has no third segment.', 'The token is not integrity-protected.', 'Require signed ID tokens and validate the signature against the provider JWKS.', [entryId])
  } else {
    makeIssue(flowIdValue, issues, 'info', 'oidc.id-token-signature-unverified', 'ID token signature not cryptographically verified', `JWT alg=${alg ?? 'unknown'}.`, 'HAR Workbench decodes the JWT header and claims but does not fetch JWKS or verify the signature in the browser.', 'Validate the signature, issuer, audience and expiry in the application or gateway; compare the key ID with provider JWKS.', [entryId])
  }
  const required = ['iss', 'sub', 'aud', 'exp', 'iat']
  const missing = required.filter((key) => payload[key] === undefined || payload[key] === null || payload[key] === '')
  if (missing.length > 0) {
    makeIssue(flowIdValue, issues, 'critical', 'oidc.id-token-claims-missing', `ID token is missing required claim${missing.length === 1 ? '' : 's'}: ${missing.join(', ')}`, `Missing ${missing.join(', ')}.`, 'OIDC ID tokens require issuer, subject, audience, expiration and issued-at claims; without them the token cannot be validated safely.', 'Check the provider ID token configuration and client scopes.', [entryId])
  }
  const iss = claimString(payload, 'iss')
  if (iss && discovery?.issuer && iss !== discovery.issuer) {
    makeIssue(flowIdValue, issues, 'critical', 'oidc.id-token-issuer-mismatch', 'ID token issuer differs from discovery issuer', `Token iss ${iss}; discovery issuer ${discovery.issuer}.`, 'The token was issued by a different issuer than the metadata the client trusts.', 'Verify the issuer URL and provider metadata; reject mismatched issuers.', [entryId])
  }
  const aud = payload.aud
  if (aud !== undefined && clientId) {
    if (typeof aud === 'string') {
      if (aud !== clientId) {
        makeIssue(flowIdValue, issues, 'critical', 'oidc.id-token-audience', 'ID token audience does not include this client', `aud=${aud}; client_id=${clientId}.`, 'A token issued for a different client must be rejected to prevent token substitution.', 'Check the client_id sent in the authorization request and provider audience mapping.', [entryId])
      }
    } else if (Array.isArray(aud)) {
      if (!aud.includes(clientId)) {
        makeIssue(flowIdValue, issues, 'critical', 'oidc.id-token-audience', 'ID token audience does not include this client', `aud=${aud.join(', ')}; client_id=${clientId}.`, 'A token issued for another audience must be rejected.', 'Verify the client_id and provider audience configuration.', [entryId])
      } else if (aud.length > 1) {
        const azp = claimString(payload, 'azp')
        if (!azp) {
          makeIssue(flowIdValue, issues, 'warning', 'oidc.id-token-azp-missing', 'Multiple audiences without azp claim', `aud=${aud.join(', ')}; azp missing.`, 'With multiple audiences, azp identifies the authorized party; its absence can make audience validation ambiguous.', 'Have the provider include azp or use a single audience.', [entryId])
        } else if (azp !== clientId) {
          makeIssue(flowIdValue, issues, 'warning', 'oidc.id-token-azp-mismatch', 'ID token azp does not match the client', `azp=${azp}; client_id=${clientId}.`, 'The authorized party does not match this client.', 'Check the client and provider configuration.', [entryId])
        }
      }
    }
  }
  const capturedAt = flow.messages.find((message) => message.entryId === entryId)?.timestampMs ?? flow.startedAtMs
  const exp = claimNumber(payload, 'exp')
  if (exp !== null && capturedAt !== null && capturedAt / 1000 > exp + 300) {
    makeIssue(flowIdValue, issues, 'warning', 'oidc.id-token-expired', 'ID token was expired at capture time', `exp ${new Date(exp * 1000).toISOString()}; capture ${new Date(capturedAt).toISOString()}.`, 'Expired ID tokens should be rejected; clock skew or delayed processing can cause this.', 'Compare client, server and provider clocks; issue a fresh token.', [entryId])
  }
  const iat = claimNumber(payload, 'iat')
  if (iat !== null && capturedAt !== null && iat * 1000 > capturedAt + 300_000) {
    makeIssue(flowIdValue, issues, 'warning', 'oidc.id-token-iat-future', 'ID token iat is in the future', `iat ${new Date(iat * 1000).toISOString()}; capture ${new Date(capturedAt).toISOString()}.`, 'Issued-at in the future indicates clock skew or a replayed/forged token.', 'Compare clocks and check token issuer.', [entryId])
  }
  const nonce = claimString(payload, 'nonce')
  if (request.nonce && nonce && request.nonce !== nonce) {
    makeIssue(flowIdValue, issues, 'critical', 'oidc.nonce-mismatch', 'ID token nonce does not match the authorization request', `Request nonce ${request.nonce}; token nonce ${nonce}.`, 'The ID token is not bound to this request and may be replayed.', 'Verify the stored nonce before accepting the token.', [entryId])
  } else if (request.nonce && !nonce) {
    makeIssue(flowIdValue, issues, 'warning', 'oidc.nonce-missing-token', 'Authorization request nonce is missing from the ID token', `Request nonce ${request.nonce}.`, 'The ID token cannot be bound to this request.', 'Check provider nonce handling.', [entryId])
  }
}

function oauthErrorExplanation(error: string | null): string {
  if (!error) return 'The authorization or token endpoint returned an error. Check provider logs and request parameters.'
  const map: Record<string, string> = {
    access_denied: 'The user or policy denied the authorization request.',
    login_required: 'The authorization server requires the user to authenticate.',
    interaction_required: 'The authorization server requires user interaction.',
    consent_required: 'The user has not consented to the requested scopes.',
    invalid_request: 'The request is missing or has invalid parameters.',
    unauthorized_client: 'The client is not allowed to use this grant type or response type.',
    unsupported_response_type: 'The provider does not support the requested response_type.',
    invalid_scope: 'One or more requested scopes are invalid or disallowed.',
    server_error: 'The authorization server encountered an unexpected error.',
    temporarily_unavailable: 'The authorization server is temporarily unavailable.',
    invalid_client: 'Client authentication failed; check client_id, secret/assertion and authentication method.',
    invalid_grant: 'The code, refresh token, redirect URI or PKCE verifier is invalid, expired or already used.',
    redirect_uri_mismatch: 'The redirect_uri does not exactly match a registered callback URI.',
    invalid_token: 'The access token is invalid or expired.',
    insufficient_scope: 'The access token lacks the required scope.',
  }
  return map[error] ?? `OAuth/OIDC error ${error}. Check provider logs and request parameters.`
}

function finalizeFlow(flow: IdentityFlow): void {
  const critical = flow.issues.some((issue) => issue.severity === 'critical')
  const warning = flow.issues.some((issue) => issue.severity === 'warning')
  const failedStatus = flow.messages.some((message) => {
    if (message.protocol === 'saml' && message.saml?.statusCode && !statusSuccess(message.saml.statusCode)) return true
    if (message.oidc?.error) return true
    if (message.kind === 'token' && message.status >= 400) return true
    return false
  })
  let outcome: IdentityOutcome
  if (critical || failedStatus) outcome = 'failure'
  else if (flow.messages.length === 1 && flow.messages[0]?.role === 'request') outcome = 'incomplete'
  else if (warning) outcome = 'warning'
  else if (flow.protocol === 'saml' && !flow.messages.some((message) => message.saml && isSamlResponseKind(message.saml.kind))) outcome = 'incomplete'
  else if ((flow.protocol === 'oidc' || flow.protocol === 'oauth2') && !flow.messages.some((message) => message.kind === 'authorization-response' || message.kind === 'oauth2-response' || message.kind === 'token')) outcome = 'incomplete'
  else outcome = 'success'
  flow.outcome = outcome
}

export async function analyzeIdentity(document: { entries: NormalizedEntry[] }): Promise<IdentityAnalysis> {
  const detected: IdentityMessage[] = []
  for (const entry of document.entries) {
    const messages = await detectEntryMessages(entry)
    detected.push(...messages)
  }
  const messages = dedupeAuthResponses(detected).sort((left, right) => {
    if (left.timestampMs === null && right.timestampMs === null) return left.entryId - right.entryId
    if (left.timestampMs === null) return 1
    if (right.timestampMs === null) return -1
    return left.timestampMs - right.timestampMs || left.entryId - right.entryId
  })

  const samlFlows = groupSamlFlows(messages)
  const oidcFlows = groupOidcFlows(messages)
  const flows = [...samlFlows, ...oidcFlows]
  for (const flow of flows) {
    if (flow.protocol === 'saml') diagnoseSamlFlow(flow)
    else diagnoseOidcFlow(flow)
    finalizeFlow(flow)
  }
  const issues = flows.flatMap((flow) => flow.issues)
  const counts = {
    saml: messages.filter((message) => message.protocol === 'saml').length,
    oidc: messages.filter((message) => message.protocol === 'oidc').length,
    oauth2: messages.filter((message) => message.protocol === 'oauth2').length,
    flows: flows.length,
    critical: issues.filter((issue) => issue.severity === 'critical').length,
    warning: issues.filter((issue) => issue.severity === 'warning').length,
    info: issues.filter((issue) => issue.severity === 'info').length,
  }
  return { messages, flows, issues, counts }
}

export function decodeJwtForUi(raw: string): OidcJwt {
  return decodeJwt(raw)
}

export function decodeSamlForUi(raw: string): Promise<SamlMessage> {
  return decodeSamlMessage({ parameter: 'SAMLResponse', value: raw, binding: 'post' })
}

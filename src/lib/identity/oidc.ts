import { decodeJwt, parseJsonObject } from './decode'
import type { OidcDiscovery, OidcJwt, OidcMessage, OidcMessageKind } from './types'

function stringValue(value: unknown): string | null {
  return typeof value === 'string' && value ? value : null
}

function numberValue(value: unknown): number | null {
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : null
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  return value.filter((item): item is string => typeof item === 'string')
}

export function parseDiscovery(json: Record<string, unknown> | null): OidcDiscovery | null {
  if (!json || typeof json.issuer !== 'string') return null
  return {
    issuer: stringValue(json.issuer),
    authorizationEndpoint: stringValue(json.authorization_endpoint),
    tokenEndpoint: stringValue(json.token_endpoint),
    userinfoEndpoint: stringValue(json.userinfo_endpoint),
    jwksUri: stringValue(json.jwks_uri),
    registrationEndpoint: stringValue(json.registration_endpoint),
    endSessionEndpoint: stringValue(json.end_session_endpoint),
    responseTypesSupported: stringArray(json.response_types_supported),
    responseModesSupported: stringArray(json.response_modes_supported),
    grantTypesSupported: stringArray(json.grant_types_supported),
    scopesSupported: stringArray(json.scopes_supported),
    codeChallengeMethodsSupported: stringArray(json.code_challenge_methods_supported),
    idTokenSigningAlgs: stringArray(json.id_token_signing_alg_values_supported),
  }
}

function describeJwt(jwt: OidcJwt, lines: string[]): void {
  if (jwt.decodeError) {
    lines.push(`ID token: ${jwt.decodeError}`)
    return
  }
  const header = jwt.header
  const payload = jwt.payload
  const alg = stringValue(header.alg)
  lines.push(
    `ID token JWT: alg=${alg ?? 'unknown'}${jwt.signaturePresent ? ', signature segment present' : ', no signature segment'}. The signature is decoded, not cryptographically verified in the browser.`,
  )
  if (payload.iss !== undefined) lines.push(`ID token iss: ${String(payload.iss)}`)
  if (payload.sub !== undefined) lines.push('ID token sub: present (subject identifier).')
  if (payload.aud !== undefined) {
    lines.push(`ID token aud: ${Array.isArray(payload.aud) ? payload.aud.join(', ') : String(payload.aud)}`)
  }
  if (typeof payload.exp === 'number') lines.push(`ID token exp: ${new Date(payload.exp * 1000).toISOString()}`)
  if (typeof payload.iat === 'number') lines.push(`ID token iat: ${new Date(payload.iat * 1000).toISOString()}`)
  if (typeof payload.nonce === 'string') lines.push('ID token nonce: present (bind to the authorization request nonce).')
  if (typeof payload.azp === 'string') lines.push(`ID token azp: ${payload.azp}`)
  if (typeof payload.at_hash === 'string') lines.push('ID token at_hash: present (binds the access token to the ID token).')
  if (typeof payload.acr === 'string') lines.push(`ID token acr: ${payload.acr}`)
  if (Array.isArray(payload.amr)) lines.push(`ID token amr: ${payload.amr.map(String).join(', ')}`)
}

export function buildOidcMessage(input: {
  kind: OidcMessageKind
  endpoint: string
  params: Record<string, string>
  responseStatus: number
  responseJson?: Record<string, unknown> | null
  responseLocationParams?: Record<string, string> | null
}): OidcMessage {
  const params = { ...input.params, ...(input.responseLocationParams ?? {}) }
  const responseJson = input.responseJson ?? null
  const rawIdToken =
    stringValue(responseJson?.id_token) ??
    stringValue(params.id_token) ??
    null
  const idToken = rawIdToken ? decodeJwt(rawIdToken) : null
  const discovery = input.kind === 'discovery' ? parseDiscovery(responseJson) : null
  const hasAccessToken = Boolean(stringValue(responseJson?.access_token) ?? stringValue(params.access_token))
  const hasRefreshToken = Boolean(stringValue(responseJson?.refresh_token) ?? stringValue(params.refresh_token))
  const hasIdToken = Boolean(rawIdToken)
  const message: OidcMessage = {
    kind: input.kind,
    endpoint: input.endpoint,
    clientId: stringValue(params.client_id),
    redirectUri: stringValue(params.redirect_uri),
    responseType: stringValue(params.response_type),
    responseMode: stringValue(params.response_mode),
    scope: stringValue(params.scope),
    state: stringValue(params.state),
    nonce: stringValue(params.nonce),
    code: stringValue(params.code),
    codeChallenge: stringValue(params.code_challenge),
    codeChallengeMethod: stringValue(params.code_challenge_method),
    grantType: stringValue(params.grant_type) ?? stringValue(responseJson?.grant_type),
    error: stringValue(params.error),
    errorDescription: stringValue(params.error_description),
    errorUri: stringValue(params.error_uri),
    issuer: stringValue(params.iss) ?? discovery?.issuer ?? null,
    tokenType: stringValue(responseJson?.token_type) ?? stringValue(params.token_type),
    expiresIn: numberValue(responseJson?.expires_in) ?? numberValue(params.expires_in),
    hasAccessToken,
    hasRefreshToken,
    hasIdToken,
    hasClientSecret: Boolean(stringValue(params.client_secret)),
    hasClientAssertion: Boolean(stringValue(params.client_assertion)),
    idToken,
    discovery,
    responseStatus: input.responseStatus,
    responseJson,
    params,
    explanation: [],
  }

  const lines: string[] = []
  if (input.kind === 'discovery') {
    lines.push(`OpenID Provider discovery document for issuer ${discovery?.issuer ?? 'unknown'}.`)
    if (discovery?.authorizationEndpoint) lines.push(`Authorization endpoint: ${discovery.authorizationEndpoint}`)
    if (discovery?.tokenEndpoint) lines.push(`Token endpoint: ${discovery.tokenEndpoint}`)
    if (discovery?.userinfoEndpoint) lines.push(`UserInfo endpoint: ${discovery.userinfoEndpoint}`)
    if (discovery?.jwksUri) lines.push(`JWKS URI: ${discovery.jwksUri}`)
    if (discovery?.responseTypesSupported.length) lines.push(`Supported response types: ${discovery.responseTypesSupported.join(', ')}`)
    if (discovery?.codeChallengeMethodsSupported.length) lines.push(`PKCE methods advertised: ${discovery.codeChallengeMethodsSupported.join(', ')}`)
  } else if (input.kind === 'jwks') {
    const keyCount = Array.isArray(responseJson?.keys) ? responseJson.keys.length : 0
    lines.push(`JWKS response contains ${keyCount} public key${keyCount === 1 ? '' : 's'}. The browser does not fetch JWKS to verify signatures automatically.`)
  } else if (input.kind === 'authorization-request' || input.kind === 'oauth2-request') {
    lines.push(`Authorization request to ${input.endpoint}.`)
    if (message.clientId) lines.push(`Client ID: ${message.clientId}`)
    if (message.redirectUri) lines.push(`Redirect URI: ${message.redirectUri}`)
    if (message.responseType) lines.push(`Response type: ${message.responseType}`)
    if (message.scope) lines.push(`Scope: ${message.scope}`)
    if (message.state) lines.push('state is present (correlates the callback and protects against CSRF).')
    if (message.nonce) lines.push('nonce is present (binds the ID token to this request).')
    if (message.codeChallenge) {
      lines.push(`PKCE code_challenge is present (${message.codeChallengeMethod ?? 'plain'}).`)
    }
    if (message.responseMode) lines.push(`Response mode: ${message.responseMode}`)
  } else if (input.kind === 'authorization-response' || input.kind === 'oauth2-response') {
    lines.push(`Authorization response captured from ${input.endpoint}.`)
    if (message.code) lines.push('Authorization code is present.')
    if (message.state) lines.push('state is present; compare it with the authorization request state.')
    if (message.error) {
      lines.push(`Authorization error: ${message.error}${message.errorDescription ? ` — ${message.errorDescription}` : ''}`)
    }
    if (message.hasIdToken) lines.push('id_token is present in the front-channel response.')
    if (message.hasAccessToken) lines.push('access_token is present in the front-channel response.')
  } else if (input.kind === 'token') {
    lines.push(`Token request to ${input.endpoint}${message.grantType ? ` using grant_type=${message.grantType}` : ''}.`)
    if (message.code) lines.push('Authorization code is present in the request.')
    if (message.redirectUri) lines.push(`redirect_uri: ${message.redirectUri}`)
    if (message.hasClientSecret) lines.push('client_secret is present in the request body (avoid exposing confidential client secrets in browser traffic).')
    if (message.hasClientAssertion) lines.push('client_assertion is present (private_key_jwt or client assertion authentication).')
    if (input.responseStatus >= 400) {
      lines.push(`Token endpoint returned HTTP ${input.responseStatus}${message.error ? ` (${message.error}${message.errorDescription ? `: ${message.errorDescription}` : ''})` : ''}.`)
    } else {
      lines.push(`Token endpoint returned HTTP ${input.responseStatus}.`)
      if (message.tokenType) lines.push(`Token type: ${message.tokenType}`)
      if (message.expiresIn !== null) lines.push(`Access token lifetime: ${message.expiresIn} seconds.`)
      if (message.hasAccessToken) lines.push('access_token is present in the response.')
      if (message.hasRefreshToken) lines.push('refresh_token is present in the response.')
      if (message.hasIdToken) lines.push('id_token is present in the response.')
    }
  } else if (input.kind === 'userinfo') {
    lines.push(`UserInfo request to ${input.endpoint} returned HTTP ${input.responseStatus}.`)
    if (responseJson?.sub !== undefined) lines.push(`UserInfo sub: ${String(responseJson.sub)}`)
    if (responseJson?.email !== undefined) lines.push('UserInfo email claim is present.')
  } else if (input.kind === 'logout') {
    lines.push(`OpenID Connect logout request to ${input.endpoint}.`)
  }
  if (idToken) describeJwt(idToken, lines)
  return { ...message, explanation: lines }
}

export function idTokenAsRecord(jwt: OidcJwt): Record<string, unknown> {
  return jwt.payload
}

export function oidcResponseJson(text: string | null | undefined): Record<string, unknown> | null {
  return parseJsonObject(text)
}

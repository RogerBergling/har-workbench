export type IdentityProtocol = 'saml' | 'oidc' | 'oauth2'

export type IdentitySeverity = 'critical' | 'warning' | 'info'

export type IdentityOutcome = 'success' | 'failure' | 'incomplete' | 'warning'

export interface IdentityIssue {
  id: string
  severity: IdentitySeverity
  code: string
  title: string
  detail: string
  why: string
  next: string
  entryIds: number[]
}

export interface SamlSignatureInfo {
  present: boolean
  method: string | null
  digestMethod: string | null
  keyInfo: boolean
  certificate: boolean
}

export interface SamlAttribute {
  name: string
  friendlyName: string | null
  nameFormat: string | null
  values: string[]
}

export type SamlMessageKind =
  | 'authn-request'
  | 'authn-response'
  | 'logout-request'
  | 'logout-response'
  | 'unknown-request'
  | 'unknown-response'

export interface SamlMessage {
  kind: SamlMessageKind
  binding: 'redirect' | 'post' | 'unknown'
  parameter: 'SAMLRequest' | 'SAMLResponse'
  rootElement: string
  id: string | null
  version: string | null
  issueInstant: string | null
  destination: string | null
  issuer: string | null
  inResponseTo: string | null
  relayState: string | null
  statusCode: string | null
  subStatusCode: string | null
  statusMessage: string | null
  acsUrl: string | null
  protocolBinding: string | null
  forceAuthn: boolean | null
  isPassive: boolean | null
  nameIdPolicyFormat: string | null
  nameIdPolicyAllowCreate: boolean | null
  requestedAuthnContext: string[]
  nameId: string | null
  nameIdFormat: string | null
  nameIdQualifier: string | null
  spNameQualifier: string | null
  sessionIndex: string | null
  authnInstant: string | null
  sessionNotOnOrAfter: string | null
  authnContextClassRef: string | null
  authnContextDeclRef: string | null
  authenticatingAuthorities: string[]
  audiences: string[]
  notBefore: string | null
  notOnOrAfter: string | null
  subjectConfirmationMethod: string | null
  subjectRecipient: string | null
  subjectInResponseTo: string | null
  subjectNotBefore: string | null
  subjectNotOnOrAfter: string | null
  attributes: SamlAttribute[]
  signature: SamlSignatureInfo | null
  querySignature: {
    sigAlg: string | null
    signaturePresent: boolean
  } | null
  hasEncryptedAssertion: boolean
  assertionCount: number
  xml: string | null
  compression: 'deflate' | 'raw-deflate' | 'none' | 'unknown'
  decodedBytes: number | null
  decodeError: string | null
  explanation: string[]
}

export interface OidcJwt {
  raw: string
  header: Record<string, unknown>
  payload: Record<string, unknown>
  signaturePresent: boolean
  decodeError: string | null
}

export type OidcMessageKind =
  | 'discovery'
  | 'jwks'
  | 'authorization-request'
  | 'authorization-response'
  | 'token'
  | 'userinfo'
  | 'logout'
  | 'oauth2-request'
  | 'oauth2-response'

export interface OidcDiscovery {
  issuer: string | null
  authorizationEndpoint: string | null
  tokenEndpoint: string | null
  userinfoEndpoint: string | null
  jwksUri: string | null
  registrationEndpoint: string | null
  endSessionEndpoint: string | null
  responseTypesSupported: string[]
  responseModesSupported: string[]
  grantTypesSupported: string[]
  scopesSupported: string[]
  codeChallengeMethodsSupported: string[]
  idTokenSigningAlgs: string[]
}

export interface OidcMessage {
  kind: OidcMessageKind
  endpoint: string
  clientId: string | null
  redirectUri: string | null
  responseType: string | null
  responseMode: string | null
  scope: string | null
  state: string | null
  nonce: string | null
  code: string | null
  codeChallenge: string | null
  codeChallengeMethod: string | null
  grantType: string | null
  error: string | null
  errorDescription: string | null
  errorUri: string | null
  issuer: string | null
  tokenType: string | null
  expiresIn: number | null
  hasAccessToken: boolean
  hasRefreshToken: boolean
  hasIdToken: boolean
  hasClientSecret: boolean
  hasClientAssertion: boolean
  idToken: OidcJwt | null
  discovery: OidcDiscovery | null
  responseStatus: number
  responseJson: Record<string, unknown> | null
  params: Record<string, string>
  explanation: string[]
}

export type IdentityMessageKind = SamlMessageKind | OidcMessageKind

export interface IdentityMessage {
  id: string
  protocol: IdentityProtocol
  entryId: number
  timestampMs: number | null
  timestampLabel: string | null
  method: string
  status: number
  durationMs: number
  url: string
  host: string
  path: string
  role: 'request' | 'response' | 'both'
  kind: IdentityMessageKind
  saml: SamlMessage | null
  oidc: OidcMessage | null
}

export interface IdentityFlow {
  id: string
  protocol: IdentityProtocol
  title: string
  outcome: IdentityOutcome
  startedAtMs: number | null
  durationMs: number | null
  participants: string[]
  messages: IdentityMessage[]
  issues: IdentityIssue[]
  correlation: {
    clientId: string | null
    issuer: string | null
    state: string | null
    nonce: string | null
    code: string | null
    requestId: string | null
    inResponseTo: string | null
    relayState: string | null
    nameId: string | null
    sessionIndex: string | null
  }
}

export interface IdentityAnalysis {
  messages: IdentityMessage[]
  flows: IdentityFlow[]
  issues: IdentityIssue[]
  counts: {
    saml: number
    oidc: number
    oauth2: number
    flows: number
    critical: number
    warning: number
    info: number
  }
}

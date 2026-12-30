import { describe, expect, it } from 'vitest'
import { parseXml, textContent } from './xml'
import { decodeSamlMessage } from './saml'
import { analyzeIdentity } from './analyze'
import { decodeJwt } from './decode'
import { makeRawEntry, makeRawHar, parseHar, BASE_TIME } from '../../test/fixtures'

function base64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64')
}

async function compressBase64(xml: string, format: 'deflate' | 'deflate-raw' = 'deflate-raw'): Promise<string> {
  const stream = new Blob([xml]).stream().pipeThrough(new CompressionStream(format))
  const buffer = await new Response(stream).arrayBuffer()
  return base64(new Uint8Array(buffer))
}

function b64(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64')
}

function samlRequestXml(): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req123" Version="2.0" IssueInstant="2026-01-01T00:00:01Z" Destination="https://idp.example.com/sso" AssertionConsumerServiceURL="https://sp.example.com/acs" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
  <saml:Issuer>https://sp.example.com/metadata</saml:Issuer>
  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>
</samlp:AuthnRequest>`
}

function samlResponseXml(options: { status?: string; inResponseTo?: string; audience?: string | null; signature?: boolean; nameId?: string | null; notOnOrAfter?: string } = {}): string {
  const status = options.status ?? 'urn:oasis:names:tc:SAML:2.0:status:Success'
  const inResponseTo = options.inResponseTo ?? '_req123'
  const audience = options.audience === undefined ? 'https://sp.example.com/metadata' : options.audience
  const nameId = options.nameId === undefined ? 'alice@example.com' : options.nameId
  const notOnOrAfter = options.notOnOrAfter ?? '2026-01-01T00:10:00Z'
  const signature = options.signature === false ? '' : `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_assert1"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/></ds:Reference></ds:SignedInfo><ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIB</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`
  const subject = nameId === null ? '' : `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${nameId}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${notOnOrAfter}" Recipient="https://sp.example.com/acs" InResponseTo="${inResponseTo}"/></saml:SubjectConfirmation></saml:Subject>`
  const conditions = `<saml:Conditions NotBefore="2025-12-31T23:55:00Z" NotOnOrAfter="${notOnOrAfter}">${audience ? `<saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction>` : ''}</saml:Conditions>`
  return `<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_res456" Version="2.0" IssueInstant="2026-01-01T00:00:02Z" Destination="https://sp.example.com/acs" InResponseTo="${inResponseTo}">
  <saml:Issuer>https://idp.example.com/metadata</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="${status}"/><samlp:StatusMessage>test status</samlp:StatusMessage></samlp:Status>
  <saml:Assertion ID="_assert1" Version="2.0" IssueInstant="2026-01-01T00:00:02Z">
    <saml:Issuer>https://idp.example.com/metadata</saml:Issuer>
    ${signature}
    ${subject}
    ${conditions}
    <saml:AuthnStatement AuthnInstant="2026-01-01T00:00:01Z" SessionIndex="_session1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
    <saml:AttributeStatement><saml:Attribute Name="mail" FriendlyName="email"><saml:AttributeValue>alice@example.com</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`
}

function oidcIdToken(parent: Record<string, unknown> = {}): string {
  const header = { alg: 'RS256', typ: 'JWT', kid: 'key-1' }
  const payload = {
    iss: 'https://idp.example.com',
    sub: 'user-1',
    aud: 'client-123',
    exp: Math.floor(BASE_TIME / 1000) + 3600,
    iat: Math.floor(BASE_TIME / 1000),
    nonce: 'nonce-123',
    azp: 'client-123',
    ...parent,
  }
  return `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.c2ln`
}

function oidcEntries(options: { state?: string | null; codeChallenge?: boolean; idTokenClaims?: Record<string, unknown>; tokenStatus?: number; tokenError?: string } = {}): Record<string, unknown>[] {
  const state = options.state === undefined ? 'state-123' : options.state
  const authParams = new URLSearchParams({
    client_id: 'client-123',
    redirect_uri: 'https://app.example.com/callback',
    response_type: 'code',
    scope: 'openid profile email',
    state: state ?? '',
    nonce: 'nonce-123',
  })
  if (options.codeChallenge !== false) {
    authParams.set('code_challenge', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
    authParams.set('code_challenge_method', 'S256')
  }
  const discovery = JSON.stringify({
    issuer: 'https://idp.example.com',
    authorization_endpoint: 'https://idp.example.com/authorize',
    token_endpoint: 'https://idp.example.com/token',
    userinfo_endpoint: 'https://idp.example.com/userinfo',
    jwks_uri: 'https://idp.example.com/jwks',
    response_types_supported: ['code'],
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['RS256'],
  })
  const callbackParams = new URLSearchParams()
  if (state !== null) callbackParams.set('state', state)
  if (!options.tokenError) callbackParams.set('code', 'code-123')
  const tokenResponse = options.tokenError
    ? { error: options.tokenError, error_description: 'test error' }
    : { access_token: 'access-token', token_type: 'Bearer', expires_in: 300, refresh_token: 'refresh-token', id_token: oidcIdToken(options.idTokenClaims) }
  return [
    makeRawEntry({ url: 'https://idp.example.com/.well-known/openid-configuration', responseText: discovery, responseHeaders: [{ name: 'Content-Type', value: 'application/json' }], startedOffset: 500 }),
    makeRawEntry({ url: `https://idp.example.com/authorize?${authParams.toString()}`, startedOffset: 1000 }),
    makeRawEntry({ url: `https://app.example.com/callback?${callbackParams.toString()}`, startedOffset: 2000 }),
    makeRawEntry({
      url: 'https://idp.example.com/token',
      method: 'POST',
      status: options.tokenStatus ?? 200,
      startedOffset: 3000,
      requestPostData: {
        mimeType: 'application/x-www-form-urlencoded',
        text: `grant_type=authorization_code&code=${options.tokenError ? 'code-123' : 'code-123'}&redirect_uri=${encodeURIComponent('https://app.example.com/callback')}&client_id=client-123`,
      },
      responseText: JSON.stringify(tokenResponse),
      responseHeaders: [{ name: 'Content-Type', value: 'application/json' }],
    }),
    makeRawEntry({
      url: 'https://idp.example.com/userinfo',
      startedOffset: 4000,
      responseText: JSON.stringify({ sub: 'user-1', email: 'alice@example.com' }),
      responseHeaders: [{ name: 'Content-Type', value: 'application/json' }],
    }),
  ]
}

describe('identity XML and SAML', () => {
  it('parses XML namespaces and rejects DOCTYPE', () => {
    const root = parseXml('<samlp:Response xmlns:samlp="x"><saml:Issuer xmlns:saml="y">issuer</saml:Issuer></samlp:Response>')
    expect(root.localName).toBe('Response')
    expect(textContent(root.children[0])).toBe('issuer')
    expect(() => parseXml('<!DOCTYPE foo><root/>')).toThrow(/DOCTYPE/)
  })

  it('decodes a compressed SAML Redirect request', async () => {
    const encoded = await compressBase64(samlRequestXml(), 'deflate-raw')
    const message = await decodeSamlMessage({ parameter: 'SAMLRequest', value: encoded, binding: 'redirect', relayState: '/app' })
    expect(message.kind).toBe('authn-request')
    expect(message.id).toBe('_req123')
    expect(message.issuer).toBe('https://sp.example.com/metadata')
    expect(message.acsUrl).toBe('https://sp.example.com/acs')
    expect(message.nameIdPolicyFormat).toContain('emailAddress')
    expect(message.compression).toBe('raw-deflate')
  })

  it('decodes a SAML POST response with an assertion and signature', async () => {
    const message = await decodeSamlMessage({ parameter: 'SAMLResponse', value: b64(samlResponseXml()), binding: 'post' })
    expect(message.kind).toBe('authn-response')
    expect(message.statusCode).toContain('Success')
    expect(message.nameId).toBe('alice@example.com')
    expect(message.sessionIndex).toBe('_session1')
    expect(message.audiences).toEqual(['https://sp.example.com/metadata'])
    expect(message.attributes[0]?.values).toEqual(['alice@example.com'])
    expect(message.signature?.present).toBe(true)
    expect(message.signature?.method).toContain('sha256')
    expect(message.explanation.join(' ')).toContain('Subject NameID')
  })

  it('groups AuthnRequest and Response and diagnoses status/audience/ID issues', async () => {
    const request = await compressBase64(samlRequestXml())
    const response = b64(samlResponseXml({ inResponseTo: '_other', audience: null, status: 'urn:oasis:names:tc:SAML:2.0:status:AuthnFailed' }))
    const document = await parseHar(makeRawHar([
      makeRawEntry({ url: `https://idp.example.com/sso?SAMLRequest=${encodeURIComponent(request)}&RelayState=%2Fapp`, startedOffset: 1000 }),
      makeRawEntry({
        url: 'https://sp.example.com/acs',
        method: 'POST',
        startedOffset: 2000,
        requestPostData: { mimeType: 'application/x-www-form-urlencoded', text: `SAMLResponse=${encodeURIComponent(response)}&RelayState=%2Fapp` },
      }),
    ]))
    const analysis = await analyzeIdentity(document)
    expect(analysis.counts.saml).toBe(2)
    expect(analysis.flows).toHaveLength(1)
    expect(analysis.flows[0]?.messages).toHaveLength(2)
    const codes = analysis.issues.map((issue) => issue.code)
    expect(codes).toContain('saml.status-not-success')
    expect(codes).toContain('saml.inresponseto-mismatch')
    expect(codes).toContain('saml.audience-missing')
  })
})

describe('identity OIDC', () => {
  it('detects discovery, authorization code flow, PKCE, token, ID token and userinfo', async () => {
    const document = await parseHar(makeRawHar(oidcEntries()))
    const analysis = await analyzeIdentity(document)
    expect(analysis.counts.oidc).toBeGreaterThanOrEqual(5)
    expect(analysis.flows).toHaveLength(1)
    const flow = analysis.flows[0]!
    expect(flow.protocol).toBe('oidc')
    expect(flow.messages.some((message) => message.kind === 'authorization-request')).toBe(true)
    expect(flow.messages.some((message) => message.kind === 'authorization-response')).toBe(true)
    expect(flow.messages.some((message) => message.kind === 'token')).toBe(true)
    expect(flow.messages.some((message) => message.kind === 'userinfo')).toBe(true)
    expect(flow.messages.some((message) => message.kind === 'discovery')).toBe(true)
    expect(analysis.issues.some((issue) => issue.code === 'oidc.id-token-signature-unverified')).toBe(true)
    expect(analysis.issues.some((issue) => issue.code === 'oidc.state-mismatch')).toBe(false)
    expect(flow.outcome).toBe('success')
  })

  it('diagnoses missing state/PKCE and invalid ID token claims', async () => {
    const document = await parseHar(makeRawHar(oidcEntries({
      state: null,
      codeChallenge: false,
      idTokenClaims: { aud: 'other-client', exp: Math.floor(BASE_TIME / 1000) - 3600 },
    })))
    const analysis = await analyzeIdentity(document)
    const codes = analysis.issues.map((issue) => issue.code)
    expect(codes).toContain('oidc.state-missing')
    expect(codes).toContain('oidc.pkce-missing')
    expect(codes).toContain('oidc.id-token-audience')
    expect(codes).toContain('oidc.id-token-expired')
  })

  it('diagnoses token endpoint errors', async () => {
    const document = await parseHar(makeRawHar(oidcEntries({
      tokenStatus: 400,
      tokenError: 'invalid_grant',
    })))
    const analysis = await analyzeIdentity(document)
    expect(analysis.issues.some((issue) => issue.code === 'oidc.token-error')).toBe(true)
  })

  it('decodes JWT claims without verifying the signature', () => {
    const jwt = decodeJwt(oidcIdToken())
    expect(jwt.signaturePresent).toBe(true)
    expect(jwt.payload.sub).toBe('user-1')
    expect(jwt.header.alg).toBe('RS256')
  })
})

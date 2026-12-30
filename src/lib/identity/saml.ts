import { parseXml, child, children, childText, childTexts, descendants, firstDescendant, textContent, type XmlNode } from './xml'
import { decodeSamlPayload } from './decode'
import type { SamlAttribute, SamlMessage, SamlMessageKind, SamlSignatureInfo } from './types'

function attr(node: XmlNode | null | undefined, name: string): string | null {
  if (!node) return null
  const value = node.attributes[name]
  return typeof value === 'string' && value ? value : null
}

function boolAttr(node: XmlNode | null | undefined, name: string): boolean | null {
  const value = attr(node, name)
  if (value === null) return null
  if (value.toLowerCase() === 'true') return true
  if (value.toLowerCase() === 'false') return false
  return null
}

function rootKind(root: XmlNode, parameter: 'SAMLRequest' | 'SAMLResponse'): SamlMessageKind {
  if (root.localName === 'AuthnRequest') return 'authn-request'
  if (root.localName === 'Response') return 'authn-response'
  if (root.localName === 'LogoutRequest') return 'logout-request'
  if (root.localName === 'LogoutResponse') return 'logout-response'
  return parameter === 'SAMLRequest' ? 'unknown-request' : 'unknown-response'
}

function parseSignature(node: XmlNode | null): SamlSignatureInfo | null {
  const signature = child(node, 'Signature') ?? descendants(node, 'Signature')[0] ?? null
  if (!signature) return null
  const method = firstDescendant(signature, 'SignatureMethod')
  const digest = firstDescendant(signature, 'DigestMethod')
  return {
    present: true,
    method: attr(method, 'Algorithm'),
    digestMethod: attr(digest, 'Algorithm'),
    keyInfo: Boolean(firstDescendant(signature, 'KeyInfo')),
    certificate: Boolean(firstDescendant(signature, 'X509Certificate')),
  }
}

function parseAttributes(assertion: XmlNode | null): SamlAttribute[] {
  if (!assertion) return []
  return descendants(assertion, 'Attribute').map((node) => ({
    name: attr(node, 'Name') ?? '(unnamed)',
    friendlyName: attr(node, 'FriendlyName'),
    nameFormat: attr(node, 'NameFormat'),
    values: children(node, 'AttributeValue').map((value) => textContent(value)).filter(Boolean),
  }))
}

function buildExplanation(message: SamlMessage): string[] {
  if (message.decodeError) {
    return [`Could not decode this ${message.parameter} message: ${message.decodeError}`]
  }
  const lines: string[] = []
  const direction =
    message.kind === 'authn-request' || message.kind === 'logout-request'
      ? 'from the service provider toward the identity provider'
      : 'from the identity provider toward the service provider'
  lines.push(
    `Decoded SAML ${message.rootElement} (${message.kind.replace(/-/g, ' ')}) ${direction} via HTTP-${message.binding === 'post' ? 'POST' : 'Redirect'} binding.`,
  )
  if (message.issuer) lines.push(`Issuer (entityID): ${message.issuer}`)
  if (message.destination) lines.push(`Destination: ${message.destination}`)
  if (message.acsUrl) lines.push(`Assertion Consumer Service URL: ${message.acsUrl}`)
  if (message.protocolBinding) lines.push(`Requested protocol binding: ${message.protocolBinding}`)
  if (message.inResponseTo) lines.push(`InResponseTo: ${message.inResponseTo} (answers that AuthnRequest ID)`)
  if (message.relayState) lines.push('RelayState is present and is echoed back by the IdP.')
  if (message.statusCode) {
    lines.push(`Status: ${message.statusCode}${message.subStatusCode ? ` / ${message.subStatusCode}` : ''}${message.statusMessage ? ` — ${message.statusMessage}` : ''}`)
  }
  if (message.nameId) {
    lines.push(`Subject NameID is present${message.nameIdFormat ? ` (format ${message.nameIdFormat})` : ''}.`)
  }
  if (message.sessionIndex) lines.push('SessionIndex is present; it identifies the IdP session for single logout.')
  if (message.authnContextClassRef) {
    lines.push(`Authentication context: ${message.authnContextClassRef}`)
  }
  if (message.audiences.length > 0) {
    lines.push(`AudienceRestriction: ${message.audiences.join(', ')} (only these SP entityIDs may accept the assertion).`)
  }
  if (message.notBefore || message.notOnOrAfter) {
    lines.push(`Conditions: NotBefore ${message.notBefore ?? '—'} · NotOnOrAfter ${message.notOnOrAfter ?? '—'}`)
  }
  if (message.subjectConfirmationMethod) {
    lines.push(`SubjectConfirmation method: ${message.subjectConfirmationMethod}`)
  }
  if (message.attributes.length > 0) {
    lines.push(`AttributeStatement contains ${message.attributes.length} attribute${message.attributes.length === 1 ? '' : 's'} (${message.attributes.map((item) => item.name).slice(0, 6).join(', ')}).`)
  }
  if (message.hasEncryptedAssertion) {
    lines.push('EncryptedAssertion is present. The assertion is encrypted and cannot be inspected without the SP private key; only outer response fields are shown.')
  } else if (message.kind === 'authn-response' && message.assertionCount === 0) {
    lines.push('No plaintext Assertion element was found in this response.')
  } else if (message.assertionCount > 0) {
    lines.push(`${message.assertionCount} Assertion element${message.assertionCount === 1 ? '' : 's'} found.`)
  }
  if (message.signature) {
    lines.push(
      `XML signature present${message.signature.method ? ` (${message.signature.method.split('#').pop()})` : ''}${message.signature.certificate ? ', with an embedded certificate' : ''}. The signature is decoded, not cryptographically verified in the browser.`,
    )
  } else if (message.querySignature?.signaturePresent) {
    lines.push('Redirect-binding query signature is present (SigAlg/Signature); it is decoded, not cryptographically verified in the browser.')
  } else if (message.kind === 'authn-response' || message.kind === 'logout-response' || message.kind === 'authn-request') {
    lines.push('No XML or Redirect query signature element was found in this captured message. Check how this deployment protects the binding.')
  }
  return lines
}

async function decodeAndParse(
  parameter: 'SAMLRequest' | 'SAMLResponse',
  encoded: string,
  binding: 'redirect' | 'post' | 'unknown',
  relayState: string | null,
  querySignature: SamlMessage['querySignature'],
): Promise<SamlMessage> {
  const base: SamlMessage = {
    kind: parameter === 'SAMLRequest' ? 'unknown-request' : 'unknown-response',
    binding,
    parameter,
    rootElement: '',
    id: null,
    version: null,
    issueInstant: null,
    destination: null,
    issuer: null,
    inResponseTo: null,
    relayState,
    statusCode: null,
    subStatusCode: null,
    statusMessage: null,
    acsUrl: null,
    protocolBinding: null,
    forceAuthn: null,
    isPassive: null,
    nameIdPolicyFormat: null,
    nameIdPolicyAllowCreate: null,
    requestedAuthnContext: [],
    nameId: null,
    nameIdFormat: null,
    nameIdQualifier: null,
    spNameQualifier: null,
    sessionIndex: null,
    authnInstant: null,
    sessionNotOnOrAfter: null,
    authnContextClassRef: null,
    authnContextDeclRef: null,
    authenticatingAuthorities: [],
    audiences: [],
    notBefore: null,
    notOnOrAfter: null,
    subjectConfirmationMethod: null,
    subjectRecipient: null,
    subjectInResponseTo: null,
    subjectNotBefore: null,
    subjectNotOnOrAfter: null,
    attributes: [],
    signature: null,
    querySignature,
    hasEncryptedAssertion: false,
    assertionCount: 0,
    xml: null,
    compression: 'unknown',
    decodedBytes: null,
    decodeError: null,
    explanation: [],
  }

  try {
    const decoded = await decodeSamlPayload(encoded)
    const root = parseXml(decoded.xml)
    const kind = rootKind(root, parameter)
    const assertions = children(root, 'Assertion')
    const assertion = assertions[0] ?? null
    const encrypted = children(root, 'EncryptedAssertion')
    const subject = assertion ? child(assertion, 'Subject') : null
    const nameIdNode = subject ? child(subject, 'NameID') : null
    const subjectConfirmation = subject ? children(subject, 'SubjectConfirmation')[0] ?? null : null
    const subjectConfirmationData = subjectConfirmation
      ? child(subjectConfirmation, 'SubjectConfirmationData')
      : null
    const conditions = assertion ? child(assertion, 'Conditions') : null
    const authnStatement = assertion ? child(assertion, 'AuthnStatement') : null
    const authnContext = authnStatement ? child(authnStatement, 'AuthnContext') : null
    const status = child(root, 'Status')
    const statusCodeNode = status ? child(status, 'StatusCode') : null
    const subStatusCodeNode = statusCodeNode ? child(statusCodeNode, 'StatusCode') : null
    const nameIdPolicy = child(root, 'NameIDPolicy')
    const requestedAuthnContext = child(root, 'RequestedAuthnContext')
    const signature = parseSignature(root) ?? (assertion ? parseSignature(assertion) : null)
    const assertionIssuer = assertion ? childText(assertion, 'Issuer') : null
    const rootIssuer = childText(root, 'Issuer')
    const notBefore = attr(conditions, 'NotBefore')
    const notOnOrAfter = attr(conditions, 'NotOnOrAfter')
    const audiences = conditions
      ? descendants(conditions, 'Audience').map((node) => textContent(node)).filter(Boolean)
      : []
    const authenticatingAuthorities = authnContext
      ? childTexts(authnContext, 'AuthenticatingAuthority')
      : []

    const parsedMessage: SamlMessage = {
      ...base,
      kind,
      rootElement: root.localName,
      id: attr(root, 'ID'),
      version: attr(root, 'Version'),
      issueInstant: attr(root, 'IssueInstant'),
      destination: attr(root, 'Destination'),
      issuer: rootIssuer ?? assertionIssuer,
      inResponseTo: attr(root, 'InResponseTo'),
      statusCode: attr(statusCodeNode, 'Value'),
      subStatusCode: attr(subStatusCodeNode, 'Value'),
      statusMessage: status ? childText(status, 'StatusMessage') : null,
      acsUrl: attr(root, 'AssertionConsumerServiceURL'),
      protocolBinding: attr(root, 'ProtocolBinding'),
      forceAuthn: boolAttr(root, 'ForceAuthn'),
      isPassive: boolAttr(root, 'IsPassive'),
      nameIdPolicyFormat: attr(nameIdPolicy, 'Format'),
      nameIdPolicyAllowCreate: boolAttr(nameIdPolicy, 'AllowCreate'),
      requestedAuthnContext: requestedAuthnContext
        ? descendants(requestedAuthnContext, 'AuthnContextClassRef').map((node) => textContent(node)).filter(Boolean)
        : [],
      nameId: nameIdNode ? textContent(nameIdNode) || null : null,
      nameIdFormat: attr(nameIdNode, 'Format'),
      nameIdQualifier: attr(nameIdNode, 'NameQualifier'),
      spNameQualifier: attr(nameIdNode, 'SPNameQualifier'),
      sessionIndex: attr(authnStatement, 'SessionIndex'),
      authnInstant: attr(authnStatement, 'AuthnInstant'),
      sessionNotOnOrAfter: attr(authnStatement, 'SessionNotOnOrAfter'),
      authnContextClassRef: authnContext ? childText(authnContext, 'AuthnContextClassRef') : null,
      authnContextDeclRef: authnContext ? childText(authnContext, 'AuthnContextDeclRef') : null,
      authenticatingAuthorities,
      audiences,
      notBefore,
      notOnOrAfter,
      subjectConfirmationMethod: attr(subjectConfirmation, 'Method'),
      subjectRecipient: attr(subjectConfirmationData, 'Recipient'),
      subjectInResponseTo: attr(subjectConfirmationData, 'InResponseTo'),
      subjectNotBefore: attr(subjectConfirmationData, 'NotBefore'),
      subjectNotOnOrAfter: attr(subjectConfirmationData, 'NotOnOrAfter'),
      attributes: parseAttributes(assertion),
      signature,
      hasEncryptedAssertion: encrypted.length > 0,
      assertionCount: assertions.length,
      xml: decoded.xml,
      compression: decoded.compression,
      decodedBytes: decoded.bytes,
    }
    return { ...parsedMessage, explanation: buildExplanation(parsedMessage) }
  } catch (error) {
    const failed: SamlMessage = {
      ...base,
      decodeError: error instanceof Error ? error.message : 'Could not decode SAML message.',
    }
    return { ...failed, explanation: buildExplanation(failed) }
  }
}

export async function decodeSamlMessage(options: {
  parameter: 'SAMLRequest' | 'SAMLResponse'
  value: string
  binding: 'redirect' | 'post' | 'unknown'
  relayState?: string | null
  querySignature?: SamlMessage['querySignature']
}): Promise<SamlMessage> {
  return decodeAndParse(
    options.parameter,
    options.value,
    options.binding,
    options.relayState ?? null,
    options.querySignature ?? null,
  )
}

export function samlStatusExplanation(value: string | null): string | null {
  if (!value) return null
  const status = value.split(':').pop() ?? value
  const map: Record<string, string> = {
    Success: 'The IdP accepted the request and issued a successful response.',
    Requester: 'The request was invalid or not recognized by the IdP.',
    Responder: 'The IdP failed to fulfill the request; often an IdP-side error or user lookup failure.',
    AuthnFailed: 'The user failed authentication or cancelled the login.',
    NoPassive: 'Passive authentication was requested but the user was not already authenticated.',
    PartialLogout: 'Only some session participants were logged out.',
    RequestDenied: 'The request was denied by policy.',
    UnknownPrincipal: 'The IdP did not recognize the subject or session.',
    InvalidNameIDPolicy: 'The IdP cannot satisfy the requested NameID format.',
  }
  return map[status] ?? `SAML status ${status}.`
}

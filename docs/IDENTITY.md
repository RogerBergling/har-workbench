# Identity and SSO diagnostics

HAR Workbench includes a dedicated **Identity** view for troubleshooting SAML 2.0,
OpenID Connect and OAuth 2 browser flows. Everything is decoded locally from the
HAR. The view does not fetch metadata, JWKS, certificates or provider endpoints.

## Supported flows

| Protocol | Captured messages |
| --- | --- |
| SAML 2.0 | `AuthnRequest`, `Response`, `LogoutRequest`, `LogoutResponse` |
| SAML bindings | HTTP-Redirect (`SAMLRequest`/`SAMLResponse` query, base64 + raw/zlib DEFLATE) and HTTP-POST (form body, base64) |
| OpenID Connect | Discovery (`/.well-known/openid-configuration`), authorization request/response, token exchange, UserInfo, ID tokens |
| OAuth 2 | Authorization request/response, token exchange, error responses |

## What is decoded

### SAML

- Root message type, ID, Version, IssueInstant and binding.
- Issuer entityID, Destination, Assertion Consumer Service URL, ProtocolBinding.
- `InResponseTo`, RelayState, `Status`/`StatusCode`, substatus and StatusMessage.
- Subject `NameID`, format, qualifiers, SessionIndex, AuthnInstant,
  AuthnContextClassRef/DeclRef and authenticating authorities.
- Conditions (`NotBefore`, `NotOnOrAfter`), AudienceRestriction,
  SubjectConfirmationData (Recipient, InResponseTo, NotBefore, NotOnOrAfter).
- AttributeStatement names, friendly names, formats and values.
- XML Signature presence, SignatureMethod, DigestMethod, KeyInfo and embedded
  X509Certificate presence; Redirect-binding SigAlg/Signature presence.
- EncryptedAssertion presence and an explanation that the assertion cannot be
  decrypted without the SP private key.

### OpenID Connect / OAuth 2

- Discovery: issuer, authorization/token/UserInfo/JWKS endpoints, supported
  response types, response modes, grants, scopes, PKCE methods and ID token
  signing algorithms.
- Authorization request: client_id, redirect_uri, response_type, response_mode,
  scope, state, nonce, PKCE code_challenge/method, prompt/acr values when present.
- Authorization response: code, state, ID token, access token, error,
  error_description, error_uri.
- Token exchange: grant_type, code, redirect_uri, client authentication
  (secret/assertion presence), HTTP status, access/refresh/ID token presence,
  token_type, expires_in and token errors.
- UserInfo: HTTP status and sub/email/name claim presence.
- ID token: JWT header (`alg`, `kid`, `typ`), iss, sub, aud, exp, iat, nonce, azp,
  at_hash, acr, amr and signature-segment presence.

## Flow grouping

Flows group captured messages without inventing links:

- **SAML**: a response is paired with an AuthnRequest when `InResponseTo` matches
  the request ID; otherwise RelayState, issuer and a 15-minute capture window are
  used. A mismatched InResponseTo is grouped for diagnosis and reported as an
  issue.
- **OIDC**: authorization response ↔ request by state, nonce or client_id/time;
  token exchange by code, then client_id/time; UserInfo by time; discovery by
  issuer/host.

## Diagnostics

Deterministic checks include:

- SAML decoding failures, non-Success status, missing assertion, encrypted
  assertion, signature missing/SHA-1/unverified, Conditions time window,
  AudienceRestriction missing, NameID missing, InResponseTo mismatch/missing,
  ACS/Destination/Recipient mismatch, SubjectConfirmationData InResponseTo
  mismatch, RelayState mismatch, incomplete flow.
- OIDC HTTP endpoints, missing state, missing redirect_uri, implicit/hybrid
  front-channel token warnings, openid scope, nonce presence, PKCE missing/plain,
  discovery PKCE mismatch, authorization error, state mismatch/missing,
  token endpoint error, code mismatch, redirect_uri mismatch, client_secret in
  browser token request, missing ID token, ID token decode/alg=none/unsigned,
  missing claims, issuer/audience/nonce mismatch, expired token, future iat,
  UserInfo error/sub mismatch and discovery completeness.

Each issue explains what was observed, why it matters and what to check next.

## Correctness and limitations

- **Signatures and certificates are not verified.** XML-DSig, Redirect-binding
  query signatures and JWT signatures are decoded for inspection. Validate them
  at the SP, gateway or IdP, and compare signing certificates/keys with trusted
  metadata.
- **EncryptedAssertion and JWE are not decrypted.** Only outer fields are shown.
- **ID tokens are decoded, not validated.** `alg=none`, missing claims, audience,
  issuer, nonce and time checks are deterministic diagnostics, not a replacement
  for application-side validation.
- **SAML Redirect DEFLATE**: both raw DEFLATE (RFC 1951) and zlib-wrapped DEFLATE
  are attempted; malformed or truncated encoding is reported.
- **One-time values** (authorization codes, access/refresh tokens) may be absent
  or redacted in exported HARs. Missing tokens are not assumed to be failures.
- **Raw decoded XML and sensitive values** are hidden until **Reveal secrets** is
  enabled. Reveal is session-only and never changes export redaction.
- No metadata, JWKS or discovery fetch is performed automatically; the view is
  fully local and works offline inside the CSP.

## Capture tips for SSO troubleshooting

1. Clear the browser cache or use a fresh tab before reproducing.
2. Enable **Preserve log** in DevTools Network.
3. Capture from the SP redirect through the IdP login, callback/ACS POST, token
   exchange and target application.
4. Export HAR with response content when possible.
5. For SAML POST binding, ensure the form body (`SAMLResponse`) is present in the
   HAR. For Redirect binding, query parameters are enough.
6. Use the **Identity** tab to inspect flows and diagnostics, then open the linked
   HAR request for headers, cookies and full bodies.

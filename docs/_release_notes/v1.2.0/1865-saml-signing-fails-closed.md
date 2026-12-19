---
title: A SAML document that cannot be signed is no longer sent unsigned
kind: security
issue: 1865
pr: 3046
backport: "1.1.x"
---

When signing failed, for example because of a broken key or an algorithm
the key cannot use, seven XML signers logged an error and sent the document
**unsigned**. This happened in every mode, product included. The seven were
the SAML 2.0 and SAML 1.1 assertions, both profiles' `<samlp:Response>`, the
SAML 2.0 LogoutRequest and LogoutResponse, and the realm's identity
provider metadata. A relying party that did not check the signature took an
assertion that nothing vouched for.

Now a document that cannot be signed is never sent, in any mode. What
the other party gets instead depends on the endpoint:

- **SAML 2.0 Web Browser SSO**: a Response with the `Responder` status and
  no assertion, sent to the assertion consumer service and signed like
  every other Response there. If that Response cannot be signed either,
  the browser gets the SAML error page and nothing goes to the service
  provider.
- **SAML 1.1 Browser/POST, SAML 2.0 Single Logout**: the SAML error page,
  with nothing posted or redirected to the other party. An
  identity-provider-initiated logout names the service provider and offers
  no link for it.
- **The SOAP back channels** (the SAML 2.0 attribute authority, the
  SAML 1.1 responder): an unsigned Response with the `Responder` status
  and no assertion.
- **The metadata** (`/saml2/metadata`, `/saml11/metadata`, the
  WS-Federation metadata): HTTP 500 and no document.
- **WS-Federation**: its error page, and no token sent. **WS-Trust**: a
  `soap:Receiver` fault.

Each failure keeps the error code it was logged under (STS-SAML-0013,
0014, 0023, 0024 or 0033) and writes a `protocol.failure` row to the audit
log. Turning off `saml2.signResponse`, `saml11.signResponse` or an
assertion-signing setting is still the only way to send something
unsigned.

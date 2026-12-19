---
title: What is not built yet, and the roadmap to compliance
---

# What is not built yet, and the roadmap to compliance

**This page is the official record** of what iya-sts deliberately does not
implement, or does not implement yet, in each specification it claims: what
is missing, why, and what would change that. Each protocol page has a short
*What is not built yet, and why* section that lists its items and links to
the section of this page for that family. When the two disagree, this page
is the one to trust, and the protocol page is wrong.

A decision is recorded here when it is made. A gap found later is added here
before, or with, the change that documents it anywhere else.

## How this page relates to the others

| Page | What it answers |
|---|---|
| This page | What is **not built**, in a specification the service claims, why, and whether it is coming |
| [Departures from the specifications](spec-departures.md) | Where the service's **default** behaviour is weaker, stricter or different from what a specification says, and which setting changes it |
| [What is not checked](what-is-not-checked.md) | What **development mode** deliberately does not verify, and what product mode does instead |
| [Conformance suites](conformance.md) | Which official suites the service is run against, and the exceptions recorded there |
| [Specifications](specifications.md) | Every specification the service names |

A running service publishes the coverage of every specification it names,
each statement starting `full`, `partial` or `minimal` and saying what is
missing: the console at `/admin/sts-metadata` and `GET /admin-api/sts-metadata`.
That list is generated from the code and cannot go stale. This page does not
copy it; it records the decision behind each gap and the roadmap.

## Reading the roadmap column

| Roadmap | Meaning |
|---|---|
| **In progress** | Decided, and being built under the ticket named. |
| **Waiting on the specification** | The document is a draft, or a working group has not settled the part. It is built when the text is stable. |
| **Parked** | Decided not to do now. A design is recorded on the ticket named, and the ticket stays open. |
| **Not scheduled** | Missing, with no decision against it and no ticket. A request is welcome. |
| **Not planned** | Decided against, for the reason given. Reopening it needs a new decision. |

A date is the day the owner (rcbj) made the decision, where it is known.

## OAuth

OAuth 2.0 (RFC 6749 and its extensions), the RFC 9700 and OAuth 2.1 modes,
RFC 8693 token exchange and RFC 9728. See [OAuth 2.0 and OpenID
Connect](oauth-oidc.md#what-is-not-built-yet-and-why) and [Security
profiles](oauth-security.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| Encrypted access tokens, and RFC 9068's `roles` and `entitlements` claims | An access token here is a signed JWT read by resource servers this service configures; nothing has asked for either. | Not scheduled |
| An initial access token for dynamic client registration (RFC 7591 section 3) | Not built. | Not scheduled |
| A foreign `subject_token` issuer in token exchange, in product mode | Product mode accepts only a subject token this service can verify. | Not scheduled |
| `requested_token_type` other than an access or refresh token, and exchanging a SAML assertion, in RFC 8693 | Answered with an access token. | Not scheduled |
| Enrichment of declared `authorization_details` types (RFC 9396 section 7) | The types are validated and carried as sent. | Not scheduled |
| `acr_values` on the device authorization and token-exchange grants | Neither grant has a sign-in to raise. Use the issuance policy's options to require phishing resistance for an application. | Not scheduled |
| The `web_message` response mode (RFC 9700 section 4.17) | Refused: it would need a script on a page here that posts to another origin. | Not planned |
| Publishing this service's own protected resource metadata, and reading a `resource_metadata` challenge (RFC 9728) | The document is consumed, to create an application, and not published. | Not scheduled |
| The OAuth 2.1 registered-client rule for the OpenID4VCI pre-authorized code grant and the assertion grants | Those grants are exempt by design; their client is not necessarily registered. | Not planned |
| Acting as a CIBA client toward a federation partner | This service is the CIBA authorization server; as a partner's client it signs in through the browser flows. | Not scheduled |

## OpenID Connect

OpenID Connect Core, Discovery, Dynamic Client Registration, the logout
specifications, Identity Assurance and the EAP ACR values. See [OAuth 2.0 and
OpenID Connect](oauth-oidc.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| A Self-Issued OP (Core section 7, SIOPv2's OP role) | This service holds no wallet. It is a SIOPv2 relying party ([OpenID4VP](#openid4vp)). | Not planned |
| `value`/`values` and `essential` in a claims request, other than for `acr` (Core section 5.5) | A claims request is honoured as a request for the claim, not as an instruction about its value. See [Departures](spec-departures.md#oauth-20-and-openid-connect). | Not planned |
| A claims request for `sub` with a value, and an `id_token_hint` carrying a pairwise `sub` | The pairwise subject is not mapped back to a person; ephemeral subjects are. | Not scheduled |
| Aggregated and distributed **verified** claims, attachments, and `value`/`values` inside `verified_claims` (Identity Assurance) | Verified claims are released from the verifications recorded on the person's entry. | Not scheduled |
| A language-tagged `logo_uri`, `policy_uri` or `tos_uri` at registration | Kept as sent, and not drawn. | Not scheduled |
| SAML `AuthnContextClassRef` and WS-Federation `wauth` for `phr` and `phrh` (EAP ACR values) | The two values are OpenID Connect's; neither protocol has a registered equivalent. | Not scheduled |
| WebFinger relations other than the OpenID issuer, and properties or aliases | WebFinger is served as Discovery uses it. | Not scheduled |

## OpenID Federation

OpenID Federation 1.1 and its drafts. See [OpenID
Federation](oidfed.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| Explicit registration as a relying party, and the `trust_chain` header in its requests | As a relying party, this service registers automatically. | Not scheduled |
| Trusting a credential issuer through the federation (OpenID4VP) | Issuers are trusted by configured certificates and keys. | Not scheduled |
| An Entity Collection anchored at a Trust Anchor other than the realm | The collection is of the realm's own subtree (rcbj's decision). | Not planned |
| Client authentication at the federation endpoints (section 8.8), including the POST form of the Subordinate Events endpoint | Not built. | Not scheduled |

## GNAP

RFC 9635, RFC 9767, and the token formats they carry. See
[GNAP](gnap.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| A key proof by a post-quantum (AKP) key, presented by value or inside a certificate | The key proofs refuse a post-quantum key today. rcbj, 2026-12-19: build it now, reading a post-quantum certificate's key into an AKP JWK. | **In progress**, #2709 |
| Third-party caveats and discharge macaroons | First-party caveats carry the token model. | Not scheduled |
| Third-party Biscuit blocks | Not needed by the token model. | Not scheduled |
| ZCAP-LD capability invocation over HTTP | The capability is presented as a GNAP access token. | Not scheduled |
| Revocation visible to a resource server that checks a macaroon or zcap token on its own | Neither format has a status mechanism; introspection is their path. | Not scheduled |
| HTTP Message Signature trailers (RFC 9421 `tr`), and `Repr-Digest` and the `Want-` fields (RFC 9530) | The message model has no trailer section, and nothing here negotiates a representation. | Not planned |

## UMA

UMA 2.0 Grant and Federated Authorization. See [UMA](uma.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| A UMA profile (`uma_profiles_supported` is empty) | A profile is listed only once it is implemented end to end. | Not scheduled |
| SAML as a `claim_token_format` | Pushed claims are ID Tokens. | Not scheduled |
| A step-up to the `acr` a share requires, at the claims interaction | The share then refuses. | Not scheduled |
| Fetching a scope description document | A scope is a string; a URL it names is never dialled. | Not planned |

## AuthZEN

The AuthZEN Authorization API 1.0 and the Access Request and Approval Profile
with its companion drafts. The decisions below are rcbj's, 2026-12-19. See
[AuthZEN](authzen.md).

| What is not built | Why | Roadmap |
|---|---|---|
| A **bundle denial** and the bulk `binding_hash` (Bulk Access Requests Profile) | The working group has not settled them. This service issues per-item denials only. | **Waiting on the specification**, #2957 |
| **Agent-protocol catalogs** (Access Request Catalog Profile) | Deferred until the working group settles them. | **Waiting on the specification**, #2957 |
| `scope_params` in a catalog | To be built accepting `entitlement` only, the one catalog field this service has. | **In progress**, #2022 |
| Deployment-level event subscriptions (Callback Notifications Profile) | To be built as two configurable options: an application's registered callback URL as a standing subscription, and delivery over a Shared Signals stream with event types of this service's own. This is this service's own design, not the draft's. | **In progress**, #2022 |
| Signed actor-chain proofs (Actor Delegation Profile) | To be built as a `client.actor.assertion` JWT verified against a named JWKS truststore. The member is this service's own and will follow the draft when it defines one. | **In progress**, #2022 |
| Approval routing by an actor in the chain; the catalog's `granted`, `risk_level` and `owner`; per-item callbacks and the `partial` event on a bulk request | Being built. | **In progress**, #2022 |
| Per-result obligations in a search, and the AuthZEN OAuth profile | The OAuth profile is a draft. | Waiting on the specification |
| Searches, access requests, the Obligations Profile, the token-exchange binding and `signed_metadata` at the edge PDP | The edge PDP answers evaluations and batches only. | Not scheduled |

## XACML

XACML 3.0, its JSON profile, and ALFA. See
[XACML](xacml.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| `AttributeSelector` and the XPath functions | A policy that uses one is Indeterminate, never silently empty. | Not scheduled |
| `<PolicyIssuer>` (the administrative delegation profile) | `MaxDelegationDepth` is kept on a policy, and nothing reads it. | Not scheduled |
| Caching in the PIP | Every decision reads current values. | Not scheduled |
| ALFA macros, advice at namespace scope, and imports across files | Refused by name. ALFA has no conformance suite. | Not scheduled |

## SAML 2.0

SAML 2.0 Core, Bindings, Profiles and Metadata, and RFC 7522. See [SAML 2.0 Web
Browser SSO](saml2-sso.md#what-is-not-built-yet-and-why) and [SAML
assertions](saml-assertions.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| The ECP profile and its PAOS binding | Refused by name rather than answered over POST. | Not scheduled |
| Name Identifier Management | Not built. | Not scheduled |
| `AuthnQuery` (the Assertion Query and Request profile) | `AttributeQuery` is answered. | Not scheduled |
| `AuthzDecisionQuery` | This service makes no authorization decision over SAML. | Not planned |
| The URI binding, and an AuthnRequest sent as an artifact | The metadata does not advertise either. | Not scheduled |
| A role in consumed metadata other than `SPSSODescriptor` | Only service providers are read from metadata. | Not scheduled |
| MAC, MD5, HSS/LMS and XMSS signatures | Not verified. | Not planned |
| Fetching a service provider's metadata while answering a request | Metadata is refreshed in the background or by an administrator, never while issuing. | Not planned |
| A `<Response>`, or a SAML 1.1 assertion, at the RFC 7522 grant | RFC 7522 is the SAML 2.0 assertion profile. A SAML 1.1 assertion is accepted by the token exchange. | Not planned |
| Enforcing `Address` on `<SubjectConfirmationData>` at the RFC 7522 grant | Read and reported: a source address is a proxy's as often as a client's. | Not planned |

## SAML 1.1

See [SAML 1.1](saml11.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| Single Logout | SAML 1.1 has none. | Not planned |
| `ForceAuthn`, `IsPassive` and `RequestedAuthnContext` | The protocol has no spelling for them. | Not planned |
| An error response | With no request there is nothing to answer; a failure is a page. | Not planned |
| `AuthorizationDecisionQuery`, and assertion encryption | No authorization decisions are made here, and there is no request to carry a recipient certificate. | Not planned |

## WS-Trust

WS-Trust 1.0 to 1.4, WS-MetadataExchange and the WS-Security token profiles.
See [WS-Trust](ws-trust.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| `wst:UseKey` and `wst:ProofEncryption` | The tokens issued are bearer tokens. | Not scheduled |
| `Validate` verifying a token (other than a Kerberos token) | It reports whether a token is present. | Not scheduled |
| `Cancel` recalling an issued token | Nothing already issued is recalled. | Not planned |
| A register of foreign SAML issuers | An assertion presented as a credential is trusted only when this STS signed it. | Not scheduled |
| A `DerivedKeyToken` from a Kerberos session key, and a target realm whose KDC is not a realm of this service | Not built. | Not scheduled |
| A WS-MetadataExchange `MetadataReference` or `Location` section, and the 1.1 Recommendation's namespace | The 2004/09 form is answered. | Not scheduled |

## WS-Federation

WS-Federation 1.2's passive requestor profile. See
[WS-Federation](ws-federation.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| `wreqptr` | Refused: dereferencing a URL from a query parameter is a server-side request forgery. | Not planned |
| `wresultptr` | The response is always by value. | Not scheduled |
| The attribute and pseudonym services (`wattr1.0`, `wpseudo1.0`) | Each answers 501 saying what it would have done. | Not scheduled |
| Token encryption in the passive profile | A passive request carries no recipient certificate. | Not planned |
| Authorization or policy enforcement on `wp` and `wencoding` | Logged only. | Not planned |
| The active (SOAP) requestor profile beyond what WS-Trust answers | WS-Trust is the active profile. | Not planned |

## XML Signature and XML Encryption

See [Departures](spec-departures.md#xml-signature-and-xml-encryption).

| What is not built | Why | Roadmap |
|---|---|---|
| Canonical XML 1.1 | A signature that names it is refused. | Not scheduled |
| The XPath and XPath Filter 2.0 transforms, and the XPointer references | SAML allows only `""` and `#id` references. | Not planned |
| Fetching an external `Reference` URI | This service fetches nothing a signed document names. | Not planned |
| Post-quantum XML Encryption under registered identifiers | It uses the identifiers of an individual draft until an RFC publishes them. | Waiting on the specification |

## Federation

Federation relationships in either direction. See
[Federation](federation.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| Re-checking a federated person with the partner while the session lasts | Bounded by the partner's own sign-out, its `SessionNotOnOrAfter`, and (off by default) refresh tokens. | Not planned |
| Validating a partner's certificate against a CA | It is a pinned key; outside paranoid PKI mode only its revocation is checked. | Not planned |
| A signed outbound SAML 2.0 `AuthnRequest` on the HTTP-Redirect binding | Use the HTTP-POST binding to send a signed request. | Not scheduled |
| Federated device-bound sessions | Not built. | Not scheduled |

## Kerberos

RFC 4120 and its extensions, PKINIT, FAST, OTP, [MS-SFU], [MS-PAC] and
SPNEGO. See [Kerberos](kerberos.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| PKINIT public-key encryption of the reply key (RFC 4556 section 3.2.3.2), and MODP group 2 | No forward secrecy, and too weak. Refused. | Not planned |
| PKINIT DH key reuse | Not built. | Not scheduled |
| PKINIT for a card from an outside certificate authority | The KDC takes only certificates this realm issued; an outside PIV or CAC holder signs in over TLS. | Not planned |
| Post-quantum PKINIT as a published standard | The KDC follows the editor's copy of draft-ietf-kitten-pkinit-pqc, and no shipping client sends it. | Waiting on the specification |
| FAST in the TGS exchange, the hide-client-names option, authentication sets and AD-authentication-strength (RFC 6113) | Not built. | Not scheduled |
| Anonymous tickets in the TGS exchange (RFC 8062 section 4.2) | Anonymous PKINIT is used as FAST armor only, by policy. | Not planned |
| OTP must-encrypt-nonce, hashed OTP values, PIN change and resynchronisation (RFC 6560) | One token kind is supported: the person's authenticator app. | Not scheduled |
| kpasswd and request signatures | Not built. | Not scheduled |
| The U2U variants of S4U | Not built. | Not scheduled |
| Device info and device claims in the PAC, and compressing a claims set this KDC writes | A device claims buffer from another realm is decoded and carried. | Not scheduled |
| Channel bindings compared with the TLS channel, and GSS Wrap tokens (RFC 4121) | Channel bindings are reported; no surface exchanges Wrap tokens. | Not scheduled |
| DES | Decoded and never produced. | Not planned |
| A PROXY protocol header on UDP | The UDP socket cannot carry one; behind a load balancer clients use TCP. | Not planned |

## LDAP

LDAP v3. See [LDAP](ldap.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| StartTLS and every other extended operation | The directory library implements no extended operation. TLS is LDAPS on 636. | Not planned |
| SASL mechanisms other than EXTERNAL | Not built. | Not scheduled |
| Controls (paged results, sorting) and referrals | Not built. | Not scheduled |
| Schema enforcement and a subschema subentry (RFC 4512, RFC 4519) | The directory is schemaless; three structural rules are enforced. | Not planned |
| RFC 4518 string preparation when comparing DNs | DNs are case-folded and compared. | Not scheduled |
| LDIF change records and URL-valued attributes (RFC 2849) | LDIF is the on-disk snapshot format, not a protocol surface; a URL value is refused. | Not planned |

## SCIM

SCIM 2.0. See [SCIM](scim.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| ETag versioning and `If-Match` (RFC 7644 section 3.14) | A version over a one-second timestamp would be a concurrency control a client trusts and that is wrong. Advertised as unsupported; `If-Match` on a write is refused 412. | Not planned |
| `changePassword` | SCIM carries no password here. | Not planned |
| The RFC 7643 members the directory has no place for, `primary` on a multi-valued member, and the enterprise extension's `costCenter` and `manager.$ref` | Not built. | Not scheduled |
| HTTP Digest `qop=auth-int` and `userhash`; HOBA algorithm 1 | The body has passed through the service's parser; there is no user list to search by hash; RSA-SHA1. | Not planned |
| As a client: Bulk, choosing a scheme from `authenticationSchemes`, pushing a nested group, deleting what was pushed when a client is removed | Every change is its own request, authenticated as configured. | Not scheduled |
| As a client, in cells: sweeping a provider for users no cell knows | A resource no cell knows may belong to another system (rcbj, 2026-10-13). | Not planned |

## Shared Signals

SSF 1.0, CAEP, RISC, RFC 8935 and RFC 8936. See [Shared
Signals](shared-signals.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| Checking the subjects a stream names | A receiver's *I do not know this subject* path needs a subject that has never been here. | Not planned |
| A confirmation step for `verified: true` on Add Subject | There is nothing to confirm against. | Not planned |
| A console or API control that creates a stream | A stream's delivery endpoint may only come from a receiver that authenticated. | Not planned |
| Receiving from a transmitter nobody registered, or following a URL a SET names | Every address comes from the issuer's own configuration document. | Not planned |
| Long polling (RFC 8936) | `returnImmediately` is honoured as yes, which the specification permits. | Not planned |

## SPIFFE

The SPIFFE standards, the Workload and Broker APIs, and the SPIRE Server API.
See [SPIFFE](spiffe.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| `Bundle.AppendBundle` and `Bundle.PublishJWTAuthority` | They would add an authority this server holds no key for. Rotate instead. | Not planned |
| `TrustDomain.RefreshBundle` | It would fetch a URL somebody registered. | Not planned |
| The Workload Identity Token methods (`FetchWITSVID`, `FetchWITBundles` and the three server methods) | The token's format is not settled in a document this service could implement against. | Waiting on the specification |
| Revocation of an SVID | A short lifetime and rotation; the bundle's `crl` stays empty. | Not planned |
| Attestation of a TCP caller on the Workload API | It has no process to attest. Product mode serves TCP only on a declared network. | Not planned |
| The online Rekor lookup, the new sigstore bundle format and RFC 3161 timestamps in image signatures | A signature with no bundle is refused. | Not scheduled |
| Broker API references to Kubernetes objects other than pods, the cluster pod-reference scope, a Unix socket endpoint and gRPC reflection | Not built. | Not scheduled |
| An interoperability run against a real `spire-agent` | Not run. | Not scheduled |

## TLS

See [TLS and mutual TLS](tls.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| Refusing an unverified client certificate at the handshake on the main port | The main port carries every protocol; a certificate that does not verify is refused at the door that uses it. A custom listener's `clientAuth` can be `required`. | Not planned |
| A connection report for anybody but an administrator | What the server made of a connection is reported to an administrator only. | Not planned |
| Separate TLS ports (`tls.port`, `tls.mutualPort`) | Removed; a setting that names one is warned about at startup. | Not planned |

## PKI

X.509, CRLs, OCSP and the SSH certificate authority. See [PKI](pki.md).

| What is not built | Why | Roadmap |
|---|---|---|
| OCSP request signatures, the CRL reference extension, archive cutoff and the service locator (RFC 6960) | Not built. | Not scheduled |
| Pre-produced OCSP responses (RFC 5019 section 2.2.1) | Responses are signed on request. | Not scheduled |
| A composite-keyed certificate authority, and a second signature on a hybrid hierarchy's CRLs and OCSP responses | No released OpenSSL loads a composite key on a TLS chain, and no RFC profiles the alternative signature for CRLs or OCSP. See [Post-quantum migration](post-quantum-migration.md#known-gaps). | Waiting on the specification |
| SSH host certificates, and certificates for DSA keys | A host certificate is read and checked, not issued. | Not scheduled |
| A signed SSH key revocation list, key-id lists, serial ranges and bitmaps | The KRL is unsigned and served on the main port only. | Not scheduled |
| `ssh-mldsa-65` as a standard key type | OpenSSH has no ML-DSA-65 key type; this one is the service's own. | Waiting on the specification |

## ACME

RFC 8555, RFC 9773, RFC 8738, RFC 8823 and the ACME drafts. The decisions
are rcbj's, 2026-09-13. See [ACME](acme.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| The `http-01`, `dns-01`, `tls-alpn-01`, `email-reply-00` and `device-attest-01` challenges | No challenge dials out or sends mail. An identifier is authorized by the directory entry the account is bound to. | Not planned |
| `notBefore`/`notAfter` in an order | The validity is a setting, clamped to the Issuing CA. | Not planned |
| `newAuthz` pre-authorization, terms of service, alternate chains | Every authorization comes from an order; there are no terms; there is one chain per realm. | Not planned |
| A `processing` wait at finalize | Issuance is immediate. | Not planned |
| A certificate for a KEM (ML-KEM) key, and a server-generated key pair | A KEM key cannot sign a CSR, and ACME is CSR-only. Use EST `/serverkeygen`. | Not planned |
| A non-`mailto` contact | Section 7.3 lets the server choose. | Not planned |
| Account key recovery | Accounts are bound to entries an operator manages. | Not planned |

## EST

RFC 7030 and the attestation drafts. See [EST](est.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| Full CMC (section 4.3) | Answers 501. | Not scheduled |
| tls-unique channel binding (section 3.5) | TLS 1.3 has no tls-unique. | Not planned |
| An encrypted server-generated private key (section 4.4.1.2) | Refused 501 rather than answered with an unencrypted key. | Not scheduled |
| Deferred issuance (202 with `Retry-After`) | Every request is issued or refused at once. | Not planned |
| A `reqTypeInfo` type for `/nonce` | The freshness draft defines none; answered 503. | Waiting on the specification |

## SCEP

RFC 8894. See [SCEP](scep.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| A non-RSA requester key | The reply is encrypted to the requester with RSA key transport. Use EST or ACME. | Not planned |
| PENDING | Nothing is approved by hand. | Not planned |
| GetNextCACert | There is no pre-announced CA rollover. | Not scheduled |
| SHA-1, MD5, DES and 3DES | Refused `badAlg`. | Not planned |

## Sign-in factors

WebAuthn Level 3, CTAP 2.1, FIDO U2F, Device Bound Session Credentials, the
EAP ACR values, Yubico OTP and PSKC. See [Passkeys and
WebAuthn](passkeys.md#what-is-not-built-yet-and-why) and [Phishing-resistant
sign-in](phishing-resistance.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| WebAuthn extensions other than credProps, credProtect, minPinLength, appid and appidExclude (largeBlob, prf and the rest) | Neither asked for nor processed. | Not scheduled |
| WebAuthn Related Origin Requests (`/.well-known/webauthn`) | A passkey works across hosts only under one RP ID. | Not scheduled |
| The `topOrigin` check, and a ceremony in a cross-origin iframe | The sign-in pages refuse to be framed. | Not planned |
| Enforcing the authenticator attachment and the WebAuthn hints | They are requests to the browser. | Not planned |
| The FIDO AppID trusted-facets list | An AppID is used only at an RP ID whose host it shares. | Not planned |
| `phrh` for a smart card or a TLS client certificate | Nothing a TLS handshake carries says where the private key lives. | Not planned |
| Hybrid passkeys under assigned COSE identifiers | They use provisional identifiers until IANA assigns them. | Waiting on the specification |
| Device Bound Session Credentials: federated and site-scoped sessions, scope rules, the authorization parameter, `Secure-Session-Skipped` | One origin-scoped session per sign-on is built. | Waiting on the specification |
| Checking a Yubico OTP's timestamp, and YubiCloud | The counters are advanced once per OTP. | Not scheduled |
| PSKC encryption to a certificate, a MAC key by reference, Triple DES and Camellia, signed containers, producing a container | A container is received, not produced. | Not scheduled |

## OpenID4VCI

OpenID for Verifiable Credential Issuance 1.0. See
[OpenID4VCI](oid4vci.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| Wallet attestation (Appendix E) | Not built. | Not scheduled |
| Historical status lists (`?time=`) | Answers 501. | Not scheduled |
| A key attestation certificate with a post-quantum key | Not built. | Not scheduled |
| A post-quantum mdoc that a stock wallet verifies | ISO/IEC 18013-5 lists no ML-DSA algorithm for the Mobile Security Object. | Waiting on the specification |

## OpenID4VP

OpenID for Verifiable Presentations 1.0 and SIOPv2 (relying party). See
[OpenID4VP](oid4vp.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| The unsigned and multi-signed Digital Credentials API request forms, and an mdoc through the Digital Credentials API | One signed request form is sent. | Not scheduled |
| `transaction_data` | Not built. | Not scheduled |
| DIF Presentation Exchange | DCQL only. | Not planned |
| Wallet attestation | Not built. | Not scheduled |
| An `ldp_vc` holder key of a post-quantum kind other than ML-DSA-44 | Not built. | Not scheduled |
| SIOPv2's fragment response mode, dynamic discovery of a Self-Issued OP, and the OP role | The fragment mode would need a script on a page here; the static configuration is assumed. | Not planned |

## Verifiable credentials and DIDs

The W3C VC Data Model, Data Integrity, VC-JOSE-COSE, the VC API, the status
lists and DID Core. See [Verifiable
credentials](verifiable-credentials.md#limits-and-what-is-not-supported) and
the [W3C VC API](vc-api.md#what-is-not-built-yet-and-why).

| What is not built | Why | Roadmap |
|---|---|---|
| VC API: zcap authorization, workflows and exchanges, challenges, credential and presentation storage, VCALM's `operation:path` scopes, issuer instances configured per realm | The instances are fixed, one per securing mechanism and curve. | Not scheduled |
| `ecdsa-sd-2023` over P-384, and Bitstring Status Lists of the `message` purpose (`statusSize` above 1) | Not built. | Not scheduled |
| Checking a Key Binding JWT on an SD-JWT presentation at the VC API | Reported, not checked. | Not scheduled |
| Resolving a did:web other than this service's own at the VC API, and DID parameters other than `versionId` and `versionTime` | The VC API fetches nothing a caller names. | Not planned |
| A rotation schedule for credential-signing keys | Not built. | Not scheduled |

## Mail, OpenPGP and S/MIME

SMTP, DKIM, OpenPGP, the Web Key Directory and S/MIME. See [OpenPGP keys and
encrypted mail](openpgp.md) and [Mail](mail.md).

| What is not built | Why | Roadmap |
|---|---|---|
| Receiving mail: an SMTP server, DKIM verification, and decrypting S/MIME or OpenPGP | This service sends mail and receives none. | Not planned |
| MX delivery | Every message goes to the configured relay. | Not planned |
| CRAM-MD5 and SCRAM relay authentication | Not built. | Not scheduled |
| OpenPGP signing, a keyring and a keyserver, and generating an RFC 9980 key | Mail is signed with DKIM. | Not planned |
| S/MIME signed-data | Mail is signed with DKIM. | Not scheduled |
| The Web Key Service (submission) | Not built. | Not scheduled |
| Post-quantum DKIM | No post-quantum DKIM key type is registered. | Waiting on the specification |

## PKCS #11

PKCS #11 3.2 and RFC 7512. See [Keys in a hardware security module](hsm.md).

| What is not built | Why | Roadmap |
|---|---|---|
| Destroying a superseded CA key object in the token | rcbj, 2026-12-19: a superseded CA key is destroyed only after a grace period **and** after the last certificate over it has expired. | **In progress**, #2354 |
| ML-DSA and SLH-DSA signatures in a token that does not list PKCS #11 3.2's mechanisms for them | Those signatures stay in software until the token offers the mechanism. | Not scheduled |
| Importing keys into a token or exporting them; acting as a module | The service is an application calling a module. | Not planned |
| The `type`, `manufacturer`, `model` and library URI attributes narrowing a match, and `module-name` | Accepted and ignored. A PIN in a URI is refused. | Not scheduled |

## Post-quantum

The post-quantum gaps that wait on a standard or a client are kept, with what
would close each one, on [Post-quantum migration
plan](post-quantum-migration.md#known-gaps). The ones that belong to a family
are also listed under that family on this page.

## ASVS

OWASP ASVS 5.0.0. A requirement the service does not meet in product mode is
recorded here; a requirement a setting can stop it meeting is reported by
**Server configuration → Mode** (`/admin/mode`), for example 11.3.3 while
`mail.smimeContentEncryption` is `aes256-cbc`.

| Requirement | What is not met | Why | Roadmap |
|---|---|---|---|
| 13.3.3: key material held in an isolated security module | Private keys are held in the request-handling processes: the front process and the request workers, which also parse untrusted input. With an HSM configured, a realm's signing keys and the CA keys are in the HSM instead; that is opt-in. | rcbj, 2026-12-19: keys stay in the request-handling processes for now. An HSM by default is not required. The [keys in memory](key-management.md#keys-in-memory) measures limit what a copy of memory holds. | **Parked**, #2341 |

**The design recorded for when #2341 resumes**, not yet decided: a PKCS #11
token in a process of its own, served to the service on an owner-only socket
(`p11-kit server`, with the service pointed at the `p11-kit` client module)
and supervised under a separate user with no network listener and no core
dumps. It would reuse the existing PKCS #11 support whole. The phases would
be: package the token behind a setting, off by default; move the realm
signing keys and CA keys to it and measure latency and throughput against a
budget; then record the decision for each class of key. Post-quantum and
composite keys would stay in the process until a token can hold them, and
Kerberos and data keys with the code that uses them. A key daemon of the
service's own is the alternative for what the token cannot hold, and an
OpenSSL engine or provider was rejected.

## Recording a gap or a decision

* A gap in a specification the service claims, or a decision not to build
  part of one, gets a row in the family's section here, with what, why and a
  roadmap value from the legend above.
* The family's protocol page lists it in one line in its *What is not built
  yet, and why* section and links to that section here.
* When a gap is closed, its row is removed in the same change, and the
  release note says what was built.

## Related

* [Departures from the specifications](spec-departures.md)
* [What is not checked](what-is-not-checked.md)
* [Conformance suites](conformance.md)
* [Specifications](specifications.md)
* [Post-quantum migration plan](post-quantum-migration.md)

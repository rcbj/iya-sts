---
title: SAML 2.0 Web Browser SSO
---

# SAML 2.0 Web Browser SSO

iya-sts is a **SAML 2.0 identity provider**: the Web Browser SSO profile and
Single Logout of
[saml-profiles-2.0-os](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf),
over the Redirect, POST, POST-SimpleSign and Artifact bindings of
[saml-bindings-2.0-os](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf)
and the
[HTTP POST "SimpleSign" binding](https://docs.oasis-open.org/security/saml/Post2.0/saml-binding-simplesign-cs-02.pdf),
with signed [metadata](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf)
published per service provider. It consumes service provider metadata, verifies
a service provider's signatures, and encrypts assertions. Every trust realm has
its own identity provider, with its own entityID, signing key, service
providers and metadata.

This page is about the **browser profile**. Presenting a SAML 2.0 assertion at
the OAuth token endpoint (RFC 7522) is a different feature, documented in
[SAML 2.0 assertions](saml-assertions.md) despite the similar name. This page
also covers the two console pages that shape **every** assertion this service
issues — [SAML assertion settings](#the-assertion-settings-every-application-inherits)
and [custom SAML attributes](#custom-saml-attributes) — which apply to SAML 1.1,
WS-Trust and WS-Federation as well.

```
  browser                     service provider                    iya-sts
     │  GET /app ──────────────────▶│                                   │
     │  ◀── 302 AuthnRequest ───────│                                   │
     │  GET /saml2/sso/{sp}?SAMLRequest=… ─────────────────────────────▶│
     │                              │         sign in at /authn/login   │
     │  ◀──────────── auto-posting form (Response, signed) ─────────────│
     │  POST ACS ──────────────────▶│                                   │
```

## Features

### Endpoints

| Path | What it is |
|---|---|
| `GET\|POST /saml2/sso[/{sp}]` | the Single Sign-On service — GET is the HTTP Redirect binding (bindings section 3.4: DEFLATE, base64 and the detached query-string signature of 3.4.4.1), POST is HTTP POST (3.5) or POST-SimpleSign. The binding the *Response* comes back on is the AuthnRequest's own `ProtocolBinding` |
| `GET /saml2/unsolicited[/{sp}]` | identity-provider-initiated sign-in: an unsolicited Response (profiles section 4.1.5) to the service provider `providerId` names |
| `POST /saml2/aa[/{sp}]` | the attribute authority: an `AttributeQuery` over SOAP (profiles section 6), for a service provider about a person it is signed in for |
| `POST /saml2/ars[/{sp}]` | the Artifact Resolution Service, SOAP 1.1 over HTTP (bindings section 3.2.3) — a back channel the browser never touches |
| `GET\|POST /saml2/slo[/{sp}]` | Single Logout (profiles section 4.4), in both directions |
| `GET /saml2/metadata[/{sp}]` | the signed identity provider metadata (an `IDPSSODescriptor` and an `AttributeAuthorityDescriptor`), one document per service provider |
| `GET /saml2` | a page describing all of the above, including every AuthnRequest parameter and what is done with it |

In a trust realm every path is under `/realm/{id}`. The full, current list is
at `/admin/sts-metadata`.

### Metadata, one document per service provider

`/saml2/metadata/{sp}` publishes this identity provider with **endpoints of
that service provider's own** — its SSO, SLO and artifact endpoints sit under
the same `{sp}` segment. The entityID is the same in every document: **the
realm's OAuth 2.0 issuer** (#523), the string
`/.well-known/oauth-authorization-server` publishes and every JWT carries as
`iss`. It is not a setting; it follows the public base URL, so pin
`global.publicBaseUrl` in a deployment.

**It describes the realm's one entity** (#523, #524): one entity, one
`<EntityDescriptor>`. Its `IDPSSODescriptor` names both SAML protocols (and
Shibboleth's) with both profiles' endpoints — the SAML 2.0 artifact resolver at
index 0, the SAML 1.1 responder at index 1 on its own SOAP binding — its
`AttributeAuthorityDescriptor` both attribute services.
`/saml11/metadata/{rp}` serves the same document. The WS-Federation paths
(`/FederationMetadata/2007-06/FederationMetadata.xml`, `/wsfed/metadata/{rp}`)
serve it with the WS-Federation `RoleDescriptor` added and the SAML endpoints
unscoped; it is left out here because its `xsi:type` resolves only with the
WS-Federation schema, which a SAML-only validator does not have.

**The same name signs WS-Trust's and WS-Federation's assertions** in either
mode, for every application, registered or not, and the WS-Federation
metadata names it too. One realm, one name, in every protocol.

`{sp}` is the service provider's entityID percent-encoded, or a **slug** — the
entityID where it is safe in a URL path, otherwise `app-` and twelve hex
characters of its SHA-256. A slug is not reversible, so `/admin/saml2` lists the
metadata URL for every service provider rather than leaving you to derive it.

**In development the metadata is minted for any entityID asked for** and
never 404s: with `saml2.autocreateApplications` on (the default), asking for
it — or a valid AuthnRequest — creates the application entry. **In product
mode nothing is created because something named it, and every `{sp}` path —
`/saml2/metadata/{sp}`, `/saml2/sso/{sp}`, `/saml2/slo/{sp}` and
`/saml2/ars/{sp}` — answers 404 (`text/plain`) for a name that is not a
registered SAML 2.0 service provider.** Register it on `/admin/saml2`, or with
`POST /admin-api/applications/create`, first. The document publishes a
`use="encryption"` key — the same certificate it signs with, and what a service
provider encrypts an `EncryptedID` to — the NameID formats this identity provider advertises,
`WantAuthnRequestsSigned` according to the signing policy below, the
bindings it speaks, and an `<md:Organization>` from `saml.organization*`.

**It also publishes the TLS certificate the back channel presents** (#248):
the certificate the main port serves, which is what a service provider meets
when it resolves an artifact at `/saml2/ars` or sends an attribute query to
`/saml2/aa`. It is a `use="signing"` KeyDescriptor of its own, after the XML
signing and encryption keys, in the `IDPSSODescriptor` and in the
`AttributeAuthorityDescriptor`, so a service provider that authenticates the
SOAP peer from metadata — the Shibboleth SP's `ExplicitKey` trust engine,
SimpleSAMLphp's SOAP client — needs no CA or anchor configured for it. There is
one per certificate the port presents (`tls.certificateAlgorithms` may name
two) and, in a cluster, one per live node, since each node presents a leaf of
its own; none when the main port is plain HTTP. The document is built per
request, so after the listener is re-issued (*Replace the Root CA* on
`/admin/pki`, or `POST /admin-api/pki/build-root`) the next fetch names the
new certificate — fetch it again rather than caching it.

> **Warning.** `use="signing"` is the only use SAML metadata gives a TLS key,
> so a service provider that accepts an XML signature by ANY signing key in
> the document would accept one made with the listener's key. That key is
> generated and held by this service beside its XML key — but if you supply
> the listener certificate yourself (`tls.certificateFile`) and share its key
> with a proxy or load balancer, that device holds a key this metadata vouches
> for. Keep such a key as close as the signing key, or terminate TLS here.

### Signing in: the Single Sign-On service

The AuthnRequest arrives on the Redirect binding (DEFLATE, base64, and an
optional detached query-string signature), on HTTP POST (an optional enveloped
signature) or on POST-SimpleSign. The **Response goes back** on the binding its
`ProtocolBinding` names: HTTP-POST (the default), HTTP-Redirect, HTTP-Artifact
or POST-SimpleSign. Anything else — PAOS included — is refused by name.

**There is no SAML sign-in screen.** The person signs in at the
[authentication service](authentication.md) every protocol here shares, so a
person already signed in for OAuth, WS-Federation or SAML 1.1 is not asked
again, and WebAuthn, TOTP, SPNEGO, a client certificate or a federated partner
are all available at that screen. An AuthnRequest that arrives by cross-site
POST is held and the browser is sent a 303 to a GET on the same endpoint,
because `SameSite=Lax` keeps the session cookie off a cross-site POST but not
off a top-level GET.
The request is held for `saml2.requestTtlMin`.

The AuthnRequest controls that change what happens:

* **`ForceAuthn="true"`** shows the sign-in screen once even with a session; the
  re-authentication moves the `AuthnInstant`. A trip that comes back without a
  fresh sign-in is answered `AuthnFailed`, never sent round again.
* **`IsPassive="true"`** with no usable session is answered with a `NoPassive`
  status rather than a screen.
* **`RequestedAuthnContext`** naming a multi-factor class sends the person to
  the screen with a second factor required; a context still unmet after that
  one attempt is answered `NoAuthnContext`.
* **`NameIDPolicy/@Format`** chooses the NameID format. Any format asked for is
  answered — unless the service provider's consumed metadata declares its
  formats and this is not one, which is `InvalidNameIDPolicy`. With no format,
  `saml2.nameIdFormat` decides. `transient` is an opaque per-session value;
  `emailAddress` is the person's mail address; the others carry the username.
* A **cancelled** sign-in is reported to the service provider as a failure
  Response.

**The request itself is checked before anything else.** A `Destination` that
is not the endpoint it arrived at is refused, and so is a *signed* request with
no `Destination` (bindings sections 3.4.5.2 and 3.5.5.2); an `IssueInstant`
more than a minute in the future or older than `saml2.requestTtlMin` is
refused; a `Version` other than 2.0 is refused; and **a request ID is answered
once** — the same request arriving again (a browser's back button on a stale
page, or a captured message) is refused rather than starting a new sign-in.
Each refusal is a page, with an error code (`STS-SAML-0085` to `0088`).

### Identity-provider-initiated sign-in

`GET /saml2/unsolicited[/{sp}]?providerId=<entityID>&shire=<ACS URL>&target=<RelayState>`
signs the person in (at the sign-in screen, if there is no session) and sends
the service provider an **unsolicited Response** — one with no `InResponseTo`,
answering no request. The parameter names are the Shibboleth identity
provider's for the same thing:

* `providerId` — the service provider (or put it in the path);
* `shire` — which of its assertion consumer services, which must be one its
  consumed metadata or its application entry registers (in product; in
  development any address, as a solicited request's); the default endpoint
  when absent;
* `target` — carried as `RelayState`, byte for byte;
* `binding` — `post`, `simplesign` or `artifact`; the endpoint's own binding
  otherwise. Never HTTP-Redirect, which a Response must not use.

In product the service provider must be registered, and the issuance policy is
asked as for any sign-in.

**It is off until a service provider opts in.** `saml2.idpInitiatedSso` is
`false` by default, and `saml2IdpInitiatedSso` TRUE on a service provider's
application entry (the console's SAML 2.0 sub-tab, or
`POST /admin-api/applications/set`) turns it on for that service
provider alone. Off, the link is refused with a 403 page (`STS-SAML-0091`) and
nothing is sent: an unsolicited Response carries no `InResponseTo`, so a
service provider cannot tell one it was sent from one pushed into its
browser, and only a service provider that expects one should get one.
(Until #426 this was the realm setting `saml2.unsolicitedSso`, on by default;
it was renamed with no alias.)

**A sign-in started here runs what a requested one runs**: the session, the
issuance policy with the session's risk, the CAEP `session-presented` event,
and the record of the service provider on the session that
[sign-out](signing-out.md) and back-channel logout read. When the policy asks for
a **step-up on risk** — a second factor or a security key, because the
session's risk is MEDIUM — the person is sent to the sign-in screen with that
factor demanded and back to the same link, instead of being refused. So is a
person whose sign-in mechanism the service provider does not allow. Either
trip is made **once**: the link comes back marked `reprompted=1`, and a
request carrying the mark that is still refused gets a `RequestDenied`
Response (`STS-SAML-0112` for risk, `STS-SAML-0100` or `0107` for the
mechanism). The mark is not a secret — sending it only gets the refusal one
trip sooner.

### Who may start a sign-in

`saml2.spInitiatedSso` (`true` by default; `saml2SpInitiatedSso` per service
provider) decides whether a service provider's own `<samlp:AuthnRequest>` is
answered. Off, the request is answered with a `Responder` / `RequestDenied`
Response naming it (`STS-SAML-0111`), before the sign-in screen, and the
service provider can be signed in to only from a link here.

### Asking before single sign-on

**In product mode a person is asked, once per service provider, before a
session they already have signs them in to it** (ASVS 5.0.0 7.6.2). Single
sign-on otherwise answers any page that can send an AuthnRequest, without the
person doing anything. The question is the [consent screen](oauth-oidc.md#consent)
OpenID Connect uses, with one line, *to sign you in to this application*; an
Allow is kept on the person's entry and answers every later sign-in to that
service provider, and a global consent on the application answers for
everybody. A Deny is a `Responder` / `RequestDenied` Response
(`STS-SAML-0120`). A request with `IsPassive="true"` is never shown the
screen — the identity provider may not take over the browser — and is answered
`NoPassive` (`STS-SAML-0119`) until the person has agreed.

`saml2.ssoConsent` turns it on (product) or off (development);
`saml2SsoConsent` on the application's entry overrides it for that service
provider, which is the switch for an application the whole realm is expected
to use. The same holds for an identity-provider-initiated sign-in.

### The attribute authority

`POST /saml2/aa[/{sp}]` answers a SOAP `<samlp:AttributeQuery>` (the Assertion
Query and Request profile) with an assertion carrying the person's attributes
— signed, encrypted where the service provider's sign-ins are, and holding no
`AuthnStatement`. It is published as an `AttributeAuthorityDescriptor` in the
per-service-provider metadata, which is where a Shibboleth SP's query resolver
finds it. **It answers only**:

* a caller that is the service provider its `<Issuer>` names, authenticated as
  an artifact resolver's caller is — a signature on the query or its
  registered certificate at the TLS handshake — where signed requests are
  required (product, by default);
* about a person that service provider is signed in for **from this service,
  now**: the query's `NameID` must be the one a live session here gave it,
  in value and, when the query names one other than `unspecified`, in
  `Format`, which is also what makes a `transient` NameID answerable;
  anybody else is `UnknownPrincipal`;
* what that sign-in released, narrowed to the attributes the query names.

The answer's `NameID` repeats the query's, qualifiers included, because the
profile requires the answer's subject to match the query's strongly.

**The `AuthnContextClassRef` says how the session really authenticated**:
`PasswordProtectedTransport` for a password, `multipleauthn` for two factors,
`TLSClient` for a client certificate, `Kerberos` for SPNEGO, a federation
partner's own class for a federated sign-in, and `unspecified` for a security
key alone or no authentication.

### The Response and the assertion

The assertion carries a bearer `SubjectConfirmationData` with `Recipient`,
`InResponseTo` and `NotOnOrAfter`, an audience restriction naming the service
provider, a session index, and an attribute statement: the person's name, given
name, surname, mail and identifier as claim URIs, and the same facts under the
short names many service providers are configured with (`uid`, `mail`,
`givenName`, `sn`, `displayName`) and under the SAML V2.0 X.500/LDAP attribute
profile's names (`urn:oid:0.9.2342.19200300.100.1.1` and so on, with the LDAP
name as `FriendlyName`), which a Shibboleth or SimpleSAMLphp service provider's
stock attribute map reads, plus any [custom SAML
attributes](#custom-saml-attributes). Both the assertion and the Response are
signed by default (`saml2.signAssertion`, `saml2.signResponse`); on the Redirect
binding `signResponse` means the query-string signature. The signature algorithm
and canonicalization are `saml.signatureAlgorithm` and
`saml.canonicalizationAlgorithm`. **In product mode the assertion is always
signed** (#181): saml-profiles-2.0-os sections 4.1.3.5 and 4.1.4.5 require it
over the HTTP POST binding, and an assertion that leaves its Response — by
artifact, by `AssertionIDReference`, as an RFC 7522 grant — carries no other
signature, so `saml2.signAssertion` off (or an application's
`saml2SignAssertion` FALSE) is development's alone. `saml2.signResponse` off
stays allowed in product, because with the assertion signed the profile asks
for no more.

**Where the Response goes depends on the realm's mode.** In development the
`AssertionConsumerServiceURL` the request names is used as it stands,
registered or not, and a request naming none goes to the registered
`samlAssertionConsumerService`, and is refused when there is none. In product
mode it must be one of the `samlAssertionConsumerService` values on that
service provider's own application entry, compared exactly; a request naming
another is refused on a page (not sent a failure Response — the address is the
thing in question). Once the service provider's metadata has been consumed,
the request is answered only at one of its AssertionConsumerService endpoints,
in every mode. The same rule governs SAML
1.1's `shire` and WS-Federation's `wreply` (`wsfedReplyUrl`).

A Response on the Redirect binding longer than `saml2.redirectWarnLength` is
logged at WARN and sent anyway — bindings section 4.1.2 says a response should
not travel that way at all.

### The Artifact binding

An artifact is the 44 bytes bindings section 3.6.4 specifies (type `0x0004`,
an endpoint index, the SHA-1 of the issuer's entityID, twenty random bytes) and
stands for the whole Response. The service provider resolves it with an
`ArtifactResolve` at `/saml2/ars`:

* **it resolves exactly once**, across every node of a cluster (bindings
  section 3.6.4.1); resolving destroys it, and a second resolution is refused
  with a status naming the reason. No lifetime setting can express this, and
  the happy path passes either way. `saml2.artifactTtlS` is only the upper
  bound on how long an unresolved one lives;
* the resolver must be **the service provider the artifact was issued to**;
* the service keeps only the **SHA-256 of each artifact** it handed out, never
  the artifact (#614), and at most `saml2.maxArtifacts` unresolved ones per
  realm: past that it **refuses the next artifact** — the person gets a 503
  page and nothing is sent to the service provider, because this binding has
  no way to carry a failure without an artifact — rather than forget one a
  service provider has not resolved yet;
* where signed requests are required, the resolver must **prove it** — by
  signing the `ArtifactResolve` or by presenting one of its registered
  certificates as the TLS client certificate. A refused caller does not spend
  the artifact.

`/saml11/responder` authenticates an artifact's resolver the same way; see
[SAML 1.1](saml11.md#the-saml-responder-and-attribute-authority).

### Single Logout

`/saml2/slo` answers a `LogoutRequest` from a service provider — ending the
session and returning a `LogoutResponse` — and accepts a `LogoutResponse`. An
`<saml:EncryptedID>` in an incoming request is always decrypted. A bare
`GET /saml2/slo` is identity-provider-initiated: it ends the session and names
every service provider signed into, with a signed `LogoutRequest` for each,
offered as links rather than fired blind into hidden frames, because a
`LogoutRequest` is a signed message a service provider *answers*, and firing
those blind would produce a page claiming a federation-wide logout it cannot
observe. (WS-Federation's `wsignoutcleanup1.0` is different: an idempotent GET
that works as a one-pixel image.) The
protocol-independent sign-out at `/logout` does the same; see
[Signing out](signing-out.md).

A `LogoutRequest` carries no return address — only service provider metadata
has one — so the `LogoutResponse` goes to, in order: the consumed metadata's
`SingleLogoutService` (its `ResponseLocation`, on the binding the request
arrived on where it publishes one), the `samlSingleLogoutService` on the
application entry, `saml2.defaultSingleLogoutService`, and finally the ACS URL
the service provider last used — which is a guess, and is logged as one. It is
a guess that usually works, because a service provider's ACS and its SLO
endpoint are commonly the same handler, and it is the difference between Single
Logout being exercisable here and not. Declare the address on `/admin/saml2`,
through `POST /admin-api/saml2/set-logout-service`, or with an `ldapmodify`.
Logout messages follow the
same signature policy as an AuthnRequest, and a refused `LogoutRequest` ends no
session.

**A `LogoutRequest` sent server to server** — Keycloak's broker does this, with
no browser and so no cookie — ends the session its `SessionIndex` names, when
that session signed in to that service provider with the `NameID` the request
names, in value and, when the request names one other than `unspecified`, in
`Format`; one naming anybody else's session, or this one's NameID under
another Format, ends nothing and is answered `UnknownPrincipal`. So does one
sent through the browser that names a signed-in person's `NameID` under another
Format. The `LogoutRequest`s identity-provider-initiated logout
builds are signed on the Redirect binding's query string (the XML signature is
removed, as the binding requires) and name the `NameID` each service provider
was given. A `LogoutResponse` reports `PartialLogout` when the session was also
signed in to other service providers.

### A service provider's signatures

A signature that is present — the Redirect query-string signature over the
parameters exactly as they arrived, the SimpleSign signature over the raw XML
and the other form values, or an enveloped one on POST — on an AuthnRequest, LogoutRequest,
LogoutResponse or ArtifactResolve is **verified in every mode**:

| A request that is… | Development | Product |
|---|---|---|
| signed, and verifies against a **registered** certificate | accepted | accepted |
| signed, and does not verify | refused | refused |
| signed, and not checkable (MD5, a MAC, HSS/LMS, XMSS, signature wrapping) | refused | refused |
| signed with SHA-1, `saml.allowSha1Signatures` off | refused | refused |
| signed with SHA-1, `saml.allowSha1Signatures` on | accepted, recorded weak | refused (#181) |
| signed with RIPEMD-160, SHA-224 or SHA3-224 (the method or a DigestMethod) | accepted, recorded weak | refused (`STS-KEYS-0275`), unless `saml.acceptedSignatureAlgorithms` or `saml.acceptedDigestAlgorithms` names it: then accepted, recorded weak, with a warning logged once (`STS-KEYS-0276`) |
| signed with an RSA key under `saml.xmlSignatureMinRsaBits` (3072 in product, no floor in development), and not listed in `saml.xmlSignatureRsaExemptKeys` | accepted | refused (`STS-KEYS-0255`) |
| from a service provider whose consumed metadata has expired | refused | refused |
| signed, with no certificate registered | accepted, not verified | refused |
| unsigned | accepted | refused |

The last two rows follow `saml2.requireSignedAuthnRequests` (`auto` is on in
product and off in development), and a service provider whose metadata says
`AuthnRequestsSigned="true"` is held to it whatever the setting. RSA (PKCS#1
v1.5 and PSS), ECDSA, EdDSA, DSA, ML-DSA and SLH-DSA are verified. A refusal is
a page, not a Response, because the address a Response would go to is part of
what the signature protected.

**The certificate a request carries in `ds:KeyInfo` is never trusted.** It is
recorded on the entry as *observed*; an operator **confirms** it (it becomes a
registered certificate) or **discards** it on `/admin/saml2`. No certificate is
trusted implicitly: the one exception there was, this service's own key for its
own demonstration service provider, went with it (#592).

### Consuming service provider metadata

A service provider's metadata is consumed from its `samlSpMetadataUrl` (the
**Refresh** action), by upload on `/admin/saml2`, from an MDQ responder, or by
the background refresher — **never while a sign-in is being answered**.
Consuming registers:

* its AssertionConsumerService and SingleLogoutService endpoints — a request is
  then answered only at one of them, chosen by `AssertionConsumerServiceIndex`,
  by `AssertionConsumerServiceURL`, or by default, **in every mode**;
* its signing certificates (the registered set is replaced) and its encryption
  certificate;
* its NameIDFormats, `AuthnRequestsSigned` and `WantAssertionsSigned`;
* its `validUntil` and `cacheDuration`.

**Expiry is enforced**: past the earliest `validUntil` in the document, every
request from that service provider is refused until newer metadata is consumed.
**Past its `cacheDuration`** (or halfway to `validUntil`) the background
refresher fetches it again (`saml2.spMetadataRefresh`); a failed fetch changes
nothing, so the last good document keeps working until it expires.

**A metadata signature is verified only against a trust anchor** — the entry's
`samlSpMetadataSigningCertificate` or the realm's `saml2.metadataTrustAnchors`.
With either set, an unsigned or unverifiable document is refused. An
`EntitiesDescriptor` aggregate is read for the one entity the application is.
Every fetch goes through the federation outbound policy: HTTPS, the
`federation.outbound` switch, the timeout, no redirects,
`saml2.spMetadataMaxBytes`. In product a private address is dialled and pinned when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address is refused.

### Metadata Query Protocol (MDQ)

With `saml2.mdqBaseUrl` set, metadata is fetched from
`<base>/entities/<percent-encoded entityID>`
([draft-young-md-query](https://datatracker.ietf.org/doc/draft-young-md-query/)).
**Import from MDQ** on `/admin/saml2` creates an application from the answer;
an entry with no URL refreshes from MDQ; and a request from a service provider
with no consumed metadata **starts** a lookup without waiting for it, so that
request is answered as unknown and the next one finds the registration.

**In product mode an MDQ answer registers a service provider only when a trust
anchor vouches for it**, because a lookup a request starts names whatever
entityID the request carried — anybody's:

| | Development | Product |
|---|---|---|
| A request from an unknown entityID, no `saml2.metadataTrustAnchors` | looked up; the answer creates the entry | **not looked up at all** (`STS-SAML-0080`) |
| The same, with trust anchors | looked up; the answer must verify | looked up; the entry is created only if the answer **verifies against a realm anchor** (`STS-SAML-0081` otherwise) |
| An administrator's Import from MDQ, no trust anchors | imported | **refused** (`STS-SAML-0084`) unless `saml2.mdqImportWithoutAnchors` is on |
| An entry that already exists | refreshed from MDQ | refreshed from MDQ |

> **Warning**: with `saml2.mdqImportWithoutAnchors` on, an imported document
> is consumed with **no signature check**: its signing keys and endpoints are
> whatever the responder answered. Prefer a trust anchor.

The entityIDs a request's lookup was refused for are listed, newest first,
under *Metadata Query lookups refused* on `/admin/saml2` and as `mdqRefused`
in `GET /admin-api/saml2` (paged by `mdqRefusedPage`). MDQ itself
(draft-young-md-query-25 section 6.1, and its SAML profile's section 4.1)
recommends a signature the requester checks as the integrity mechanism.

### Encryption

This service encrypts the assertion (`<saml:EncryptedAssertion>`) and, in a
`LogoutRequest` it sends, the NameID (`<saml:EncryptedID>`). There is no
encrypted AuthnRequest in SAML 2.0, so that is all a request can carry. The
assertion is **signed first, then encrypted**, so the signature is inside the
ciphertext.

| | Outbound | Inbound |
|---|---|---|
| Response | `<saml:EncryptedAssertion>` | — |
| LogoutRequest | `<saml:EncryptedID>` | `<saml:EncryptedID>`, always decrypted |

The recipient certificate is taken, most specific first, from:

1. the service provider's consumed metadata (`samlSpMetadata` /
   `samlSpMetadataUrl` on the entry): set the URL and press **Refresh the
   metadata** on the application page (or
   `POST /admin-api/applications/refresh-metadata`), or upload the document on
   `/admin/saml2` (`POST /admin-api/saml2/upload-metadata`); consuming it
   extracts the `use="encryption"` KeyDescriptor into
   `samlEncryptionCertificate`, among everything else it registers;
2. `samlEncryptionCertificate`, typed;
3. a **registered** `samlSigningCertificate` — from the metadata or the console;
4. in development mode only, the **observed** certificate a signed AuthnRequest
   carried (`samlObservedSigningCertificate`), so a service provider that signs
   its requests needs no configuration there; product encrypts to it only once
   an operator confirms it;
5. nothing: the assertion goes out **in clear** with a WARN in development — a
   service that stopped issuing when a key was missing is useless exactly when
   somebody is setting it up — and product refuses.

Encryption happens when `saml2.encryptAssertion` (or the application's
override) says so, **or** when the service provider's consumed metadata
publishes an encryption key.

**The metadata fetch never happens while a flow is running.** It is an explicit
action that writes the certificate onto the entry, and issuing reads the entry,
so no sign-in waits on somebody else's web server. It follows the federation
outbound policy: https with the certificate verified (plain http only with
`federation.outboundAllowHttp`, in development mode), a timeout of
`federation.outboundTimeoutMs`, no redirects followed, and a size cap. A
failure changes nothing, so an application that was working keeps working.

Four block ciphers (`aes256-gcm`, `aes128-gcm`, `aes256-cbc`, `aes128-cbc`) and
three key transports to an RSA key (`rsa-oaep-mgf1p`; `rsa-oaep`, XML Encryption
1.1's RSA-OAEP with SHA-256 and MGF1-SHA-256, which this service's own
federation relationships publish and require (#168); and `rsa-1_5`). A recipient
whose certificate is EC is encrypted to by ECDH-ES key agreement whatever the
setting says, and one whose certificate is **ML-KEM** (ML-KEM-512, -768 or
-1024, from its metadata's `use="encryption"` key or
`samlEncryptionCertificate`) by ML-KEM key encapsulation with an HKDF-derived
key (#2601) — the identifiers and the form are in
[Post-quantum encryption → XML Encryption with ML-KEM](post-quantum-encryption.md#xml-encryption-with-ml-kem).
An ML-KEM certificate is only ever an encryption certificate; an unqualified
metadata key that is neither RSA nor ML-KEM is a signing key and is not
encrypted to. An assertion signed with ML-DSA (`saml.signatureAlgorithm`
`ml-dsa-65` under `keys.signerModel` `hybrid-groups`) and encrypted to an
ML-KEM key is post-quantum end to end. CBC is unauthenticated and
`rsa-1_5` is Bleichenbacher-broken; both are offered because deployed service
providers require them, and **both are development mode's only**. A product
realm encrypts with AES-GCM and refuses to set a CBC cipher, here or on an
application (#1455). It wraps with `rsa-oaep` whatever the setting or the
application says, and with `rsa-oaep-mgf1p` (OAEP over SHA-1) only while
`crypto.allowLegacyHashes` is on; it refuses to set `rsa-1_5` (#181), and
refuses an `rsa-1_5` key sent to it in an `EncryptedID` before unwrapping it
(`STS-KEYS-0070`) — XML Encryption 1.1 section 6.1.2, and 6.1.3's warning
about a key that both decrypts and signs.

What this service READS is wider than what it offers: an EncryptedID sent
to it may also be encrypted with `aes192-gcm` or `aes192-cbc`
(XML Encryption 1.1's optional ciphers, since #193), with `rsa-oaep` or
`rsa-oaep-mgf1p` carrying an `OAEPparams` label, or by ECDH-ES with a SHA-2
ConcatKDF. An `rsa-oaep-mgf1p` naming a digest other than SHA-1, or an
ECDH-ES derivation other than ConcatKDF, is refused by name before any key
is used (`STS-KEYS-0072`, `STS-KEYS-0090`). In product mode an AES-CBC
ciphertext is refused (`STS-KEYS-0195`), and so is a key wrapped with OAEP
over SHA-1 unless `crypto.allowLegacyHashes` is on (`STS-KEYS-0196`). A federation relationship still
accepts only what it published ([Federation](federation.md)).

### The assertion settings every application inherits

The **Assertions** tab under **Protocols → SAML** holds the defaults for what
goes into an assertion — for this profile, SAML 1.1, WS-Trust and WS-Federation
alike, because all four are built by the same two assertion builders:

| For each of SAML 2.0 and SAML 1.1 | Overridden on an application by |
|---|---|
| assertion lifetime | `saml2AssertionLifetimeMin` / `saml11AssertionLifetimeMin` |
| sign the assertion | `saml2SignAssertion` / `saml11SignAssertion` |
| sign the response | `saml2SignResponse` / `saml11SignResponse` |
| NameID format | `saml2NameIdFormat` / `saml11NameIdFormat` |
| artifact lifetime | `saml2ArtifactTtlS` / `saml11ArtifactTtlS` |

Beside them are the four SAML 2.0 encryption settings (overridden by
`saml2EncryptAssertion`, `saml2EncryptionAlgorithm`,
`saml2KeyTransportAlgorithm`, `saml2EncryptLogoutNameId`), the WS-Federation
assertion lifetime (`wsfedAssertionLifetimeMin`), and the clock skew — which
**cannot** be overridden per application, because it is a fact about the clocks
in the estate rather than about one relying party.

An override is an attribute on the application's entry, set on
`/admin/applications`; an **absent attribute means inherit**, and a value that
does not parse is ignored and logged. The application is identified by the
**service provider's** entityID (or SAML 1.1 relying party identifier).

**The clock skew widens the validity window at both ends**: `NotBefore` is
backdated and `NotOnOrAfter` extended by `saml.clockSkewS`, while
`IssueInstant` and `AuthnInstant` are never moved — they state when something
happened. So the window a relying party sees is the lifetime plus **twice** the
skew, and the page reports that figure as `saml2WindowS` and `saml11WindowS`.
At the default `0` nothing is widened. This is not `oauth2.clockSkewS`, which is
the tolerance applied when this service **reads** a document.

A change reaches the next assertion; nothing already issued changes.

### Custom SAML attributes

The **Custom SAML attributes** tab under **Protocols → SAML** adds attributes
to every assertion issued from now on by this profile, SAML 1.1, WS-Trust and
WS-Federation. There are two sets, because the two vocabularies differ:

| Set | Element | Reaches |
|---|---|---|
| **SAML 2.0 Attribute** | `Name` and an optional `NameFormat` | this profile, and WS-Trust's SAML 2.0 assertions |
| **SAML 1.1 Attribute (WS-Federation)** | `AttributeName` and a **required** `AttributeNamespace` | SAML 1.1's browser profiles and WS-Federation's sign-in response |

A SAML 1.1 attribute given no namespace gets
`http://schemas.xmlsoap.org/ws/2005/05/identity/claims`, the claim namespace
WS-Federation relying parties read. Each set has two halves:

* **typed attributes** — a name and a value, the same for everybody, where
  `${subject}` and `${audience}` expand (another placeholder names itself);
* **directory attributes** — LDAP attribute types whose values are read off the
  person's entry, so an `ldapmodify` changes the next assertion.

Attributes are **additive**: one cannot displace an attribute the profile
already sends, and a multi-valued value becomes several `<AttributeValue>`
children of one `<Attribute>`. The JWT reserved-claim list does not apply
here — an attribute called `exp` collides with nothing. The page previews the
result for a person. Custom JWT claims are on `/admin/claims`; the store behind
both pages is one.


**Per application.** A service provider or relying party can have attributes of its own. They are added to these and win by name, on its SAML configuration tab: see [Applications](applications.md#custom-claims-saml-attributes-and-token-lifetimes).

### Trusting a service provider's certificates

Under [paranoid PKI mode](pki.md#paranoid-pki-mode), on by default in product mode, a service provider's signing certificate is held to its validity, keyUsage and revocation, whoever issued it.

An administrator's act names the trust anchor: setting a signing certificate on the application by hand, giving a metadata document when creating or updating it, or asking for its metadata to be fetched. A document given that way is accepted unsigned, and its first signing certificate becomes `samlSpMetadataSigningCertificate`. After that:

* A document fetched in the background (the refresher, or a lookup a request started) must verify against that anchor. It cannot replace the anchor, whether it is unsigned or signed by something new.
* With no anchor at all, a background fetch is refused (`STS-SAML-0118`). A sighting or a request never creates an anchor.
* A document an administrator gives may stay unsigned, as long as it still carries the held anchor or names no signing key, since nothing new is trusted. One naming only a different key is refused. To replace the anchor, set `samlSpMetadataSigningCertificate` on the application.

See the `saml-signer` row of the [use cases](pki-use-cases.md).

Under [paranoid PKI mode](pki.md#paranoid-pki-mode), on by default in product mode, the certificate an assertion is encrypted to must be in date, permit keyEncipherment or keyAgreement, and not be revoked, and nothing is ever encrypted to a certificate merely observed on a request. A refused certificate refuses the response rather than sending it in clear, in either mode. See the `encryption-recipient` row of the [use cases](pki-use-cases.md).

### What is not built yet, and why

The record of each item below, with why it is missing and whether it is coming, is [What is not built yet](spec-compliance-roadmap.md#saml-20).

The ECP profile and its PAOS binding (refused by name), Name Identifier
Management, and the Assertion Query and Request profile's `AuthnQuery` and
`AuthzDecisionQuery` (its `AttributeQuery` is answered). An AuthnRequest sent
*as* an artifact (the HTTP-Artifact binding for the request) is not resolved,
and the metadata no longer advertises it. No MAC, MD5, HSS/LMS or XMSS signature is
verified. A service provider's metadata URL is never fetched while a request is
being answered.

## Development and product mode

| | Development | Product |
|---|---|---|
| Unsigned request, or signed with no registered certificate | accepted (`saml2.requireSignedAuthnRequests=auto`) | refused |
| `AssertionConsumerServiceURL` with no consumed metadata | used as it stands; with none, the registered address, and with none registered the request is refused | must be a registered `samlAssertionConsumerService`, exact match; an address development merely observed is refused until confirmed |
| An unknown entityID's request, or a metadata request for one | accepted, and its application entry created | answered without creating an entry; its AuthnRequest is refused — no registered return address and no signature (an MDQ lookup can register it) |
| An AuthnRequest or LogoutRequest from a service provider nobody **registered** — unknown, or recorded only because a development request named it | answered | a 403 page before the signature is checked, and nothing recorded; a LogoutRequest ends nothing (#496). Only an MDQ lookup for an entityID with no entry is still started, under the trust-anchor rule. The per-SP paths, the attribute authority and an MDQ lookup count only a registered entry |
| Encryption wanted and no certificate | sent **in clear**, with a WARN | refused with a `Responder` status and no assertion |
| Encryption to an observed request certificate | yes | only once an operator confirms it |
| `WantAssertionsSigned` in the SP's metadata with `saml2.signAssertion` off | the setting wins, and the request is logged | the assertion is signed — as it is for every service provider (#181) |
| `saml2.signAssertion` off, or an application's `saml2SignAssertion` FALSE | the assertion is unsigned | ignored (logged once, `STS-CORE-0106`), and writing it is refused (`STS-CORE-0103`, `STS-REG-0193`) |
| `saml.signatureAlgorithm` `rsa-sha1`, `saml2.keyTransportAlgorithm` `rsa-1_5` | used | ignored — `rsa-sha256`, `rsa-oaep` — and writing either is refused |
| `saml2.encryptionAlgorithm` `aes256-cbc` or `aes128-cbc`, and an AES-CBC `EncryptedID` sent here | used, and read | ignored — `aes256-gcm` — writing either is refused, and the ciphertext is refused |
| `saml2.keyTransportAlgorithm` `rsa-oaep-mgf1p` (OAEP over SHA-1) | used | `rsa-oaep` unless `crypto.allowLegacyHashes` is on |
| Given name, surname, mail, display name | invented | read off the directory entry, or omitted |
| Artifact resolver authentication | not required (follows `requireSignedAuthnRequests`) | required |
| A parameter given twice, at any path under `/saml2` (metadata, SOAP and scripts included) — repeated in the query string, repeated in a form body, or in both | merged: the body wins over the query, and the last of a repeated form field counts | refused, 400 (`STS-CORE-0173`): on the error page at a sign-in or sign-out endpoint, as plain text everywhere else |

A present signature, metadata expiry, a consumed ACS endpoint list and the
one-shot artifact are enforced in **both** modes. See
[What is not checked](what-is-not-checked.md).

**A signature that cannot be made is never replaced by none (#1865), in
either mode.** When the key cannot sign an assertion or a Response, the
service provider is sent a `Responder` status with no assertion, and when
that cannot be signed either, the browser gets the error page and nothing
is posted. A LogoutRequest or LogoutResponse that cannot be signed is not
sent, and the metadata answers HTTP 500 rather than an unsigned document.
The SOAP attribute authority answers an unsigned `Responder` status with
no assertion. The log and the audit log record each under its code
(STS-SAML-0013, 0014 or 0023).

## Configuration

### SAML (shared with SAML 1.1, WS-Trust and WS-Federation)

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `saml.clockSkewS` | `STS_SAML_CLOCK_SKEW_S` | `0` | yes | Seconds added to both ends of every issued assertion's validity window (at most 300). |
| `saml.signatureAlgorithm` | `STS_SAML_SIGNATURE_ALGORITHM` | `rsa-sha256` | yes | The XML signature algorithm and Redirect `SigAlg`: `rsa-sha256`, `rsa-sha384`, `rsa-sha512`, or the broken `rsa-sha1`. `rsa-sha1` is development mode only: product signs with `rsa-sha256` instead and refuses setting it (#181). **In a realm with `keys.signerModel = hybrid-groups` (#68)** it may also be `ecdsa-sha256` or `ecdsa-sha384` (the XML signer group's P-256 or P-384 key) or `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` or `slh-dsa-sha2-128s` (the group's post-quantum keys, each with its own certificate, under the W3C xmldsig-more **draft** identifiers — few service providers verify them yet). Elsewhere, or before that key is certified, the realm signs `rsa-sha256` and says so once. |
| `saml2.signatureAlgorithm`, `saml11.signatureAlgorithm`, `wsfed.signatureAlgorithm`, `wstrust.signatureAlgorithm` | `STS_SAML2_SIGNATURE_ALGORITHM` and so on | *(empty)* | yes | Each XML surface's own signature algorithm (#2696). Empty means `saml.signatureAlgorithm`. Each accepts every value that setting accepts, plus the composites `ml-dsa-65-es384` and `ml-dsa-87-es384`. A composite is used only when the same surface's `xmlComposites` lists it. |
| `saml2.xmlComposites`, `saml11.xmlComposites`, `wsfed.xmlComposites`, `wstrust.xmlComposites` | `STS_SAML2_XML_COMPOSITES` and so on | *(none)* | yes | The composite algorithms each XML surface uses (#2696), off by default: `ML-DSA-65-ES384` and `ML-DSA-87-ES384` to sign and verify, and `ml-kem-768-x25519`, `ml-kem-768-p256` and `ml-kem-1024-p384` to encrypt and decrypt. Their XML identifiers are **provisional** and will change ([Composite algorithms](ws-trust.md#composite-hybrid-algorithms)). A surface that does not list one refuses it (`STS-KEYS-0296`). |
| `saml.canonicalizationAlgorithm` | `STS_SAML_CANONICALIZATION_ALGORITHM` | `exclusive` | yes | `exclusive` or `exclusive-with-comments`; inclusive c14n is not offered. |
| `saml.allowSha1Signatures` | `STS_SAML_ALLOW_SHA1_SIGNATURES` | `false` | yes | Whether an XML signature this service verifies may use SHA-1; if allowed it is recorded as weak. On is development mode only: product refuses SHA-1 whatever this says, and refuses turning it on (#181). |
| `saml.xmlSignatureMinRsaBits` | `STS_SAML_XML_SIGNATURE_MIN_RSA_BITS` | *(0; 3072 in product)* | yes | The smallest RSA key a verified XML signature may be made with. A smaller one is refused (`STS-KEYS-0255`), and a certificate with one is refused where it is registered (`STS-KEYS-0256`). See [Key management](key-management.md#peers-rsa-keys). |
| `saml.xmlSignatureRsaExemptKeys` | `STS_SAML_XML_SIGNATURE_RSA_EXEMPT_KEYS` | *(empty)* | yes | Keys the RSA floor does not apply to, each the lowercase hex SHA-256 of its SubjectPublicKeyInfo, as the refusal's log line prints it. For one old service provider; an entry that is not 64 hex characters is refused. |
| `saml.xmlSignatureRsaHonourGrandfathered` | `STS_SAML_XML_SIGNATURE_RSA_HONOUR_GRANDFATHERED` | `false` | yes | Whether an RSA key under the floor that was already registered when 1.2.0 first ran in this realm (grandfathered, `STS-SAML-0122`) keeps verifying. A key registered afterwards is refused whatever this says. Off by default since 1.3.0 (it was on through 1.2.x). Turn it on, or add each digest to `saml.xmlSignatureRsaExemptKeys`, to keep those keys verifying. |
| `saml.organizationName` | `STS_SAML_ORGANIZATION_NAME` | `sts` | yes | `<md:OrganizationName>` in the SAML metadata; empty omits `<md:Organization>`. |
| `saml.organizationDisplayName` | `STS_SAML_ORGANIZATION_DISPLAY_NAME` | `Security token service` | yes | `<md:OrganizationDisplayName>`; empty omits the organisation. |
| `saml.organizationUrl` | `STS_SAML_ORGANIZATION_URL` | *(empty)* | yes | `<md:OrganizationURL>`; empty means this service's base URL. |

### SAML 2.0

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `saml2.assertionLifetimeMin` | `STS_SAML2_ASSERTION_LIFETIME_MIN` | `60` | yes | Assertion lifetime; per application with `saml2AssertionLifetimeMin`. |
| `saml2.signAssertion` | `STS_SAML2_SIGN_ASSERTION` | `true` | yes | Sign the assertion; per application with `saml2SignAssertion`. Off is development mode only: product signs every assertion, and turning it off is refused, here and per application (#181). |
| `saml2.signResponse` | `STS_SAML2_SIGN_RESPONSE` | `true` | yes | Sign the Response (the query string on the Redirect binding); per application with `saml2SignResponse`. |
| `saml2.nameIdFormat` | `STS_SAML2_NAMEID_FORMAT` | `urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified` | yes | The NameID format when the request names none; per application with `saml2NameIdFormat`. |
| `saml2.artifactTtlS` | `STS_SAML2_ARTIFACT_TTL_S` | `300` | yes | How long an unresolved artifact lives (it is one-shot regardless); per application with `saml2ArtifactTtlS`. |
| `saml2.encryptAssertion` | `STS_SAML2_ENCRYPT_ASSERTION` | `false` | yes | Encrypt the assertion; per application with `saml2EncryptAssertion`. |
| `saml2.encryptionAlgorithm` | `STS_SAML2_ENCRYPTION_ALGORITHM` | `aes256-gcm` | yes | The block cipher: `aes256-gcm`, `aes128-gcm`, `aes256-cbc`, `aes128-cbc`. The two CBC ciphers are development mode only: product refuses setting them, here and per application (#1455). |
| `saml2.keyTransportAlgorithm` | `STS_SAML2_KEY_TRANSPORT_ALGORITHM` | `rsa-oaep-mgf1p` | yes | The key wrap to an RSA key: `rsa-oaep-mgf1p`, `rsa-oaep` (SHA-256 and MGF1-SHA-256, #168) or the broken `rsa-1_5`; an EC recipient gets ECDH-ES whatever this says. `rsa-1_5` is development mode only: product refuses setting it, here and per application (#181). Product wraps with `rsa-oaep` unless `crypto.allowLegacyHashes` is on. |
| `saml2.encryptLogoutNameId` | `STS_SAML2_ENCRYPT_LOGOUT_NAMEID` | `false` | yes | Send `<saml:EncryptedID>` in the LogoutRequests this service sends. |
| `saml2.autocreateApplications` | `STS_SAML2_AUTOCREATE_APPLICATIONS` | `true` | yes | Create an application entry for a new entityID on its first valid AuthnRequest or metadata request. |
| `saml2.requireSignedAuthnRequests` | `STS_SAML2_REQUIRE_SIGNED_AUTHN_REQUESTS` | `auto` | yes | Refuse unsigned requests: `auto` (on in product), `on` or `off`; also sets `WantAuthnRequestsSigned`. |
| `saml2.idpInitiatedSso` | `STS_SAML2_IDP_INITIATED_SSO` | `false` | yes | Answer `/saml2/unsolicited`: identity-provider-initiated sign-in. **Off by default**; per service provider with `saml2IdpInitiatedSso`. Was `saml2.unsolicitedSso`, on, until #426. |
| `saml2.ssoConsent` | `STS_SAML2_SSO_CONSENT` | `true` in product, `false` in development | yes | Ask a person once per service provider before single sign-on signs them in to it; see [Asking before single sign-on](#asking-before-single-sign-on). Per service provider with `saml2SsoConsent`. |
| `saml2.spInitiatedSso` | `STS_SAML2_SP_INITIATED_SSO` | `true` | yes | Answer a service provider's AuthnRequest; off, it is answered `RequestDenied`. Per service provider with `saml2SpInitiatedSso`. |
| `saml2.defaultSingleLogoutService` | `STS_SAML2_DEFAULT_SLO_SERVICE` | *(empty)* | yes | Where a LogoutResponse goes when the service provider registered no SingleLogoutService. |
| `saml2.requestTtlMin` | `STS_SAML2_REQUEST_TTL_MIN` | `10` | yes | How long an AuthnRequest is held while the person signs in — and how old its `IssueInstant` may be. |
| `saml2.maxArtifacts` | `STS_SAML2_MAX_ARTIFACTS` | `10000` | yes | Unresolved artifacts kept per realm; a store full of live ones refuses the next HTTP-Artifact sign-in with a 503 page (`STS-SAML-0110`) rather than forget one. |
| `saml2.redirectWarnLength` | `STS_SAML2_REDIRECT_WARN_LENGTH` | `8000` | yes | A Redirect-binding Response longer than this is logged at WARN (and still sent). |
| `saml2.spMetadataMaxBytes` | `STS_SAML2_SP_METADATA_MAX_BYTES` | `524288` | yes | The size cap on a fetched or uploaded service provider metadata document. |
| `saml2.spMetadataRefresh` | `STS_SAML2_SP_METADATA_REFRESH` | `true` | yes | Refetch stale service provider metadata in the background; expiry is enforced either way. |
| `saml2.spMetadataRefreshIntervalS` | `STS_SAML2_SP_METADATA_REFRESH_INTERVAL_S` | `300` | yes | How often the refresher looks, and how long a failed MDQ lookup is remembered. |
| `saml2.metadataTrustAnchors` | `STS_SAML2_METADATA_TRUST_ANCHORS` | *(empty)* | yes | Base64 DER certificates, comma-separated, that consumed metadata must be signed with. |
| `saml2.mdqBaseUrl` | `STS_SAML2_MDQ_BASE_URL` | *(empty)* | yes | The base URL of a Metadata Query Protocol responder. |
| `saml2.mdqImportWithoutAnchors` | `STS_SAML2_MDQ_IMPORT_WITHOUT_ANCHORS` | `false` | yes | Product mode only: allow an administrator's MDQ import with no trust anchor. **Warning**: the document is consumed with no signature check. |

The per-application attributes are listed in
[the assertion settings](#the-assertion-settings-every-application-inherits).
Metadata fetches also obey the `federation.outbound*` settings. These tables
are a copy; the live source is the console pages (`/admin/saml2`,
`/admin/saml-assertions`) and `GET /admin-api/config`. See
[Configuration](configuration.md) for how a value is resolved; a setting is
changed on those pages or with `POST /admin-api/config/set`.

## Design decisions

* **SAML 2.0 and SAML 1.1 are separate implementations.** SAML 1.1 has no
  request message, no Single Logout and different artifact semantics, so a
  merged identity provider would branch in every function. They share the
  application registry, the session and the service provider slug.
* **No sign-in screen of its own.** A POST-binding request is held and turned
  into a GET so the `SameSite=Lax` session cookie is visible; the person meets
  the one sign-in screen, and single sign-on works across every protocol.
* **Metadata is per service provider and, in development, minted on
  request.** Each service provider gets endpoints of its own under the
  realm's one entityID, and in development
  nothing has to be provisioned before a service provider can be pointed here.
  In product mode a name nobody registered is a 404.
* **A request's own certificate is never a trust anchor.** Verifying a
  signature against the key the message brought proves nothing; an observed
  certificate waits for an operator, the way an observed return address does.
* **Consuming metadata is an operator's act.** It dials only a URL an
  administrator wrote down or an MDQ responder they configured, and nothing
  issuing waits on somebody else's web server.
* **An artifact is one-shot, across the cluster.** Bindings section 3.6.4.1
  requires it, the happy path passes either way, and a race between two nodes
  would otherwise answer twice.
* **One trip to the sign-in screen per request.** `ForceAuthn`, an unmet
  `RequestedAuthnContext` and a cancellation are answered with a status after
  one attempt rather than looping.
* **Encryption without a key is a mode.** Development sends plaintext and says
  so, because a service that stops issuing is useless while it is being set up;
  product refuses, because plaintext is what encryption was asked to prevent.
* **Broken algorithms are offered on purpose — in development.** `rsa-1_5`,
  CBC and `rsa-sha1` exist because deployed service providers demand them, and
  a client library is entitled to be tested against them. SHA-1 is refused
  when **verifying** unless `saml.allowSha1Signatures` is on. Since #181
  product mode uses neither `rsa-sha1` nor `rsa-1_5` and never accepts SHA-1,
  whatever is stored, and since #1455 it refuses CBC too. RIPEMD-160, as weak
  as SHA-1, and SHA-224 and SHA3-224, whose 112 bits of collision resistance
  are under the 256-bit hash a signature is owed, are accepted in development
  and refused in product unless an accept list names them.
* **A refusal about the return address is a page, not a Response.** Sending a
  failure Response to the address in question would be delivering to it anyway.
* **The clock skew moves `Conditions` only.** Backdating `IssueInstant` or
  `AuthnInstant` would misstate when the person authenticated.
* **Custom attributes are additive and multi-valued.** One element per value
  would make a relying party read the first and miss the rest.
* **PAOS is refused by name.** A service provider that asked for PAOS and got a
  form post would conclude PAOS worked.

## In the running service

* **Protocols → SAML** (`/admin/saml2`): every
  service provider, its metadata URL, what it was sent and over which binding,
  its signature verification outcome, its registered and observed certificates
  with **Confirm** and **Discard**, its metadata state (fresh, stale, expired)
  with **Refresh**, **Upload** and **Import from MDQ**, and its logout address.
  It answers the one question nothing else here can — **which metadata document
  do I configure this service provider from**, which is not one URL and whose
  slug nobody derives by hand. It holds nothing of its own: every row is an
  entry in `ou=applications`.
* The **Assertions** and **Custom SAML attributes** tabs under
  **Protocols → SAML**, described above.
* `POST /admin-api/applications/refresh-metadata` fetches a service
  provider's metadata from its `samlSpMetadataUrl`.
* `GET /admin-api/saml2` and `POST /admin-api/saml2/{action}` — `register`,
  `set-logout-service`, `remove-logout-service`, `set-signing-certificate`,
  `remove-signing-certificate`, `confirm-signing-certificate`,
  `discard-signing-certificate`, `set-metadata-signing-certificate`,
  `refresh-metadata`, `mdq-import`, `upload-metadata`.
* `GET /admin-api/saml-assertions` and `POST /admin-api/saml-assertions/set`;
  `GET /admin-api/saml-attributes` and `POST /admin-api/saml-attributes/{action}`.
  The full shape is in `/admin-api/openapi.json`.
* `GET /saml2` describes the profile and every request parameter as this realm
  treats it; `/admin/sts-metadata` lists every endpoint.
* Every checked request signature writes a `saml2.request.signature` audit row.
  Failures are recorded under `STS-SAML-NNNN` codes — see
  [Error codes](error-codes.md).


## Post-quantum support

**Yes: ML-DSA and SLH-DSA signatures, and ML-KEM encryption.**

* **Verified:** a service provider's request or metadata signed with
  ML-DSA-44, ML-DSA-65, ML-DSA-87 or SLH-DSA (the XML Signature identifiers of
  draft-eastlake-rfc9231bis-xmlsec-uris).
* **Signed:** RSA-SHA256 by default. A realm signs assertions, responses and
  metadata with ML-DSA or SLH-DSA when `saml.signatureAlgorithm` names one and
  it holds a post-quantum XML signing key, which a realm in the
  `hybrid-groups` signer model (`keys.signerModel`) does.
* **Encrypted:** to a service provider whose encryption certificate holds an
  ML-KEM key, with ML-KEM key encapsulation, automatically
  ([XML Encryption with ML-KEM](post-quantum-encryption.md#xml-encryption-with-ml-kem)).
* **Composite ML-DSA, provisionally (#2696):** ML-DSA-65-ES384 and
  ML-DSA-87-ES384 (RFC 10073), and the composite ML-KEMs for encryption.
  They are off by default, and are chosen with `saml2.signatureAlgorithm` and
  enabled with `saml2.xmlComposites`. XML Signature has no standard
  identifier for them, so the URIs are this service's own, are
  **provisional**, and will change
  ([WS-Trust → Composite algorithms](ws-trust.md#composite-hybrid-algorithms)).

**Every algorithm, by name:** [XML Signature](supported-algorithms.md#xml-signature), [X.509](supported-algorithms.md#x509-certificates) on [Supported algorithms](supported-algorithms.md). **What a running realm signs with and accepts:** `GET /crypto/metadata` (no sign-in), or **Cryptography → Algorithms, by surface** at `/admin/crypto-metadata`. **Every use case:** [Post-quantum cryptography support](post-quantum.md).

## Related

* [SAML 1.1 browser profiles](saml11.md)
* [WS-Federation](ws-federation.md) and [WS-Trust](ws-trust.md), which carry
  assertions from the same builders
* [SAML 2.0 assertions](saml-assertions.md) — RFC 7522 at the token endpoint, a
  different feature
* [Federation](federation.md) — this service as a SAML service provider of
  another identity provider
* [Authentication](authentication.md), [Sessions](sessions.md),
  [Signing out](signing-out.md)
* [Trust realms](trust-realms.md), [PKI](pki.md),
  [What is not checked](what-is-not-checked.md), [Configuration](configuration.md)

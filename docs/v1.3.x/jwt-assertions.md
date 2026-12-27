---
title: JWT assertions
nav_order: 5
---

# JWT assertions — RFC 7521 and RFC 7523

An application can authenticate at the token endpoint, or present an
authorization grant, with a **signed JWT** instead of a shared secret. Both
halves of the profile are implemented here.

**RFC 7521 is a framework and RFC 7523 is the only profile of it anybody uses**,
which is why they arrive together and why a reader looking for "the RFC 7521
part" will find nothing else: 7521 defines two request parameters, an error
vocabulary and a list of checks, and 7523 says the assertion is a JWT and names
the claims. Neither is testable without the other.

## Two uses of one format, and they are not the same feature

Reading one and concluding the other is covered is the mistake this page exists
to prevent. It is also the mistake this service had made: the metadata named RFC
7523, client authentication was complete, and the grant did not exist.

| | Parameter | The `sub` is | What it replaces |
|---|---|---|---|
| **§2.2 client authentication** | `client_assertion` + `client_assertion_type` | the CLIENT, necessarily | a client secret |
| **§2.1 an authorization grant** | `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` + `assertion` | a PERSON | an authorization code |

They share a format, a claim set and one **used-assertion history** and nothing
else. A request may legitimately carry both — a client authenticating with its
own assertion and presenting somebody else's as the grant — but not the SAME
document twice: an assertion is accepted **once, ever**, whatever it is presented
as, so a JWT that authenticated a client is refused as a grant and the reverse.

What "used" means, precisely:

* **Only a successful use counts.** An assertion is held while its token request
  is being answered and becomes spent only if that response issues tokens. A
  request refused for a different reason — a bad `resource`, an invalid scope, a
  role the application requires — releases it, and the same assertion may be
  retried. A replay racing the first request is refused.
* **It is remembered until the assertion would have expired** — its `exp` plus
  `oauth2.clientAssertionSkewS` — and not longer. A later document may reuse a
  `jti` once the first has expired.
* **It survives a restart** in the `ldif`, `postgres` and `mariadb` stores, in
  both modes, and on a database store two processes cannot both accept one
  assertion. In the
  default `memory` mode it lives as long as the process.
* **It is listed** at `/admin/used-assertions` and `GET /admin-api/used-assertions`,
  per trust realm. No assertion is stored, only its issuer and identifier.

## The shortest path from nothing to a working grant

```bash
# 0. An /admin-api token. The management API takes one; see Configuration.
ADMIN=$(curl -sk -X POST https://localhost:8081/oauth2/token \
  -d grant_type=client_credentials -d client_id=sts-api-client \
  -d client_secret="$ADMIN_API_CLIENT_SECRET" \
  -d 'scope=admin:read admin:write' \
  --data-urlencode "resource=https://localhost:8081/admin-api" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
H="Authorization: Bearer $ADMIN"

# 1. A certificate authority for this realm. See PKI.
curl -sk -X POST https://localhost:8081/admin-api/pki/build \
  -H "$H" -H 'Content-Type: application/json' -d '{"organisation":"Acme"}'

# 2. An application, and a signing key pair for it.
curl -sk -X POST https://localhost:8081/admin-api/applications/create \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"identifier":"webapp1","protocols":["oauth2"],
       "fields":{"oauthClientId":"webapp1"}}'
curl -sk -X POST https://localhost:8081/admin-api/pki/issue \
  -H "$H" -H 'Content-Type: application/json' -d '{"identifier":"webapp1"}'

# 3. Declare the `iss` it will assert under. THIS IS THE TRUST DECISION and it
#    is a separate act from holding a key — see below.
curl -sk -X POST https://localhost:8081/admin-api/applications/add \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"application":"webapp1","attribute":"oauthAssertionIssuer",
       "value":"https://issuer.acme.example"}'

# 4. The private key is on the entry. Read it back and sign with it.
#    The ENTRY holds it sealed under the key-encryption key in product mode;
#    this endpoint comes through common/applications.js and opens it for you,
#    which is why what lands in signer.pem is a PEM either way.
curl -sk "https://localhost:8081/admin-api/applications?application=webapp1" \
  -H "$H" | python3 -c '
import sys,json
f=json.load(sys.stdin)["application"]["fields"]
open("signer.pem","w").write(f["oauthAssertionPrivateKey"])
print("kid:", f["oauthAssertionKid"])'

# 5. Present it.
curl -sk -X POST https://localhost:8081/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d "assertion=$ASSERTION" -d scope='openid profile'
```

The assertion in step 5 is an ordinary JWT:

```json
{
  "iss": "https://issuer.acme.example",
  "sub": "alice",
  "aud": "https://localhost:8081/oauth2/token",
  "iat": 1789000000,
  "exp": 1789000120,
  "jti": "5c7b…",
  "department": "engineering"
}
```

and what comes back is an access token **for alice**, carrying `department`.

## Holding a key is not being trusted to assert

The two are separate acts and the console draws them in separate columns,
because an application commonly has one and not the other.

* **A key pair** lets an application SIGN. That is all §2.2 needs — client
  authentication, where the assertion says who is calling — so an application
  with a key pair and no declared issuer can already authenticate at the token
  endpoint with `private_key_jwt`.
* **A declared `iss`** (`oauthAssertionIssuer`) is what §2.1 needs — the
  authorization grant, where the assertion says who the token is *for*.

An assertion a client issues **about itself** needs no declaration: its `iss` is
its own `client_id`, and that lookup already succeeds. Asking an operator to
write the client_id down a second time under another attribute would be a
configuration step with no decision in it.

## A person can be the issuer too, and their key may only speak for them

Everything above has an **application** as the issuer: a party
an operator declared, vouching for somebody else. RFC 7523 asks no such thing —
§3 claim 1 wants `iss` to be "a unique identifier for the JWT issuer" and claim
2 says the `sub` of an authorization grant "typically identifies an authorized
accessor or resource owner" — so a person holding a key of their own and signing
*this is me, issue a token for me* is the profile read literally. It is the
shape most people want to exercise: no browser, no password, a signature and an
access token.

```bash
# A person, and a signing key pair for them. `target=person` is the whole
# difference; the hierarchy, the profile and the certificate are the same.
curl -sk -X POST "$STS/admin-api/users/create" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"username":"alice"}'

curl -sk -X POST "$STS/admin-api/pki/issue" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"alice","target":"person"}' > issued.json

# THE PRIVATE KEY IS IN THAT REPLY AND IN NO OTHER. Keep it now.
jq -r .privateKeyPem issued.json > alice.pem
```

The key pair is ADDED to alice's own directory entry: one `stsAssertionKeyPair`
record (the `kid`, the public JWK with its `x5c` chain, the certificate, its
expiry, where it came from and an optional `label`). **The private half is not
stored**: the reply above is its only copy, so alice is its one holder. (Before
1.2.0 it was also sealed onto the entry as a value of `stsAssertionPrivateKey`;
a value stored that way stays until its key pair is revoked, replaced or
expires.) **A person may hold several** — up to
`pki.personSigningKeyMax` (5) unexpired ones per profile, revoked ones
included, one per script or service
that acts as them — and an assertion signed with any of them is accepted, the
key found by its `kid`. Past the cap an issue is refused (`STS-PKI-0223`). **It is handed over once and nothing can hand it out
again** — unlike an application's, which stays sealed on the application's
entry so that an administrator can collect it through `/admin-api/applications`.

The assertion is an ordinary one, signed with `alice.pem`, with `iss` and `sub`
both `alice`, and it is presented at the token endpoint exactly as the
application's is. **No declaration is needed**: a person's own username is
accepted as their `iss` for the reason a client's own `client_id` is. Write
`stsAssertionIssuer` on the entry (or pass `issuer` to the issue call) if they
should assert under some other name.

### Revoking one

A person's key pair is removed by **revoking** it, one at a time. Name it by its
`kid`:

```bash
curl -sk -X POST https://localhost:8081/admin-api/pki/revoke \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"identifier":"alice","target":"person","handle":"person-…","reason":"keyCompromise"}'
```

Its certificate goes on the realm's CRL and the OCSP responder answers
`revoked`; this service refuses an assertion signed with it from then on, by
`kid` or with the certificate in `x5c`, and drops the private half. The person's
other key pairs keep working. The reason is `cessationOfOperation` (the default)
or `keyCompromise`, which also sends a RISC credential-compromise event.
Revoking the last valid key pair clears the person's `stsAssertionIssuer`
declaration with it.

### A person can do it themselves

They do not need you. **`/portal/signing-key`** in the user
portal is the same act, performed by the person the key is for: they sign in,
optionally name it after what will use it, press *Generate my RFC 7523 signing
key*, and the page that comes back offers the private key and the certificate
chain once, as two downloads in the new key pair's row of the card's list —
with the claims, the `kid` and the algorithm printed under the table, and a
`curl` line to spend it with. Generating again adds another key pair; each row
has its own *Revoke*, with the two reasons above, and at the cap the
*Generate* control is replaced by a note. The same page issues the RFC 7522
(SAML) key pair on a card of its own; see
[SAML assertions](saml-assertions.md#a-person-can-be-the-issuer-too).

It is the same code path as the call above (`issueSigningKeyPair()` then the
same write), so what lands on the entry is identical; what differs is that the
portal's door is rate limited, and that `pki.personSelfService` turns it off
without taking away a key anybody already holds. An operator issuing from
`/admin/pki` is unaffected by that setting.

**The page can only offer this because of the rule below.** A self-service
button that minted a key able to assert about anybody would hand every person
who can sign in a token as every other person.

### The rule

**A person's assertion may only be about themselves.** `iss` and `sub` must name
the same person, and one naming anybody else is refused `invalid_grant` with a
sentence saying so.

A key issued to one resource owner is *that person's credential*, not permission
to speak for the others — without the rule, everybody ever issued a key on
`/admin/pki` could obtain a token as anybody in the realm, with the signature
verifying and the claims well formed while they did it. **A party that may
assert about other people is an application** with `oauthAssertionIssuer`
declared on it, which is a decision an operator makes deliberately. That is the
whole difference between the two controls on that page.

The rule holds for a certificate presented in an `x5c` as well, with nothing on
the entry to consult: the leaf this service issues to a person carries
`urn:sts:person:<name>` as a URI subjectAltName (a
[service account](service-accounts.md)'s says `urn:sts:sa:<name>`), and that
name is what is checked. Before people could hold a key pair, *it chains here* and *it may
assert about somebody* were one sentence.

**Taking a person's key pair off clears their issuer declaration with it**,
where the application control leaves `oauthAssertionIssuer` alone — an
application may hold a JWKS it registered itself beside the one this service
issued, and a person may not. Like the application's, it is **not revocation**:
the certificate is still valid and on no list, and what changes is that this
service will no longer accept what the key signs.

**A person's key pair can also be replaced by a certificate
they already hold**, and a person can hold an RFC 7522 (SAML 2.0) key pair beside
this one — both from the Credentials section of `/admin/users?user=<name>`, or
through `/admin-api/pki/upload-certificate` with `target=person`. The rule above
holds for an uploaded key exactly as for an issued one. [PKI](pki.md) has the
section.

Under [paranoid PKI mode](pki.md#paranoid-pki-mode), on by default in product mode, a registered key's `x5c` is completed from the realm's [signer truststore](signer-truststore.md) when its chain stops short, its leaf's keyUsage is asked, and a self-signed `x5c[0]` is refused. See the `jose-signer` row of the [use cases](pki-use-cases.md).

## The one thing that is not permissive

Almost everything in this service is a turnstile. This is not, and the reason is
worth reading before turning it off.

An assertion grant has **no browser, no password and no consent step anywhere in
it**. The signature is the entire security of the grant. So "accept any signed
assertion" means anybody who can reach this port gets an access token as
anybody, and the token that comes out is indistinguishable from one somebody
signed in for.

That puts this feature in the same category as [federation](what-is-not-checked.md)
rather than in the category everything else here is in: **there is no permissive
answer available.** `oauth2.jwtBearerRequireRegisteredIssuer` is ON by default,
in both modes.

**What is still permissive, in development mode, is everything around it.** The
`sub` need not be anybody this service has heard of — an assertion for a name
nobody has ever used mints that person exactly as typing the name at the
sign-in screen does — and the scope is not checked against anything. In
product mode an assertion naming nobody is refused, and the scope is held to
what the client may be issued. What is real in both is that somebody holding
a private key this service was told to trust signed the document.

**Turning the requirement off does not make the grant credulous.** Without it
the signature must still verify against a key this service holds for the issuer;
what goes away is the requirement that somebody wrote the issuer down first.

## Which key verifies it

Three sources, ORed, and they are three attributes rather than one because each
was arranged deliberately:

| Source | Attribute | What it is |
|---|---|---|
| Registered by value | `oauthJwks` | RFC 7591's member. What a party with a key of its own uses. |
| Issued by this service | `oauthAssertionJwks` | What `/admin/pki` wrote, public half only, carrying `x5c` and `x5t#S256`. |
| Presented with the signature | the JWS `x5c` header | Used **only after** the chain has been shown to reach this realm's Root CA, and only for the party its leaf names: the client authenticating, or the assertion's issuer at the grant (`STS-OAUTH-1000`, `STS-OAUTH-1001`). |

**A certificate that arrives WITH the signature is not evidence on its own.**
Taking a public key out of an unchecked `x5c` would be verifying a signature
against a key the signature came with, which proves nothing at all — so it is
used only when this service can see that it issued it, and to the party
presenting it. A certificate this realm issued to one application does not
verify another application's assertion. That is the point of holding a
certificate authority.

### The certificate's whole chain is validated every time the key is used

In both modes, for both halves of RFC 7523. When the key that
verified an assertion carries a certificate — a JWK with `x5c` in `oauthJwks`,
`oauthAssertionJwks` or a person's valid `stsAssertionKeyPair` records, or the JWS `x5c` header —
the signature counts only if that certificate's trust chain holds **at that
moment**:

* the first certificate holds the key that verified the signature (RFC 7517
  section 4.7);
* every link verifies, names its issuer, and is inside its validity window —
  the leaf's and every intermediate's;
* every certificate that signs another is a CA (`basicConstraints cA=TRUE`),
  its KeyUsage permits `keyCertSign`, and its `pathLenConstraint` holds;
* the signing certificate is not a CA and its KeyUsage permits
  `digitalSignature`;
* the path ends somewhere this service trusts. For a certificate issued by this
  realm's certificate authority that is **this realm's Intermediate** — the leaf
  may be registered alone. For anybody else's, the chain must be registered with
  it **up to and including a self-signed root**; the registration is the trust
  decision, and nothing is fetched to complete a chain. A self-signed
  certificate is its own whole chain.

Before this check, a registered chain was checked when it was registered and
never again, so an expired certificate or a replaced Root went on verifying
assertions; and the `x5c` header's path check looked at signatures but not at
who was entitled to make them, so an issued leaf — a person's included — could
sign a certificate of its own and present it. A refusal is `invalid_grant` (or
`invalid_client` for client authentication), recorded as `STS-PKI-0156` to
`STS-PKI-0161`. **A bare key, with no certificate, has no chain and is still
accepted.** Revocation is checked after the chain (`STS-PKI-0129`).

**A registered `jwks_uri` is fetched when a key is needed** (since
[#120](https://github.com/rcbj/iya-sts/issues/120)). Each endpoint that may need
a client's keys fetches the set first, and it is cached per realm
(`/admin/caches`, `oauth2.client-jwks`). An assertion naming a `kid` the cached
set lacks fetches it again, at most once per `oauth2.clientJwksRefetchS`, which
is how a rotation is picked up. Each process of the service keeps its own copy
and counts that time on its own. The fetch goes through the federation outbound
policy: https only, the server's certificate verified, no redirect, a size cap
and a timeout. In product a private address is dialled and pinned when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address is refused. A `jwks_uri` is
never used beside an inline `jwks`: the registered `jwks` is what is read.
Only the address the client **registered** is dialled; nothing in a request can
name one.

## Every optional component, because "optional" is where implementations differ

| | |
|---|---|
| §3 claim 5, `nbf` | checked, against `oauth2.clientAssertionSkewS` |
| §3 claim 6, `iat` | checked, and it **bounds the lifetime** (`oauth2.jwtBearerMaxLifetimeS`, 300s) — RFC 7521 §5.2 invites a server to refuse an unreasonable one and leaves "unreasonable" to it |
| §3 claim 7, `jti` | spent once, ever, against the used-assertion history above, and **required** here. §3's own last paragraph says a server MAY refuse a reused assertion; one with no `jti` cannot be remembered, so accepting it means accepting a bearer credential this service has no way to spend |
| §3 claim 8, other claims | carried onto the issued access token |
| §3 claim 10 | the assertion may be **encrypted** — see below |
| RFC 7521 §4.1, `scope` | **narrowed** against what the assertion carries and never widened. Where the assertion names none, the request decides |
| RFC 7521 §5.2 (5), `aud` | may be an array; any member may match. Both the token endpoint and the issuer are accepted, because RFC 7523 and OpenID Connect Core §9 name different ones and deployments differ |
| RFC 7521 §6.2, `client_id` | may be omitted where the assertion identifies the party |
| RFC 7521 §6.3, `cnf` | carried and **reported, never enforced** — this grant has no parameter in which a presenter could prove possession of the named key, so demanding one would refuse every conforming client |
| RFC 7521 §4.2 | an `error_description` on every refusal that names what to change |

**The profile's own twelve claims are stripped before the rest are copied onto
the token** — `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `scope`, `cnf`,
`typ`, `azp` and `client_id`. An `exp` copied off an assertion would be a token
lifetime chosen by whoever signed it.

**Every JWS algorithm this service verifies is accepted**, the twelve
post-quantum ones included; `assertion_signing_alg_values_supported` in the
metadata is that table read from the module that performs the algorithms.
`alg: "none"` is refused **by name**, citing claim 9 — it is the forgery every
JWT implementation has had at some point, and a caller sending one deserves to
be told which rule it broke rather than being told its assertion did not verify.

## An encrypted assertion

RFC 7523 §3 claim 10: the assertion may be a **nested JWT** — a JWE whose
plaintext is the JWS. Both parameters take one.

Which key opens it depends on what the sender could possibly have had:

| Family | Encrypted to | Available to |
|---|---|---|
| `RSA-OAEP-256`, `RSA-OAEP` | this service's own RSA key, from `/oauth2/jwks` | anybody. **This is what a client should use.** |
| `ECDH-ES` and its three key-wrapping forms | this service's own EC key of the matching curve, from the same JWKS | anybody |
| `A128KW` … `A256GCMKW`, `dir` | the **client secret**, which is the only shared key that exists between this service and a client | a client that has one |
| the three `PBES2` forms | the client secret, stretched with the PBKDF2 count the sender names (at most 600,000) | a client that has one and registered that exact algorithm as its `request_object_encryption_alg`; any other client is refused before anything is derived |

Six content encryption algorithms against all sixteen: `A128GCM`, `A192GCM`,
`A256GCM`, `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`. In product mode
the three CBC-HMAC ones are refused unless `crypto.allowCbcJwe` is on, and
`RSA-OAEP`, which is OAEP over SHA-1, unless `crypto.allowLegacyHashes` is on.

**`RSA1_5` is deliberately absent and the refusal names it.** RFC 8017
deprecated PKCS#1 v1.5 encryption, and implementing it safely means making an
unwrap failure indistinguishable from every later failure — a property of a
whole code path rather than of one function. A caller that sends one is told
this is a refusal and not an omission.

**The `cty` is checked and not assumed.** RFC 7519 §5.2 says a nested JWT
carries `cty: "JWT"`; one declaring something else is refused rather than being
handed to a JWS parser that would report a base64 problem three frames away.
And a JWE whose plaintext is **not signed** is refused citing claim 9:
encryption does not stand in for a signature, because an encrypted document says
nothing about who wrote it.

## It is recorded as a delegation

One party asked this service to issue a credential in **another party's name**,
so the act lands in the delegation register beside RFC 8693's two shapes and is
drawn on `/admin/delegation`.

It is filed as `delegation` rather than `impersonation`, and the distinction is
RFC 8693 §1.1's own: impersonation produces a token indistinguishable from one
the subject obtained themselves, and this one is not — the issuer is on the
assertion, the assertion's `jti` is in the register, and a resource server
holding the token can be told which trusted party asserted the subject. The
party is acting **openly**, which is what the word means.

## It can be exchanged, too

The same assertion, from the same declared issuer, is accepted as the
`subject_token` or `actor_token` of an RFC 8693 token exchange, with
`urn:ietf:params:oauth:token-type:jwt`. It is verified by the same code and
spent in the same one-use history: a JWT used at this grant cannot then be
exchanged, nor the reverse. What it may be addressed to is
`oauth2.tokenExchangeAudience`. See
[Delegation and impersonation](delegation.md#assertions-as-the-subject-or-the-actor).

## Configuration

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.jwtBearerGrant` | `STS_OAUTH2_JWT_BEARER_GRANT` | `true` | yes | Whether the token endpoint performs the §2.1 grant. The metadata advertises it only while it is on, because a `grant_types_supported` member is a promise. It does **not** affect §2.2. |
| `oauth2.jwtBearerRequireRegisteredIssuer` | `STS_OAUTH2_JWT_BEARER_REQUIRE_REGISTERED_ISSUER` | `true` | yes | Whether a §2.1 assertion from an issuer no application declares on `oauthAssertionIssuer` is refused. See [above](#the-one-thing-that-is-not-permissive) before turning it off. |
| `oauth2.jwtBearerMaxLifetimeS` | `STS_OAUTH2_JWT_BEARER_MAX_LIFETIME_S` | `300` | yes | The most seconds between `iat` and `exp`. Zero switches the check off. |
| `oauth2.clientAssertionSkewS` | `STS_OAUTH2_CLIENT_ASSERTION_SKEW_S` | `60` | yes | How far out somebody else's clock may be for `exp`, `nbf` and `iat`, and how long past its expiry a `jti` is remembered. It answers one question, so it applies to both halves of the profile. |
| `oauth2.assertionReplayCacheSize` | `STS_OAUTH2_ASSERTION_REPLAY_CACHE_SIZE` | `1000` | yes | Unexpired rows the used-assertion history holds per realm, for RFC 7523 and RFC 7522 together; a full history refuses the next assertion rather than forgetting a live one. |
| `pki.personSelfService` | `STS_PKI_PERSON_SELF_SERVICE` | `true` | yes | Whether `/portal/signing-key` lets a person issue their own key pair; off takes away no key already held. |
| `pki.personSigningKeyMax` | `STS_PKI_PERSON_SIGNING_KEY_MAX` | `5` | yes | Unexpired key pairs one person may hold per profile, revoked ones included, except one revoked in the same act that issues its replacement (a remote PEP's `revokePrevious` rotation); past it an issue or upload is refused (`STS-PKI-0223`). |
| `pki.personSelfServicePerIdentity` | `STS_PKI_PERSON_SELF_SERVICE_PER_IDENTITY` | `5` | yes | How often one person may press Generate there in a `security.rateLimitWindowS` window. |
| `pki.personSelfServicePerAddress` | `STS_PKI_PERSON_SELF_SERVICE_PER_ADDRESS` | `5` | yes | The same limit counted per client address. |

Whether a registered or presented certificate is checked for revocation is
`pki.revocationCheck`, and the hierarchy that issues the key pairs is
configured on [PKI](pki.md#configuration). See
[Configuration](configuration.md) for how a value resolves and where it is
changed — the console page, or `POST /admin-api/config/set`.

## Design decisions

* **RFC 7521 and RFC 7523 are one feature.** RFC 7521 has no wire format of its
  own, so everything it asks for is implemented through RFC 7523 and neither is
  testable without the other.
* **Client authentication and the grant are two features that share one
  history.** Each is implemented in full, and an assertion is accepted once,
  ever, whatever it is presented as — see
  [above](#two-uses-of-one-format-and-they-are-not-the-same-feature).
* **An assertion is spent only when tokens are issued.** A request refused for
  another reason releases it, so a fixable mistake does not burn the document.
* **`jti` is required where the RFC says optional.** An assertion with no `jti`
  cannot be remembered, and accepting it would be accepting a bearer
  credential this service has no way to spend.
* **The issuer of a grant must be declared, and that refusal is on by
  default.** A grant has no browser, password or consent step, so the
  signature is its entire security — see
  [above](#the-one-thing-that-is-not-permissive).
* **Holding a key is not being trusted to assert.** A key pair is enough for
  client authentication; speaking about somebody else takes a separate
  declaration — see [above](#holding-a-key-is-not-being-trusted-to-assert).
* **A person's key may only speak for that person.** A party that may assert
  about other people is an application an operator declared — see
  [above](#the-rule).
* **The signature is verified before any claim is believed.** The unverified
  `iss` is used only to find candidate keys and decides nothing.
* **A certificate that arrives with the signature is checked, not read, and a
  chain is validated at every use.** A key taken from an unchecked `x5c` would
  prove nothing — see [above](#which-key-verifies-it).
* **A registered `jwks_uri` is fetched, never one a request names.** It is
  dialled under the federation outbound policy (https, verified, no redirect,
  private addresses dialled and pinned in product when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address refused), cached per realm and re-fetched
  for an unknown `kid` at most once per `oauth2.clientJwksRefetchS`; an inline
  `jwks`, where registered, is used instead — see
  [above](#which-key-verifies-it).
* **Scope is narrowed and never widened; `cnf` is carried and never
  enforced.** The grant has no parameter in which to prove possession of a
  `cnf` key, so demanding one would refuse every conforming client.
* **The profile's own claims are stripped before the rest reach the token.** An
  `exp` copied off an assertion would be a token lifetime chosen by whoever
  signed it.
* **`alg: "none"` and `RSA1_5` are refused by name.** A caller is told which
  rule it broke, rather than that its assertion did not verify — see
  [above](#an-encrypted-assertion).
* **It is recorded as a delegation, not an impersonation.** The issuer is on
  the assertion and the act is visible — see
  [above](#it-is-recorded-as-a-delegation).


## Post-quantum support

**Yes.** An RFC 7523 assertion, as a grant or as client authentication, may
be signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87 (RFC 9964), SLH-DSA or a
composite ML-DSA algorithm, and the issuer's key published as an `AKP` JWK.
`assertion_signing_alg_values_supported` lists them while
`keys.postQuantumSigning` is on.

**A person's own signing key may be post-quantum** (#2694). The portal's
signing-key card offers every key algorithm the realm admits for the
profile, ML-DSA and composite ML-DSA included, beside the certificate
authority's (the default); the console's leaf form at `/admin/pki` always
could. Each choice is shown by its name and what kind of key it is, in the
portal's language — *ML-DSA-65 — post-quantum, ML-DSA*, *MLDSA65-ECDSA-P384-SHA512
— composite: ML-DSA + ECDSA*, *ECDSA P-256 — classical* — and the first
names the algorithm the certificate authority's default stands for (#2713).
ML-KEM, which signs nothing, is not offered, and a `key_alg` the card does
not offer is refused (`STS-PORTAL-0643`). `GET /account-api/signing-key`
answers the same per profile as `keyAlgChoices` (`id`, `name`, `family`) and
`defaultKeyAlg`; `family` is a token (`classical`, `ml-dsa`, `slh-dsa`,
`composite-ecdsa`, `composite-eddsa`, `composite-rsa`) the portal words from
its own catalog. **A software statement this realm issues** is signed with
`oauth2.softwareStatementSigningAlg`, RS256 by default.

**Every algorithm, by name:** [JOSE](supported-algorithms.md#jose-jws) on [Supported algorithms](supported-algorithms.md). **What a running realm signs with and accepts:** `GET /crypto/metadata` (no sign-in), or **Cryptography → Algorithms, by surface** at `/admin/crypto-metadata`. **Every use case:** [Post-quantum cryptography support](post-quantum.md).

## Related

* [SAML assertions](saml-assertions.md) — the RFC 7522 profile of the same
  framework
* [PKI](pki.md) — where the key pairs and their certificates come from
* [OAuth 2.0 and OpenID Connect](oauth-oidc.md) — the token endpoint these are
  presented at
* [OAuth security profiles](oauth-security.md) — RFC 9700 and OAuth 2.1 modes,
  which verify every declared client authentication method
* [Accepted tokens](accepted-tokens.md)
* [Trust realms](trust-realms.md)
* [What is not checked](what-is-not-checked.md)
* [Configuration](configuration.md) and [error codes](error-codes.md)

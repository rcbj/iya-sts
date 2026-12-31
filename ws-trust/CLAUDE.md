# ws-trust/

WS-Trust 1.0 through 1.4, at `/sts` (with the signing certificate at
`/sts/cert`, and its metadata, #958, below). Nine files: `wstrust.ts`, the
endpoint; `ws_encryption.ts`, XML Encryption of a request and a response
(#1668), a library `wstrust.ts` requires — it registers nothing;
`ws_integrity.ts`, a request held to its signing map and a response signed
(#1917, *MESSAGE INTEGRITY, PER APPLICATION*, below), a library too;
`web_ws_protection.ts`, the console's presets and the XPath prefixes, read
by the console's bundle and by the two libraries;
`ws_decryption_key.ts`, an application's own decryption key pair (#1668,
*AN APPLICATION'S OWN DECRYPTION KEY PAIR*, below), a library too;
`wstrust_metadata.ts`, the WSDL at `GET /sts/metadata`;
`wstrust_capabilities.ts`, the token capability model and the extension
document and schema at `GET /sts/metadata/capabilities{,.xsd}`;
`wstrust_mex.ts`, WS-MetadataExchange at `POST /sts/mex`; and `ws_model.ts`,
the model as both this family and `../ws-federation/` read it — see *THE
MESSAGES ARE THE MODEL'S*, at the end. The three metadata files are kept out
of `wstrust.ts` because `tests/model_ws.js` refuses a URI written there.

**THE METADATA (#958).** Three documents from one set of flags
(`WsTrustMetadata.liveFlags()`, read as the endpoint reads them), so what is
advertised moves with what is accepted:

* **The WSDL has a port type per trust version** — its own namespace's
  messages, its own operations (May 2004 has no Cancel), each input and
  output's `wsam:Action` (the output's the one this file writes) — and a
  SOAP 1.1 and 1.2 port each, all at `/sts`. The credentials and the issued
  types are WS-SecurityPolicy alternatives that appear only while accepted.
  **It is always returned formatted** (rcbj, 2026-11-13): `document()`
  hands its text to `common/xml_format.ts`, one element a line, two spaces
  a level, so `GET /sts/metadata` and the WS-MEX section are readable as
  they arrive. Only whitespace between elements is added
  (`tests/wstrust_metadata.js` F).
  **It is validated against the published schemas** (`tests/wstrust_metadata.js`
  W, rcbj 2026-11-13): WSDL 1.1, its SOAP 1.1 and 1.2 bindings, WS-Policy
  2004/09, WS-SecurityPolicy 1.2 and the four trust XSDs (`tests/xml-schemas`,
  in the corpora image), with every element outside `wsdl:types` declared by
  one of them, every message an element its version's XSD declares, every
  action the version's own, and the authentication and issued types as exact
  sets. **The policy assertions are in SP 1.2's namespace (200702)**: SP 1.3's
  200802 declares only the five assertions 1.3 added, and they were written
  there until the check found it.
  **The message signature is an `sp:AsymmetricBinding`, and each message has
  a policy of its own (#1668, rcbj on #1908, 2026-11-18).** The binding's
  InitiatorToken is the signer's X.509 v3 certificate, its RecipientToken
  `/sts/cert`'s (never included: the file's header keeps the certificate out
  of the WSDL), `sp:Basic256Sha256` (the one suite whose signature half
  product verifies), `sp:Lax`, `sp:OnlySignEntireHeadersAndBody`, and
  `sp:Wss11` naming the key references `messageSignature()` resolves; the
  RecipientToken is the realm's XML Encryption certificate, which every port
  carries as its endpoint identity (`wsa:EndpointReference/wsid:Identity`,
  where WCF reads it; drawn per request, no-store, so a rotation shows)
  **only while `wstrust.advertiseEndpointIdentity` is on — off by default**
  (*THE ENDPOINT IDENTITY*, below).
  **The Iya-STS suite** (`SUITE_NS`, AES-256-GCM, RSA-OAEP-SHA256,
  RSA-SHA256), product's, is in a policy of its own on eight `IyaSuite`
  ports: CXF refuses a policy whose suite it has no loader for, and one
  unbuildable alternative took the whole RequesterAuthentication with it.
  **No
  `sp:IncludeTimestamp`**: WS-SP 1.3 section 6.2 applies it to the answer
  too and requires that Timestamp signed, and this STS signs no answer.
  `RequestProtection` on every input offers signing every header and the
  Body, and encryption only where the realm would accept it under the
  port's suite (`offers()`: `wstrust.acceptEncryptedElements` on, an RSA
  key, the suite's ciphers read); `ResponseProtection` on every output
  exists only where the service-wide cipher is the port's suite's and
  offers no signing. Each has an `IyaSuite` twin. Each choice is an ExactlyOne whose FIRST alternative is empty,
  not `wsp:Optional`: WCF and Metro take the first alternative they
  support and CXF the smallest, so all of them keep sending today's
  message. **An `sp:IssuedToken` carries an empty nested `wsp:Policy`**: WS-SP
  1.2 section 5.4.2 requires it, and without it Apache CXF 4.0.5 refused to
  load the WSDL at all. On #1908's review CXF 4.0.5 loaded both documents
  with no assertion its builders did not know and supported every
  alternative, and WSS4J 3.0.3's own sign-then-encrypt, encrypt-then-sign
  and encrypted-signature requests were answered (`tests/wstrust_metadata.js`
  P holds the policies; the CXF and WSS4J run is not in the tests image).
* **The capability document is an Iya-STS extension, not a standard**
  (`urn:iya-sts:metadata:token-capabilities:1`): WS-SecurityPolicy cannot
  say which credential is exchanged for which token type, and the ticket
  required every pair to be stated rather than inferred. Every
  input × output pair is written out as supported, conditional or
  unsupported. **A new credential or token type owes a row there**, or the
  document says less than the endpoint does; `tests/wstrust_metadata.js` C
  validates it against its own schema with xmllint.
* **WS-MEX is an address of its own** (`POST /sts/mex`, the 2004/09
  submission's Get and GetMetadata). A WS-Transfer Get sent to `POST /sts`
  is answered as it always was: giving `/sts` a second meaning would change
  a specification endpoint's behaviour for an existing client.

**ONE PARSER ANSWERS ALL FOUR VERSIONS**, and that is not a simplification. The
trust namespace alone has four versions in use, so `firstByLocal()` and
`textByLocal()` in `../common/helpers.js` match on LOCAL NAME WITH THE NAMESPACE
IGNORED. That is what lets one `RST` parser serve WS-Trust 1.0–1.4 instead of
four, and it is why those two functions are in `common/` rather than here — the
other two readers are `../ws-federation/wsfed.ts`'s `wreq` and the `wresult` the
mock relying party is POSTed.

It asks `../saml/saml2.ts` for the assertion it puts in an `RSTR`; it records the
`AppliesTo` as a relying party through `../common/applications.js`, and a
`AppliesTo` handed a SAML 2.0 assertion is BOTH a WS-Trust relying party AND that
assertion's service provider, so `seen()` is passed a LIST rather than called
twice — two calls would count two authentications for one act.

---

## `OnBehalfOf` and `ActAs` are TWO mechanisms now, not one with two spellings

`delegatedSubject()` used to collapse them with a `||`, and for everything that
reads it that was right — the token issued is identical either way. It is wrong
for `/admin/delegation`, where the difference is the whole point, and since #108
for the delegation policy, which needs the stronger permission for the first:

* **`wst:OnBehalfOf`** (1.3 §9.2) asks for a token ABOUT somebody. The relying
  party is handed an ordinary sign-in and cannot tell a middle tier was involved.
  IMPERSONATION.
* **`wst14:ActAs`** (1.4 §9.3) is composite by definition: the token is about
  the named subject AND says the requester is acting. DELEGATION.

So that function returns which element it found, `authenticate()` carries it out
on a `delegation` member (with the REQUESTER, who is the intermediary of the
chain and is the one party `subject` deliberately does not name), and
`handleRst()` records the act — there rather than in `authenticate()`, because
that is the first line at which the token exists and the only place that knows
the `AppliesTo`, which is the TARGET of the chain. A request carrying BOTH
elements is attributed to `OnBehalfOf`, the order the `||` always had, and the
row says so rather than choosing silently.

## The act names APPLICATIONS, not URLs, and it names what it was delegated WITH

Two things were added to that record on 2026-08-27 and both exist to make a
CHAIN of these hops readable — a person signs in to a web application over SAML
2.0, the application exchanges the assertion for one addressed to an ESB, and
the ESB exchanges that for one addressed to a back end. Neither changes what is
issued; both change what the console can draw.

* **The `AppliesTo` is resolved through the registry.** `applications`
  `.forAppliesTo()` reads `wstrustAppliesTo` and then `samlEntityId`, and the
  act is filed against whichever application registered the address, with the
  address itself kept in the sentence beside it. Without it the target of hop
  one is a box called `https://esb.example.com` and the intermediary of hop two
  is a box called `esb`, so a chain draws as two unconnected halves. This is
  `oauth2.js`'s `forAudience()` lookup arriving through a second protocol, and
  it has the same three properties: it is a lookup and not a permission, it is
  not case-folded, and it does not fall back to the identifier.
* **The token inside `<wst:OnBehalfOf>` is recorded as CONSUMED**, by its
  `ID` / `AssertionID` (or the `KeyIdentifier` that references it).
  `/admin/tokens/credential` joins what one act produced to what the next
  consumed, on the identifier and on nothing else — so until this was read,
  every WS-Trust lineage stopped one generation in, at the requester's
  WS-Security credential, which this service never issued and cannot name. That
  wall is still recorded beside the followable one, because "it began somewhere
  this register cannot name" and "this is where it began" are different answers.
  **Its note says what was CHECKED, by mode (#479).** In product the token
  was verified, and the note says so: an assertion against this realm's
  certificate and inside its Conditions, a JWT against this realm's key,
  with its issuer and `exp` checked. In development it was not, and the
  note says that. Until #479 the development sentence was written in every
  mode.

The requester also carries an `application` where this registry already holds an
entry under the name it authenticated as. It stays a LOOKUP: an unknown name
leaves the slot empty and the party is drawn from `presented`, as before.

**Both are authorized by the delegation policy since #108 (2026-09-23)**, and
the row names what allowed it in the same field where a Kerberos row names an
attribute on an account — see the next section. **The composite fact IS in
an `ActAs` token since #186.** A SAML 2.0 assertion names every party that
acted, one `<del:Delegate>` each, least to most recent, in its SAML V2.0
Condition for Delegation Restriction. A JWT names them in RFC 8693's nested
`act` claim (#476). **A SAML 1.1 assertion names them in an attribute
(#522, rcbj 2026-10-08)**, because SAML 1.1 has no Delegation Restriction
(the SAML V2.0 condition derives from SAML 2.0's `ConditionAbstractType`
and does not validate in SAML 1.1): `AttributeName="delegates"`,
`AttributeNamespace="urn:iya:sts:delegation"`, one `AttributeValue` per
party in the same order, signed with the assertion. A condition of this
service's own was the alternative and was not chosen: a SAML 1.1 relying
party treats an assertion with a condition it does not understand as
Indeterminate, where an attribute it does not know is ignored.
`delegatedDelegates()` reads the attribute back, so a chain of SAML 1.1
tokens keeps it (`buildSaml11Token()`). Until #522 a SAML 1.1 token named
nobody and the register was the only record. An `OnBehalfOf` token adds nobody, and keeps whatever chain
the presented token carried. The act's note says which of these the issued
token does, in that token's vocabulary (`actNote()`, #478). Until #478 the
note and this paragraph still said no `ActAs` token carried the fact, "a gap
in the mock".

## WHO MAY ACT FOR WHOM, AND AS WHAT (#108, 2026-09-23; #186, 2026-10-03)

WS-Trust puts no authorization on either element — 1.3 section 9.2 and 1.4
section 9.3 describe what the requester ASKS for and leave the decision to the
STS. `handleRst()` asks `../common/delegation_policy.ts` (rule 3az,
`../common/CLAUDE.md`) after the role gate and the JWT-subject check and before
the token is built, with **the same rules as RFC 8693's token exchange**
(rcbj, #186): the ACTOR is the REQUESTER; the SUBJECT is the delegated token's;
S is the delegated assertion's Audience (`delegatedAudiences()`); R is the
`AppliesTo`. **The element is the requested semantics**: `OnBehalfOf` is
impersonation, `ActAs` delegation — and the policy decides whether the actor
and subject allow them (`appDelegationSemantics`, `stsDelegationSemantics`).

**A PERSON MAY ACT ONLY WITH THE ROLE `delegation.actorRole` NAMES**, and only
toward an R that accepts them by name; a requester the realm does not know at
all is refused the same way (`STS-WSTRUST-0019`). The credential an
application presents (a UsernameToken, verified against a `userPassword`) may
be kept on a service account entry of the same name, and the APPLICATION entry
is what the policy reads (`partyFacts()` asks the registry first).

**BOTH ELEMENTS IN ONE REQUEST ARE REFUSED IN EVERY MODE** —
`wst:InvalidRequest`, `STS-WSTRUST-0025`: they ask for opposite semantics.
**No `AppliesTo` is refused unless the act is a self one** (the policy's
`no-target`) — in development, where that refusal is not enforced. **In
product an RST with no `AppliesTo`, or one nobody registered, is refused
before the policy is asked** (#496, *An application nobody registered*,
below), so `no-target` and `unregistered-target` (`STS-WSTRUST-0024`) are not
reached from WS-Trust there; they still decide RFC 8693's exchange.

**A REFUSAL IS WS-TRUST 1.4 SECTION 11's `wst:RequestFailed`** ("The specified
request failed") — see *Every refusal names its section 11 fault code*, below,
for how `soapFault()` places it. The codes by refusal kind:
`intermediary` `STS-WSTRUST-0019`, a realm policy's `policy` `0020`,
`semantics` `0022`, `authority` `0023`, the target kinds (`target`,
`targets`, `unregistered-target`, `no-target`) `0024`, `may-act` `0033`, the
rest (a protected subject) `0018`.

**`may_act` ON A DELEGATED JWT (#747, 2026-10-20).** #477 accepted a JWT inside
either element and handed the policy none of its `may_act`, so a token whose
subject had named another delegate was not refused here while the token
exchange refused it in every mode. `verifiedMayAct()` now reads the claim on
the exchange's terms — only off a JWT that verifies with this realm's key, so
development verifies it for this claim though it believes the JWT's subject
unverified — and `mayActActor()` names the requester as the exchange names its
actor (a client by its subject in the mode, client_id and `urn:sts:client:`
form as aliases; `iss` that of the requester's own JWT credential, '' for any
other). The two facts go to `decide()` and the policy's `may-act` rule does
the rest; nothing about the rule is WS-Trust's own.

**THE ROW SPEAKS WS-TRUST (#481).** `authorizedBy` on a WS-Trust act reads,
for example, `the issuance policy allowed delegation by "esb" for "alice" to
"back", the application the AppliesTo names (the token inside <wst14:ActAs>
was issued for "esb").` It names the AppliesTo and the token inside the
element. RFC 8693's "subject token" was written on every row until #481,
and the OAuth 2.0 and Kerberos rows keep the sentence they had.

**ENFORCED IN PRODUCT** (`mode.authorizesDelegation()`); development issues and
the act says "WOULD HAVE BEEN REFUSED in product: …". A refused act is recorded
with `outcome: refused` before the fault is answered, so it is on
`/admin/delegation` — the only list a refusal is in. A requester delegating
about ITSELF acts for nobody and needs nothing.

**A REFUSED DELEGATION LEAVES NO `/admin/users` ROW (#183, 2026-10-05).**
`authenticate()` used to record the delegated subject's `recordAuthentication()`
row before the policy was asked, so a refused `OnBehalfOf` / `ActAs` still
listed its subject as seen. `authenticate()` now records only the REQUESTER (who
did authenticate, whatever is decided after), and `handleRst()` records the
delegated subject in `recordDelegatedSubject()` once the decision has allowed
the act or not enforced its refusal. The policy was not moved into
`authenticate()`, which the "authenticate ABOVE the branch" rule below keeps
away from the `AppliesTo`. **The delegation decision moved instead: it is
asked AHEAD of the role gate and the JWT-subject check** (both elements,
`STS-WSTRUST-0025`, with it), because in development the record is what grows
the subject's directory entry (`ldap.autocreateUsers`), and those two checks
read that entry. Product creates nobody there. The cost: in development, a
subject this request is the first to name is decided before their entry
exists — an unknown party, where it used to be a freshly invented entry with
no delegation attributes. Development enforces only a `may_act` mismatch,
which is read off the verified delegated JWT and not off the subject's entry;
and the decision is about who the directory says they are, not about an
entry the request invented. Validate and Cancel return before the decision, so
a delegated subject named in either is not recorded at all.

---

## Every refusal names its section 11 fault code (#183, 2026-10-05)

WS-Trust 1.4 section 11 defines the fault codes an STS returns, "in terms of
SOAP 1.1. For SOAP 1.2, the Fault/Code/Value is env:Sender ... and the
Fault/Code/Subcode/Value is the faultcode below." `soapFault()` takes the code
as its third argument and the request's own trust namespace as its fourth: on
SOAP 1.1 it REPLACES `soap:Client` as the `faultcode`, and on SOAP 1.2 it is the
`Subcode` under `soap:Sender`. Until #183 only the delegation refusals (#108)
and the 2004/04 Cancel (#188) named one; every other refusal was the generic
fault. Each refusal names its code at the place it refuses:

| Code | Refusals | Why that one |
|---|---|---|
| `InvalidScope` | `0030` (#496: product, an `AppliesTo` that resolves to no registered application) | 1.3 section 4.1 calls `wsp:AppliesTo` "the scope for which this security token is desired", so an AppliesTo this STS serves nobody under is section 11's "The request scope is invalid" — the exact sentence, where InvalidRequest would have been true and said less |
| `InvalidRequest` | `0031` (#496: product, an RST that issues and carries no `AppliesTo`, or an empty one), `0001` (not well-formed, qualified with 1.3's namespace: there is no document to read the request's own off), `0008` and a delegated token's `0004` / `0005` / `0007` (the token inside `OnBehalfOf` / `ActAs`), a delegated JWT's `0026` / `0028` (#477) and `0089` / `0090`, `0076` (#1668: response encryption is on and the request names no recipient certificate element), `0078` (a `wst:EncryptionAlgorithm` or `wst:EncryptWith` while response encryption is off, or naming a cipher other than the one configured), `0021`, `0025`, a delegated Kerberos token's `0054`, `0055`, `0058`–`0060` and `0063` (#658: no TLS for a Kerberos proof key), `0067` (a Renew or Cancel of a Kerberos token) | the REQUEST carries, or lacks, something that makes it unanswerable. A delegated token that does not verify is not FailedAuthentication: the requester did authenticate |
| `FailedAuthentication` | `0002`, `0003`, the requester's own `0004` / `0005` / `0007` and its own JWT's `0026` / `0028` (#519) and `0089` / `0090`, `0009`, `0010`, the connection's certificate's `0034`–`0039` (#1046, #1061), a signed request's `0040`–`0047`, `0049`, `0050`, `0052`, `0053` (#521), the requester's Kerberos token's `0054`–`0057` and a Kerberos-keyed signature's `0069` (#658) | the requester did not authenticate. One fault for a wrong password and an unknown user, the enumeration rule `requesterCredential()` states |
| `AuthenticationBadElements` | `0040` when the reading's code is `STS-KEYS-0163` (#521): a signature that does not cover the Body or the Timestamp | section 11's "Insufficient Digest Elements", exactly |
| `ExpiredData` | `0006`, in either seat, a JWT's `0027` in either seat (#477, #519), and a signed request's Timestamp, `0048` (#521) | "The request data is out-of-date" is the more exact answer for an expired assertion than FailedAuthentication or InvalidRequest. `checkedAssertion()` returns it; the seat supplies the code for its other refusals |
| `BadRequest` | `0062` (#658: `wstrust.issueKerberos` off) and `0064` (an AppliesTo that is no Kerberos service) | section 11's "The request was invalid or malformed" is InvalidRequest's; BadRequest's own sentence in 1.4 is "The specified RequestSecurityToken is not understood" — a token type this STS does not issue here, which is what both are |
| `FailedCheck` | `0075` (#1668: request encryption is on and the request does not match its map — the map is empty, an expression matches an element that arrived in the clear or matches nothing restored, or a ciphertext will not open). Processing stops; nothing is issued | section 11's "The specified request failed a check by the STS". The signature was already read on the message as it arrived; the check that fails is the map |
| `RequestFailed` | `0051` (#521: the used-assertion history not asked or not answering — this service's failure to prove the request new, not the requester's), `0011` and `STS-CORE-0121` (the role gate), `0077` (#1668: response encryption is on and could not be completed — an empty map, an expression that matches nothing, a certificate element or the application's encryption certificate that is not readable, a recipient the encryption check refuses, a cipher that failed), `0079` (an XPath expression outside the subset this service evaluates), `0017` (a JWT about nobody), `0018`–`0024` (the delegation policy), `STS-CELL-0124` / `0125` (a delegated subject's home cell), `0061` (#658: a forwarded Kerberos ticket from a requester not trusted for delegation), `0065` (`wst:Delegatable` to a target not trusted for it), `0066` (the KDC could not mint the ticket) | the request was understood and authenticated, and could not be done. A response fault is sent in the clear; the clear token is not |

**Not used, and why**: `InvalidSecurityToken` is "Security token has been
revoked" in 1.4's table, and nothing here checks revocation of a presented
token; `InvalidTimeRange` would refuse a `wst:Lifetime`, which is CLAMPED instead
(section 4.1 makes it a request the STS decides); `BadRequest`,
`RenewNeeded` and `UnableToRenew` have no refusal here that they describe
better than the codes above — an unknown RequestType is issued, and a Renew
re-issues whatever token it is handed. (`BadRequest` was on this list until
#658.) (`InvalidScope` was on this list until
#496, when an `AppliesTo` nobody registered stopped being issued for in
product.)

**`0015` IS NOT A REFUSAL**, and it is not a section 11 code: every one of
those is a Sender fault. An exception in the endpoint is `receiverFault()`'s
`soap:Receiver` (SOAP 1.2 Part 1 section 5.4.6) or `soap:Server` (SOAP 1.1
section 4.4.1), in the version the request was sent in — it was always a SOAP
1.2 envelope until #183. `0014` and `0068` (#658: a Kerberos token the
acceptor did not accept) are a `wst:Status` in a 200, not a fault.

`tests/wstrust_fault_codes.js` asks every refusal above on both SOAP versions,
the namespace and the receiver fault included.

## Two rules about where a credential is read, and both were learnt the hard way

**"The observer is installed" is not the same claim as "this protocol calls the
funnel", and WS-Trust is what that cost.** Three of its paths accepted a
credential without ever reaching `recordAuthentication()`, so each produced
somebody who had authenticated here and appeared on no page and in no
directory: `Validate` and `Cancel` answered above the `authenticate()` call, a
request carrying both a UsernameToken and an `OnBehalfOf` returned at the
delegation branch before the UsernameToken had been looked at, and a `Renew`
with no security header read the assertion out of its own `RenewTarget` and
recorded that as the credential. Two rules come out of it and both generalise
to the next family: authenticate ABOVE the branch on the operation rather than
inside the branches that happen to need a subject, and look for a credential in
`wsse:Security` — anywhere else, only OUTSIDE the elements that hold somebody
else's token, since a document with four identities in it answers "which comes
first" and not "who is asking".

## PRODUCT MODE, AND FOUR DEFECTS FIXED IN EVERY MODE (2026-09-12)

**Product mode (`mode.verifiesCredentials()`) refuses, with a SOAP Fault naming
what to present:**

* a request with **no credential** — which also closes the Renew that issued a
  token for whoever its RenewTarget named, and Validate and Cancel, because every
  operation authenticates above the branch;
* a **SAML assertion as the credential** unless it verifies against THIS REALM'S
  OWN signing certificate and is inside its Conditions (`oauth2.clockSkewS`
  tolerance). That is the smallest real answer to "which issuer is trusted": the
  key this STS already publishes at `/sts/cert`, covering what an assertion is
  presented here for — renewing or exchanging a token this STS issued. A register
  of foreign issuers is the next step and does not exist; `checkedAssertion()`
  serialises the ONE element before verifying, because a SOAP document carries the
  requester's assertion and the delegated one;
* an **`OnBehalfOf` / `ActAs` with no requester credential**, and one whose inner
  token is not such an assertion — a name alone is not evidence of anybody;
* no subject is invented: `saml-subject` and `delegated-subject` are development's.
* **a presented password is verified against `userPassword`** — WS-Trust had
  been checking only the reserved string `invalid` in both modes until
  2026-09-12.

**Fixed in both modes:**

* **The requested lifetime is clamped** to `wstrust.maxTokenLifetimeMin` (1440).
  A `wst:Lifetime` replaced the default with no bound, so a caller could mint a
  year-long bearer token by asking; WS-Trust 1.4 §4.1 makes it a request the STS
  decides. The default is `wstrust.tokenLifetimeMin` (60).
* **The issued assertion's AuthnContext names the credential** —
  PasswordProtectedTransport for a UsernameToken (as before), PreviousSession for
  an assertion, `unspecified` for a delegation or nothing. It was
  PasswordProtectedTransport for everything, an anonymous request included.
* **A delegation starts no session.** `signIn` was built from `auth.subject`,
  which on OnBehalfOf/ActAs is the DELEGATED subject — so the response to whoever
  asked carried a session cookie in the name of somebody who was not there. A
  session from an assertion credential has an empty amr rather than `pwd`.
* **The JWT carries a `jti` and a `kid`**, signed through `helpers.signJwtAs()`
  with `wstrust.jwtAlgorithm` (RS256 by default; RS*/PS*/ES*/EdDSA). It is still
  not in the token register — that funnel is RS256 by construction — but
  `/admin/delegation` can now name what a JWT exchange produced.
* **XML Encryption the application requires is a fault in both modes when it
  cannot be completed** (#1668). `wstrust.encryptionAlgorithm` and
  `wstrust.keyTransportAlgorithm` are the ciphers, overridable on the
  application. The SAML settings are not read. A map mismatch stops
  processing and returns the fault; the clear response is not sent. See
  *XML ENCRYPTION*, below.
* ~~`wstrust.issuer` and `saml.issuer` disagreeing is SAID~~ — **both retired
  by #523**: there is one name, so nothing can disagree (below).

`tests/saml_family_hardcoded.js` section E pins all of it in process.

## EACH VERSION ANSWERS IN ITS OWN SCHEMA'S ELEMENTS (#188, 2026-09-24)

The answer echoes the request's trust namespace, and until #188 it answered
every version in 1.3's vocabulary. Validating each answer against its own
version's published schema (`tests/protocol/sts_xml_schema_validation.js`)
found three elements the **2004/04** member submission does not have:

* **Issue is answered with the RSTR itself.** That version's
  `RequestSecurityTokenResponseCollection` holds `minOccurs='2'` responses —
  it is for several tokens at once — so a collection of one was invalid.
  The action is `.../RSTR/Issue`. 1.3 and 1.4 keep the collection (it is
  REQUIRED for an Issue's final response). **2005/02 answers with the RSTR
  too since 2026-11-13**, and every pre-OASIS answer carries the operation's
  own action (`RSTR/Issue`, `RSTR/Renew`, `RSTR/Validate`, `RSTR/Cancel`),
  which is what both versions define and what their clients (WCF's
  WSTrustFeb2005) dispatch on; until then they carried 1.3's
  `RSTRC/IssueFinal` and `RSTR/<Op>Final`. `WsTrust.answerAction()` is the
  one rule, and the WSDL asks it. Holding the WSDL to the published
  specifications (`tests/wstrust_metadata.js` W) found it.
* **The reference is `wst:RequestedTokenReference`**, the element 2005/02
  renamed `RequestedAttachedReference`.
* **Cancel is refused** with that namespace's `wst:InvalidRequest` fault
  (`STS-WSTRUST-0021`): 2004/04 has no `CancelTarget` and no
  `RequestedTokenCancelled`, and answering in elements the version does not
  define is worse than saying it does not define the operation.

What is left in 2004/04 and is NOT a schema error, stated rather than
changed: the `wsp:AppliesTo` and `wsa:EndpointReference` in the answer are
the 2004/09 policy and 2005/08 addressing namespaces for every version (the
2004/04 schema imports 2002/12 and 2004/03), which its lax wildcard admits.

**The published 1.3 schema's own namespace is wrong**, and that is recorded
on #188 rather than worked around here: `ws-trust-1.3.xsd` declares
`http://docs.oasis-open.org/ws-sx/ws-trust/200512/` with a trailing slash,
which is not the specification's namespace and not what this endpoint (or
any other) speaks. The job validates against a copy with that one string
changed (`tests/tools/fetch-xml-schemas.sh`).

## What is tested, and what is not

`tests/wstrust_fault_codes.js` (#183) holds every refusal's section 11 code on
both SOAP versions, the receiver fault, and the `/admin/users` row of a
refused and an allowed delegation, in process in both modes.

The parent project has `tests/wstrust.js` and
`tests/wstrust_schema_validate.js`, which drive the DEBUGGER's client side
against this endpoint. Nothing tested this module on its own until
`tests/saml_family_hardcoded.js` (2026-09-12), which holds the product-mode
refusals above. Still untested, and where the value is: `Validate` and
`Cancel` answering above the `authenticate()` call, a document carrying both a
UsernameToken and an `OnBehalfOf`, a `Renew` with no security header. Every one
of those is drivable over HTTP, so by the root `CLAUDE.md`'s rule they belong
in the PARENT project's suite.

## A JWT'S `sub` IS A SUBJECT, AND THERE IS NONE WITHOUT AN ENTRY (2026-09-14)

A JWT is issued with `sub: urn:uuid:<entryUUID>`. For a person the directory does not
hold — `ldap.autocreateUsers` off and nobody provisioned — it is refused with a SOAP
Fault (`STS-WSTRUST-0017`) rather than issued with the bare name, which is the rule the
OAuth 2.0 grants follow (`STS-OAUTH-0510`): a bare name is a `sub` a relying party links
on and a person created later under the name would inherit. An `anonymous` request names
nobody by design and is unaffected, and so is a SAML assertion, whose `NameID` is the
username. A process with no directory still uses the name. `tests/stable_subject.js` D5b.

## THE JWT FOLLOWS RFC 9068 AND RFC 8693 IN ITS STRUCTURE AND CLAIMS (#476, 2026-10-06)

rcbj: "follow RFC-9068 and OAuth2 Token Exchange spec for claims in the
JWT", and "The only time oauth2 token exchange and rfc9068 should be
followed is for response token JWT structure and contents." So
`buildJwt()` changed, and nothing else did. The RST, the AppliesTo, the
requester's authentication, the RSTR and its `wst:TokenType`, and every
SAML assertion are WS-Trust's and SAML's, as before.

* **`typ: at+jwt`** (RFC 9068 section 2.1). The token is the bearer
  credential the AppliesTo's service accepts, which is what an access
  token is, and the header is what keeps it from being read as an ID Token
  (`oauth2.ts`'s `ownTokenKind()` now calls it an `access_token`).
* **`client_id`** (RFC 9068 section 2.2, RFC 8693 section 4.3) is the
  APPLICATION the requester authenticated as: the client_id it registers,
  else its identifier, the rule `may_act` uses. It is the requester of an
  OnBehalfOf or ActAs, or of a token about itself.
* **`act`** (RFC 8693 section 4.1) has the current actor outermost, as since
  #186. Each entry takes the shape this service's OAuth tokens give it.
  RFC 8693 permits each of these and requires none:
  * `iss` in every entry, this token's own (#471). Each prior delegate came
    from a token this STS issued, so this issuer vouches for all of them.
  * An application named by its client subject in the mode: `urn:sts:client:`
    in RFC 9700 mode (`oauth2_bcp.enabled()`, asked lazily, as
    `common/consent.ts` does), and the bare client_id otherwise (#471).
  * A person who acted is named by their `urn:uuid:` subject.
  * #443's original client needs no rule. In WS-Trust the first application
    of a chain is in `act` because it made the first ActAs itself.

**When the issued subject is an agent, `act` is the stored chain
(#3028).** `jwtDraft()` nests the RST's delegates, then asks
`oauth-oidc/agent_act_chain.ts`'s `issuedAct`. The walk runs only
when that subject is an agent: a DN whose immediate parent RDN is
exactly `ou=agents`, or a `urn:uuid:` the register holds. A person's
name, a client id and a username keep the delegates object, the same
object. A null walk leaves that object in place. The presented act
is not copied onto an agent token. A SAML 2.0 Delegation Restriction
and a SAML 1.1 `delegates` attribute name that stored chain for an
agent subject, least to most recent, and keep the RST's delegates
for a person (`tests/agent_wstrust_saml.js`).
`tests/agent_wstrust_act.js` holds the JWT.

**Whether an agent is issued a token is the agent policies' to answer**
(`xacml/CLAUDE.md`, *THE TWO AGENT POLICIES*), and `projectDelegation()` asks
them once, for the token as it would be issued. An agent that asks for itself
is asked about too (`agentItself()`), and its JWT carries `sts_agent`.
`tests/wstrust_jwt_claims.js` still holds a person's token.

**The exceptions, each with its reason:**

* **No `client_id` for a person's own token.** A person who asks with their
  own UsernameToken (or assertion) for a token about themselves has no
  client. A name in the claim that is not a client's would be worse than
  none.
* **No `scope` unless the application configures it** (#485). An RST asks
  for none and none is invented. The AppliesTo's application may name scopes
  on `wstrustJwtScope`, and those are carried after the judgement an OAuth
  access token's get (`configuredScope()`, `scopePolicy.narrow()`):
  * the application is the client, so its `oauthAllowedScope` declares what
    it may be issued, in product; the protected scopes are held to it in
    every mode;
  * the issuance policy asks its per-scope question;
  * what is left off gets the token endpoint's audit row, STS-OAUTH-0579.

  **A write naming an undeclared scope is ACCEPTED and dropped at
  issuance**, which is the token endpoint's own backstop. The declaration may
  change after the write, development grants undeclared scopes, and the
  field's description says to declare it on `oauthAllowedScope`. A SAML token
  has no scope.

  **AND IT IS SAID WHERE IT IS SET (#488).** Each value the policy would drop
  earns a warning from `scopePolicy.configuredScopeWarnings()`. It names the
  value and why, and says to declare it on `oauthAllowedScope` or remove it.
  In development it says what product would do. The warning appears:
  * beside the field on Configuration → WS-Trust;
  * after the Save reply's message;
  * as `warnings` on the `/admin-api/applications` `set` / `add` / `remove` /
    `update-fields` replies;
  * on the application's GET view.

  All four carry the one list (rule 7). The write still stands.
* **No `auth_time` or `acr`.** RFC 9068 section 2.2.1 makes them
  optional, and a delegated JWT could only copy them from an
  authentication it never saw. **`amr` is carried since #1046 on a token
  about the requester** (see that section); a delegated one still has none.
* ~~`iss` is `wstrust.issuer`~~ **Reversed by #480 (rcbj: "Realm's OAuth
  issuer").** `iss` is the realm's OAuth 2.0 issuer, the one
  `/.well-known/oauth-authorization-server` publishes at the request's base
  (`oauthIssuer()`, through `oauth2.issuerOf()`), in every mode. RFC 9068
  section 4 has a resource server compare `iss` with that metadata, and the
  signing key is already that server's, at `/oauth2/jwks`. Every `act`
  entry's `iss` is the same value (#471). GET /sts names it on a line of its
  own, `JWT issuer:`, beside the STS's name.
* **`exp` is the lifetime the RSTR's `wst:Lifetime` states.** WS-Trust 1.4
  section 4.1 makes that the STS's decision, so the two cannot disagree.
* **The SAML Delegation Restriction is unchanged.** Its `del:Delegate`s name
  applications by their bare identifiers in every mode. The `urn:sts:client:`
  form and `iss` are the JWT's alone.

`tests/wstrust_jwt_claims.js` holds each of these in both modes, in
process. `tests/delegation_policy.js` L13 holds the product form of `act`.

## A JWT THIS STS ISSUED IS READ INSIDE OnBehalfOf / ActAs (#477, 2026-10-06)

**This is a change to how a WS-Trust request is processed, and it is kept
apart from #476 for that reason. It needs rcbj's decision.**

WS-Trust names no kind of token for either element: 1.3 section 9.2 and
1.4 section 9.3 each hold "a security token or wsse:SecurityTokenReference".
Until #477 only a SAML assertion was read there, so a chain whose response
tokens were JWTs stopped at its first hop:

* product refused the JWT as `0008` ("no SAML assertion");
* development delegated for `delegated-subject`.

`delegatedJwt()` reads the `wsse:BinarySecurityToken` this STS's own RSTR
carries a JWT in (ValueType `urn:ietf:params:oauth:token-type:jwt`), on
`checkedAssertion()`'s footing, because the smallest real answer to "which
issuer is trusted" is this STS. **In product** the JWT is refused with a
fault unless all four of these hold:

* it verifies with this realm's own key (`helpers.verifyOwnJws()`), else
  `0026`;
* it is within its `exp` and `nbf`, else `0027`, `wst:ExpiredData`;
* its `iss` is the realm's OAuth issuer, the one this STS's own JWTs carry
  since #480, else `0026`. **Consequence of #480:** an OAuth access token
  from this realm carries the same issuer under the same key, so it is
  accepted here too. The realm is one issuer;
* its `sub` is the `urn:uuid:` of a person this directory holds, else
  `0028`.

**Development** reads it unverified and believes it, as it believes a
NameID.

**A JWT THAT VERIFIES IS TAKEN ONLY WHILE IT STILL STANDS, IN EITHER SEAT
AND IN EVERY MODE.** `readOwnJwt()` asks `common/token_standing.ts` what
every other door that takes this realm's access token asks: not revoked,
its person not disabled and their registration one that signs in, the
sign-on session it was issued on still live. Product asks it of the
verified claims; development of a JWT that verifies under this realm's key
(`verifiedClaims()`), as the token exchange asks only of a subject_token it
verified, and still believes one that does not. A refusal is `0089`, and
`0090` where the records cannot be read (nothing is assumed), with the
seat's fault: FailedAuthentication for the credential, InvalidRequest
inside `OnBehalfOf` / `ActAs`. `tests/wstrust_jwt_standing.js`.

**A ValidateTarget holding a JWT answers `wst:Status` invalid** unless the
JWT verifies under this realm's key within its `exp` (`0091`, in every
mode) and still stands (`0089`); where its standing cannot be read the
Validate is refused, `wst:RequestFailed` (`0090`), since neither status
would be true (`validatedJwtProblem()`). An agent's token is asked
`agentTokenProblem()` first, as before.

**AND VALIDATE ANSWERS VALID ONLY FOR A TOKEN IT VERIFIED, IN EVERY MODE.**
Until then it answered valid for anything in the target, a SAML assertion
whatever it was and text included. A SAML assertion (2.0 or 1.1) is valid
only where `checkedAssertion()` passes (the signature under any generation
of this realm's XML key, the Conditions within `oauth2.clockSkewS`, a
subject; `0093`), its Issuer is the realm's one name at the request's base
(`0094`), and it stands (`0089`): its person not disabled and their
registration one that signs in (`TokenStanding` with no jti), not revoked by
an administrator (`admin_stats.isAssertionRevoked()`, below), a SessionIndex
that names a sign-on session still live, and a subject with an entry, a
person or an application (`validatedAssertionProblem()`). An encrypted
assertion is opened by the request's own decryption
(`WsEncryption.openRequest()`) where the ciphertext is to a key this realm
holds and the application admits it; otherwise the request is refused before
Validate (`0075`, `0080`). Anything else in the target, text or a
`BinarySecurityToken` of another value type, is invalid (`0092`); an empty
one is `0014`. A Kerberos token is the acceptor's, as before. **A target
holding more than one token is invalid (`0092`)**, asked before anything in
it is read: more than one element, or more than one assertion or
`BinarySecurityToken` anywhere inside, an assertion in another's Advice
included — the shape of a signature-wrapping attack. **A JWT there is valid
only as a token of this realm's issuer** (`0091`): its `iss` is the realm's
(readOwnJwt()'s product check), and it is a token by `isOwnToken()`, which
product's `readOwnJwt()` asks of a credential, OnBehalfOf and ActAs too: its
header `typ` is `at+jwt`, or `JWT` or none with a claim `typ` of `Bearer`, or
it is an ID Token (`JWT`, none or `dpop+id_token`, with `azp` and `jti` and no
claim `typ`); it names a subject, and it carries no `events`, `vc` or `vct`
— so a Logout Token, a Command Token, a signed introspection or UserInfo
response, a software statement, a JARM response, a request object, a verifiable
credential and a transaction or refresh token, each of which this realm's
key signs, are invalid. A GNAP access token is invalid too (its `iss` is its
grant endpoint, `typ` `gnap-at+jwt`; WS-Trust never took one), and a token
encrypted to a resource server does not verify here.

**AN ASSERTION OF THIS REALM IS ASKED THE SAME STANDING IN EVERY SEAT**
(`assertionStandingProblem()`): as the requester's credential
(`messageCredential()`, `wst:FailedAuthentication`), inside OnBehalfOf and
ActAs (`delegatedSubject()`, `wst:InvalidRequest`), and in a ValidateTarget.
Its Issuer is the realm's one name, at the request's base, at the realm's
own, or at the configured base where one is pinned (a custom listener's
advertised management base or `global.publicBaseUrl`; `pinnedIssuer()`) —
what WS-Trust, SAML SSO and WS-Federation all write (`0094`). Without a
pinned base an assertion issued under one host name and presented under
another is refused; it is not revoked; its SessionIndex, where that names a
sign-on session rather than the assertion's own ID, is still live; and its
person is not disabled (`0089`; `0090` where that cannot be read). Product
asks it of every assertion, which must verify; development believes an
unverified assertion's NameID whole, as it believes an unverified JWT, and
asks it of one that verifies. Only Validate asks for the subject's entry.

**A REVOKED ASSERTION IS FOUND BY ITS ID IN ONE READ**: an administrator's
revocation of a SAML 2.0 or 1.1 artifact (`admin_stats.revokeArtifact()`,
and `revokeArtifactsWhere()` through it; `restoreArtifact()` clears it) is
also written to `admin_stats.revokedAssertionIds`, a persisted per-realm
store keyed `<kind> <ID>` and expiring at the assertion's own expiry plus
`oauth2.clockSkewS`, so
every process and node reads one answer and the store's expiry purge (and
`oauth2.expired-token-purge` for each process's copy) removes it once no
door would accept the assertion anyway. Revocations made before that store
existed are not in it until they are revoked again: `revokeArtifact()`
indexes an artifact it finds already revoked, so revoking an older revoked
assertion again has it enforced. Otherwise it lapses at its own expiry.

**IN A DEPLOYMENT OF SEVERAL CELLS, VALIDATE REFUSES WHAT IT CANNOT ASK**
(`standingElsewhere()`): a Validate is served where it arrived or at its
requester's home, and the person a target's token is about is resident in
one cell, with the token register and the sign-on sessions each cell's own.
Where the target's subject is neither held in this cell nor an application,
the Validate is refused `wst:RequestFailed` (`0090`) rather than answered
valid on facts nobody read. The token register is not asked: WS-Trust's own
JWTs are signed without a record there and a record may be evicted, so a
missing one would refuse a good token in its own cell. It is not routed to
the subject's home: a request is placed by its requester's credential
(`homeNameOf()`), and a second placement by the target would need its own
relay. The credential seat is served at the requester's home already; a
delegated subject homed elsewhere is read through `delegatedHere()`'s
projection, as before.

What the rest of the request needs is read off the JWT as an assertion's
is:

| Read | From |
|---|---|
| the subject | `sub` |
| S | `aud` |
| the prior delegates | `act`, innermost first, so least to most recent. Each `sub` is read back to an application's identifier (from `urn:sts:client:<client_id>` or the bare client_id) or to a person's username |
| what the act consumed | `jti` |

The decision, the SAML assertion and the JWT that is issued do not change.
An assertion inside still wins where an element carries both.
`tests/wstrust_jwt_claims.js` K holds each of these in both modes.

## THE AppliesTo's CLAIM SETTINGS GOVERN BOTH TOKEN TYPES (#483, #484, 2026-10-06)

An application's claim settings are:
* its groups-claim settings (`appGroupsClaim`, `appGroupsClaimName`,
  `appGroupsClaimValue`, `appGroupsClaimFromMemberOf`);
* the roles claim (`roles.js`);
* its custom claims (`oauthClaimsAccessToken`, `saml2CustomAttributes`, and
  the realm's sets they sit over).

They reach a WS-Trust token through the same functions they reach an OAuth
access token and a SAML SSO assertion through: `stats.jwtClaims
('access_token', …)` and `stats.samlAttributes('saml2', …)`. There is no
second implementation. **What was verified, before the fix:**

* **The JWT carried none of them.** `buildJwt()` never asked `jwtClaims()`.
  `applicationClaims()` now asks it, with `customClaimContext()`'s members,
  and assigns the protocol's own claims over the result.
* **The SAML assertion carried the roles claim correctly.** Its groups claim
  used the REALM's settings, because `applications.settingFor()` looks an
  identifier up, and an AppliesTo URI is not one. Its custom attributes
  appeared for the first token only. After that, the OBSERVED entry
  `seen()` files under the AppliesTo URI answered `applications.get()`
  ahead of `forAppliesTo()`, and that entry has no rows.

**The fix is one context member, `application`.** WS-Trust resolves the
application the way the register does (`appliesToApplication()`:
`forAppliesTo()` first, which skips the self-named entry) and passes it to
both builders (`buildSamlAssertion()`'s `opts.application`). Three readers
ask for it first and keep their old lookups for every other caller:
`effectiveClaimSet()`, `GroupClaims.appOf()` and `claimApplicationsOf()`.

**Whose settings, and about whom.** The settings are the AppliesTo's
application's: the relying party the token is for, as a SAML assertion's
are its service provider's. The values are the SUBJECT's. An OnBehalfOf or
ActAs token carries the person's groups, roles and claims, and nothing of
the requester's.

**Exceptions:**

* ~~No SAML 1.1 token~~ **Closed by #487.** WS-Trust issues SAML 1.1 for the
  SAML 1.1 TokenType, and `saml11CustomAttributes`, the SAML 1.1 groups and
  roles attributes apply to it (see the #487 section).
* **Placeholders are each context's own.** A JWT's `${…}` are an OAuth
  access token's (`username`, `sub`, `email`, `name`, `client_id` — the
  JWT's own, the requester — `audience`). A SAML attribute's are the SAML
  builder's (`subject`, `audience`), as on SAML SSO.
* **The settings are the AppliesTo's, where OAuth reads the client's.** An
  OAuth access token takes its custom claims from its CLIENT's entry. A
  WS-Trust JWT takes them from the AppliesTo's application, which is the
  party the token is issued to and is what #483 and #484 ask for.

`tests/wstrust_token_claims.js` compares each WS-Trust token with what
`jwtClaims()` and `samlAttributes()` give OAuth and SAML SSO for the same
application, in both modes. The #473 chain jobs assert all of it at every
hop.

## ONE ISSUER PER REALM: THE REALM'S OAUTH ISSUER, IN EVERY TOKEN (#523, 2026-10-08)

rcbj, on #523: "Shouldn't we have consistency between OAuth2 Token Exchange
JWT Access Token iss claim and WS-Trust Issue RST OBO/ActAs Issuer
elements?" — and then, for every protocol, "The OAuth issuer URL", with no
override. It replaced #480/#494's rule, under which a SAML assertion from
this STS carried the SAML 2.0 entityID (`urn:sts:idp:<sp>` per registered
application) while a JWT from the SAME request carried the OAuth issuer: one
STS, one request, two names.

* **A SAML 2.0 Issuer, a SAML 1.1 Issuer and a JWT's `iss` are one string**,
  `oauthIssuer(base)` — which now asks `common/issuer_names.ts`'s
  `issuer(base)` — read at the request's base and handed to `buildToken()`
  as `jwtIssuer` for all three token types, so the three cannot be read at
  different bases. It is the name SAML SSO and WS-Federation publish as
  their entityID, and what `GET /sts` reports on its one `Issuer:` line.
* **Not the AppliesTo's.** The Issuer says who ISSUED; who ASKED is the
  delegation's own record — the last `del:Delegate` (SAML 2.0), the
  `delegates` attribute (SAML 1.1, #522), `act` (JWT). An OnBehalfOf token
  names nobody, as before.
* **Nothing to refuse for want of a name.** `STS-WSTRUST-0029` (product,
  no entityID) is retired; the OAuth issuer is never empty.
* **The IdP audiences of #519** — what a caller's own credential may be
  addressed to besides its registered audience — are that issuer and
  `<base>/sts` (`idpAudiences()`).
* `wstrust.issuer`, `saml.issuer`, `issuerDisagreement()` and the startup
  `warnAtStartup()` are gone; `wire()` is kept, empty, as the root's hook.
* **Pin `global.publicBaseUrl`** in a deployment: unpinned, the issuer is
  the host a request arrived on, and a relying party configured from one
  host's name refuses a token issued under another.

`tests/issuer_names.js` holds it in process (U3: SAML 2.0, SAML 1.1 and JWT
alike, both modes); `kit.samlIssuerFor()` holds every chain job's
assertions to the authorization server metadata's `issuer`, which the
application's `/saml2/metadata/{sp}` and `/wsfed/metadata/{rp}` must name too.

## An application nobody registered gets nothing, in product (#496, 2026-10-06)

rcbj, on #496: in product an application that is not registered gets nothing
but its protocol's own "unknown application" error — and **an RST with no
`AppliesTo` at all is refused too**. `unregisteredApplication()` asks it,
behind `mode.issuesToUnregisteredApplications()` (the
`unregistered-applications` row on `/admin/mode`):

* **"Registered" is #494's word**: `appRegisteredBy` on the entry
  `appliesToApplication()` resolves the AppliesTo to, through
  `IssuerNames.registeredApplication()`. So the application refused and the
  one the registry files the issuance under are one; an entry a
  development `seen()` filed is a sighting and is refused like no entry, so a
  realm switched from development keeps nothing development learnt.
* **`wst:InvalidScope`, `STS-WSTRUST-0030`** for an unregistered AppliesTo;
  **`wst:InvalidRequest`, `STS-WSTRUST-0031`** for none or an empty one (the
  fault table above argues both). HTTP 500, as every other Fault.
* **ABOVE `authenticate()`**, which is where the requester's
  `recordAuthentication()` row is written: a refused request leaves no
  `/admin/users` row, no `seen()` sighting, no delegation act and no token.
  The cost is that an unregistered AppliesTo with a bad credential is
  answered `InvalidScope` rather than `FailedAuthentication`; the request is
  unanswerable whoever sent it, and answering it first is what keeps the
  caller out of every register.
* **Every token type (SAML 2.0, SAML 1.1, JWT) and `OnBehalfOf` / `ActAs`**:
  it is asked before the token type or the delegation is read. **Issue and
  Renew** — every operation that mints; Validate and Cancel issue nothing and
  are not asked.
* **Development is unchanged**: a token for any AppliesTo or none, under the
  shared name, and `seen()` files the AppliesTo.
* **An entry an LDAP add made IS registered, since #504**:
  `stampLdapRegistration()` writes `appRegisteredBy: ldap:<the bound DN>` on an
  add under `ou=applications`, unless the add already says who. A modify of an
  entry that only turned up does not register it.

`tests/unregistered_applications.js` holds it in both modes, with the
nothing-recorded checks; `tests/wstrust_fault_codes.js` holds both faults.

**A JWT's `iss` is not one of these.** It is the realm's OAuth issuer
(#476's exceptions, above; rcbj kept it on #494).

## ANY TOKEN TYPE IN ANY SEAT, AND AN APPLICATION AS ITSELF (#519, 2026-10-08)

rcbj: "maximum flexibility in supported input / output token types for the
WS-Trust protocol". An RST has three seats that take a token, and each takes
SAML 2.0, SAML 1.1 and JWT:

| Seat | What it takes |
|---|---|
| the requester's credential, `wsse:Security` | **a WS-Security signature over the request (#521)**, asked first; a UsernameToken; an assertion this STS issued (either SAML version); **a JWT this STS issued (#519)**, in the `wsse:BinarySecurityToken` this STS's own RSTR carries one in; and, when none of those is there, **the connection's TLS client certificate (#1046)** |
| `<wst:OnBehalfOf>` / `<wst14:ActAs>` | an assertion (either version); a JWT (#477); a delegated Kerberos ticket (#658) |
| `wst:TokenType` | SAML 2.0, SAML 1.1 (#487), JWT (#476), a Kerberos token (#658) |

**THE REQUESTER'S JWT** is read by `readOwnJwt()`, the one function the
delegated JWT goes through too, so the two seats cannot disagree about what
"a JWT this STS issued" means: in product verified with this realm's own key,
within `exp` / `nbf`, the realm's OAuth issuer (#480), and a subject this
realm knows. Its refusals are the requester's — `wst:FailedAuthentication`,
`wst:ExpiredData` for an expired one — under the delegated JWT's codes
(`0026`–`0028`). An accepted one is a credential issued earlier, so a SAML
assertion issued on it states PreviousSession, as on an assertion. **A JWT
that names a key (`cnf`) is a credential only with proof of it**
(`unprovedConfirmation()`, product): one bound to a client certificate on a
connection made with that certificate, by `mtls.checkBinding()`; one bound to
any other key is refused, since a SOAP request has no place for the proof
(`STS-WSTRUST-0088`). **With several cells, a certificate-bound JWT is refused
where the request is relayed to its person's home cell**: a relayed request
carries no socket, so there is no certificate to compare. A JWT
inside OnBehalfOf / ActAs is NOT read as the requester's
(`insideAnotherPartysToken()`), and `homeNameOf()` reads its `sub` to place
the request in a deployment of cells.

**AN APPLICATION AUTHENTICATES AS ITSELF, WITH ITS CLIENT SECRETS** (rcbj: "I
don't really want to use a user object service account along side the
application object. it's redundant"). A UsernameToken whose Username names
NO person and names an application — by identifier, else by client_id — is
checked against that application's unexpired client secrets
(`applicationSecretCredential()`), in product; development believes it, as
it believes a person's password, except the reserved `invalid`. A wrong
secret is the fault a wrong password gets (`0003`), for the enumeration
rule. **A person of the name is asked first**, so a service account (#221)
beside an application of its name authenticates exactly as before: service
accounts are still supported, and the application path is for a tier that
has none. **WS-Trust only**: the other password-only doors (LDAP bind, SCIM
and SSF Basic, EST) still read people alone.

* **An application's own token is about the application.** A JWT for it
  names it by its client subject — `urn:sts:client:<client_id>` where the
  token endpoint does (RFC 9700 mode, which product implies), bare
  otherwise, as an `act` entry names it — and `client_id` its own; so
  `0017` does not refuse it. A SAML assertion's NameID is its identifier.
  Presented back as the credential, either is read to the application
  (`applicationNamedBy()`), and the delegation policy reads the APPLICATION
  entry, as it always did for a service account.
* **Recorded as a client** (`recordAuthentication({ isClient })`), which is
  what keeps the directory from making a person of its name in development
  (`ldap.autocreateUsers`). Without it, the first token an application asked
  for would have grown exactly the service account this exists to avoid.
* **The act names the token the requester presented.** A delegation act's
  `WS-Security credential` row carries the identifier (assertion `ID` /
  `AssertionID`, JWT `jti`) of a token presented as the credential, so the
  register can follow the token a tier was issued for itself to the act it
  was spent on.

**A TOKEN AS THE CREDENTIAL IS ADDRESSED TO ITS HOLDER OR TO THE IdP**
(rcbj, 2026-10-08: "A caller's credential AppliesTo element can either be
the audience registered in the application object or a generic audience that
references the IdP"). In product, an assertion or a JWT presented in
`wsse:Security` is accepted only when one of its audiences is
(`credentialAudienceProblem()`):

* one of its holder's APPLICATION — the subject's
  application by identifier or client_id (a service account is the
  application of its name), the audience resolving to it through the
  AppliesTo lookup (`appliesToApplication()`): a `wstrustAppliesTo` value,
  the `samlEntityId` or the identifier. An `oauthAudience` does not count,
  and the operator's text names the three; this is the token a tier was
  issued for itself; or
* one of the names this IdP answers to (`idpAudiences()`): the WS-Trust
  issuer name GET /sts reports, the realm's SAML entityID, the realm's OAuth
  issuer, and the `/sts` address at the request's base.

Anything else is `STS-WSTRUST-0032`, `wst:FailedAuthentication`. It closes
what was open before #519 for an assertion credential too: a tier holding a
token about a person, addressed to the tier, was authenticated AS that
person by presenting it. A person who wants a credential of their own asks
for one addressed to the IdP. **An RST whose AppliesTo is one of the IdP's
names is issued in product**, beside #496's registered applications
(`unregisteredApplication()`): the IdP is not an application and is not
unregistered. Development verifies no credential and enforces none of it.

`tests/wstrust_jwt_claims.js` sections R and S hold it in process in both
modes; `tests/protocol/sts_wstrust_own_token_chain.js` drives the four-tier
chain on each tier's own token in every type, and the 36-request matrix.

## THE REQUESTER'S TLS CLIENT CERTIFICATE, A FOURTH CREDENTIAL (#1046, 2026-10-27)

From #520 (rcbj, 2026-10-27: every candidate door is a yes but ACME). The
certificate is a FOURTH ROW of the requester's seat above, read by
`requesterCredential()` on the same path as the three message credentials,
not beside them: `connectionCertificate()` answers null, a refusal or a
credential exactly as they do, and everything after (`authenticate()`'s
recording, the delegation policy's requester, `doorAssessment()`, the
session, the token) reads the answer without knowing which it was.

* **ASKED LAST.** A UsernameToken, an assertion or a JWT in `wsse:Security`
  names the requester explicitly; the main port asks every connection for a
  certificate and requires none, so a client that happens to hold one is
  still the party its message names.
* **ONE MAPPING.** `common/tls_client_certificates.js`'s `checkSocket()`
  (an identity in THIS realm: a realm's TLS client or enrollment Issuing
  CA, clientAuth, exactly one `urn:sts:person:`, `urn:sts:sa:` (a service
  account, #1827) or `urn:sts:application:`,
  the holder resolved through a rename) and `stillHeld()` (RFC 8705's
  implicit-mapping rule: the holder's record still lists it). **A chain to
  an anchor installed at `/admin-api/tls/trust` was NOT a credential here
  until #1061**; since then the gate is asked `{ stored: true }` and such a
  certificate is the person or application whose entry stores it in
  `userCertificate` (`common/CLAUDE.md` 3ag), a requester exactly as an issued
  one is (`stillHeld()` answers true for a stored identity). Stored on no
  entry it is a fault, `STS-WSTRUST-0038`; on more than one, `0039`. Still
  nothing is read off a CN or a subject. An unverified certificate is not a
  credential. The stored case is held in process by
  `tests/wstrust_client_certificate.js`; no protocol job presents one.
* **A VERIFIED CERTIFICATE THAT IS REFUSED IS A FAULT IN EVERY MODE**,
  `wst:FailedAuthentication`: revoked (`req.certificateRevocation`,
  `STS-WSTRUST-0034`), not an identity here — another realm's authority, a
  key pair that is not a TLS client certificate, a holder gone (`0035`) —
  no longer held (`0036`), a disabled person (`0037`, `credentials
  .accountDisabled()`). There is no `mode.js` question: the handshake
  verified the chain and development has nothing it could believe instead,
  every other door on this gate answers the same in both modes, and
  answering `anonymous` for a credential just refused is what the reserved
  password `invalid` exists to prevent.
* **WHAT THE TOKEN SAYS.** `authnContextOf()`: `TLSClient` (the
  handshake's certificate — `X509` names a message-level signature);
  SAML 1.1's `urn:ietf:rfc:2246`; and `amrOf()`, the one reading the
  session, the door's risk facts and the JWT share: `swk` (RFC 8176, what
  `/tls/sign-in` says — this service cannot know the key is in hardware).
  **The JWT carries `amr` since this ticket**, for a token about the
  requester only: `["swk"]`, or `["pwd"]` for a UsernameToken — the
  authentication this STS saw. A delegated token and one issued on an
  assertion or a JWT carry none (#476's reason, which still holds for them).
* **AN APPLICATION'S CERTIFICATE IS THE APPLICATION, AND SIGNS NOBODY IN**:
  `isClient`, its own token (`urn:sts:client:` subject, its own
  `client_id`), and no session — `/tls/sign-in`'s rule for the same
  certificate. A person's starts a session with `["swk"]`.
* **`wstrust.acceptClientCertificate`**, on by default as
  `scim.authClientCert` is, turns the credential off; it is a WS-Trust
  setting, so `/admin/wstrust` and `GET /admin-api/wstrust` both show it
  (rule 7).
* **IN CELLS**, a request whose connection carries a verified certificate
  and whose message names no requester is served WHERE IT ARRIVED
  (`homeNameOf()`'s `certificateOnConnection`): the certificate is the
  socket's, and a relayed request has no socket to present it on. A
  delegation from such a requester is therefore not relayed to the
  delegated subject's home either.

**A WS-Security signature over the request was #1046's follow-up (#1056)
and is built by #521**, below; it is asked before this credential.

`tests/wstrust_client_certificate.js` holds it in process, both modes.

## A SIGNATURE OVER THE REQUEST, A FIFTH CREDENTIAL (#521, 2026-10-28)

rcbj (2026-10-08): "allow a WS-Trust call to authenticate a caller with a
digital signature on the message body. The digital signature certificate
would be mapped to a user or application object as digital signature." It
also closes #1056, the half of #1046 that was not built. rcbj's four
decisions on #521 (2026-10-28), all the options recommended:

1. **Registration reuses #1061's `userCertificate`**: an outside certificate
   stored byte for byte on exactly one entry, its keyUsage carrying
   `digitalSignature`. No second store; the console's and `/admin-api`'s
   `add-certificate` / `remove-certificate` are the doors.
2. **An Issuing CA of its own, `message-signing`** (`common/pki.js`):
   digitalSignature only, no EKU, the `urn:sts:` name in the SAN. Issued to a
   person or an application by an administrator, from the console and
   `/admin-api` (`issue-signing-certificate` / `revoke-signing-certificate`
   on Users and Applications). A TLS client certificate does NOT sign a
   request, and a message-signing one signs nobody in over TLS:
   `tls_client_certificates.js`'s PURPOSES, one gate read two ways.
3. **The signature authenticates; a UsernameToken, assertion or JWT beside it
   must name the same entry** (`requesterSigned()`), still checked as it is
   alone — `0053` otherwise, in every mode.
4. One PR closes #521 and #1056.

**WHERE IT SITS.** `requesterCredential()` asks `messageSignature()` FIRST
— it is the one credential that covers the request — then the message
credential (`messageCredential()`, the old body), then the connection's
certificate. Everything after reads the answer as it reads the others:
`kind: 'signature'`, `authnContextOf()` `X509` (SAML 2.0's message-level
class; `TLSClient` is the handshake's), SAML 1.1's `X509-PKI` (the method
`saml/authn_context.ts` maps X509 to), `amrOf()` `swk`, and no session for
an application's.

**THE CHECKS, in `messageSignature()`'s order** — the header comment there
is the list with each code (`0040`–`0052`). Three are worth knowing before
changing anything:

* **THE WRAPPING GUARDS ARE BY POSITION.** `crypto.readWsSecuritySignature()`
  finds THE Body (the Envelope's child) and THE Timestamp (the one security
  header's child) by where they are and requires the references to name
  THEIR ids, every id in the document unique, exclusive c14n only. And
  `handleRst()` reads the RST off the WHOLE document with `firstByLocal()`,
  which finds a header before the Body — so a signed request is refused
  (`0046`) when any `RST_PARTS` element is outside the signed Body. A new
  document-wide read in `handleRst()` owes `RST_PARTS` its name.
* **TWO CHECKS WAIT, so the endpoint takes them first.**
  `prepareMessageSignature()` runs in `stsEndpointHere()` before the door's
  assessment: the revocation verdict (the register for an issued leaf;
  `registeredVerdictFor()` for a stored one — the operator registered THAT
  certificate, the dialling argument `revocation_status.js` makes for a
  registered certificate) and the replay claim (`used_assertions.js`,
  format `wss-message`, use `wstrust-requester`, issuer the leaf's SHA-256,
  identifier the SignatureValue, until the Timestamp's Expires plus skew).
  The answers ride in on `connectionOf()`'s `signature`. The claim is bound
  to the response: a Fault releases it, so only an ANSWERED request is spent.
  **A caller of `handleRst()` that skipped the endpoint is refused `0051` in
  product**, rather than accepted unchecked for replay.
* **THE KEY IS NEVER THE DOCUMENT'S CHOICE.** The certificate the header
  names is mapped first, and `verifyWsSecuritySignature()` is handed that
  leaf; the KeyInfo's own certificate is not read by the engine. A
  thumbprint, issuer-serial or SKI reference resolves only among this realm's
  issued message-signing certificates (`signingCertificateFor()`): the stored
  index is by SHA-256 of the DER, so a stored certificate is carried in a
  BinarySecurityToken.

**DEVELOPMENT** (`mode.verifiesCredentials()` false) reads the signature's
structure and its certificate reference and believes the holder: the mapped
entry, else the urn:sts: SAN, else the CN. Nothing else is checked, and the
authentication row's note says so — the posture a UsernameToken has there.

**A REQUESTER IS AUTHENTICATED WHICHEVER SPELLING NAMES IT** (#1827, rcbj
2026-11-16: "any user with valid credentials should be able to authenticate
through WS-Trust"). A valid signer's or connection's leaf naming an existing
entry as `urn:sts:person:` or `urn:sts:sa:` authenticates that entry, even
where the spelling does not match what the entry is: this door asks the TLS
gate with `anyHolderForm`, which skips only the form check
(`common/CLAUDE.md` 3df). STS-WSTRUST-0074, which refused it here for a
while, is retired.

**IN CELLS** a signed request is placed by the `urn:sts:person:` (or
`urn:sts:sa:`) name of a
BinarySecurityToken's certificate (`homeNameOf()`), read unverified as a
UsernameToken's name is; any other signer is served where it arrived.

`tests/wstrust_message_signature.js` holds it in process, both modes, every
refusal by code, wrapping and replay, signing with keys made at run time;
`tests/protocol/sts_wstrust_signed_requests.js` drives it over HTTP.

## XML ENCRYPTION, PER APPLICATION (#1668)

`ws_encryption.ts` (`WsEncryption`) replaces the elements an application's
XPath map names with `xenc:EncryptedData` of type Element, key inside the
element. It is not `saml:EncryptedAssertion`, and it does not read
`saml2.encryptAssertion`, `saml2.encryptionAlgorithm`,
`saml2.keyTransportAlgorithm` or `samlEncryptionCertificate`. The two
checkboxes default off. `STS-WSTRUST-0012` and `0013` are retired with the
query parameter they named.

**WHICH CIPHERTEXT A REQUEST MAY CARRY IS `wstrust.acceptEncryptedElements`
(rcbj on #1908, 2026-11-18; an application's `wstrustAcceptEncryptedElements`),
OFF BY DEFAULT IN BOTH MODES.** On, ciphertext anywhere is opened without a
map. Off, every element restored from ciphertext must be one the request map
selects or inside one (`namedByMap()`), and ciphertext with no map is
`STS-WSTRUST-0080`; with the AppliesTo in the clear that application decides
before anything is decrypted. `openRequest()` opens an `EncryptedData` of type
Element or Content, or a WS-Security 1.1 `EncryptedHeader` (which the header
replaces), its key in its own KeyInfo or in an `EncryptedKey` in a
`wsse:Security` header whose ReferenceList lists it or whose Id its
SecurityTokenReference names (`headerKeyFor()`, WSS4J's and WCF's shape),
the fragment parsed in the namespaces in scope where it stood
(`crypto.decryptElement()`'s `namespaces`). At most 64 ciphertexts and eight
rounds (`0075`). `wstrust.encryptRequest` makes the map REQUIRED (`0075`).
Development does not differ: the WSDL offers request encryption only where
the setting is on, and a development realm offering what product refuses
would teach a client the wrong contract. **A map's prefixes are the
service's** (`PREFIXES`), never the request's declarations: a request that
bound `wsa` to a namespace of its own could offer a decoy the map matched
(`tests/wstrust_message_signature.js` J9).

**THE ENDPOINT IDENTITY IS A SETTING, OFF BY DEFAULT (rcbj, 2026-11-19, on
#1908).** Until then every one of the sixteen ports carried the realm's XML
Encryption certificate as
`wsa10:EndpointReference/wsid:Identity/ds:KeyInfo/ds:X509Data`, in
`http://schemas.xmlsoap.org/ws/2006/02/addressingidentity`:
WS-AddressingIdentity, Microsoft's, which never became an OASIS or W3C
standard. rcbj's decision: a realm does not advertise a non-standard
element by default. It is kept for WCF and the toolkits that copy it,
behind `wstrust.advertiseEndpointIdentity` (`STS_WSTRUST_ADVERTISE_ENDPOINT_IDENTITY`),
a realm setting because the WSDL is one document per realm — never an
application attribute, so no directory attribute or OID. It decides two
things together: which WSDL is advertised (`service()` gets the certificate
only while it is on, through `document()`; `liveFlags()` reads it, so
`/sts/metadata` and WS-MEX agree), and whether that element is how a
client learns the certificate. **Off, the client is configured out of
band**, and what a request may encrypt is unchanged: the per-application
maps and checkboxes, `wstrust.encryptRequest`/`encryptResponse` and
`wstrust.acceptEncryptedElements`. The out-of-band source is the first
`md:KeyDescriptor use="encryption"` of `/saml2/metadata`, which reads the
same `helpers.ownXmlEncryptionCertificates()` list `encryptionCertificate()`
does; `/sts/cert` is the same certificate only while
`saml.signatureAlgorithm` is RSA, because it serves `STS.xmlSigner`, so
the documentation names `/saml2/metadata` first. **There is no WS-Trust
surface that names the encryption certificate as such** — no console page
or `/admin-api` operation labels it; the SAML metadata is where it is
published. The `wsdl:documentation` sentence follows the setting
(`description()`). `tests/wstrust_metadata.js` P8 holds both shapes, and
its W case turns the setting on so the identity is schema-checked; the
`declaredNames()` entry for the namespace is needed only then.

**THE SIGNATURE IS READ IN WS-SECURITY'S ORDER** (`signedReading()`, also
`prepareMessageSignature()`'s): an EncryptedKey, ReferenceList or
EncryptedData ahead of the `ds:Signature`, or no signature in the clear,
reads it over an opened copy first (SignBeforeEncrypting, WS-SP's default);
otherwise over the message as it arrived, and the other order when the first
does not verify. The accepted reading is kept on the connection, and the
document marked (`WsEncryption.markSigned()`). **What opens is held to the
signed Body once more** (`partsOutsideSignedBody()`, product), inside
`openRequest()` before any setting is read: anybody can encrypt to the
realm's certificate, and an unsigned header that opened to an RST or an
AppliesTo was read first in document order beside a genuinely signed Body,
and would have chosen whose settings applied — `0046`. The endpoint's door (the claimed name, the
home cell, the risk assessment) reads an opened copy too, or an encrypted
UsernameToken was assessed as nobody's.

**A READING LOGS NOTHING; THE REFUSAL IS LOGGED ONCE, WHERE IT IS FINAL**
(#2594). A request is read up to four times — prepared and answered, each
over the message as it arrived and over the opened copy — and each reading
used to log its own refusal, so an accepted sign-then-encrypt request
logged `0045` for its reading over the ciphertext and one refusal was logged
up to five times. `refused()` now puts the line on its answer
(`logLine`), and `noteSignatureRefusal()` writes it from `handleRst()` (or
`requesterCredential()`) when the request is refused for it. When the
reading over the ciphertext fails its digests and the opened one verifies
and is then refused past them (`0046`–`0052`), that later refusal is the one
answered. Neither changes what is accepted. Keep a new refusal on this path
off the log at the reading; the HTTP status stays 500, as every Fault's.

**A MAP MISMATCH STOPS PROCESSING AND RETURNS THE FAULT.** An empty request
map, a clear match, a miss, or a decrypt that fails is `STS-WSTRUST-0075`,
`wsse:FailedCheck` — WS-Security 1.1 section 12's code, in the wsse
namespace (`wsse.fault` in `models/ws/soap.tsp`); WS-Trust section 11 has no
FailedCheck, and `wst:FailedCheck` threw in `soapFault()` until #1908's
review, so every such refusal had been `0015` — and `handleRst()` returns
that fault and issues nothing. The response is sealed after the clear RSTR is built
(`sealedBody` → `protectResponse`), on the success path only (`finishIssue`,
Validate, Cancel). An empty response map or an expression that selects
nothing is `STS-WSTRUST-0077`, `wst:RequestFailed`, returned in the clear;
the caller does not send the token. `finishIssue` records the sighting only
after a successful seal. Development does not return plaintext when
encryption was required and could not be done.

**THE RECIPIENT DOES NOT FALL THROUGH**, and it is not
`signingCertificateFor()`. A thumbprint, a Subject Key Identifier or an
issuer and serial is not a recipient.

1. `wstrustEncryptionCertificate` when set. Unreadable is `0077`.
2. Else `wstrustResponseRecipientXPath`: the first `ds:X509Certificate`
   (the XML Signature namespace, or none) or `#X509v3` BinarySecurityToken
   it selects. No nodes, or not a certificate element, is `0076`. A
   certificate element whose text is not a certificate is `0077`. The next
   source is not tried.
3. Else the first signer certificate element, and only when
   `readWsSecuritySignature` is `present && ok`: `keyReference.certB64` for
   a `#X509v3` token the reference points at, or `inlineCertificate` (a
   `ds:X509Certificate` that is a direct child of `ds:Signature` under
   `wsse:Security`). A `KeyInfo` with no `SignedInfo` is not a signature
   (`present` is false), so that older shape needs the recipient expression.

A certificate inside an assertion, or inside `OnBehalfOf` or `ActAs`, is
not the signer's. No recipient with response encryption on is `0076` in
both modes. A cipher failure, an empty response map, a response expression
that matches nothing, or `CertificateTrust.pinnedSync('encryption-recipient')`
refusing the leaf is `0077`. A message-signing leaf is `digitalSignature`
only, so product paranoid PKI refuses it (`0077`). Development, where
paranoid is off, encrypts to a real signer key. A certificate with no
`keyUsage` may encrypt (RFC 5280). An expression outside the subset — `/`,
`//`, `*`, a name, `prefix:local`, `|`, and `local-name()`, `namespace-uri()`
and `@attr` joined by `and` — is `0079`. `wst:EncryptionAlgorithm` and
`wst:EncryptWith` may name the configured cipher only while response
encryption is on (`0078`). `wst:UseKey` and `wst:ProofEncryption` stay
unimplemented.

The application is read from the opened request. The switches are
`applications.settingFor`. The maps, the certificate and the recipient
expression are `DomainMap.fieldOf('WsTrustRelyingParty', …)`.

`tests/wstrust_message_signature.js` I holds the signer token (development
encrypts; a thumbprint, issuer-serial or SKI is `0076` in both modes; a
message-signing leaf is `0077` in product), `tests/wstrust_fault_codes.js`
holds a miss (`0076`) and a certificate element whose text is not a
certificate (`0077`), and `tests/protocol/sts_wstrust_rules.js` E the same
over HTTP. The cipher override is `wstrustEncryptionAlgorithm`.
`tests/wstrust_message_signature.js` J holds the request side: the header's
key, the Body's content, an EncryptedHeader, an encrypted UsernameToken,
both orders, a signed header beyond the Timestamp, the smuggled header
(`0046`) and a ciphertext that will not open (`0075`).

**THE ANSWER ANNOUNCES ITS CIPHERTEXT** (`announce()`, rcbj on #1908): each
EncryptedKey moves to the answer's `wsse:Security` header (`soap*.Header`'s
`security` in `models/ws/soap.tsp`, added after the hold) with an Id, a
ReferenceList and a `#ThumbprintSHA1` SecurityTokenReference to the
recipient (Basic Security Profile R5426, which WSS4J enforces;
`crypto.wssThumbprintSha1()`), the EncryptedData pointing at it; a header is
wrapped in an EncryptedHeader. WSS4J 3.0.3 decrypted a real answer this way
on #1908's review. **A recipient expression selects only what the accepted
signature covers** (`coveredBySignature()`): the signer's own token or an
element inside a referenced part, else `0081`.

**AN APPLICATION'S OWN DECRYPTION KEY PAIR (#1668, rcbj's request of
2026-11-19: "a configuration field to either upload or generate (from the
internal CA) a keypair for use with encryption").** `ws_decryption_key.ts`
(`WsDecryptionKey`, a static utility class, `federation_encryption.ts`'s
shape) and four application attributes, OIDs 773-776:
`wstrustDecryptionCertificate`, `…CertificateChain`, `…PrivateKey` and
`…KeySource`. None is `editable`: they are written together by
`applications.setWstrustDecryptionKey()` and by nothing else, because a
certificate set by hand beside a key it does not match decrypts nothing.

* **Issued** by `pki.issueEncryptionKeyPair()` with `encryptionHolder:
  'application'` — the federation relationship's leaf (#168), the
  `key-encipherment` profile of the Certificate Workbench (keyEncipherment
  for RSA, keyAgreement for EC, never digitalSignature, the XML Encryption
  1.1 section 6.1.3 hazard), the realm's default Issuing CA. The subject is
  the one every leaf of `issueSigningKeyPair()` carries, `CN`, then the
  hierarchy's `O` and `C`, with `CN=<identifier>-encrypt`; the
  subjectAltName `urn:sts:application:<identifier>` and the kid prefix
  `appenc-` are the `application` holder's. The identifier is the
  registry's — a client's `client_id` where it is one.
* **Uploaded** as one PEM certificate and an unencrypted PEM key,
  `crypto.decryptionKeyPairProblem()`: node's `checkPrivateKey`, RSA of
  2048 bits or more or EC on P-256/384/521 (what `decryptElement()`
  unwraps with), a keyUsage naming keyEncipherment or keyAgreement where
  there is one, not expired. A problem per code, `STS-ADMIN-0946` to `0949`;
  a certificate another application holds is `0950`, since one handle must
  choose one application. **PKCS#12 is not taken**: `/admin/pki`'s upload,
  the model rcbj named, takes PEM, and this service has no PKCS#12 reader.
* **The private key** is in `SEALED_FIELDS` and `WITHHELD_FIELDS`
  (`scimClientTlsPrivateKey`'s arrangement, not the assertion keys', which
  are OPENED for the console), label `wstrust-decryption-key`
  (`keystore.DIRECTORY_CLASSES`, `/admin/encryption`'s last row), and in
  `names.tsp`'s secret list. The one reader is
  `applications.wstrustDecryptionKeyOf()`, at the decryption. **In
  development it is written in the clear**, as every sealed field is,
  `sealFieldValue()`'s reason: the key-encryption key there is ephemeral,
  and an entry the `ldif` or `postgres` store keeps would come back with a
  private key that never opens. It is still withheld from every answer and
  every directory read.
* **Choosing the key** (`ws_encryption.ts`, `recipientHandles()`): the
  `EncryptedKey`'s `KeyInfo` (or an agreement's `RecipientKeyInfo`, never
  the `OriginatorKeyInfo`) gives handles — `sha1:`, `ski:`, `is:<serial>:
  <issuer>` (`crypto.wssCertificateHandles()`, issuer RDNs compared in any
  order) — and the listing's `byDecryptionKey` index answers which
  application holds that certificate, without a walk. A handle that names
  no application's certificate, or no handle, is the realm's keys as
  before. **The key is chosen before the AppliesTo is read**, which is what
  lets a wholly encrypted RST open; `ownersProblem()` then holds what
  opened it to the application the opened request names: another
  application's key is `0082`, the realm's key for an application with
  its own is `0083`, both `wsse:FailedCheck` with one sentence that says
  nothing about the plaintext. `encryptionFault()` lists both literals.
* **Publishing**: the certificate is in the page's section (with a `data:`
  download) and `credentials.wstrustDecryption` of the GET. The WSDL is one
  document per realm and names the realm's certificate only, even with
  `wstrust.advertiseEndpointIdentity` on: no per-application WSDL (the
  integrator's decision on #1908). A response is still encrypted to the
  requester's certificate, never to this one.
* **Not exported**: an application's LDIF export carries editable
  attributes only, so the key pair stays behind; an imported application
  is issued or given one again.

`tests/wstrust_decryption_key.js` holds all of it in process;
`tests/protocol/sts_wstrust_decryption_key.js` over the wire.

## MESSAGE INTEGRITY, PER APPLICATION (#1917, WITH #1918)

rcbj's decision of 2026-11-23: #1918's response signing is done inside
#1917, because the ticket's response checkboxes have nothing to drive
without it. `ws_integrity.ts` (`WsIntegrity`, static, `ws_encryption.ts`'s
shape) holds both halves; the design is on #1917.

**THE CHECKBOXES STORE NOTHING** (rcbj on #1917: "everything comes down to
the XPath maps"). `web_ws_protection.ts` holds the Body and Header presets
for the four maps, and `PREFIXES` (moved there from `ws_encryption.ts`, so
the console's builder and the evaluator read one table). A box is ticked
exactly when its expressions are in the map. Encrypting the Body is its
CONTENT (`soap:Body/*`, `sp:EncryptedParts/sp:Body`), since an
EncryptedData in place of `soap:Body` is no SOAP message; signing it is the
element. The Header preset is every block but `wsse:Security`, which holds
the signature and the keys. That needed `not(…)` in the subset: one level,
over the existing predicates, and `splitOutside()` now splits outside
parentheses too, so a `not()`'s own `and` stays its own.

**THE REQUEST** (`holdRequest()`, in `handleRst()` right after
`openRequest()`): with `wstrustSignRequest` (`wstrust.signRequest`) on, a
request whose signature was not accepted (`connection.acceptedSignature`)
is `STS-WSTRUST-0084`, and each element of `wstrustSignRequestElements` (the
Body when empty) must be covered by that signature
(`WsEncryption.coveredBySignature()`, now public), else `0085`; both
`wsse:FailedCheck`. It runs on the OPENED request because the AppliesTo may
be inside the ciphertext, and a signature made first references the
plaintext. Development believes the signature and still holds the map to
its references.

**THE RESPONSE** (`protect()`, which `sealedBody()` calls in place of
`protectResponse()`): with `wstrustSignResponse` (`wstrust.signResponse`)
on, `signResponse()` lays a `wsu:Timestamp` (five minutes, WSS4J's
default) and a `#X509v3` BinarySecurityToken of `STS.xmlSigner`'s
certificate into the answer's security header, gives each part of
`wstrustSignResponseElements` (the Body when empty) a `wsu:Id` unless it
carries an id already — **a SAML assertion's own enveloped signature covers
its attributes, so an id added there would break it** — and has
`crypto.signWsSecurityMessage()` sign the Timestamp and the parts, the
signature right after the token. The algorithm is
`documentSettings.signatureOptions()`'s, the one SAML signs with. An
expression that matches nothing, one selecting `wsse:Security` itself, no
certificate or a signer that throws is `0086`, `wst:RequestFailed`, in the clear, and the
token is not sent. Faults are never signed.

**THE ORDER** (`wstrustResponseProtectionOrder`):
* `sign-then-encrypt`, the default: sign, then `protectResponse()`, whose
  `announce()` puts each EncryptedKey at the top of the header, so the
  header reads keys, Timestamp, token, signature, and a receiver decrypts
  and then verifies. `wstrustEncryptSignature` adds `SIGNATURE_PATH` to a
  non-empty response map for this answer only (`protectResponse()`'s
  `also`), and the signature becomes an EncryptedData in the header.
* `encrypt-then-sign`: encrypt, then sign with the Timestamp and the token
  put FIRST, ahead of the keys, so a receiver verifies and then decrypts.

**THE SIGNER IS NODE'S OPENSSL, NOT THE VENDORED ENGINE'S FORGE**
(`crypto.js`'s *SIGNING A WS-SECURITY MESSAGE*, ASVS 5.0.0 11.2.1, #1615):
RSA, RSA-PSS, ECDSA (r||s) and EdDSA. **A REALM WHOSE KEYS ARE IN THE HSM
SIGNS OFF THE EVENT LOOP** (rcbj, 2026-11-23: an HSM never blocks the
loop): `signWsSecurityMessageOffLoop()`, so `protect()` and `sealedBody()`
may answer a Promise, and `finishIssue()` was split at the seal into
`issueSealed()` so the sighting and the delegation act run when it
resolves; Validate and Cancel go through `whenSealed()`.

**THE WSDL** (`liveFlags()`'s `signsResponses`, `encryptsBeforeSigning`,
`encryptsSignature`, the realm's settings, since the WSDL is one document per
realm): `sp:IncludeTimestamp` in the binding while answers are signed, with
`sp:EncryptBeforeSigning` or `sp:EncryptSignature` after it, and
`ResponseProtection` on every output offering the optional `sp:SignedParts`
the input offers. An application that overrides a realm setting is
configured on its client out of band, as its maps always were.

`tests/wstrust_message_integrity.js` holds all of it in process, each
signed answer verified with `crypto.verifyWsSecuritySignature()` against
the token it carries, after opening every EncryptedData with the key its
EncryptedKey's ReferenceList names. **`crypto.decryptElement()` pairs the
first EncryptedData with the first EncryptedKey**, which is wrong for a
header with two, so the test opens each pair from a copy holding it alone.
**COVERAGE IS RESOLVED TO NODES BEFORE THE REQUEST IS OPENED** (#2007's
review, the merger, 2026-11-23). `markSigned(doc, overOpened)` works out
what the accepted signature covers once, before `openRequest()`: a reading
over the message as it arrived (encrypt-then-sign) is a set of NODES, and
`decryptOne()` gives each restored element `_stsFrom`, the EncryptedHeader
and EncryptedData it replaced, so a plaintext is covered only where its
ciphertext was referenced. Matching ids against the opened document had let
a header injected inside unreferenced ciphertext, carrying a signed
EncryptedData's id, count as signed — and made a genuine encrypted-then-
signed header a false `0085`. A reading over the opened copy
(sign-then-encrypt) stays by id: there the injection is a repeated id the
reader refused. A map selecting more than 256 elements is `0087`; an
unreadable `wstrustSignRequest` fails closed (`requiresSignedRequest()`).
`tests/wstrust_message_integrity.js` P holds both, mutation-tested.

**APACHE WSS4J IS THE PEER** (#1918): `tests/tools/wss4j-driver` (WSS4J
4.0.3, built in the tests image's `wss4j-java` stage, jscep's
arrangement) signs requests as a WSS4J client does and processes each
answer's security header in its own order, the Basic Security Profile
enforced, trusting only the realm's signing certificate. In process,
`tests/wstrust_message_integrity.js` W; over HTTP,
`tests/protocol/sts_wstrust_rules.js` I. **It found a defect older than
#1917**: every WS-Security verifier serialized the ds:Signature ALONE, which
lost the namespace declarations in scope where it stood, and WSS4J's
default InclusiveNamespaces PrefixList on SignedInfo names exactly those
(soap, wsse), so every stock WSS4J/CXF signature was refused as
`STS-KEYS-0012`. `crypto.js`'s `withInScopeNamespaces()` hands the engine a
copy carrying them. The enveloped verifier (`verifyXmlSignature()`, SAML)
serializes its signature the same way and was not changed here.

## A SECOND-FACTOR PERSON'S USERNAMETOKEN (2026-09-22, #101)

`requesterCredential()` passes `door: 'wstrust'`, so in product a person who
holds or must hold a second factor is refused their own password with the one
`STS-WSTRUST-0003` fault a wrong password gets, and presents an app password
scoped to `wstrust` instead; the authentication row's method then says
`(app password)`. `authn/CLAUDE.md` owns the rule. WS-Trust has no rate limit
of its own for a refused UsernameToken, so there is nothing further to count.

## IN A SERVICE DEPLOYED AS CELLS (#98 D10, 2026-09-28)

`POST /sts` is a `handler` row of `common/cell_placement.ts`: an RST is
relayed WHOLE to the home cell of the person whose credential it presents,
before anything is read for the risk standing, verified, recorded or spent
(`homeNameOf()`, `stsEndpoint()`). The name is, in order, the requester's
UsernameToken's Username, the requester's own SAML assertion's NameID, and —
with no requester credential, which only development allows — the subject of
the OnBehalfOf / ActAs.

**A SAML ASSERTION THIS REALM SIGNED WOULD VERIFY IN ANY CELL**, since the
signing keys are the global tier's (D8), and it is relayed anyway: what
follows the signature is the person's — the authentication recorded against
their entry, the issuance policy and risk standing that read it, the issued
token's attributes, and the browser session the exchange may start. None of
that exists outside their home.

**A DELEGATION ACROSS CELLS** is served at the REQUESTER's home, which does
not hold the delegated subject's entry when they are homed elsewhere. That
home is asked for their credential-free attributes (`fetch-attributes`,
`common/cell_attributes.ts`), released only where the transfer policy says,
and the exchange runs with them held in this process's directory for its own
synchronous duration (`delegatedHere()`) — so the token's subject, its
configured attributes, the delegation policy's flags on their entry and the
issuance policy's roles are theirs. **Fail-closed (D6)**: home refusing
(`STS-CELL-0124`, 403) or unreachable (`STS-CELL-0125`, 503) is a Fault and
no token. A person already held here as a projection is read as they are.
A NameID that is not a login name (an email address, a pairwise value) is
unknown to the routing index and served where it arrives. Held in process by `tests/cell_saml_federation.js`. A subject held here as a
projection is confirmed at home first (`confirmSubject()`, 2026-12-29), and a
routing index that cannot be read is a 503 Fault, never "homed here". A
delegated JWT is asked about by its `sub` (`claimedByJwt()`). The requester is
confirmed too (`requesterRefusal()`): one known by a certificate or a Kerberos
token is served where they arrive. `handleRst()` then refuses a token to or
about somebody held for another cell whom nobody asked about (`unasked()`),
because only it knows whom the request VERIFIED. All of it goes by the entry
and not the login name: a pseudonym finds the same person
(`CellRouting.homeOf()` too). A Renew nobody signs is about whom its
RenewTarget names, so they are confirmed as a requester is, and an assertion
of this service there has to stand (`assertionStandingProblem()`).

## KERBEROS TOKENS IN EVERY SEAT (#658, 2026-11-03)

rcbj's decisions D1–D8 on #658 (the ticket carries them). The wire format is
the Web Services Security Kerberos Token Profile 1.1: an AP-REQ in a
BinarySecurityToken of one of six ValueTypes. Every Kerberos operation is
`kerberos/krb5_tokens.ts`'s; this file only reads the seats and speaks
WS-Trust's faults.

**ONLY A TICKET FOR THIS SERVICE'S OWN SPN IS ACCEPTED**, by the acceptor
(`krb5_service.js`'s `accept()`, `record: false`). The acceptor's rule — a
ticket for one service proves nothing to another — is what decides the
delegated case. The user's ticket to the middle tier is never read here, even
though this process holds that key. What the middle tier presents is a ticket
it obtained FOR THIS SERVICE by Kerberos delegation, and the ticket says how:

* `S4U_DELEGATION_INFO` in its PAC (S4U2Proxy). The last transited service
  must be the requester (`kerberosChainProblem()`, `0060`, every mode); the
  ones before it are `delegates`; S is the requester's application (D3).
* `FORWARDED` (bought with a forwarded TGT). The requester must carry
  `krb5TrustedForDelegation` (`0061`).
* Neither: refused in every mode (D2, `0059`).

**Protocol transition is not read off the ticket.** An S4U2Proxy ticket looks
the same whether its evidence came from S4U2Self or from a real sign-in,
because this KDC writes no asserted-identity SID (S-1-18-2). The KDC's own
row on `/admin/delegation` records the S4U2Self. The ticket's plan said
"recorded as protocol transition"; that is the KDC's row, not this one.

**THE ASYNCHRONOUS BOUNDARY.** Accepting a ticket is asynchronous, and
`handleRst()` is synchronous for its seventy callers. So every Kerberos
token in the document is accepted FIRST:

* by the endpoint, in `prepareKerberosAt()` beside #521's
  `prepareMessageSignature()`;
* or by `handleRst()` itself, which then answers a Promise for that one
  request.

The verdicts ride on the connection (`kerberos`, keyed by the token's text),
and each seat reads its verdict synchronously. ISSUING one is asynchronous
too (the KDC encrypts). So the tail of an issue moved, unchanged, into
`finishIssue()`, which `handleRst()` reaches directly or after
`issueKerberos()` resolves. `stsEndpointNow()` serves a Promise by calling
itself with the answer in hand.

**Accepting spends the token** (the acceptor's replay claim), whatever is
decided after. An AP-REQ is good once anywhere.

**CELLS: SERVED WHERE IT ARRIVES.** The ticket's client is only inside the
encrypted ticket and Authenticator, so there is no name to read unverified.
Accepting the token to read one would spend it, and the home cell would then
refuse the relayed request as a replay. `homeNameOf()` answers ''. The ticket
said "placed by its cname"; that cannot be built.

**ISSUED** (`issueKerberos()`):

* The target is the AppliesTo's application's SPN (`appliesToApplication()`
  answers an identifier; the entry is read for its SPN).
* `delegates`, mapped to `SPN@REALM` or the identifier (D4), are
  S4U_DELEGATION_INFO's transited services.
* The proof key is the Authenticator's subkey, as `wst:BinarySecret`, over TLS
  only (D5, `0063`).
* `wst:Forwardable` asks for a forwardable ticket (the KDC drops it for a
  protected person).
* `wst:Delegatable` asks for a forwarded TGT in the Authenticator (D7), only
  to a target trusted for it (`0065`).
* The Lifetime is the Authenticator's window. A target in another realm is
  `krb5_tokens.ts`'s trust walk (D8).

**A SIGNATURE WITH THE TOKEN'S SESSION KEY** (D7, `kerberosSignature()`) is
`messageSignature()`'s other branch. When the reading's key reference is a
Kerberos token, the token is the credential (`kerberosCredential()`) and the
HMAC must verify with its key (`crypto.verifyWsSecurityHmac()`). The signed
parts and the Timestamp are checked by `signedPartsProblem()`, which the X.509
branch now shares. There is nothing to prepare: replay is the token's.

**Validate** of a Kerberos token answers the acceptor's verdict (`0068`).
**Renew** and **Cancel** of one are refused (`0067`).

Settings: `wstrust.acceptKerberos` (on) and `wstrust.issueKerberos` (off).
`tests/kerberos_tokens.js` holds all of it in process, and
`tests/protocol/sts_kerberos_tokens.js` over HTTP and TCP 88.

## THE MESSAGES ARE THE MODEL'S (#1579, 2026-11-10)

**`models/ws/soap.tsp`, `wstrust.tsp` and `wsfed.tsp` are the source of
every value this family and WS-Federation write, of the RST's children as
they are read, and of the order every envelope part is written in.** They
are XML messages as SAML's are, so they are written with SAML's decorators
(`../models/lib/saml_lib.tsp`) and read by the same class,
`../common/xml_model.ts`; `models/lib/saml_lib.mjs` puts them in their own
file, `models/generated/ws.json`, by the prefixes of their ids, and
`ws_model.ts` (`WsModel`) reads it beside `saml.json`.

* **The vocabularies.** The four trust namespaces (the answer echoes the
  request's; `trust14` is `ActAs`'s alone), the request types, the actions,
  the key types and a Validate's status values — each APPENDED to the
  request's trust namespace, `relative: true`, so `WsModel.relative(...)`
  is the one place one is built — the token types (`saml11Namespace` is the
  SAML 1.1 assertion namespace an older client names the type by, its
  `aliasOf` the SAML 1.1 token; `tokenTypeAsked()` reads it), the
  section 11 fault codes (`soapFault()` asks the model for the one it is
  handed, so a code it does not hold throws; the four `readOnly` are the
  ones *Every refusal names its section 11 fault code* says are not used),
  SOAP 1.1's and 1.2's fault codes, the WS-Addressing, WS-Policy and
  WS-Security namespaces, the WSS value types, and #522's delegates
  attribute. **SAML's terms are not copied**: a term that is one (the
  SAML 1.1 assertion namespace, a WSS value type that is the JWT token
  type) is written as that PROPERTY (`IyaSts.Saml11.Namespaces.assertion`),
  the generated term carries `same`, and the URI is in the model once.
  `PreviousSession` is now a term of `saml2.authnContext`, where it belongs.
* **The RST, as it is read.** Every child, `read` for those the code acts
  on. `anotherPartys` marks the five that hold somebody else's token —
  `NOT_A_CREDENTIAL` is that list — and `inSignedBody` the ones #521 requires
  inside a signed Body — `RST_PARTS` is the RST and that list, in the order
  `0046`'s sentence names them. Each is still FOUND by its local name in the
  whole document, by the code, for the reason this file opens with.
* **The envelopes, as they are written.** `envelope()` is the one writer
  of a SOAP envelope (`soapFault()` and `receiverFault()` hand it their
  Body), its Header and Body joined by `WsModel.children()`, and so are the
  Fault of each SOAP version, the RSTR collection, the RSTR — its parts in
  THIS ENDPOINT'S order, because the schema makes it a sequence of `xs:any`
  — its RequestedSecurityToken (a SAML 2.0 or 1.1 assertion told apart by
  namespace, an xenc:EncryptedData, a BinarySecurityToken), the proof
  token, the AppliesTo, the Lifetime, the two references and the Status.
  `WsModel.hold()` checks every envelope as it goes out — the assertion
  inside against SAML's own model — logs a gap under **STS-WSTRUST-0071**,
  and sends it unchanged.

**What `/sts` serves as metadata, stated in the model**: `GET /sts/metadata`
is WSDL 1.1 with WS-SecurityPolicy (#958), built by `wstrust_metadata.ts`
from the same terms and flags the endpoint accepts, beside the capability
document and `POST /sts/mex` (*THE METADATA*, at the top). `GET /sts` still
answers text and
`GET /sts/cert` the certificate. No KET or BatchIssue of its own: a
request type that is not Renew, Validate or Cancel is answered as an Issue,
as it always was.

**Byte for byte**: `tests/ws_model_wire.js` recorded `/sts` and `/wsfed`
before the switch — every operation in each trust version on both SOAP
versions, each refusal, WS-Federation's metadata, sign-in, refusals and
sign-outs, in a development and a product realm — three runs identical, and
the switched tree answers the same record, with every hold of the run heard
and silent. `tests/model_ws.js` holds the build's refusals, no URI, fault
code or list of the two directories written outside the model, the readers
and writers, and every recorded envelope held with nothing to say.

**What stays in code, and why.** XML parsing (`helpers.firstByLocal()`,
local names with the namespace ignored), canonicalisation, signing and
every WS-Security signature check (`../common/crypto.js`). XML Encryption
of a WS-Trust message is `ws_encryption.ts`, which calls `crypto.js`.
Everything that needs state: a credential's verification, the delegation
policy, a registered AppliesTo, the lifetime's clamp, a Kerberos token's
acceptance. The Kerberos Token Profile's token and value types are
`../kerberos/krb5_tokens.ts`'s. The text inside a part — a token, an
address, a reason — is written where its value is, inside a part the model
orders. **`Forwardable` and `Delegatable` (#658) are signed parts too** (rcbj,
#1579): they are read off the whole document like every other part, so
they are `inSignedBody` and in `RST_PARTS`, and a signed request carrying
either outside its signed Body is `STS-WSTRUST-0046`. Until then a copy in a
header asked for a forwardable ticket, or a forwarded TGT, nobody signed for.
**Both are read as xs:boolean** (rcbj, #1579, 2026-11-11): `true` or `1`
is true, `false` or `0` false, and an absent `Forwardable` is true. Until
then `<wst:Delegatable>1</wst:Delegatable>` read as false and
`<wst:Forwardable>0</wst:Forwardable>` as true.

## POST-QUANTUM ON EVERY LEG (#2601, 2026-12-10)

**Nothing here turns post-quantum by a setting; a KEY does.** A person's or
an application's message-signing certificate may be ML-DSA
(`tls_client_certificates.js`' `MESSAGE_SIGNING_KEY_ALGS`; a `tls-client`
certificate still may not, `STS-PKI-0169`), and the request signature is
verified by the same `crypto.js` path as RSA and EC. An application's
decryption key may be ML-KEM (`pki.APPLICATION_ENCRYPTION_KEY_ALGS`; any other
holder's encryption key may not, `STS-PKI-0192`). A response is signed with
the realm's XML signer whatever its algorithm: `prepareWsSecurityMessageSignature()`
takes a post-quantum, non-stateful `SIG_METHODS` entry and signs through
`pqSignBytes()`; **the old "a post-quantum signer has no certificate" `0086`
is gone** because `hybrid-groups` gives that signer one. A response recipient
whose certificate is ML-KEM is encapsulated to by `crypto.encryptElement()`.

**`ws_encryption.ts`' `recipientHandles()` reads a `dsig11:DEREncodedKeyValue`**
as a `pk:` handle (`crypto.wssKeyValueHandle()`, raw or SPKI), because that is
how the debugger's engine names an ML-KEM recipient, and
`wssCertificateHandles()` gives an ML-KEM certificate the same handle.

**The WSDL still advertises only classical suites**: WS-SecurityPolicy has no
post-quantum suite, and `wstrust_metadata.acceptsCiphertext` still asks about
the realm's RSA key. A post-quantum client is configured out of band.
**An ML-DSA requester certificate is never an encryption recipient** — it
cannot encrypt — so a post-quantum requester's answer is encrypted to
`wstrustEncryptionCertificate` or a `responseRecipientXPath` recipient.
`tests/wstrust_saml_pqc.js` covers every leg.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`WsTrustProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## A DELEGATED TOKEN IS READ FROM WHAT ITS SIGNATURE COVERED (2026-12-22)

`delegatedSubject()` takes the subject, the token's id, its audiences and its
delegates from the assertion the verifier returned, not from a second search
of the request. The search found an unsigned element placed ahead of the
signed one, and named somebody the issuer had not. `trustNsFor()` answers in
a trust namespace this STS knows, and never in one a request made up.

**NOBODY ASKED is `auth.kind === 'none'`, never the name `anonymous`**: a
person may be called that, and their Renew was issued about whoever its
RenewTarget named. A Renew with no credential (development only) is decided as
an unauthenticated subject, as its comment always said. **No application signs
in here**, whatever it presented: its client secret, assertion and JWT started
a browser session. **A refused attempt is recorded under the requester's own
UsernameToken** and never one inside an OnBehalfOf or a target.
**Left as it was**: wrong client secrets have no failure limit of their own,
and the person's (`websecurity.ts`) is read before a guess and counted after.

## Guesses at a client secret (2026-12-23)

`applicationSecretCredential()` asks and counts the `wstrust` door a person's
password has (`STS-WSTRUST-0070`). It is synchronous from the question to the
count, so guesses sent together each see the last.
`tests/wstrust_client_secret_limit.js`.

## A subject nothing here verified, and the tokens issued about it (2026-12-30)

**A token issued about somebody no verified token or credential names says so**,
because this realm's signature is what every other door believes. Development
takes a token inside `OnBehalfOf`, `ActAs` or `RenewTarget`, or as the
requester's own credential, that did not verify. `unverified` travels from
where it was read (`delegatedSubject()`, `readOwnJwt()`, `authenticate()`) to
the builders:

* **a JWT** has the claim `sts_unverified_subject`, the token endpoint's own;
* **a SAML 2.0 or 1.1 assertion** has an attribute of that name, value `true`,
  as an ActAs chain has `delegates` (#522). An attribute, because a relying
  party ignores one it does not know. A Condition must be refused by whoever
  does not know it, and `<Advice>` this service neither writes nor reads.
  `saml/assertion_subject.ts` `unverified()` is the one reader;
* **a Kerberos ticket** has nowhere to say it, so none is issued
  (`STS-WSTRUST-0095`).

**A token that verifies and carries the mark is unverified too**, so a further
hop keeps it. A name read beside a signed assertion and not from it is
unverified. **No browser session starts** on such a credential. A
UsernameToken is the development password check, and is as it was.

**Who reads it**: the token endpoint's grants and exchange, GNAP's user
assertion, UMA's claim token, the wallet sign-in's issued credentials
(`vc_issued.ts`), and a federation's assertion consumer (`STS-FED-0301`). A
new door that takes an assertion or a JWT of this service owes the question.
`tests/unverified_subject_other_doors.js`.

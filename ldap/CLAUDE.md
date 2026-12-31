# ldap/

An embedded LDAP v3 directory (RFC 4511) on raw TCP 389 and, over TLS, on raw TCP
636 as LDAPS. One file — and it is the largest module in the service, because the
directory is also the STORE for four other things: people, groups, applications
(`../common/applications.js`) and the SPIFFE registry (`../spiffe/spiffe_registry.ts`).

**It is built on the `node-ldapjs` SUBMODULE and the library is not patched.** See
*node-ldapjs is a SUBMODULE, it is nested, and it is changed only in the fork*,
below, for the submodule's placement rules, which have already cost something
three times.

**These names are modelled in TypeSpec in `models/directory/` (#1390).** Every
object's table is written there and generated for the service, and so are the
spelling lists (`STANDARD_NAMES`, `OWN_NAMES`, `SECRET_ATTRIBUTES`), from
`models/directory/names.tsp` into the `directory.names.json` this module reads
through `ModelTables.names()`.
The directory still enforces nothing; a module reads an entry through its domain
concept (`common/domain_map.ts`), and this module, the store itself, reads raw
attributes (`models/CLAUDE.md`).

**636 RE-KEYS WHEN THE LISTENER CERTIFICATE IS RE-ISSUED (2026-09-21)** — `rekeyLdaps()`,
registered on `tls_server.onServerCertificateChange()`, runs at bind and again after
every `build-root`; before that a replaced Root left 636 on a dead chain until a
restart. `tls/CLAUDE.md` (*The sockets this module does not hold*) has the account.

`ldap_server.js` starts **two** of those listeners — plain 389 and LDAPS 636 — and
they are published SEPARATELY (`listening`/`listenError`, and a `tls` object with its
own `listening`/`error`) because they bind independently and "389 is up and 636 is
not" is the ordinary outcome of a host run, which is not root. One flag could only
report one of them, and the direction it would get wrong is the expensive one: a page
saying no client can connect while LDAPS is answering. Note what LDAPS is NOT: it is
not an option on the plain server. ldapjs decides between a `net.Server` and a
`tls.Server` at CONSTRUCTION, so there is a second server object, handlers are
registered per instance, and the `server` most of that file registers against is a
FAN-OUT over the eight operations plus unbind rather than a server — see the comment
above it before adding an operation. `listen`, `close` and `address` are deliberately
not fanned out. There is no StartTLS to add instead: it is an extended operation,
ldapjs implements none, and this repository does not patch that submodule.

**Both listeners are started from `listen()` in `server.js`, not at require
time** — requiring this module registers its HTTP views (the eight
`/admin/ldap/*` pages) like everything else, but binding a port can fail, and a
`require` that throws takes the whole service down where a route cannot. A
failure to bind is RECORDED rather than thrown, and published (`listening` /
`listenError` on `GET /admin/ldap/service`), because the HTTP view answers 200
either way and there is otherwise no way to tell a running listener from one
whose port was already taken — by the host's own slapd, or by a second copy of
this service. The root `CLAUDE.md`'s *Socket owners start their listeners
from `listen()`* is the rule this is an instance of.

---

6. **`ldap_server.js` must stay after `admin.js` AND after `tls_server.js`, and it
   INVERTS a dependency the same way `helpers.js` does.** The second half of that is
   new and is a plain require rather than an inversion: it serves `tls_server.js`'s
   server certificate and key on 636, and neither thing that forces an inversion
   applies — that module knows nothing about this one, so there is no cycle, and its
   routes (`/tls*`) collide with nothing here. What the require DOES do is pull those
   routes into the express router at that point, so the require order
   (`common/protocol_stack.ts`) loads `./tls_server` BEFORE `./ldap_server` to
   keep "the require order is the route order" true rather than a fiction node
   quietly corrects. It changes no output —
   `/admin/sts-metadata` sorts its rows by path within a group. Its embedded directory grows an entry under
   `ou=users` for anybody who authenticates through any of the families here, and
   `admin_stats.recordAuthentication()` is already the single funnel all of them
   pass at the moment a credential is ACCEPTED — so one observer there is one place
   and not sixteen. **A verified TLS client certificate is one of them and is the
   odd one: its identity is not a name but a DN**, so its entry is named from the
   subject's CN (or the leaf RDN where there is none), every other RDN of the
   subject becomes an attribute, and the issuer, serial, validity and fingerprint go
   on beside them as `x509*` attributes that are this service's own names and not
   schema. `certificatePlan()` carries the placement rules and what they cost.

   **A DECENTRALIZED IDENTIFIER is the THIRD shape and A SPIFFE IDENTITY IS THE
   FOURTH; there is one plan per shape** — `certificatePlan()`, `didPlan()`,
   `spiffePlan()`, `namePlan()`, chosen in `autoCreateUser()` and decided in
   each. A DID is neither a DN nor a name but
   one long opaque string, so its entry is named by a DIGEST of it —
   `uid=did-<12 hex>,ou=users` — with the identifier whole on the entry as
   `didSubject` and its method as `didMethod`. Written out, a `did:jwk` is a DN
   of several hundred characters of key material; given a container of its own,
   `ou=dids`, it would sit outside `populateVcAttributes()`'s sweep and
   `/admin/groups`, which both walk `ou=users`. **On those entries the `uid` is
   NOT the identity**, which is the one thing that does not generalise from the
   other two plans: `didSubject` is, `locateEntry()` finds the entry by it (the
   same way it finds a certificate's by `x509subject`), and `personaKeyOf()`
   invents the person FROM it — seed the persona from the digest instead and the
   startup sweep describes a different person from the one the authentication
   path already wrote.

   **A SPIFFE IDENTITY IS FILED THE SAME WAY AND FOR THE SAME REASONS, and the
   one place it differs from a DID is why it does not fold.** `spiffePlan()`
   names the entry `uid=spiffe-<12 hex>,ou=users`, puts the identifier whole on
   it as `spiffeSubject` (multi-valued) with `spiffeTrustDomain` and
   `spiffePath` beside it, and `locateEntry()` finds it by
   `entryBySpiffeSubject()` — never by rebuilding the digest, so the naming rule
   can change without orphaning anything. That lookup is the whole of "reuse the
   identity if it is already here": the same workload arriving as an X509-SVID
   at the SPIRE Server API, as an attesting agent and as a JWT-SVID at
   `ValidateJWTSVID` lands on ONE entry with one description per route.
   **It deliberately does NOT consult `existingUserEntry()`**, which is the
   opposite of what `namePlan()` does: the last segment of a SPIFFE path is
   exactly the kind of short common word (`db`, `web`, `api`) that collides with
   a person somebody signed in as, and a workload called `db` is not the DBA.
   And a workload is filed with the PEOPLE rather than under `ou=applications`,
   which is a decision: that container holds what this service was ASKED ABOUT —
   an application is the audience of a token — and a SPIFFE identity is the
   SUBJECT of one, like the TLS client certificate for a machine that already
   lands in `ou=users`.

   **AN ISSUED CERTIFICATE IS A FOURTH WAY ONTO THAT ENTRY, AND IT IS NOT AN
   AUTHENTICATION.** The three above are acceptances; this one is the trust
   domain MINTING an X509-SVID. `admin_stats.js` offers all four through the ONE
   observer slot, discriminated by `event` — `authentication`, `issuance` or
   `credential-status` — and `observeIdentity()` here is the dispatcher.
   **An absent `event` means an authentication**, deliberately, so that an older
   `admin_stats.js` behaves exactly as it did. An issuance goes through
   `autoCreateUser()` like everything else (one creation path, or the fold
   `createUser()`'s header protects is undone from a fifth door) and then
   `applySpiffeCertificate()` writes the certificate. A `credential-status`
   NEVER creates an entry: a revocation for something this directory has no
   record of issuing to is nothing to write down.

   **`applySpiffeCertificate()` WRITES THE SAME SIX `x509*` ATTRIBUTES
   `certificatePlan()` DOES, AND ASSIGNS WHERE THAT ONE APPENDS.** The same six
   on purpose — a certificate is a certificate however it arrived, and a second
   set spelt `svid*` would mean a filter written for one path silently misses
   the other. `spiffe_ca.js` reads the strings back off the certificate it has
   just issued with node's own parser and renders both DNs through the one
   `dnRfc4514()`, which is why that function now lives in `common/helpers.js`.
   The append-versus-assign difference had to happen: a renewed client
   certificate is rare and seeing both serials is the point, where an SVID is
   minted afresh at half its lifetime for as long as the workload runs, so
   appending would add six values an hour for ever — `applyVcAttributes()`'s
   second rule met in a new place. `x509svidsIssued`, `x509firstIssued` and
   `x509lastIssued` are what is left of the history; the individual serials are
   on `/admin/metrics`, where every SVID is an artifact row. A ROTATION NEEDS NO
   CODE TO LAND ON THE SAME OBJECT: `entryBySpiffeSubject()` keys on the SPIFFE
   ID and on nothing about the certificate.

   **`spiffeCredentialStatus` IS NOT A CERTIFICATE STATUS AND NOTHING READS IT
   BACK.** SPIFFE has no revocation; `applySpiffeCredentialStatus()` carries the
   whole argument and `GET /spiffe` states it as a thing this service
   deliberately does not do. The attribute records the three things in
   `spiffe_registry.js` that end an identity's ability to obtain a NEW
   credential — its LAST registration entry deleted, its agent banned, its agent
   deleted — each reversible and each reversal written the same way, so the flag
   is the current state. `spiffeRevokedAt` is never cleared, which is
   `mfaLastAuthTime`'s rule and for the same reason. **THE ENTRY IS NEVER
   REMOVED**: an identity this trust domain used to issue certificates to is
   exactly what a directory is for.

   **The three DIDs come from the Decentralized Identity endpoints, and each
   reaches the funnel at the point its own credential is accepted.**
   `subjectClaimsFrom()` in `vc_issuer.js` records the person an access token
   names — HERE and not at the two credential endpoints, because it is the single
   point that decides who a credential is about, so a batch of five proofs is one
   record and a deferred issuance is not counted twice. `buildCredentialFor()`
   records the credential's SUBJECT when it is DID-shaped, one per credential,
   because a batch is several holder keys and therefore several DIDs; the `did:`
   guard is load-bearing rather than tidy — the other two formats name their
   subject with the token's own `sub`, or with a `urn:uuid:` minted fresh per
   credential, and recording those would evict real people from a store with a
   fixed maximum to hold identifiers nothing will present again.
   `/oid4vp/response` records the holder BELOW the refusal, so a presentation
   that failed a check records nothing. (`/did/generate` recorded the did:jwk
   it minted, never this service's own did:web, until it was deleted on #594.)

   But this module requires `admin_stats.js` (it needs
   the funnel's normalisation, so `alice`, her principal in this realm's own
   Kerberos realm and a token's `urn:uuid:<entryUUID>` — or the retired
   `urn:sts:user:alice` — seed ONE entry), which means `admin_stats.js` cannot require it
   back: that is the cycle rule 2 exists for. So `admin_stats.js` offers
   `setUserObserver()` and this module fills it at require time. The observer's
   return value is ignored and a throw from it is caught — a directory must never
   be able to fail an authentication. Do not "simplify" that into a require in the
   other direction, and do not seed the entry at each authentication site instead:
   sixteen call sites means a seventeenth that is not.

   **A container it does NOT sweep, and that is the point of it.**
   `ou=applications` is `applications.js`'s store (rule 3g) and this module is
   what makes it one — `readApplication`, `writeApplication`, `allApplications`
   and `countApplications`, filled into that module's `setDirectory()` slot at
   require time, plus `GET /admin/ldap/applications`. The division is exact and worth
   keeping: THAT module owns the schema and both conversions, THIS one owns
   where the container is, how an entry is created and what the cap is.

   **AND ONE CALL IN THIS FILE PUTS TWO ENTRIES IN THAT CONTAINER.** Immediately
   after that slot is filled — the earliest moment there is somewhere to write
   to — `applications.seedInternalApplications()` seeds the two applications no
   caller will ever name, because they are surfaces of this process: the console
   at `/admin` and the management API at `/admin-api`. It is a call rather than
   two more `putEntry()` blocks in `seed()` on purpose. `seed()` builds the TREE,
   which is this file's half, while what those two entries hold is a pair of RFC
   7591 registrations, which is that module's — and it could not run in `seed()`
   anyway, thousands of lines before the slot it goes through exists.
   `applications.seedInternal` turns it off, restart-only for the same reason.

   Note
   that `writeApplication()` REPLACES rather than merging, which is the one
   place this file breaks `applyVcAttributes()`'s fill-only-what-is-absent rule
   — deliberately, because the record being written was read from that entry a
   moment ago, so merging would make it impossible ever to REMOVE a value and a
   redirect URI deleted with `ldapmodify` would come back on the next request.
   **That argument covers only the attributes the registry MODELS (#1230,
   2026-10-30)**, so only those are replaced: `save()` passes
   `applications.ownedAttributeNames()` (lower-cased base names, `;binary`
   folded away) and `withUnownedAttributes()` carries every other attribute
   of the existing entry onto the new one. Until then every sighting —
   `POST /ssf/stream`'s receiver, a SAML SP's sign-in — erased a certificate
   `add-certificate` had stored (`userCertificate;binary`), and an attribute
   an operator added with `ldapmodify`, with no audit row; a Shared Signals
   receiver authenticating by that certificate was then refused
   STS-SSF-0151. The carried attributes are on the stored entry, so the
   journal writes them with it. `tests/application_entry_unowned.js` holds it.

   **ONE ENTRY PER PERSON, AND IT IS ENFORCED AT FOUR DOORS RATHER THAN ASSUMED
   AT ONE.** Most of it was already true by accident: the funnel normalises
   `rcbj`, `rcbj@STS.MOCK`, `urn:uuid:<rcbj's entryUUID>` and the retired
   `urn:sts:user:rcbj` to one key, so every
   name-shaped family folds onto `uid=rcbj,ou=users` before this module sees
   them. What did not fold was the identity that is a DN — a certificate saying
   `CN=rcbj` became a SECOND object beside the entry `rcbj` already had, in
   either order of arrival. `existingUserEntry()` is the whole of the fix and
   BOTH plans consult it: the lookup is by the entry's own NAMING RDN VALUE and
   by any `uid` it carries, case-insensitively (the store already keys DNs
   lower-cased), scoped to entries DIRECTLY UNDER `ou=users` because placement
   is the only rule a schemaless directory cannot be lied to about. `namePlan()`
   merges a `uid` onto an entry it folds onto, since that entry was named by
   somebody else's attribute and the username was a fact nothing on it recorded.
   The other three doors are `server.add` (LDAP_ENTRY_ALREADY_EXISTS, 68, naming
   the entry that holds the name), and `createUser()`, which the console form and
   `POST /admin-api/users/create` share. **Do not add a fifth way to create an
   entry under `ou=users` without routing it through that function** — the fold
   can be undone from any door that does not.

   **A DID IS THE ONE IDENTITY THAT GENERALLY CANNOT FOLD, and where this service
   knows whose it is, it does.** A DID names nobody by itself, which is why
   `didPlan()` names its entry by a digest. But `vc_issuer.js` decides who a
   credential is about from the access token and derives the holder DID from the
   proved key in ONE call, so it passes `linkedTo` on the funnel and the
   identifier goes onto that person's entry as a `didSubject` value instead. That
   REVERSES an argument written at that call site — one wallet, several holder
   keys, "a directory that filed them all under the access token's name could not
   tell them apart" — and the reversal is sound because `didSubject` is
   multi-valued: all of them are on one entry rather than one each on several.
   Three consequences are load-bearing. `entryByDidSubject()` is consulted by the
   UNLINKED branch too, or the same DID presented later at the Verifier — where
   nothing says whose it is — creates the very entry the link avoided.
   `personaKeyOf()` prefers the DID only where the DID NAMED the entry (its uid is
   `didUid(did)`), or a folded entry would be filled from two different invented
   people. And `plan.personaKey` exists for the same reason on the way in.

   **A SECOND hook runs the other way, and it is the console that offers it.**
   `/admin/users?user=<name>` shows that user's directory object — every attribute,
   operational ones included — and `admin.js` must NOT require this module to get
   it: the require order (`common/protocol_stack.ts`) loads `admin.js` FIRST,
   so a require from there would pull
   every route this module registers into the router ahead of the console's routes, and
   `GET /admin/sts-metadata` is built by walking that router. So `admin.js` exports
   `setDirectoryReader()` and this module fills it with `objectFor()` at require
   time. `objectFor()` is given the identity key the console files a person under,
   which is the same normalised local name `autoCreateUser()` built the DN from —
   pass anything else and the two silently stop naming the same entry.

   **The console's THIRD slot is the only one that WRITES.** `admin.js` offers
   `setDirectoryWriter()` and this module fills it with `createUser()`, for the
   same route-order reason the two readers exist. It carries that function and
   NOT a way to write an arbitrary entry, so what a username may be — and the
   refusal of one already here — has one definition rather than one per surface.

   **AND SINCE 2026-09-06 THAT FUNCTION TAKES THE PERSON'S DETAILS AS WELL AS
   THEIR NAME, WHICH IS WHERE THE ONE TRAP IN THIS CHANGE IS.**
   `/admin/users/new` is a form with a box for every attribute a person here
   can carry; only the username is required, and **an empty box records NO
   VALUE**. Two options carry that: `options.attributes`, checked against
   `vc_claims.js`'s catalogue by `personAttributesFrom()` — a name that is not
   on it is REFUSED and the whole create fails, so `userPassword` cannot be
   written through the attribute door and `uid` cannot contradict the DN — and
   `options.invent`, which **defaults to TRUE so that every caller written
   before this gets exactly what it always got**.

   **THE TRAP IS THAT A PERSON IS INVENTED IN TWO PLACES AND ONLY ONE OF THEM
   IS OBVIOUS.** `applyVcAttributes()` is the one anybody would find.
   `namePlan()` is the one that bites: it puts a `cn`, `sn`, `givenName`,
   `displayName` and `mail` on the entry before `createUser()` has looked at
   its options at all. An implementation that switched off only the first would
   leave a page promising "no value is recorded" while five invented facts
   landed on every person created through it — and NOTHING WOULD LOOK WRONG,
   because the create succeeds and the fiction is visible only in an
   `ldapsearch`. `invent: false` drops both; the entry then carries its object
   classes, its `uid`, a description and what was typed.
   `tests/protocol/sts_admin_console.js` reads the entry back and asserts those
   five are absent, which is the assertion that whole change rests on.

   **IT IS NOT A PROMISE THAT THE ENTRY STAYS EMPTY**, and the page says so
   rather than leaving it to be discovered. `populateVcAttributes()` — the
   sweep behind Populate on `/admin/vc`, and the one run when a realm is
   created — fills every MISSING selected attribute on every person under
   `ou=users`, and it does not know or care which of them somebody typed. That
   is right for the sweep, whose whole job is that the directory and an issued
   credential agree; it means "no value recorded" is a statement about one
   create rather than a property of the entry.

   **AND SINCE 2026-09-06 THERE IS A SECOND WRITER, `setGroupWriter()`, WHICH
   IS `admin.js`'s TWELFTH SLOT.** It carries `createGroup()` and
   `addGroupMember()` — what `createUser()` is to a person, for a group — and
   it exists because until that day there was no by-hand door onto a group at
   all: `/admin/groups` and `/admin-api/groups` were both READS, so the only
   two ways to put a group in this directory were an `ldapadd` on the socket
   and `POST /scim/v2/Groups`. Rule 7 could not have caught that; a parity
   check is satisfied when both sides are missing.

   **The reason is worth keeping**: a parity check between the console and
   the management API is SATISFIED EXACTLY WHEN BOTH SIDES ARE MISSING, so it
   reports drift and is silent about absence. What found it was a test that could not be written —
   `tests/protocol/sts_directory_bulk_load_api.js`, named "through the
   management API", two of whose three sections would have had to reach for
   SCIM.

   **IT IS A SLOT OF ITS OWN RATHER THAN A THIRD ARGUMENT TO
   `setDirectoryWriter()`.** That one carries ONE function and every caller of
   it means "put a person in the directory"; widening it would have been a
   change to a slot four callers already fill correctly, to add something none
   of them wants.

   **SCIM STILL HAS ITS OWN GROUP INGRESS AND IS NOT ROUTED THROUGH
   `createGroup()`**, which is the one place this pair differs from the person
   half. That handler is SCIMMY-shaped — handed a resource, throwing
   `SCIMMY.Types.Error` with a `scimType`, and serving PUT and PATCH as well as
   a create — so making it call this one would mean `createGroup()` growing an
   update mode and a second error vocabulary. What the two SHARE is the part
   that could disagree: `groupDnFor()`, `nameUsableInDn()` and
   `writeGroupEntry()`. They agree about the store because they are the same
   three calls, not because anybody remembered to keep them in step.

   **TWO THINGS `addGroupMember()` DELIBERATELY DOES NOT DO**, and each is a
   rule stated elsewhere in this service that doing it would contradict. (A
   third, not refusing a member that names nothing, ended on 2026-11-10: see
   `membersNamingNothing()` below.)
   It does not write `memberOf` onto the person ITSELF — since #1622 the
   group's write does, for every door alike (*The back-links*, below), and a
   door writing it as well would be a second definition of one fact.
   And it does not nest-expand, because nothing in this service walks a group
   tree and a function that flattened on the way in would claim a feature that
   is not here. **It is idempotent**, which is `admin_rbac.js`'s `grant()`
   rule: a script that adds on every run must not fail on its second one.

   **`createGroup()` CREATES AN EMPTY GROUP AND RFC 4519 SAYS IT SHOULD NOT.**
   `member` is MUST on `groupOfNames` and `/admin/groups`'s own note says a
   real directory refuses one. This creates it anyway when no member is named,
   for one reason: SCIM already does, and a console stricter than SCIM about
   the same store would be two doors disagreeing about what this directory
   holds.

   **A THIRD hook is the same direction as the second, and there is one rule it
   carries that is not obvious from the code.** `/admin/groups` lists this
   directory's groups and drills into one; `admin.js` offers `setGroupReader()`
   and this module fills it with `groupsFor()`, for exactly the route-order reason
   above. What that function decides — and what must not be reimplemented in
   `admin.js`, which renders and decides nothing — is **what counts as a group**,
   and it is two rules rather than one: an entry UNDER `ou=groups`, or an entry
   carrying a group `objectClass` wherever it sits. Both, because the directory is
   schemaless and a client can `add` a `groupOfNames` under `ou=users` or an entry
   with no `objectClass` at all under the groups container; either rule alone
   answers for one of those and silently loses the other, so each row says which
   rule caught it. The three disagreements it reports are the point of the page and
   none of them is a defect to fix: a **dangling** member (this directory does not
   do referential integrity before 2026-11-10, so an older store may hold one;
   since then a write may not add one and a delete takes its DN out of every
   group), a member that is
   and a member that is
   itself a **group** (nesting is shown, never expanded — nothing here walks it).
   The third, an entry whose own `memberOf` named a group that did not list it
   back (the *Claimed* column), went with #1622: such a value is no
   membership and grants nothing (rcbj, 2026-12-19). Note
   also that `memberUid` holds a bare name where `member` and `uniqueMember` hold a
   DN — resolving the three alike is how every `posixGroup` member gets reported as
   dangling.

   **A FOURTH HOOK POINTS AT `vc_claims.js` and it writes rather than reads.**
   `/admin/vc` chooses which LDAP attributes an issued Verifiable Credential
   carries, so those attributes have to exist on people: this module fills
   `vcClaims.setDirectory()` with `vcAttributesFor()` (one person's attributes, for
   a claim value) and `populateVcAttributes()` (the sweep). The sweep runs when the
   selection changes, when an entry is created, when a returning person
   authenticates, and once at startup. Three rules in it are load-bearing —
   it fills only what is ABSENT (so an operator's `ldapmodify` and the seeded
   people's own names survive), it writes ONE value rather than appending (or an
   entry accumulates a birthdate per sign-in), and it walks entries UNDER
   `ou=users` only rather than everything carrying a `person` objectClass, because
   this directory is schemaless and a client can put that class on a group.
   Auto-created entries also take their `cn`, `sn`, `givenName`, `displayName` and
   `mail` from the invented persona now rather than from the login name — those
   are attributes a credential asserts, and `given_name: "dave"` taught a wallet
   nothing — while the `uid` and the DN stay the login name, which is the identity.

   **HOW SOMEBODY AUTHENTICATED IS WRITTEN ONTO THE ENTRY THEY ALREADY HAVE,
   and that is what a WebAuthn SECOND FACTOR adds to this directory.** The two
   roles land differently and neither needs a call site of its own:
   passwordless WebAuthn is an authentication, so it reaches the funnel and
   `autoCreateUser()` creates the entry exactly as a password sign-in does; a
   second factor authenticates nobody new — the person is the one the password
   step named — so it creates nothing and `applyAuthenticationFactors()` writes
   a FLAG on the entry that exists. It reads the `amr`/`acr` that
   `recordAuthentication()` now passes through on the observer, beside
   `certificate`, and writes three of this service's own attribute names:
   `authnMethod` (every RFC 8176 method ever used here, APPENDED),
   `mfaAuthenticated` (TRUE/FALSE for the MOST RECENT authentication,
   ASSIGNED — appending would accumulate one value per sign-in, the trap
   `applyVcAttributes()`'s second rule is about) and `mfaLastAuthTime` (when
   multi-factor last happened, never cleared). Two rules: NOTHING IS WRITTEN
   WHERE NOTHING WAS STATED, because most families here set no `amr` at all and
   `mfaAuthenticated: FALSE` on everybody would turn "never told" into
   "checked, and it was one factor"; and TWO FACTORS MEANS TWO, so a
   passwordless `["hwk"]` is FALSE.

   **A GROUP HERE GRANTS NOTHING, WITH EXACTLY THREE EXCEPTIONS**, and both
   *pages
   say so where a reader will see it. The exceptions are `cn=admin-read`,
   `cn=admin-write` and `cn=security-admin` (`admin.readGroup`,
   `admin.writeGroup`, `admin.securityGroup`), which decide who may
   use the ADMIN CONSOLE — the SIXTH slot below is what carries this module's
   group functions to `admin-ui/admin_rbac.ts` so that they can. Even those
   three grant nothing outside `/admin`: no token, assertion, ticket, PAC or
   credential
   is changed by being in one, and every protocol endpoint answers a member
   exactly as it answers anybody else. The general sentence is what matters and
   is why it is qualified rather than dropped everywhere it appears. No
   endpoint reads a group and nothing decides anything on one. The same is
   true of those three authentication-factor attributes, and of them it is true
   twice over — nothing reads them back and no token carries them either. On a
   service that, in development mode, authenticates nobody it could hardly be
   otherwise — but a console
   that listed groups beside the tokens page without saying it would let somebody
   conclude that adding a user to `cn=directory-admins` changed what their token
   could do.

   **A SIXTH HOOK IS THE FIRST THAT HANDS OVER A WRITER.** `admin_rbac.js`
   decides who may use `/admin`, out of three ordinary groups in this directory,
   and this module fills its `setDirectory()` slot at require time with
   `groupsOfUser`, `readGroupEntry`, `writeGroupEntry`, `groupDnFor`,
   `normalizeDn`, `existingUserEntry`, `usernameOfEntry`, `nameUsableInDn`,
   `allPersons` and the two container DNs. Same route-order reason as the five
   above: a require of THIS module from there would pull every `/admin/ldap/*` route
   ahead of every `/admin` one.

   What crosses is this module's own FUNCTIONS and not a copy of its rules, the
   same division the five keep — which is the whole point of the arrangement: a
   role granted on `/admin/rbac`, one granted by `POST /admin-api/rbac/grant`,
   one granted with an `ldapmodify` and one granted by a SCIM PATCH all end in
   `writeGroupEntry()` and leave the IDENTICAL entry. A membership store of the
   console's own would have been a second answer to "is alice an admin" that no
   directory client could see. `writeGroupEntry()` grew an `origin` argument for
   it, defaulting to `scim` so the call site that predates the parameter says
   what it always meant.

   It is ONE object where the console's own slots are five separate functions,
   and the concern stated over there — a filler installing only half of it would
   silently disable the other half — is answered rather than ignored:
   `setDirectory()` checks every member and refuses a partial object with an
   error naming what was missing.

   **A TOKEN DOES CARRY A GROUP NOW, WHICH IS A DIFFERENT SENTENCE** — see rule
   3d-ii and `groups.claim`, which is ON by default. `groupsOfUser()` here is
   what answers it, filled into `group_claims.js`'s `setDirectory()` slot at
   require time beside the four hooks above; it is the FIFTH and the same shape
   as the fourth. Do not merge the two sentences back together: carrying a fact
   is not acting on it, and no Kerberos PAC carries a group either way.


---

## A DIRECTORY PER TRUST REALM, BEHIND ONE SOCKET

Since 2026-08-25 the directory is **per realm** — and since later the same day
it is a **STORE per realm**, not a subtree of one store. **Since 2026-09-18 each
realm's tree is rooted at its own DNS DOMAIN** (`common/realms.js`), the RFC
2247 mapping of it, so a realm is a naming context of its own rather than a
branch of the default realm's:

```
dc=example,dc=com                    the DEFAULT realm      (ROOT_DN, global.domain)
  ou=users, ou=groups, ou=applications, ou=federations, ou=spiffe
dc=acme,dc=example,dc=com            the realm `acme`, created with no domain
dc=iyasec,dc=io                      a realm whose domain is iyasec.io
dc=dev,dc=iyasec,dc=io               a realm whose domain is dev.iyasec.io
```

A realm created with no domain is `<id>.<global.domain>`, which is exactly the
`dc=<id>` beneath the default realm's base every realm had before. **A domain
inside another realm's is allowed** (rcbj's decision, Active Directory's child
domain): `realmFor()` gives a DN to the realm with the DEEPEST base containing
it, and each realm's entries are in its own store, so a subtree search from
`dc=iyasec,dc=io` cannot return `dc=dev,dc=iyasec,dc=io`'s entries. The root
DSE publishes every realm's base, and a DN in none of them is refused by
`inNamingContext()`, which replaced `isUnder(dn, ROOT_DN)` in every handler.
`tests/realm_domain.js` holds all of it.

**AND FOR A DAY EVERY LDAP OPERATION ON A REALM'S DN WENT TO THE DEFAULT REALM
(2026-09-17 to 2026-09-18).** #74 added a second `function inRealmOf(id, fn)`
near the foot of `ldap_server.js` for the cache descriptors; a function
declaration is hoisted, so it replaced the socket's `inRealmOf(dn, fn)` for the
whole file, looked every DN up as a realm id, found none and ran the handler in
the default realm — a search, bind, add or modify naming another realm's tree
was answered `noSuchObject` from the wrong store. Nothing failed:
`crl_directory_publication.js` publishes with the realm already ambient, and no
other file searched a realm's DN in development mode. It is `inRealmById()` now.
**Two top-level functions of one name in this 16,000-line file are silent**,
which is worth a `grep -o '^function [A-Za-z0-9_]*' | sort | uniq -d` before
adding one.

`ROOT_DN` is the DEFAULT realm's base and never changes. `baseDn()` is what the
**ambient realm** owns, and the container accessors — `usersDn()`,
`groupsDn()`, `applicationsDn()`, `federationsDn()`, `spiffeEntriesDn()`,
`spiffeAgentsDn()`, and the ones added for later containers — are built from
it. They were `const` strings until that
date; **every one of them is a function now**, and the exports changed with them,
so a consumer that still reads `directory.USERS_DN` gets `undefined` rather than
quietly reading the default realm's container. That was the point of removing
them rather than leaving them beside the functions.

**WHY THE REALM IS IN THE DN.** The realm is ambient, in an AsyncLocalStorage
that `app.js`'s first middleware enters — and that middleware runs on an HTTP
request. **LDAP has no HTTP request.** An `ldapsearch` arrives on 389 carrying a
bind DN and a base DN and nothing else: no path, no header, nowhere to put a
realm segment. If the partition were a Map per realm selected by an ambient
value, an LDAP client could never reach any realm but the default one, and a
realm that exists over HTTP and not over LDAP is exactly the half-truth this
service is supposed to make impossible. Putting it in the DN is what makes
`ldapsearch -b "dc=acme,dc=example,dc=com"` mean what it says. A listener per
realm would isolate as well and would cost the thing the feature is for: a port
is bound when the process starts, so realms would stop being creatable at
runtime.

**THE BASE IS DERIVED FROM THE REALM'S DOMAIN AND IS NOT A SETTING.** It was
derived from the realm ID beneath a restart-only `ldap.baseDn` until 2026-09-18,
when `global.domain` replaced that setting and every realm got a domain of its
own, fixed at creation and unique among realms (`realms.baseDnOf()`, the one
place a realm becomes a DN). A base configurable apart from the domain would be
a second answer to one question, and would let two realms name one tree.

**THE SUBTREE IS BUILT WHEN THE REALM IS.** Every other per-realm store in this
service is built lazily by `realms.keyed()`, which works because every one of
them is reached through a request that has already entered the realm. This one
is not — "first touch" can be an `ldapsearch` for a base DN — so `realms.onCreate()`
was added to `realms.js` for this and has one caller. It runs the SAME `seed()`
inside the realm: the containers and — in development mode, since product mode
seeds no demonstration data — the bind account, alice, bob, carol and the two
groups, under the realm's own base. A realm is a whole logical copy of this
service, and one whose `ldapsearch` taught less than the default's would not be.
`realms.onRemove()` purges the subtree, for the reason every other store purges.
**Not for a realm that REPLICATED** (2026-10-27): the builder's third
argument says where the realm came from, and one another process made has
its subtree on the way in the same change log, so seeding it here raced
those rows (STS-STORE-0052 per entry on every replica, and a write on the
losing copy lost). The builder's own comment and `persistence/CLAUDE.md`
carry it; `tests/realm_replicated_seed.js` holds it.

### `const entries = realms.map()`, and why it is not a subtree of one Map

**THE STORE IS PER REALM, SO THE ISOLATION IS AN INVARIANT RATHER THAN A RULE.**
`entries` is the AMBIENT realm's Map: `getEntry()` in `acme` cannot return the
default realm's entry, because it is not in the Map it is reading. Nothing has
to remember to check.

It was a subtree of one Map for two days, and the two days are the argument.
With one Map the isolation was a rule every reader had to apply, and a rule
applied at fifty call sites is a rule that will be missed. It was missed twice:

* **The walk.** `allGroupEntries()` walked the whole Map and asked
  `groupRuleFor()` about each entry, and that predicate answers `objectClass`
  for anything carrying a group class **wherever it sits** — deliberate, so a
  group somebody put outside `ou=groups` still counts. Generous with one tree;
  with a tree per realm it meant the default realm listing `acme`'s groups as
  its own. Fixed by scoping the walk, not the predicate.
* **The lookups, which is the half that was missed after the first fix.** Every
  reader starting from a DN somebody handed in still called `getEntry()`, so the
  list on a page was right and the thing it linked to was not:
  `/realm/acme/admin/groups?group=<a default-realm DN>` rendered that group in
  full, `GET /realm/acme/scim/v2/Groups/<same DN>` answered 200, and **`DELETE`
  answered 204 and the group was gone** — a cross-realm destructive write. The
  person half never had it, because `readPerson()` guards with
  `isPersonEntry()`, which tests placement under the AMBIENT realm's
  `usersDn()`; groups guard with `groupRuleFor()`, which is placement-blind on
  purpose, so nothing about a group's own definition could have caught it.

Each was patched by hand first (`inRealm()`, `realmEntry()`) and the split then
made the patch unnecessary: those two functions are gone, and `getEntry()` is
the realm's lookup because the Map is the realm's.

**`eachEntryInRealm()` IS STILL THE CHOKE POINT AND STILL HAS TWENTY-FOUR
CALLERS**, now as a one-line wrapper over `entries.forEach()`. It is kept for
its NAME: it tells a reader at the call site that a walk here is realm-scoped,
which the bare `forEach` no longer says out loud.

**Three things are still about the whole process, and each says so:**
`totalEntries()` sums every realm's store for the `ldap.maxEntries` ceiling —
the cap is on what this process holds in memory, and n realms holding n times
the ceiling was never the intention; `hasChildren()`, a question about one DN in
the realm being asked; and the realm purge, which now deletes nothing at all
because `realms.map()` drops the whole store with the realm.

### IN A REQUEST WORKER, `entries` MAY BE A WINDOW ONTO THE STORE (#349, 2026-09-29)

**rcbj's decisions on #349**: with `ldap.workerDirectory=postgres-lru` a
request or surface worker holds `ldap/directory_window.ts` as `entries` — the
same Map shape, answering the ambient realm, with `realmMap(id)` — so not one
reader or writer in this file changed.

**SINCE #320 (rcbj, 2026-10-13) THE FRONT PROCESS DOES TOO, AND IT IS THE
DEFAULT.** `ldap.workerDirectory` gained `auto` — the window where it can work
(a postgres store, one cell), the whole directory elsewhere — and the gate in
`ldap_server.js` no longer asks whether this is a worker; the decision is
`persistence.directoryWindowWanted()`. Nothing in the window was a worker's:
the front loads this file before `persistence.start()` exactly as a worker
does. Measured on one front process with no workers (testidp's shape), 20,000
people, heap after a forced GC: 134.0 MB whole, 87.4 MB windowed. The cost is
the front's: a miss stops its event loop — every socket — for one round
trip, and a whole walk pages synchronously, which matters most where a
scheduler job or a page answered in the front walks the people. A memory,
ldif or multi-cell service is unchanged.

* **Resident**: every entry NOT strictly under a realm's `ou=users` or
  `ou=devices` (`windowedContainersOf()`), held whole — groups stay resident,
  so the group index is unchanged.
* **Windowed**: the people and devices, in a bounded LRU
  (`ldap.workerCacheEntries`); a key not held is read through the synchronous
  bridge (`common/sync_query.ts`), an absence is held too.
* **Walks** (`forEach`, `values`, `keys`, `for…of`) page through the store;
  `hasChildren()` asks it (`hasChildIn()`). Correct and O(n) in rows — the hot
  walks become indexed questions in #349's phase 5.
  **`hasChild` asks for a CHILD since #636 (2026-10-14)**, `parent_key =
  key` on the `(realm, parent_key, dn_key)` index. It asked for a
  descendant by the suffix comparison `page()` uses, which no index
  narrows, and for a LEAF — every person an LDAP delete or rename or
  `deletePerson()` asks about — `LIMIT 1` was never met, so the database
  read the realm's every key, synchronously, on the request: past the
  bridge's 2 s at 6.4M people. The answers agree on every tree this
  service writes (an add needs its parent; a non-leaf is neither deleted
  nor renamed); `persistence/directory_queries.js` says what an orphan
  written by hand would do. `tests/device_lookups_windowed.js` A5.
* **Writes stay local and are PINNED until flushed.** What changed is found by
  comparing each candidate's JSON with its BASE — the JSON it had when loaded
  or last written, kept for held entries only, and the base of the store's
  three-way merge. The candidates are what was set or deleted, what was HANDED
  OUT since the last flush (an in-place edit with no `touchDirectory()` DN is
  still found), what the journal names, and — for a write that named nothing —
  everything held plus every EVICTED entry a caller still holds (a WeakRef).
  A handed-out entry is a proxy, so that in-place edit also notes the DN on
  the request's write record (#1590); a nested `attributes.cn.push` does
  not, and is invisible to the record unless `touchDirectory(dn)` or
  `write()` ran as well. A value the store dropped is kept out of the base,
  so an identical retry is sent again.
  A digest could say "changed" and could not be that base, which is why #343's
  digest is not used here.
* **The journal's keys are LOOKED UP, never scanned for (#612, 2026-10-13).**
  `collect(named)` — every flush — probes `realm\nkey` in the LRU and the
  ghost map for each named key and each realm in `realmsHeld` (every
  insertion goes through `put()`), O(|named| x realms). It used to walk
  every LRU key and every ghost; a ghost is made on each eviction and left
  only when the `FinalizationRegistry` ran, so a 200K bulk load's flush grew
  with uptime — 7.4 s of a 15.6 s profile, the add rate halved in 33K adds.
  A ghost whose `WeakRef` is empty is dropped wherever it is met. Only
  `collect(null)` (a write naming nothing, a realm change, a failed
  whole-walk flush) still walks both, by definition — **so a hot writer
  must name its DN (#754, 2026-10-20)**: the LDAP modify handler and
  `addValues()` (the consent every authorization records) did not, and
  under a password load and a sign-in load each flush serialised every
  entry the window held, about a tenth of a request worker and growing as
  the window filled. `tests/sustained_load_costs.js` section A counts what a
  flush serialises after each; the other per-write
  walks are of `dirty`, bounded by one flush's changes. The answer is the
  walk's except in ORDER, which nothing reads (the postgres driver sorts by
  key). Section L of the test counts the walks and compares with the old.
* **A row another process wrote** is `forgetEntry()`-ed (read again next
  time) unless the key is busy here, in which case this process's own flush
  goes first and the store merges.
* **The identity register is NOT a whole directory's any more** (#613,
  2026-10-13; rcbj's 2026-09-29 rule that it was is reversed by the issue).
  `replaceRealm()` filled it from the store in a windowed worker, a page of
  NAMES at a time through the synchronous bridge, and that pass is gone
  (*Restoring*, below). **Since #618 phase 2 (2026-10-14) neither
  `forgetEntry()` nor `applyEntry()` notes a person another process made**:
  that note cost every other process a journalled `admin_stats.users` row
  and, past `MAX_USERS`, a journalled eviction and a `usersForgotten` bump
  for every add anywhere (about 3 of the 9.7 change rows an LDAP add wrote
  on 8081). The register is `merge: 'own'`, so the CREATING process's
  `created` record reaches every other process through the fan-in
  (`everyUserRecord()`), and `/admin/users` lists the directory's people
  itself (#610). Section K of the test compares the two modes: the same
  register, with neither a restored nor a replicated person in either;
  `tests/change_rows_per_add.js` counts the rows.
* **The hooks** use `adopt()` (a row the store holds, not a write) in
  `applyEntry()` and `replaceRealm()`, `forget()` in `removeEntry()`;
  `undo()` in `restoreLocal()`, which replaces a change waiting for the
  flush where `adopt()` keeps it (#1590, `persistence/CLAUDE.md`);
  `realmEntries()` and `entryAt()` answer the RESIDENT half only, so the write
  shadow never holds a windowed key; `storedFromRow()` is the one construction
  of a stored entry from a row.
* **`size`** is resident + the store's count when first asked + this process's
  own net: a change detector beside `directoryVersion`, not a cap.
* **`ldap.maxEntries` is a PER-REALM cap on the STORE in a windowed worker**
  (rcbj): `cappedEntries()` asks the window's `capCount()` — the realm's rows
  counted by the store at most ten seconds ago (a counter row read since
  #618), plus this process's net since.
  Everywhere else it is `totalEntries()`, what the process holds, as before.
* **The walks that can say what they want do** (phase 5), and each is the old
  walk outside a windowed worker:
  - `eachResidentEntry()` for a filter that cannot match a person or device:
    the federations, policies, roles, PEPs and trust anchors, and SPIFFE.
  - `eachGroupEntry()` for the GROUPS (`groupsFor()`, `buildGroupIndex()`,
    `allGroupEntries()`, `membershipsNaming()`, `dropMemberships()`,
    `logBatchDangling()`): the resident entries, and the windowed
    containers' entries with a group class, asked of the store
    (`classesUnder`, the partial GIN index over `class_keys`, which holds
    an entry's group classes only since schema version 18, #618) and read
    back through the window. `groupRuleFor()` is placement-blind, so **a
    group under `ou=users` or `ou=devices` is seen**, and the membership
    lookups, the group index, the listings and a search answer as a whole
    directory does (rcbj, 2026-09-29; `tests/directory_window.js` section J
    compares the two modes).
  - `holdingAny()` and
    `holdersWithValues()` visit the holders only (`eachHolderOfAny()`);
    `personRows()` pages `ou=users` read-only; `batchHasChildren()` asks
    `hasChildren()`; `countDeviceEntries()` and `personCount()` are
    `countUnderContainer()` (#610): `recentCountUnder()`, the store's count
    of the container at most ten seconds old plus this process's own creates
    and deletes since (since #618 the store's count is a counter row the
    database keeps, `sts_ldap_counts` — `persistence/CLAUDE.md`; it was a
    `count(*)`, linear in the realm's rows, 13–15 ms for 29,303 on 8081),
    and outside a window the realm's KEYS
    walked with an `endsWith`, no entry read — still a walk, said there.
    `personCountAsync()` asks the windowed count on the read pool
    (`recentCountUnderAsync()`, the same ten seconds) for `/admin-api/users`
    and `/admin-api/mfa` (#798).
    `personNamesUpTo(limit)` reads only the first `limit` + 1 KEYS
    (`keysUnder`: key and DN, no entry read or opened; #616), and
    `personNamesUpToAsync()` asks the same asynchronously for
    `/admin-api/users` and `/admin-api/mfa`;
    `credentialTallies()` is `countHolding()` (two counter rows since #618;
    it was one `count(*) FILTER` over `attr_names`) and `holders()` per
    credential attribute, and
    `countPeopleNamed()` is `byKeys` plus one `withNames` —
    `admin-core/CLAUDE.md`, *the tiles count the directory*.
  - `windowedFind()` for an indexed question (`directory_queries.js`), each
    answer read back through the window and asked the service's own rule, the
    entries changed here and not yet written added: `existingUserEntry()`
    (`byName`, replacing the username index there), `entryByUuid()` (`byUuid`
    after a RESIDENT-only index), `entryByDidSubject()`,
    `entryBySpiffeSubject()`, `locateEntry()`'s `x509subject`, `objectFor()`'s
    `alsoNamed` (`byAttribute`), `peopleByMail()` (`byMail`),
    `peopleByFederationLink()`.
  - **`entriesByUuids()` — `entryByUuid()` for MANY values (2026-10-14)**:
    the resident index, then `withUuids`, one statement per 500 values, each
    row taken as the store answered it (`findWindowed()`'s `readOnly`, no
    `byKeys` per row). It answers the subject resolver's `namesFor()`, which
    `admin_stats.js`'s `withSubjectsResolved()` asks once for every subject
    of the held tokens and artifacts before `userKeys()`, `buildUserRows()`
    or `holdingsOf()` files them. Each of those had asked `byUuid` once per
    record — a synchronous round trip, repeated on every call for a subject
    naming nobody — so `GET /admin-api/audit` (`knownUserKeys()`) took over a
    second on a request worker and `sts_admin_closed_sets` outlived its
    watchdog in the postgres modes (`tests/subjects_resolved_together.js`).
  - `eachHolderOfAny()` for a walk that acts only on holders of an attribute
    (`withAttribute`, paged): consent, claim-source tokens, self-issued
    subjects, federation links, the back-link repair, delegation flags, a
    person attribute's holders, Kerberos key infos; `anybodyHoldsACredential()`
    asks `anyWithAttribute`.
  - **`holdersAsync(kind, attribute, names)` — the holders for a SCHEDULER
    JOB (#615)**, offered to `credentials.ts` and through `deviceStore()` to
    `devices.ts`: `DirectoryWindow.holdersAsync()` asks `withAttribute` a
    page at a time through the bridge's `queryAsync()` (the driver's
    `directoryQuery()` on the read pool) with a `setImmediate` between
    pages, and takes each row as the store answered it unless this process
    holds a newer one — no `byKeys` per row, nothing handed out; outside a
    window a walk of the realm's Map in slices of 2,000 with a yield
    between. It hands over the named attributes RAW. The Android recheck's
    markers, `stsAndroidAttestedCredential` (derived by
    `deriveAndroidMarker()` in both doors that write `stsWebauthnCredential`)
    and `stsDeviceAndroidKey`, are what it is asked about —
    `common/CLAUDE.md` 3cf.
  - `attributeSourcePeoplePage()` (#615) is ONE `page()` after a key cursor
    (`DirectoryWindow.pageAfter()`), which `attribute-sources.refresh` asks
    instead of `attributeSourcePeople()`'s list-and-sort of everybody.
  - **The passkey report's two questions (#942)**: `passkeyScanAsync()`
    reads the people under `ou=users` after a key cursor — the holders of
    `stsWebauthnCredential` (`withAttribute`), or every person (`page`) for
    the list of those holding none — through
    `DirectoryWindow.rowsAfterAsync()`, one asynchronous question a page,
    stopping at the caller's read limit or its count of matches, the next
    cursor the last key READ; `passkeyPopulationAsync()` reads a group's
    members together (`entriesAtAsync()`), bounded. Outside a window the
    first walks the realm's Map and sorts once per call, said there. The
    two writers of `stsWebauthnCredential` and `removePersonEntry()` call
    `notePasskeysChanged()`, which hands the report the values before and
    after — **a new door that writes or drops a person's keys owes that
    call** (`common/CLAUDE.md` 3cs).
  - **`groupMembersAfterAsync(selectors, after, limit)` (#1111, #1123)** is
    the group-shaped twin of `passkeyScanAsync()`: the member keys of one
    group or of several — their UNION, one set, so a person in two groups
    is one key — sorted, the `limit` after a cursor fetched together
    (`entriesAtAsync()`), the people among them handed back with the next
    cursor and each group's `found`. A started post-login activity narrowed
    to groups walks their members with it, a slice per run
    (`common/CLAUDE.md` 3ct). Nothing here walks a group tree.
  - **`groupChoices(wanted, from, limit, exclude)` and `groupsNamed()`
    (#1123)** answer the console's group chooser and a start's names from
    the GROUP INDEX (`groupIndexNow()`): a row per group, rebuilt only when a
    group may have been written. A search is a filter and a sort of the
    realm's groups (never its people, never a membership), a page of at
    most 100 from a clamped offset, the excluded DNs left out before the
    paging; `groupsNamed()` resolves cns or DNs, a name asked twice once.
  - **`federatedGroupAuthorityAsync()` (#1306)** asks the store whether an
    entry names a group a partner's token named, by the derived
    `grantinggroup` value key: two `byAttribute` questions, asynchronous,
    `LIMIT 1`, after the walk of the resident entries — `federation/CLAUDE.md`
    argues it. A row written before #1306 is keyed by #1311's one-time
    backfill (`persistence/CLAUDE.md`).
  - `personCount()` is the store's count (above); `allPersons()` pages
    `ou=users` alone; `entriesUnder()` pages a windowed container and does NOT cache it.
  - **THE REQUESTS ARE ASYNCHRONOUS WHERE THEY READ MANY ROWS (#616,
    rcbj: "minimize full directory scans and use asynchronous javascript
    operations, not blocking operations").** On 8081 at 200,000 people
    `/admin-api/ldap/directory?per=1` held a request worker 38–45 s, an LDAP
    search for every group 28.5 s, `/admin-api/users` 3 s. The window's
    asynchronous questions — `askAsync()`, `walkAsync()`,
    `classesUnderAsync()`, `realmPageAsync()`, `keysUnderAsync()` — ask
    through the bridge's `queryAsync()` (the driver's read pool), give the
    event loop back between pages, and hand nothing out:
    - **`/admin/ldap/directory`** (`windowedDirectoryView()`) is a promise:
      the store's `realmCount` and `originCounts`, and ONE `realmPage` with
      the origin filter and LIMIT/OFFSET pushed down. Its order is the
      store's key order (`order: 'key'`; the whole directory's is the
      collated DN, `'dn'`). A `q` matches values the store holds sealed, so
      it looks inside at most `DIRECTORY_SEARCH_SCAN` (5,000) entries and
      says so in `search` and on the page. `GET /admin-api/ldap/directory`
      awaits it and answers 503 (STS-LDAP-0139) when the store fails.
    - **An LDAP search no index narrows** (`windowedSearchCandidates()`) is
      asynchronous (`req.stsAsyncOperation`): `walkAsync()` of what the
      base reaches, or — for a filter whose matches must carry a GROUP
      class — the resident entries and `classesUnderAsync()` per windowed
      container, no person paged. It stops paging at `ldap.sizeLimit` and
      at `ldap.timeLimit` or the client's shorter `timeLimit`
      (`timeLimitExceeded`, 3, STS-LDAP-0140, the entries sent kept); a page
      that fails ends it `unavailable` (52, STS-LDAP-0141).
    - **THE CREDENTIAL CENSUS AND AN LDAP ADD (#621, 2026-10-14).** Not
      walks, and still blocking: `/admin-api/users`' census asked
      `locateEntry()` of each of up to `credentials.factorScanLimit`
      (5,000) names, one synchronous round trip per person the window did
      not hold — a request worker frozen 10 s on 8081 at 382,000 people —
      and every LDAP add asked `getEntry(dn)` and the one-entry-per-person
      `byName` synchronously, 3–6 s of every 30 at sixty adds a second.
      Two read-only questions of the window, asked through `queryAsync()`
      and taking each row as `heldOrRow()` does: `entriesAtAsync(keys)`
      (held keys from what is held, the rest `byKeys` five hundred at a
      time with a yield between) and `findWindowedAsync()` (`findWindowed()`'s
      answer, in its order, local changes last). On them:
      `existingUserEntriesAsync(names)` is `existingUserEntry()`'s rule for
      many names — the direct keys in pages, then ONE `byName` per name that
      missed, eight at a time; NOT `withNames`, whose OR over a GIN array
      containment filters every row under `ou=users` — and
      `locateStoredAsync()` is `locateEntry()`'s entry for the four
      identifier shapes, sharing its halves (`firstRecording()`,
      `residentEntryByUuid()`, `uuidHolderOf()`) so the two cannot rank
      differently. `subjectsForNamesAsync()` is `subjectForName()` for many
      names — the whole string, then the fold — through `byKeys`, `byName`
      eight at a time, `entriesByUuidsAsync()` and `byAttribute` eight at a
      time, and a DN outside `ou=users` and `ou=devices` is a resident
      lookup whose store question is `byAttribute`; `/admin/users`'
      on-demand token rows ask it through `subjectsForAsync` (#881).
      **`credentialCensusAsync()`** is the census on them —
      5,006 names were ten `byKeys`, six `byName` and four identifier
      questions, none synchronous, where the synchronous census asked
      5,015 — and `credentials.factorCensusAsync()`,
      `adminViews.peopleAndCensusAsync()`, `usersJsonAsync()` and
      `mfaRosterJsonAsync()` carry it to both API doors.
      **An LDAP add of a windowed DN asks first** (`askBeforeTheAdd()`,
      `req.stsAsyncOperation`): `DirectoryWindow.warmAsync()` reads the DN
      and the names' direct keys into the window — a key this process
      wrote, adopted, forgot, flushed or came to hold while the question
      was out is left alone (`watched`), so no slot is older than the
      process — and the names are resolved and kept on the request with a
      WATCH opened BEFORE the questions (`heldNameWatches`, until the body
      has run). **PER NAME AND PER DN, NOT PER CONTAINER (#625,
      2026-10-14)**: #621 kept the answers while `ou=users`' subtree clock
      stood, and under the 10M load's eight connections another add always
      moved it — almost every add asked `byName` twice, 12 s of every 30
      on a request worker, 65 adds/s down to 47. `touchDirectory()` now
      tells every open watch the DN written and the usernames
      (`usernameKeysOf()`, lower-cased) of the entry now there when it is
      directly under `ou=users` — a row applied from another process
      included, busy key or not (`forgetEntry()` hands the row); a write
      naming no DN (a rename, a restore) or an entry this process cannot
      see without asking marks the watch "everything", as does passing
      `HELD_NAMES_TOUCH_LIMIT` DNs. The body uses an answer
      (`heldUserEntry()`) unless a write since touched the add's DN, the
      entry the answer named, or an entry that holds the name; only that
      name goes back to the synchronous lookup. A commit by another process
      of one of the names that this one has not applied is what no watch
      can see, and `claimingTheAdd()` holds every one of them across the
      cluster first (`directory_create_claims.ts`); with no claims only this
      process writes. A modify elsewhere that gives an entry one of the
      names is not claimed, as before — seen once applied, else answered by
      the store's merge. An add now asks one `byKeys` and one `byName`,
      asynchronously, and the body neither, under a stream of adds of other
      names too; a throw from the body once asynchronous is answered (52
      for the store, else STS-LDAP-0142).
      `count` may still be asked synchronously, `ldap.maxEntries`' reading
      at most once in ten seconds per realm. Still synchronous and O(page)
      on `/admin-api/users`: the shown rows' decoration
      (`mechanismsFor()` per row, about nine `locateEntry()`s, most held
      after the first), and the tiles' `credentialTallies()` and
      `countPeopleNamed()` — counts, the holders, and one `withNames`.
    - **THE CONSOLE PAGES THAT LISTED EVERYBODY (#359).** The cells
      residents (`residentsPageAsync()`), the device register
      (`windowedDevicesView()`) and the role screen's candidates
      (`candidatePageAsync()`, drawn by `adminViews.windowedRbacList()`)
      each ask one indexed page asynchronously. Residents and candidates
      are the direct children of `ou=users` in `rdn_value` order (`rdnPage`
      on `sts_ldap_entries_rdn`): the `uid` is sealed, so the order is the
      RDN's, which for `uid=<name>,ou=users` is that name. Devices are the
      direct children of `ou=devices` in key order (`containerPage`). A `q`
      on the device page still looks inside at most
      `DIRECTORY_SEARCH_SCAN` entries. A console or `/admin-api` request's
      synchronous waits also share `ldap.workerDirectoryBudgetMs`
      (`STS-LDAP-0175`, `common/CLAUDE.md`).
      **A candidate page that is not whole says so** (the review of #692):
      `matched` counts rows, and a name a DN cannot hold, two entries
      sharing one RDN value (the walk's `>` steps past both) and the
      walk's 100,000-row cap each keep a counted row off the page;
      `candidateSearch.complete` is then false and `incomplete` says
      which, and the console draws a sentence for each. A rejection the
      store gives these pages carries no code, so `storeAsked()` marks it
      `STS-LDAP-0139` and `/admin-api` answers it 503; anything else is a
      500 (`STS-LDAP-0176`, `mgmt-api/admin_api.ts`'s
      `answerDirectoryFailure()`). **A needle search's count is CAPPED**
      (#1308, rcbj's decision 2026-11-04): `rdnCount` is
      `position($3 in rdn_value) > 0` (MariaDB: `LOCATE`), which no index
      serves, so it is counted inside a `LIMIT cap + 1` subquery and stops
      at the cap and one more. The cap is `WINDOWED_PAGE_CAP`, 100,000 —
      the walk's own, so every match counted is one the pager can reach
      and the count costs no more than the deepest page; `rdnCountCap()`
      in `persistence/directory_queries.js` clamps a caller's cap to it
      for both dialects. An answer over the cap is MORE THAN the cap:
      `candidatePageAsync()` answers `matched` as the cap and
      `countCapped: true` (and `incomplete.capped`), `/admin-api/rbac`
      carries `candidateSearch.countCapped` and `countCap`, and the
      console's pane says "of more than N matches"
      (`consoleKit.chooser.showingMore`). Held in memory the count is
      exact and `countCapped` false. **A selective needle is an index
      probe (#1310, 2026-11-04):** the cap bounds the matches counted, not
      the rows read, so until #1310 a needle matching FEW children read
      every child to learn that, and so did its page. On PostgreSQL the
      count and the page are now asked of `sts_ldap_entries_uid_trgm` —
      schema version 23's `pg_trgm` GIN over `rdn_value`, partial on
      `ou=users`, built for `/portal/delegate` and already the right index,
      so NO new index and NO schema version — as `rdn_value LIKE $n ESCAPE
      '\'` with the needle's `%`, `_` and `\` escaped and the index's
      condition repeated. `rdn_value` and the needle are both lower-cased,
      so LIKE matches what `position()` did. The predicates sit in a
      `MATERIALIZED` CTE with the LIMIT outside it: with the LIMIT beside
      them the planner chose the rdn index's ordered read for a page whose
      needle matched 0.2% of 2M children (467,564 buffers, 1.2 s, where
      the trigram index read 5,234 in 13 ms). The COUNT goes this way for
      every such needle; the PAGE only when its matches are few —
      `candidatePageAsync()` passes its count, and `matchesCheaper()`
      reads the page by its matches when `matched² ≤ walk × total` and the
      count was not capped, else the walk, so a page reads at most
      `matched` rows either way. Measured on postgres:18, 300,000 people:
      an eleven-match needle's count read 22 buffers to `position()`'s
      17,698, and its page 22 to the walk's 56,001
      (`tests/directory_parent_statistics.js` F). **Which needles:** under
      `ou=users`, with three ASCII letters or digits in a row
      (`needleIndexed()`). pg_trgm extracts no trigram from less, so **a
      one- or two-character needle (or one like `a.b`) is still #1308's
      read of the parent's children**, stopped by the cap only when it is
      broad; such a needle usually is, and a narrow one is a third
      character away. **On MariaDB nothing changes**: a needle stays
      `LOCATE` and a bounded scan of the parent, because MariaDB has no
      substring index — FULLTEXT is word-based, and the n-gram parser is
      MySQL's (`WITH PARSER ngram` on 11.8.9 answers `Function 'ngram' is
      not defined`; the official image ships no Mroonga) — `mariadb/CLAUDE.md`.
    - **Still a whole walk on a request path**, recorded as `owed` in
      `tests/no_full_directory_walk_in_requests.js`: SCIM's user list for
      any filter but `userName eq` (asked of the name index since #616).
      Fixed earlier, and named there: the role screen, the cells residents
      and `/admin/ldap/devices` (#359); the RFC 7523/7522 issuer lookup
      (the key pair's holders), the portal's forgot-password address
      (`peopleByMail()`), and SCIM's HOBA key (`personsHolding()`) (#616).
  - **Still whole walks, correct and paged, off the request path**:
    `populateVcAttributes()` (development only), the realm-retirement
    announcement and the seed; `buildUsernameIndex()` is not reached.
* **A bridge failure inside an LDAP operation** answers `unavailable` (52),
  `STS-LDAP-0130`/`0131`, from `performOperation()`; over HTTP the worker's
  last error middleware answers 503 (`common/CLAUDE.md`).

`tests/directory_window.js`, section H loading this file as a windowed worker;
`tests/directory_window_requests.js` counts #616's questions (synchronous and
asynchronous, by name, and the rows answered) over thousands of people —
and #621's census and LDAP add (sections E and F), with each answer
compared with the synchronous path's, F9–F14 the adds interleaved under a
stream of others (#625) — and
`tests/no_full_directory_walk_in_requests.js` holds the request handlers to
no synchronous walk of every person or device but its argued exemptions.

### The socket picks a store, and it picks it from the DN

There is no ambient realm on port 389 — no path, no header, nothing but the
request. What the request does carry is a **DN**, and since each realm's
directory is named by its base, that DN names a realm. So the eight handlers are
wrapped **once, at registration**: `realmFor(req.dn)` resolves the realm and
`realms.run()` enters it, after which `entries` inside the handler is that
realm's store. Not one handler mentions a realm, and none should have to —
eight bodies each remembering to enter one is eight chances to forget, and what
was forgotten would be invisible (the operation would succeed against the
default realm and answer "no such object" for an entry that plainly exists).

`unbind` is the exception and is deliberately unwrapped: it ends a connection
and has no DN. It is named in `REALMLESS_OPERATIONS` so that a reader wondering
whether it was an oversight finds the answer.

Consequences, all verified by hand with an ldapjs client:

* `-b "dc=example,dc=com"` is the **default realm's** directory —
  19 entries in a seeded process, not 33. `-b "dc=acme,dc=example,dc=com"` is
  acme's. **This reverses the original decision** (that a naming context IS the
  whole tree) at rcbj's request, and the reason it is the better answer is that
  the old one left port 389 as the single door through which one realm could
  read another's, while the console, `/scim/v2` and the group claim showed each
  realm only its own.
* The **root DSE publishes one `namingContexts` value per realm**, because
  discovery is that attribute's only job and a client reading a single root
  would have no way to learn the others exist.
* An operation naming **one DN** — add, modify, delete, compare, a base-scope
  search — is answered in that DN's realm. Spelling the DN out is how a client
  names a realm on a socket with nowhere else to put one.
* **A modifyDN may not cross a realm.** It is the one operation that could,
  since it carries two DNs, and it is refused with
  `LDAP_AFFECTS_MULTIPLE_DSAS` (71) — which is what a real directory answers
  when a rename would move an entry out of the DSA holding it. Two realms here
  are two directories, so that error is true rather than borrowed.

**The alternatives, so nobody re-derives them.** A *listener per realm* works —
node binds a port whenever it likes, and the claim in this file that it would
have made realms restart-only was simply wrong, demonstrated by binding a second
ldapjs server at runtime — but it makes a realm reachable by PORT, a second
discriminator beside the DN that every client then has to be told about. An
ldapjs `Server` per realm behind one socket does not work at all: the
discriminator lives inside the protocol, per operation, and a `Server` owns its
`net.Server`.

`tests/realm_directory_lookups.js` guards the module-contract half in process
and was mutation-tested against a `getEntry()` that reaches into every realm's
store (5 assertions red) and an `eachEntryInRealm()` that walks them all (1).
The socket half needs a listener, so by `tests/CLAUDE.md`'s rule it has no test
here.

**THE DEFAULT REALM NEEDED A CARVE-OUT WHILE THE STORE WAS SHARED, AND IT WAS
THE HALF THAT WAS MISSED FIRST.** Every other realm's base is a sibling —
`dc=acme,…` and `dc=beta,…` contain nothing of each other's — so "under my
base" was the whole test. The default realm's base is ROOT_DN and every realm
is UNDER it, so "under my base" still listed four groups where there are two.
`containedRealmBases()` (gone since the store split — see below) answered with
the bases that lie **strictly inside** this realm's, which was the rule in both
directions and needed no special case for either. Note it was asked by
containment rather than by "every realm but me": `realms.list()` includes the
default realm, so the naive version carved ROOT_DN out of `acme` and left `acme`
reporting an empty directory.

**THE SEARCH SCOPING AND THE DEFAULT REALM'S OLD CARVE-OUT ARE BOTH ARGUED
ABOVE**, under *The socket picks a store*. They were separate mechanisms for
a few hours — a containment predicate applied to a shared Map, and a filter
in the search handler — and the store split replaced both with the same
sentence: a handler runs in the realm its DN names, and that realm's Map is
all there is to read. `containedRealmBases()` and `insideRealmContainer()`
are gone with them; if a future reader comes looking for the carve-out that
kept the default realm from listing `acme`'s groups, it is not missing — it
stopped being needed when the default realm's store stopped containing
acme's entries.

**THE GROUP INDEX IS PER REALM**, via `realms.keyed()`. `buildGroupIndex()` walks
the ambient realm and classifies with `groupRuleFor()`, which asks
`isUnder(dn, groupsDn())` — an ambient question — so a single module-level cache
would have handed the default realm's index to every other one. The symptom would
have been the worst kind: a `groups` claim in a token issued under `/realm/acme`
naming the DEFAULT realm's groups, correct-looking, verifiable and wrong.

**AND THE TWO ADMIN CONSOLE ROLES WERE PINNED TO THE DEFAULT REALM UNTIL
2026-09-14.** `adminRbac.setDirectory()` was handed nine functions wrapped in
`inDefaultRealm()`, because a role was permission to change what every realm
does, so a per-realm roster would have meant anybody who can create a realm
granting themselves both roles inside it and walking back out into the default
one. **Since #32 each realm has a roster of its own**: `rosterViewFor(realm)`
builds the same nine functions bound to a named realm, the default view still
answers a caller that names none, and `admin-ui/admin_scope.ts` confines a
realm's administrators to their realm — which is what answers the escalation
the pinning prevented (`admin-ui/CLAUDE.md` 8d).
`setDirectoryReader()` and `setDirectoryWriter()` are deliberately NOT pinned:
those draw the console's user pages, and `/realm/acme/admin/users` showing the
default realm's people would be a console that cannot see the realm it is pointed
at. Reading a realm is the console's job; being let in is not the realm's
decision. `authn.js`'s `consoleSession()` is the other half and has to agree.

## `ou=federations` IS THE SIXTH CONTAINER, AND THE ONLY ONE WHERE AN `ldapmodify` IS A SECURITY CHANGE

The applications container's arrangement made a third time — this file owns
WHERE an entry lives, how it is created and what the cap is, and
`../federation/federation.js` owns what an entry IS — and it is a deliberate copy
rather than a coincidence. Its `setDirectory()` slot is filled here at require
time, in the ordinary direction, for exactly the reason `applications.js`'s and
`spiffe_registry.js`'s are.

**It is a container of its own rather than a corner of `ou=applications`**, and
that needed an argument. An application entry is something this service was ASKED
ABOUT. Half these entries are FOREIGN IDENTITY PROVIDERS, which ask this service
for nothing at all — they authenticate people TO it. Filing them among the
parties that consume what this service issues would make the one question
`ou=applications` exists to answer unanswerable. (The partner is ALSO recorded
over there, once, as a `federation-identity-provider` — that record is the party,
and this one is the arrangement with it.)

**The DN is the id, with no digest case.** An application entry may be
`cn=app-<12 hex>` because its identifier is whatever a protocol presented and can
be any length; a relationship id is CONFIGURED, so `federation.js` simply
requires it to be RDN-safe and short and refuses one that is not. That is the
difference between a register that is written down and one that is observed.
There is still a walk by `fedId` for one case — an entry somebody renamed with an
`ldapmodrdn` — because the alternative is a register that loses a relationship
because somebody tidied a DN.

**And the sentence that is true of no other container here: an `ldapmodify` of
one of these entries is a SECURITY change.** Everywhere else in this directory an
edit changes what this service HANDS OUT. `fedSigningCertificate` decides whose
assertions it will BELIEVE, and `fedEnabled` turns a partner on. In development
mode every bind to this directory succeeds, so this container is exactly as
protected as the rest of it, which is to say not at all — that is the honest
state of a mock, it is said out loud on `GET /admin/ldap/federations`, and it is
part of why federation refuses by default rather than accepting. In product mode
a socket write needs Admin Write (*WHO MAY WRITE THIS DIRECTORY OVER THE SOCKET*,
below).

`fedClientSecret` is a stronger claim than `oauthClientSecret` one container
over: that one is a secret this service MINTED for a mock client and can mint
again, and this one is this service's own credential at a REAL foreign
service. Both are SEALED on the entry since 2026-10-01 wherever the process
holds a durable key-encryption key (`federation.js`'s `sealClientSecret()`),
and in the clear without one.

## A GROUP'S OWN EMAIL ADDRESS (#989, 2026-10-26)

A group entry may carry one `mail` value: the address a report definition
shared with the group sends its result notices to (`report/CLAUDE.md`).
`createGroup()` takes it as `opts.mail`, and `setGroupMail(group, mail,
options)` sets or clears it afterwards — the group page's *Email address*
form and `POST /admin-api/groups/set-mail` both reach it through the
`setGroupWriter()` slot, whose member list grew by one. The shape rule
(`GROUP_MAIL_SHAPE`: one local part, one `@`, a domain with a dot, no
whitespace) is this file's and refuses with `STS-LDAP-0177`; it is
deliberately not the mail channel's `addressProblem()`, which this file
would otherwise require for one regular expression. The write leaves the
operational three out for `addGroupMember()`'s reason, touches nothing
else on the entry, and is idempotent. The mail channel reads the address
back through the `groupEntry(dn)` hook beside `personEntry` in the
`mailChannel.setDirectory()` filler. `tests/directory_group_writes.js`
section 6.

## `ou=devices`: A DEVICE IS AN ENTRY (2026-09-23, #130)

rcbj's direction: devices are first-class objects in this directory, linked
to their person and to the applications that use them. Each is an RFC 4519
`device` (with this service's `stsDevice` class), named `cn=<uuid>`, whose
standard `owner` is the person's DN and whose `stsDeviceApplication` values
are the DNs of the applications that used it; `stsDeviceSecretHash` (in
SECRET_ATTRIBUTES, merged whole) and `stsDeviceSession` hold its OpenID
Connect Native SSO secret and the sign-on session it is good for. The
container is seeded like the others; `listDeviceEntries()`,
`writeDeviceEntry()` and `deleteDeviceEntry()` are the store, reached through
`credentials.deviceStore()`, and `common/devices.ts` decides what an entry
means.

**#164 ADDED THE REST OF WHAT A DEVICE IS TO THESE SAME ENTRIES
(2026-09-26)**: `owner` may name an APPLICATION entry as well as a person
(`stsDeviceOwnerKind` says which), and twelve more `stsDevice*` names carry
the keys (`stsDeviceKey`, one JSON value each, and the derived
`stsDeviceKeyThumbprint` index), attestation, compliance and status with the
last change of each, three descriptive labels and the enrolment.
`common/devices.ts`'s header argues the layout. **None of them is a secret**
— a key's value is public material — so SECRET_ATTRIBUTES is unchanged and
still holds only `stsDeviceSecretHash`; `directory_merge.js` merges the keys
and the index by value (MULTI) and the three JSON records whole (SINGLE). A
sixth hook, `ownerOf(dn)`, answers who a DN is — `{ kind, name, dn }` for a
person or an application, null for anything else — so a device's owner is
named on a page rather than printed as a DN.

**THE DEVICE INDEX (`deviceEntryByIndex()`)** began in phase 3 with `cn`,
`stsDeviceKeyThumbprint` and `stsDeviceSecretHash`. Phase 6 (2026-09-26)
added two more:
* **`stsDeviceCredentialId`**: a linked WebAuthn credential's id, derived
  from `stsDeviceKey` like the thumbprints, in the attribute list and in
  MULTI.
* **`owner`**, for `devices.holdsAny()`.

`owner` is the first indexed value SEVERAL entries share, so the index
keeps one entry per value. That changed one rule: **a hit that fails its
validation now rebuilds.** For a one-to-one value, a stale hit could only
mean the value was gone. For `owner` it may be one device given to someone
else while a sibling still names the first owner, and answering "none"
would be wrong, not merely slow. The comment above `DEVICE_INDEXED` argues
it.

**IN A WINDOWED PROCESS THE INDEX IS NOT BUILT, AND THE STORE IS ASKED
(#636, 2026-10-14).** The index was a whole process's bargain: built from
`entriesUnder(devicesDn())`, rebuilt on a miss whenever the subtree clock
had moved — and every write under `ou=devices` in ANY process moves it, a
recognition's `lastUsed` included. In a windowed process that listing is
the container paged through the synchronous bridge, and **a `page()` under
`ou=devices` costs the whole directory, not the register**: its WHERE is
`right(dn_key, n) = ',ou=devices,…'`, which no index narrows, so the
database reads the realm's keys in order until the page is full or the
keys run out — and with fewer devices than a page, they run out at the
realm's last key. At 6.4M people that was STS-DEVICE-0029 on token
requests and a 503 from `/admin-api/users?user=` (the person page's
devices, `devices.listForOwner()`, the same walk), STS-LDAP-0130 when the
bridge's 2 s ran out. Now:

* `windowedDeviceEntries()` answers a lookup with one indexed question:
  `cn` is the device's own DN (`deviceDn()`, a key read), and the four
  others are `byAttribute` against `value_keys`, which holds
  `stsDeviceKeyThumbprint`, `stsDeviceSecretHash`, `stsDeviceCredentialId`
  and `owner` since #636 (`persistence/CLAUDE.md`), narrowed to the
  entries directly under `ou=devices` (`parent_key`). Each answer goes
  through `windowedFind()` — read back through the window, this process's
  unwritten changes added — and is asked the index's own rule (under the
  container, carrying the value), so the answer is the index's, first by
  key. `deviceEntryByIndex()` returns it before touching the index.
* **`deviceEntriesOwnedBy(ownerDn)`** is a seventh hook: every device of an
  owner, the same question with `owner` (at most `DEVICE_OWNER_LIMIT`,
  1,000, far above `devices.maxPerPerson`), and outside a window the
  container's kept listing filtered. `devices.listForOwner()` asks it.
* **The owner is compared as written**, as the index always compared it:
  a device's `owner` is its owner's entry's DN, and so is what every caller
  asks with.
* **A device row written before #636 is not found in a windowed process**
  until it is next written: its `value_keys` lack the four. Nothing
  migrates it (rcbj: every install is rebuilt).
* The lookups stay SYNCHRONOUS, one round trip each, because
  `common/devices.ts`' are; what is gone is any cost that grows.

**What still pages `ou=devices` on a request**, each costing the realm in a
windowed process for the reason above: `/admin-api/devices`' list with no
owner (`devices.list()`, `common/CLAUDE.md`). **The counts stopped on
2026-10-22 (#820)**: `deviceCountAsync()` and `deviceEntriesPageAsync()`, two
more hooks, ask the store the container's count and one page of its direct
children through the read pool (`askAsync('count')`, `containerPageAsync()`,
at most `DIRECTORY_SEARCH_PAGE`), and answer null outside a window, where
`devices.countsAsync()` counts the Map as `counts()` did. `/admin-api/ldap/devices` (`ldapDevicesView()`) asks
the store one page of the container's direct children
(`windowedDevicesView()`, #359): one `count` and one `containerPage`. What
would stop the list and the counts is the shape of `windowedDirectoryView()`
for one container — `parent_key` pages (one level: a device is
`cn=<id>,ou=devices`) and the counter rows — or an index the suffix
comparison can use.

**A PAGE UNDER A BASE NO LONGER COSTS THE REALM (#638, 2026-10-14).**
`page()`, `keysUnder()` and `namesUnder()` read the realm's DISTINCT
parents through the parent index (one descent each), keep the base and
those under it, and read at most a page of each kept parent's rows as one
range of that index, still in key order and still every depth below the
base (`persistence/directory_queries.js`, *A subtree is read through its
parents*). So a page under `ou=devices` beside fifty million people costs
the realm's containers plus a page — about 200 buffers where the suffix
read the realm's keys — and the listings above now cost the devices,
not the directory. A page under the realm's BASE reads up to a
page from every container and sorts them: bounded by containers × page,
not by rows. What still tests a row's suffix, each narrowed first by a
GIN index so the suffix is a filter on the few rows it answers:
`equalUnder` (an LDAP equality search), `withAttribute` (holders, a scan
for a name outside ASKED_ATTRIBUTES, which the log says), `classesUnder`
(the groups under a windowed container); and `countHolding` for an
attribute no counter keeps, which nothing asks. The empty base keeps the
suffix (a key with no comma has `parent_key` ''), and nothing asks it.
`tests/directory_resident_walk.js`.

**`GET /admin/ldap/devices` is the NINTH container page** (#218), drawn here
beside the other eight and handed to `admin.setDirectoryPages()` with them
(`DIRECTORY_PAGE_NAMES` has nine): the entries attribute by attribute, and
the schema `devices.SCHEMA` publishes. It withholds `stsDeviceSecretHash`
from the table and the JSON, as every LDAP read does. The register as the
console works with it is Directory → Devices (`admin-ui/devices_admin.ts`).

## `ou=oidfed`: THE OPENID FEDERATION REGISTER (2026-09-23, #132)

Each realm's tree holds `ou=oidfed`, and under it one entry per thing the
realm knows as a federation entity: class `stsOidfedEntry`, `stsOidfedKind`
(`keys`, `subordinate`, `anchor`, `mark-type`, `issued-mark`, `held-mark`,
`mark-policy`), `stsOidfedEntityId` and the record as one JSON value in
`stsOidfedData`, named `cn=<kind prefix><SHA-256 digest>`. The realm's one
`keys` entry holds the Federation Entity Key table in `stsOidfedKeys`, one
row per value with the private key SEALED where keys persist — in
SECRET_ATTRIBUTES, and redacted row by row on the wire and on
`/admin/ldap/directory` by `withheldKeyTableValues()`, which #168 wrote for
`fedEncryptionKey` and which that day's change also wired into the directory
page its header named (#168 had applied it to searches only). All four are
merged whole (`directory_merge.js`'s SINGLE). `listOidfedEntries()`,
`writeOidfedEntry()` and `deleteOidfedEntry()` are the hooks, reached
through `credentials.oidfedStore()`; `oidfed/oidfed_store.ts` decides what
an entry means. Written over the socket only by an Admin Write holder in
product mode, like every other container here.

**Three more kinds since 2026-09-24 (#136, #137)**: `events` (`ev-`), one
subordinate's history as one JSON event per value of **`stsOidfedEvent`** —
the one attribute here that is MERGED BY VALUE (`directory_merge.js`'s MULTI),
because events are appended by whichever node records one and two appends at
once must both survive; `suspension` (`su-`); and the one `collection` entry,
the last Entity Collection crawl. An `events` or `suspension` entry about a
realm of this service is keyed `realm:<id>`, not by its identifier
(`oidfed/subordinate_events.ts` argues why), and an `events` entry is never
deleted — it outlives the subordinate it is about.

## `ou=agents`: AN AGENT (#3028)

`ou=agents` is the agent register: one entry per agent under the realm's
base, structural class `stsAgent`, `cn` a UUID `common/agents.ts` assigns.
It is not `ou=agents,ou=spiffe`. A credential reference stored on the entry
confers no authority.

**`stsAgentRequestSchema` and `stsAgentResponseSchema` are append-only (#3267).**
An add or a modify that names either is refused for everybody
(`agentFieldRefusal()`, STS-AGENT-0858), and below it `putEntry()` refuses a
write that loses or alters a value, this service's own included
(`ProtectedFields.APPEND_ONLY`). `common/agent_schemas.ts` argues it.

**Everything that carries authority on an agent or a delegation is a protected
field**, so an LDAP modify needs Admin Write in every mode, and the registers
write as the directory (`ProtectedFields.asDirectory()`), having asked the
access-control policy first. **A new attribute of either model is protected, or
is named as one that only describes** in `tests/agent_admin_faults.js`, which
fails until one of the two is done.

## `ou=agentPlatforms`: AN OUTSIDE ISSUER BELIEVED ABOUT AGENTS (#3028)

One entry per registration, `common/agent_platforms.ts`. Every write under it
is the Security Administrator's by any door (`securityNeedOf()`), because a
key written there is a key this realm then believes.

## `ou=delegations`: A DELEGATION RELATIONSHIP, FOUND BY WHO IT NAMES (#3028)

One entry per relationship; `common/agent_delegations.ts` says what it means.
**The index is here and not there**: `delegationIndex()`, one per realm, by
delegator, delegate, sponsor, parent and ordered pair, so a token request
lists nothing. That module kept its own, built once for every realm
together, and never heard of a grant or a revoke another process made.
`touchDirectory()` marks the key of every write under the container, local or
replicated, and the next lookup reads the marked entries. **A write that
names no DN drops the index**, and the agents' below, and the next token
request reads both containers whole. Every write and every delete of one entry
names it; a rename and a realm restored or removed do not. Give a new writer's
`touchDirectory()` its DN: `tests/agent_hot_path_reads.js` deletes a group and
measures the next request.

**The console's list is a page of the same index** (`pageDelegationEntries()`):
it keeps each row's status, expiry and `createTimestamp`, so a filter reads
only the entries of the page. At most the newest 10,000 of one party are looked
through, and with no party named the newest 200, which are kept in order.

A REVOKE IS NEVER MERGED AWAY: `directory_merge.js` keeps a stored `revoked`
over a suspend or a resume that raced it, with its history.

**AN AGENT CHANGED BY TWO PROCESSES AT ONCE** is merged by `mergeAgent()` in
the same file, not compared and refused: every agent act stays one synchronous
read and write, and the more severe act stands as if it had come second. A
lifecycle and the record of its act move together; every credential and
attestation either side holds is kept, by id; and an agent that ended up
suspended or ended keeps no active credential. A new act that takes a severity
away, or removes a credential, owes that function its case. What it does not
decide is two agents given one reference at once: both keep it, and
`agentForOauthClient()` and `workload()` then name neither.
`tests/agent_register_races.js`.

**Which agent holds a credential is an index, never a listing.** Every token
request asks it. `agentEntriesBySlot()` keeps, per realm, reference to entry,
and `touchDirectory()` marks the entry a write named, so a local write and one
applied from another process are both read again at the next lookup, and
nothing else is. A write that did not say where reads the container once. An
entry whose records cannot be parsed keeps the references it had and answers
`unreadable` for them and for whatever its text still mentions;
`common/agents.ts` refuses on that (`STS-AGENT-0350`), because "no agent
holds this client" is then not known. `tests/agent_client_index.js`.

## `stsCibaUserCode`: THE PERSON'S CIBA USER CODE (2026-09-23, #131)

The secret a CIBA client that registered `backchannel_user_code_parameter`
must send with every request for this person (CIBA section 7.1), set or
cleared by the person on `/portal/ciba`. Scrypt-hashed like `userPassword`
(`stsCrypto.hashSecret()`), in `SECRET_ATTRIBUTES` and merged whole
(`directory_merge.js`'s SINGLE); read and written only through the
`readCibaUserCode` / `writeCibaUserCode` hooks `credentials.ts` forwards, and
matched by `oauth-oidc/ciba.ts`. `oauth-oidc/CLAUDE.md` (3bc).

## THE FIVE FEDERATION ATTRIBUTES ON A PERSON'S ENTRY

`applyFederatedAttributes()` runs on an entry created because somebody signed in
SOMEWHERE ELSE — the only path here of that shape — and it breaks the rule its
neighbour follows, on purpose.

**`applyVcAttributes()` fills only what is ABSENT. This one ASSIGNS, and the
partner's values win.** The two have to differ: that one writes an INVENTED
persona and this one writes what a real identity provider actually asserted. If
it merged, `alice@example.invalid` — invented the first time anybody named alice
turned up — would beat the address her employer's identity provider just sent,
permanently, with nothing on any page saying why. If it accumulated, an entry
would carry one `mail` value per sign-in.

**Only what the partner sent is touched.** An attribute on the entry that is not
in this assertion is left alone: a partner that stopped releasing `title` has not
said the person has no title, and deleting on the strength of an omission loses
data on somebody else's configuration change.

**It never writes `uid`.** That is what `namePlan()` put in the RDN, and a
partner sending a different one would leave an entry whose DN and whose `uid`
name two different people — which every lookup here that finds somebody by name
goes through one or the other of.

**`federationAttribute` is the useful one and has no analogue anywhere else in
this directory.** A federated `mail` and an invented `mail` are ordinary
attributes and look identical; this lists which of the entry's attributes came
off a foreign assertion. Nothing reads it. It is there because "is this address
real or did you make it up" is exactly the question a federated directory entry
raises, and without this there is no way to answer it.

`fedAutocreateUsers` on the relationship is checked in `autoCreateUser()` beside
`ldap.autocreateUsers`, and it is the one place a federated sign-in is treated
differently from any other kind: a federation partner is the one source of
identities whose VOLUME this service does not control.

**Since 2026-09-14 it is asked AFTER the entry is looked up, and off means "do not
create".** It used to return before the lookup and mean "a session and no entry" — so a
person PROVISIONED ahead of time, by SCIM, was never folded onto and never had a
partner's attributes written, and a session could have no entry to be the subject of.
Now an existing entry is used and updated, and a missing one is left missing for
`authn.startSession()` to refuse (`STS-AUTHN-0180`; the relationship's own page answers
`STS-FED-0090`). **`fedUpdateUserAttributes`** (on by default) is the second switch:
`applyFederatedAttributes()` takes `{ created }` and writes the partner's values on a
returning person only while it is on, while the facts about where the person came
from are recorded either way. `tests/federation_provisioning.js` drives both shapes
through a real OIDC federated sign-in.

**`federationLink` (#109, 2026-09-22) is the one of those attributes that DECIDES
anything**: `<relationship> <issuer> <subject>`, the partner's stable identifier for
the person paired with the relationship it came through, and what a partner signs in
by — `../federation/CLAUDE.md`, *WHICH PEOPLE A PARTNER MAY ASSERT*. It replaced
`federationSubject`, which recorded subjects without their partner. This file keeps
the one rule only the store can keep, **a link names one person** — `writeFederationLink()`
refuses a value somebody else carries (`STS-FED-0107`) — and hands every REMOVED value,
from any door, `ldapmodify` included, to `federation_links.ts`'s `linksRemoved()` from
`noteAccountChange()`, which ends the sessions that partner made. `applyFederatedAttributes()`
writes the link it is handed and derives none; `autoCreateUser()` creates a federated
person only when the payload says `create: true`, which is the subject decision's call.
The seven functions the register reads (`federationPerson()`, `peopleByFederationLink()`,
`federationLinksThrough()`, `plannedPersonDn()`, `writeFederationLink()`,
`applyFederatedGroups()`, `federationIdleCandidates()`) ride on the
object `federation.setDirectory()` already takes — the same door, not a new slot. A
lookup by link is a walk of the realm, as `entryBySpiffeSubject()` is.
`applyFederatedGroups()` (#358) creates a group this relationship does not already
own only when nothing occupies that name, stamps `federationrelationship` with the
relationship id, and then adds the person; a name that is unusable as a DN, or that
names a group this relationship did not create, is returned as ignored and the
sign-in is not failed. It never writes `memberOf`. `federationIdleCandidates()`
reads the holders of `federationLink` (`eachHolderOfAny()`, not `persons()`) and
returns a person whose every link starts with that relationship and who has no
`userPassword` and is not already disabled.

## `stsProvisionedBy`: WHO CREATED THE ENTRY, WHEN IT WAS NOT THIS SERVICE (2026-10-20)

**rcbj's decision for `/portal/delegate`'s search, which must find NATIVE
people only.** Until then nothing on an entry said whether a federated
sign-in had CREATED it or had only reached somebody already here:

* the five federation attributes above are written by EVERY federated
  sign-in, a link (#109) and a provisioned person's first sign-in included;
* the `origin` column is `authentication` for any entry a sign-in created,
  a development-mode password sign-in as much as a partner's, and a
  re-homing (#98) rewrites it to `rehomed`;
* `<relationship>~<subject>` is a naming convention a console create can
  imitate.

So the fact is written down where it happens, once.
`autoCreateUser()`'s create branch passes `putEntry()` a `provisionedBy` of
`federation:<relationship>` when the creating sign-in was federated. A
consumer or social provider (#565) is a relationship like any other, so the
same line covers it. Nothing else writes it, and a sign-in that links or
reaches an existing person writes nothing, so **a native person who links a
partner stays native**.

`putEntry()` keeps it as `entryUUID` is kept: the entry's own, carried
through every overwrite. On a create it comes only from the option, never
from the caller's attributes. **No door writes it**:

* It is in `ALWAYS_PROTECTED_OPERATIONAL`, so an LDAP add or modify that
  names it is refused `STS-LDAP-0076` in both modes, administrator included.
* `addValues()` refuses it, so a certificate's RDNs cannot carry it.
* `common/sourced_attributes.ts` refuses every `sts*` name to a partner's
  mapping and to an attribute source.
* The person editor (the console, `/admin-api` and the portal) and SCIM
  write only their allowlists, and `createUser()` refuses an attribute it
  does not know.
* A bulk import takes only `ALLOWED_ATTRIBUTES`.

**It travels**: a re-homing carries the attributes whole (`adoptEntry()`),
and so do replication, the LDIF form and a restore. **An entry without it is
native**, every entry written before it existed included. There is no
backfill (rcbj). `tests/portal_delegate_search.js` section A holds all of
this; `tests/federation_subject_policy.js` (1k-ii, 1m-ii) and
`tests/federation_consumer_providers.js` (D5, G2-ii) hold it on real
sign-ins.

### `delegateCandidates()`: a `uid` contains-search anybody signed in may run

The directory half of `GET /account-api/delegate/candidates`, reached
through `credentials.setDirectory()`'s object (`delegateCandidates`):

* It matches the direct children of the ambient realm's `ou=users`. The
  match is a contains on the RDN value, which is the `uid` for everybody
  this service names, and it needs three characters or more.
* It leaves out an entry with `stsProvisionedBy`, the person asking, a
  disabled account (`pwdAccountLockedTime`), a service account and a group.
  Applications and devices are not under `ou=users`.
* It answers at most ten, each `{ uid, cn, dn }`, with `more`.

**In a windowed process it is ONE statement** (`directory_queries.js`'s
`uidContains`), a LIKE whose text is a parameter with `%`, `_` and `\`
escaped. `sts_ldap_entries_uid_trgm` answers it: a `pg_trgm` GIN over
`rdn_value`, partial on `parent_key LIKE 'ou=users,%'`, schema version 23.
`rdn_value` is generated, lower-cased and in the clear, so nothing sealed is
indexed and nothing about a person is exposed that the table did not already
show. rcbj first asked for a cn search and corrected it to uid, because cn
is inside the sealed blob.

The statement has no ORDER BY, so the LIMIT stops the scan. Measured on
2M people under one `ou=users` (postgres 18): a rare text took 0.1 ms
through the index, a text nobody has 0.02 ms, and a text most people
contain 0.1 ms as a sequential scan that stopped at the 51st row.

**The exclusions cannot run in the database, because the entry is sealed**,
so the store is asked for five times the cap plus one (51). The entries are
opened and the exclusions applied here. `more` is said when more than ten
were kept OR the store filled the over-fetch, so a page of excluded rows can
never answer "that is everybody" (`delegateCandidatesOfPage()`). In memory
the realm's people are already held (`personRows()`), and the match is exact.

## The back-links: `memberOf` AND `stsMemberOfRole` (#1622, 2026-12-18)

**THE DIRECTORY KEEPS BOTH ENDS OF A MEMBERSHIP.** Until #1622 nothing
maintained `memberOf`: it was whatever a client wrote, `groupsOfUser()` and
`admin_rbac.ts` honoured it as a CLAIM, and `/admin/groups` reported the
disagreement. Since then, as Active Directory's back-link and OpenLDAP's
`memberof` overlay do, every entry carries:

* **`memberOf`**: the DN of every group whose `member`, `uniqueMember` or
  `memberUid` lists it, DIRECTLY. Nesting is not expanded — a group in a
  group carries the outer group itself, and its members do not.
* **`stsMemberOfRole`** (this service's, OID arc 1623): the DN of every role
  under `ou=roles` that names it — a person by `roleMemberUser`, an
  application by `roleMemberApplication`, a group by its `cn` in
  `roleMemberGroup`. Direct only: holding a role THROUGH a group puts the link
  on the group.
* **`stsBackLinkVersion`** on the realm's base entry (OID arc 1622): `1` once
  the realm's directory has been brought to the scheme. Seeded at `1`; a store
  from before #1622 has none.

`ldap/back_links.ts` is the library and its header the design. The rules
that are not obvious from it:

1. **IT IS DERIVED AT THE THREE NOTES EVERY MEMBERSHIP WRITE ALREADY PASSES,
   NEVER IN `touchDirectory()`.** `putEntry()` calls `place()` (an overwrite
   carries the entry's own links whatever the caller handed in, the
   `entryUUID` arrangement; a create starts with the roles already naming
   it), and `noteMembershipChange()` / `noteRoleChange()` call
   `groupWritten()` / `roleWritten()` with the before and after. Every door
   reaches one of those — the console, `/admin-api`, SCIM, roles.js, an LDAP
   add, modify, delete or modifyDN (a rename passes `renamedFrom`), the typed
   deletes, and #1613's clean-up on a member's delete. `touchDirectory()` is
   ALSO the change-log applier's only call, and a replicated row must not be
   derived again: the node that changed the membership wrote the links in
   the same flush.
2. **THE EDITS ARE IN THE WRITE'S UNIT.** Each member is edited in place and
   named to `touchDirectory(dn)` in the same synchronous turn as the write
   that caused it, so `persistence.atomicUnits` takes its before-image with
   the membership's and a rollback takes both back.
3. **SEVERAL NODES: MERGED BY VALUE, THEN REPAIRED.** `memberof` and
   `stsmemberofrole` are in `persistence/directory_merge.js`'s `MULTI`, so
   two nodes adding one entry to two groups keep both. What a race can still
   leave — a link to a group one node deleted while another added the member
   — is taken out by the scheduler job **`ldap.back-link-repair`** (cluster,
   per realm, daily, Run now), which sets every link to what the groups and
   roles say. A member's rename is followed by `refresh()` (its role links
   name it by a name the rename may have moved), and so is an overwrite or
   LDAP modify that moved a `uid`, `stsPseudonym`, `appIdentifier` or `cn`.
4. **CELLS: A PROJECTION IS NEVER WRITTEN.** Its `memberOf` is the home
   cell's answer (`common/cell_sessions.ts`), and a projection write strips
   `memberof` and `stsmemberofrole` both. A group's person members are its
   cell half (`persistence/tiers.js`, `splitGroup()`), so a resident's link
   is written in the cell that holds both the resident and that half. A group
   deleted in another cell leaves this cell's residents linked until this
   cell's repair runs, as it leaves the cell half until the next load.
5. **NO CLIENT WRITES THEM, IN EVERY MODE.** All three are in
   `ALWAYS_PROTECTED_OPERATIONAL`: an LDAP add or modify naming one is
   `constraintViolation` (STS-LDAP-0076). The bulk import already refused
   `memberOf` (STS-LDAP-0156). An INTERNAL create keeps a value it is handed
   (that is how a test stands up a store from before #1622); no door passes
   one.
6. **THE UPGRADE DROPS, IT NEVER PROMOTES (rcbj's decision, 2026-12-19:
   "a client application should never write its own memberOf entry. Group
   membership information held in the group and user objects should be
   protected fields that only properly authenticated sessions with the
   admin:write (scope) / ADMIN_WRITE role should be able to update").** A
   store from before #1622 holds client-written `memberOf` values that
   granted their group until then. The realm's first repair (no
   `stsBackLinkVersion` on the base entry) drops every value no group's
   member list backs — never `addGroupMember()` — and writes one audit row
   per dropped value, `directory.memberof-dropped` (target the entry,
   `detail.entry` and `detail.group`), so an administrator can add back a
   membership that was real; it logs the count once (STS-LDAP-0307) and sets
   the version. Nothing can refuse a drop, so the realm is always upgraded by
   that run. A repair after it records nothing: a disagreement then is a race
   and the group is the authority. Not a SQL upgrade script: the rows are a
   directory's, and the job runs on every store mode alike.
7. **A PERSON'S OWN `memberOf` IS BELIEVED NOWHERE (the same decision).**
   `groupsOfUser()` answers only the groups that list the person — its
   `viaMemberOf` rows are gone, so `admin_rbac.ts` grants no console role
   and a groups claim carries no group on one — with ONE exception: a cell
   **projection** (origin `projection:<home>`), whose `memberOf` is the
   groups its home listed it in, written by home's `projectionOf()` and by no
   client; its rows carry `via: ['memberOf']`. Retired with it:
   `groups.claimFromMemberOf` and `appGroupsClaimFromMemberOf` (rows kept,
   ignored, STS-REG-0381 once per process, so an older `env/` still starts),
   `memberOfClaims()` and `claimedMembersOf()`, the roster's claimed members
   and `STS-ADMIN-0586`, and `/admin/groups`' *Claimed* column with
   `claimedCount`, `claimed` and `claimedPaging` (`claimedPage` is still
   accepted, and ignored). `securityNeedOf()` no longer reads `memberOf`: no
   client can write it. `tests/directory_back_links.js` section G holds a
   self-written `memberOf` naming the console role groups to granting nothing,
   in development and in product mode.

**Cost.** A group write edits each member whose membership changed, and
nothing else; a role write each holder. A create asks the role-name index
(rebuilt on `ou=roles`' clock) and, only while the group index is current,
the index's `byMember`. The repair walks the holders of `memberof` (an asked
name, indexed on postgres) and of `stsmemberofrole`, which is NOT in
`persistence/directory_queries.js`'s `ASKED_ATTRIBUTES` — adding it is a new
index expression and a schema version, owed if the daily walk shows up.

`tests/directory_back_links.js` holds every write, the refusals, the upgrade
(the drops and their audit rows) and the repair, forty interleaved changes,
two nodes merged, the library against stubs (each edit inside the write's
turn, a projection untouched), and a self-written `memberOf` granting nothing
in either mode.

## THE PROTECTED FIELDS (#2971, rcbj 2026-12-19): AN UPDATE NEEDS ADMIN_WRITE, IN EVERY MODE

rcbj, on #1622: group membership "should be protected fields that only
properly authenticated sessions with the admin:write (scope) / ADMIN_WRITE
role should be able to update", and each directory object type's protected
fields established and documented. **This is the one write development mode
authorizes**, and the root `CLAUDE.md`'s "does not authorize an LDAP write in
development" row names it as the exception.

* **The list is the model's.** `@protectedField(#{why})` on a property in
  `models/directory/*.tsp` (`lib/model_lib.tsp`), generated into
  `models/generated/directory.protected.json` with each object's container,
  read by `common/protected_fields.ts`. It starts from each object's naming
  and required fields and the memberships: a person's `uid`, `cn`, `sn`; a
  group's `cn`, `member`, `uniqueMember`, `memberUid`; a role's name and its
  three member lists; an application's identifier and `cn`; the naming `cn`
  of a device, a SPIFFE registration, a federation relationship and an
  attribute source; the back-links. An entry takes the lists of the objects
  filed under its parent's RDN (people and service accounts share
  `ou=users`); the operational object's (`memberOf`, `stsMemberOfRole`) are
  on every entry. `data-model-directory.md` draws the table.
* **An update, not a create or a delete.** Each door's create and delete
  rules are unchanged. A write that changes no value set (an add of a value
  held, a replace with the same values in another order or case) is not an
  update of the field.
* **Two halves.** A door states its principal with `ProtectedFields.as()`
  (SCIM's `writePrincipal()`, `/admin-api`'s `writePrincipalFor()`,
  `/account-api`'s), and the directory asks `ProtectedFields.refusal()` where
  an existing entry is replaced (`putEntry()`, after the back-links and
  identifiers are carried) and where one person attribute is written
  (`writePersonAttribute()`), answering `STS-LDAP-0308` in putEntry's refusal
  shape. **The LDAP socket asks it itself** (`protectedLdapRefusal()`, on the
  modify's working copy and on a modifyDN's RDN, `STS-LDAP-0309`): the bound
  DN must hold Admin Write in the default realm or this one. A write with no
  principal is the service's own and is not asked.
* **The service's own writes are not asked, by decision** (rcbj,
  2026-12-19): federated sign-in provisioning, registration's default
  groups, seeds and scheduler jobs write with no principal, because the
  rule governs a CALLER's update and these are not one.
* **One narrower grant, at one door**: a principal may state `mayChange(dn,
  fields)`, asked only when `holdsAdminWrite()` says no. `/admin-api` states
  it for a Security Administrator's `admin:security` token, covering only
  who holds SECURITY_ADMIN — the role entry's member lists and the roster's
  Security Administrator group's `member` (rcbj, 2026-12-19) — and for an
  owner's `owner:write` token, covering only the three member lists of a
  role its subject owns and that is open to its owners, SECURITY_ADMIN
  never, and the three member lists of a group it owns, a console roster
  group never (rcbj, 2026-12-19, after #2978; `mgmt-api/CLAUDE.md`).
* **Asked at the write.** A principal's `holdsAdminWrite()` reads the roster
  or the role register when the directory asks, not when the request arrived:
  a role revoked while a request waits is revoked for its write
  (`tests/protected_fields.js` holds it).
* **A consequence is the directory's own write.** `dropMemberships()`,
  `forgetGroupMemberships()`, `moveGroupMemberships()` and `roles.js`'s
  `forgetMember()`, `renameMember()` and `forgetApplicationRoles()` run under
  `ProtectedFields.asDirectory()`: a delete or a rename a door was allowed to
  make takes its DN out of, or follows it through, every group and role.
  **So does SCIM's second write of a create** (`createUser()` made the entry,
  `writePerson()` puts SCIM's values over it): it is the create.
* **In development a bind checks no password**, so a bind as an
  administrator's DN is one, as the console's development sign-in is. What it
  stops there is the anonymous connection, or a non-administrator's bind,
  changing a membership or a name.

## `entryUUID`: THE ONE THING ABOUT AN ENTRY THAT NEVER CHANGES, AND A PERSON'S `sub` (2026-09-14)

**A person's `sub` is `urn:uuid:<entryUUID>` in both modes**, and a SCIM resource's `id`
is the bare `entryUUID`. Until this date `sub` was `urn:sts:user:<username>` — a rename
changed it, and a person deleted and re-created under the same name inherited it — and a
SCIM id was the DN, which a rename reassigned. `authn/CLAUDE.md`, *What an authenticated
identity is here*, carries the design and rcbj's choices; this is the directory's half.

| Rule | Where |
|---|---|
| **Assigned in `putEntry()` and carried through every overwrite** — taken from the entry already at that DN, never from the attributes a caller handed in, because most writers REBUILD the attribute set | `putEntry()` |
| **A rename keeps it**: `modifyDN` moves the stored object | the modifyDN handler |
| **A delete and re-create is a new value**: nothing at the DN to carry | `putEntry()` |
| **Seeded entries get a name-based (v5) UUID** over the realm and the DN; every other entry a random (v4) one. The seed runs on every start, so a random value gave alice a new `sub` per restart in memory mode | `backfilledEntryUuid()` |
| **A restored or replicated row without one is backfilled the same way**, so every process computes the same value without writing it back | `applyEntry`, `replaceRealm` |
| **NO-USER-MODIFICATION in BOTH modes** (RFC 4530 section 2): an add or modify naming it is `STS-LDAP-0076`, a modify replacing everything keeps it, `addValues()` and `applyFederatedAttributes()` never write it | `ALWAYS_PROTECTED_OPERATIONAL` |
| **Operational**: returned on a search only when asked for by name | `OPERATIONAL` |
| **Looked up through a validating index** — a hit is checked against the store, a miss rebuilds once per directory version, so a foreign subject cannot cost a walk per lookup | `entryByUuid()` |

**THE SUBJECT RESOLVER IS A SLOT THIS FILE FILLS**, `helpers.setSubjectResolver({
subjectFor, nameFor, namesFor, namesForAsync, warmNames, subjectsForAsync })`:
`helpers.userFor()` asks for a person's `sub` and `admin_stats.js`'s
`identityOf()` asks who a `sub` names. `subjectsForAsync` is
`subjectsForNamesAsync()`, many names at once (#881). Rule 3e's test answers
yes both ways round — `helpers.js` is a leaf this module requires, and a
require the other way would register every `/admin/ldap/*` route at #3. Both
answer in the ambient realm and only for PERSON entries. **A process with no directory has no subjects**: `userFor()`
gives `sub: ''` there rather than the retired name-derived form.

**WHICH PERSON A NAME IS IS ANSWERED HERE, BY THE WHOLE NAME (#3215).** A
username may contain an `@` (an email uid, a federated
`<relationship>~<subject>`, another Kerberos realm's principal), so
`subjectForName()` and `personKeyFor()` ask for the whole name and a name
nobody holds is nobody's: no part of it is tried in its place. Two callers
are told apart, by a function each, so that the exception is read at the call:

| Asked through `common/helpers.js` | Who asks it | An `@` nobody holds |
|---|---|---|
| `personKeyOf(name)` | everything that decides, or reads or writes an entry | the whole name |
| `personKeyOf(name, { principal: true })`, `principalNameOf(text)` | an administrator naming somebody, and whatever was handed a Kerberos principal | this realm's own `krb5.realm` comes off FIRST, compared exactly, even where an entry holds the whole text: that is the person Kerberos signs in. Such an entry is named there by its subject. Anything else is the whole name |
| `signInNameOf(typed)` | the sign-in screen, the password grant, a UsernameToken and a reset request, ONCE and before anything is checked | product: as typed. Development, which checks no password: the part before the last `@`, as it always was |

`keyFor` and `signInFor` are their halves of the slot above. An indexed
lookup and never a walk, and none at all for a name with no `@`.
`admin_stats.js`'s `identityOf()` and `identityKeyOf()` ask no directory and
are for a page and for counting; `tests/person_name_resolution.js` lists the
files that may ask them.

**A SUBJECT IS NOT A USERNAME, AND NOTHING IS CREATED NAMED AFTER ONE.** `createUser()`
refuses a `urn:uuid:` or bare-UUID name (`STS-LDAP-0090`) and `autoCreateUser()` creates
nothing for one (`STS-LDAP-0091`): `identityOf()` has already resolved every subject this
realm knows, so what arrives in that shape names nobody here, and an entry named after it
would be a second person answering to somebody else's subject. `locateEntry()` looks a
`urn:uuid:` up and never says where an entry "would go".

**`deleteOldRdn` IS HONOURED SINCE THE SAME DAY** (RFC 4511 section 4.9), on the socket
and through a dispatched operation (`operationRequest()` carries it). It was ignored, so
renaming `uid=alice` to `uid=alicia` left `uid: alice` resolving to the renamed person. A
rename of a person also calls `noteAccountChange('updated', …)` now, with
`{ renamed: true }` since 2026-11-30, so the person is mailed the
`credential-changed` notice (`common/CLAUDE.md`, the mail uses; ASVS 5.0.0
6.3.7).

**SCIM's four entry points take either an id or a DN**: `readPerson()`,
`readGroupEntry()`, `deletePerson()` and `deleteGroupEntry()` begin with
`dnForResourceId()`, and `groupsFor()` does too, so `/admin-api/groups?group=` answers a
SCIM id. `resourceIdOfDn()` is the other direction, for member and manager values.

**TWO PROCESSES THAT CREATE ONE PERSON AT ONCE KEEP BOTH VALUES** (the same day).
A request worker knows only its own store until replication reaches it, so two first
sign-ins by one person on two workers each assigned a random UUID, each issued tokens
under it, and the store kept one row. `applyEntry()` asks `mergeCreateRace()` about
the row it is replacing: the COMMITTED value stays `entryUUID` (the lower of the two did
until #3327) and the loser's goes on `stsEntryUuidAlias`, and a
microtask writes that answer back as this process's own write — after the replication
applier has recorded the row it applied, before any request can read the entry. Only the
process that lost writes it, once. A RE-CREATE is not merged, so a coalesced delete cannot
alias a deleted person's subject onto a new one: `applyEntry()` asks only when
persistence says `racing`, that the store never held the copy being replaced
(`persistence/CLAUDE.md`, #3327), and `CREATE_RACE_WINDOW_S` (60s) is a second bound.
The alias is carried by `putEntry()` and
a modify, indexed by `entryByUuid()`, operational and client-unwritable like `entryUUID`.
Downstream, `authn.js`'s `sameIdentity()`, `person_assertions.subjectIsSelf()` and
`oauth2.js`'s refresh (which KEEPS the aliased `sub` its relying party holds) resolve an
alias to its entry.

**A RENAME MOVES THE PERSON'S ROW IN THE IDENTITY REGISTER**: the modifyDN handler calls
`stats.renameIdentity()`, and token, session and code records are filed by
`stats.holderKeyOf()`, which prefers a resolvable subject over the name they were made
under. **A modify of a row with no `createTimestamp`** — one imported or written by hand —
used to write `undefined` into it, and every SCIM list after that threw
(`Cannot read … 'slice'`); it takes the entry's `createdAt` or stays absent.

`tests/stable_subject.js` is the contract, in two processes for the determinism claims;
sixteen mutants across this file and the others the change touched, all caught, and
twenty more for the race, the rename and the timestamp.

## A PERSON AS AN LDIF FILE: `person_ldif.ts` (rcbj, 2026-11-14)

The application page's Import / export tab (#546, `common/CLAUDE.md`) on
Directory → Users → (a person), as `export-ldif` and `import-ldif` on
`usersAction()` and `POST /admin-api/users/{action}` (rule 7). The file's
header argues each rule; what a maintainer must not undo:

* **DECLARED MEANS WHAT A CREATE TAKES.** An export writes the attributes
  `personAttributesFrom()` accepts — `vc_claims.ts`'s catalogue and the
  person editor's universe, custom attributes included (`creatable()` asks
  the same two) — so a file round-trips through `createUser()`, which is the
  import's create: the attribute policy, the DN rules and one entry per
  person are its checks, not a copy. Everything else the entry holds that is
  not a credential below is RECORDED and is neither exported nor imported
  (STS-LDAP-0219): sign-in methods, federation sightings, consents, the
  account's flags, pending links. The account's state (disabled, MFA
  required, delegation flags, a service account) is set again by its own
  controls where the person lands.
* **THE CREDENTIALS ARE `CREDENTIALS`, A CLOSED TABLE**: the password's hash,
  the TOTP record, the passkeys and both user handles, the recovery codes,
  the app passwords, stored certificates, HOBA keys and the CIBA code's hash.
  Exported only with the box, UNENCRYPTED: the two sealed records (TOTP,
  a legacy recovery-code set) are OPENED with `credentials.ts`'s labels and
  sealed again on import where the key persists; one that will not open
  refuses the export (STS-LDAP-0215). A credential a subsystem mints
  (Kerberos keys, key pairs, enrolled certificates, enrolment secrets,
  published DIDs, self-issued subjects) is never exported and refused on
  import. **A new credential attribute on a person owes a row there, or a
  decision that it is minted.**
* **A PASSWORD ONLY AS A HASH THIS SERVICE WRITES** (`isHashedSecret()`): a
  hash cannot be held to the password policy (#546's rule for a client
  secret), and a clear one is refused (STS-LDAP-0220) for `set-password`.
  **No Kerberos key is derived** — the imported person has none until the
  password is set again; the answer says `kerberosKeys: false`.
* **NEVER OVERWRITES, AND NO `entryUUID`.** An existing username is
  STS-LDAP-0218; an `entryUUID` in the file is refused, and the create mints
  one, for `ALWAYS_PROTECTED_OPERATIONAL`'s reason. A passkey user handle or
  a stored certificate somebody in the realm holds already is refused,
  before anything is written: each finds ONE person.
* **THE CREDENTIALS ARE WRITTEN THROUGH `writeImportedCredentials()`**, after
  the create, in their stored forms: a third door that writes
  `stsWebauthnCredential`, so it derives the Android marker and tells the
  passkey report (#942), stamps `pwdChangedTime` for a password, and touches
  once. A failure there leaves the person made without them
  (STS-LDAP-0221). The CAEP credential-change per kind is the action's.
* **NO GROUP MEMBERSHIP**, as #546 exports no relationship: a membership is
  on the group's entry, and a group in another realm is another group.
* **THE DIRECTORY IS READ OUT OF `require.cache`**, never required: this file
  is loaded with `admin-core/admin_actions.ts` at 18 and this module
  registers routes at 21 (rule 1). No slot.
* **AN IMPORT CLAIMS ITS NAME LIKE A CREATE** (`mgmt-api/admin_api.ts`,
  `runClaimed()` with `usernameOf()`), and an import naming a person policy
  reference is the Security Administrator's (`common/security_operations.ts`).
  Export and import both ask for a recent sign-in (`REAUTHENTICATED_ACTIONS`).

Audited as `user.export` and `user.import`, names only. `tests/user_ldif.js`
in process; `tests/protocol/sts_application_ldif.js` section e over HTTP.

## A DOOR THAT IS NOT THIS FILE: THE BULK IMPORT (#629, 2026-10-14)

`persistence/bulk_import.js` writes people into `ou=users` without this
file running — offline, with the service stopped — and promises the rows are
what an LDAP add by an Admin Write binder would have left. So **a change to
what `putEntry()`, `fillPreferredLanguage()`, `verifyWrittenMail()` or the
one-entry-per-person rule (`existingUserEntry()`, `byName`) does on a create
is owed there too**, in `storedOf()` and `classify()`. Its normalizeDn is
this file's rule, spelt again. `persistence/CLAUDE.md` (*THE BULK IMPORT*)
has the rest.

## A NEW USERNAME WRITTEN LIKE ANOTHER PERSON'S PRINCIPAL (#3349, 2026-12-24)

**`principalNamesake()` is the one check, asked where a taken username is asked
about.** In a realm with a KDC, `alice` and `alice@<this realm>` are written
alike as Kerberos principals, and the first holder keeps the name: a new one is
refused `STS-LDAP-0312` in either direction. Its header lists who asks it
(`createUser()`, the LDAP add, modify and rename, SCIM's update,
self-registration, a federated newcomer in `autoCreateUser()`) and who is not
asked about. Which names are alike is `krb5_principals.js`'s
`namesWrittenAlike()`, and it answers none where the realm has no KDC. It costs
a create two or three indexed lookups. A registration waiting to be activated
is a person here like any other.

**Two creates at once share a claim**: `createClaimSpec()` claims `alice` for
`alice@<this realm>` as well, so the second waits, catches up and is refused.
A door that claims nothing for a taken username (a rename, a SCIM update, a
sign-in that creates) claims nothing for this either. The offline bulk import
does not ask; the KDC decides about such a pair at each request.

## A CREATE WAS A FUNCTION OF DIRECTORY SIZE, AND THE USERNAME INDEX IS WHY IT IS NOT (2026-09-07)

`existingUserEntry()` is where the one-entry-per-person rule is ENFORCED: every
door that creates somebody asks it first, and a hit is a refusal. Its fast path
is a lookup at `uid=<name>,ou=users` and answers a RETURNING person in one Map
hit — **but it misses BY DEFINITION for somebody who is not there yet, which is
exactly what a create is.** So every create fell through to a walk of the whole
realm, comparing each entry's `uid` values and RDN value against the wanted
name, and five thousand creates walked a store that was five thousand entries
long by the end of it.

**THE 2026-09-06 BULK-LOAD BASELINE HAD ALREADY MEASURED THIS AND NOBODY READ
IT AS A DEFECT.** It records a create going from 9ms at the 500th person to 54ms
at the 5,000th, through all three doors, and calls it "not constant-time in
directory size" — which is true and is the symptom rather than the cause. A
create is not supposed to be a function of directory size. Driven in process
with no HTTP in the way, the walk cost 0.73ms at the 500th person and 13.45ms at
the 5,000th: 34 seconds for the five thousand, all of it on the one thread this
process answers every socket from.

With the index it is flat at 0.025ms — **0.14 seconds for the same five
thousand** — and the last person costs what the first did.

The index holds every name an entry under `ou=users` answers to, its `uid`
values AND its RDN value, against that entry's key in the store. Both, because
that is the pair the walk compared: an entry added by hand as
`cn=Alice Example,ou=users` carrying `uid: alice` was found under either, and an
index holding one of them would have quietly narrowed the rule it enforces.
First entry wins, because the walk stopped at its first hit and the store
iterates in insertion order — so the entry the index names is the entry the walk
would have returned.

**A LIVE `stsPseudonym` IS A NAME IN THAT INDEX (#644).** `writePseudonyms()`
is the one writer. A value it has stored is found the way a `uid` is,
lower-cased, and `name_keys` is that same set. A pending verification
address is absent from the index, so signing in with it still finds whoever
the fold already named. The issued subject stays `urn:uuid:<entryUUID>`.
The issued username, once the entry exists, is the filing name.

**IT IS MAINTAINED INCREMENTALLY, WHICH `groupIndexNow()` BESIDE IT DELIBERATELY
IS NOT, and the difference is the shape of the load rather than a change of
mind.** A group index is read once per token and written rarely, so rebuilding
it on the first read after any write costs nothing. A username index is read and
written by the SAME operation — a create asks it, is told no, and then adds to
it — so a rebuild-on-write cache would rebuild once per create and leave the
quadratic exactly where it was.

**A WRITER OF ONE ENTRY NAMES IT (#2376).** `touchDirectory(dn)` moves only
that entry's ancestors' clocks (`subtreeClocks()`) and journals only that
DN; `touchDirectory()` with none moves every container's clock and makes the
flush diff everything. The in-place credential and person writers a sign-in
makes (`writeStoredPassword()`, `writeTotp()`, `writeHotp()`,
`writeBackupCodes()`, `writeAppPasswords()` and their siblings, each writing
one `stored` entry) passed none until #2376, so every sign-in invalidated the
policy listing and the XACML revision cache (`xacml/CLAUDE.md`). A new
writer of one entry passes its DN; a writer that touches several, or cannot
say, passes none, which is slower and never stale.

**AND A STALE ANSWER IS STILL IMPOSSIBLE, BY THE MECHANISM THAT WAS ALREADY
THERE.** The cache carries the `directoryVersion` it is current for, and the
section below is the reason that is enough: every writer in this service is
required to call `touchDirectory()`, which bumps it. **Only `putEntry()` updates
the index in step, and only for a DN that held nothing** — every other writer,
every delete, every modify and every overwrite simply leaves the version behind
and the next read rebuilds. So a writer nobody hooked costs a REBUILD and can
never cost a wrong answer, which is what makes hooking one site rather than
fifteen the safe choice rather than the lazy one. It is the same bargain the
group index makes, taken one step further.

The `usersDn()` it was built against is kept and compared as well, which the
group index does not do. That container moves when `global.domain` changes and **a
settings change bumps no directory version at all** — so without it, changing the
base would leave an index describing a container nothing is in any more.

### And the index was defeated by nine version bumps, on the SCIM door only

The first implementation was correct and, on the `invent: true` path, no faster
at all — 0.63ms at the 500th person and 13.03ms at the 5,000th, which is the
quadratic exactly as it was. **That path is the SCIM door**: `scim.js` calls
`createUser()` without `invent: false` while `/admin-api` sends it, so the
management API went flat and SCIM did not.

`applyVcAttributes()` was the reason and the mechanism is worth keeping,
because it is the failure mode this whole arrangement is built to have. It
fills the attributes a credential claim set needs on a person who arrived with
none, and it called **`touchDirectory()` once per attribute** — nine bumps of
`directoryVersion`, immediately after `putEntry()` had folded that person into
the index. So the index was stale before the very next create, which rebuilt it
by walking the realm.

**Nothing was ever wrong, and that is the point.** The version check did its
job: a write it did not know about cost a REBUILD and never a wrong answer. What
it cost instead was the entire benefit, silently, on one of the three doors —
which is the honest price of choosing safety over hooking every writer, and the
reason the fix is a measurement rather than a bug report.

Two changes: one `touchDirectory()` for one logical change (nine schedules of
the persistence write became one, which is worth having on its own), and the
index is told the entry has GAINED names rather than left to rebuild.
`noteUsernameIndexRefresh()` is **only valid for a mutation that adds names and
removes none**, which is a precondition rather than a caution — this function
fills attributes that are ABSENT and never replaces one, and `uid` is among the
attributes it can fill. Any other shape of write must still leave the version
behind. Flat at 0.05ms after.

**`applyEntry()` broke that precondition until CI run #532 (2026-11-19).** It
called `noteUsernameIndexRefresh()` for a row from another process, and such
a row can REMOVE a name — a pseudonym taken off, a `uid` changed. The old name
stayed in the index pointing at the entry, the index was stamped current, and
that worker signed the address in as its former owner for as long as nothing
else made it rebuild (`sts_pseudonyms` step 9, product mode). It shows only
where a process holds the directory whole and resolves names through this
index — every MariaDB process, since a window needs PostgreSQL's bridge; a
windowed worker asks the store (`byName`). `applyEntry()` now reads the names
of the entry it replaces and calls `noteUsernameIndexPut()`, as a local
overwrite and `commitPseudonymChange()` do. `tests/pseudonym_index.js` 6.

### And under it was a third one, in the GROUP index, on the same door

With the create flat at 0.05ms the SCIM door was still growing — 11.1ms at the
1,000th person and 46.7ms at the 5,000th, driven over HTTP. Measured in process,
a create ALONE was flat while **a create followed by `groupsOfUser()`** went
0.379ms at the 500th to 2.567ms at the 3,000th.

**A SCIM User resource carries `groups`**, so the bulk load asks for that index
once per person — and `groupIndexNow()` rebuilds on ANY write, which is the
right policy when reads are rare relative to writes and quadratic when a write
and a read are the same operation. The LDAP door never showed it because an
`add` builds no SCIM resource, and `/admin-api` never showed it because its
create response carries no groups.

The fix is the same shape as the username index's and rests on **a narrow
invariant that has to be stated, because it is the only thing making it safe**:
`buildGroupIndex()` calls `groupRuleFor()` on every entry and returns early on a
falsy one, so a non-group entry contributes to neither half of that index — and
a person's own `memberOf` is not in there either, because `groupsOfUser()` reads
it live off the entry and looks the value up in `byDn`. So a write of an entry
that is not a group by placement or by object class **cannot have changed the
index**, and `putEntry()` stamps the cache forward instead of leaving it to
rebuild. A group write — every membership change — still rebuilds, which is the
ordinary path.

Two details that are easy to get wrong. The `size` is stamped as well as the
version: that check is documented beside the builder as a second line of defence
against a writer that forgot to bump, and leaving it alone would have made the
whole stamp a no-op, since a create changes `entries.size` by definition. And
**the cache declaration moved up beside the username index's**, because
`putEntry()` now reaches it and `putEntry()` runs while this module is still
loading — the seeding does it — so a `const` declared further down the file
would not exist yet. The builder and `groupIndexNow()` stayed where they are.

**If either half of that invariant ever stops holding, the stamp has to go.**
Flat at 0.05ms after, and a group write is still visible to the very next
read — which is the property `groupsOfUser()` exists to keep and the one thing
here worth a test of its own.

### AND SINCE #618 THE STAMP IS GONE: THE GROUP INDEX HAS A CLOCK OF ITS OWN (2026-10-14)

The stamp covered `putEntry()` and the whole-directory applier and nothing
else. On the 1M load on 8081 every LDAP add still rebuilt the index — the
add's own authorization asks `rolesOf()` → `groupsOfUser()`, and the person
another worker had added a moment before had reached this one through the
WINDOWED applier (`forgetEntry()`), which stamped nothing: about 5 s of
every 30 s of a request worker. And the stamp was wrong in one case: a group
OVERWRITTEN by a non-group was stamped as "not a group" and stayed in the
index.

So the index is keyed on `groupsVersion`, moved by `touchDirectory()` itself
(`noteGroupsTouched()`) — every writer covered, none hooked. A write naming
no DN moves it; a write naming one moves it when the entry WAS a group when
the index was built (the index's own `byDn`) or IS one now, read where this
process holds it and never from the store (`DirectoryWindow.heldIn()`: a
windowed key it does not hold moves the clock). `forgetEntry()` hands it the
store's row, so a person another process made is classified without a round
trip. The invariant above is what makes it exact; the index also keeps the
`usersDn()` and `groupsDn()` it resolved against. The size net is kept
outside a window (a size that moved while `directoryVersion` did not), and
not cast in one, where the size is the store's count. What still moves the
clock for nothing is a DN-less `touchDirectory()` — fifty-eight callers,
none on an add.
`tests/group_index_clock.js` interleaves person adds, replicated person and
group changes, local group writes and overwrites, in both modes, and checks
after each step that the index held equals a fresh build — and, in a window,
that an add asks the store nothing a rebuild asks.

**THE SERVICE ACCOUNTS HAVE A CLOCK ON THE SAME RULE (#759, 2026-10-20).**
`serviceAccountNames()` walked the holders of `stsServiceAccount` through
the store, and the XACML scope decision asks it on every sign-in
(`ownership.ownsAnything()`). It is kept per realm
(`serviceAccountListings`, with the DNs it found) until
`serviceAccountsVersion` moves, and `noteServiceAccountsTouched()`, beside
`noteGroupsTouched()` in `touchDirectory()`, moves it for a write naming no
DN, a DN the kept answer holds (it WAS one), an entry that IS one where this
process holds it, and a windowed key it does not hold. Every other write —
a sign-in's consent, a password — leaves it. `ldap.service-accounts` on
`/admin/caches`; `tests/sign_in_owner_reads.js`.
`serviceAccountNamesAsync()` is that list for `/admin-api/users` and
`/admin-api/mfa` (#798): the holders through `holdersAsync()`
(`withAttribute` on the read pool, the store's row taken with no second
`byKeys`). The kept list is written only when `serviceAccountsVersion` did
not move while it was asked, so a write that landed during the walk is not
replaced with the older answer.

### AND A FOURTH, WHICH IS THE SAME DOOR AND THE SAME LESSON A THIRD TIME

With the create flat and the group index kept, the SCIM door was STILL growing
over HTTP — 13.7ms at the 1,000th person and 48.0ms at the 5,000th — while an
in-process probe of `createUser()` plus `groupsOfUser()` was flat at 0.05ms. The
probe was not the shape SCIM uses.

**A SCIM CREATE IS TWO WRITES.** `scim.js` calls `createUser()`, which puts the
entry, and then `writePerson()`, which puts it AGAIN with the SCIM attributes
merged over it — and `putEntry()` is a SET, so the second one is an OVERWRITE.
The first implementation of `noteUsernameIndexPut()` declined to follow an
overwrite, which was safe and left the index stale at the end of every create
through that door. `/admin-api` and the LDAP socket never showed it because
neither writes twice.

**Why declining was tempting is worth keeping, because it is the hard half.**
The names the OLD entry answered to are still in the index, pointing at somebody
who may no longer have them. So an overwrite now takes them out — but only the
ones that pointed AT THIS ENTRY, because a name mapping to a different DN
belongs to whichever entry the walk would have found first and is not this
write's to remove. Then the current names go in.

**The state that exercises the removal is an ordinary one and not a contrived
one**: an entry whose RDN is not its uid, which is what a client certificate's
entry is (`cn=<CN>,ou=users`, carrying no uid until something writes one).
Where the DN is `uid=<name>,ou=users` the old uid is ALSO the RDN value and
survives the edit either way, so nothing is removed and a test built on that
shape cannot see the branch at all — which is exactly what the first version of
`tests/directory_indexes.js` did, and why a mutant that removed the removal
passed it. The measured shape — create, read back, write, ask for groups by DN —
is flat at 0.07ms.

### AND A FIFTH, ON THE SAME DOOR, WHICH WAS NOT AN INDEX AT ALL

2026-09-07. With all four of the above fixed the SCIM door was still quadratic
over HTTP, and by a wide margin: **5,000 creates in 197.6s, 8.18ms at the 500th
person and 39.42ms at the 5,000th**, while `/admin-api` did the same five
thousand in 4.1s and LDAP in 2.2s — both flat, both against a directory
*larger* than the one SCIM started against.

**That last clause is the tell, and the bulk-load jobs tell you not to look at
it.** Each of the three prints "compare the `users.create` row with a run that
started from a similar number, not with the other two doors' rows in the same
suite", because they run one after another against one directory nothing
deletes from. Here the caveat pointed the wrong way: SCIM runs FIRST, against
227 entries, and was forty times slower than a door reading ten thousand. When
a caveat and the numbers disagree that badly it is the caveat that needs
checking.

**The cause was not an index. It was a whole-realm sweep called once per
person.** `scim.js` ended a create with `directory.populateVcAttributes()` — the
function that walks every entry under `ou=users` TWICE and fills in the
attributes the credential claim set asks for. It was there for a real reason:
`createUser()` runs `applyVcAttributes()` on the entry it makes, and the
`writePerson()` that follows REPLACES the attribute set with SCIM's window
merged over it, so an invented value the client did not send is gone again.

What was wrong is the SIZE of the hammer. That function is exported with a
comment saying a batch of fifty creates should sweep once "and the caller is
what knows the batch is over" — and **SCIM has no batch**: every POST is one
create, so every create was a batch of one that swept the entire realm.
`/admin-api` and LDAP never called it at all.

`populateVcAttributesAt(dn)` is the batch-of-one case and is what that line
calls now — the sweep's own two membership tests applied to the one entry, then
`applyVcAttributes()`. The sweep is untouched and still right for the two
callers that mean every entry: startup, and a change to WHICH attributes the
claim set asks for, which is a fact about the directory rather than about one
person. **197.6s → 58.2s** in the suite's own job.

### AND A SIXTH, WHICH WAS NOT THIS DOOR'S AT ALL: the access gate's three walks

The SCIM door was still growing after that — 4.73ms to 19.71ms across 5,000 —
so it was profiled rather than reasoned about (`node --cpu-prof` writes nothing
for this service; use an `inspector.Session` wrapper). **`normalizeDn` was 24%
of all non-idle CPU**, called from three places that each walked the whole realm
and tested every entry with `isUnder()`: `allPolicies()`, `allRoles()` and
`applicationEntry()`'s by-identifier fallback.

**None of those is SCIM's.** The XACML access gate asks for the policies and the
roles on EVERY gated request, so every call to `/scim`, `/admin`, `/admin-api`,
`/portal` and `/xacml` walked the directory three times — to read a few dozen
policies and roles out of a store holding thousands of people. The bulk load
only made it visible by doing it five thousand times against a directory that
was growing underneath it.

**IT COULD NOT BE KEYED ON `directoryVersion`, AND THAT IS THE WHOLE DESIGN.**
Every writer bumps that, so a policy listing keyed on it would be invalidated by
every person created — which is precisely the load it is expensive under. It
would have been correct and worth nothing, which is this file's own failure
twice over already. So the clock is PER CONTAINER: a write records the version
against every ANCESTOR of the DN it landed on, and a listing of `ou=policies`
stays current until something is written under `ou=policies`. Five thousand
creates bump `ou=users` and the realm root five thousand times and never touch
the policy container.

**Invalidation is safe by default and that is load-bearing.**
`touchDirectory(dn)` takes the location OPTIONALLY. A caller that names where it
wrote gets a precise invalidation; **a caller that says nothing invalidates
every listing at once.** There are about thirty callers of that function here
and they are held to it by prose rather than by the compiler, so the failure
mode of forgetting to annotate a writer — or of adding a new one later — is a
slower cache and never a wrong answer. Only the two writers on the hot path
(`putEntry()` and `applyVcAttributes()`) are annotated at all; the other
twenty-eight behave exactly as they did.

**A write that names its DN costs a kept listing that entry, and no walk**
(#3028, 2026-12-23): `noteWriteUnder()` notes the key on each ancestor's
listing and `currentListing()` takes it from the store at the next read. Every
token request writes an application's counter, so until then every one walked
the whole realm, its agents and delegations included. It holds because a
`touchDirectory(dn)` is about that one entry: a writer that changes several
touches each, or names none.

Only ANCESTORS are recorded, never the DN written to: `subtreeVersion()` is only
ever asked about containers, and recording leaves would put one key in that map
per entry in the directory for nothing.

**5,000 creates over SCIM: 254.6s before either fix, 59.6s after the fifth, 7.7s
after this one.** 1.94ms at the 500th person and 1.40ms at the 5,000th — the
cost now FALLS as the directory fills, which is the JIT warming up on a
constant-time path, and is the shape the other two doors have always had.
`normalizeDn` is absent from the profile; what is left at the top is idle time,
GC, key generation and scimmy's own coercion.

### AND A SEVENTH: `allApplications()` WAS STILL A WALK OF THE REALM (2026-09-12)

The sixth section moved `allPolicies()`, `allRoles()` and `applicationEntry()`'s
fallback onto `entriesUnder()` and left `allApplications()` and
`applicationCount()` walking every entry in the realm. That was cheap while
nothing asked for the whole registry per request. Then `ssf/ssf_streams.ts`
started asking — once per event, per stream, to find a stream owner named by an
`ssfReceiverId` — and a SCIM create emits an event per person. A dispatched bulk
load profiled with half a worker's CPU in `normalizeDn()` under
`allApplications()`, thousands of barrier timeouts behind it, and creates
slowing from 11/s to 5/s as the directory filled. Both use the cached listing
now. Measured in process with ~2,000 people: 200 `applications.list()` calls in
51 ms against 518 ms for the walk.

### AND AN EIGHTH: THE CONSOLE'S LISTS PAGE BEFORE THEY COPY (#352, 2026-09-29)

On testidp (29,267 people) every console list that started from the directory
built and decorated the whole realm to draw one page. The rule since is
**population from keys, filter and sort on the keys, page, then read**, and
each piece below is shaped so that #349's postgres window can answer it with
one statement; the function's own comment names the statement.

* **`personRows()`**: the realm's people as `{ key, name, dn, uid }`, each DN
  normalised ONCE, sorted exactly as `allPersons()` sorted, kept on the
  `ou=users` subtree clock (`ldap.person-keys` on `/admin/caches`).
  `allPersons()` reads it and copies each entry; `personNames()` and
  `personDns()` copy nothing, and are what the two `persons()` slots and the
  roster's candidates read now. The sort used to normalise both DNs in every
  comparison — about 900,000 calls at testidp's size.
* **`residentsPage(after, limit)`**: the cells page's keyset, a binary search
  over the same rows sorted by lower-cased first `uid`, reading `limit`
  entries. It was `allPersons()`, a filter, a sort and a slice, so the cursor
  bought nothing. **In a window (#359)** `residentsPageAsync()` asks one
  `rdnPage` of the direct children of `ou=users` and drops projections and
  entries with no `uid`. The order is the RDN's, which for `uid=<name>` is
  that name, and the cursor answered in `next` is that RDN.
* **The list's member counts** are a Map lookup per value
  (`memberPresenceOf()`), not a resolution. (`memberOfClaims()`, the one
  walk that answered who claimed each group through their own `memberOf`,
  went with that column in #1622.)
* **`/admin/ldap/directory`** sorts `{ dn, origin }` with one collator and
  copies the attributes of the shown rows only (`directoryRowOf()`); a `q`
  that the DN does not decide is the one thing that still looks inside an
  entry, because it searches values.
* **`countDeviceEntries()`**, and `personKeyInfos()` / `delegationFlaggedPersons()`
  testing their attribute before `isPersonEntry()` normalises anything.

**A replicated write now moves its own realm's clocks.** `applyEntry()` and
`removeEntry()` call `touchDirectory()` inside the row's realm. The change-log
applier already ran there; a flush's outcomes (`applyDirectoryOutcomes()`)
did not, so a merged or conflicting row of another realm moved the DEFAULT
realm's subtree clock and left its own where it was — which every listing kept
on a subtree clock (`entriesUnder()`, the application registry's, the person
keys) would have missed.

`tests/admin_paging_directory.js` counts each of these over a realm of three
thousand people.

### The mutation record, and two mutants that were equivalent rather than missed

Caught: the group-index stamp applied to group writes as well (6 assertions
red, including the headline "the very next read sees it"), and an overwrite
that folds new names in without removing departed ones (2 red, one of them the
consequence that matters at the door — the departed name can be given to
somebody else).

**Two were equivalent and are recorded rather than counted**, per
`tests/CLAUDE.md`'s rule. Both mutated the REMOVAL loop — deleting
unconditionally, and dropping the "was it ours" guard — and both are
behaviour-preserving here for the same reason: the removal is immediately
followed by the loop that re-adds the entry's current names, so a name wrongly
removed is put straight back. The guard is defensive against a shape the
directory can hold and this suite does not build (two entries claiming one name,
the index pointing at the first, the second overwritten), and it is kept for
that rather than because a mutant demanded it.

### WHAT IS STILL QUADRATIC, MEASURED AND LEFT ALONE: a membership write read back

`addGroupMember()` followed by `groupsOfUser()` measured 4.69ms at the 200th
write and 8.46ms at the 1,000th, against a directory of 4,000 people. **That one
is inherent to the current design rather than an oversight**: a membership write
IS a group write, so it genuinely changes the index and the stamp above rightly
declines — and the read that follows rebuilds by walking the realm.

**It shows on the SCIM door and nowhere else, for the same reason the create did
and it is worth stating because it looks like a contradiction of the numbers
above.** The LDAP door writes 5,000 memberships at 0.19ms each because an
`ldapmodify` never READS the index — a rebuild is triggered by a read, not by a
write, so five thousand writes with no read between them cost one rebuild at the
end. `/admin-api` is 1.32ms for the same reason. SCIM is 31ms because its
response is a resource that carries the membership, so every write is followed
by a read.

**The fix, if it is ever wanted, is a genuinely incremental group index** —
a membership write touches exactly one group entry, so its contributions to
`byMember` and `byDn` could be withdrawn and re-added rather than the whole
thing rebuilt. That is a real piece of work rather than a stamp, because the
membership's back-links (`memberOf`, `stsMemberOfRole`, #1622) are edited
in the same turn, so an incremental update has to withdraw and re-add a
group's contributions without disturbing the links `back_links.ts` writes. It was not attempted on 2026-09-07; the three fixes above were,
and this is the measurement that says where the next one would go.

## THE CONSOLE GATE'S REMEMBERED USERNAMES (#880; its review, 2026-11-13)

In a windowed process `existingUserEntry()` asks the store `byName` after the
`uid=` DN misses, and the `/admin-api` gate does that for the bootstrap
administrator on every request. #880 had the gate ask it off the event loop
first (`warmUserNamesAsync()`) and remember the answer, nobody included, in
`userNameAnswers` (`mgmt-api/CLAUDE.md`, *THE GATE READS THOSE ROWS OFF THE
EVENT LOOP*). The first version had three faults, which a review found:

* **It remembered every lookup, not only the gate's.** `existingUserEntry()`
  wrote down every answer it asked the store for, and `admin_stats.js`'s
  `identityOf()` asks that for every name anybody presents at a sign-in,
  before authentication. That was an unbounded Map, nonexistent names
  included, on no cache page.
* **Every caller read it, and a remembered "nobody" defeats
  one-entry-per-person.** `createUser()`, the LDAP add, `autoCreateUser()`
  and the other doors ask `existingUserEntry()` precisely to refuse a second
  person.
* **A replicated create did not always drop it.** The drop ran only inside
  `noteHeldNamesTouched()`, which returns at once when no add is in flight,
  and `forgetEntry()`'s busy-key branch calls no `touchDirectory()`, so the
  subtree clock does not move either.

What holds now:

* **Only `warmUserNamesAsync()` writes an answer** (`noteUserNameAnswer()`),
  and only when neither the `ou=users` subtree clock nor the drop
  `generation` moved while its question was out.
* **Only two reads use one.** `existingUserEntry()` consults the memo only
  while `rememberedNameReads` is above zero, which
  `withRememberedUserNames(fn)` raises around `fn` and lowers in a `finally`.
  The gate runs `admit()` inside it and calls `next()` after it returns, so a
  handler it admits, which may create a person, asks the store. The other is
  `admin_rbac.ts`'s `bootstrapState()`, which reads the bootstrap
  administrator's FLAGS through it (the roster's member
  `withRememberedUserNames`): `GET /admin-api/me` and the roster read those
  on every console request, after `next()`, and a flags read creates
  nothing. `ensureBootstrap()`, which may create that entry, reads directly.
* **Any write at, under or above the realm's `ou=users` drops it**
  (`dropUserNameAnswersFor()`): from `touchDirectory()`, which covers every
  local write and every replicated row applied with a touch, and from
  `forgetEntry()`'s busy branch. It bumps `generation` even when nothing is
  held. Outside a window it returns at once, because nothing is remembered
  there.
* **Bounded**: `USER_NAME_ANSWERS_MAX` (64) a realm, least recently asked
  dropped first, registered as `ldap.gate-usernames` (rule 3ap) with hits and
  misses counted at the gate's read.

`tests/admin_api_gate_warm.js` section 4 holds each rule: the registration and
the bound, a lookup outside the gate remembering nothing, `createUser()`
refusing a person the remembered "nobody" would hide, a replicated create on
a key busy here and on one not busy, and a write during the warm's question.

**`directoryWindowed`** is a hook this file also hands
`credentials.addDirectoryHooks()` (#786's review): a credential census that
fails in a windowed process is answered unknown rather than asked again one
name at a time (`common/credentials.ts`, `censusFailureRefuses()`).

## DELETING PEOPLE IN BULK, AND THE INDEXES A DELETE USED TO THROW AWAY (#351, 2026-09-29)

One SCIM Bulk of a hundred `DELETE /Users` held a request worker on testidp
for about a minute — long enough for its origin claim to lapse (#351's first
two parts are that side). Reproduced in process on a realm of 50,000 people
with 2,000 live sessions, it was 185ms per person, and almost none of it was
the delete:

* **`deletePerson()` and the LDAP delete called `touchDirectory()` with no
  DN.** That drops every cached container listing — so each RISC event after
  it walked the whole realm to find its stream's owning application — and
  makes the next flush diff the whole store. Both name the DN now, and so does
  `removeEntry()`, the change-log applier every OTHER process runs a delete
  through, which had the same DN-less touch once per entry.
* **The three indexes were rebuilt after every delete.** Puts fold into the
  username and group indexes (below); nothing told any index about a delete,
  and everything after one asks: the deleted person's `urn:uuid:` is exactly
  the lookup that misses, and the RISC register, the sign-out's session filing
  and every token read make it. `noteIndexesDelete()` takes the entry out of
  the username and entryUUID indexes and re-stamps the group index (a person
  is not a group). Exact unless two entries claimed one name or UUID, which
  each index now counts as it is built (`collisions`); then it rebuilds, as
  before. **The entryUUID index is kept by what can move a UUID rather than by
  `directoryVersion`**: a put folds in (`noteUuidIndexPut()`), a delete folds
  out, and a DN-less touch, a create race reconciled or a replicated entry
  replacing another marks it `dirty`; a miss on a clean index is
  authoritative, and a hit is checked against the entry it names. Before, an
  attribute changed in place — most writes — made the next miss rebuild it
  with two walks, which also made every SCIM create at 50,000 cost 38ms.
* **Reading and ending what each person held** was two folds of the token
  register and a walk of the sessions per person, and then a selective
  sign-out of the `krb5` row nothing can end (`STS-LOGOUT-0007`) —
  `logout/CLAUDE.md` and `common/CLAUDE.md` have that half.

**So a person's delete has one path, `removePersonEntry()`** — SCIM's
`deletePerson()`, the LDAP delete handler and a re-homing all reach it — and
its consequences go through a BATCH. `inPersonBatch(fn, { door })` runs `fn`
in an `AsyncLocalStorage` of its own (the realm's arrangement), so a SCIM
Bulk's degress handler — which scimmy calls once per operation, awaited —
adds to the batch its request opened, and another request's delete meanwhile
is not swept into it. The observers (RISC `account-purged`, OpenID Provider
Commands) are still told per person, at once; what each person held is
gathered and handed to `account_state.directoryDeletedMany()` together — at
every 500 deletes (`personBatchStep()`, which also yields a macrotask so a
Bulk of thousands never holds the event loop for all of them) and when the
batch closes. Outside a batch a delete is a batch of one. Inside one,
`hasChildren()` — a walk per delete — is `batchHasChildren()`: one walk counts
the entries under every DN, the batch's own deletes come off the counts, and
any other write in between makes it count again. The dangling memberships the
deletes leave are counted in one walk at the end and logged in one line
(`deletePerson()` no longer returns `dangling`: its one reader, SCIM, logged
it under a test that read `.length` of a number and so never fired).

**The store sees one flush per chunk**: postgres flushes on a `setTimeout(0)`
(`persistence/CLAUDE.md`), and a chunk runs without turning the event loop, so
its deletes are one transaction; a Bulk larger than 500 is one per 500.

Measured in process with one benchmark (a realm of 5,000 or 50,000 people,
530 or 2,030 live sessions and tokens, 100 people per door; ms per person,
the Bulk as answered; before is origin/feature/351 at 3f558a2f):

| | 5,000, before | 5,000, after | 50,000, before | 50,000, after |
|---|---|---|---|---|
| SCIM Bulk of 100 DELETE | 34 | 4.1 | 185 | 8.0 |
| `deletePerson()` one at a time | 30 | 3.9 | 192 | 11 |
| SCIM `DELETE`, one request each | 46 | 11 | 293 | 19 |
| SCIM Bulk of 100 POST | 6.0 | 5.0 | 38 | 6.1 |

At 50,000 the Bulk of 100 deletes took 0.98s of CPU (was 20.2s) and held the
event loop for at most 0.37s at a time (was 17.9s).

What is left per single delete is `hasChildren()`'s walk and one pass over the
live sessions (each resolved by `holderKeyOf()`), both O(the service) rather
than O(the batch); a batch pays each once.

## A WRITE MUST CALL `touchDirectory()`

`groupsOfUser()` is called ONCE PER TOKEN — every access token, every ID Token
and both SAML assertions, through `group_claims.js`. It used to answer by
walking every entry in the tree and normalising every value of every membership
attribute on each group it found, which is O(entries x members) per issuance
against a store `ldap.maxEntries` lets reach 2,000. At that size it cost 2.7ms
per token and `normalizeDn()` was the third-heaviest application function in a
CPU profile of the token endpoint. It is now a reverse index and costs 0.0016ms.

**The index is only correct while nothing has been written, so every writer
bumps `directoryVersion` by calling `touchDirectory()`.** A write that does not
leaves the index describing the directory as it was, and the symptom is a
`groups` claim one `ldapmodify` out of date inside a token that is otherwise
perfect — which reads as a claim-mapping bug and would be looked for anywhere
but here. The call sites are `putEntry()`, `addValues()`, the vc-attribute
sweep, the LDAP delete, modify and modifyDN handlers, and the four typed
deletes. Those are the only two things that can make the index wrong: replacing
an entry in the Map, or mutating a stored entry's attributes in place.

A rebuild ALSO fires when `entries.size` disagrees with the size the index was
built at. That is a net and not a design — it catches an add or a delete that
forgot to call `touchDirectory()`, and it cannot catch an in-place attribute
change, which is why the rule above is the rule.

**What was NOT done is a cache with a TTL.** The membership is read per token
and never cached precisely so that an `ldapadd` changes the very next token,
which is the thing somebody came to a mock directory to watch. This is not a
time-based cache and has no staleness window: a bumped version rebuilds on the
next read, before it answers.

### AND SINCE 2026-08-27 IT IS ALSO WHAT MAKES THE DIRECTORY PERSIST

`touchDirectory()` calls `persistence.directoryChanged()`. That is the whole
integration on this side, and the choke point is why it was affordable to add to
a file of 6,500 lines: there was already ONE function every writer had to call,
already documented, already enforced by prose, and already the thing a new
writer is told to call.

The alternative was to instrument the fifteen-odd writers individually with a
"this DN changed" call. It would be more precise and **it would be forgotten**,
and the two failures are not equally bad: a writer that forgets
`touchDirectory()` produces a stale groups claim, and a writer that forgot a
separate `persist(dn)` would produce an entry that is in the directory until the
process restarts and then is not.

**What the choke point costs is that it does not say WHICH entry changed**, and
`persistence.js` answers that with a diff against a shadow of what it last
wrote. So the rule above is unchanged and now guards two things instead of one.
In the default `memory` mode the added call returns immediately on a boolean.

## THE DIRECTORY IS WRITTEN DOWN THROUGH A SLOT

`persistence.setDirectory({realmEntries, replaceRealm})`, filled at this
module's require time. It is a slot rather than a require in the other direction
for a ROUTE-ORDER reason rather than a cycle one: `persistence.js` is required at
#4a, far above `admin.js`, and a require from there to here would drag the
`/admin/ldap/*` pages into the express router at that point — the exact failure
rule 1 exists to prevent. The require in THIS direction is a plain one and closes
nothing.

Two things about the pair are worth knowing before changing either.

**Neither enters the realm, and that is the opposite of what every LDAP handler
here does.** A handler resolves a realm from the DN it was given and runs its
body inside `realms.run()`, because everything below it reads `entries`
ambiently. These two are handed a realm ID, and `entries.realmMap(id)` names a
realm's store directly — so entering would buy nothing and would mean a restore
of twelve realms doing twelve `AsyncLocalStorage` entries for no reason.

**`replaceRealm()` does NOT go through `putEntry()`, and that is the point.**
`putEntry()` stamps `createTimestamp` and `modifyTimestamp` with NOW, which is
right for an entry being created and wrong for one being restored: every person
in a restored directory would report having been created the moment the process
started. The stored object is reconstructed as it was written, timestamps
included. The DN is re-normalised through this file's `normalizeDn()` rather than
trusting the key the store wrote, because that function is the one place in this
service that decides two spellings are one entry, and a stored key from an older
version of it must not be believed over the current one.

**It clears rather than merges.** A restore is "this is the directory", not
"these entries as well as the seed" — a merge would bring back an entry that was
deleted in the last run and reseeded in this one, and the person who deleted it
would find it back.

**IT DOES NOT FILL `admin_stats.js`'s IDENTITY REGISTER ANY MORE (#613,
2026-10-13), and the four paragraphs below are the history of why it did.**
The pass registered every restored person as `restored` — on 8081, 131,546 of
them in each of three processes: 16.0, 17.7 and 13.7 s of blocked event loop,
because in a windowed process the names came through the synchronous bridge a
page at a time, and then ~131K journalled writes and deletes of the minted
register (it keeps `MAX_USERS` a realm, so each note past the cap evicted one)
sealed and flushed into the store and the change log at every start. The
register held 2,000 of the 131,546 at the end of it. What it was for is done
by the page since #610: `/admin/users` and `/admin-api/users` list the
directory's people from the directory (`peopleRows()`: the first
`credentials.factorScanLimit` names and the store's count), so a restored
person is a `directory` row, and the tiles count everybody whether the
register knows them or not. The register holds what this service OBSERVED —
a sign-in, a creation through a door, a person another process just made —
and in product mode on postgres it is a persisted minted store, so what it
observed in earlier runs is restored with the minted rows. The one reader that
treated it as *does this person exist*, the product-mode WebAuthn enrolment
door, asks the directory as well (`authn.ts`, `knownPerson()`), which fixes it
for the people past the cap too. The readers that only want a LINK target
(`knownUserKeys()`) or a chooser's history (`user_graph.ts`) list a restored
person who has done nothing here as *never here*, which is what they are.
`persistence/CLAUDE.md`, *What a start costs*, has the other start-up costs.
`tests/startup_large_directory.js` holds it.

**It also refilled `admin_stats.js`'s identity register, and that was a real
bug.** A restored directory came back with twenty entries — `ldapsearch` and
`/admin/ldap/directory` showed all of them — and `/admin/users` reported `known: 0`,
because that page has never read this directory. It reads the identity register,
which until 2026-08-27 could only be filled by somebody AUTHENTICATING; a
restored directory is the first thing that ever put an entry under `ou=users`
without a sign-in. They went in through `noteKnownIdentity()` and were marked
RESTORED rather than authenticated, so `authenticatedHere` kept counting
sign-ins rather than people.

**A SEEDED PERSON WAS SKIPPED**, and that is what kept a restored process's
`/admin/users` identical to a fresh one's. alice, bob and carol are written by
`seed()` on every start in every realm and have never been in that register —
the page's own description is "every userid this service has been given as part
of an interaction that SUCCEEDED", and being seeded is not an interaction.
Registering them would mean a fresh service listed nobody and the same service
after one restart listed three people who had still done nothing, which is a
difference somebody would reasonably read as a bug. What is registered is what a
fresh process would also have had: people somebody created, people an `ldapadd`
wrote, and people who authenticated.

**THE SAME GAP WAS ALREADY THERE ON THE CREATE PATH AND IS FIXED WITH IT.**
`createUser()` — the console's door, `POST /admin-api/users/create` and a SCIM
create, all three — wrote a directory entry and never touched the register, so a
person created by hand appeared on `/admin/users` NOWHERE until they signed in,
while that page's own blurb said "a person can be created here ahead of their
first sign-in". It calls `noteKnownIdentity(name, 'created')` now. That call is
safe on the authentication path because `recordAuthentication()` builds the
record before it reaches the observer and `autoCreateUser()`, and
`noteKnownIdentity()` returns early for a key it already has. That pass was
the one part of `replaceRealm()` that entered the realm; with it gone,
`replaceRealm()` enters one only to mark the realm's UUID index stale.

`persistence/CLAUDE.md` argues the rest, including why this is not a node-ldapjs
feature and could not be.

## A SIZE-LIMITED SEARCH SENT NO RESULT AT ALL, AND HUNG EVERY CLIENT (fixed 2026-09-06)

**This is the worst defect this module has had, it survived for as long as the
search handler has existed, and nothing in either suite could have seen it.**

`ldap.sizeLimit` is 500. When a search matched more than that, the handler
logged the truncation, wrote an audit row saying `resultCode: 4`, and did
this:

```js
return next();          // no res.end(), no error
```

A bare `next()` ends the handler chain **without sending any LDAP result
message**. So this server sent five hundred `SearchResultEntry` messages and
then no `SearchResultDone` — which RFC 4511 section 4.5.2 makes mandatory,
because it is how a search finishes. The client sat on an open connection
waiting for a reply that was never coming.

**IT WAS NOT SLOW, IT WAS STOPPED**, and that is what made it hard to recognise
from the outside: this process sat at 0.3% CPU beside a client that had been
waiting twenty minutes. An `ldapsearch` against a directory with five thousand
people in it never returned.

**THE COMMENT ABOVE THE BRANCH IS THE PART TO LEARN FROM.** It said, correctly
and at length, that a truncated search must be `refused` rather than `success`
because "the client has an INCOMPLETE answer and, unless it reads result code 4,
does not know it". The audit row said `resultCode: 4`. The log line said the
limit had been reached. **Nothing sent result code 4.** Three descriptions of a
behaviour and no implementation of it, agreeing with each other and with
nothing on the wire.

**WHY NOTHING CAUGHT IT.** Two facts, and it needed both:

* The seeded directory holds about twenty-six entries and every realm's holds
  twenty-one, so no search anywhere in this repository had ever reached the
  branch. `ldap.sizeLimit` is 500.
* **Until 2026-09-06 nothing here drove the raw socket at all.** Every other
  reader of this directory — the console, `/admin-api`, SCIM, the groups claim,
  `/admin/ldap/*` — comes in over HTTP and goes through this module's
  FUNCTIONS. The BER codec, the ldapjs submodule and the search handler's own
  result path were exercised by nothing.

`tests/protocol/sts_directory_bulk_load_ldap.js` supplies both — five thousand
entries and a one-level search over them — and found it in the first minute of
its first run. It is the guard now: the search that reaches the limit must END,
and its helper carries a deadline of its own so that a recurrence is a named
failure rather than a hang. (The same ldapjs gotcha bit the test: a search that
ends in a non-success code emits `error` and NEVER `end`, so a client that
resolves from `end` hangs too. Both halves are written up in that file.)

**The fix is `return next(new ldap.SizeLimitExceededError(...))`** — ldapjs
turns an error handed to `next()` into the `SearchResultDone` carrying its
result code, and that class IS code 4. The entries already sent stay sent, which
is what section 4.5.2 requires: they are a valid partial answer and the code is
how the client knows it is partial.

## The library is NOT patched

Everything in `ldap_server.js` is handlers
registered against its public API — LDAPS included, which is a second
`createServer({ certificate, key })` instance and a fan-out over the operation
methods, not a reach into the internal `routes` map — so the submodule stays a usable copy of
ldapjs rather than a fork nobody else can consume — and the api on the other
side of the exchange runs the same code. Two of its defects are routed around
rather than fixed, both in `SearchResponse.send()`: a second, case-sensitive
attribute filter that silently drops every attribute whose conventional spelling
has a capital in it from a SELECTIVE search (and which `nofiltering` does not
disable, contrary to its documentation), and a `messageId` that defaults to 1 so
the early branch which avoids that filter throws on every search after the first
on a connection. `toSearchEntry()` builds a `SearchResultEntry` instance with the
response's `messageId`, which sidesteps both. The comments there explain it;
read them before "simplifying" that function back to a plain object.

### A filter is matched by each attribute's own rule (#632, 2026-10-14)

`@ldapjs/filter`'s `matches()` compares every value exactly but
`objectClass`'s, so `(uid=LOAD-x)` found nobody stored as `uid=load-x` —
while `existingUserEntry()`, the console, SCIM and the store's own index
(`name_keys`, `mail_keys`, lower-cased) all found her. RFC 4519 gives `uid`
caseIgnoreMatch and RFC 4524 gives `mail` caseIgnoreIA5Match. The search
handler now asks `ldap_matching.ts` (a leaf, a static class), which walks
AND / OR / NOT itself, folds case for an equality or substring on an
attribute whose RFC rule ignores it — the table is RFC 4519's, RFC 4524's and
RFC 2798's case-ignoring attributes — and hands every other leaf to the
library unchanged. **It is not a patch to the library and does not belong in
the fork**: a library that has no schema cannot know `uid`'s rule, and this
directory's schemaless stance ends where a STANDARD attribute's matching rule
begins. `scim/scim_client.ts`'s scope filter asks the same class, so a scope
filter on `uid` agrees with a search.

Every path that answers a filter goes through it: the whole directory's walk,
the windowed index-narrowed candidates (#320's `equalUnder`, whose lower-cased
keys were already a superset and are now exactly the matches for a value with
no surrounding space), and #616's asynchronous paging. The compare handler
was already case-insensitive for EVERY attribute and is unchanged. Case is the
whole of it — RFC 4518's insignificant-space handling is not done, here or in
the index. `tests/ldap_filter_matching.js` holds the matcher and both modes;
reverting the handler to `req.filter.matches()` turns 22 of its assertions
red.

**A substring is never the library's, in either case (#2137, 2026-11-24).**
Both this class and `@ldapjs/filter` matched one with
`^initial.*any1.*...final$`, and a chain of `.*` backtracks: `(cn=*a*a*…*b)`
against a long value was O(n^k) on the event loop (ASVS 5.0.0 1.3.12). Every
substring assertion, exact-rule ones included, is now `substringMatches()`'s
left-to-right `indexOf` scan, which answers as RFC 4517 section 4.2.29 does
(the one difference from the regular expression: `.` did not cross a line
break, and the scan does). The search handler refuses an assertion of more
than `MAX_SUBSTRING_COMPONENTS` (32, a constant argued in the module) with
adminLimitExceeded and `STS-LDAP-0226`, before any entry is read.
`tests/ldap_substring_matching.js` holds the equivalence, the timing and the
cap. **Not fixed, and the library's:** `parseFilter()` of a filter STRING
keeps a substring's escaped characters escaped (`(cn=é*)` holds `\c3\a9`),
so a search re-parsed in a request worker does not match a non-ASCII
substring that the same search decoded from BER does.

### node-ldapjs is a SUBMODULE, it is nested, and it is changed only in the fork

**The fork is `rcbj/node-ldapjs` and it is ours to change (2026-09-18)** —
the first change is the `routeAnonymousBinds` server option
(the bind refusals, below), the second `encodeErrorMessage`, which
sends a refusal's text as its diagnosticMessage (#261), and the third and
fourth `saslMechanisms` and `bindDnFromHandler` (#1047, *SASL EXTERNAL*,
below), and the fifth `errorCloseDelay` (run 21, 2026-11-13): a connection
that emits an error is destroyed two seconds later rather than at once, so a
TLS alert reaches a peer still sending the record it is about instead of
being discarded by the TCP reset (`STS-LDAP-0213` if the option did not
take; `ldap_server.js` above `plainServer` has the measurement; the main
port's listeners have the same hold in `tls/alert_close.ts`); and since
2026-11-14 it carries the five @ldapjs packages it decodes with, fixed
(*THE @ldapjs PACKAGES ARE THE FORK'S*, below). A change goes in THE FORK, never as a
patch from this repository into the library: an option whose default is
upstream's behaviour, a test in the fork's own `test/` (tap), a line in its
`docs/`, a commit pushed to `rcbj/node-ldapjs`, and the submodule pin bumped
here in the same change that starts using it. The service asks whether an
option took rather than assuming the submodule is current, because an older
checkout ignores an option it does not know.

`ldap_server.js` is built on `ldapjs` 3.0.7, which resolves to `./node-ldapjs` —
a git submodule pinned to [`rcbj/node-ldapjs`](https://github.com/rcbj/node-ldapjs)
(`"ldapjs": "file:node-ldapjs"` in package.json). Three things follow, and all of
them have already cost something:

* **This repository is itself a submodule of the parent project, so this one is
  NESTED.** `git submodule update --init sts` over there stops one level short of
  it; `--recursive` is required, and the parent's launchers and CI workflows pass
  it. An uninitialised submodule is an EMPTY DIRECTORY, so the COPY succeeds, npm
  installs a package with no `main`, and the failure arrives at runtime as
  `Cannot find module 'ldapjs'` — which names a package.
* **It has to sit inside this package root.** npm installs a `file:` dependency as
  a symlink and node resolves that package's own requires by walking up from where
  the REAL directory lives, so a copy one level up never reaches `node_modules`
  here. The failure is `Cannot find module 'abstract-logging'` from inside ldapjs.
* **`npm install` brings its devDependencies.** ldapjs's are tap and eslint —
  about 200 packages and a dozen advisories that have nothing to do with this
  service. `.npmrc` carries `omit=dev` and the Dockerfile passes `--omit=dev` as
  well; the duplication is deliberate.

### THE @ldapjs PACKAGES ARE THE FORK'S (2026-11-14)

**One unauthenticated PDU on 389 or 636 stopped the whole process**, every
protocol and not just the connection that sent it. The Rust port of the wire
codec (#444, `rust/crates/sts-ldap`) found four in its corpus, each recorded
there as `Fault::Stalled`: a bind name of `cn=#4142 ,dc=example,dc=com`, a
search whose control list runs past its sequence, and searches whose
substring initial and extensible-match value are longer than their filter.
None of the four was in node-ldapjs itself. They were in the @ldapjs packages
it decodes with, and they were two defects:

* **A BerReader read that cannot be satisfied answers null WITHOUT moving the
  offset**, and every SEQUENCE OF was read with `while (ber.offset < end)`,
  `end` from a length the peer sent. A length running past the message made
  the loop read the same bytes for ever — on the event loop. Every such loop
  now throws when an iteration did not advance; node-ldapjs reports a parser
  error and destroys the connection, which is what it already did for other
  undecodable BER. Twelve loops in `messages`, `attribute` and `filter`, and
  the fork's own `lib/messages/sasl_bind.js` (#1047's), which had copied the
  shape. Three of the four corpus cases and five more of the fork's test's
  PDUs (an attribute selector, an add, a modify, a search result entry and
  reference, a SASL bind's controls) timed out before.
* **The DN parser never advanced past a character that was not a separator**
  after an attribute value, and a hex-string value ends at a space. Spaces
  before a separator are now skipped (as a string value's already were), so
  that bind name is a DN; anything else is invalidDNSyntax (34).

**rcbj's decision (2026-11-14): we are entirely responsible for our
node-ldapjs, there is no disclosure, and the fix goes into the fork.** The
packages are decommissioned upstream (npm deprecates every version, the
repositories are archived), so a fork of each under rcbj would be five
repositories with nothing to track and five git dependencies for every
`npm ci`. **The fork CARRIES them instead**, in `node-ldapjs/packages/`
(`attribute`, `controls`, `dn`, `filter`, `messages`): the published
tarballs, versions unchanged, devDependencies dropped, each fix marked
`iya-sts:` where it is made. `packages/README.md` there lists them, and its
`test/malformed_ber.test.js` holds every loop. Two consequences here:

* **This package.json depends on the five directories itself**
  (`"@ldapjs/dn": "file:node-ldapjs/packages/dn"`, …). The fork's own
  `file:packages/*` alone put the links in `node-ldapjs/node_modules`, and
  `@ldapjs/change` — still the registry's, at the top — went on finding the
  registry's `attribute` there, unfixed. As top-level dependencies they are
  the only copy, and `tests/` requiring `@ldapjs/filter` gets the same one.
  `npm ls @ldapjs/attribute` shows one, a link, deduped everywhere.
* **`controls` needs `@ldapjs/asn1` 1.x** where everything else has 2.0.0,
  and it requires it by the alias `ldapjs-asn1-v1`
  (`npm:@ldapjs/asn1@1.2.0`), which npm puts at the top beside 2.0.0. Under
  its own name npm records it in the lock under
  `node-ldapjs/packages/controls/node_modules` and then `npm ci` never
  installs it there — a nested copy inside a link target inside this tree —
  so `controls` would find 2.0.0 and throw on every control that carries a
  criticality, destroying every request that sent one. The first attempt
  at this change did exactly that, and only the wire vectors noticed (37
  changed where 5 should have); `tests/ldap_malformed_pdu.js` now searches
  with a control as well.

`tests/ldap_malformed_pdu.js` sends the four corpus PDUs to this module's own
389 and asserts that a bind and a search are still answered afterwards. **The
Rust port pinned these as stalls**, and once the pin moves the vectors
`tests/tools/ldap-wire-vectors.js` writes record a destroyed connection (and
for the DN, a bind handed to the handlers) instead of `hang`; the port's
`Fault::Stalled` sites have to follow.

(Moved here from the root `CLAUDE.md` on 2026-10-13; it was there because these
are facts about the package root, and the root keeps the two warnings that
reach outside this directory.)

---

## Every bind succeeds — in development mode

Product mode verifies binds, refuses anonymous and unauthenticated ones and any
password on the plain listener, and authorizes writes (2026-09-12) — see *HOW A
CONNECTION BINDS AND WHAT IT MAY READ, IN PRODUCT MODE* and *WHO MAY WRITE THIS
DIRECTORY OVER THE SOCKET, IN PRODUCT MODE* below. What follows is development
mode.

* **The LDAP directory takes that further: EVERY BIND SUCCEEDS**, any DN and any
  password, anonymous included — **on LDAPS (636) exactly as on the plain port**,
  since the two listeners share one set of handlers. TLS there keeps the password off
  the wire and does not make it checked, and a client certificate is not asked
  for on that socket by default (a SASL EXTERNAL bind, which IS checked in
  both modes, is below). The single exception is the literal password
  `invalid`, which is refused with `LDAP_INVALID_CREDENTIALS` (49). That exception
  is not a softening; it is what keeps result code 49 reachable, and 49 is the code
  an LDAP client's error handling is built around. The directory is also
  SCHEMALESS on purpose, and `GET /admin/ldap/service` says so rather than leaving a reader to
  infer a schema that is not there. Four structural rules are still enforced (an
  add needs its parent, a delete needs a leaf, a modify `delete` of an absent
  attribute is 16, and an attribute's last value takes the attribute with it),
  a FIFTH is this service's own rather than the protocol's (an add under
  `ou=users` whose username is already here is 68, because one person is one
  entry however they got in — LDAP has no notion of a username and a real
  directory would get this from the schema subsystem this mock does not have),
  and one was deliberately NOT until 2026-11-10: deleting a user left its DN in every
  group that listed it. **A delete now takes a person's, group's or application's DN
  out of every group and its name out of every role (#1612, rcbj: "deleting any
  person, group, or application object that is then recreated should not
  automatically inherit any roles. It all has to be readded")** —
  `forgetGroupMemberships()` through the group index, and `roles.forgetMember()`.
  **And a member that names nothing can no longer be ADDED** (rcbj, the same
  day): `membersNamingNothing()`, asked by `writeGroupEntry()` (SCIM, the
  console, `/admin-api`), `createGroup()`, `addGroupMember()` and the LDAP add
  and modify handlers, refuses it as `STS-LDAP-0212` (LDAP
  `constraintViolation`). Only the values a write adds are asked about. **And a
  rename (modifyDN) carries the entry's memberships with it**: every group listing
  the old DN lists the new one (`moveGroupMemberships()`, through the index), a
  person's `memberUid` follows their username, and `roles.renameMember()` moves the
  username or group name on every role. So no group or role can be left naming
  something that is not there. Until then a rename left the old DN in the groups
  that listed it. **Two deletes were missed until #2767 (2026-12-16)**:
  `deleteDeviceEntry()` and `spiffeDelete()` left the DN of a device or of a
  SPIFFE registration or agent in the groups that listed it, and a
  registration made again under its id (which a caller may choose) was in them.
  Both call `forgetGroupMemberships()` now; the deletes of this service's own
  bookkeeping entries (policies, roles, truststores) still do not.

  **AND NO OWNER LIST OR CONFERRING CLIENT EITHER (2026-11-13, the review of
  #1613).** Two kinds of reference were left behind by the first pass.
  `roles.forgetMember()` writes a role back without naming `conferredBy`,
  which `roles.write()` reads as "keep it", so a deleted application's
  identifier stayed in `roleConferredBy` and the next application registered
  under it (in development, whoever presents the client_id) conferred the role
  on everybody signing in through it: `noteApplicationRemoved()` now calls
  `roles.forgetConferrer()` too, with a `roles.unconfer` row per role
  (`STS-ADMIN-0921` when one cannot be rewritten). And the OWNERS — a role's
  and a group's `owner`, an application's `appOwner`, a service account's
  `stsServiceAccountOwner`, each a person's or group's DN, and under #607 an
  owner is issued owner:write — were never touched, so a person made again at
  the same DN owned it all again. `forgetOwnerReferences()` runs on every
  delete of a person (`removePersonEntry()`) and of a group (`deleteGroupEntry()`
  and the LDAP delete), and `moveOwnerReferences()` on a person's or group's
  modifyDN, each through the register's own door — `roles.forgetOwner()` /
  `renameOwner()`, `applications.forgetOwner()` / `renameOwner()` (both off
  their kept listings), `writeGroupOwners()` and `writeServiceAccount()` — and a
  removal is audited under that register's remove-owner action; a rename is
  not, as a moved membership is not (`STS-ADMIN-0922` for a write refused).
  **Who names the DN is asked, not walked**: the resident entries (the groups;
  `groupsOwnedBy()`'s reach) and, in a windowed process, ONE `byAttribute` on
  the store's `grantinggroup` value key, which holds every value of the three
  owner attributes by its DN (#1306) — that is how a service account under
  `ou=users` is found without paging the people. Past 1,000 answers it says so
  (`STS-ADMIN-0923`). A device's `owner` is its holder, not an authority, and
  is left to the device register (whose `forgetOwner()` removes a deleted
  person's devices, below). `tests/deleted_references.js` holds both. What
  names them among the agents is stored as the entry and follows nothing
  (#3028, `common/agent_party.ts`).

  **AND AN APPLICATION'S OWN ROLES GO WITH IT (rcbj's decision of 2026-11-13
  on #1612).** A role made for one application (#310: `<role>@<app>`,
  `roleApplication` naming it) outlived the application, so one registered
  again under that identifier found `reader@<id>` waiting, members and
  permissions included. `noteApplicationRemoved()` — which every door that
  deletes an application reaches: the console's Forget and `/admin-api`
  (`applicationsAction()`), the registry's delete (the outbound SCIM client
  calls it) and the LDAP delete handler — now calls
  `roles.forgetApplicationRoles()` FIRST, so `forgetMember()` and
  `forgetConferrer()` do not rewrite a role about to go. It deletes each
  through `roles.remove()`, the call the console's delete-role makes (the
  directory's `deleteRole()`, whose `noteRoleChange()` tells the members'
  token holders), off the kept `ou=roles` listing and compared without case;
  this file writes the `roles.delete` row the console writes, actor empty,
  channel `internal`. A role remove() refuses is logged `STS-ADMIN-0924` and
  kept. Unlike the console it does not report applications that still
  REQUIRE the role (`appRequiredRole`), because finding them would read every
  application's view. Only `roleApplication` decides: a realm-wide role whose
  NAME merely ends in `@<id>` (writable only over the socket) is kept.

  **AND EVERY CERTIFICATE IT HAD IS REVOKED AND LEAVES ITS NAME (2026-11-16).**
  The TLS client and message-signing register finds a holder by the name in
  its slot, so a person or application made again under the name was listed
  the deleted one's certificates. `removePersonEntry()` and
  `noteApplicationRemoved()` call `forgetHolderCertificates()`, which hands the
  holder, its `urn:uuid:` and the deleted entry's attributes to
  `common/tls_client_certificates.js`'s `forgetDeletedHolder()`
  (`common/CLAUDE.md` 3ag argues it). `deletePerson()`'s `moved` — a
  re-homing to another cell — skips it.

  **AND EVERYTHING ELSE KEPT UNDER THE NAME OR THE DN (2026-11-16, rcbj:
  "address all those things a recreated user inherits").** A person made
  again under the username has the same name and DN and a new `entryUUID`,
  so every store keyed by either handed the deleted person's rows over.
  `removePersonEntry()` (not on `moved`) calls `forgetPersonHoldings()`,
  which runs each store's own door in the entry's realm, SYNCHRONOUSLY —
  before the delete is answered, so nothing made under the name afterwards
  is what gets forgotten: `devices.forgetOwner()` (the devices the person
  owned are REMOVED and their certificates revoked, found by the owner index;
  `common/CLAUDE.md`, the device register), `post_login.forgetPerson()`,
  `mail.forgetPerson()`, `federation_blocks.forgetPerson()` (a key per
  relationship), `gnap_signals.forgetApprover()` (a list per application),
  `admin_stats.forgetIdentity()`, `credentials.forgetPending()`,
  `authorization_details.forgetPerson()`, `risk_engine.forgetStanding()`
  (this process's copy) and `krb5_principals.retirePerson()` — the Kerberos
  record is RETIRED, not removed, so it keeps the sign-out stamp and the next
  person under the name gets a RID, a SID, of their own; a product record is
  also bound to its entry's `entryUUID`, the lazy migration keeping every
  existing RID (`kerberos/CLAUDE.md`). An ACME account is bound to the
  entry's `entryUUID` as well as its name, so a deleted holder's account orders nothing for a
  namesake (`acme/CLAUDE.md`). Each one's cost is the person's
  rows, or configuration (relationships, applications), or a store of
  minutes-long rows its own writes already walk — never the directory. A
  step that throws is logged `STS-LDAP-0222` and the rest go on. **The RISC
  register is the exception, on purpose**: its `purged` row is the evidence
  `account-purged` went out, so it is not forgotten here; `ssf/risc.ts`'s
  `retireNamesake()` moves it out of the name when a write names a new entry
  under it (`ssf/CLAUDE.md`). **What is left**, each needing a decision of
  its own: another process's own row of `admin_stats.users` (`merge: 'own'`,
  display only) and its risk standing (ages out). The outbound SCIM client no
  longer adopts a deactivated remote User found by `userName` when its
  `externalId` is another entry's (`STS-SCIMC-0035`, `scim/CLAUDE.md`), and
  `authzen_access_request.forgetSubject()` ends the AuthZEN tasks naming the
  person — by username, `urn:uuid:` subject or mail — through its subject
  index (`authzen/CLAUDE.md`). SAML's NameID is left as it is (rcbj,
  2026-11-16). The development seed's entries keep their name-derived
  `entryUUID`, so a realm deleted and made again under its id seeds alice
  with her old subject; every entry a door creates is random
  (`tests/cluster_autocreate_subject.js`).
  `tests/deleted_person_inherits_nothing.js` holds it.

---

## The connection IS the session, so a logout closes it

RFC 4511 section 4.2: a Bind establishes the authorization state of a
CONNECTION, and it lasts until the next Bind or an Unbind. There is no ticket,
no cookie and no token — so **closing the connection is the only sign-out LDAP
has**, and it is what the protocol-independent `/logout` calls through
`boundConnections()` and `dropConnectionsFor(key)`.

**This file keeps its own connection list and has to.** ldapjs's `Server`
exposes `connections`, which is node's deprecated `net.Server` **count** — a
number — and nothing that enumerates the sockets or the DNs bound on them. The
submodule is used unmodified, so the list is kept here, on the underlying
net/tls server's own `connection` / `secureConnection` event, which fires for
every socket ldapjs then sets up.

Four things about it:

* **It is a Set of the SOCKETS and nothing else.** The bound DN is read off
  `socket.ldap.bindDN` at the moment somebody asks and never copied — ldapjs
  owns that value and re-binding on one connection changes it. A copy would be a
  second store of one fact, and the one that goes stale exactly when it matters.
* **Whom it is bound as is the person, not the DN.** The person may be renamed
  while connected, and somebody else given their name. `stampBound()` puts the
  `entryUUID` of the entry whose credential was verified on the socket (another
  cell that verified it says whose), and `boundAsNow()` answers the DN
  that entry has now: for an operation (`boundDnOf()`) and for every list, a
  worker's mirror and another node's rows included (`rowAsBoundNow()`). A name
  another entry holds is nobody's there. One nobody holds is answered as it is,
  so the sign-out after a deletion finds the connection. A directory that
  cannot be read refuses the operation as `unavailable` (`withBoundNow()`,
  which reads it once per operation, in the process that runs it), and a list
  throws, so a sign-out says it was not done.
  `tests/ldap_bound_person.js`.
* **Removal is on `close`**, which node emits however a socket ended, so nothing
  is swept and a client that vanished leaves no row claiming to be signed in.
* **`destroy()` and not `end()`.** `end()` sends a FIN and waits, and a client
  mid-search can keep a half-closed connection alive as long as it likes — a
  logout that reported success and left the session up. An **Unsolicited Notice
  of Disconnection** (section 4.4.1) would be the polite form and node-ldapjs has
  no way to send one; `/logout` says so on the row rather than leaving it as a
  difference somebody discovers.

The identity a connection is filed under is `consoleKeyFor(dn, getEntry(dn))` —
the same derivation the groups page links with, with the entry passed so that
its own `uid` wins over the DN's RDN. **A row on `/logout` and a row on
`/admin/users` must name one person**, which is the same one-entry-per-person
rule this directory keeps at every other door.

`logout.ldapDisconnect` turns it off, and the connections are then LISTED as
untouched rather than hidden — a family that vanished when its setting was off
would make a global logout look complete.

### And the process that answers `/logout` usually holds no socket (2026-09-09)

Everything above is written as though one process owned the listener, the list
and the sign-out. Since 2026-09-07 that is the exception: `workers.dispatch`
sends `/logout` — and every other page — to a REQUEST WORKER, and a worker
binds no protocol port at all. Its `liveConnections` is therefore permanently
empty.

**That did not degrade the sign-out, it inverted it.** `boundConnections()`
answered "there are none"; the driver in `logout/logout.ts` ends what
`collect()` finds; nothing was found, so nothing was ended and nothing was
reported — and a global logout said it had ended everything while a bound
connection went on being signed in. It was green in two modes of the suite and
red in the third, with `sts_global_logout` reporting only that the socket was
still open.

The two halves are fixed by two different mechanisms, because they fail
differently:

* **SEEING one** is a MIRROR. The front process pushes a snapshot — on a
  connection arriving, on one closing, and on a BIND, which is the event that
  turns an anonymous socket into somebody's session — and a worker's
  `boundConnections()` answers out of it. It is allowed to be stale by the
  interval between those events and the push, and what it may never be is empty
  on a service that has connections. A request-and-wait instead of a mirror
  would mean making `boundConnections()` asynchronous, and with it
  `terminate()` and all seven of its callers. **The snapshot is taken a TICK
  after the bind handler** (`publishConnectionsSoon()`), and that looks like a
  detail and is not: ldapjs sets the bound DN only once the handler chain has
  returned, and a snapshot taken any earlier belongs to nobody.
  `tests/ldap_logout.js` pins it.
* **CLOSING one** is an ASK, and it goes out **on the response** rather than
  over the IPC channel beside it. Only the process holding the socket can close
  it; the worker names the identity in a header, and the front process closes
  the sockets before it forwards a byte of the answer. That ordering is the
  whole point: a `process.send()` would arrive on a different channel from the
  answer it belongs to, so the client could be told a connection had ended
  while it was still open — the same bug, made rarer and harder to see.
  `common/request_pool.js`'s `LDAP_DROP_HEADER` carries the argument and
  `common/request_worker.ts` holds the other end.

**An ask that cannot be made THROWS**, and that is deliberate: the driver
records the row as not ended, with the reason, where returning the rows would
report "the directory connection was closed" about a socket nobody had been
asked to close. A process with neither hook installed is one that holds its own
listeners and behaves exactly as this file describes above — which is every
process this service ran in until dispatching was turned on.

`tests/ldap_logout.js` holds all of it in process, and `sts_global_logout`
drives a real bind over 389 in the containerized stack.

### And across NODES, which neither mechanism reaches (2026-09-14, #46 section 4)

The mirror and the response header both stop at the front process of ONE
container. With several nodes in `cluster.mode=active-active`, a bind held on
node A was not listed by `/admin/sessions` answered by B, and a global sign-out
answered by B ended what B could see, said so, and left A's socket bound.
`ldap_cluster_connections.ts` is the fix, and it is two things for the same
reason the in-container fix was two:

* **CLOSING is an INSTRUCTION BY IDENTITY.** `dropConnectionsFor(key)` first
  writes `ldap.clusterSignOuts[key]` (a shared minted row: the key, the instant,
  the writing node), and a global sign-out writes it even when nothing was
  listed — a bind another node accepted a moment ago has not reached any list.
  It rides the minted journal of the process answering the sign-out, which is
  the commit the cluster barrier holds that answer for. Every other node's
  replication applier hands the row to the store's `reconcile.restore`, and the
  socket-holding process there closes every connection bound as that identity
  (`closeLocal()` → `dropConnectionsFor(key, { localOnly: true })`). The front
  process acting on a worker's header passes `localOnly` too, so the
  instruction is written once. **It closes what is bound when the row arrives**
  rather than comparing a bind instant on A with a sign-out instant on B —
  two clocks, and the skew would let an older bind survive — which can close a
  bind made in the replication window after the sign-out (one reconnect, the
  safe direction). A node ignores its own instruction and any older than two
  minutes.
* **LISTING is a PER-NODE TABLE.** The socket-holding process writes
  `ldap.clusterConnections[nodeId]` — its bound connections without sockets —
  250ms after a connect, close or bind (a change noted while one is pending
  publishes again after it), and **flushes the minted journal itself**, because
  a socket event is not a request and nothing else would commit it; the first
  live run missed three binds of six for exactly that. `boundConnections()` is
  now this node's (`localBoundConnections()`: sockets or mirror) followed by
  other live members' rows, marked `remote` with a node-prefixed id.
  `connectionSnapshot()` publishes only the local half, so a remote row is never
  mirrored as this node's. A row of a node the last membership read does not
  list is not shown, and maintenance (every 15s) deletes it.

**A sign-out reports another node's connection as INSTRUCTED, never as
closed** (`pending: true` on the terminated entry, `acrossCluster` on the
result): the instruction is committed before the answer; the close happens when
that node applies the change log, after it. Outside active-active nothing here
writes or lists anything.

Measured against a real postgres, two product nodes, a bind over LDAPS held on
node 5 and a global sign-out through node 6's `/admin-api`: **active-active,
10 of 10 listed on node 6 within 215–330ms and 10 of 10 sockets closed 4–22ms
after node 6 answered**, with and without two request workers per node
dispatching HTTP; **`cluster.mode=off`, 0 of 10 listed and 0 of 10 closed in
the same probe**, which closes all of them when the sign-out goes to node 5.
The dispatched-LDAP run (`workers.dispatch=*`) could not bind at the time —
another change's asynchronous bind handler — so the dispatched-operation path
was not measured. `tests/cluster_signout_signals.js` sections 1–2 hold it in
process (three mutants caught).

## AND SINCE 2026-09-12 THE WORK ITSELF GOES TO A WORKER, AS AN OPERATION

The section above is about a sign-out reaching a socket a worker does not hold.
This is the other direction: **the seven directory operations now RUN in a
request worker**, with the front process keeping the socket and the framing.
`workers.dispatch` names which — empty by default, `ldap` for all of them,
`ldap.search` for one, `*` for everything. **It is the same setting that names
the dispatched HTTP paths**, and an entry says which it is by its shape: a
leading slash is a path prefix and anything else is an operation kind. It was a
second setting, `workers.operations`, for three days; the distinction was
artificial and the merge is argued in `common/request_pool.js`'s
`dispatchList()`.

**THE ROOT `CLAUDE.md` SAID IT "cannot be dispatched" FOR AN HOUR AND THAT WAS
WRONG**: the front process holds the SOCKET, which is a reason for it to do the
framing and not a reason for it to do the WORK. An OPERATION is the
protocol-independent half — the front process accepts the connection, decodes
the BER and writes the reply, and hands a `{ kind, args }` pair to a worker.

**THE CHANNEL HAD EXISTED SINCE 2026-09-09 AND NOTHING FILLED IT.**
`common/request_pool.js` offered `runOperation()`, `common/request_worker.ts`
offered `register()`, the root `CLAUDE.md` said the LDAP protocol fanned out —
and no module in the tree called either function. Naming `ldap` in that setting
dispatched nothing at all. The prose described a mechanism and there was no
caller anywhere; this file is the caller. **What was actually true for three
days is worth writing down, because it is the shape of drift the root
`CLAUDE.md` is otherwise careful about**: every sentence there described a
mechanism and none of them described a caller. `tests/ldap_operations.js` is
what stops the table and the registrations drifting apart again.

**WHAT THE OLD PROSE GAVE AS THE REASON WAS ALSO STALE**, and it is worth
knowing which argument to stop repeating. `request_pool.js` said `ldap.*` must
not be dispatched "until the store behind them is shared", because a worker's
directory is its own and an add would fork it N ways. That was the
pre-coordination state. Directory changes are rows in `sts_changes` —
`persistence.js` registers `applyDirectoryChange`, which calls
`directory.applyEntry()` in every other process — and `request_pool.start()`
REFUSES to bring the pool up unless the store coordinates, with
the operation kinds inside the same list it checks. The configuration that
argument warned about stops the service rather than forking the directory. And
`/scim/v2` is already a dispatched HTTP prefix writing this same store, entry
for entry, through this same module's functions.

### A fake `req`/`res` here is not the thing `request_worker.js` refused

That file's header spends a page rejecting a fake `req`/`res` pair for HTTP:
`http.ServerResponse` has an enormous surface, the handlers use most of it, and
`app.js`'s response-flush CSP re-check hangs off the real object. **Every one of
those arguments is about HTTP.**

An LDAP response, as these seven handlers use it, is **three methods and one
property** — `res.send(entry)`, `res.end()`, `res.end(matched)` and
`res.messageId`. A request is a DN, a filter, a list of attributes and a handful
of scalars. No chunking, no content type, no header, no middleware rewriting the
body on the way out. So the pair is reproduced rather than proxied, and what
makes it faithful is not care: **a DN and a filter travel as the STRINGS they
arrived as and are re-parsed at the far end by the same ldapjs submodule**
(`ldap.parseDN()`, `ldap.parseFilter()`). That is the HTTP path's "node's own
parser at both ends" argument, transposed.

### Four things deliberately do not cross, and each is a different reason

* **`unbind`.** It ends the connection (RFC 4511 section 4.3), and a connection
  is a file descriptor the front process holds. There is nothing in it for a
  worker to do, and it is named in `DISPATCHABLE_OPERATIONS`'s absence rather
  than left to be inferred — `tests/ldap_operations.js` asserts it is not
  registered. **Its audit row is the front process's too** (#2603, *THE END
  OF A BOUND CONNECTION IS AUDITED* below), and so is the row for a
  connection closing without one: neither event crosses.
* **The bind's effect on the SOCKET.** The DECISION crosses — the refused
  password, the credential check, both audit rows — and
  `stampBound()` and `publishConnectionsSoon()` stay in the front
  process, applied by `applyOperationResult()` when the worker says the bind
  succeeded. Since #2603 the outcome also carries the MECHANISM the bind
  stamped (`stampBound()`), which the front process puts on the socket as
  `stsBindMechanism` for the row the connection's end writes. **This is the mirror of the bug the section above documents,
  pointing the other way**: a worker stamping its own copy of a socket it does
  not hold would leave `/admin/sessions` unable to date the session and every
  other worker's mirror showing the socket as unbound — so a global sign-out
  would find nobody to sign out.
* **The search is STREAMED since #616**, where it was collected. A search
  that pages the store asynchronously hands each batch of entries to the
  operation's `emit` (`collectingResponse(emit)`, flushed on a
  `setImmediate`, between two pages); the worker sends it as a PART
  (`{ operation, id, partial: true }`, `request_worker.ts`), the pool hands
  it to the caller's `onPartial` (`request_pool.js` `receiveOperation()`),
  and `throughTheRequestPool()` writes it to the socket while the worker
  reads the next page. The answer carries only what was not sent ahead
  (`operationOutcome()` splices, so a batch is never sent twice). A search
  answered in one tick never lets a batch run and answers whole, as before;
  either way `ldap.sizeLimit` bounds what one search sends.
* **The `SearchEntry` message itself.** `toSearchEntry()` decides WHICH
  attributes go back — requested, operational, canonically spelled — and that is
  store logic, so it runs in the worker. What crosses is the plain
  `{ objectName, attributes }` inside it, and the front process builds the
  message with ITS OWN `res.messageId`. Sending the worker's would be exactly
  the "SearchEntry messageId mismatch" that function's header records having
  cost an afternoon.

### An error crosses as its NAME, and never as a hand-written code table

A worker cannot send an ldapjs error object. The first implementation mapped
result codes to constructors in a table here, which is a second copy of
something the submodule already states — right on the day it is written and
wrong about the tenth error somebody adds. `ldapErrorNamed()` looks the name up
on ldapjs's own exports instead and **checks what it finds**: it must be a
constructor whose instances carry a numeric `code`. A name that fails becomes
`OperationsError` (result code 1) with the original wording, logged loudly.

The check is not paranoia about our own worker. `createServer` is a real,
callable export of that module, so a lookup that asked only "is this a function"
would hand a client an ldapjs Server where an error belongs.
`tests/ldap_operations.js` probes exactly that.

### The result code is the whole of what a client acts on

Which is why the test compares a rebuilt refusal's `code` and `name` against the
same handler's refusal called directly, rather than checking that something went
wrong. An LDAP client's error handling is built around 32 and 68, not around the
sentence — a codec that rebuilt every refusal as a generic failure would change
every negative path in every client while a search test went on passing.

### A rejection is a refusal and never a second attempt

If a worker dies part way through an add it may already have written. Running
the handler in the front process as well would then refuse with
`LDAP_ENTRY_ALREADY_EXISTS` for an entry the client had just successfully
created — or, on a modify, apply the change twice. So a worker that fails
answers `LDAP_UNAVAILABLE` (52), which says what is true. **The fallback to
running here is only for the paths where nothing ran anywhere**: no pool, the
operation not named in `workers.dispatch`, no worker to take it — all three
resolve `{ dispatched: false }`, which is what `workers.requestCount = 0` means
and is a supported configuration rather than a degraded one.

### A write is answered after its commit, and `unavailable` when it is not (#351)

In postgres mode an operation that changed the store sends its result only
once that change has committed, and **`unavailable` (52)** (STS-STORE-0067)
when the commit fails — the same code a worker that died mid-operation gets,
and the true one: RFC 4511's "a subsystem necessary to complete the operation
is offline", where `busy` (51) would claim a load problem. It is
`cluster/cluster_barrier.js`'s `answerAfterCommit()`, put on every handler at
registration INSIDE what `LOCAL_HANDLERS` holds, so it runs wherever the
handler runs; it holds `res.end()` and the handler's `next()` and sets
`req.stsAsyncOperation` so `performOperation()` waits for it. A search or
compare is held only for directory or key changes, never for its audit rows.
`persistence/CLAUDE.md`, *A write is answered after its commit*, argues the
rest; `tests/answer_after_commit.js` section C drives an add both ways.

**Anything that makes a handler asynchronous marks the request, where the
asynchrony begins** (#622). `screenedThen()` — the breach screen an add or
modify carrying a clear `userPassword` runs first (#62 P6) — did not, so a
dispatched modify was answered "ended nothing" before its handler ran, and
the change landed after the client was told. It now sets
`req.stsAsyncOperation` itself, hands the body a `next` that answers once,
and answers a body that throws inside the promise (`unavailable` for an
unreadable store, otherwise STS-LDAP-0143). With nothing to screen the
handler still runs in the same tick. `tests/breached_passwords.js` section F.

**A clear password is HASHED in that stage too, on libuv's thread pool
(#756, 2026-10-20)**, whether or not the breach screen is on — so an add or
modify carrying one is asynchronous in both modes now. `preparePassword()`
is synchronous inside the body, and its scrypt held a request worker's event
loop for about 70 ms a write: a third of a worker under a password load.
`screenedThen()` makes one `hashSecretAsync()` per clear value into
`req.stsPrehashed`; `passwordWriteRefusal()` takes one for the value it is
setting (`takePrehashed()`, used once, a fresh salt each) and hands it to
`preparePassword()` as `hashOfThisPassword`, which uses it in place of its
own `hashSecret()`. Every policy, history and breach decision is still made
in the body, against the entry as it is then; a value with no hash waiting
is hashed there as before. `tests/password_scrypt_off_loop.js` section B.

### The wrapper goes on at REGISTRATION, beside the realm wrapper

For that wrapper's reason, stated one section up: seven bodies each remembering
to offer themselves to the pool is seven chances to forget, and **what was
forgotten would be invisible** — the operation would simply run in the front
process and everything would work, slightly slower, for ever.

The order of the two is load-bearing. The realm wrapper goes on FIRST, so
`LOCAL_HANDLERS` holds the realm-entering function and a worker enters the realm
of the DN it was handed exactly as the socket does. Wrapped the other way round,
a worker would run the raw handler with no realm ambient — which answers "no
such object" for entries that plainly exist, the failure that registration point
exists to prevent, reintroduced one layer out.

`registerWorkerOperations()` is called AFTER the seven `server.*` calls, for the
reason `sts_metadata.ts` is required last: it reads what everything above it
registered. Called before them it would register seven operations resolving to
nothing, and every one would throw in the worker, where the failure reaches a
client as `LDAP_OPERATIONS_ERROR` and reaches a reader as nothing at all.

### They hold affinity to the CONNECTION, where the setting used to say they fan out

The setting's own description said a directory operation "carries its own DN
and credential and nothing about one has to be remembered to answer the next". True of one operation read alone; not the whole of it. RFC 4511 section
4.2 makes the connection the unit of authorization state and a client may have
several operations outstanding on one, so two consequences neither the change
log nor a credential-per-call covers:

* **A client reads its own writes on its own connection.** Over HTTP a caller is
  a series of independent requests; on one socket an `ldapadd` and the
  `ldapsearch` after it are one conversation. So an `ldapadd` followed by an
  `ldapsearch` down one socket is one conversation rather than two callers,
  and answering the second from a worker that has not caught up is a directory
  contradicting itself inside one conversation.
* **Order within a connection is the client's to rely on.** Fanned out, two
  operations sent back to back can be answered by two workers in either order.

**Affinity is still a locality measure and never a correctness one.** What makes
a dispatched write visible is the read barrier — `runOperation()` takes a ticket
and waits on the generation exactly as a dispatched path does, which it did not
until 2026-09-12: the barrier was built for HTTP and nothing took an operation
through it, so a dispatched operation was outside read-your-write entirely.

**A WRITE (add, modify, delete, modifyDN) SKIPS THE PULL WHERE IT COULD NOT
CHANGE ITS ANSWER (#626, 2026-10-14).** When everything its worker has not
caught up on is windowed directory rows (people, devices), the write is sent
without the sync round and carries those rows' keys, and the worker applies
them first — `persistence.applyStaleKeys()`, the pull's own windowed applier
key for key — so a copy this worker held of a key another worker changed (an
absence remembered, an entry since renamed, deleted or given a `uid`) is
dropped and read from the store, exactly as the pull would have dropped it. A
key it does not hold was always read from the store. Anything shared pending
(a group, a policy, a setting, a realm) sends the write through the whole
barrier; reads always take it. Three things decide an add's answer and each is
held: **uniqueness** by `claimingTheAdd()` across processes and the store's
`byName` after the stale copies are gone; **a parent or referenced entry**
another connection created and was answered for, by its key being applied;
**the same connection's order** by affinity and the worker's queue behind the
keys. The add path in this file is unchanged — the keys are applied before the
handler runs, in `request_worker.ts`, so `askBeforeTheAdd()` (#621, #625) asks
the store about keys nothing stale is held for. `common/CLAUDE.md` (#626) has
the mechanism and the argument; `tests/request_write_barrier.js` section B
shows each hazard with nothing applied and the barrier's answer once the keys
are.

### And caught up with the OTHER NODES first (2026-11-18, run #510)

**The pool's read barrier is one container's.** What another NODE committed
reached an LDAP operation only at this node's next change pull, because
`cluster_barrier.js`'s rule 1 is HTTP middleware and a socket never passes
`app.js`. GitHub run #510, cluster mode: a second factor required of a person
through `/admin-api` on node A (answered after its commit, 03:17:50.496), and
the LDAPS simple bind that followed, balanced to node B (50.522), ACCEPTED
her password alone. Every operation but unbind is now wrapped in
`afterClusterCatchUp()` at registration — outside the realm wrapper, so a
realm just created elsewhere is known, and inside what `LOCAL_HANDLERS`
holds, so it runs in whichever process runs the operation — and waits, where
the barrier is active (active-active), for `clusterBarrier.catchUp()`: a pull
that started after it arrived, shared as the HTTP side shares it. A pull that
cannot catch up is STS-CLUSTER-0018 and the operation goes on, the
middleware's rule; a handler that throws after the wait is answered
`operationsError` (STS-LDAP-0223) or, for an unreadable directory,
`unavailable`. SPIFFE's gRPC listener closed the same gap the same way
(`spiffe/spiffe_grpc.ts`, `fromCaller()`). `tests/ldap_cluster_barrier.js`.

### What is asserted, and what is not

`tests/ldap_operations.js` is the in-process half: it drives both sides of the
codec against each other and against the seven handlers, with no port, no fork
and no container. Ten mutants, nine caught; the survivor is recorded there.

**The section it needed a second pass to get right is worth knowing about.** The
first version drove only `performOperation()` — the worker's half — so a
mutation in `applyOperationResult()`, which runs in the front process, passed
all 25 assertions. **The two halves are two functions in two processes and each
has to be driven**, which is the thing to remember when the KDC or the gRPC
surfaces are wired up.

What it does not do is bind 389 or fork a worker. The first is
`tests/protocol/sts_directory_bulk_load_ldap.js`'s, over a real socket, in three
stacks — and it is one of the very few jobs that touch this directory's own
socket at all (`sts_global_logout`'s bind over 389, above, is another).

---

## AN APPLICATION'S NAMES ARE ITS OWN (#3586, 2026-12-29)

**An agent is found on its host by any name its application goes by**, its
`appIdentifier`, a `gnapInstanceId` or an `oauthClientId`
(`common/agent_hosts.ts`, `hostsOfClient()`). So a name that a second
application also took would put that application's agents on the first one's
host, under that host's holds and supervisors. It would also leave the name on
two hosts, so `hostForClient()` answers `''`. **`writeApplication()`, the LDAP
add, modify and modifyDN therefore refuse a name that another application in
the realm answers to** (`applicationNameClash()`, STS-AGENT-1030; an
unreadable register is STS-AGENT-1031). The check is two map lookups on the
listing (`everyForName()`, `everyForClientId()`), never a walk. An
application's client id may be its own identifier.

**Two OAuth client ids of two applications are not compared** here. That is
STS-REG-0026's warning, as it was. **In practice a shared client id is
usually refused anyway**: the first application to hold one is usually named
by it (an RFC 7591 or OpenID Federation registration, or a create from the
console), so the second application meets that application's identifier. **A seed is not checked**: it runs while
this module loads, before the register can answer (`byService`,
`!moduleLoaded`). **Where several processes write one store, each door
claims the names first** (`directory_create_claims.ts`'s scope
`directory.application-name`, which `/admin-api/applications` takes too) and
runs the write again inside the claim, the same way the roster's claim does.
An OpenID Federation registration takes the same claim on its client_id
(`oauth2.ts`, `registerFederatedClient()`, STS-AGENT-1033), because that
client_id is the remote Entity Identifier, a name another writer could be
giving another application at the same moment. So does a registration from a
Client ID Metadata Document (#3618, `oauth-oidc/client_id_metadata.ts`,
STS-OAUTH-1114). **Where a door also takes the claim on a client_id's document
(`aloneForClientIds()` here), it takes that one first and keeps it until the
write has answered**, so an add claims its names in `ldapAddNow()`, as a modify
and a rename do, and only its DN and usernames in `claimingTheAdd()`.
`writeApplication()` itself is
synchronous and cannot wait for a claim, so its async callers take it.
**What the values and the attributes' own names decide is refused before an
add, a modify or a rename claims the names it brings** (`objectNameRefusal()`,
`flagRefusal()`, `checkedValueRefusal()`; a rename asks the first only). An add
claims the names it will store. A refusal inside a claim gives it back.

**On an application that a host with Agent Supervisors or operation classes
of its own names, a change of those names is a Security Administrator's**
(`ownRuleHostsOf()`; the classes since #3589 merged). **Under two-person
approval it is REFUSED, at the console and `/admin-api` as on this socket,
never held** (rcbj, 2026-12-30): holding it would add its operations to
`DualControlRequest.operationId`, the published list of the acts an approval
can carry, and that list does not grow. The console's four `repointRow`s are
rows of `admin-core/dual_control.ts`'s `REFUSED` (STS-AGENT-1047), and this
socket refuses the change while `admin.dualControl` is on
(`repointLdapRefusal()`, STS-AGENT-1032); `securityNeedOf()` asks for the role
where writes are authorized. **An add of an application that such a host
already names, and a delete of one it names, are treated the same way**, as
are the console's create, import and forget (`arrivalRow()`). A host keeps
naming an application after the application is forgotten, so without this a
forget followed by a create of the same identifier would be a re-point that
no Security Administrator approved. **The way through is the host**: take its
Agent Supervisors and operation classes away, or name another application on
it (`updateAgentHost`, a held act a second administrator approves), make the
change, and give the host its rules back. **The hosts are asked of the entry as it is
and as it will be** (`repointLdapRefusal()`'s `afterDn`, `securityNeedOf()`'s
`movedFrom`), so a rename that moves an entry INTO ou=applications counts too.
**And by the identifier the registry finds it by** (`entryApplicationIdentifier()`):
its appIdentifier, else the cn of its RDN, because `applicationDn()` files an
application as cn=<identifier> and `applicationEntry()` finds it there first.
An add with no appIdentifier is therefore treated as the application of its
cn, not refused as nameless: it is that application to every reader of the registry, and
refusing it here alone would leave the console and LDAP disagreeing about
what the entry is. **The collision check reads the same identifier**
(`applicationNamesBrought()`'s `beforeDn` and `afterDn`), so an add or a move
in with no appIdentifier is refused (STS-AGENT-1030) when its cn is a name
another application answers to. **And an application is a direct child of
ou=applications** (`nestedUnderApplications()`): every one of these checks
asks of those children, while the registry reads the whole subtree. So an
LDAP add, modify or rename that would put an appIdentifier, a GNAP instance
identifier or an OAuth client id on an entry below an application is
refused, namingViolation (64, STS-AGENT-1034). An entry below one that
carries none of them is still allowed. It answers to no name and finds no
host, and `tests/ldap_application_registration.js` R4 adds one on purpose.
No seed or code path writes one. Both checks
run after the role-holder refusal, whose text says where the change is made.
`tests/agent_application_names.js` holds every door.

## THREE ATTRIBUTES UNDER `ou=applications` NOW MEAN SOMETHING ONLY IN PAIRS (2026-09-01)

Every other attribute on an application entry describes the application it is
on. `oauthPermissionBaseUri` and `oauthPermission` (on the RESOURCE) and
`oauthDelegatedPermission` (on the CLIENT) do not: a grant is a fact about two
entries at once, joined by a string composed from a third attribute on the first
of them. `common/app_permissions.ts` is what reads the two halves together and
`common/CLAUDE.md` argues the model.

**Nothing about this directory changed to take them.** They are rows in
`applications.js`'s `SCHEMA` like every other, so `GET /admin/ldap/applications`
publishes them, `attributesFor()` writes them and `recordFromAttributes()` reads
them back, and they persist wherever the directory does. That is the property
that arrangement was built for, and this is the first feature to lean on it in
both directions.

**AN `ldapmodify` REACHES THEM AND IS NOT CHECKED**, exactly as it reaches a
redirect URI. That is the whole reason the console can report a **dangling**
grant — one naming a permission no application defines — as a state rather than
an error: both console doors refuse to create one, so a dangling grant is always
something that happened outside them, and this directory enforces nothing
anywhere.


---

## The five HTML views are ADMIN CONSOLE PAGES since 2026-09-01, and there are EIGHT of them since 2026-09-05

They were `/ldap`, `/ldap/directory`, `/ldap/applications`, `/ldap/federations`
and `/ldap/spiffe`: five pages in a shell written in this file, with their own
stylesheet, no sidebar, no breadcrumb, no realm switcher and no gate. They are
`/admin/ldap/service`, `/admin/ldap/directory`, `/admin/ldap/applications`,
`/admin/ldap/federations` and `/admin/ldap/spiffe` now, drawn in the console's
own shell through `admin.respond()`. **The old paths answer nothing** —
deliberately, rather than redirecting: `/admin/sts-metadata` is built by reading
the router, and a service that keeps a path alive forever is a service whose
endpoint list stops meaning anything.

**The move was about WHERE THEY BELONG and the gate came with it.** Every one
of these pages answers a question about what is in this service's directory,
which is the question the four pages under the console's *Directory* heading
already answer; the only thing that made them a separate surface was that they
happened to have been written here. Three things follow, and each is worth
knowing before touching any of it.

* **THEY ARE STILL BUILT HERE, and that is not a leftover.** A console page is
  a `path` and a `label` in `admin-ui/admin.ts`'s `SECTIONS` whoever builds the
  body — `/admin/sts-metadata` is built by `../sts_metadata.ts` and has been
  since 2026-08-24. Moving these bodies into that file would mean moving
  `description()`, `eachEntryInRealm()` and `entryObject()` with them, or
  exporting all three: the directory's own store belongs to the directory's own
  module.
* **THEY ARE GATED NOW, and that is the half of the change with a security
  argument behind it.** `admin.js` registers its gate as one
  `app.use('/admin', …)` above its own routes, and this module is required at
  #21, so a route registered here under `/admin` is behind it. A dump of every
  attribute of every entry prints `oauthClientSecret` and `fedClientSecret` in
  the clear, and these were the ONE surface in this service handing those to
  anybody who could reach the port while the console next door asked for a role
  to show far less. `/admin-api` mirrors all eight and takes an access token of
  its own since 2026-09-09, which is
  what a test drives and what somebody locked out of the console reaches for.
* **THE PAGING AND THE SHORTENING ARE THE CONSOLE'S, NOT THIS FILE'S.**
  `adminViews.pagedRows()` (`admin-core/admin_views.ts` since 2026-09-12),
  `admin.pageNavPair()`, `admin.perPageOptions()`,
  `admin.clipped()` and `admin.tile()` are the same functions `/admin/tokens`
  and `/admin/applications` use, exported for the reason `page()`, `note()` and
  `tip()` are exported to `sts_metadata.ts`. A control on one of these pages
  that behaved differently from the identical-looking control on the page next
  door would be the worst possible outcome of moving them here. **Do not write
  a paging control in this file.**
* **`/admin/ldap/service` IS DELIBERATELY NOT `/admin/ldap`.** That path is the
  LDAP / LDAPS SETTINGS page under *Protocols*, and the two answer different
  questions: that one says what the sockets are SET to and lets somebody change
  it, this one says what actually happened when the process tried to bind them.
  On a host whose own slapd already holds 389 the two disagree, and the
  disagreement is the whole value of having both. Each links to the other rather
  than restating it.

**The paging on `/admin/ldap/directory` is not a convenience.** That page prints
one row per entry with EVERY attribute of that entry in the last column, and
`ldap.maxEntries` is in the hundreds — so a service driven by a test suite for an
hour answered the old path with a document several megabytes long. Its filter is
over the WHOLE ENTRY and not only the DN, which is the one thing about it worth
stating: somebody looking for the entry that carries a particular thumbprint or
secret has the VALUE and not the name.

**A value too long for its column is SHORTENED and the whole of it is one hover
away** (`admin.clipped()`). The full value is a real element rather than a
`title` attribute, because a native tooltip cannot be SELECTED and copying a
client secret or a DN is the entire reason somebody hovers one — `admin.js`'s
comment above that function carries the argument, including why the `title` is
set as well and is not redundant.

**Rule 3e's NINTH SLOT is `admin.setDirectoryPages()` and this file fills it**,
with the eight view functions, so that `mgmt-api/admin_api.ts` (19) can mirror
these pages without requiring this module (21) and dragging every route
registered here ahead of its own. It is validated WHOLE, so a name added to
`DIRECTORY_PAGE_NAMES` without a view is a refused install rather than one
operation answering as though no directory were loaded. See the root
`CLAUDE.md`.

## `oauthConsent`: the seventh slot, and the one attribute here that records an answer

`common/consent.ts` owns the MODEL — the value's grammar, what "outstanding"
means, the global override, the register both console halves read. This module
owns the STORE, which is `oauthConsent` on an entry under `ou=users`. That
division is `group_claims.js`'s and `applications.js`'s: neither file knows the
other's half.

It is the SEVENTH `setDirectory()`-shaped slot this module fills at require
time and the second that hands over a WRITER as well as readers. Seven
functions, validated whole, for `setLogoutReader()`'s reason: a filler that
installed the two reads and neither write would leave a service that draws the
consent screen, records nothing, and draws it again on the next request — a
loop with a button in it, every part of it working.

**THREE OF THE SEVEN ARE THE WITHDRAWALS (#172)**: `oauthConsentWithdrawn` on
the same entry, `<stamp> <scope> <client_id>` with the instant to the
millisecond, written when a consent is withdrawn so that a re-consent revives no
refresh token granted before it (`common/CLAUDE.md`, 3t). One set of functions
serves both attributes, told which by name (`consentAttributeOf()`), and a name
that is neither is the consent attribute, so the slot cannot be used to write
anything else onto somebody's entry.

**NOTHING HERE CREATES AN ENTRY.** A consent is written for somebody who has
just authenticated, so `observeIdentity()` made their entry on the way past.
Where it did not — `ldap.autoCreateUsers` off, or an entry deleted between the
sign-in and the button — the write is REFUSED and says why, and `consent.js`
turns that into *they will be asked again* rather than into a failed
authorization. Creating a person here in order to file their consent would put
somebody in the directory that `autoCreateUsers` had just been set to keep out.

**THE IDENTITY ARRIVES NORMALISED.** `consent.js` runs it through
`helpers.personKeyOf()` first — so `alice`, her `urn:uuid:<entryUUID>` and
the retired `urn:sts:user:alice` reach `locateEntry()` as one key and find one
entry, and `alice@two.example` is a different person (#3215). A
second normalisation here would be a second opinion about who somebody is.

**A REMOVE THAT EMPTIES THE ATTRIBUTE DELETES IT.** LDAP has no empty attribute
— RFC 4511's modify with no values IS a delete — so leaving `oauthconsent: []`
behind would put a value on the wire no client can read as anything and would
show on `/admin/ldap/directory` as an attribute with nothing in it.

**IT IS NOT A CREDENTIAL AND IT GRANTS NOTHING.** It is a record of an answer,
read only by the authorization endpoint deciding whether to draw a screen. The
other half of the feature — `oauthGlobalConsent` — is on an APPLICATION's entry
and belongs to the applications schema rather than to this module's list of its
own invented names.

## THE THREE PAGES ADDED ON 2026-09-05, AND THE BUG THEY CAME OUT OF

`/admin/ldap/roles`, `/admin/ldap/policies` and `/admin/ldap/peps`. They are
built here for the same reason the other five are, and the specific fact that
made them cheap is that **this module already requires all three of the modules
that own those containers** — `common/roles.js`, `xacml/xacml_store.ts` and
`xacml/xacml_pep_registry.ts` — because it fills each one's
`setDirectory()` slot. The schemas were already in scope. No new require, no
cycle, no route moved.

**They closed a claim rather than adding a feature.** Each of those three
modules exports a `SCHEMA` whose comment says it is "Published on
`/admin/ldap/*` the way every other container's is", and for three of them no
such page had ever been written — the export was dead in `xacml_store.js` since
XACML phase two, in `xacml_pep_registry.js` since phase five, and in `roles.js`
from the afternoon it was written.

### What writing them exposed, which is the reason to chase a dead export

**`learnName()` had never been given those three schemas.** The store
lower-cases every attribute name because `@ldapjs/attribute` does, and
`entryObject()` un-lower-cases it from one table that each owning module
contributes its own spellings to — a merge `applications.js` has had for months.
Without it:

* `/admin/ldap/roles` counted a role's members by reading `roleMemberUser` off
  the entry and reported **`0 user(s)` for a role somebody plainly held**,
  because the store had `rolememberuser`.
* `/admin/ldap/policies` showed every policy's kind as `(unstated)`, and — worse
  — **drew a DISABLED policy as enabled**, because a missing `xacmlEnabled` is
  not the string `FALSE`.

Both are fixed by merging the three schemas into `learnName()` rather than by
reading case-insensitively at each site. **A lookup that silently misses answers
something PLAUSIBLE**, and these pages are not the only readers of these
entries: `?format=json`, `/admin-api/ldap/*` and the directory dump all see the
canonical spellings now.

The second one is the one to remember when writing the ninth page: the booleans
in this directory are `TRUE` and `FALSE` (RFC 4517's Boolean syntax, which is
upper case, and what those modules write). A page comparing against `'false'`
does not fail loudly — it overstates what is switched on.

**`federation.SCHEMA` WAS THE OLDEST INSTANCE OF THIS AND IS MERGED TOO**, in
the same change. It had never shown, which is why it lasted: that page draws its
columns from `federation.list()` records, and `federation.js` reads an attribute
CASE-INSENSITIVELY — `valueOf()` walks the keys — so the lower-cased spellings
surfaced only in the raw entry dump, beside a published schema saying
`fedSigningCertificate`. Which is exactly the symptom the applications merge was
written for: a page that reads as though IT were wrong, when what is wrong is
that the store lower-cases a name because `@ldapjs/attribute` does.

**A module defending itself is the defence in the wrong place**, and that is the
general lesson rather than a fact about federation. `federation.js` being careful
protects `federation.js`; the next reader of one of those entries — a console
page, an `/admin-api` operation, something not yet written — asks for
`fedEnabled`, gets `undefined`, and reports something plausible. That is the bug
the three merges above hit TWICE on the day they were written, in a container
whose owning module was equally careful. The spelling belongs in the one table
every reader goes through.

### What each of the three says that its console twin does not

* **roles** — that this container is HALF the feature. Membership is here;
  the requirement (`appRequiredRole`) is on the application entry. And that the
  six built-in roles are in NO container, so an empty `ou=roles` is the ordinary
  state of a service refusing nobody.
  **A write to it is an account-observer notice** (#238, 2026-09-26):
  `noteRoleChange()` tells the observer `kind: 'roles'` once per person whose
  roles claim it moved — a `roleMemberUser` that came or went, a member of a
  `roleMemberGroup` that came or went, everybody on a create, delete or
  rename — from `putEntry()`, `deleteRole()` and the LDAP modify, delete and
  rename; a group's `membership` notice says `rolesMoved` when a role names
  the group, and `writePersonFlag()` tells it of `stsMailVerified` as of the
  lock. Shared Signals turns them into `token-claims-change`
  (`ssf/CLAUDE.md`, *EVERY OTHER DOOR*).
* **policies** — that a write over LDAP **skips the typechecker**. Every write
  through `/admin/xacml` and `/admin-api/xacml` is statically validated so a
  policy that does not typecheck is refused at write time; an `ldapmodify` of
  `xacmlPolicyDocument` reaches the entry directly, and nothing caches these
  entries.
* **peps** — that almost everything in it is a RECORD rather than
  configuration, which is what it has in common with `ou=agents`; that an
  identity there came from the CLIENT CERTIFICATE and never from the body; and
  that an empty container is not a feature that is off, because a PEP pulls and
  converges without ever registering.

## `stsTotpCredential`: THE ONE ATTRIBUTE HERE THAT MAY HOLD A USABLE CREDENTIAL (2026-09-10)

The authenticator app's shared secret, beside `userPassword` and
`stsWebauthnCredential` on the person's own entry. `readTotp()` and
`writeTotp()` are the two functions `common/credentials.ts` reaches through the
slot this module fills, and `persons()` beside them is what
`secondFactorHolders()` walks for the roster on `/admin/users` — which was
`/admin/mfa` for a few hours on 2026-09-10.

**SINGLE-VALUED, where the security key beside it is multi-valued**, and the
reason is in the protocol rather than in a policy: a WebAuthn assertion names
the credential that produced it, and a TOTP code is six digits and names
nothing. `writeTotp()` therefore ASSIGNS, so enrolling again replaces; a `null`
value deletes, which is what an operator's Clear and a person's own removal both
come down to.

**AND IT IS THE ONE ATTRIBUTE IN THIS DIRECTORY THAT MAY HOLD A CREDENTIAL
SOMEBODY COULD USE.** `userPassword` and `stsActivationToken` are scrypt hashes
and are no use to whoever reads them; a WebAuthn public key is published by
design. **Verifying a one-time code means COMPUTING it**, so the secret cannot
be hashed — which is arithmetic and not a lapse, and is exactly why that
mechanism is a SECOND factor and can never be made a first one.

In PRODUCT mode the value arrives here already sealed under the key-encryption
key, so `/admin/ldap/directory` prints ciphertext; in development it is the
base32, because that mode's KEK would not survive a restart and sealing would
mean an authenticator that silently stopped working.

## `stsBackupCodes`: THE SECOND ONE, AND ITS REASON IS NOT ARITHMETIC (2026-09-10)

The recovery codes, on the same entry. `readBackupCodes()` and
`writeBackupCodes()` are the pair `common/credentials.ts` reaches through this
module's slot, and they are shaped exactly like the TOTP pair above:
**single-valued** — `writeBackupCodes()` ASSIGNS, because a person holds one set
and never two, and a `null` value deletes, which is what an operator's Clear
comes down to.

**SO THE HEADING ABOVE IS NOW HALF TRUE AND THIS SECTION IS WHY.** There are TWO
attributes here that may hold a credential somebody could use, and the
difference between them is the thing to keep straight:

* `stsTotpCredential` **cannot** be hashed. Verifying a one-time code means
  COMPUTING it — that is arithmetic, and no decision was available.
* `stsBackupCodes` **could** be hashed, and is not. A recovery code is compared
  against a stored string exactly as a password is, so scrypt would work. What
  decided it is a product question: **may a person look at their remaining codes
  again?** This service says yes, on `/portal/mfa`, because a list shown exactly
  once at the end of an enrolment somebody is rushing through is a list most
  people close without reading — and the moment it matters is months later.
  `common/backup_codes.ts` argues it at length.

That difference matters to a reader of an ENTRY rather than to this module,
which holds no key and only ever writes whichever of the two forms it was
handed. In product mode the value arrives already sealed and
`/admin/ldap/directory` prints ciphertext; in development it is the codes as the
person was shown them, because sealing under that mode's per-run key would mean
a printed recovery list that stopped working at the next restart — which is the
precise failure the mechanism exists to prevent.

**THE COUNTS ARE OUTSIDE THE CIPHERTEXT ON PURPOSE.** The value is one JSON
object: a sealed `vault` holding the codes, and `total`, `remaining`,
`generatedAt` and `lastUsedAt` beside it in the clear. Every page that reports
on this needs the counts and almost none needs the codes, so a console can say
*7 of 10 unused* about a set this process cannot decrypt.
`common/CLAUDE.md` argues both halves. **What is sealed is a question about the
KEY, and this module has none** — which is why the decision is
`credentials.js`'s and not this file's.

### Four spellings joined the catalogue and three of them predate this change

`stsWebauthnCredential`, `stsActivationToken` and `stsActivationExpires` had
been written since 2026-09-06 and were in neither `STANDARD_NAMES` nor
`OWN_NAMES`, which is the ordinary way that table goes wrong: nothing fails, the
name simply renders lower-cased on the one page whose job is to show an entry
faithfully, and the attribute reads as something a foreign client added rather
than something this service wrote. They were added with `stsTotpCredential`
rather than left, because a table that is right about the new attribute and
wrong about its three siblings is worse than one that is wrong about all four.

### The post-quantum lane's user handle (#643, 2026-10-19)

`stsWebauthnPqcUserHandle` sits beside `stsWebauthnUserHandle` (#474) on a
person's entry: single-valued, minted by `common/credentials.ts`, in
`OWN_NAMES` and in the credential doors (`CREDENTIAL_ATTRIBUTE_DOORS`, so
the socket refuses a write of it). `readWebauthnUserHandle()` and
`writeWebauthnUserHandle()` take a lane; **the second handle is written only
where the first is already held**, so `webauthnUserHandleHolder()` — the
owner index, now answering the owner and the lane — still walks the holders
of `stswebauthnuserhandle` alone and indexes both values from each. That is
what kept `persistence/directory_queries.js`'s ASKED_ATTRIBUTES, and the
GIN expression index built from it, unchanged: a new asked name is a new
index expression and a schema version. Cells need nothing: the attribute's
name matches `cell_sessions.ts`'s credential pattern (`webauthn`), so it
never leaves home, as the first handle never does.

## THE USER PORTAL'S SLOT, AND THE ONE HOOK HERE THAT HANDS OVER A WHOLE ENTRY (2026-09-11)

`portal.setDirectory({ personEntry })`, filled at this module's require time
like the eight before it. `/portal`'s Overview draws every standard
inetOrgPerson attribute a person holds, and this is where it gets them.

**IT IS A SLOT FOR THE ORDINARY REASON** — that module is at 8b and this one at
21, so a require from there would register all eight
`/admin/ldap/*` pages ahead of the authorization server and the console, and a
require the other way would move every `/portal` route behind the management
API. Rule 3e's test answers yes both ways round.

**IT HANDS OVER THE WHOLE ENTRY, WHERE `credentials.persons()` DELIBERATELY
HANDS OVER ONLY NAMES**, and reading the two beside each other is the useful
part. That one gives the credential store a list to ask itself about, because a
module holding whole entries starts reading attributes off them and that is how
a second implementation of *what an enrolment is* gets written. This one's
whole purpose IS the attributes.

**What stops the portal reading something it should not is therefore not the
shape of this hook — it is the FIXED LIST at the other end.**
`common/inetorgperson.ts` has no `sts`-prefixed name on it and cannot grow one
by accident, which is why handing over everything is safe here and would not be
anywhere else.

It hands over a SHALLOW COPY of the attribute map rather than the stored object:
a caller holding the real one could write through it, and this module's contract
is that the store changes through `touchDirectory()`. A shallow copy is enough
because the value arrays are read and never mutated by anything that draws them.

### And the class definition is merged into `learnName()` like every other schema

`common/inetorgperson.ts` is a fourth independently maintained list of LDAP
spellings — `STANDARD_NAMES` is the first, `vc_claims.js`'s catalogue and the
SCIM mapping the others — and it names most of the same types. Merged rather
than trusted, so a disagreement between the page a PERSON reads and the page an
OPERATOR reads is reported at startup instead of one of them quietly rendering
`seealso`. It agrees today; the merge is what will say so when it stops.

## `stsAssertion*`: THE THIRD THING ON A PERSON'S ENTRY THAT CAN BE READ BACK AND USED (2026-09-11)

Seven attributes and a slot of their own —
`personAssertions.setDirectory({ read, write, persons })`, filled at this
module's require time like the nine before it. A person may hold an **RFC 7523
signing key pair** now: `stsAssertionIssuer`, `stsAssertionJwks`,
`stsAssertionCertificate`, `stsAssertionCertificateChain`, `stsAssertionKid`,
`stsAssertionExpiresAt` and `stsAssertionPrivateKey`. **SINCE #1290
(2026-11-03) THREE PER PROFILE**: `stsAssertionIssuer`, `stsAssertionKeyPair`
(one JSON record per key pair) and `stsAssertionPrivateKey` (one sealed value
per key pair issued here), and the same three for SAML — see the section on
`stsSamlAssertion*` below and `common/CLAUDE.md` 3ab, continued.
`common/person_assertions.js` (rule 3ab) owns what they MEAN — including the one
refusal the feature exists for, that a person's key may assert about that person
and about nobody else — and this module owns the store they live in, which is
the division `applications.js`, `federation.js` and the two XACML registers
already have with this file.

**SO THE TWO SECTIONS ABOVE ARE NOW THREE.** `stsTotpCredential` cannot be
hashed, `stsBackupCodes` could be and deliberately is not, and
**`stsAssertionPrivateKey` is a private key**: sealed under the key-encryption
key wherever that key outlives the process, in the clear in development where it
would not survive the restart the entry does, and `/admin/ldap/directory` prints
whichever of the two it was handed — this module holds no key and never has.
**Since #3036 nothing writes a new value into it** (a person's private half is
handed over and not stored); what an earlier version stored stays until its key
pair is revoked, and the attribute stays in the schema for it.
The other six are PUBLIC by construction: a certificate, a chain, a JWKS, a kid
and an expiry are all things a relying party is meant to be given, and the
declaration is a name.

**THE SLOT HANDS OVER CANONICAL SPELLINGS, WHICH NEITHER OF THE TWO SLOTS
BESIDE IT DOES.** `credentials.persons()` hands over NAMES so that a credential
store cannot start reading attributes; `portal.setDirectory()` hands over the
WHOLE ENTRY because its whole purpose is the attributes; this one hands over
exactly the seven, with their `stsAssertion` capitalisation restored. The
translation is on THIS side of the slot deliberately: the register then never
learns that this directory lower-cases an attribute name, which is the fact that
made `ou=roles` report `0 user(s)` for a role somebody held and `ou=policies`
draw a disabled policy as enabled.

**AND THE WRITE IS ONE ATTRIBUTE AT A TIME**, where `writeTotp()` and
`writeBackupCodes()` each write the one they own. That is not a shape
preference: `common/pki.js` hands a key pair over ONCE and keeps no copy, so a
write that half-succeeded is a key pair that is GONE with a certificate on the
entry claiming otherwise — and the caller has to be able to say which of the
seven failed. Single-valued and assigned, like every other attribute this
service writes here: two JWKS values would be two public keys under one
`stsAssertionKid`, and a verifier reading the second would be checking a
signature against a key nobody meant.

## `stsKrb5Keys`: THE FOURTH, AND THE FIRST THIS DIRECTORY WITHHOLDS FROM ITS OWN DUMP (2026-09-12)

A person's Kerberos long-term keys, derived from their password by
`kerberos/krb5_person_keys.ts` so a product-mode KDC can authenticate them —
`stsKrb5Keys` (one sealed value: name, realm, kvno, salt, a stamp of the password hash,
every enctype's key) and `stsKrb5KeyInfo` (the public half). A service principal's
random keys are the same pair under `ou=applications`, `krb5ServiceKeys` and
`krb5ServiceKeyInfo`, which are rows in `applications.js`'s schema.
`kerberos/CLAUDE.md` argues the design; three things are this file's. (Since #2606 a
cleared person keeps a TOMBSTONE `stsKrb5KeyInfo` and no `stsKrb5Keys`, so
`personKeyInfos()` answers `hasKeys` for the register to leave it off its list.)

* **THE SLOT FOLLOWS THE AMBIENT REALM SINCE 2026-09-15**, where all six functions
  were wrapped in `inDefaultRealm()` before it. The reason for the pin — *the KDC's
  sockets and `krb5.realm` are the process's, so its people are the default realm's
  people* — went when each trust realm got a Kerberos realm and a principal database
  of its own (#33): the KDC ENTERS the realm a request is for, so the person it then
  reads is that realm's. Six functions, validated whole — the person read and write,
  the service read and write, and the two lists.
* **THE WRITES GO STRAIGHT ONTO THE STORED ENTRY**, both halves of a pair in one
  `touchDirectory(dn)`, so the public half never describes keys the secret half does
  not hold. For an application entry that bypasses `updateApplication()` on purpose:
  that function quotes the value it wrote in its audit summary and its reply.
* **THE DIRECTORY DUMP AND AN LDAP SEARCH WITHHOLD BOTH KEY ATTRIBUTES, CIPHERTEXT
  INCLUDED.** That is one step further than `stsTotpCredential` goes, and the
  difference is the reader: a TOTP secret is read back by the service that verifies
  a code, while nothing ever reads a Kerberos key back out of a page or a search — the
  KDC reads the store. So `/admin/ldap/directory` draws a sentence naming the length,
  and `toSearchEntry()` sends the same sentence. **An `ldapmodify` replace that writes
  that sentence back destroys the keys**, which the KDC then reports as unreadable; the
  next password set or verified sign-in makes new ones.

## `stsPublishedDid`: A PERSON'S PUBLISHED DIDs, AND WHY AN ATTRIBUTE OF ITS OWN (#1291, 2026-11-03)

Each did:web this realm publishes for a person (`oid4vc/person_did.ts`) is
one JSON value of `stsPublishedDid` on their entry: its random id, the DID,
the custody, every version of its keys with what authorized each, a pending
authorization, its deactivation, and — `realm` custody — the private key,
sealed. **A NEW ATTRIBUTE rather than more members on the
`stsSelfIssuedSubject` value**, because the two have different lifetimes: a
deactivated DID LEAVES the self-issued list (it no longer signs in, is
preferred or is released) while its record must STAY (its address answers 410
for good and its versions stay resolvable). Folding the record into the
subject's value would have made every reader of the subject list —
`ownerOf()`, `list()`, the sign-in, the claim — skip deactivated values, and
one that forgot would sign a person in with a DID they deactivated.

* **Withheld from every read** (`SECRET_ATTRIBUTES`): the versions are not
  secret, but the value carries a sealed private key in `realm` custody and a
  pending authorization, and a document's history is answered by its own
  address and the resolver, never by a directory dump.
  `CREDENTIAL_ATTRIBUTE_DOORS` names the portal and the console as its only
  writers, and `persistence/directory_merge.js` keeps it whole-valued
  (`SINGLE`): two nodes' lists are never merged value by value.
* **No holder query and no index here.** The random id finds its entry
  through the per-realm persisted index `did.personDids` (`<rid> -> { did,
  sub }`), and the entry through `nameForSubject()` and `locateEntry()` — two
  lookups, never a walk — so the attribute is not in `ASKED_ATTRIBUTES` and
  no `SCHEMA_VERSION` changed.
* `readPublishedDids()` / `writePublishedDids()` only carry the strings,
  as `readSelfIssuedSubjects()` does; `common/credentials.ts` passes them on.

## PRODUCT MODE SEEDS THE TREE AND NOTHING ELSE (2026-09-12)

**`seed()` builds two things and only the first is structural.** The base and the
containers — `ou=users`, `ou=groups`, `ou=applications`, `ou=federations`,
`ou=policies`, `ou=roles`, `ou=peps`, `ou=passwordPolicies`, the SPIFFE pair,
`ou=kerberosTrusts` (#430) and, in the default realm only, `ou=trustAnchors`
(`ou=crl` is made on demand when a CRL is published) — are what every door that
provisions somebody writes UNDER, and they are seeded in both modes. Everything below
them is demonstration data and `mode.seedsDemoData()` decides it: `cn=admin`, alice, bob
and carol (carol's `employeeType: admin` is read by the seeded XACML policy),
`cn=developers` and `cn=directory-admins`, and the two PRIVILEGED identities
`cn=remote-pep-1` and `cn=xacml-user-1`.

**The two role GROUPS are seeded in product mode, EMPTY.** A predictable common name
printed in this repository, pre-admitted to the documents this service enforces its own
access with, is not a grant a deployment should inherit; an empty group is one member
away from admitting the real one. **And they are named by `roles.remotePepGroup` and
`roles.xacmlUserGroup` now, in every mode** — the seed wrote the literals `cn=remote-peps`
and `cn=xacml-users` while `common/roles.js` read the settings, so a renamed group was a
gate reading a group nobody seeded beside a seeded one granting nothing. An empty setting
(NOBODY holds the role) seeds no group; a name carrying DN syntax is warned about and
skipped. **`DN_RESERVED` moved to the top of this file for it**: `seed()` runs at require
time, and a `const` declared four thousand lines down does not exist yet when it does.

**The mode is read in the realm being seeded** — the process's at require time, and a
realm's own inside `realms.onCreate()`'s `realms.run()` — so a product realm created at
runtime gets a product tree.

## AND NOTHING GENERATED LANDS ON A PERSON

`mode.inventsClaimValues()` false stops all of it, at the choke points rather than at the
callers:

* **`applyVcAttributes()` returns false** — the one function the startup sweep, a realm's
  creation, Populate on `/admin/vc`, a SCIM create and a returning person's sign-in all go
  through.
* **`populateVcAttributes()` does not walk** and says so in its result (`skipped`), so the
  page behind Populate reports it rather than "0 entries changed".
* **`namePlan()` omits the five persona attributes** (`cn`, `sn`, `givenName`,
  `displayName` ending "(mock)", `mail`), and **`createUser()`'s `invent` is a ceiling**
  the mode imposes and no caller can raise — SCIM calls it with the default `true`.

## THE BIND AUDIT ROW SAYS WHAT HAPPENED

It said "no password was checked" on every successful bind, including every bind product
mode verified. It reads `credentials.verify()`'s own `reason === 'verified'` now, carries
`passwordVerified`, and words an ANONYMOUS bind as RFC 4511 section 5.1.1's unauthenticated
bind — unverified in both modes, which is the specification rather than a permission.
**`REFUSED_PASSWORD` stays refused in BOTH modes, deliberately**: it can only turn a bind
that would have been verified into a refusal, never the reverse, and `common/credentials.ts`
refuses the same literal first at every door.

## THE END OF A BOUND CONNECTION IS AUDITED (#2603, rcbj 2026-12-10)

A bind wrote `directory.bind` and `authentication`, and the end of the
session it started wrote nothing — not an Unbind, not a client dropping the
socket, not `/logout`'s `dropConnectionsFor()`. Now it is ONE row per
connection, from `recordConnectionEnd()`:

* **`directory.unbind`** for the client's UnbindRequest, written IN the
  unbind handler, because ldapjs puts `cn=anonymous` back on the connection
  as soon as the handler chain returns — the `close` that follows would find
  nobody;
* **`directory.disconnect`** for every other end, written on the socket's
  `close` with `detail.reason`: `sign-out` (noted by `dropConnectionsFor()`
  before its `destroy()`, so a worker's header and another node's
  instruction say it too), `message-too-large` (noted by the size guard's
  `refused`; the row is `refused` and coded `STS-LDAP-0227`) or `not-ldap`
  (the same guard, for bytes that are no LDAP message), `error` (the
  socket's `error` event, because ldapjs destroys an erring socket with no
  error and `close`'s `hadError` is then false), or `client-closed`. The
  first reason noted wins (`noteConnectionEnding()`).

**One row**: the first writer marks the SOCKET (`stsEndRecorded`), so an
Unbind and its close are one row; every fact is the socket's own, so
concurrent connections share nothing. **Only a connection bound as
somebody**: anonymous and never-bound ones are nobody's session, as on
/logout, and a health-checked directory would otherwise be all rows. **The
identity is read at the end** (`socket.ldap.bindDN`, never copied, by the name
its person has then), so A then B ends as B's; the mechanism is the last successful bind's `stampBound()`.
The row is written in `inRealmOf(the bound DN)` — the realm of the bind it
closes. **Not recorded**: a process exit (no `close` runs, and the store is
closed), and the number of operations a connection ran (nothing counts
them, and a per-operation counter was not worth its place on the hot path).
A failure to write is logged `STS-LDAP-0230`. `tests/ldap_connection_end_audit.js`
holds it over the plain listener (Unbind, client close, sign-out, anonymous,
re-bind, two at once, the guard, a worker's mechanism);
`tests/ldap_sasl_external.js` A1 and `sts_ldap_sasl_external` the SASL
EXTERNAL mechanism over LDAPS.

## THE SOCKETS

Both bind `global.host` (the literal `'0.0.0.0'` until 2026-09-12 — wrong in every mode).
**`ldap.plainListener`** (default on) leaves 389 unbound when off: `whenReady` RESOLVES
with `port: null`, `listenError` records that it was switched off rather than failed, and
LDAPS is the only way in. Product mode with it on is WARNED about at startup, because a
verified simple bind on 389 is a real password in the clear. **LDAPS takes `tls.minVersion`,
`tls.ciphers`, `tls.groups` and `tls.signatureAlgorithms`, and refuses renegotiation,**
from `tls_server.js`'s `protocolOptions()`, at construction and again in the
`setSecureContext()` re-key.

**tlsfuzzer runs against 636 (#212).** `tests/protocol/sts_tlsfuzzer.js` runs it with the
main port's plan; `tests/CLAUDE.md` (*THE TLS FUZZER*) has the details. The scripts send
`GET / HTTP/1.0`, and the adapter swaps it for an LDAP BindRequest of the same length,
which this listener answers in every mode. Three things differ from the main port, and each
is in the plan with its reason:
* no ALPN is negotiated (ldapjs sets none, and no identifier is registered for LDAP);
* no client certificate is asked for, so the certificate scripts do not apply;
* the connection stays open after a response, which exposes a malformed closing alert in
  two scripts. It is answered correctly, with `illegal_parameter`.

`tests/ldap_tls_product_mode.js` holds all of it in child processes (the directory is
seeded at require time in the mode the process starts in); mutation-tested against the
demo gate forced on.

**THE PROXY PROTOCOL (2026-09-14, #46).** With `global.proxyProtocol` at `v2`,
`listen()` installs `common/proxy_protocol.ts` on `plainServer.server` and
`secureServer.server` — the `net.Server` and `tls.Server` ldapjs built — before
each binds, so the header comes off before the first LDAP message and, on 636,
before the handshake. Nothing in this file reads the address differently: ldapjs's
`c.ldap.id`, the bind limiter and every audit row read the connection's
`remoteAddress`, which that module has already set to the header's source.
`tests/proxy_protocol.js` 3k holds it through a real ldapjs server and a hand-built
BindRequest. Found while probing it, NOT fixed: `secureServer.once('error')` above
is still attached after a successful bind, so the first ldapjs `error` the LDAPS
server emits later — a client's malformed BindRequest is enough — is logged as
`STS-LDAP-0028` "could not bind" and sets `tlsListening` false on a listener that
is still answering.

**THE MESSAGE SIZE GUARD (#2220, ASVS L3).** ldapjs's parser buffers a
connection's bytes until the length a message's BER header declares has
arrived, so one unauthenticated connection could make the process hold
whatever it declared. `ldap/ldap_message_guard.ts` reads each message's tag
and length from the stream and closes the connection (`STS-LDAP-0227`, one
line a minute) when it is over `ldap.maxMessageBytesBeforeBind` (128 KiB)
before a bind or `ldap.maxMessageBytes` (5 MiB) after, uses the indefinite
length, or is not an LDAP message at all (a first octet other than 0x30). **It is done here, not in the fork, and patches nothing**: the
`connection`/`secureConnection` handler that holds the socket runs after
ldapjs's own (registered when `createServer()` ran), finds the `data` listener
ldapjs added, and moves it behind the guard (`guardMessages()`). The raw
socket under the TLS server has no `parser` and is skipped; the TLS socket
gets the guard after the handshake. A PROXY header is read before ldapjs's
handler runs, so it is not counted. The numbers are argued on the two rows in
`common/config.js`; `tests/ldap_message_guard.js` holds it.

## `ou=kerberosTrusts`, THE KERBEROS TRUST REGISTER (#430, 2026-10-19)

**One entry per partner Kerberos realm**, of this service's class
`stsKrb5Trust`, owned by `kerberos/krb5_trusts.ts` (`kerberos/CLAUDE.md`,
*KERBEROS TRUSTS AS RECORDS*, has the design). This file keeps the container
(seeded in both modes, structural) and three functions over it —
`listKerberosTrustEntries`, `writeKerberosTrustEntry` (REPLACES, and puts the
container back if a restored directory predates it),
`deleteKerberosTrustEntry` — filled into the register's `setDirectory()` slot,
whose rule 3e argument is beside the fill. `seed()` also writes what
`krb5Trusts.seedEntries()` answers: in the DEFAULT realm while it seeds
demonstration data, the trust with PARTNER.COM that four retired settings
built; nothing anywhere else. **The keys, `stsKrb5TrustKeys`, are in
SECRET_ATTRIBUTES and `CREDENTIAL_ATTRIBUTE_DOORS`**: withheld from every read
in product and refused over the socket in both modes, the register being the
door that seals them and keeps the record that describes them in step. The
record (`stsKrb5TrustData`) and the six trustedDomain names written beside it
(`trustPartner`, `flatName`, `securityIdentifier`, `trustDirection`,
`trustAttributes`, `trustType`) are public, and merged into `OWN_NAMES` so they
come back with their spelling.

## `ou=passwordPolicies`, `pwdHistory`, AND THE ONE DOOR THAT WROTE A PASSWORD IN THE CLEAR (2026-09-12)

**A NINTH CONTAINER**, seeded in both modes beside `ou=roles`, holding the
password policy's profiles — `cn=default` only, and only once somebody saves it.
`common/password_policy.ts` owns the schema and fills nothing here but a slot:
`allPasswordPolicies`, `writePasswordPolicy` (REPLACES, and puts the container
back if a restored directory predates it) and `deletePasswordPolicy`. Its
attribute spellings — both the profile's and the two it maintains on a person —
are merged into `learnName()`, which a mutation run showed is what makes the
entry come back as `pwdMinLength` rather than `pwdminlength`; the policy's own
reader looks both ways and would not have noticed.

**`pwdHistory` AND `pwdChangedTime` ON A PERSON**, in draft-behera's
`time#syntaxOID#length#data` form holding the previous scrypt HASH. The values
are built by that module and chosen by `credentials.js`; `writeStoredPassword()`
takes `options.history` as the whole history to leave (an empty array removes the
attribute, since LDAP has no empty one), stamps `pwdChangedTime`, and touches the
directory once for both. `readPasswordHistory` is a new member of the credential
slot, checked where it is used like the TOTP pair.

**AN LDAP ADD OR MODIFY OF `userPassword` STORED THE VALUE AS SENT**, in the
clear and past every rule the other four doors apply. `passwordWriteRefusal()` is
called by both handlers on the WORKING COPY, before anything is committed, so a
refusal leaves a modify atomic (RFC 4511 section 4.6). It runs the value through
`credentials.preparePassword()` and stores the hash, in BOTH modes — storing a
password in the clear is a storage defect, not a permissiveness. What differs by
mode: in product a pre-hashed `$scrypt$` value is REFUSED (a hash cannot be held
to a policy) and a change naming `pwdHistory` or `pwdChangedTime` is refused (a
history anybody can empty is not one); in development a pre-hashed value is kept
as given, which is how a directory moves between two instances. Two values, and
an unchanged hash written back, are handled before any of that. A refusal is
**LDAP_CONSTRAINT_VIOLATION (19)**, what a ppolicy server answers.
`tests/password_policy.js` drives both handlers in process.

**ONE PASSWORD, UNDER ITS OWN NAME, AND NEVER IN CLEAR (2026-12-30).** An entry
keeps an attribute under the lower-cased text a client sent, and RFC 4512
section 2.5 gives a client many texts for one attribute: any case, options, the
OID. So a password is asked about under all of them, by
`passwordAttributeOf()`:

* `passwordNameRefusal()` refuses, in both modes and on any entry, a write that
  GIVES `userPassword` under an option or its OID, and an add that gives more
  than one value (`STS-LDAP-0010`); in product mode `pwdHistory` and
  `pwdChangedTime` under any name, their own included, are `STS-LDAP-0009`. A
  delete is never refused for its name, so an entry can be cleaned up.
* `namesPassword()` is the same question of EVERY RDN of a DN an add or a
  modifyDN gives. It reads the parsed DN (`attributeTypesInDn()`, which
  `operationRequest()` sends beside the text), because the library writes a
  value ending in a backslash as it is and the text of two RDNs then reads as
  one.
* **A modifyDN writes its new RDN to the entry**, so `newNamesRefusal()` and
  `newValuesRefusal()` ask what a modify is asked. The new RDN is one RDN
  (`STS-LDAP-0315`) and a new parent exists (`STS-LDAP-0006`).
  `movedNamesRefusal()` asks an entry that becomes a person only about
  attributes under an option or an OID. Its credentials under their own names
  go with it: no client writes those on any entry, and a person moved out of
  `ou=users` and back has to have theirs.
* **NO LOG LINE AT `info` AND NO AUDIT ROW HOLDS A CREDENTIAL'S VALUE OUT OF A
  DN**: `ldapRefusal()` and `auditLdap()` pass every text through
  `withoutCredentialValues()`, and so does a log line that names a DN a client
  sent. It is given the request, whose names are read once
  (`shownNamesOf()`), from the parsed DN and never from its text; the front
  process sends a worker what it made of them (`shape.shown`). A text with no
  request ends at the first credential it names. The scans are
  `ldap/credential_text.ts`. **EACH IS LINEAR IN A TEXT A CLIENT CHOOSES BEFORE
  IT HAS BOUND**, and written out rather than an expression; a new one owes a
  row in `tests/ldap_credential_text.js`, which bounds the time at four times
  the length. A filter goes through `CredentialText.filter()`, and the text of
  a message the parser could not read is not logged (`ofListenerError()`).
* What `passwordWriteRefusal()` checked is what is stored: it reads every
  spelling and writes the hash, the history and the time under one. It is asked
  of every entry beneath `ou=users`, by an add as by a modify.
* `clearPasswordRefusal()` stands where entries are stored, in `putEntry()`,
  `writePersonAttribute()` and `writeStoredPassword()`, and in the three LDAP
  handlers for a proper answer: in product mode a clear value is on no entry
  (`STS-LDAP-0314`). A value the entry ALREADY holds under that name is let
  through, or nobody could edit that entry, and it goes no further: a clear
  stored value signs nobody in (`STS-AUTHN-0053`). `{SSHA}` and its kind are
  not clear. **`applyEntry()` and `replaceRealm()` do not ask**: they load what
  the store holds, and refusing a row there would lose a person.

Development keeps a clear value on an entry that is not a person.
`tests/ldap_one_password.js`.

**WHICH ATTRIBUTE A NAME MEANS IS ONE FUNCTION, `DirectorySecrets.typeOf()`
(2026-12-30)**: lower-cased, its options dropped, an `oid.` prefix dropped, and
an OID of `models/directory/oid_register.json` (or `userPassword`'s,
`pwdHistory`'s or `pwdChangedTime`'s) turned into the name. `isSecret()` asks
it, so the search, the filter, the compare and the mask withhold a credential
attribute under every name; so do the readers that keep a list of their own
(`withheldValues()` twice, the key tables, a cell's `credentialFree()`,
`SourcedAttributes`, the portal's export). **A new comparison of an attribute
a client or a store named goes through it**, and never through
`toLowerCase()`. `credentialAttributeDoor()` and the pseudonym refusal ask it
too; `credentialNamesOf()` leaves out a change that only takes such a value
away. The console's `q` does not look inside a value its page masks.
`tests/ldap_secret_names.js`.

## THE LAST SECURITY ADMINISTRATOR, AT THE FUNNEL (#3072, rcbj 2026-12-19)

**"Never the last one", with no door excepted.** `securityRosterRefusal()`
is asked by `putEntry()`, `deleteGroupEntry()` and the LDAP modify and
delete of the realm's `admin.securityGroup` group, and
`securityRosterPersonRefusal()` by `deletePerson()` and the LDAP delete of a
person: leaving the group naming no present person, or deleting its last
one, is `STS-ADMIN-1135` (`constraintViolation` over the socket), whoever
writes. A write that takes somebody off and leaves somebody needs the
roster state's claim (`common/security_roster.ts`); without it the directory
answers `reason: 'security-roster-claim'` with the key and writes nothing,
and the door claims it and writes again. The LDAP modify does that itself
(`req.stsAsyncOperation`), `STS-ADMIN-1136` when the claim is held.
`admin-ui/CLAUDE.md` 8a-ii carries the rest; `tests/protected_fields.js`
D25–D28.

**NOR DO THEY CLOSE THEIR OWN ACCOUNT (#3345, rcbj 2026-12-24).**
`securityRosterClosingRefusal()` is asked by the portal's deletion request
before it disables the person: refused when no OTHER holder can sign in — a
disabled holder is not somebody who is left — and otherwise inside the
roster's claim, under the same key a removal takes, so a removal and a
closing cannot take the last two. An administrator disabling somebody else is
not asked. D29–D30, `tests/protocol/sts_last_security_administrator.js`.

## THE SECURITY ADMINISTRATOR'S WRITES OVER THE SOCKET (#645, 2026-11-02)

`securityNeedOf()`, asked by `directoryWriteRefusal()` before the Admin
Write rule: an entry under a Directory → Policies container, the role's
group (`admin.securityGroup`), a policy reference attribute on an add or a
modify, and a holder's entry other than the bound DN's
own need the Security Administrator's role (`rolesGrant(roles,
'security')`), held through the default realm's roster or the operation's
realm's — Admin Write or not; anybody else is refused `STS-LDAP-0203`.
Product mode only, as the rest of this rule. (A `memberOf` naming that group
was on the list until #1622; no client may write one now, and none grants.) The add and the modify pass
their values by type (`ldapValuesByType()`); a modify's value DELETE is left
out, since taking a value away grants nothing. `admin-ui/CLAUDE.md` 8a-ii.

**An agent's `stsAgentApprovalPolicy`, `stsAgentUnassessedRisk` and
`stsAgentCompromised` (#3028) need the role in EVERY mode**, on an add and a modify, a value's delete
included (`agentFieldRefusal()`, `SecurityOperations.AGENT_ATTRIBUTES`).
Admin Write, which the other protected fields ask, does not reach them.

**An entry of `ou=policies` that decides standing approvals (#3028) needs the
role in EVERY mode**, on an add, a modify, a rename or a delete, by what it
holds and what the write gives it (`standingPolicyNeedOf()`,
`xacml/standing_policy.ts`). Every other entry there stays Admin Write's.

## WHO MAY WRITE THIS DIRECTORY OVER THE SOCKET, IN PRODUCT MODE (2026-09-12)

**Nothing did until this date.** Product mode verified a bind, and the connection
that had proved who it was could then add, modify, rename or delete any entry in
any realm — `ou=trustAnchors` (the client-certificate truststore),
`ou=federations` (whose signing certificates decide whose assertions this service
believes), `ou=policies`, `ou=roles` and every person. **One write was an
escalation rather than vandalism**: `admin-ui/admin_rbac.ts` reads a person's OWN
`memberOf` when it decides whether they hold a console role, so
`memberOf: cn=admin-write,…` written on your own entry made you an administrator
of the service.

`directoryWriteRefusal()` is called at the top of the add, delete, modify and
modifyDN handlers — BEFORE the target's existence is checked, so a refusal teaches
nothing about what is there — and `mode.authorizesDirectoryWrites()` decides
whether it asks at all. Three lines:

* **an anonymous connection writes nothing** (`STS-LDAP-0052`);
* **an administrator writes anything** — somebody whose bound DN names an entry in
  the DEFAULT realm's directory whose identity holds **Admin Write**
  (`STS-LDAP-0053` otherwise). **Since 2026-09-14 a realm's own administrator
  writes anything in THAT realm** (`boundDnHoldsRealmRole()`, `'write'`): a
  non-default ambient realm, a bound DN naming an entry in it, and Admin Write
  on that realm's roster — never its open bootstrap window;
* **anybody else may MODIFY THEIR OWN ENTRY, and only the attributes
  `ldap.selfWritableAttributes` names** (`STS-LDAP-0054`). No add, no delete, no
  rename.

Every refusal is `insufficientAccessRights` (50). Four decisions are in it:

* **ADMIN WRITE, NOT A GROUP OF THE DIRECTORY'S OWN.** The console, the management
  API and SCIM's write scope already answer *who may change what this service
  holds*; a second roster for the socket would drift from the first the day
  somebody was granted one and not the other.
* **THE DEFAULT REALM, AND NO SEPARATE CHECK FOR IT.** The lookup runs in the
  default realm's STORE, and a DN under another realm's base is never an entry
  there. An explicit realm test was written first, mutation-tested, could change
  no answer, and was removed rather than left looking like the thing that decides.
* **THE CONSOLE'S EMPTY-ROSTER RULE DOES NOT COUNT.** While no role group has a
  member `rolesOf()` answers `open` and everybody holds the console roles, which
  is what
  makes a fresh console reachable at all. Carried over, it would make every bound
  connection an administrator of the directory on exactly the deployment nobody
  has set up.
* **AN ALLOWLIST, BECAUSE THE DIRECTORY IS SCHEMALESS** and the names that matter
  look ordinary: `memberOf` grants the console roles, `employeeType` is what the
  seeded XACML policy decides on, `mail` and `cn` are asserted in tokens, and every
  `sts*` attribute is a credential. The default is contact details plus
  `userPassword`, which still meets the password policy in
  `passwordWriteRefusal()` — so a weak self-service password is 19 and not 50.
  A modify naming one allowlisted and one other attribute is refused WHOLE, which
  is RFC 4511's atomicity rather than an extra rule.

**DEVELOPMENT AUTHORIZES NOTHING**, on purpose: every bind succeeds there, so the
bound DN proves nothing and a check keyed on it would refuse the suite while
protecting nothing.

**AND A PASSWORD CHANGED OVER THE SOCKET DERIVES KERBEROS KEYS NOW.**
`passwordWriteRefusal()` hands back what it accepted and both handlers call
`credentials.passwordWritten()` once they have COMMITTED — before this, the only
doors that told the Kerberos key register about a new password were
`setPassword()` and a verified sign-in, so a password set with `ldapmodify` left
the person without usable keys until they signed in somewhere else.

**WHAT IT DOES NOT COVER IS READING**, which is the next two sections. That paragraph
read *search and compare are unauthorized in both modes* until the same day.
`tests/directory_write_authorization.js` holds the rule in process.

## A CREDENTIAL IS NOT WRITTEN OVER THE SOCKET, IN EITHER MODE (#237, 2026-09-26)

**An add or modify naming a credential attribute is refused, for every bind,
administrator included, in development too** — `credentialWriteRefusal()`,
called beside `operationalWriteRefusal()` in both handlers, answering
`unwillingToPerform` (53) and recorded `STS-LDAP-0111`, with the door that
owns the attribute NAMED in the message. The list is
`CREDENTIAL_ATTRIBUTE_DOORS` (exact names: a security key, an authenticator
app, recovery codes, app passwords, a HOBA key, a self-issued subject, the
emailed factor and its failure count, Kerberos keys, a CIBA user code, the
EAB keys and SCEP challenges of both kinds of entry, an enrolled certificate
and its server-generated key, a device's secret, key and credential id, and
since #3189 a person's OpenPGP key) and
`CREDENTIAL_ATTRIBUTE_PREFIXES` (`stsAssertion*`, `stsSamlAssertion*`, a
person's signing key pair and everything recorded about it).

**WHY REFUSE AND NOT SIGNAL.** Until this date the modify loop applied any
attribute and only `userPassword` reached `notePasswordWritten()`, so an
`ldapmodify` of `stsTotpCredential` by an Admin Write bind changed a person's
credential with no CAEP `credential-change` — and past every check the door
that owns it makes (an attestation, a hash, a proof of the key, one kid per
account). Signalling each attribute by its type here was the alternative;
refusing is smaller and closes the second hole too, which is rcbj's standing
rule (most secure by default). **In development as well**, because the point
is where a credential is WRITTEN, not who is trusted to bind; a directory moved
between instances carries these through the persistence store, never through
the socket. **`userPassword` is not on the list**: the socket is one of its
doors, it meets the password policy in `passwordWriteRefusal()`, and it is
signalled — and since #237 a DELETE of it is `password` `revoke` and a
pre-hashed value development keeps is `create` or `update`, both of which the
early return in `passwordWriteRefusal()` used to hide.

**THE THREE LINKS AND A SERVICE PRINCIPAL'S KEYS HAVE A DOOR TOO** (2026-12-31):
`stsActivation*`, `stsPasswordReset*` and `stsMailVerify*`, each a hash of a
token that sets a credential or proves an address with what is written beside
it, and `krb5ServiceKeys` with `krb5ServiceKeyInfo`. **The list is compared
with the code by `tests/ldap_credential_doors.js`**: an attribute that reads as
a credential by its name, that `SECRET_ATTRIBUTES` holds, or that a function
behind the slots of the credential readers reads, has a door or a reason in
that file.

**`shownBoundDn(req)` is who is bound, for a text; `boundDnOf(req)` is who it
is, for a decision.** The shown form is made once, at the bind, kept on the
connection and carried to a request worker. The same test holds every log
statement above `debug` that has a request to it.

**`pwdReset` stays writable by an administrator**, which is how a directory
tool forces a change; setting it (not already TRUE) now sends RISC
`account-credential-change-required`, as the console's reset does
(`notePasswordChangeRequired()`). `ssf/CLAUDE.md` has the whole #237 table.

**SINCE #2160 (ASVS 5.0.0 6.4.6, rcbj 2026-11-24) A PASSWORD SOMEBODY ELSE
WRITES IS TEMPORARY.** An LDAP modify of another person's `userPassword`, or
an add of a person carrying one, also sets `pwdReset` in the SAME write
(`adminWrittenPasswordIsTemporary()`), so the modify's RISC notice above goes
out with it. It does not apply in four cases. In development, no door checks
a password. A person writing their OWN entry is making their own change. A
service account's password is a program's. A pre-hashed value is a hash the
writer sent, not a password it knows, and product refuses one anyway. This
is the socket's half of `admin-core/admin_actions.ts`'s
`typedPasswordIsTemporary()`, which `set-password` and `create` ask.
`tests/admin_typed_password_temporary.js` holds both halves.

## A REFUSAL'S TEXT REACHES THE CLIENT (#261, 2026-09-26)

**Every refusal here is written for the client** — `credentialWriteRefusal()`
names the door, a lockout says when to retry — and until this date none of it
arrived: node-ldapjs put an error's message in `res.errorMessage`, which
`@ldapjs/messages`' `LdapResult` reads only as a constructor option, so every
result was ENCODED with an empty diagnosticMessage (RFC 4511 section 4.1.9)
and a client saw 53 and nothing else. **The fix is the fork's second change**:
an `encodeErrorMessage` server option, off by default (upstream's behaviour),
that copies `errorMessage` into `diagnosticMessage` when the response is ended.
Both servers are created with it and each is asked whether it took
(`STS-LDAP-0112`, as `routeAnonymousBinds` is). The fork's client carries what
arrived as the error's own `diagnosticMessage` property; its `message` is
unchanged.

**WHAT THE OPTION DOES NOT SEND** is a message that describes this service
rather than the request: with it on, an uncaught exception in a handler is
answered `internal error`, and `ldapErrorNamed()` answers a worker's
unrebuildable error the same way (the original wording stays on the log and
the `STS-LDAP-0023` audit row). Whoever writes a refusal is writing to the
client now — the operator's version is `ldapRefusal()`'s summary.
`tests/ldap_diagnostic_message.js` holds the control, the option and the two
`createServer()` calls; `tests/protocol/sts_credential_signals.js` asserts over
LDAPS that the 53 names `/portal/mfa` and `/portal/keys`.

## AN ADD UNDER `ou=applications` REGISTERS THE APPLICATION (#504, 2026-10-06)

**Since #496 product serves no application without `appRegisteredBy`**, and
an `ldapadd` of an application entry by an identity allowed to write there is
an administrator registering it — the console's act by another door. So
`stampLdapRegistration()`, called by the add handler just before
`putEntry()`, writes `appRegisteredBy: ldap:<bound DN>` (`ldap` alone for an
unbound add, which only development allows) beside the registry's
`administrator`, `rfc7591` and `startup`. Three limits, each a rule of the
ticket: **only an ADD stamps** — a modify of an entry `seen()` filed changes
its configuration and does not register it; **an author's value is kept** —
an add that carries `appRegisteredBy` (an LDIF from another deployment)
already says who; **only a direct child of `ou=applications`**. A sighting
never reaches the handler (`seen()` writes through `writeApplication()`), so
it still never stamps. `tests/ldap_application_registration.js` holds all
three in both modes, and that an LDAP-added application is served in product
where a seen-only one is refused.

## HOW A CONNECTION BINDS AND WHAT IT MAY READ, IN PRODUCT MODE (2026-09-12)

**node-ldapjs decides nothing about security**, and that is the fact to start
from: it records the DN a successful bind handler named on the connection
(`conn.ldap.bindDN`, `cn=anonymous` until then) and leaves every rule after that
to these handlers. It has no access control, no attribute visibility, no StartTLS
on the server side, no SASL beyond decoding it (#1047) and no limit on guesses. The section above is the
write half; this is the rest, and the block headed *THE DIRECTORY'S READ AND BIND
SECURITY* in `ldap_server.js` argues each rule where it is enforced. Five
`common/mode.js` predicates decide whether each asks at all, and all five are
product mode only, for the write half's reason.

**THE BIND** — five refusals that come BEFORE the password is read, in this
order, because none of them should cost a guesser anything or count against a
caller refused for another reason:

| Refused | Result code | Code |
|---|---|---|
| an anonymous bind | 48 `inappropriateAuthentication` (RFC 4513 §5.1.1) | `STS-LDAP-0070` |
| any bind on the plain listener | 13 `confidentialityRequired` | `STS-LDAP-0071` |
| a DN with an empty password | 53 `unwillingToPerform` (RFC 4513 §5.1.2) | `STS-LDAP-0072` |
| a DN that is not a person's (#106) | 49 `invalidCredentials`, not counted | `STS-LDAP-0100` |
| a DN or address past its failed-bind limit | 53 `unwillingToPerform` | `STS-LDAP-0073` |

**THE FIRST ROW DID NOT HAPPEN UNTIL 2026-09-18, AND NOTHING IN PROCESS COULD
SEE IT.** node-ldapjs's Server answered a bind with an empty name AND empty
credentials itself — `_getHandlerChain()` returned a no-op before any route was
consulted — so the handler never saw one, and a product-mode anonymous bind
answered SUCCESS (reads on that connection were still refused 50, so nothing
leaked). `performOperation()` enters the handler directly, which is why
`tests/directory_read_security.js` passed; `tests/protocol/sts_ldaps.js` found
it over LDAPS against a product-mode deployment. **The fix is in the
`rcbj/node-ldapjs` fork** — the first change this repository has made to it: a
`routeAnonymousBinds` server option, off by default (upstream's behaviour),
which routes that bind to the handlers registered for it. Both servers are
created with it, and each is asked afterwards whether it took, so an older
submodule is logged (`STS-LDAP-0098`) rather than silently accepting anonymous
binds. `tests/ldap_anonymous_bind.js` holds the default as a control, the
option's 48, and the two `createServer()` calls.

**THE RATE LIMIT COUNTS FAILURES ONLY**, which is why `websecurity.blocked()`
exists beside `attempt()`: a connection pool binds on every connection it opens,
fifty at once from one address, and counting successes would lock an application
out of its own directory for being busy. A caller over a limit is refused before
its password is checked, so a right guess during a lockout teaches nothing. **A
success clears its own DN's counter and NEVER its address's** (`keepAddress`) —
otherwise anybody holding one working password could bind as themselves between
guesses and never reach the address limit. The limits are the sign-in screen's
settings, `security.rateLimitPerIdentity` and `security.rateLimitPerAddress`.
**The client's address travels in the dispatched operation** (`remoteAddress`),
because a request worker has no socket to read it off and a stub without it
would put every dispatched bind in one bucket — which is one attacker locking
out everybody.

**ONE BUDGET FOR THE CLUSTER SINCE 2026-09-14 (#46 section 2).** Where a store is
shared the buckets are read with `websecurity.blockedShared()` and failures
counted with `attemptShared()` in `sts_cluster_windows`, so N nodes are one
limit rather than N (`common/CLAUDE.md`, *Several nodes: one rate-limit
budget*). That read is a round trip, so the handler finishes in `finishBind()`
when it is in, and marks the request `stsAsyncOperation`; `performOperation()`
then answers a PROMISE, which `request_worker.ts`'s `handleOperation()` already
resolves. **With no shared store the bind is synchronous exactly as before** —
every in-process caller of `performOperation()` reads its answer in the same
tick. **Since 2026-09-14 the shared count also decides the ANSWER**: a failure
is counted and awaited (`failedShared()`), and one whose increment took a bucket
past the limit is refused as a lockout (`STS-LDAP-0073`) rather than answered
49; a verified password is answered only while the buckets are under the limit
(`succeededShared({ unlessBlocked })` — a read, so a pool binding fifty
connections costs nothing), the rest of the bind in `bindAccepted()`.
`common/CLAUDE.md`, *Several nodes: one rate-limit budget*, argues why these
doors verify before they reserve. `tests/cluster_limits_challenges_retention.js`
section F, `tests/cluster_followups.js` section H.

**THE PLAIN LISTENER STILL BINDS**, and answers the root DSE and nothing else in
product mode. Refusing a bind there cannot protect the password that was just
sent in the clear; what it does is make 389 a port where a correct password
never works, so no client gets configured to send one. `ldap.plainListener` off
is still the right production setting, and the startup warning says so.

**A READ REQUIRES A BIND** (`STS-LDAP-0074`, 50) — asked before whether the
target exists, so the refusal says nothing about the tree. **The root DSE is the
one read allowed first**: a client reads it to find the naming contexts before it
knows where to bind.

**CREDENTIALS NEVER LEAVE ON THE WIRE, THROUGH THREE DOORS.** `SECRET_ATTRIBUTES`
is a list, for the allowlist's reason read the other way. A search never RETURNS
one (`toSearchEntry()`); a search FILTER cannot SEE one (`matchableForReader()`),
which is the door a naive version misses — `(oauthClientSecret=a*)`, then `ab*`,
reads a secret out one character at a time off whether an entry came back; and a
COMPARE against one is refused (`STS-LDAP-0075`), because a compare is a password
check with no bind and no rate limit. **An administrator is not excepted**: every
reader that needs a credential goes through this module's functions, and a socket
that handed an administrator every client secret would make one stolen
administrator password every application's. The compare handler also stopped
logging the compared VALUE, which had been writing passwords to the info log.

**OPERATIONAL ATTRIBUTES ARE READ-ONLY** — `createTimestamp`, `modifyTimestamp`
and `entryDN` on an add or modify, administrator included (`STS-LDAP-0076`, 19,
RFC 4512 §3.3.1's NO-USER-MODIFICATION).

**WHAT A BOUND IDENTITY MAY THEN READ** was open here until 2026-09-23 (a
`NOT_YET` row in `common/mode.js`); it is the next section.

`tests/directory_read_security.js` holds all of it in process, including the
filter oracle asked in both modes so the product-mode zero is a refusal, and was
mutation-tested against thirteen mutants, all caught.

## WHO MAY READ THIS DIRECTORY OVER THE SOCKET, IN PRODUCT MODE (2026-09-23, #106)

Until this date a connection bound as ANYBODY read every non-credential
attribute of every entry in the realm its base named — every person's mail,
telephone number and memberships, every application's redirect URIs, every
federation's signing certificate. `mode.authorizesDirectoryReads()` (product
only, the write half's reason) now asks who is reading, and
`directory_read_policy.ts` is the rule table: a static utility class that reads
no store and no setting, handed a READER and an ENTRY and answering
`visible()`, `attributeRule()` and `readable()`. `ldap_server.js` does the two
things only it can — `readerOf()` classifies the reader ONCE per operation (the
console roster is asked once, not per entry), `readKindOf()` classifies an
entry by placement and class — in the block headed *WHO MAY READ THIS
DIRECTORY OVER THE SOCKET*.

| Reader | Sees |
|---|---|
| development (`unrestricted`) | everything |
| Admin Read, Admin Write or Security Administrator — the default realm's roster (every realm) or the realm's own (that realm); never a role held only through the open window | every entry in scope, every attribute |
| anybody bound | their OWN entry, whole — `memberOf` included |
| a person, of another PERSON | `ldap.directoryReadableAttributes` — **EMPTY by default**, and empty means the other person is not there at all |
| a person, of a GROUP | only one they are a direct member of (`member`, `uniqueMember`, `memberUid` read straight off the entry, never resolved), and then `objectClass`, `cn`, `description`; the member list with `ldap.groupMembersReadable` |
| anybody bound, of a CONTAINER (the base, and an `ou=`/`dc=`/`o=` entry that is neither) | its naming attributes, so a subtree search from the base does not fail at the base |
| anybody, anonymous included, of a CRL distribution point | everything — the base read `isCrlDistributionEntry()` exempts from the bind |
| a person, of anything else — applications, federations, policies, roles, PEPs, trust anchors, password policies, SPIFFE entries and agents | nothing |
| an OUTSIDER — bound, but as nobody in the realm being read (a realm's own administrator in another realm) | the containers |

Five decisions are in it, the first four the owner's on #106:

* **ONLY PEOPLE BIND.** A DN not under the realm's `ou=users` is refused 49
  (`STS-LDAP-0100`) before its password is read and without counting against
  the bind limit, decided by PLACEMENT so the refusal is no oracle of what
  exists. An application reads the directory through SCIM (scoped, token-bound;
  a `scim:read` token is a whole-realm provisioning read, and tying it to a
  client is #110).
* **SELF-ONLY BY DEFAULT**, stricter than the plan's address book
  (`objectClass,cn,displayName,uid,mail`), which is what an operator widens to;
  the setting's description says what widening exposes.
* **A NATIVE TABLE, NOT XACML**: a subtree search visits every entry, and a PDP
  call each is the access gate's walk history (*AND A SIXTH*, above) again.
* **ADMIN READ IS ENOUGH** for the socket, as it is for `/admin/ldap`.
  `boundDnHoldsRole(dn, role)` and `boundDnHoldsRealmRole(dn, role)` replaced
  the two write-only helpers (`boundDnIsDirectoryAdministrator()`,
  `boundDnIsRealmAdministrator()`), and the write half passes `'write'`.
* **INVISIBLE MEANS ABSENT.** A search skips an invisible entry BEFORE its
  filter (so it neither matches nor counts against the size limit; the audit
  row's `withheldEntries` counts them); a base search or a compare naming one
  is noSuchObject with `STS-LDAP-0013`, the code and error a missing DN gets.
  An unreadable attribute is absent from the result (`toSearchEntry(…, rule)`)
  AND from the filter (`matchableForReader(stored, rule)`) — Undefined, as
  OpenLDAP's `disclose` and 389-ds ACIs evaluate it — and a compare of one is
  50 (`STS-LDAP-0099`) whether or not the entry holds it, since 16 against 50
  would say which.

**Credentials are not the table's**: `withheldFromReaders()` is asked after it,
so a row answering "all" can never hand out a hash. **The dispatched path
decides identically** — `performOperation()` builds its request with the bound
DN, and nothing new crosses in `operationRequest()`. **The console, `/admin-api`,
SCIM and every protocol are untouched**: they read through this module's
functions, never a search on the socket.

`tests/directory_read_authorization.js` holds every row through
`performOperation()` in both modes, and over a real ldapjs client on a child's
LDAPS listener in each mode; seven mutants, all caught.
`tests/protocol/sts_ldap_read_authorization.js` asks the same of a running
service over 636, in a product realm and a development realm.

## `stsSamlAssertion*`: A PERSON'S RFC 7522 KEY PAIR (2026-09-13)

Seven more names in `OWN_NAMES` — Issuer, Certificate, CertificateChain,
PrivateKey, Thumbprint, ExpiresAt, KeySource — plus `stsAssertionKeySource` on the
JWT set, and `stssamlassertionprivatekey` in `SECRET_ATTRIBUTES`, so product mode
neither returns it on a search, lets a filter see it, nor answers a compare against
it. Nothing else here changed: the slot's `read()` walks
`personAssertions.ATTRIBUTES`, which grew, and `write()` is one attribute at a time
already. `common/CLAUDE.md` 3ab carries the design.

### SEVERAL KEY PAIRS, AND THE SLOT'S WRITE TAKES A LIST (#1290, 2026-11-03)

A person holds several RFC 7523 and RFC 7522 key pairs now, one value each in
`stsAssertionKeyPair` / `stsSamlAssertionKeyPair` and the private halves in
`stsAssertionPrivateKey` / `stsSamlAssertionPrivateKey` (both withheld from
an LDAP read, as before). `OWN_NAMES` carries the six names and no longer the
fourteen single-valued ones. The slot's `write(username, name, value)` takes
an ARRAY as well as one value and still ASSIGNS rather than appends: the
register hands over the attribute's whole set, so a revoked key pair's private
half is gone when the register says so. The asked-names index carries the two
`…keypair` names (schema version 31, `persistence/CLAUDE.md`).

## `stsMfaRequired` AND THE PASSWORD RESET LINK (2026-09-13)

Three person flags, in `PERSON_FLAGS` and `OWN_NAMES` (a fourth,
`pwdAccountLockedTime`, joined them on 2026-09-17 — see below): `stsMfaRequired` (a
second factor is required of this account), `stsPasswordResetToken` (a scrypt
hash of a reset link's token — in `SECRET_ATTRIBUTES`, so never returned or
matched over the socket) and `stsPasswordResetExpires`. The credentials slot
gained `readMfaRequired`/`writeMfaRequired`, `readPasswordResetLink`/
`writePasswordResetLink`, `personExists` (the create-and-reset doors need to
know an entry is there, and `credentials.hasEntry()` deliberately answers false)
and `clearPassword`, which is `clearStoredPassword()`: it deletes
`userPassword`, writes the history `credentials.removePassword()` computed,
stamps `pwdChangedTime` and calls `touchDirectory()`. **Removing the hash is
also what retires the person's stored Kerberos keys**, because
`krb5_person_keys.js` refuses keys whose password stamp no longer matches.

## `pwdAccountLockedTime`: A DISABLED ACCOUNT (2026-09-17, #36 follow-up)

A fourth person flag, and the first whose value is read by half the service.
`common/CLAUDE.md` (3at) argues the attribute and the doors; what belongs here
is what this directory does with it.

* **The credentials slot gained `readAccountDisabled` / `writeAccountDisabled`**
  — `readPersonFlags()` reports `accountLockedTime` and `writePersonFlag()`
  writes the draft's `000001010000Z` or deletes the attribute. It is in
  `PERSON_FLAGS` and in `OWN_NAMES`, so the console spells it as the draft
  does.
* **A LOCK THAT MOVES IS AN ACCOUNT CHANGE, AND IT IS HANDED ON.**
  `noteAccountChange()` — the observer call every write door already reaches
  (SCIM, an LDAP add or modify, the console's create) — compares the lock
  before and after and hands a transition to
  `common/account_state.ts`'s `directoryChanged()`, LAZILY required, which ends
  everything the person holds. **After the write has been answered**
  (`setImmediate`, in the entry's realm): an LDAP modify that ran a global
  logout inline could close the very connection it was answering on, and the
  logout family's `ldap` row closes connections by identity.
* **`writePersonFlag()` calls the observer itself for this one flag**, with
  `consequences: false`: `account_state.setDisabled()` is the caller there, and
  it ends things and reports them itself — so RISC hears once and the sessions
  end once, whichever of the two paths wrote the lock.
* **A DELETE IS NOT AN ENABLE.** A deleted entry's `after` has no lock, which
  read naively is "the lock was cleared"; the transition is ignored for a
  `deleted:` kind, and `ssf/risc.ts`'s reading of the same attribute answers
  `null` rather than `true` for an entry that is not there.
* **A DELETE ENDS WHAT THE PERSON HELD (#241, 2026-09-26).** A `deleted:`
  kind — `deletePerson()` (SCIM's `DELETE`) and the LDAP delete handler, each
  naming its door — is handed to `account_state.directoryDeleted()`, lazily,
  as a lock is: every session, token and connection the person held at the
  delete is ended after the write has been answered (`STS-LDAP-0120` if the
  hand-off throws). This file said a deleted entry "takes its sessions with it
  by other means" until then, and nothing did. `consequences: false` skips it
  for a caller that has ended everything itself — a realm being removed.
* **A REALM BEING REMOVED PURGES ITS PEOPLE ALOUD (#232).** The realm
  directory's `realms.onRetire()` announce hook hands every person entry to
  the account observers as a `deleted:` kind, with its attributes as they
  were and `consequences: false`, before the store is dropped whole — so a
  RISC receiver hears `account-purged` for each. The anonymous principal is
  nobody's account and is skipped.
* **The KDC reads it through `readPerson()`** — the Kerberos key source's
  hook, which now reports `disabled` — so an AS-REQ is refused before a
  development-mode KDC would create the principal.

## SEVERAL NODES: A CREATE CLAIMS ITS NAME (2026-09-14, #46 section 3)

Every door that creates an entry asks this directory first (`getEntry(dn)`,
`existingUserEntry(name)`) and refuses a hit. On one node the check and the
write cannot be separated; on two they can, and two `POST /scim/v2/Users` for
`dave`, one to each node, both answered 201. The flush then keeps the FIRST add
and replaces the second node's copy with it (`persistence/CLAUDE.md`, *Several
nodes writing one row*) — the right repair, and a client already holding an id
that names nothing.

So the doors that can wait claim what they are about to create BEFORE they
check, through `directory_create_claims.ts` over `cluster/cluster_claims.js`:
the normalised DN, and for a person the lower-cased username, both computed by
`createClaimSpec()` here. The second of two concurrent creates waits for the
first and then meets the directory's own refusal, exactly as if the first had
been visible; only a name still claimed after the wait is `STS-LDAP-0092`,
LDAP 68 / HTTP 409 — and a store that cannot be asked refuses at once (`STS-LDAP-0093`, LDAP 52 / HTTP
503 on `/admin-api`, 500 on SCIM, whose section 3.12 has no 503). The doors: an LDAP add (`claimingTheAdd()`, the OUTERMOST wrapper at
registration, so the process holding the socket claims whichever process runs
the handler), a SCIM create of a User or a Group, and `POST
/admin-api/users/create` and `/admin-api/groups/create`.

* **The claim guards the window, not the name.** It is released when the create
  is refused, and after the write is flushed when it succeeded — and the winner
  of a claim CATCHES UP with the store before its door checks, so whoever held
  the claim before it has committed and the ordinary check refuses a duplicate
  (without that, a request that arrived before the first create committed could
  win the released claim and ask a directory not yet holding the entry), and a person deleted and created again a moment later is not
  refused by the claim of their first life. The two-minute lifetime is only the
  ceiling for a process that dies holding one.
* **A create that finds its name claimed WAITS, then asks again
  (2026-09-15).** A claim is released after its create's flush, which is
  after its response — so the SAME client's next create of that name,
  sequential and not concurrent, found it still claimed and was refused 409
  `STS-LDAP-0092` instead of the directory's own "already exists";
  `sts_admin_api_operations` hit it in a dispatch run 70ms after its own
  create. `claim()` now gives back what it holds, waits `CLAIM_RETRY_MS` and
  claims again until `CLAIM_WAIT_MS` (5s); the winner catches up and its door
  meets the entry. **Two creates that really overlap therefore get one success
  and the directory's refusal (LDAP 68, HTTP 400 on `/admin-api`, 409
  `uniqueness` on SCIM) rather than 0092**, which is left for a holder still
  there when the wait runs out. A store that cannot be asked is not waited on.
  **Answering the first create only after its release was tried first and
  measured** — `/admin-api` creates went from 11ms to 37ms in the dispatch
  bulk load and SCIM from 28ms to 46ms, because the flush is a real commit —
  so the cost was moved onto the collision instead.
  `tests/cluster_followups.js` E2, E2b, E2c, E5 and E5b.
* **Inert unless several processes write one store** (active-active, or
  dispatched request workers on a shared store): no round trip on a single node,
  so a bulk load is as fast as it was, and the console's and admin API's create
  answer synchronously as before.
* **Two arbiters, one rule (#628, 2026-10-14).** It was 2 INSERTs, a
  catch-up, and 2 DELETEs after the commit, each its own transaction — the
  most frequent statements on 8081's postgres under a bulk load. Now
  (`directory_create_claims.ts`, `arbitratedHere()`):
  * **One node — cluster `off` or `active-passive` — is decided by its FRONT
    PROCESS in memory** (`directory_create_arbiter.ts`): a worker asks over
    the worker channel (`{ createClaim }`, routed by `request_pool.js`), the
    front asks itself. **No claim statement at all.** The line is the cluster
    mode because only `active-active` lets another NODE write: a standby
    restores and binds nothing until it holds the lease and a node that lost
    it cannot commit, and `off` is one container by `cluster.js`'s own
    statement. An unknown mode is the store's.
  * **`active-active` is decided by the store in ONE statement**
    (`cluster_claims.claimMany()`, `persistence_postgres.js`): the DN and the
    username together, all or none — a partial take (overlapping, different
    sets) is aborted INSIDE the statement by casting a sentence built from the
    CTE's count to an integer, which PostgreSQL logs as an ERROR naming
    `sts_cluster_claims: a partial claim`; it is only ever a collision. **The
    release is a statement of the flush transaction that writes the entry**
    (`persistence.releaseClaimsAtCommit()`), so a waiting create sees the
    entry the instant the claim goes; where the write has committed already
    (a door that answers after its commit, an LDAP add claimed in the front
    and run in a worker) it is one DELETE of its own. **The claim statement
    and a DELETE of its own commit with `synchronous_commit` off** (a
    `set_config(…, true)` CTE in the statement; `NO_FLUSH_WAIT` in the
    driver): they were about 60% of 8081's WAL-flush waits, and a replay went
    from 120 to 318 adds a second. Safe because the claim is visible at
    commit whether flushed or not, the entry's own synchronous commit flushes
    the claim's WAL before it, and a DELETE lost in a crash only leaves the
    claim until its lifetime. The release inside the flush stays synchronous
    — it is the entry's commit.
  * **Both keep the claim's semantics**: all or none; wait and ask again
    until `CLAIM_WAIT_MS`; given back at once on a refusal, after the commit
    on a success; a flush that FAILS keeps the claim until it expires (two
    minutes) — the accepted cost of releasing in the commit, logged
    `STS-CLUSTER-0164`, a create of that name meanwhile being
    `STS-LDAP-0092`. **A worker that dies gives back everything it held at
    once** (`reap()` → `workerExited()`).
  * **The winner's catch-up.** The store path still pulls on every win (a
    deleted row cannot say who held it). The front remembers, per key, who
    last gave it back after a COMMITTED create, and says `catchUp` only to a
    winner that has not FINISHED a pull since — a holder is current only once
    it reports its pull done (`op: 'caughtUp'`); counting it current when it
    was told to pull let a second create in the same worker look before the
    pull landed (23 duplicates of 24 in the first test run). A name nobody has
    created costs no pull. It is the pull a read barrier would make in that
    worker, made here because the barrier runs only with
    `workers.readYourWrite` on.
  * **Bounded**: 16,384 live claims (`STS-LDAP-0144`, fail closed — only a
    leak reaches it) and 8,192 remembered keys, the oldest forgotten first;
    forgetting one makes every holder that has not pulled since pull once.
    A worker's question unanswered for 10s is `STS-LDAP-0145`.
  * `tests/directory_create_cluster_claims.js` holds all of it: the
    statements counted (B1 two against B2's control of four, B5 none), the
    same names raced by two node processes on one store (C) and by two
    workers on one node (D), a refused create, a failed flush, a dead worker.
  * **A worker's release of a SUCCESSFUL create never reached the arbiter
    until #665 (2026-10-17).** It is `{ createClaim, op: 'release',
    committed: true }`, and `request_pool.js`'s message handler in `fork()`
    tested `message.committed` — the read-your-write commit announcement —
    BEFORE `message.createClaim`, so it went to `receiveCommitted()` and the
    claim stayed held for its whole two minutes. Every create a worker made
    (`/admin-api/users/create`, SCIM, the console's forms; an LDAP add is
    claimed and released in the front, so it was spared) left its name
    claimed, and the next create of it waited `CLAIM_WAIT_MS` and was
    refused 409 `STS-LDAP-0092` where the directory should have said
    "exists" — `sts_admin_api_operations`, `sts_console_after_root` and
    `sts_portal_sessions` in the single-node mode, and no other mode (memory
    claims nothing, active-active asks the store). A refused create's release
    (`committed: false`) got through, which is why D5 passed. **The rule:
    the `{ createClaim }` test is the FIRST in that handler** — a message
    that names its kind goes to its owner whatever other field it carries —
    and the wire format stayed. D could not see it: its front wired its
    worker threads to the arbiter with a handler of its own and only READ
    `request_pool.js`'s (D7). `tests/directory_create_worker_release.js`
    drives the REAL handler: a front child forks a worker on that file
    through the real `fork()`, the worker claims through the real
    `DirectoryCreateClaims` and settles as a door does, and the front then
    holds nothing and the name is free at once — STS-LDAP-0092 after the
    wait before the fix.
* **Claimed since 2026-09-14 too**: a SCIM Bulk create (in the ingress, which
  scimmy awaits — `scim/CLAUDE.md`) and the console's own forms, `POST
  /admin/users` and `/admin/users/new` and `POST /admin/groups` with
  `action=create`, through `runClaimed()` — synchronous where nothing can race,
  as the `/admin-api` doors are. "One person at a keyboard" was the reason they
  were left, and it is two administrators on two nodes as easily.
* **Still not claimed: an entry created by a SIGN-IN**, and the reason this file
  gave is half wrong since a person's `sub` became `urn:uuid:<entryUUID>`: the
  merge keeps the FIRST entry, so the node whose copy lost has issued a session
  and tokens naming a subject that names nobody. It stays unclaimed because
  `autoCreateUser()` is `recordAuthentication()`'s SYNCHRONOUS observer inside
  every protocol's credential check, and because it is development mode only
  (`mode.autoCreates()`), reachable with several processes in a development
  dispatch run or cluster. **From 2026-09-14 (rcbj's choice) until 2026-11-16**
  `putEntry()` gave a sign-in's entry a name-derived (v5) `entryUUID` where
  another process could race, so both nodes created the same entry — at the
  cost of a name deleted and signed in again getting the deleted person's
  subject, and every store keyed by it. **Since 2026-11-16 (#1612's rule, a
  namesake inherits nothing) it is random on every node**: the losing node's
  value survives as an alias through `mergeCreateRace()` (above), which is all
  the race needs. An entry created under the old rule carries its value
  through every overwrite, so no existing subject changed.
  `tests/cluster_autocreate_subject.js` holds it.

## SASL EXTERNAL: A PERSON BOUND BY THE CERTIFICATE THIS SERVICE ISSUED (#1047, 2026-10-27)

**RFC 4513 section 5.2.1.2 over LDAPS, and the decisions are rcbj's on #1047
and #520.** A SASL EXTERNAL bind binds the connection as the person entry a
verified TLS client certificate names. Four things are worth knowing before
changing it; the block headed *THE CERTIFICATE BIND* above `server.bind` in
`ldap_server.js` argues each where it is enforced.

* **There is no setting of its own.** A connection carries a verified
  certificate only when 636 asks for one — #423's pair, optional
  (`ldap.ldapsDisableOptionalClientCertificate` off) or required
  (`ldap.ldapsRequireClientCertificate` on) — and the bind is available
  exactly then. A switch `ldap.clientCertificates` was proposed and dropped:
  it could only ever have refused something the pair had already made
  possible. At the defaults nothing asks, every EXTERNAL bind is refused as
  having no certificate (`STS-LDAP-0179`), and #418's posture
  (`tests/ldaps_no_certificate_request.js`) is untouched.
  `/admin/ldap/service` and `/admin-api/ldap/service` publish the mode
  (`tls.clientCertificateMode`), whether the bind is available
  (`tls.saslExternal`) and a sentence per mode — rule 7.
* **ONLY A CERTIFICATE THIS SERVICE ISSUED, TO A PERSON WHO HAS AN ENTRY.**
  `common/tls_client_certificates.js`'s `checkSocket()` (its `identityOf()`
  under the bind's realm) decides; the name is the `urn:sts:person:`
  subjectAltName (a service account's `urn:sts:sa:` since #1827, the same
  person entry; one naming an entry that is not a service account is not an
  identity, `0183`, logged STS-TLS-0063 — `common/CLAUDE.md` 3df); `stillHeld()` and revocation are asked; a disabled account
  is refused; nothing is read off a CN or subject and no entry is created.
  An APPLICATION's certificate is refused (`0185`) by #106's rule that only a
  person binds. **A certificate that is an agent's credential binds nobody**,
  a person's or a stored one included (`STS-AGENT-0693`, #3028): the register
  of agents is asked by its fingerprint, and one that cannot answer refuses.
  **A certificate from an outside authority trusted through
  `/admin/tls/trust` (`issuedHere: false`) was refused (`0182`, retired)
  until #1061**, which is how such an entry is now "configured ahead of
  time": the gate is asked `{ stored: true }`, and the certificate binds as
  the one PERSON entry of the bind's realm storing it in `userCertificate`
  (`common/CLAUDE.md` 3ag) — `getEntry(identity.dn)`, not a name lookup.
  Stored on no entry it is `0192`, on more than one `0193`; stored on an
  application it is `0185` like an application's issued certificate. The
  root DSE's `tls.saslExternal.outsideCertificateAuthorities` is `true`
  since. The authzId (section
  5.2.1.8) is honoured only as `dn:` or `u:` naming the same entry (`0189`,
  50); a non-empty bind name is held to the same (`0190`). Each other refusal
  has its own code, `0178`–`0188`. It is the same in both modes and has no
  rate limit: the handshake verified the chain, and nothing is guessed.
* **THE REALM** of an EXTERNAL bind with no name is the authzId's `dn:`
  where one is sent, else the realm whose Issuing CA signed the certificate
  — `externalBindRealmDn()`, which the realm wrapper asks when the DN is
  empty. A certificate held against another realm's DN is `0184`. **An
  outside certificate names no realm**, so its empty bind is in the DEFAULT
  realm; a person of another realm sends `dn:<their DN>`, and the store is
  looked up in that realm.
* **THE SOCKET IS THE FRONT PROCESS'S, THE DECISION IS WHEREVER THE BIND
  RUNS.** `withConnectionCertificate()`, the bind's outermost wrapper, reads
  the certificate (`revocation_status.fromSocket()`) and awaits its
  revocation verdict in the process holding the socket; both travel in the
  dispatched bind's shape (`sasl.external`, base64), and `externalBind()`
  decides from them in a worker exactly as in process. The bound DN comes
  back as the outcome's `bindDN`, which `applyOperationResult()` sets on the
  real response as `res.bindDN` for node-ldapjs to bind
  (`bindDnFromHandler`) — without that option the connection would be bound
  as the request's empty name, i.e. anonymous.

**The fork's half**: node-ldapjs could not decode a SASL bind at all —
`@ldapjs/messages`' BindRequest throws on the sasl choice and the connection
was destroyed. `saslMechanisms` makes the fork's parser decode it
(`lib/messages/sasl_bind.js`, without touching `@ldapjs/messages`), routes a
listed mechanism to the bind handlers with `req.authentication`,
`req.mechanism` and `req.saslCredentials`, never lets it match the
anonymous-bind shortcut, and answers any other mechanism 7 itself, emitting
`saslMechanismNotSupported` (recorded here as `0178`). Both servers are asked
whether the options took (`STS-LDAP-0191`). `tests/ldap_sasl_external.js`
holds the service over real handshakes in the three modes; the fork's
`test/sasl_bind.test.js` holds the options.

## A SECOND-FACTOR PERSON'S BIND, AND `stsAppPassword` (2026-09-22, #101)

The simple bind passes `door: 'ldap'` to `credentials.verify()`, so in product
a person who holds or must hold a second factor is refused their own password
with the same 49 a wrong one gets, counted against the bind limit as one, and
binds with an app password scoped to `ldap`; both audit rows then say an app
password was used. `authn/CLAUDE.md` owns the rule. This module adds three
hooks to `credentials.setDirectory()` — `readAppPasswords`, `writeAppPasswords`
(one single-valued JSON value, assigned whole, `null` deletes) and `isPerson`
(`isPersonEntry()` by placement, never a name) — and `stsAppPassword` is on
`OWN_NAMES`, `SECRET_ATTRIBUTES` (withheld from every read, a verifier like
`userPassword`) and `persistence/directory_merge.js`'s `SINGLE`.

## `guardDirectoryWrite()`: A COMPARE THE STORE DECIDES (#2503, 2026-12-08)

`ldap_server.js` exports `guardDirectoryWrite(dn, compared, written)` and
hands it to the slots that need it: `person_editor`'s `guard`, and
`guardWrite` for `credentials.ts` and `krb5_person_keys.ts`. **Call it in the
same synchronous turn as the write it guards, after the write**: it locates
the entry, names its normalised DN to `persistence.guardDirectoryWrite()`,
and answers a promise of `{ held, conflicts }` once the flush carrying the
write has been decided against the stored row. `held: false` means another
request worker or node changed a compared attribute first; the stored
values are already back in this process's memory, and the door refuses or
drops its write. An entry that cannot be located answers `held: false`.
`persistence/CLAUDE.md`, *A guarded directory write*, has the mechanism and
its limits. **`replaceValues()`'s `seen` token (#2484) uses it**:
`write()`, then `guard(person.dn, [attribute])` in the same turn, then
`STS-LDAP-0303` with `conflict: true` on `held: false`, with the audit row
after the answer. So a write with `seen` answers a PROMISE, which
`portal/account_overview.ts`'s `setDirectoryAttribute()` awaits; a write
without it is answered at once, last-writer-wins, as in 1.1.

## `person_editor.ts`: WHAT AN ADMINISTRATOR MAY CHANGE ON A PERSON (#228, 2026-09-26)

The user page's attribute editor (Set, Add to, Remove from), and `POST
/admin-api/users/set-attribute`, `/add-attribute` and `/remove-attribute`,
all go through `ldap/person_editor.ts`. The page is argued in `admin-ui/CLAUDE.md`.
Three things here are this directory's.

* **THE LIST IS THE SCHEMA, MINUS WHAT IS MANAGED.** This was rcbj's choice,
  2026-09-26. The universe is `common/inetorgperson.ts`'s rows plus the
  credential catalogue's that are on neither (`schacDateOfBirth`, `c`,
  `employeeStatus`), computed per call. So a row added to either list is
  editable with nothing else to change. It is an ALLOWLIST for the reason
  the socket's write authorization is one. `memberOf` grants console roles,
  and every `sts*` attribute is a credential. A name on neither list is
  refused by name (`STS-LDAP-0103`).
* **FOUR KINDS ARE WITHHELD, EACH WITH THE DOOR TO USE.**
  * `userPassword` (secret): `set-password` hashes it.
  * The binary rows.
  * `uid`: the username, and what `usernameKeysOf()` reads.
  * `mail`: `set-mail` verifies it (`verifyWrittenMail()`) and tells the
    former address.
  * Whichever attribute the entry's RDN is built from (`STS-LDAP-0104`). That
    is `cn` for an entry a client certificate filed as `cn=<name>`, asked per
    entry, because an edit would leave the DN and the entry disagreeing.

  One value or several is each RFC's `SINGLE-VALUE`. `cn` and `sn` are never
  emptied (RFC 4519 3.12's MUST). A country, a date, a language range, an
  http(s) `labeledURI` and a DN are checked for their shape. A DN's shape
  only: a manager elsewhere is ordinary, and the directory's referential
  integrity covers group membership, not a person's DN-valued attributes
  (#1671).
* **THE WRITE IS `writePersonAttribute()`, IN PLACE, AND NOT `writePerson()`.**
  `writePerson()` REPLACES the entry through `putEntry()`, which runs every
  value through `valuesOf()` and so turns it into a string. An edit of a
  telephone number has no business re-encoding a binary value that shares the
  entry. So the slot's writer changes the one attribute, as `writePersonFlag()`
  does. It keeps `modifiedAt` and `modifyTimestamp` in step, calls
  `touchDirectory(dn)` (persist, replicate), and hands the before and after to
  `noteAccountChange('updated', …)`. That is the observer a SCIM PATCH and an
  `ldapmodify` reach, so Shared Signals reads an edit made here as it reads
  either of those.

  None of the offered attributes feeds the username index (`uid` and the RDN
  are withheld) or the address verification (`mail` is withheld). That is why
  the in-place write is safe without `putEntry()`'s index bookkeeping. A
  `description` whose value carries an operator code is still refused and
  not written (`STS-LDAP-0211`, #1416): this writer does not go through
  `putEntry()`, which refuses the same value, and the editor's success
  answer quotes the values it stored.

  A policy reference (`stsServiceAccountPolicy`, `stsAttributePolicy` and
  the others `PolicySelection` declares on a person) is editable and is not
  in `FIELD_EXAMPLES`. Its example is the first choice, `default`.
  `tests/person_fields.js` fails an editable row that has none.

**THE SLOT** is `personEditor.setDirectory({ locate, write })`, filled beside
the group-claims slot and validated whole. `locate(key)` answers a person
entry only (`isPersonEntry()`), with a snapshot of its attributes and its RDN's
types. The library cannot require this file: `admin-core/` loads it at 18, and
this JavaScript module registers `/admin/ldap/*` when required.

`tests/person_attribute_editor.js` covers it in process: the list, every mode,
every code from `STS-LDAP-0102` to `0109`, the formats, untouched neighbours,
the observer, the view and the page. `tests/protocol/sts_person_attributes.js`
covers the API over HTTP in a realm of its own.

**THE AUTHZEN SLOT, `authzenAdmin.setDirectory()`, is the same shape** —
`locate`, `members`, `write` (the two `sts*` attributes only) — and since
#1210 a fourth, `addMember`, which is `addGroupMember()` itself: enabling
fine-grained authorization on an application puts each REMOTE_PEPS holder
into the AuthZEN group through the console's own idempotent, audited door
(`authzen/CLAUDE.md`).

**`ou=policies` HAS TWO CEILINGS SINCE #1210.** `writePolicy()` counts an
entry carrying `xacmlApplication` (`isApplicationPolicy()`, either case of
the name) against `xacml.maxApplicationPolicies` and every other against
`xacml.maxPolicies`, each only at a create; `policyCount(application)`
counts one kind, and the store's seed asks for both being zero
(`xacml/CLAUDE.md`).

## CELLS: A BIND AS A PERSON HOMED IN ANOTHER CELL (#98, 2026-09-28)

**The password is verified in the person's home cell and only the verdict comes
back** (`verifyInHomeCell()`, and the `ldap-bind` inter-cell operation
`answerCellBind()` answers). That is D2 — a traveller's credential is relayed
to the home cell over the mutual-TLS channel — which D9 replaced for browsers
only, because a browser flow's state lives where it started; an LDAP bind has
no flow, and the connection (the session, RFC 4511 section 4.2) is here. The
two alternatives and why they lost are in the code's header: a referral is a
result almost no client chases on a bind and would publish a cell's address,
and a local copy of the credential is the person's data outside their
jurisdiction. The password crosses inside the channel, is compared by
`credentials.verify()` with `door: 'ldap'` at home (second factors, app
passwords, a disabled account — the same rules), and is stored and logged
nowhere.

Only a DN this cell holds no entry for, in multi-cell mode, is sent; a DN the
routing index does not know is verified here as always. **What stays here**:
the refusals before a password is read, this cell's rate-limit buckets (a
guesser spreading across cells gets each cell's budget — said, not hidden), the
audit rows and the connection. A bound traveller reads what any bound identity
without a local entry may — their group memberships are resident at home, so
they hold no role here — and **a search answers this cell's residents** (D11).
A home cell that cannot be asked is LDAP_UNAVAILABLE (52), `STS-CELL-0147`,
fail-closed and not counted as a failed bind. LDAP writes act on this cell's
residents only; the console's and `/admin-api`'s `?cell=` selector is the
cross-cell door.

## A GROUP'S OWNERS (#603, 2026-10-12)

**A group's owners are its `owner` values** (RFC 4519 section 2.23), each a
DN naming a person or a group of the realm, resolved by
`resolveServiceAccountOwner()`, the rule a service account's owners follow
(#600). `addGroupOwner()` and `removeGroupOwner()` add and take off one at a
time, write through `writeGroupEntry()` keeping every other attribute (the
members included), and record `group.add-owner` / `group.remove-owner`. They
reach the console through the twelfth slot, `setGroupWriter()`, which carries
four functions now and is still validated whole. Three things differ from a
membership, each on purpose:

* **An owner must name somebody** (`STS-LDAP-0135`): a dangling member is a
  state `/admin/groups` exists to report, and an owner that names nobody
  answers for nothing. One deleted since is kept and reported (`kind: ''`),
  never dropped, because a delete elsewhere must not edit this entry.
* **A group does not own itself** (`STS-LDAP-0136`), and names at most
  `MAX_GROUP_OWNERS` (25, `STS-LDAP-0137`).
* **The last owner may go**: a group needs none. A remove of a value the
  group does not list is `STS-LDAP-0138`; no owner given is `STS-LDAP-0134`.

`owner` is not in `directory_merge.js`'s MULTI list, because a device's
`owner` is single-valued; a group's list of more than one is merged by value
anyway, by the count rule. An owner grants nothing. `groupsFor()` answers
`ownerCount` on each list row and `owners` with `maxOwners` on the group.


## WHAT EVERY PERSON MUST HOLD: THE ATTRIBUTE POLICY AT THIS DIRECTORY'S DOORS (#396, 2026-10-19)

`common/attribute_policy.ts` (rule 3co, `common/CLAUDE.md`) says what a person
in the realm must hold — `uid`, `cn` and `sn` always, `givenName` and `mail`
by default — and this module asks it at every door that creates or edits a
person, in product mode only (`mode.createsIncompletePeople()`). What is
this directory's:

* **`createUser()` asks before `putEntry()`**, of the entry as it would be
  written, and refuses with STS-LDAP-0162 and the `missing` names; a `cn`
  nobody typed is made of `givenName sn` first. `requiredExempt` names the
  two creates that are not a person being described: the bootstrap
  administrator (both `createPerson` hooks), which a fresh product deployment
  must make with nothing typed, and SCIM, which checks the resource it writes
  over the entry a line later. A service account created with
  `serviceAccount: true` is exempt through the users action. A HOBA
  registration creates through here with nothing typed, so a product realm
  with the default policy refuses it (`scim/CLAUDE.md`).
* **`autoCreateUser()` asks of a federated newcomer**: the plan's attributes
  and the partner's (the ones `SourcedAttributes` lets through), a `cn` made
  of the names. One missing a required attribute is logged under
  STS-FED-0158 and nobody is created, so `authn.startSession()` refuses the
  sign-in as it refuses an unprovisioned person. No other automatic create
  happens in product mode. **It is the backstop since #701**: the federation
  door asks the same question first and sends the newcomer to a form for the
  missing values (`federation/CLAUDE.md`), so this refusal is reached only for
  a name nobody can be asked for, or a form whose values still fall short.
* **The LDAP add (65, STS-LDAP-0162)** asks after the password policy, with
  the RDN's value counted as the entry's own (RFC 4512 2.3.1); nothing is
  derived — an LDAP client writes what it sends. **The LDAP modify (65,
  STS-LDAP-0164)** refuses only a value TAKEN AWAY, compared on the working
  copy before anything is committed. A service account is exempt from both
  (`serviceAccounts.isServiceAccount()`), as at every door.
  objectClassViolation is the result a directory that checks its schema gives
  an entry missing a MUST attribute.
* **`person_editor.ts` takes the realm's custom attributes into its
  universe**, a third list beside the schema and the catalogue, drawn under a
  group of its own (Custom) with their syntax as the format — three formats
  added for them: integer, boolean (stored upper-case) and email (the shape
  of an addr-spec). `editorFor()` marks each row `required`, and `update()`
  refuses taking a required value away (STS-LDAP-0164) after the schema's
  MUST check (0109).
* **The two registers' stores** are `ou=attributePolicies` and
  `ou=attributeDefinitions`, seeded beside the other policy containers and
  re-created by the first write where a realm predates them;
  `policyEntriesIn()`, `writePolicyEntryIn()` and `deletePolicyEntryIn()` are
  `ou=localePolicies`' three functions written once for both. The slot is
  validated WHOLE (nine hooks): the six stores, `knownName()` (the name
  table's spelling, which a custom attribute may not take), `holders()` and
  `missing()`.
* **`peopleMissing()` IS A WALK**, said at the function: no index records
  what an entry LACKS. It answers null in a windowed process, where the
  directory is in the store, and the page gives the RFC 4515 filter instead.
  Since #1241 it may be handed a function instead of a list: each person's
  username and own `stsAttributePolicy` in, the names their profile requires
  out, in the same one walk.
* **NAMED PROFILES (#1241)**: the slot carries four optional hooks beside
  the nine — `personGroupReferences`, `groupsNamingPolicy`,
  `peopleNamingPolicyAsync` and `groupReferences` (the references of groups
  named by cn or DN, off the group index, for a group a write adds). Optional
  so the bulk import's read-only slot installs without them. Every door
  above asks the profile of the person it writes; the person editor hands the
  policy the whole entry as the edit leaves it, and `checkCreateValues()`
  holds a policy reference set at a create to its closed set (STS-LDAP-0106),
  as `update()` does an edit.

## `stsCertificateBinding`: A CERTIFICATE SIGN-IN BINDING (#2012, 2026-11-23)

The rule is `common/CLAUDE.md` 3dh. A person attribute (OID 950, `own`
names), multi-valued, one canonical binding per value —
`certificate-sha256:`, `issuer-serial:`, `issuer-ski:`, `spki-sha256:`,
`issuer-subject:` or `subject:`, issuer-scoped values naming the issuing CA by
its SubjectPublicKeyInfo's SHA-256. This file owns:

* **THE WRITE GUARD, AT `stsPivCardUuid`'S THREE DOORS** (`putEntry()`,
  `writePersonAttribute()`, the LDAP modify): `certificateBindingRefusal()`
  canonicalises each value through `certificate_binding.bindingValueOf()` and
  refuses one outside the grammar (STS-TLS-0069) or one another entry of the
  realm holds (STS-TLS-0070) — the resolution refuses two holders anyway, but
  the write that makes them is the mistake. On the person page beside the card
  UUIDs (`person_editor.ts`), never the portal's: a person writing one would
  choose whose certificate signs them in.
* **FOUND BY THE `certificatebinding` INDEX** (`certificateBindingHolders()`,
  on certificate enrollment's slot, people only, at most three):
  `directory_codec.js` derives one key per stored value, lower-cased, and one
  `upn:<lower-cased>` per `userPrincipalName`, so the `upn` method is the
  same probe; the `email` method is `peopleByMail()`. A windowed process asks
  the store's index alone (a person is always windowed); a process with no
  window holds the directory as a Map and walks it, reading memory and never
  the store — `peopleByMail()`'s arrangement, and a BARRIER of
  `tests/no_full_directory_walk_in_jobs.js` for that reason. The uniqueness
  check that calls it returns before any lookup when the entry written
  carries no binding, so the CRL and federation jobs' writes never reach it
  (run 45236493306's walk guards found that they did). It is NOT
  `eachHolderOfAny()`: without a window that is the same walk, and every
  name it is given must be in the store's asked index
  (`tests/directory_asked_names.js`, run 45269202825), which the windowed
  question here does not use. No schema moves. Recording a binding is a write, so it is keyed; a
  `userPrincipalName` stored before #2012 is keyed by
  `persistence/granting_index_backfill.js`'s second walk, which re-keys every
  entry naming one of `directory_codec.BACKFILL_ATTRIBUTES` once
  (`persistence/CLAUDE.md`).

## `userCertificate`: WHAT AN OUTSIDE CERTIFICATE IS STORED IN, AND HOW IT IS FOUND (#1061, 2026-10-27)

The rule is `common/CLAUDE.md` 3ag. This file owns where the certificate is
and how a presented one finds it:

* **STORED AS RFC 4522 SAYS**, `userCertificate;binary`, base64 DER — what
  `@ldapjs/attribute` hands a handler for a `;binary` type and what an
  `ldapsearch` reads back as a certificate. The bare type is read too (base64
  or PEM), so a hand-written entry is not silently unlike one written here.
  `changeStoredCertificate()` is the one writer the console and `/admin-api`
  use (never creates an entry, touches the DN it wrote, and refuses the
  next certificate once the entry holds `ldap.maxCertificatesPerEntry`,
  STS-LDAP-0228, without dropping one already stored);
  `storedCertificatesOf()` reads; an LDAP modify writes the same attribute
  under product mode's write authorization. **It is deliberately NOT in
  `CREDENTIAL_ATTRIBUTE_DOORS`** — rcbj named LDAP as a door for it, and
  #237's reason for refusing a credential over the socket (its door signals
  and checks what LDAP cannot) does not apply to a public certificate.
* **FOUND BY AN INDEX, NEVER A WALK OF THE PEOPLE** (`certificateHolders()`,
  offered on certificate enrollment's slot). In a windowed process the store
  answers: `persistence/directory_codec.js` writes a DERIVED value key,
  `usercertificatesha256` = the SHA-256 of each stored DER, into
  `value_keys`, and `byAttribute` asks it — one GIN probe, no schema version
  (the column is the service's), and an entry written before #1061 has no key
  until it is next written, which storing the certificate is. The resident
  half (applications; everything, outside a window) is the user-handle
  index's arrangement: built from the holders, CHECKED (a hit is read back
  and its digest recomputed), on its own clock `certificatesVersion`, moved by
  `noteCertificatesTouched()` from `touchDirectory()` only for a write naming
  no DN, one to an entry the index holds, or one to an entry now storing a
  certificate — so a sign-in's own writes do not rebuild it. **Unlike the
  user-handle index it is rebuilt whenever that clock moved, not only on a
  miss**: it answers HOW MANY entries store a certificate, and a second
  holder leaves the first hit good and the count wrong (the first run of
  `tests/stored_certificates.js` caught exactly that). A write that names no
  DN — `writeStoredPassword()` is one — still moves it, so outside a window
  the next lookup walks the realm once; the window's resident half is the
  non-people only. `certificateIndexState()` exposes it for the tests.
* **WHAT A HOLDER IS**: under `ou=users`, a person (by `uid`, else the RDN
  value); under `ou=applications` with an `appIdentifier`, that
  application; anything else, an entry that is no identity, which the gate
  refuses as `NOT_STORED` (but counts towards "stored twice"). At most three
  are answered: the caller asks only whether there is exactly one.
* **NO ENTRY IS SEEDED FROM AN OUTSIDE CERTIFICATE ANY MORE**:
  `tls_server.js` no longer records one at the handshake, so
  `certificatePlan()`'s `cn=<CN>,ou=users` placement is reached only by a
  certificate this service issued (whose person exists) and by the XACML
  registry's naming of one (`certificateIdentity()`, which writes nothing).
  Entries it seeded before stay, and sign nobody in unless the certificate is
  stored on them.
* **A CERTIFICATE THIS SERVICE ISSUED IS FILED ON ITS HOLDER, NOT ITS CN
  (#33, 2026-11-15)**: `tls_server.js` passes `certificate.holder`, the name
  the issuance register's holder subject resolves to now
  (`currentHolderOf()`), and `certificatePlan()` places the sighting on that
  entry before any other rule. Its "person exists" above was true only until
  a rename: the CN is the name at issuance, so after a modifyDN the
  handshake's sighting folded onto nobody and CREATED `cn=<old name>`,
  `origin: authentication`, an entry an administrator then could not create
  the name over. `tests/certificate_holder_rename.js` A3b,
  `sts_certificate_holder_rename` 2b.



**`stsPivCardUuid` (#1955 P2, D8, rcbj 2026-11-20)** is the second thing an
outside certificate may be found by: an outside PIV or CAC card's FIPS 201
card UUID, lower case, no `urn:uuid:` prefix, one value per card (multi).
`pivCardHolders(uuid)` answers who holds one, on the same certificate
enrollment slot as `certificateHolders` and for the same reason. It is found
the way a DID is (`entryByDidSubject()`): the store's `byAttribute` index in a
windowed process (`stspivcarduuid` is in the codec's `VALUE_INDEXED`, a key
the service writes, so no schema moves; an entry written before carries no key
until it is next written, and recording the UUID is that write), and the
resident entries walked. It is asked only for a certificate from a configured
outside PIV issuer that no entry stores, so not on every handshake. The value
is compared lower-cased, and EVERY WRITE NORMALISES AND CHECKS IT
(`pivCardUuidRefusal()`): `putEntry()` (creates, replaces, SCIM, the import),
`writePersonAttribute()` (the console's editor, where `ldap/person_editor.ts`
offers it to administrators and never to the portal) and the LDAP modify,
which commits onto the entry itself. A `urn:uuid:` prefix comes off, the value
is lower-cased, and one that is not RFC 9562's form, the nil UUID
(STS-PIV-0034) or one another entry holds (STS-PIV-0035) is refused before
anything is written, so the windowed index, which compares as written, always
holds the lower-case form. OID 790 under
the register's attribute arc. `common/CLAUDE.md` 3ag argues the mapping.
## A GROUP OR A PERSON NAMES ITS POLICY (#1235, 2026-10-30; `common/CLAUDE.md` 3cx)

rcbj on #1234: what a named policy covers names it, and the policy lists
nothing. This file holds the directory's half; the ranking and the recipe a
policy kind follows are `common/policy_selection.ts`'s (3cx).

* **A group names its policy of each kind in one attribute on its own
  entry**: `stsPasswordPolicy`, `stsAuthnPolicy`, `stsPasskeyPolicy`,
  `stsLocalePolicy`, `stsAttributePolicy`, `stsPostLoginPolicy`
  (`GROUP_POLICY_REFERENCES`). **All six are in the group index from the
  day the first kind adopted one** (`policies` on each indexed group, and
  `byPolicy`, attribute → policy → group keys), so a kind adopting its
  reference changes nothing here. `personGroupReferences(key, attribute)`
  rides `groupsOfUser()` — the person's groups and the policy each names,
  no walk — and `groupsNamingPolicy(attribute, name)` is one map read. A
  kind hands both to its policy module in its `setDirectory()` hooks, as
  the passkey policy's do.
* **`setGroupPolicy()` is the one door that writes one**: the attribute must
  be one a kind declared (`PolicySelection.declareReference('group', ...)`,
  STS-LDAP-0194) and the value empty, `default` or a named policy the realm
  holds (STS-LDAP-0195). It is the group writer's sixth member (the console
  slot is validated whole), reached from the group page's pickers and
  `POST /admin-api/groups/set-policy`. The directory is schemaless, so no
  schema row was owed; an `ldapmodify` can still write anything, and the
  kind decides what a dangling name means.
* **A person names theirs on the person editor's Policies tab**: an
  attribute a kind declared with `declareReference('person', ...)` joins the
  editor's universe by the declaration alone (the directory is schemaless,
  and the schema's and the catalogue's lists do not hold a kind's own
  attribute), and is drawn there as one value from `default` and the
  realm's named policies, and
  `update()` refuses another (STS-LDAP-0106). The create form leaves it
  out: a create does not pass through that check. The names chosen are
  `stsServiceAccountPolicy` and `stsAttributePolicy` (#1240, #1241).
  **A kind may also say WHO may hold it** (#1240): the declaration's
  optional `holderRefusal`, handed the person's attributes, which
  `update()` asks after the value is held and answers under the kind's own
  code — the service-account policy's refuses a person who is not a
  service account (STS-SVCACCT-0048). The LDAP door's half of that kind is
  `serviceAccountWriteRefusal()`, because `stsServiceAccountPolicy` is one
  of the service-account attributes (`common/CLAUDE.md` 3cd).
* **Who names a policy, for a delete's refusal and the Named policies
  list**: `peopleNamingPolicyAsync(attribute, name, limit)` reads the
  HOLDERS of the attribute (the store's asked-names index in a window,
  `passkeyScanAsync()` with a row shape of its own), at most
  `POLICY_HOLDER_READ`, and says when it stopped first; never the realm.

## `stsProfilePhoto`: A RECORD ON THE ENTRY, AND NOT THE IMAGE (#719, 2026-11-05)

One JSON value: the id of the person's row in `profilePhoto.images`, who put it
there, a partner's address and when it was fetched, or `declined`. Withheld from
reads because the id is the capability the public address is made of. Written
only through `writeProfilePhoto()`, which sets `pictureUrl` in the same act so a
claim never names a photo the record does not. `noteAccountChange()` removes the
row when the entry is deleted. `common/CLAUDE.md` (3db) argues the rest.


## `stsOpenPgpKey` AND `userSMIMECertificate`: WHAT MAIL IS ENCRYPTED TO (#1955 P6, 2026-11-20)

`common/openpgp_keys.ts`'s slot (`openpgpKeys.setDirectory()`, beside the
mail channel's): `locate` hands one person's entry and the values of
`userSMIMECertificate` under BOTH RFC 4522 spellings (an LDAP client writes
`;binary`), read here by name because this is the store; `write` replaces in
place (`writePersonAttribute()`) only `stsOpenPgpKey`,
`stsOpenPgpFingerprint`, `stsOpenPgpKeyInfo`, `stsMailEncryption` and
`userSMIMECertificate`, so the account observer is told as for any edit;
`personByMail` is `personNameByMail()`, the forgot-password lookup made a
named function so the Web Key Directory's `l` parameter asks the same index.
In a whole-directory process that lookup walks the people, as the
forgot-password one always has; it is reached only when the publication
register misses and `l` hashes to the asked name.

**The key is not written over the socket, in either mode (#3189, rcbj,
2026-12-23)**: `stsOpenPgpKey`, `-Fingerprint` and `-KeyInfo`, and the
classical pair kept beside a post-quantum key (#2009), are in
`CREDENTIAL_ATTRIBUTE_DOORS`. A key is stored once it has signed a challenge,
and a raw write skipped that and could name `provenBy` for it (#3148).
`stsMailEncryption` stays writable, being a choice, and so does
`userSMIMECertificate`, which has LDAP as one of its doors.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`LdapProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## The names taken for an attribute

**An entry is an object with a member per attribute, so a name every object
answers to is not taken for one** (`objectNameRefusal()`, `STS-LDAP-0313`,
undefinedAttributeType, 17): an add, a modify and a rename are asked, before
anything is stored, about every type they GIVE, the RDN's own included, in any
case and with any option. `namesObjectMember()` asks `Object.prototype` and
keeps no list; today it knows `constructor` and `__proto__`, since a type is
held lower-cased. Taking one away is never refused, because a store may hold
one, and `knownName()` keeps a custom attribute from being called by one.

**A table looked up by a name a client chose has no prototype, or the lookup is
of the object's own members**: `CANONICAL_NAMES`, `EQUALITY_INDEXED`,
`matchable()`, `toSearchEntry()`, `attributeSnapshot()`, the compare handler
and `persistence/directory_merge.js`. A new table of that kind is made the same
way. Stored entries are NOT converted: a row read back from a store is a plain
object, so a new lookup by a client's name asks `hasOwnProperty`.
`tests/ldap_attribute_names.js` holds all of it.

## Two things a write or a policy says in its own words (2026-12-23)

`pastedKeyRefusal()` refuses an add or a modify that puts a private key into an
application attribute others read (`STS-REG-0382`), as the console does; a value
already there can be taken off. **`flagRefusal()` is the same pattern for an
application's true-or-false attributes (#3619, `STS-REG-0394`, 19)**: it asks
`applications.flagWriteProblem()`, the console's own grammar, of the values a
write ADDS, so an entry holding a wrong one can still be changed, and a second
value beside the held one is refused, an empty one counted.
**`checkedValueRefusal()` is the same pattern for `oauthSubjectType`,
`oauthStepUpAcrValues` and `oauthStepUpMaxAge` (`STS-REG-0395`, 19)**, through
the same `singleValueWriteProblem()`:
`applications.checkedValueWriteProblem()` runs the console's own check of each
value a write ADDS and of a first value it changes,
refuses a second value or a new order (an empty value counts as a value) and an
attribute option (`;binary`), and leaves a held one alone; taking a value away
is never refused. An add is asked about every value sent, a type named twice
included (`ldapValuesByType()`), and stores nothing for a type sent with no
values, so what is stored is what was asked about.
It asks about the value and never about the entry: the sector rule needs the
redirect URIs and the sector URI too, an LDIF writes them in any order, and
`pairwise_subjects.ts` refuses such a client at issuance. All three
are asked by the add and modify handlers and not by `putEntry()`, so no internal
writer meets them. An application's OTHER checked attributes are still not asked
over LDAP. `policyNames()` asks which groups a policy names of the parsed
document, so an escaped or CDATA name is the name the PDP compares.

## Two-person approval: LDAP and SCIM give nobody an administrator role (#3279)

rcbj, 2026-12-24, to the merger: "Refuse at LDAP and SCIM". Neither protocol can
answer "held", so while `admin.dualControl` is on `roleHolderAdded(before,
after)` refuses the write: `STS-LDAP-0310` (53) from the add, modify and
modifyDN handlers, `STS-SCIM-0097` from `putEntry()` when the principal's door
is `scim`. The management API holds a grant already.

**Every other door is asked one part of it, `entryNamedByRole()`**: is this new
person, or this application's new identifier, one a console role lists already?
A first sign-in, a registration and an import make entries too, so it is asked
in `putEntry()`, which writes the audit row itself (`STS-LDAP-0311`) because
several of those doors tell their caller only that nothing was made. Not asked,
on purpose (`asksWhetherNamed()`): a seed, and the bootstrap administrator
(`byService`). An entry read from the store, replicated or moved from another
cell never reaches `putEntry()`. `applications.js`'s `save()` hands the refusal
back on `how.refused`, so `register()` answers null and not a client nobody
holds.

* **It compares two states of ONE entry, not the operation**, so an attribute
  or an operation added later is judged with nothing to list: a role group's
  members in all three attributes, a console role's own entry, an application's
  identifiers, and an entry whose DN a role group lists already.
* **BEFORE is read as what the entry confers, AFTER by every `cn` value and the
  RDN.** An entry that carries a role group's name as a second value is taken
  for one, because a later removal of the first would make it one.
* **The groups are the three settings', never the default names**
  (`roles.CONSOLE_GROUP_SETTINGS`). A nested group is not followed anywhere.
* **Taking a member away, or writing the members as they are, is not refused**:
  a repair over LDAP has to stay possible.

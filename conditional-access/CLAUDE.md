# conditional-access/

Realm-scoped conditional access over the existing XACML PDP (#1396).
`tests/conditional_access.js` exercises it in process,
`tests/conditional_access_doors.js` at the real sign-in and token doors over
HTTP, and `tests/conditional_access_nodes.js` the two-node merges.
`docs/v1.3.x/conditional-access.md` is the user-facing half.

The policies are documents an administrator writes. Evaluation compiles
each one into XACML and asks `xacml/xacml_pdp.js`. This directory starts
no timer of its own (its clean-up is the `conditional-access.sweep`
scheduler job), caches no decision (only a document's compiled form, keyed
by its revision, bounded at `COMPILED_CAP`), and adds no console page. The switch is `conditionalAccess.enabled`, a setting of the XACML
group, drawn on `/admin/xacml` by the page that group already has.

## What is off, and what an empty slot means

The setting is off by default. Off, `CaService.decide()` returns null
without loading a policy and without reading the signal store. The
issuance gate then returns the role answer it already had, with nothing
attached.

`common/issuance_gate.js`'s `setConditionalAccess` is filled by
`ca_service.ts`'s `wire()`, at 23c, after the XACML family. Empty, the
role answer is unchanged. The gate asks it on the three role shortcuts,
on a development-mode throw from the role PEP, and on the PEP's own
answer. It does not ask it for a retiring realm, a disabled account, or
a preview. It only narrows an allow.

There is no development-observe switch. Once the setting is on, a real
decision, including Indeterminate, is enforced in both modes. A throw
inside the evaluation follows `mode.failsOpenOnPolicyFault()`: development
leaves the role answer and records `STS-CA-0002`; product refuses with
that code. A policy that should be recorded and not applied is
`report-only` or `audit-only` on the document.

## Where the facts come from (the review of 2026-12-17)

**The context is built AT THE GATE, from what the service holds**
(`ca_facts.ts`), never from what a door chose to pass. The PR first had
each door hand over a context of its own, and most doors handed over
nothing: a policy on the network, the groups or the MFA used could never
match, and one on a missing fact refused everything. Now `applyCa(asked,
result, known)` in `common/issuance_gate.js` passes the risk and device
the gate itself decided on (`known`; a deferred device is `undefined`,
missing), and `CaFacts.build()` adds the rest: the address from
`audit.currentRequest()` (else the event's context), the country from
the risk assessment, the directory's groups and roles for the subject,
`amr`/`acr`/freshness from the authentication event or the session, the
event's authority for federation, the actor a door names (`asked.actor`:
WS-Trust ActAs/OnBehalfOf, Kerberos S4U, OAuth token exchange) for
delegation, and the session's age. A door adds only what only it knows.
The table of which doors supply which fact is the docs page's.

**`canStepUp` is honest per door.** A step-up is offered only when the
door said it can carry a person through one (`asked.caStepUp`): the
WS-Federation identity-provider-initiated link when the entry's
`riskStepUp` is on and this is not already the return trip, and
`federation_sp.ts` when the sign-in is not a just-in-time creation and
has not already stepped up. The local sign-in screen, OAuth authorize and
SAML do not: real step-up at the local `authn` screen is NOT wired, so a
`step-up` action there is `unsupported-step-up` (`STS-CA-0005`), a
refusal, rather than a screen that cannot finish.

**The gate marks a finding `enforced` only when conditional access itself
refused** (`enforced && allowed === false`). A permit with caps is
attached with `enforced: false`, and a role refusal is never reported as
conditional access's. In `authn.ts` the session gate's mechanism branch is
checked before the conditional-access branch, so a missing mechanism is
answered as that.

**The network is the PERSON'S** (`CaFacts.network()`, re-review): the
request's address only at a browser door (`BROWSER_KINDS`); at a
back-channel door — `/oauth2/token`'s redemption and refresh, WS-Trust —
the session's latest authentication event's address and its sign-in's
country, because the caller there is the relying party's server and an
"office only" policy would otherwise refuse every redemption from a
relying party hosted elsewhere. An application's client-credentials grant
is its own caller; a person's back-channel token with no session has no
network (missing).

## Why this is a second PEP

Enforcing documents are one deny-overrides PolicySet, children in
priority order then id. The first Deny is the decision. Its obligation
names a hard deny, a revoke or a step-up. A Permit carries the
restrictions, and the PEP takes the minimum lifetime and the
intersection of the scope lists, which a combining algorithm does not.
deny-overrides stops at that first Deny and keeps obligations only from
children that decided the same way, so a step-up or a hard deny drops a
later permit's restrictions.

Report-only and audit-only are a second PolicySet. A document that
would deny is a Permit plus advice in that set, so every such document
is recorded and none of them changes `allowed`. Each document is also
evaluated on its own — the same policy object the set holds — because
the finding lists every matched policy and the set returns only the
winning obligations.

The PDP's `and` and `or` throw on the first Indeterminate. They are
shared with every other policy, so they are unchanged. Each signal has
an availability attribute that is always on the request, and the
comparison is guarded so a missing value is a boolean rather than a
throw. `can-step-up` and the signal-store state are request attributes
too. A policy date is a `current-date` comparison; the PDP's value is
zoned, so the document's date is compiled with `Z`.

`pdpAgrees` is null when any atom is unknown, including when a definite
false made the document a miss. The field is that cross-check. The
fail-closed code is still a rule of the document's policy. A bag is not
wrapped in `one-and-only`: an empty bag with `mustBePresent` false is a
miss, and `one-and-only` of an empty bag is a missing attribute.

## An application has two names (#3426)

`CaFacts.applicationNames()` says which: the identifier of the entry the gate
resolved (`applicationEntry`, the one the roles and credentials come from) and
the client_id the request presented, where that entry lists it. A simulation
resolves the same way, from the protocol or the kind its context names.

**A client_id that is another entry's identifier counts only towards
refusing.** The request carries two bags, every name and the ones that are the
application's own (`ATTR_APPLICATION`, `ATTR_APPLICATION_OWN`), and
`CaCompile.nameAttribute()` picks one for each condition: all of them where a
match refuses or asks for something (`asks()`), its own where a match permits,
and the other way round under `negate`. A permit that carries a step-up or a
restriction asks for something.

## What a document may say

`ca_document.ts` checks a document at save and at import. The sentences
it returns do not contain an error code. The caller chooses
`STS-CA-0001`, `STS-CA-0008` or `STS-CA-0009`. A key named password,
token, secret or authorization, and a value `trusted: true`, are refused
on a document and on a simulation context. A string value "token" is not
a key and is left alone.

Assignments and exclusions are extra conjunctions, whatever `combine`
says. An empty list adds no atom. A known-empty group list makes a group
assignment false. A group list that was not supplied is missing, and the
default `onMissing` of `unknown` then fails closed (`STS-CA-0007`) when
`onIndeterminate` is `deny`. `onMissing` is applied before `negate`.
`match`, `no-match`, `not-applicable` and `permit` are opt-in.

A window names its own IANA zone. A missing or unknown zone is refused
at save, and is unknown at evaluation rather than the host zone. A
policy's own zone defaults to UTC and is not a fallback for a window.
`notBefore` and `notAfter` on the policy are UTC dates, compared inside
the policy to the PDP's `current-date` (the lexical form has `Z`
appended, because that clock is zoned). Outside that range the policy
is NotApplicable. A disabled policy is not in the set.

Network membership is IPv4, computed in `ca_network.ts` before the
request is built. The PDP sees the matched names. An address that does
not parse is missing, not "matches nothing".

## Issuance, restrictions, and what happens later (rewritten 2026-12-17)

`decide()` returns null when nothing matched. A finding is attached by
the gate. On an enforced denial, `why` is the catalog sentence
`refusals.authn.failed`. The explanation and the history row do not
carry an error code.

**A token cap is never stored.** It is the decision's: the token
endpoint takes each gate answer's `conditionalAccess.restrictions`, merges
them with `tighter()` into `opts.caRestrictions`, and caps the access
token, the refresh token's expiry AND the ID Token's `exp` with
`capLifetime(base, restrictions)` / `constrainScopes(scopes,
restrictions)` (both return what they were given, by identity, for no
restrictions). The ID Token is capped because it states the
authentication for its lifetime. The implicit flow's token takes the
authorize answer's caps. **GNAP applies them too since
2026-12-23** (`gnap_grants.ts`, `restrictedAccess()` and `releaseSubject()`):
until then it read only `allowed` and dropped the caps. **In product a throw while capping refuses the
issuance** (`STS-CA-0002`, `oauth2.ts`'s `caFault()`); development logs
and issues what was computed.

**A session cap is stored, keyed `entryUUID|kind|app:<identifier>` or
`…|sid:<sid>`** (`restrictionKeysOf()`), with the ids and revisions of the
policies that decided it. **One key per application, its identifier's
(#3426)**: a cap an older build stored under the client_id presented is read
for one release, the shorter of the two holds, and a new cap or a lift lifts
it. A new cap is stored before the old key is lifted, and of two lifts the old
key's is first, so a write that fails between them leaves a cap in force and
is `STS-CA-0002`. The old key is read and never lifted where another
application has that name as its identifier: it is that one's cap. By
entryUUID, so a person deleted and made again under the name inherits
nothing, and only for a `user` subject — an application is never resolved
to an entry, so a client `Alice` and a person `alice` cannot share one. It
is read only for the same application or session, and only while every
policy it names still exists at the same revision, enabled and enforcing
(`restrictionValid()`); saving, removing or importing a policy lifts the
caps it stored (`liftNaming()`). A new cap the session already exceeds is
`STS-CA-0015` and the previous cap stays. Simulation stores nothing.

**`reevaluate()` ends sessions only on an explicit deny or revoke on
facts actually present** (`endsOnFacts()`): never on `STS-CA-0002`,
`0007`, `0011`, `0014` or `0015`, and never when a condition of the
denying policy is UNKNOWN or its fact missing. It knows the person's
risk, groups, roles and stored signals and nothing about a network,
device or sign-in, so a network policy in force must not end every
session the first time the risk changes, which the PR did. It calls
`assess()`, not `enforce()`: it writes no history and stores no cap.
Its answer's `undecided` is for its caller: the standing or the signals could
not be read, it threw, or the sessions could not be ended, and it has to be
asked again (`risk/CLAUDE.md`, *A CHANGE IS OWED ITS REACTIONS*).

**A shared signal records a type; it does not end sessions.**
`noteSignal()` stores the type under the person's entryUUID, in the
person's HOME cell (`cell_routing.homeOf()`, then the
`conditional-access-signal` channel operation; `STS-CA-0019` when the
home cannot be found). It is read only while younger than
`conditionalAccess.signalTtlMinutes`, checked at the read.

The clear action (`POST /admin-api/conditional-access/clear`) lifts one
person's caps and signals, by their entryUUID (`STS-CA-0017` for nobody).
Export, simulate and history are `readsOnly` (`admin:read`). Every
administrator's act is an audit row in category `admin` with the token's
caller as the actor.

The four stores are `realms.map({ persist })` at declaration in
`ca_store.ts`. A policy saved in one realm is invisible to another.
The documents are global (`persistence/tiers.js`): every cell enforces
the same ones. The decision log, the signal types and the stored caps
are cell-tier, because each names a person.

* **History is one row per decision**, under a random cell-stamped key,
  bounded at the insert (`HISTORY_CAP`, `makeRoom()`), with its own
  `expiresAtMs` (`HISTORY_RETENTION_DAYS`). It was one array rewritten per
  decision, which two nodes overwrote.
* **Signals and restrictions are merged across nodes** (`mergeRow`,
  `mergeOnApply`) on generations, never a clock. A clear is an `epoch`;
  each signal type carries the epoch it was recorded under and survives
  only at the latest epoch, so a signal recorded after a node saw a clear
  is kept whatever the clocks say (ordering them by instant dropped one
  under 5 ms of skew, and a signal deny failed open). A restriction's
  higher generation wins, a lift wins a tie, and a cap that wins the merge
  under an old policy revision is still not applied (`restrictionValid`).
* **Off costs nothing**: the gate asks the decider's `enabled()` before it
  gathers any risk or device fact (`applyCa()`).
* **An import with `replace` is one unit** (`write_scope.unit()`, with a
  snapshot put back on a throw), and `conditionalAccess.maxPolicies`
  bounds the set (`STS-CA-0018`).
* **The sweep is a scheduler job**, `conditional-access.sweep` (cluster,
  realm, every five minutes, and NOT one of `tiers.js`'s GLOBAL_JOBS, so
  every cell's leader runs it over that cell's own cell-tier rows): signals past their lifetime, caps whose
  policy changed, lifts older than a day, history past its retention or
  cap. The read-time checks stay; the job is housekeeping.

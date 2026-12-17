# conditional-access/

Realm-scoped conditional access over the existing XACML PDP (#1396).
`tests/conditional_access.js` exercises it in process.

The policies are documents an administrator writes. Evaluation compiles
each one into XACML and asks `xacml/xacml_pdp.js`. This directory does
not start a timer, does not cache a decision, and does not add a console
page. The switch is `conditionalAccess.enabled`, a setting of the XACML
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

## Issuance, restrictions, and what happens later

`decide()` returns null when nothing matched. A finding is attached by
the gate. On an enforced denial, `why` is the catalog sentence
`refusals.authn.failed`. The explanation and the history row do not
carry an error code.

Restrictions are stored only for an enforcing allow that the role answer
also allowed. A new session-age cap that the session already exceeds is
`STS-CA-0015`, and the previous cap is left in place. A later miss still
applies the stored cap when the age is known and over it. Simulation
does not update a cap, does not write history, and does not end a
session. It does audit the administrator's act.

`reevaluate()` builds a non-browser issuance, so a step-up cannot be
performed and is `unsupported-step-up`. Sessions end only for an
enforcing deny, revoke, or that failure. The directory's groups are not
re-read: the synthetic subject carries an empty group list, so a policy
assigned to a group does not match a reevaluation. An unreadable signal
store is `STS-CA-0014` and fails closed.

`capLifetime()` and `constrainScopes()` return the value they were given,
by identity, when the feature is off or nothing is stored. The token
endpoint calls them. A throw there is recorded as `STS-CA-0002` and the
lifetime or the scopes already computed are what get issued.

The four stores are `realms.map({ persist })` at declaration in
`ca_store.ts`. A policy saved in one realm is invisible to another.
The documents are global (`persistence/tiers.js`): every cell enforces
the same ones. The decision log, the signal types and the stored caps
are cell-tier, because each names a person.

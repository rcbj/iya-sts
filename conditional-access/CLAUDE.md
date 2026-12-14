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

Each administrator policy is one XACML Policy, evaluated through the real
PDP, then combined here. It is not one PolicySet. A deny-overrides
PolicySet returns obligations only from the rule that decided, and a
step-up or a restriction on a policy that did not decide would disappear.
Every enabled policy is evaluated. The first enforcing deny, in priority
order then id, is the one that wins. A Permit never overrides a Deny.
Step-up and restrictions accumulate. Report-only and audit-only are
recorded and do not change `allowed`.

The PDP's `and` and `or` are lazy: the first Indeterminate throws rather
than becoming a boolean. Each condition is therefore its own one-rule
Permit policy. Permit is true, NotApplicable is false, Indeterminate is
unknown. The fold is this directory's. When no atom is unknown, the full
compiled policy is evaluated as well and `pdpAgrees` records whether the
two answers are the same. When any atom is unknown, the fold decides.

A condition whose bag may be empty is not wrapped in `one-and-only`. An
empty bag with `mustBePresent` false is empty, and `one-and-only` of an
empty bag is a missing attribute. Membership of a list uses
`integer-greater-than` of `integer-bag-size`, or `string-is-in`.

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
`notBefore` and `notAfter` on the policy are UTC dates, applied before
the PDP. Outside that range the policy is skipped.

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

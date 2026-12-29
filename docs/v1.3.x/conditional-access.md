---
title: "Conditional access"
---

# Conditional access

Conditional access is a second decision a realm makes before it issues a
session or a token. The first decision is the role policy, which says
whether this person or application may use this application at all.
Conditional access then asks about the circumstances: the risk, the
network, the device, how the person signed in, how long ago, and the
shared signals received about them. It can refuse, ask for another
factor, or narrow what is issued. It never widens what the role policy
allowed.

The policies are documents an administrator writes. Each is compiled
into XACML and asked of the same XACML 3.0 Policy Decision Point as
every other policy in the realm ([XACML 3.0 and ALFA](xacml.md)).

## Turning it on

It is off by default. `conditionalAccess.enabled` turns it on for a
realm. The switch is a setting of the XACML group and is drawn on
`/admin/xacml`; there is no page of its own.

On means the enforcing policies are enforced in development mode and in
product mode alike. There is no observe-only switch for development: a
policy that should be recorded and not applied says so itself, with
`mode` `report-only` or `audit-only`. Off, an issuance the role policy
allowed is unchanged and no policy is read.

| Setting | Default | What it does |
|---|---|---|
| `conditionalAccess.enabled` | `false` | Enforces the realm's conditional access policies |
| `conditionalAccess.maxPolicies` | `200` | How many policies one realm may hold. A save or an import past it is refused whole (`STS-CA-0018`) and nothing is evicted |
| `conditionalAccess.signalTtlMinutes` | `1440` | How long a shared signal recorded for a person counts as a fact. Checked when a decision reads it |

## A policy document

```json
{
  "id": "no-tor-for-finance",
  "name": "No sign-in to finance from an anonymising network",
  "mode": "enforce",
  "effect": "deny",
  "priority": 10,
  "assignments": { "applications": ["finance"], "groups": ["staff"] },
  "exclusions": { "groups": ["break-glass"] },
  "combine": "any",
  "conditions": [
    { "type": "risk.indicator", "op": "in", "values": ["tor", "anonymous-proxy"] },
    { "type": "network.cidr", "op": "in",
      "values": ["office=10.0.0.0/8"], "negate": true }
  ],
  "actions": [{ "type": "deny" }]
}
```

| Member | Values | Default |
|---|---|---|
| `id` | A lower-case letter or digit, then letters, digits or hyphens; at most 64 | required |
| `name` | At most 200 characters | required |
| `enabled` | `true` or `false` | `true` |
| `mode` | `enforce`, `report-only`, `audit-only` | `enforce` |
| `effect` | `deny` or `permit` | `deny` |
| `priority` | A whole number; lower is asked first | `100` |
| `assignments` | `subjects`, `groups`, `roles`, `applications`, `resources` lists; each non-empty list must match | none |
| `exclusions` | `subjects`, `groups` lists; a match on either leaves the policy out | none |
| `combine` | `all` or `any` over the conditions | `all` |
| `conditions` | The list below | none |
| `onIndeterminate` | `deny`, `continue`, `permit` | `deny` |
| `notBefore`, `notAfter` | UTC dates; outside them the policy does not apply | none |
| `zone` | An IANA time zone for the policy | `UTC` |
| `actions` | The list below | required |

A condition is `{ "type", "op", "values" }`, with `negate` and
`onMissing` (`unknown`, `match`, `no-match`, `not-applicable`) when
wanted. `op` is `eq`, `in`, `gt`, `gte`, `lt` or `lte`, as the type
allows. A `time.window` condition carries a `window` object, with its
own IANA zone, instead of values. A document carrying a key named
password, token, secret or authorization, or a value `trusted: true`, is
refused.

### Actions

| Action | Effect |
|---|---|
| `deny` | Refuses the issuance (`STS-CA-0003`) |
| `revoke-session` | Refuses the issuance as `deny` does (`STS-CA-0003`). It ends sessions only in a reevaluation, below; at a door it ends nothing the door has not already ended |
| `step-up` | Asks for another factor (`factor`: `mfa`, `phr` or `acr`) where the door can ask (`STS-CA-0004`); refuses where it cannot (`STS-CA-0005`) |
| `restrict-token` | Caps the lifetime of what is issued (`maxLifetimeSeconds`) and the scopes it may carry (`scopes`) |
| `restrict-session` | Caps how old a session may be (`maxAgeSeconds`) |

Enforcing policies are combined deny-overrides, in priority order then
id: the first deny decides. A permit's restrictions are combined by the
service, the shortest lifetime and the intersection of the scope lists.

## The facts, and which doors supply each

The facts are gathered by the issuance gate, the one place every door
asks before it issues, from what the service already holds. Nothing a
caller sends is taken as a fact. Every door that issues — the sign-in
screens, OAuth 2.0 and OpenID Connect (authorize, token, refresh, token
exchange), SAML 2.0 and 1.1, WS-Federation, WS-Trust, the Kerberos KDC's
S4U, GNAP, and federation as a service provider — goes through it.

| Facts | Where they come from | Missing when |
|---|---|---|
| `identity.kind`, `identity.group`, `identity.role`, `identity.attribute` | The directory entry of the person or application the issuance names | Never for a person this realm holds; a person from another realm has no groups here |
| `risk.score`, `risk.level`, `risk.user`, `risk.indicator`, `risk.indicator.critical` | The risk assessment the gate made for this issuance ([Risk scoring](risk-scoring.md)) | Risk scoring is off, or the subject is an application |
| `network.cidr` | Where the PERSON is. At a browser door (a sign-in, an authorization code, a SAML or WS-Federation response) the address of the browser's request; at a back-channel door (a code redeemed or a token refreshed at `/oauth2/token`, WS-Trust) the address the session's latest sign-in came from, never the relying party's server | A back-channel issuance with no sign-in behind it for a person (a WS-Trust token); the KDC's own sockets |
| `network.country` | The country that same sign-in was assessed in | No assessment, or an address with no country (a private or loopback one) |
| `device.registered`, `device.compliant`, `device.platform` | The registered device the gate matched ([Devices](devices.md)) | The device decision is deferred to a later step |
| `amr`, `acr`, `freshness`, `mfa.performed`, `mfa.origin` | The authentication event of the sign-in, or the session's latest | A door with no sign-in behind it (WS-Trust) |
| `federation.federated`, `federation.idp` | The authority of the authentication event; a door with neither an event nor a session is not federated | A session whose events do not record their authority |
| `delegation.delegated`, `delegation.actor` | The actor of WS-Trust ActAs and OnBehalfOf, Kerberos S4U, and OAuth token exchange | — (an issuance with no actor is `delegated: false`) |
| `session.age` | The first event of the session; 0 for a sign-in that is starting one | No session |
| `signal.type` | The Shared Signals events recorded for the person, newer than `conditionalAccess.signalTtlMinutes` | — (an unreadable store is `STS-CA-0014`, and refuses) |
| `application.*`, `scope`, `audience`, `protocol`, `flow`, `operation`, `interactive` | The issuance itself | — |

**A missing fact fails closed.** A condition on a fact the door does not
hold is Indeterminate, and with the default `onIndeterminate` of `deny`
the issuance is refused (`STS-CA-0007`). So a policy on the country
refuses a sign-in from an address that has none, a policy on the
network refuses a person's WS-Trust token with no sign-in here behind it, and a policy asking for
multi-factor authentication refuses a WS-Trust issuance, which has no
sign-in to have used one. Say `onMissing` on the condition when that is
not what is wanted. The same holds for the whole set: if the enforcing
policies together answer Indeterminate, the issuance is refused
(`STS-CA-0007` when a fact was missing, `STS-CA-0011` otherwise).

**Where step-up can be asked for.** A step-up is offered only at a door
that can carry a person through another factor and back: the
WS-Federation identity-provider-initiated link for an application whose
risk step-up is on, and federation as a service provider, which asks for
an authenticator app or a security key the person already holds here. A
password is no answer to it, and a person who holds neither is refused. Everywhere else — the local sign-in screens, OAuth 2.0
authorize, SAML — a `step-up` action refuses with `STS-CA-0005` rather
than leaving a person at a screen that cannot finish.

## Which name of an application a policy uses

A policy may name an application by its identifier (`appIdentifier`) or by
a client ID its entry lists (`oauthClientId`), in `assignments.applications`
and in an `application.id` condition. An OAuth 2.0 or OpenID Connect request
is compared by the identifier and by the client ID it presented, not by
another client ID of the same application. The identifier is the name that
holds for every request. In the other protocols it is the only one.

`"negate": true` on an `application.id` condition means every application
except the ones named. An application left out by either name is left out.

A client ID may also be the identifier of another application. It then
counts only towards refusing:

| The policy | A client that presents that client ID |
|---|---|
| permits the application of that name | is not permitted by it |
| denies the application of that name | is refused |
| permits every application except it | is not permitted by it |
| denies every application except it | is refused |

A policy that asks for a second factor, or shortens a token or a session,
counts as refusing, also with the effect `permit`. A simulation compares
the names the same way.

At an upgrade: a policy that names the identifier now applies to requests
that present the client ID, which it did not before. Simulate the policies
that name an application before the upgrade is in use.

## What a restriction does

A token cap applies to the issuance it was decided for: the access
token's `expires_in`, the refresh token's expiry, and the ID Token's
`exp` are each no later than `maxLifetimeSeconds`, and the scopes are
narrowed to `scopes`. A GNAP access token and the ID Token released with a
GNAP grant are capped the same way; a GNAP access right is held to `scopes`
by its name, which is a reference string itself or an object's `type`. A SAML
assertion, a WS-Trust or WS-Federation token, a Kerberos ticket and a
certificate keep their own lifetime. The ID Token is capped too, because it states the
authentication for its lifetime. A token cap is not stored: the next
issuance decides again. In product mode, a fault while applying a cap
refuses the issuance.

A session cap is stored, for the person, the application or session it
was decided for, and the policy revision that decided it. A later
issuance for that application, from a session older than the cap, is
refused (`STS-CA-0015`). A cap is lifted when the policy that stored it
is changed, removed or disabled, and by the clear action below. A
person deleted and made again under the same name has none of the old
person's caps or signals.

## Shared signals and risk changes

A CAEP or RISC event received for a person records its type for
`conditionalAccess.signalTtlMinutes`; a policy reads it as
`signal.type`. **Recording a signal does not end any session.** What
the Shared Signals receiver does with a session is its own policy
([Signals received](signals-received.md)).

A change in a person's risk level asks conditional access again. It ends
the person's sessions only when an enforcing policy denies or revokes on
facts the reevaluation actually holds — the person's risk, groups, roles
and recorded signals. A policy on a fact it does not hold (the network,
the device, how the person signed in) is not a reason to end anything,
and nothing is recorded in the decision history (`STS-CA-0010` is the
audit row when sessions end). When it cannot be decided, it is asked again,
as the reactions to a risk are ([Risk scoring](risk-scoring.md)).

## The Management API

| Request | Scope | What it does |
|---|---|---|
| `GET /admin-api/conditional-access` | `admin:read` | The realm's policies, and whether conditional access is on |
| `POST /admin-api/conditional-access/save` | `admin:write` | Saves one policy (`{ "policy": {…} }`) |
| `POST /admin-api/conditional-access/remove` | `admin:write` | Removes one (`{ "id": "…" }`) |
| `POST /admin-api/conditional-access/import` | `admin:write` | Saves a set (`{ "version": 1, "policies": […], "replace": true }`) as one unit: all or nothing |
| `POST /admin-api/conditional-access/export` | `admin:read` | The realm's set in the import format |
| `POST /admin-api/conditional-access/simulate` | `admin:read` | Explains a hypothetical context; records and changes nothing |
| `POST /admin-api/conditional-access/history` | `admin:read` | The latest decisions, newest first |
| `POST /admin-api/conditional-access/clear` | `admin:write` | Lifts one person's stored caps and signals (`{ "username": "…" }`) |

Each administrator's act is an audit row in the `admin` category naming
the administrator. The decision history keeps one row per decision, at
most 200 and for 30 days.

## Error codes

Recorded on the audit row and the log line; never sent to a client,
which sees the sign-in refusal sentence.

| Code | Meaning |
|---|---|
| `STS-CA-0001` | A policy document was refused |
| `STS-CA-0002` | Conditional access threw while deciding; development keeps the role answer, product refuses |
| `STS-CA-0003` | An enforcing policy denied or revoked |
| `STS-CA-0004` | A step-up the sign-in can still ask for |
| `STS-CA-0005` | A step-up this door cannot perform, so refused |
| `STS-CA-0006` | A report-only policy would have denied |
| `STS-CA-0007` | A fact a policy needs was missing; refused |
| `STS-CA-0008` | A simulation was refused |
| `STS-CA-0009` | An import was refused |
| `STS-CA-0010` | A reevaluation ended a person's sessions |
| `STS-CA-0011` | A condition was Indeterminate for another reason; refused |
| `STS-CA-0012` | No such policy id in this realm |
| `STS-CA-0013` | An unknown action |
| `STS-CA-0014` | The signal store could not be read; refused |
| `STS-CA-0015` | The session is older than its stored cap |
| `STS-CA-0016` | An audit-only policy would have denied |
| `STS-CA-0017` | A clear named nobody this realm holds |
| `STS-CA-0018` | Past `conditionalAccess.maxPolicies` |
| `STS-CA-0019` | The home cell of a signal's person could not be found |

The full table is [Error codes](error-codes.md).

---
title: Authorization overview
---

# Authorization overview

Iya-STS makes authorization decisions in many places: when a person signs
in, when they consent or delegate, when a token is issued or exchanged, when
it is refreshed, on each call a resource or a gateway asks about, and on
each administrative act. This page is the map. It says **when** each
decision is made, **who asks** for it, **what decides** it, and whether it is
fixed in the token or asked again on each use. Each decision point in the
table links to the page that holds the detail.

Two kinds of decision are kept apart:

* **What Iya-STS ISSUES.** Whether a session, a token, an assertion or a
  ticket is issued at all, which scopes and permissions it carries, and which
  RFC 9396 `authorization_details` it carries. Iya-STS decides these itself,
  because it is the one issuing.
* **What a token's holder may DO at a resource.** That is the resource
  server's decision. Iya-STS can answer it on the resource server's behalf,
  as a Policy Decision Point. A resource server or a gateway can ask on each
  request (AuthZEN, or Envoy's external authorization protocol), or a remote
  PEP can pull the policies and decide them locally (XACML).

**A token being issued is not a decision about the next access.** A token
can be issued validly, and a later request to a particular resource can still
be refused.

## The map

| Decision point | When | Who asks | What decides | Asked again later? |
|---|---|---|---|---|
| **[Starting a session](authentication.md#the-authentication-policy)** (see also [Conditional access](conditional-access.md)) | Sign-in, for an application | Iya-STS (`start-session`) | The issuance policy: the authentication policy's mechanisms, the role the application requires, risk, a compliant device; then conditional access | At every issuance |
| **[Step-up](oauth-oidc.md#dpop-and-step-up-at-these-endpoints)** | When an endpoint, a policy or a resource asks for a stronger or a more recent sign-in | The authorization endpoint, a resource server's challenge, `/admin-api` | `acr_values` and `max_age`, a risk or conditional access obligation, an operation's freshness rule | Each time it is asked |
| **[Consent](oauth-oidc.md#consent)** | The authorization endpoint, before a code is issued | Iya-STS | The consent register; which scopes still need the person is an `issue-scope` question at stage `consent` | No: what was consented is in the token |
| **[A delegated permission grant](oauth-oidc.md#permissions-on-another-application-delegated-or-the-applications-own)** | Whenever a client asks for another application's permission | The authorization, PAR and token endpoints | The client's delegated permission grants | At every refresh |
| **[A person's delegation to an agent](agent-delegation.md)** | When it is made, and at every use of it | The user portal, the console or `/admin-api`; then every door below | The agent delegation register, under the agent boundary policy; what the delegator holds now | Yes, at every use |
| **[An authorization code](xacml.md#the-embedded-peps-this-services-own-issuance-and-access)** | The authorization endpoint | Iya-STS's embedded PEP | `role-issuance` (`issue-authorization-code`), each scope, each RFC 9396 detail and the application's FGA policy, an agent's delegation | When it is redeemed |
| **[An access, refresh or ID token](xacml.md#the-embedded-peps-this-services-own-issuance-and-access)** | The token endpoint, every grant type | Iya-STS's embedded PEP | `role-issuance` (`issue-access-token`, `issue-refresh-token`, `issue-id-token`), scopes, role-gated scopes, RFC 9396 and FGA; conditional access can only narrow | At every refresh |
| **[An agent's token](agents.md#what-an-agent-may-do)** | The token endpoint: code, device, CIBA, client credentials, refresh, token exchange, JWT bearer | Iya-STS | The agent boundary policy, then the realm's `agent-authorization` policy; both must permit | Yes, at every use |
| **[A token exchange (RFC 8693)](delegation.md#how-an-act-is-decided)** | The token endpoint | Iya-STS, for an application, an agent or a gateway | Who may act for whom (rules of `role-issuance`), `may_act`; for an agent, its delegation; an external PDP may narrow | No: the act is fixed in the token |
| **[An identity assertion (ID-JAG)](agent-tokens.md#a-person-from-an-outside-identity-provider)** | Issued by a token exchange; redeemed with the JWT bearer grant | Iya-STS, and its Resource Authorization Server | The person's delegation to the agent, at both steps; the issuance policy | At every redemption |
| **[Kerberos S4U, WS-Trust `ActAs` and `OnBehalfOf`](delegation.md#token-types-what-goes-in-and-what-comes-out)** | The KDC's TGS exchange; a WS-Trust request | Iya-STS | Who may act for whom, then `issue-kerberos-ticket` or `issue-wstrust-token` | No |
| **[A UMA requesting party token](uma.md#how-a-permission-is-decided)** | The `uma-ticket` grant | Iya-STS | Four layers per permission: `uma-authorization`, the owner's own policy, the resource server's FGA policy, `issue-access-token` | No: the RPT is what was allowed when it was issued |
| **[A GNAP grant](gnap.md#each-right-is-a-question-to-the-issuance-policy)** | A grant request | Iya-STS | `issue-gnap-right` for each right, the resource owner's approval, who may act for whom | By the resource server, below |
| **[An approval waiting for a person](agent-approvals.md)** | When an agent's call needs one | The token endpoint (token exchange, CIBA, an ID-JAG redemption), GNAP, or a held external authorization call | The delegation or the realm's agent policy says an approval is needed; the person answers on the user portal | Spent once (below) |
| **[A refresh](oauth-oidc.md#refresh-tokens)** | Every refresh grant | Iya-STS | The issuance and FGA policies as they are now, roles and groups read from the directory, delegated permission grants, an agent's delegation | It is the re-check |
| **[Taking an authorization away](#when-an-authorization-is-taken-away)** | A role, a group, a permission or a scope removed | Iya-STS, in product mode | The token register: the tokens that carry what was taken are revoked | — |
| **[A policy or an attribute narrowing](#when-a-policy-or-an-attribute-narrows-what-is-granted)** | A policy or a person's attribute changed | Iya-STS, in product mode | The live tokens are decided again | — |
| **[Introspection](oauth-oidc.md#introspection-and-revocation)** | When a resource server asks about a token | A resource server | Revoked, expired, client or person gone; for an agent's token, its delegation, holds and session now | Every time |
| **[AuthZEN evaluation](authzen.md)** (see also [Agent authorization](agent-authorization.md#asking-for-a-decision)) | Each call a resource server or a gateway asks about | A resource server, a gateway, a remote PEP for what it cannot decide | For an agent, the agent decision first; then a UMA resource's policies, an application's own FGA policy, or the realm's root policy | Every time |
| **[Envoy external authorization](external-authorization.md)** | Each request at a gateway | A gateway (Envoy, agentgateway) | A gateway rule names the question; then the same decision as AuthZEN | Every time |
| **[A remote PEP's decision](remote-pep.md)** | Each request at the resource | The remote PEP | The realm's policies, pulled and decided locally; agent and FGA questions are forwarded to AuthZEN | Every time |
| **[A UMA resource server's check](uma.md#the-grant)** | Each call | A UMA resource server | The RPT's permissions, by introspection; the current answer, by AuthZEN | Every time it asks |
| **[A GNAP resource server's check](gnap.md#endpoints)** | Each call | A GNAP resource server | `/gnap/introspect`: the grant still live, the token for this resource server, bound, and covering the access | Every time it asks |
| **[Iya-STS's own APIs](xacml.md#the-gated-surfaces-two-roles-two-groups)** | Each request to `/admin-api`, `/account-api`, `/report-api`, SCIM, the SPIRE Server API, `/xacml`, AuthZEN's callers, the debugger | Iya-STS | The `access-control` policy; for `/admin-api`, the token's scope held through the administrator's roles now | Every time |
| **[An administrative act](admin-console.md#two-person-approval)** | Each act in the console or `/admin-api` | Iya-STS | `access-control`, `admin:security` for a security change, two-person approval, the realm administrator's confinement | Every time |
| **[A directory write](ldap.md#protected-fields)** (see also [Field-level access](field-access.md)) | Each LDAP, SCIM or `/admin-api` write | Iya-STS | Protected fields need ADMIN_WRITE in every mode; the directory's read and write rules in product mode | Every time |
| **[An act on an agent](agents.md#who-may-administer-an-agent-is-a-policy)** | Each act on an agent, a delegation, a hold or a host | Iya-STS | The agent rules of `access-control`; `agent-governance` for what an agent may never change | Every time |
| **[Pause rules](agent-governance.md#what-stops-an-agent)** | Every minute | The scheduler | The realm's `agent-authorization` policy, asked whether the agent may continue | Every minute |

## The layers

[![Six layers from top to bottom: sign-in, consent and delegation, issuance, token exchange, renewal and re-checks, and runtime on each call. Each names who asks and the mechanisms that decide there. The first four are fixed in the token; the last two read the records again. Administration runs beside every layer, and a band at the bottom names the policies and registers every layer reads](authorization-layers.svg)](authorization-layers.svg)

## Fixed in the token, or asked again

A token is a signed statement of what was decided when it was issued. What
it carries is fixed. What a resource or a gateway asks about on each call is
decided again from the records as they are now.

**Fixed when the token is issued:**

* the scopes, the audience, the RFC 9396 details and the roles in it;
* the consent the person gave;
* the act: who acts for whom in a token exchange (it is not asked again,
  even when a policy changes; see
  [what is not reached](#when-a-policy-or-an-attribute-narrows-what-is-granted));
* a UMA RPT's permissions, until an owner's change revokes it;
* the `acr` and `amr` of the sign-in it was issued on.

**Asked again on each use:**

* **at every refresh**, the issuance and FGA policies, the roles and groups,
  the delegated permission grants, and an agent's delegation;
* **for an agent's token, at every door that reads it** (introspection,
  AuthZEN, external authorization, Iya-STS's own APIs and resource
  endpoints), the delegation, the agent's state, its holds and its execution
  session. Each call decides the most recent delegation, the one the token
  was issued on, and checks the earlier ones for liveness only: whether
  each is withdrawn, expired, held or suspended, and whether its sponsor and
  the party it is from still stand (with #3699). Narrowing an earlier
  delegation takes effect at the next exchange. A hold, a suspension or a
  withdrawn delegation stops the next use of a token that has not expired;
* **at a resource**, whatever the resource asks about the call itself:
  AuthZEN, external authorization or a remote PEP decide each one;
* **in product mode**, a token that carries a role, a group or a permission
  that was taken away is revoked, and a token a narrowed policy now refuses
  is decided again and revoked (both below).

**A token that a resource only verifies by its signature is never asked
about.** It is accepted until it expires, whatever was revoked. To see a
change on the next call, a resource introspects the token, asks AuthZEN, or
is reached through a gateway that asks.

## Where the decisions come from

Most decisions are questions to a realm's **XACML 3.0** policies. A built-in
policy decides unless an operator overrides it, so what is permitted can be
read, edited and tried on `/admin/xacml/decide`. Not everything is an
editable policy, and the exceptions are worth knowing:

* **The agent boundary policy is built in and cannot be edited.** It is what
  the delegation register allows: the delegation, the agent's state, its
  holds and its session. The realm's own `agent-authorization` policy is
  asked only about what the boundary allowed, and it can only refuse. The
  `agent-governance` policy, which says what an agent may never change about
  the rules that bind it, is built in the same way.
  ([Agent authorization](agent-authorization.md#what-the-decision-combines))
* **Protocol validation is code**: a redirect URI, PKCE, client
  authentication, the grant types and response types a client declared, and
  the shape of an RFC 9396 detail against its type's definition.
* **Account and realm state is code**: a disabled account, a deleted person,
  a realm being removed, an ended client registration.
* **Some settings switch a question off.** `roles.enforceIssuance` waives the
  role an application requires, `xacml.enforceAccess` the access policy, and
  `oauth2.consentRequired` consent. Each is on by default.
* **A policy that cannot be evaluated** refuses in product mode and is
  allowed, and logged, in development mode.
* **Risk decides nothing.** It supplies a level; the issuance policy,
  conditional access, the `risk-response` policy and the agent policy decide
  what the level means ([How a score decides](risk-scoring.md#how-a-score-decides)).
* **A group grants nothing by being a group.** A role names people and
  groups, and a member of a named group holds the role.

### The pieces, and where each is documented

| Piece | What it decides | Where it is documented |
|---|---|---|
| **Roles** | Who holds what: realm roles, app roles, and the built-in roles held through directory groups | [Configuration: Roles](configuration.md#roles), [Admin console: Roles](admin-console.md#roles--adminroles) |
| **Dynamic roles** | Roles a person chooses at sign-in, each with an eligibility policy asked again at every issuance that carries it | [Dynamic selectable roles](dynamic-roles.md#eligibility-is-an-xacml-decision) |
| **The issuance policy** (`role-issuance`) | Every kind of issuance, against the role an application requires; each requested scope; each RFC 9396 type; each GNAP right; each registered device; the authentication mechanisms an application allows; who may act for whom | [XACML: the embedded PEPs](xacml.md#the-embedded-peps-this-services-own-issuance-and-access), [Require a role to use an application](configure-xacml.md#require-a-role-to-use-an-application), [GNAP access types](gnap.md#access-types-and-the-issuance-policy), [Devices](devices.md#the-issuance-policy) |
| **The authentication policy** | Which first and second factors an application accepts; the issuance policy refuses a session that does not meet it | [The authentication policy](authentication.md#the-authentication-policy), [Policies](policies.md#authentication-policy) |
| **Conditional access** | Rules over the sign-in's facts (network, device, risk, time) that deny, end a session, ask for a step-up, or shorten and narrow a token. Off by default | [Conditional access](conditional-access.md#what-a-restriction-does) |
| **Device compliance** | Whether a session or a token needs a registered, compliant device. Off by default; the console's own requirement is on in product mode once it is armed | [Devices: Compliance](devices.md#compliance), [The admin console needs a compliant device](devices.md#the-admin-console-needs-a-compliant-device) |
| **Risk** | Nothing: it scores a sign-in, a person or an agent for the policies to read | [Risk scoring](risk-scoring.md#how-a-score-decides) |
| **Scopes** | Which scopes a client may be issued, and which are gated by role | [OAuth 2.0: Scopes a client may be issued](oauth-oidc.md#scopes-a-client-may-be-issued) |
| **Delegated permission grants** | Which permissions on another application a client may use on a person's behalf, and which a client holds for itself through a role | [OAuth 2.0: Permissions on another application](oauth-oidc.md#permissions-on-another-application-delegated-or-the-applications-own), [Admin console: Delegated permissions](admin-console.md#delegated-permissions) |
| **Consent** | Whether the person agreed to what is issued on their behalf | [OAuth 2.0: Consent](oauth-oidc.md#consent) |
| **Rich authorization requests** (RFC 9396) | Which `authorization_details` types exist, who declares them, and how a request's details are checked and carried | [OAuth 2.0: Rich authorization requests](oauth-oidc.md#rich-authorization-requests-rfc-9396) |
| **Fine-grained authorization** | Each detail of an application's own types, decided by that application's own policy, at issuance and at access time | [Fine-grained authorization](fga.md) |
| **Who may act for whom** | Delegation and impersonation in a token exchange, S4U and WS-Trust | [Delegation and impersonation](delegation.md) |
| **The agent delegation register** | A person's delegations to agents, onward hand-offs between agents, holds, execution sessions, operation classes, approvals and standing approvals | [Agent delegation](agent-delegation.md), [Governance of agents](agent-governance.md), [Agent approvals](agent-approvals.md) |
| **The agent policies** | `agent-boundary` (built in), then the realm's `agent-authorization`, which can only refuse; `agent-approval` for standing approvals | [Agent authorization](agent-authorization.md), [What an agent may do](agents.md#what-an-agent-may-do) |
| **UMA** | A resource owner's sharing of registered resources with a requesting party: `uma-authorization`, the owner's own policy, the resource server's FGA policy | [User-Managed Access](uma.md#how-a-permission-is-decided) |
| **GNAP** | Each access right of a grant, the resource owner's approval, and what a resource server is told about a token | [GNAP](gnap.md#each-right-is-a-question-to-the-issuance-policy) |
| **The access policy** (`access-control`) | Who may reach the management API (and so the console), the portal's account API, SCIM, the SPIRE Server API, the debugger, `/xacml`, AuthZEN, the report API, PIV key recovery, the SSH user CA, and who may administer an agent | [XACML: the embedded PEPs](xacml.md#the-embedded-peps-this-services-own-issuance-and-access) |
| **Administration** | Two-person approval, protected directory fields, what a realm's administrators may not touch | [Two-person approval](admin-console.md#two-person-approval), [Protected fields](ldap.md#protected-fields), [Field-level access](field-access.md) |
| **The engine and the repository** | XACML 3.0, written in XML, JSON or ALFA, in a repository kept per realm | [XACML 3.0 and ALFA](xacml.md), [Configuring XACML and ALFA](configure-xacml.md) |
| **Decisions for resource servers** | An AuthZEN Authorization API 1.0 evaluation endpoint, and a remote PEP that pulls the policies | [AuthZEN](authzen.md), [Remote PEP](remote-pep.md) |
| **Decisions for gateways** | Each HTTP request a gateway receives, asked by Envoy's external authorization protocol | [Envoy external authorization](external-authorization.md) |

## Sign-in

**When:** a session starts, for an application. **Who asks:** Iya-STS's
sign-in service, with the question `start-session`, at every door that
starts a session. **What decides:** the issuance policy, which reads the
application's [authentication policy](authentication.md#the-authentication-policy)
(which factors it accepts), the role the application requires, the
sign-in's risk, and, when it is on, a compliant device. Then
[conditional access](conditional-access.md), when it is on, can only narrow:
deny, ask for a step-up where the door can carry one, or shorten the
session. A person eligible for [dynamic roles](dynamic-roles.md#at-sign-in)
is offered them here.

None of this is final: the same application role is asked again for every
code, token or assertion issued later on that session.

## Consent and delegation

**Consent** is asked on the consent screen at the authorization endpoint,
after the scopes and details are decided and before a code is issued. It is
not asked again at a token exchange.

**A delegated permission grant** is what a client may ask for on a person's
behalf on another application. It is checked at the authorization, PAR and
token endpoints, and at every refresh.

**A person's delegation to an agent** is written on the user portal, the
console or `/admin-api`. It is checked when it is written, against what the
delegator holds: a scope or an audience they do not hold is refused, and so
is an onward hand-off that widens what the agent above was given, makes a
cycle, or goes too deep. **It is a record, not a token**, and it is read
again at every use: a call decides the most recent delegation and checks the
earlier ones for liveness only (with #3699) ([Agent delegation](agent-delegation.md#making-a-delegation),
[One agent delegating to another](agent-delegation.md#one-agent-delegating-to-another)).

## Issuance

**When:** at the authorization endpoint, then at the token endpoint, for
every grant type. **Who asks:** Iya-STS's embedded PEPs
([XACML: the embedded PEPs](xacml.md#the-embedded-peps-this-services-own-issuance-and-access)).

At the authorization endpoint, in order: the response types the client
declared, each delegated permission grant and each scope, an agent's
delegation, each RFC 9396 detail and the application's FGA policy, consent,
and then `issue-authorization-code`.

At the token endpoint, for every grant: the grant types the client declared,
each scope, an agent's delegation, `issue-access-token` (with
`issue-refresh-token` and `issue-id-token` where those are issued), then the
scopes narrowed by the client's allowed scopes and by role, and each detail's
FGA policy again at stage `token`. Conditional access can cap the token's
lifetime and scopes. SAML, WS-Federation, WS-Trust and Kerberos ask their own
kinds of the same policy (`issue-saml-assertion`, `issue-wsfed-token`,
`issue-wstrust-token`, `issue-kerberos-ticket`).

**For an agent's client**, every grant also asks the agent policies: the
agent boundary first, then the realm's `agent-authorization`
([What an agent may do](agents.md#what-an-agent-may-do)). Signing in to an
agent's client is not a delegation: without a live delegation from that
person, the request is refused before consent
([When a person signs in to the agent](agent-tokens.md#when-a-person-signs-in-to-the-agent)).

**UMA** decides each requested permission in four layers at the
`uma-ticket` grant ([How a permission is decided](uma.md#how-a-permission-is-decided)),
and **GNAP** asks the issuance policy once for each access right
([Each right is a question](gnap.md#each-right-is-a-question-to-the-issuance-policy)).

### How a request with `authorization_details` is decided

Using the [Fine-grained authorization](fga.md) page's example, a client asks
for a `document_access` detail on an application that enforces FGA. Iya-STS
asks, in order:

1. **Is the detail well formed, and is its type known?** The request holds no
   more details than allowed, each is an object with a `type`, and the type
   is one a resource application declares. If not, the answer is
   `invalid_authorization_details`, in every mode.
2. **Does the issuance policy allow the type for this client?** This is the
   `issue-authorization-detail` question, with the client as its subject: has
   the client registered the type, and does this server publish it?
3. **Does the detail meet its type's definition?** Its schema, the
   catalogue's values, required members, limits and locations. If not, the
   answer is `invalid_authorization_details`.
4. **Does the application's own policy permit this detail?** This is the
   `grant-authorization-detail` question. The detail's actions, identifier,
   locations and mapped members are attributes of the request. A refusal is
   `access_denied` at the authorization endpoint and
   `invalid_authorization_details` at the token endpoint. A policy that cannot
   be evaluated is `server_error`, never a permit.
5. **Did the person consent?** The consent screen is reached only when every
   detail passed steps 1 to 4: one refused detail refuses the whole request,
   and nothing is partly granted.

Afterwards, the resource server checks the token. It can ask about a specific
access through AuthZEN, which the application's policy decides while the
application enforces FGA.

## Token exchange

**When:** a token is presented to be exchanged for another. **Who asks:**
Iya-STS at the token endpoint. **What decides:**

* **Who may act for whom** between applications: the rules
  `exchange-token`, `choose-exchange-semantics` and `assign-may-act` of the
  issuance policy, reading each application's delegation settings and a
  verified `may_act` claim ([How an act is decided](delegation.md#how-an-act-is-decided)).
  Product mode enforces them; development mode records what would have been
  refused, except a `may_act` mismatch, which is refused in every mode.
* **For an agent**, its delegation: the issued token holds the overlap of
  what was asked, what the delegation allows and what the delegator still
  holds. A gateway listed in the agent's application's `oauthAgentGateway`
  stands in for the agent: its exchange is decided on the agent's delegation,
  and nobody delegates to the gateway
  ([Token exchange](agent-tokens.md#token-exchange)).
* **The issuance policy and FGA** again, at stage `exchange`.
* **An external PDP**, when one is configured, may narrow the scope and the
  lifetime, never widen them ([Asking an external PDP](authzen.md#asking-an-external-pdp)).
  It is off by default.

**An identity assertion** (ID-JAG) is issued by a token exchange only on a
live delegation from the person it names, and its redemption with the JWT
bearer grant at the Resource Authorization Server asks the delegation again
([A person from an outside identity provider](agent-tokens.md#a-person-from-an-outside-identity-provider)).
Kerberos S4U and WS-Trust `ActAs` and `OnBehalfOf` ask the same "who may act
for whom" question, then their own issuance kind
([Delegation and impersonation](delegation.md#token-types-what-goes-in-and-what-comes-out)).

**An approval waiting for a person** is settled here. When the delegation or
the realm's agent policy says an action needs a person's approval, the agent
asks for a token that carries the one action; the person approves it on the
user portal, and the token issued is what spends the approval
([Agent approvals](agent-approvals.md#one-transaction)).

## Renewal and re-checks

**The refresh grant decides again.** It asks the issuance and FGA policies
as they are now, reads the person's roles and groups from the directory,
leaves off a delegated permission grant that was withdrawn, and for an
agent reads the agent, its credential, its delegation and any hold again
([Refresh tokens](oauth-oidc.md#refresh-tokens)). The risk, device and
session facts of the original sign-in are passed only while that session is
still held.

**Between refreshes**, product mode revokes the tokens that carry a role, a
group or a permission that was taken away, and decides the live tokens again
when a policy or an attribute a policy reads narrows. Both are described
below. Development mode does neither by default.

**For an agent's token**, nothing has to be revoked. A hold, a suspended or
retired agent, an ended execution session and a withdrawn delegation are
read at every use, so the next use is refused even while the token is
unexpired, and a token stopped by a hold answers again once the hold is
lifted ([What stops an agent](agent-governance.md#what-stops-an-agent),
[Withdrawing it](agent-delegation.md#withdrawing-it)).

## Runtime: each call

**When:** on each call to a resource. **Who asks:** the resource server, a
gateway in front of it, a remote PEP, or a UMA or GNAP resource server.

* **Introspection** answers `active: false` for a revoked or expired token,
  a token whose client or person is gone, and an agent's token whose
  delegation, hold or session no longer allows it; an agent's scopes are
  narrowed to what the delegation still passes on
  ([Introspection and revocation](oauth-oidc.md#introspection-and-revocation)).
* **AuthZEN** decides one call. For an agent the agent decision is asked
  first: the delegation and the session are read from the records, not from
  the request, then the agent boundary and the realm's `agent-authorization`
  policy. A refusal there is the answer. Otherwise a UMA resource is decided
  by UMA's policies as they are now, an application that enforces FGA by its
  own policy, and anything else by the realm's root policy
  ([AuthZEN](authzen.md), [Asking for a decision](agent-authorization.md#asking-for-a-decision)).
  The caller is itself authorized: by default a client certificate that
  holds `AUTHZEN_PEPS`, scoped to the applications it may ask about.
* **Envoy external authorization** turns one gateway request into one such
  decision (below).
* **A remote PEP** pulls the realm's policies and decides locally. It is
  never given Iya-STS's own policies or an application's FGA policy, and it
  forwards an agent's question and an FGA application's question to AuthZEN
  ([Remote PEP](remote-pep.md)).
* **A UMA resource server** reads an RPT's permissions by introspection, which
  are what the owner allowed when it was issued, or asks AuthZEN for the
  current answer ([The grant](uma.md#the-grant)).
* **A GNAP resource server** asks `/gnap/introspect`, which answers only
  while the grant is live, for that resource server, bound as it should be,
  and covering the access asked for ([GNAP endpoints](gnap.md#endpoints)).
* **Iya-STS's own APIs** ask the `access-control` policy on every request.
  `/admin-api` also checks that the token's scope is still held through the
  administrator's roles.

**An approved call is allowed once.** When the payroll service's own
application, or an enforcement point the realm lets ask about it, asks
AuthZEN about the approved call, its one yes is used up, and the same call
again is refused. A gateway asking about the same call by external
authorization does not use it up
([A call that needs an approval](external-authorization.md#a-call-that-needs-an-approval)).

### A gateway that speaks Envoy's protocol

Envoy, agentgateway and other gateways can ask an outside service whether a
request may go through. They ask by gRPC, with the method
`envoy.service.auth.v3.Authorization/Check`, and Iya-STS can be that service:

1. The gateway sends the request it received: its method, path, headers and
   body, with the caller's access token.
2. Iya-STS verifies the token and finds the
   [rule](external-authorization.md#gateway-rules) for the request. The rule
   says which action on which resource it is.
3. The realm's XACML policy decides, as it does for
   [AuthZEN](authzen.md). For an agent, its
   [delegation](agent-delegation.md) is asked too.
4. The gateway gets a yes, or a refusal to pass on to the caller.

A request that no rule is for is refused. It is off by default, for each realm
(`authzen.extAuthz`). External authorization does not exchange the token; a
gateway that needs a token for the tool exchanges it itself.
[Envoy external authorization](external-authorization.md) has the set-up for
both gateways, the rules, the answers, and calls that need a person's
approval.

## Administration

**When:** on each act in the console, `/admin-api`, the account API, SCIM or
LDAP. **Who asks:** Iya-STS.

* **The `access-control` policy** decides who may reach each gated surface.
  The console reaches everything through `/admin-api`, so it is gated there
  ([The gated surfaces](xacml.md#the-gated-surfaces-two-roles-two-groups)).
* **`/admin-api`** needs the scope the operation needs, held through the
  administrator's roles at the time of the request; a security change needs
  `admin:security` and SECURITY_ADMIN.
* **Two-person approval**, when a realm turns it on, holds the acts it names
  until a second administrator approves them
  ([Two-person approval](admin-console.md#two-person-approval)).
* **A realm's own administrators** are confined to their realm.
* **A protected directory field** (a membership, a name, an agent's or a
  delegation's own fields) needs ADMIN_WRITE to change, in every mode
  ([Protected fields](ldap.md#protected-fields)).
* **The directory's read and write rules** over LDAP apply in product mode
  ([Field-level access](field-access.md)).
* **Acts on agents** — registering one, changing its owners, placing or
  lifting a hold, answering an approval — are decided by the agent rules of
  `access-control`. An approval needs a recent sign-in, with a passkey or a
  security key where the delegation asks for one. The person a hold is on
  never lifts it themselves
  ([Who may administer an agent](agents.md#who-may-administer-an-agent-is-a-policy),
  [The Agent Supervisor](agent-governance.md#the-agent-supervisor)).

## A worked example: Alice's payroll assistant

This is the story of the
[ContextForge film](agent-gateways.md#contextforge): Alice's assistant lists
her unpaid invoices, then pays one, through ContextForge, which is an
application of the realm and not an agent. ContextForge asks no decision
point, so the payroll service asks AuthZEN itself.

| Step | What happens | WHEN | WHO ASKS | WHAT DECIDES |
|---|---|---|---|---|
| 1 | Alice signs in to the user portal | Sign-in | Iya-STS (`start-session`) | The issuance policy: the portal's authentication policy and required role, risk; conditional access if on |
| 2 | She delegates reading and paying invoices to the assistant, for the payroll audience, until a date, with paying needing her approval | Delegation | Iya-STS (`/account-api`) | `access-control` on the account API; the agent boundary: she must hold what she passes on |
| 3 | She signs in to the assistant (authorization code with PKCE) and consents | Sign-in, consent, issuance | Iya-STS | Her live delegation to the assistant, before consent; consent; the issuance and agent policies at the token endpoint. The token holds the overlap of what was asked, delegated and held |
| 4 | The assistant gets a token of its own, addressed to ContextForge: in the film, an identity assertion (ID-JAG) it redeems with the JWT bearer grant; an RFC 8693 exchange of her token is the other way | Exchange | Iya-STS, and its Resource Authorization Server | Her delegation, when the assertion is issued and again when it is redeemed; the agent boundary and `agent-authorization`; the issuance policy |
| 5 | ContextForge exchanges that token for one addressed to the payroll service | Exchange | Iya-STS | ContextForge is in `oauthAgentGateway`, so the exchange is decided on her delegation to the assistant, with its host and holds; who may act for whom; the issuance policy. `act` names ContextForge acting for the assistant |
| 6 | The payroll service asks AuthZEN before it lists the invoices | Runtime | The payroll service | The agent decision (her delegation, the session, holds), then the realm's policy or the payroll application's own FGA policy. Yes |
| 7 | The assistant asks to pay; AuthZEN answers that a person must approve it | Runtime | The payroll service | Her delegation's approval requirement, through the agent decision |
| 8 | The assistant asks for a token that carries the one payment; the request waits until Alice approves it on the portal's **Approvals** tab | Exchange, administration | Iya-STS | The agent rules of `access-control`: Alice is the approver and signed in recently enough. The token issued spends the approval |
| 9 | ContextForge exchanges the new token; the payroll service asks AuthZEN and pays | Exchange, runtime | Iya-STS; the payroll service | As in steps 5 and 6. The payroll service's question uses up the approved call's one yes: the same payment again is refused |
| 10 | Alice withdraws the delegation on the portal | Delegation | Iya-STS (`/account-api`) | The delegation and every one made under it are revoked, and their execution sessions end |
| 11 | The assistant tries again | Exchange, runtime | Iya-STS; the payroll service | A new assertion or exchange is refused. ContextForge still holds an unexpired token, but the payroll service's AuthZEN question and introspection refuse it, because the delegation is read again |

Step 11 is why the payroll service asks on every call: a token ContextForge
kept would still pass a check of its signature alone.

## When an authorization is taken away

A token is a signed statement of what was authorized when it was issued.
When you take an authorization away, product mode revokes the outstanding
access and refresh tokens that carry it at once (ASVS 5.0.0 8.3.2). **Only
the tokens that carry what was taken are revoked**: a person's other tokens
keep working. These changes revoke tokens, through the console,
`/admin-api`, SCIM or LDAP:

| Change | Which tokens are revoked |
|---|---|
| A person taken off a role | That person's tokens whose `roles` claim names the role, or whose scope holds a permission the role authorized |
| A group taken off a role, or a role deleted or renamed | The same, for every person it named and every member of each group it named |
| A permission taken off a role | Every holder's tokens whose scope holds that permission |
| An application taken off a role | The application's own (`client_credentials`) tokens that carry the role |
| A client that no longer confers a role | The tokens people were issued through that client that carry the role |
| A person leaving a group, or a group deleted or renamed | The leavers' tokens whose groups claim names the group (by name or DN), or whose `roles` claim names a role that named it |
| A delegated permission revoked from a client | That client's tokens that carry the permission |
| A permission removed from its resource | The tokens carrying it, of every client that was granted it |
| An allowed scope removed that the scope policy now refuses | That client's tokens that carry the scope |

**A rename takes the old name away.** Renaming a role or a group revokes
every token that carries the old name, as deleting it would: nothing grants
that name any more. The next token carries the new name.

**Only tokens whose claims were read before the change, with a margin.** What
counts is when a token's claims were read (its `iat`), not when it was
finished, so a token being signed while the change is written is revoked
too. A token whose claims were read more than a minute after the change is
never revoked by it, however long the change takes to finish. The minute
covers a node whose copy of the directory had not yet caught up with the
change (a node waits at most 30 seconds for that before refusing a request,
`workers.readBarrierTimeoutMs`); its one cost is that a token carrying a
role or permission given back within that minute may be revoked, and the
application asks for another.

**A token whose roles or groups could not all be recorded** — more than 64
of them, or a groups claim too large for the token
(`groups.claimMaxBytes`), sent as a distributed claim instead — is treated
as carrying every role or every group when one of its holder's roles or
groups is taken away, and revoked. A client's change finds a token by the
first 64 roles and the first 64 scope values it carries.

**A refresh is narrowed too.** A refresh token the change did not reach (for
example one issued before this version) still cannot carry a delegated
permission past its withdrawal: the refresh grant leaves it off the new
access token, off the rotated refresh token and out of the response's
`scope`, as RFC 6749 section 6 allows. If the grant carried nothing else,
the refresh is refused with `invalid_scope` (`STS-OAUTH-1027`) rather than
answered with an empty scope. An allowed scope removed from a
client was already narrowed this way at every refresh.

**A refresh token carries no roles or groups claim**: the refresh grant
builds each new access token's claims from the directory as it stands. So a
role or a group taken away revokes the access tokens that carry it and keeps
the refresh token, whose next access token no longer carries it. A
permission or a scope is part of the refresh token's own grant, so for
those the refresh token is revoked too. A token that recorded nothing the
change could be matched against is kept rather than revoked on a guess:
that includes a token issued before this version, which recorded no roles or
groups and is not filed by what it carries. Such a token expires as before.

Giving a role, a membership or a permission revokes nothing: a token then
carries less than its holder may have, never more.

**What refuses a revoked token at once:** introspection answers
`active: false`, the refresh grant refuses the refresh token
(`invalid_grant`), and UserInfo, `/admin-api`, `/account-api` and
`/report-api` refuse the access token. The access-token status list marks it
revoked. The tokens are revoked exactly as `/oauth2/revoke` revokes one, and
each change writes one audit row, `oauth2.authorization-change-revoked`, with
the number of tokens revoked. The person's sign-on session is not ended: the
next token their application asks for carries what they hold now.

**What it cannot reach.**

* A resource server that validates a JWT access token by its signature
  alone, without introspection or the status list, accepts it until it
  expires. Such a server should subscribe to Shared Signals: the CAEP
  `token-claims-change` is still sent
  ([CAEP events](caep-events.md#token-claims-change)).
* GNAP's macaroon, Biscuit and zcap access tokens are not JWTs Iya-STS
  records, so a change does not find them: they keep their rights until they
  expire or their grant is revoked. GNAP's JWT access tokens are revoked like
  any other.
* A token issued in another cell (a session held away from its person's
  home cell) is recorded in that cell, and expires as before.

**Development mode keeps the earlier behavior**: tokens carry what they were
issued with until they expire, and the CAEP event is the only reaction.
`oauth2.revokeOnAuthorizationChange` (per realm) is `auto` by default: on in
product mode, off in development. `on` and `off` force it in either mode.

The affected tokens are found through the token register's index: a
person's by the person, and a client's by what they carry (each token is
filed under its client with each role and each scope value it carries, at
most 64 of each). The cost of a change is the tokens that carry what was
taken, never every token a client was issued. A change that names many
people (a role held by a large group) revokes the first hundred people's
tokens before the console or the API answers, and writes the rest down in
the store, a hundred people to a row, so each later step writes only its
place in the list. The scheduler job
`oauth2.authorization-revocation` picks them up within a few seconds and
revokes them a hundred at a time, on whichever node runs it, while the
service goes on answering. Because the pending change is in the store, a node that stops
part-way leaves it for the next run on any node: each hundred is claimed
before it is revoked, and a claim a stopped node held lapses after two
minutes. Revoking a token twice is harmless. The audit row is written when
the last hundred is done, and `STS-OAUTH-1023` is logged when a run cannot
claim a hundred because the store cannot be asked (the next run tries again).
If the rest cannot be written down at all, the change is audited at once
with `STS-OAUTH-1025`: those people's tokens are not revoked and expire as
before, and whatever part of it was written is removed. Where the job itself
meets a store that refuses a write, the same code is on the change's audit
row, that hundred stays and is tried again, and the realm's other changes go
on. A part the job
finds missing is logged as `STS-OAUTH-1026` and named on the change's audit
row.

**A revocation is never forgotten while its token is valid.**
`oauth2.maxRevokedJtis` bounds the register of revoked tokens; at that bound
the revocations of tokens that have expired are dropped, and if there are
none the register grows past it, logged as `STS-OAUTH-1024`. A large
revocation therefore cannot make an earlier revoked token valid again.
The job appears on **Monitoring → Scheduler**, switched off in a realm with
nothing waiting.

## When a policy or an attribute narrows what is granted

A change to a policy, or to an attribute of a person that a policy reads,
takes nothing a token names, so there is nothing to match the token
against. In product mode (the same `oauth2.revokeOnAuthorizationChange`)
the live tokens the change governs are **decided again** against the policy
as it now stands, and the ones it now refuses are revoked. A token cannot be
narrowed, so a token any part of which is now refused is revoked; the
application asks again and is granted what the policy allows now.

| Change | Which tokens are decided again | When |
|---|---|---|
| The realm's issuance policy, its root or any document under `ou=policies` that is not one of the two below (this is also where the delegation rules live) | Every live access and refresh token in the realm | By the job, a page of the token register (500 records) at a time and at most 20 pages a run; several such changes waiting are one walk |
| A dynamic role's eligibility policy | The tokens whose `roles` claim names the role | By the job |
| An application's fine-grained authorization policy | The tokens carrying an RFC 9396 detail of a type the application declares | By the job |
| An attribute of a person that a policy in the realm reads | That person's tokens | Before the write answers |

**Every door through which a policy can be written is covered**: the
console, `/admin-api`, the XACML policy editor, an ALFA import and an
`ldapmodify` of an entry under `ou=policies` all pass the same point in the
directory. A write that changes nothing a policy decides — its description,
or the revision number Iya-STS stamps on it — decides nothing again. A
policy that only widens what is granted is decided again too, and revokes
nothing.

**Which attributes count** is read from the policies themselves: every
attribute designator in the access-subject category, `urn:sts:xacml:attribute:<name>`
or a bare directory attribute name, as the policy information point
resolves them. A change to any other attribute of a person costs nothing.

**What is asked again**, for each token, from what the token register keeps
of it — its subject, client, scope, grant, roles, groups, RFC 9396 details,
`acr` and `amr`, and the sign-on session it was issued on while that is
still held:

* the issuance policy, for an access token (`issue-access-token`) or a
  refresh token (`issue-refresh-token` and `issue-access-token`, both of
  which its next refresh asks);
* the fine-grained policy of each application declaring a type among its
  details, at the `refresh` stage;
* the eligibility policy of each dynamic role it carries.

The questions are asked as a preview: nothing is audited or counted per
token, and a person holding many tokens of one client costs one decision.
The issuance question is asked with the claims a refresh presents, without
the person's current risk standing and without the session's device-bound
binding state: those describe this moment rather than a narrowed policy,
and the next refresh decides them. Only a decision to refuse revokes: a
policy that cannot be evaluated, a hold, or a realm being removed does not.
For a dynamic role only the role's policy answering **Deny** revokes; a
policy that is missing (being re-added, or a directory copy that lags),
disabled, not the role's own, or that does not apply revokes nothing.

**A token whose RFC 9396 details were too large to keep** (more than 2 KiB)
keeps the details' types and their digest, and is not decided again by the
job or by a fine-grained policy change: its next refresh decides it, because
the refresh token carries the whole details and the refresh grant asks each
of them of the current fine-grained policy. A policy edit that does not
narrow such a grant therefore leaves it alone, and one that does narrow it
refuses its refresh. Its access token lives out its lifetime.

**A narrowed token stops working when the job reaches it or at its next
refresh, whichever comes first.** No endpoint decides a presented token
again: introspection, UserInfo and the gates of `/admin-api`,
`/account-api` and `/report-api` refuse it once it is revoked. The refresh
grant decides the issuance and fine-grained policies again at every
refresh, so a refresh token is refused at once.

**Each change writes one audit row**, `oauth2.authorization-change-revoked`,
with `change` `policy-changed` or `attribute-changed`, the number revoked,
and for a realm-wide change the number of token records decided again. An
attribute change that revoked nothing writes no row. Each grant revoked is
announced as CAEP `session-revoked`, as every revocation is.

**What this costs.** A change to a realm-wide policy reads every live token
record in the realm once, a page per step of the job, with one policy
evaluation per distinct question. A role's or an application's policy reads
only the tokens filed under it. An attribute change reads that person's
tokens. A realm-wide walk is at most 10 000 records a run of the job (every
5 seconds), so a large register is reached over several runs.

**What is not reached, said:**

* **A device rule**: the token register does not keep the device a token
  request proved, so the device question is left to the next refresh.
* **The token exchange's act** (who may act for whom): an exchanged token is
  decided again on the issuance question like any other, but the act is not
  asked again, because the register does not keep the subject token it was
  decided on.
* **A token issued before this version** keeps no RFC 9396 details, `acr`
  or `amr` and is not filed by role or detail type: a change to a role's
  eligibility policy or an application's fine-grained policy does not find
  it. A change to a realm-wide policy and an attribute change still decide
  its issuance question.
* **A UMA RPT's own layers**: a change to the realm's `uma-authorization`
  policy does not ask an RPT's permissions again. An owner's change revokes
  the RPTs it affects ([The grant](uma.md#the-grant)), and a resource server
  that needs the current answer asks AuthZEN.
* GNAP's tokens, a token issued in another cell, and a JWT a resource
  server validates by its signature alone, for the reasons above.

A re-decision that fails is logged as `STS-OAUTH-1028` and the token
stands; a page of the register the job cannot read is `STS-OAUTH-1029`, and
the change waits for the next run.

## Related

* [Fine-grained authorization](fga.md)
* [XACML 3.0 and ALFA](xacml.md)
* [AuthZEN](authzen.md)
* [Remote PEP](remote-pep.md)
* [Envoy external authorization](external-authorization.md)
* [Delegation and impersonation](delegation.md)
* [Agent authorization, risk and signals](agent-authorization.md)
* [Governance of agents](agent-governance.md)
* [User-Managed Access 2.0](uma.md)
* [GNAP](gnap.md)
* [Conditional access](conditional-access.md)
* [Error codes](error-codes.md): the `STS-XACML-*`, `STS-FGA-*`,
  `STS-AUTHZEN-*` and `STS-AGENT-*` codes

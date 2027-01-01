---
title: Agents
---

# Agents

An **agent** is an entry of its own under `ou=agents`. It is not a person,
not an application, not a service account, and not a device. A service
account is a person entry with a flag. An agent is a different entry, with
its own name, its own owner and its own sponsor.

The owner is a person, a group, or an application in the same realm. **The
sponsor is one enabled person.** The same person may be both. An agent cannot
own or sponsor an agent, including itself, and the agents container cannot
either. [Governance of agents](agent-governance.md) has the deputy, the
quarantine, what an agent may never do, reviews and drills.
Registering an agent, or moving it through its lifecycle, does not change
any token this service has already issued, and it does not make this
service run the agent. No token is issued because an agent was registered.
A credential confers no authority.

The console page is **Directory → Agents**. The same operations are on the
[management API](management-api.md).

## What an agent is

Each agent has an id this service assigns. It is the entry's name. A
caller does not choose it. It is not an OAuth client id, and it is not
the directory's `entryUUID`. The entry also holds a display name, a
purpose, a description, who created it, and an optional expiry. The expiry
is an ISO-8601 instant in UTC, such as `2026-12-19T00:00:00Z`. Leaving it
empty means the agent does not expire. It may also declare capabilities.
A capability is a description. It is not a permission, and it is not a
client id or a SPIFFE ID. Storing or changing the list confers no
authority and issues nothing.

The directory page for the realm lists the entry under `ou=agents`. The
attribute names are in the [LDAP schema](ldap-schema.md) and the
[directory model](data-model-directory.md). This page does not copy either
list.

## The directory objects

An agent is one entry. The things around it are entries of their own, and
a credential is a reference on the agent, not a second identity.

[![The directory objects around one agent](agent-directory.svg)](agent-directory.svg)

| Object | What it is | What it is not |
|---|---|---|
| Person | The owner, the sponsor, an operator, or a supervisor such as Dana | The agent |
| Agent | The identity, under `ou=agents` | Its OAuth client, its certificate, or its SPIFFE ID |
| Delegation | What a person passed on, under `ou=delegations` | A token, and not authority by itself |
| Application | The OAuth client recorded as a credential | The agent |
| Agent host | Where the agent's client runs, such as an agent runtime. A downstream delegation actor the agent's delegation is presented through is not one | A permission to call a tool |
| Platform registration | An outside issuer whose WAG or ID-JAG this realm redeems | A tenant, and not required when the person and the tool are in this realm |

A person, a group, or an application is named by its entry. Renaming it
does not move what it owns. Deleting it does not make a later entry of the
same name the owner.

## Lifecycle

An agent starts **pending**. Nothing moves it except an explicit act:

| From | Acts |
|---|---|
| pending | activate, expire, revoke, terminate |
| active | suspend, restrict, quarantine, expire, revoke, terminate |
| suspended | suspend, resume, quarantine, expire, revoke, terminate |
| restricted | suspend, unrestrict, quarantine, expire, revoke, terminate |
| quarantined | quarantine, releaseQuarantine, expire, revoke, terminate |
| expired | expire, revoke, terminate |
| revoked | revoke, terminate |
| terminated | terminate |

**Expired, revoked and terminated are final.** None of them leads back to
active. An ended agent can only go forward, from expired to revoked to
terminated: an act that would record a weaker end is refused, so a terminated
agent is never shown as merely expired. The act that ended an agent can be
repeated, which finishes one that answered 503.

[Object lifecycles](object-lifecycles.md#agent) has the diagram.

Resume returns the agent to **active**, or to **restricted** when it was
suspended or quarantined while restricted, whoever or whatever stopped it: a
person, a pause rule or a drill. `unrestrict` lifts the restriction, and only
from restricted: a resume of a restricted agent is refused, so a resume sent
twice lifts nothing. `releaseQuarantine` returns it to **suspended**.
Only an administrator takes an agent out of
[quarantine](agent-governance.md#quarantine).

**Expired** is also what a reader sees when a pending, active or restricted
agent's expiry is already past, even though the stored lifecycle has not
changed. A suspended agent whose expiry is past stays suspended, and it
may still be resumed. A pending agent whose expiry is past may still be
activated. After that activation the stored lifecycle is active and a
reader sees it as expired until the expiry is changed or the agent is
suspended.

**Only an active agent delegates to another.** A restricted agent is refused,
and so is one that was never activated, through whichever door the delegation
is asked for.

**Only an active or restricted agent is issued anything.** The lifecycle is
read each time a token is issued, for the agent and for every agent above it
on its delegation chain, so an agent whose expiry passes stops at that
moment. A delegation cannot be granted to or by an agent that is suspended,
expired, revoked or terminated, and one that names such an agent cannot be
resumed. A pending agent may be given a delegation before it is activated.

An agent that authenticates as its own OAuth client needs a live delegation
whatever `actor_token` it sends. An `actor_token` that names anyone but that
agent is refused. This holds for every way to a token about somebody else:
a token exchange, a GNAP derivation, and WS-Trust's ActAs and OnBehalfOf. A
JWT or SAML 2.0 bearer assertion is about a person, so an agent's own client
cannot present one, delegation or not. An agent's GNAP client that presents a user
assertion with no interaction is refused, and derives its token instead.

**An assertion from another issuer never names an agent of this realm.** The
issuer was trusted to say who a person is. A JWT or a SAML assertion that
names a local agent is refused at the bearer grants and as either token of an
exchange. An assertion whose `typ` header says it is a
[workload grant or an identity assertion](agent-tokens.md) is redeemed only
at its own grant, against a [registered platform](#agent-platforms), and is
refused as either token of an exchange (`STS-AGENT-0604`). An exchange never
issues a workload grant (`STS-AGENT-0603`). It issues an identity assertion
only when it asks for one, at the authorization server that issues them
([A person from an outside identity provider](agent-tokens.md#a-person-from-an-outside-identity-provider)).

**A person cannot sign in to an agent's own client without delegating to that
agent.** The authorization code flow, the device grant, CIBA and a GNAP
request are refused before the person is asked for consent. See
[When a person signs in to the agent](agent-tokens.md#when-a-person-signs-in-to-the-agent).

An agent may exchange a token another agent was issued for a person. The
delegation it needs is the one from that agent to it, made under the
delegation the presented token names, and the issued token names it. The
`act` claim of the presented token grants nothing. An exchange with
impersonation semantics is refused to an agent, as WS-Trust's OnBehalfOf is,
because its token would not name the agent.

The issued token's own `act` claim names every agent on the delegation it was
issued on: the agent that made the request outermost, and the agent that
delegated to it nested inside (RFC 8693 section 4.1). It is read from the
stored delegation, never copied from the presented token.

A delegation that requires an approval is used by a token exchange, which is
the one request that can name what is to be approved. The assertion grants, a
GNAP derivation and WS-Trust refuse it. See
[Approving one transaction](#approving-one-transaction).

A refresh token issued to an agent in a token exchange stands on that
delegation. The delegation, the agent, its restriction hold and its client
credential are read again at each refresh, and a refresh cannot ask for a
wider scope. There is no refresh token beside an assertion grant's token, a
workload grant or an identity assertion, nor where an approval was spent.
Rotating a derived GNAP token is decided again in the same way.

**A delegation passes on what its delegator holds, and no more.** This
service reads that from its own records when the delegation is granted and
again each time it is used:

| The delegator | What it holds |
|---|---|
| A person | A permission that needs a role, while one of their roles authorizes it. A permission an application defines without a role gate, and an OpenID Connect scope. In development mode, also a scope nobody defines. |
| An application | A scope its client may be issued, less what its roles do not authorize. |
| An agent | What was delegated to it, and what is left of that. |
| A group | No scope. A delegation from a group that names one is refused. |

One of this service's own protected scopes that no role authorizes, such as
`scim:write`, is an application's to declare and never a person's to
delegate. A person who is disabled, or a delegator that is not in the realm,
delegates nothing. When a role is taken away, the scope stops being passed on
at the next use, down the whole chain, and it is passed on again when the
role is given back. The stored delegation does not change. An operation
spelled as a permission that needs a role follows the same rule. `heldScopes`
in a grant can only take away from this answer.

In product mode a scope that no application declares cannot be delegated by a
person, and the refusal says so. See
[Declaring a scope](agent-delegation.md#declaring-a-scope-so-that-it-can-be-delegated).

**The same holds for an audience and for a resource.** Each is matched to the
application registered with it, by its audience, client ID, identifier,
WS-Trust address, SAML entity ID or permission base URI. A person or an
application holds it when the issuance policy would permit them a token for
that application, which is decided by the roles the application requires
(`appRequiredRole`). An application that names none is open to everybody, and
a group holds none. An agent passes on only what is left of what it was
delegated. When the role goes, the audience is refused at the next exchange or
refresh, down the whole chain. A delegation of which no scope, no audience or
no resource is left is refused.

An audience or a resource that no application registers is refused in product
mode, and accepted in development mode. A resource that is not an absolute URI
and names no application, such as `ledger`, is a tool's own name for
something: it limits the delegation, and there is no role to ask about.

`GET /admin-api/agent-delegations?relationship=<id>` answers the delegation as
it was granted in `relationship`, and what a use of it would be given now in
`passesOn`, which is null when a use would be refused. What was passed on from
it is one page in `onward`, the newest 50 unless `onwardPage` or `per` asks
for another, with `onwardPaging`. Its open `sessions` and the transactions
`waiting` on it are all of them, or one page each, with `sessionsPaging` and
`waitingPaging`, when `sessionsPage`, `waitingPage` or `per` is asked.

On **Directory → Agents → Delegations** the list shows the start of each id,
person, sponsor and operation, and the whole value when you hover over it. The
id is still the link to the delegation's own page, and that page shows every
value whole. Each list on the page moves a page at a time.

### Who grants, and what is recorded

An administrator grants, suspends, resumes and revokes any delegation through
`/admin-api/agent-delegations`. A person does the same with their own on the
portal ([Agent delegations](user-facing-pages.md#agent-delegations)), where the
delegator and the sponsor are always the person who signed in. A person can
resume only what they suspended themselves, and not what an administrator or
the agent's own suspension stopped.

A grant without an expiry is refused. Each grant, suspension, resumption and
revocation is one row of the audit log (`delegation.grant`,
`delegation.suspend`, `delegation.resume`, `delegation.revoke`), with the
delegator, the delegate, the sponsor and the limits, and one entry in the
delegation's `history`, which says who made it and through which door:
`portal`, `management`, or `lifecycle` when the agent or its sponsor changed.
The history keeps the last 16 changes. The audit log keeps them all.

Revoking a delegation revokes every delegation granted under it, and ends the
agent sessions opened on each of them. Every limit
on a child is checked again at use against the parent as it is now. A chain
is at most 64 delegations long. The scopes, the audiences, the resources, the
operations and the agents a delegation names are lists of at most 64 values, of
at most 1024 characters each; a delegation with a longer one is refused.

Revoke and terminate keep the entry. They do not delete it.

Suspending the agent suspends each credential that is active. Expiring
it suspends every credential that is not already revoked. Revoking or
terminating it revokes those credentials. Activating, resuming or
restricting the agent leaves the credentials as they are.

The delegations that name the agent are changed in the same act, and the
change is stored on each one. Suspending or expiring the agent suspends them.
Revoking or terminating it revokes them and every delegation granted under
them, and ends its sessions. Resuming the agent resumes no delegation:
resume each one that should work again. When a sponsor is disabled or
deleted, every delegation naming that sponsor is suspended, and enabling the
sponsor again resumes none.

If the delegations cannot be read or written, the agent is stored in its new
state, but the act answers 503 and says that it is not finished. Do the same
act again to finish it. Suspending a suspended agent is allowed for that
reason. A suspended agent is not resumed until its delegations have been
stored suspended.

The display name, purpose, description, expiry, owner, sponsor and
capability list can be updated while the stored lifecycle is pending,
active, suspended or restricted, including an active agent a reader
already sees as expired. An omitted field stays. An empty display name,
purpose or description clears it. An empty capability list clears it.
An empty owner or sponsor is refused. A capability is a description,
not a permission. A revoked, terminated or stored-expired agent cannot
be updated. Disabling the owner leaves the entry as it is. The owner
can still be replaced, and the agent can still be revoked or
terminated. Reassigning the owner or the sponsor records the previous
principal and the next principal. That act issues nothing. A disabled
person can be replaced by an active person, a group, or an application.

Each change writes an audit row naming who made it: a lifecycle act, a change
of owner or sponsor with both distinguished names, a change of operators, a
credential act, an attestation, and each delegation a lifecycle act changed.

## Owners, sponsors and operators

A person who owns an agent, or is one of its operators, does not need to be
an administrator to manage it. An access token carrying `owner:write` reaches
the acts on that agent, and `owner:read` reads it. A member of a group that
owns the agent counts as an owner.

An agent, a delegation, a platform registration, and an agent host name a person,
a group, or an application by its entry and not by its name. One that is renamed
keeps what it had. When it is deleted, they show a distinguished name that says
who it was and that nobody has, and somebody created later under the same name is
not the owner, the operator, the deputy, or the delegator. An LDAP client reads
these attributes as they are stored: `entryUUID=`, the entry's `entryUUID`, `+`,
and the distinguished name it had. It can write an ordinary distinguished name.
A name that nobody in the directory has is refused, so an owner is added before
the agent. In a service of several cells an LDAP client names a person in the
cell they are homed in; the console, the management API, and SCIM ask that
cell ([People in other cells](#people-in-other-cells)).
A restriction hold is on the person and not on their name, in the same way.

| | Owner | Operator | Administrator |
|---|---|---|---|
| Lifecycle and credential acts, purpose, expiry | yes | yes | yes |
| Change the sponsor, the deputy, the owner or the operators | yes | no | yes |
| Change what it never does, its operation classes or its pause rules | yes | no | yes |
| Quarantine it | yes | yes | yes |
| Run a shutdown drill | yes | no | yes |
| Release it from quarantine, review it | no | no | yes |
| Register an agent, list the register | no | no | yes |

An owner or operator binds an OAuth client only when they own its
application, and binds no certificate or SPIFFE ID. Nobody binds one of this
service's own applications.

### Who may administer an agent is a policy

Every operation on an agent, a host, a hold, a delegation, a session, a
workload-evidence link and a standing approval, and every answer to an
approval, in the management API and in the user portal, is a question to the
realm's `access-control` [XACML](xacml.md) policy. The service sends the facts:
who asks, what they are to the object, the state it is in, and what the change
would write. The rules in the policy decide, and what is not permitted is
refused. To change them, store the policy from its template with other
answers:

| Parameter | Default | What it decides |
|---|---|---|
| `permitAgentAdministration` | `yes` | `no` refuses every one of these operations |
| `ownerAgentActions` | every act but `create`, `releaseQuarantine`, `review` and the approval policy | What an owner or an operator may do to an agent |
| `ownerAgentHostActions` | `read, place, restore, update` | What an owner or an operator of a host may do to it and to the holds on it |
| `operatorProtectedAttributes` | `owner, deputy, sponsor, operators, owners, roles`, and what limits the agent: `forbiddenOperations, forbiddenResources, operationClasses, pauseRules, pauseConditions` | What an operator may not change |
| `agentCredentialRelations` | `self, owner` | Who, besides an administrator, is issued a [credential about an agent](oid4vci.md#credentials-about-agents): the agent itself, its owner, or an `operator` |
| `agentRegistrants` | `publisher` | Whose agents may [register themselves](agent-registration.md): `publisher`, `anyone` or `none` |
| `supervisorAgentActions` | `read, suspend, resume, quarantine, releaseQuarantine, review` | What an [Agent Supervisor](agent-governance.md#the-agent-supervisor) may do to an agent. An act that is not one of these is never given |
| `supervisorDelegationActions` | `read, suspend, resume` | What an Agent Supervisor may do to a delegation |
| `supervisorHoldActions` | `read, place, restore` | What an Agent Supervisor may do about a hold |
| `forbidLiftingOwnHold` | `yes` | Whether a person is refused who lifts the hold on themselves, an administrator included |

An agent, and a token an agent acts with, administers nothing.

**An agent does not change who answers for it.** An agent that was given a
right to write people, groups, and applications, over [SCIM](scim.md) or in the
management API, writes all of them but these:

- its own owner, the owner's deputy, its sponsor (or a person asked to become
  it), and its operators
- whoever may approve what it asks for, on each delegation it acts on that has
  not been revoked or expired: the person the delegation begins with, the
  sponsor, and the
  [backup approver group](agent-approvals.md)
- the owners and operators of the agent host its client runs on, who can lift
  a hold
- its own OAuth client, and the OAuth client of an agent above it in a
  delegation.

A group that is one of these counts with each of its members and each group
nested in it. Creating, changing, disabling, and deleting such an entry is
refused with `403`, and so are changing its members, roles, permissions, or
credentials. This is asked for every agent the token names. No parameter
changes it. While no policy decides, or with `permitAgentAdministration` set
to `no`, an agent writes no person, group, or application.

A client that registered itself, and that an agent holds as a credential, can
read its registration with the registration access token
([RFC 7592](https://www.rfc-editor.org/rfc/rfc7592)). An update or a delete is
refused with `403` and `access_denied`. An administrator, or an owner of the
application, changes it instead.

**An agent does not change what limits agents.** An agent whose client or
person holds Admin Write or `admin:security` uses the management API like any
other caller, except for these. Each is refused with `403` in the agent's own
realm. In any other realm an agent's token is not accepted at all (below):

- the settings its rules are read from, set or reset, alone or among others, for
  the service or on a realm: every setting that begins with `agents.`,
  `attributeSources.`,
  `xacml.`, `conditionalAccess.`, `authzen.`, `risk.`, `roles.`, `admin.`,
  `adminApi.`, `delegation.`, `transactions.`, `scim.agent`, `scim.auth`,
  `scim.scope`, or `portalPages.agent`, and `global.mode`,
  `scim.protectAdministrators`, `oid4vci.agentCredentials`,
  `oauth2.delegatedPermissionsEnforced`, `oauth2.clientAssertionSkewS`,
  `oauth2.clockSkewS`, `oauth2.jwtBearerMaxLifetimeS`, and
  `authn.deviceBoundSessions`
- policies, and what they read: everything under `/admin-api/xacml` (including
  approving an access request), conditional access policies, an application's
  fine-grained policy, a role's eligibility policy, an import of policies,
  attribute sources, risk datasets, an agent's risk, and stored signals
- a role or a group that gives it what it may do, and adding itself to a role
- who administers this service: the console's roster, a role or group that
  gives one of this service's permissions, a person or application that holds
  administrator rights, and this service's own applications
- a revocation it would undo (a token, a session, a credential, or a
  certificate on hold), a reset of every setting at once, and the removal of a
  realm
- who is in a group named by `delegation.protectedGroups`, or in one inside it
- what this service trusts, and its keys: certificate authorities, signing and
  encryption keys (made, imported, exported, rebuilt, or rotated by request),
  federation relationships, claim providers, OpenID Federation, truststores,
  TLS and SPIFFE trust, Kerberos principals and trusts, secret store
  destinations, and running a scheduled job
- what is recorded, and where it goes: the settings for audit, audit export, the
  log level, and security signals, and every audit export destination
- which credentials, clients, and connections are accepted, and how much of
  each: the settings of every protocol and sign-in method (`oauth2.rfc9700`,
  `oauth2.oauth21`, and the FAPI settings among them), of listeners, proxies,
  the edge, and mail, and the operations on listeners, authorization servers,
  token lifetimes, and the sign-in, password, and passkey policies.

**The settings an agent does write** are about how this service looks and what
it is called: every setting that begins with `branding.`, `portal.`,
`portalPages.` (except `portalPages.agent`), or `profilePhoto.`, and the
display names, languages, reminders, and contact addresses of the protocols. An
agent may still issue a certificate for an entry it may write, and revoke one. A
setting that is on no list is refused.

**What an agent does for itself stays open.** An agent may renew its own
certificate over EST, ACME, or SCEP, and update its own OpenID Federation
registration. Neither changes a limit of its own.

**An agent's certificate or SPIFFE ID opens no other door.** A certificate that
is an agent's credential does not bind to the directory with SASL EXTERNAL,
whoever it was issued to, and a SPIFFE ID that is an agent's is no administrator of the
SPIRE Server API, even when `spiffe.adminIds` or a registration entry says so.
An agent approves, denies, and revokes no
[AuthZEN access request](authzen.md), and is issued no token for a person's
account in the portal: a person cannot delegate `account:manage`.

**An agent works in one realm.** A person who administers the default realm
reaches every realm's management API with one token. An agent does not: a token
of an agent of the default realm is answered `401` by every other realm's
management API and reports API, whatever roles the agent holds, and so is one an
agent uses for a person. To have an agent work in another realm, register it
there.

The people, groups, and roles in this list are refused over SCIM and the account
API as well. This rule is built in. It is not part of the access-control
policy, so no parameter, no edited policy, and no setting turns it off, and an
operation it does not know is refused. An administrator makes each of these
changes as before.

**An access-control policy stored before this release** does not hold the rules
about who answers for an agent. The built-in ones are then asked beside it, and
both have to permit, so nothing has to be rebuilt. Store it from the template
again to change the rules about agents.

**When no policy decides**, because the stored one is disabled, does not load,
or `xacml.enforceAccess` is off, these operations are refused in every mode.
An administrator may still read, suspend or revoke an agent, a credential or a
delegation, place a hold, and revoke a standing approval. The console and the
rest of the management API keep [what they do](xacml.md) in that case.

An LDAP client changes none of the attributes that say who owns an agent, what
state it is in, or what a delegation allows, unless it is bound as somebody
with Admin Write, in every mode
([protected fields](ldap.md#protected-fields)).

## Credentials and workload bindings

A credential is a reference recorded on the agent. It is not the agent's id.
The kinds are an OAuth client id, a certificate fingerprint, a SPIFFE ID,
an outside platform's workload, and the agent's own public key. The client id is not the agent id. An
OAuth client credential administers nothing. Once that client id is stored
on an agent, a token for that client does not register an agent or change
one. An application whose client id is stored on no agent is not that
refusal, and a bare username is not an agent. A token whose subject is
`urn:uuid:` plus an agent's id, or whose SPIFFE ID is a credential stored on
an agent, is the same refusal. The client must already be an application in
this realm before its id can be stored. The fingerprint is
`certificate-sha256:` and 64 lowercase hexadecimal digits. This service does
not mint that certificate when it records the reference. The SPIFFE ID must
name a workload, and the reserved `/spire` path is refused. The ID does not
have to exist in the SPIRE registry.

A **public key** (`public-key`) is recorded by its RFC 9278 JWK Thumbprint
URI, `urn:ietf:params:oauth:jwk-thumbprint:sha-256:` and 43 base64url
characters. Send that URI as `ref`, or send the public key itself as a JWK or
as a `PUBLIC KEY` PEM, and Iya-STS records its thumbprint. The key is not
kept. A JWK with a private member, a symmetric key, and anything that is not
a public RSA, EC, OKP or ML-DSA key are refused. A key longer than 1024
characters, such as an ML-DSA key as a PEM, is recorded by its thumbprint URI.

A **workload** is named by an outside platform, by an `issuer` and a
`subject` and no `ref`, and by a `tenant` when that issuer has several. They
are the name together: the same subject under two issuers or two tenants is
two workloads and may be two agents. Each is compared exactly, case included.
Recording one accepts no token from that issuer.

A live reference is unique across the agents of the realm. Revoking it
releases the reference, so it can be recorded again. Rotating revokes
the old reference and records another of the same kind. The agent's id
does not change.

**Of several requests that bind one reference at the same moment, on any
nodes, one does.** Another is told that the reference is bound, or is answered
503 while the first is still being stored, and can be sent again. Where the
nodes cannot settle it, nothing is recorded and the answer is 503. A node that
stops in the middle holds the reference for at most 30 seconds. A reference is
one realm's: the same one in another realm is another.

**Recording an OAuth client ends what the client already holds.** Its access
tokens and refresh tokens are revoked, the ones people signed in to it for
included, because none of them names the agent. A code, a device
request or a backchannel request that is still open is answered like any other
of an agent's client: only with a live delegation from the person. A token
that another node was issuing at that moment is refused when it is presented.
Where the tokens cannot be revoked, the client is not recorded. The audit log
has the number of tokens, under `oauth2.authorization-change-revoked`. The same
happens when SCIM, LDAP or an agent platform records the client. A resource
server that checks a token's signature and never asks this service accepts such
a token until it expires. One that asks only the token status list accepts, for
as long, a token that another node was issuing at that moment, because that
token is not on the list. Introspection refuses both.

**The console asks first.** When you record an OAuth client on an agent's page,
or rotate a credential to another client, the console shows how many live
access and refresh tokens it found and how many people they are for, and
records the client only if you confirm. A client with no tokens is recorded
without a question. The number is a guide: a token issued while the question is
open is revoked too, and a GNAP token that is not a JWT is not counted. When the
number begins with "at least", the client has more records than were read. When
the tokens cannot be counted, the console says so and still asks. A program
reads the same numbers from `POST /admin-api/agents/clientTokens`, with the
scope that recording takes. The management API, SCIM and LDAP record a client
without asking.

The credential starts **active** only when a reader sees the agent as active
or restricted. Otherwise it starts **inactive**. It stays inactive until an
administrator activates that credential, and only once the agent itself is
active or restricted. While the agent is active or restricted, the agent's
page on the console lists each credential that is inactive or suspended above
its tabs, with an **Activate credential** button beside it for a reader who may write.
Resuming the agent does not bring back a suspended credential. An OAuth client whose
credential is inactive, suspended or revoked, or whose agent is not active or
restricted, does not authenticate: the token, authorization, pushed
authorization, device authorization, backchannel authentication and
introspection endpoints refuse it, and so do GNAP and WS-Trust. It may still
revoke a token. Every client id of one application is the same credential. If
the register cannot be read, the client is refused until it can. Suspending
one credential does not suspend the others. Resuming the agent does not make a
suspended credential active again.

An answer says whether the credential is **usable**. Usable means the
credential is active and a reader sees the agent as active or restricted.
Every credential answer also says `authority: false`. The reference is
evidence. It is not a permission. Recording it issues no token.

A workload attestation is recorded against a SPIFFE credential that is
not revoked. The service stores the SHA-256 digest and when the
attestation stops being fresh. It does not store the bytes. The same
digest is refused on every agent, including after that expiry. An agent
holds at most 32 credentials and 32 attestation digests. A full list is
refused. Nothing already stored is dropped. A digest confers no
authority.

An agent with stored attestations is issued a token only while one of them,
on a credential that is not revoked, is still fresh. An agent with none is
issued a token unless `agents.requireAttestation` is on. That setting is off
by default, and only a Security Administrator turns it on or off, in every
realm. When the register or the setting cannot be read, nothing is issued.

In a token exchange an agent may send its workload's JWT-SVID as the
`actor_token`, with the token endpoint as the audience. The SVID must verify,
and its SPIFFE ID must be an active credential of the agent whose client
authenticated. The SVID of another agent, or of a suspended or revoked
credential, is refused. It is evidence only: with no delegation nothing is
issued.

The [agent session](agent-tokens.md#agent-sessions) records which
SPIFFE ID was presented and when the SVID runs out, as `workload` and
`workloadExpiresAt`.
**The agent presents it, not a [downstream delegation actor](downstream-delegation-actors.md)
that acts on its delegation**: the actor token of an exchange is the client
that exchanges. A downstream delegation actor that exchanges the agent's token
opens a session that goes on from the agent's, named in `from`, and rests on
what the agent presented. What that actor presents of itself does not count
as the agent's. The evidence is gone when the SVID runs out, when the
credential is suspended or revoked, and when the agent's session ends. The
agent presents a new SVID by exchanging again in that session. An exchange that
presents none and names no session is not put in a session where one was
presented.

A realm can demand it. The parameter `evidenceClasses` of the
[`agent-authorization`](#the-policy) policy names the classes of operations
that need workload evidence from this run, such as `consequential`. It is
`none` at first. An operation of such a class is refused without evidence, and
a person's approval does not replace it.

- Only a token exchange takes an SVID as the actor. A GNAP or WS-Trust request
  that goes on from an agent's token rests on that agent's evidence, and one
  that begins a run there has none.
- An agent that [runs with nobody present](agent-delegation.md#an-agent-that-runs-with-nobody-present) signs in
  with its own credential and presents no SVID, so such a class is refused it.
- The token is not bound to the SVID's key and carries no `cnf` for it. To bind
  a token to a key its holder must prove, use a [certificate-bound or DPoP-bound token](oauth-security.md).

### How an agent proves which one it is

Several agents can run on one [agent host](#agent-hosts) and share its
application's client, so the client alone does not say which agent is asking.
Each agent proves itself with a credential of its own, in one of four ways:

| Proof | What the agent presents | The credential it must match |
|---|---|---|
| JWT-SVID | its workload's JWT-SVID | an active `spiffe` credential |
| Actor token | an RFC 8693 `actor_token` it signed with its own key | an active `public-key` credential |
| DPoP | a DPoP proof made with its own key (RFC 9449) | an active `public-key` credential |
| Mutual TLS | its own certificate on the TLS connection (RFC 8705) | an active `certificate` credential |

Iya-STS takes the proof only where it names exactly one agent, that agent is
active or restricted, and the credential is active. A suspended, revoked or
rotated credential is refused, and so is the credential of a suspended agent.
The agent must then be on the client's host. A host with exactly one agent and
no proof lets the host's client stand for that agent, as before.

**An actor token** is a JWT with these members:

- In the header: `alg`, an asymmetric algorithm the key allows; `jwk`, the
  agent's public key; and `typ`, if present, `JWT`. A header that names a key
  any other way (`jku`, `x5u`, `x5c`) is refused.
- `iss` and `sub`: both the agent's `urn:uuid:` identifier.
- `aud`: the realm's token endpoint or its issuer, as the realm is configured
  (`global.publicBaseUrl` or `oauth2.issuer`). A realm that sets neither
  accepts no actor token (STS-AGENT-1045).
- `iat` and `exp`, both required. An expired token is refused with no clock
  allowance. `iat` may be at most `oauth2.clockSkewS` ahead, and the token may
  live at most `oauth2.jwtBearerMaxLifetimeS` (300 seconds by default).
- `jti`, required. Each actor token is accepted once: a second use is refused
  (STS-AGENT-1082), on every node.
- No `act`.

```json
{"alg":"ES256","typ":"JWT","jwk":{"kty":"EC","crv":"P-256","x":"…","y":"…"}}
.
{"iss":"urn:uuid:7c0e…","sub":"urn:uuid:7c0e…",
 "aud":"https://sts.example/oauth2/token",
 "iat":1767225600,"exp":1767225720,"jti":"a6f4…"}
```

**A DPoP proof** is checked as any DPoP proof is, and its key must be the
agent's recorded public key. A token issued on it is bound to that key. One
key can serve as the agent's actor-token key and as its DPoP key.

**Mutual TLS** uses the certificate presented on the connection, never one in
a header. Its SHA-256 fingerprint must be the agent's recorded certificate.
The recorded fingerprint is what Iya-STS trusts, so the certificate does not
have to chain to the realm's truststore. It must be within its validity
period, and a certificate refused on revocation is refused.

These checks are the same in development and product mode. The refusals are
STS-AGENT-1080 to STS-AGENT-1087 in the [error codes](error-codes.md).

The token endpoint takes them. An actor token or a JWT-SVID on a token
exchange, a DPoP proof the endpoint has already verified, and the
connection's certificate each name the agent. Two proofs that name different
agents are refused (STS-AGENT-1087), and neither actor token is spent. A key
or a certificate that is not an agent's credential proves nothing. With no
such proof, one agent on the host is still that agent.

`resolveCredential` names the agent a live reference is bound to. A
revoked reference does not resolve. The act does not change the agent.
An OAuth client that was deleted after it was recorded still resolves:
the binding is the reference, not a fresh lookup of the application.

## The management API

`GET /admin-api/agents` lists the register. `q` is a case-insensitive
substring of the id, the display name, the purpose or the description.
`lifecycle` is the lifecycle a reader sees, so `expired` includes an agent
whose expiry is past and `active` does not. An unknown lifecycle matches
nothing. `owner` is a person, a group, or an application, by name or
distinguished name, or else a case-insensitive substring of the stored
owner. `page` past the end is
clamped to the last page. `?agent=<id>` reads one agent.

`POST /admin-api/agents/<action>` is the act. The lifecycle actions are
`create`, `update`, `activate`, `suspend`, `resume`, `restrict`,
`unrestrict`, `expire`, `revoke`, `terminate`, `quarantine` and
`releaseQuarantine`. `askSponsor`, `review` and `runDrill` are described under
[Governance of agents](agent-governance.md), and `registerSchema` under
[What a request must hold](#what-a-request-must-hold). The credential actions are
`issueCredential`, `rotateCredential`, `activateCredential`,
`suspendCredential`, `revokeCredential`, `attestWorkload` and
`resolveCredential`. The caller is the subject of the access token, not a
field of the body. A create ignores an id, a lifecycle and an actor sent
in the body. It also ignores a credential. The
[access-control policy](#who-may-administer-an-agent-is-a-policy) says who may.
As it is built in, an access token without `admin:write`, and without
`owner:write` for an agent its subject owns or operates, is refused on
registration, update, and every lifecycle act, in every mode, and the attempt
is audited. An agent is refused even when it acts for its owner. A request
that presents no token is development's open management API. The
token's client id is read only to see whether it is a stored OAuth
credential of some agent.

The OpenAPI document is the [management API reference](openapi/). A
refusal names what was wrong in `errors` and does not carry an error code.
An operator finds the code on the audit row and in the log. The codes are
listed on [Error codes](error-codes.md).

**The same register over SCIM.** With `scim.agents` on, `/scim/v2/Agents` is a
second door to these acts, under the same rules; see
[SCIM](scim.md#agents). **An agent can hold a credential about itself**, in a
wallet, with `oid4vci.agentCredentials` on; it grants nothing. See
[OpenID4VCI](oid4vci.md#credentials-about-agents). Both are off by default.
A verifiable credential is issued for a person and, separately, for an
agent. The identity credential is about a person. `AgentCredential` and
`DelegationCredential` are about an agent and a delegation to one, and
only when `oid4vci.agentCredentials` is on. They grant nothing. An
identity assertion is not a verifiable credential.

## What an agent may do

An enforcement point, such as a gateway in front of an API, asks
[AuthZEN](authzen.md) about an agent as it asks about a person:

```json
{
  "subject":  { "type": "agent", "id": "urn:uuid:7c0f..." },
  "action":   { "name": "read" },
  "resource": { "type": "api", "id": "https://payroll.example/api" },
  "context":  { "application": "payroll",
                "sts_agent": { "session": "5b1e..." } }
}
```

The subject is the agent's id, its `urn:uuid:` or its distinguished name. The
client id of the agent's own OAuth client names it too. A subject of type
`agent` that is not an agent of the realm is denied once the realm has an
agent.

**A question about an agent's work is decided as the agent's, whoever its
subject is.** A [downstream delegation actor](downstream-delegation-actors.md)
registered as an application only exchanges a token for the agent that names
the actor's client as its actor. When the subject is such an actor (a client,
or its application, that the agent's application lists in
`oauthDownstreamDelegationActor`), or when `context.sts_agent` names a
delegation, a session, a transaction or a client, the question is decided as
the agent of the delegation it names, with that delegation and every hold on
it, and the realm's own policy still decides the subject as well. Name the
delegation or the session in `context.sts_agent`. A question that names
neither, or one of an agent that the actor does not act for, is denied.
A downstream delegation actor counts only while an agent of the realm that has not expired, been
revoked or been terminated (a suspended one included) holds the client whose
application lists it, under a credential that is not revoked. A plain id of a
person's type, such as `user`, with no `context.sts_agent` is decided as that
person.

**Two things have to allow the action**, and then the realm's own policy
decides as it does for everybody:

1. **The delegation.** A live delegation to the agent names the operation and
   the resource. Nothing else can add one: not a capability, not a policy and
   not the request. This rule is a policy built into the service, which nobody
   can edit.
2. **The policy `agent-authorization`** of the realm. It can refuse an action
   that a delegation covers.

**The same two policies decide an agent's tokens**: whether one is issued, with
what in it, whether it is renewed, and whether it is still good each time it
is used, at introspection, at UserInfo and at the service's own APIs. So an
edit of `agent-authorization` that denies an agent stops the tokens it already
holds, and they are good again if the edit is undone before they expire. This
covers token exchange, a person's sign-in to the agent, assertion grants, the
agent's own client credentials, GNAP and WS-Trust. A client that is not an
agent's is not asked about. An agent that asks for its own token acts for
nobody, so it needs no delegation and no host. Its lifecycle, its workload
evidence, its risk and a hold at any host it has still decide. **Once its
sponsor has let it [run with nobody present](agent-delegation.md#an-agent-that-runs-with-nobody-present), it has no
token of its own**: the same request is decided on that delegation, and needs
the host.

The realm reads the rest from its own records: the owner, the sponsor, the
lifecycle, the depth of the delegation, the host and its holds, the execution
session and the risk. A value in the request for one of those is not read. A
record that is missing or cannot be read refuses.

You may ask a remote PEP's edge PDP too. It has the realm's policies and not
its delegations, so it never decides an agent itself: it
[sends the question to the realm](remote-pep.md#questions-about-an-agent-forwarded)
and passes the answer back. When the realm cannot be reached, the answer is a
`403` and never a permit. The same holds for an agent's request to an
application [behind the remote PEP](remote-pep.md#at-protected-and-in-the-reverse-proxy):
the route's policy and the realm must both permit it.

### Which delegation

An agent may work for several people. `context.sts_agent` says which work the
question is about:

| Member | What it names |
|---|---|
| `session` | An agent session of the agent. The question is decided by the delegation of that session |
| `delegation` | A delegation to the agent. The newest live session on it is used |
| `transaction`, `scopes`, `audiences` | The transaction a person approved, when the delegation asks for an approval: the `authorization_details` entry, the scopes and the audiences of the token request. When a downstream delegation actor exchanged the approved token, send those of the token you were shown: the approval is then found by the transaction, for the service the realm names [for that actor](downstream-delegation-actors.md), and answered with a yes once. An answer to the approved token itself is repeated, so carry out each `transaction_id` once |
| `client` | The client whose token you were shown. A hold on a host of that client refuses the question too. It never counts as the agent's own host |

With neither a session nor a delegation, exactly one delegation has to cover
the question. When two do, the answer is a denial, because the work of one
person must not be done with the authority of another. The agent needs a live
session on the delegation. Asking does not open one, and does not spend an
approval.

### The policy

`agent-authorization` is an [XACML](xacml.md) policy in the realm's
repository, written when the realm's first agent is registered. It permits an
active or restricted agent, and denies one whose [risk](#agent-risk) is HIGH.
Edit it on the console like any other policy, or
build it again from the template *Agent authorization (AI agents)*, which can
also bound the depth of a delegation and name operations no agent may do. An
edit decides the next question. **With the policy deleted, disabled or
damaged, every agent is refused.** Its parameter `runsAlone` says which
[classes of operations](agent-governance.md#what-an-agent-may-do-alone) need no
approval, and `evidenceClasses` which need [workload
evidence](#credentials-and-workload-bindings).

A rule reads these attributes. The operation and the resource are the
standard `action-id` and `resource-id`, both strings.

| Attribute | Category | What it holds |
|---|---|---|
| `urn:sts:xacml:agent:owner`, `:sponsor` | subject | A distinguished name |
| `urn:sts:xacml:agent:lifecycle` | subject | `active` or `restricted` |
| `urn:sts:xacml:agent:capability` | subject | The capabilities, which grant nothing |
| `urn:sts:xacml:agent:workload` | subject | The agent's active SPIFFE IDs |
| `urn:sts:xacml:agent:delegation`, `:session` | environment | Their ids |
| `urn:sts:xacml:agent:delegator` | environment | Who granted this delegation |
| `urn:sts:xacml:agent:principal` | environment | Who the chain of delegations begins with |
| `urn:sts:xacml:agent:delegation-depth` | environment | How many delegations the chain has, an integer |
| `urn:sts:xacml:agent:host` | environment | The ids of the hosts the agent runs on |
| `urn:sts:xacml:agent:risk-level` | environment | `LOW`, `MEDIUM` or `HIGH` |
| `urn:sts:xacml:agent:approval` | environment | `not-required` or `approved` |
| `urn:sts:xacml:agent:workload-presented` | environment | The SPIFFE ID presented in this run, while it counts. Empty otherwise |
| `urn:sts:xacml:agent:nobody-present` | environment | Whether the agent acts on a delegation with nobody present, a boolean |

For example, in ALFA, a policy that keeps agents out of one API:

```
namespace example {
    attribute lifecycle { category = subjectCat
        id = "urn:sts:xacml:agent:lifecycle" type = string }
    attribute risk { category = environmentCat
        id = "urn:sts:xacml:agent:risk-level" type = string }
    attribute resource { category = resourceCat
        id = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"
        type = string }
    policy agents {
        apply denyOverrides
        rule noPayroll { deny
            target clause resource == "https://payroll.example/api" }
        rule highRisk { deny target clause risk == "HIGH" }
        rule others { permit target clause lifecycle == "active" }
    }
}
```

Import it under the name `agent-authorization`. A Permit that carries an
obligation is refused, because nothing here could carry the obligation out.

### Why it was decided

The answer names the decision, permitted or denied:

```json
{ "decision": false,
  "context": { "sts_agent": { "decision_id": "0c6a...", "max_age": 0,
    "policy": "agent-authorization", "policy_revision": 4,
    "delegation": "91d2...", "session": "5b1e..." } } }
```

`max_age` is how many seconds the answer may be used again, and it is 0. An
enforcement point that keeps a Permit could go on allowing an agent whose
delegation was revoked, so it asks for each action.

**The answer says when a person can approve the action, and nothing else about
why.** An enforcement point that sends
`"supported_obligations": ["custom"]` in its `context` gets an
[obligation](authzen.md#obligations) beside such a `false`:

```json
{ "decision": false,
  "context": { "sts_agent": { "decision_id": "0c6a..." },
    "obligations": [ { "id": "obligation-1", "type": "custom",
      "properties": {
        "xacml_obligation": "urn:sts:xacml:obligation:agent-approval",
        "authorization_details_type": "agent_transaction",
        "approval": "webauthn",
        "approver": "urn:uuid:7f0e..." } } ] } }
```

| Member | What it says |
|---|---|
| `approval` | How the person approves: `ciba`, or `webauthn` for a passkey or a security key |
| `approver` | Who is asked, as the `sub` of their tokens. Absent when a group is asked |
| `authorization_details_type` | What the token exchange must name for the person to be asked. See [Approving one transaction](#approving-one-transaction) |

The answer is still `false`, and the obligation is not a permission. It is
there only when the approval is all that is missing: the agent's policies and
the realm's own would permit the same question once it is approved, and there
is somebody to ask. It comes from the two rules that ask for an approval: a
delegation that [requires one](#approving-one-transaction), and an operation
whose [class](agent-governance.md#what-an-agent-may-do-alone) an agent may not
run alone. A denial by a rule of your own is final. Each answer of a batch has
its own obligation. A search leaves the result out.

**Every other denial has no reason in it**: there is nothing to do but stop.
The reason is for an administrator.
`GET /admin-api/agent-decisions` reads it: `?id=` is one decision, `?agent=`
and `?session=` are the newest of one agent or one session. A decision holds
the question, the facts, the policy with its revision and the digest of its
text, and the reason. It does not change when the policy does. The
`authzen.decision` row of the audit log has the same id. A permit
that cannot be recorded is answered as an error.

`agents.decisionRetentionDays` says how long a decision is kept: 30 days
unless the realm changes it, and 184 covers any six months.
`agents.decisionsKept` bounds how many the realm holds, 10,000 unless it is
changed. When that removes one before its time, the audit log says so
(`agent.decisions.dropped`) and `retention.droppedEarly` in the answer counts
it. The audit log has a period of its own, `audit.retentionDays`.

## What happened in a run

`GET /admin-api/agent-sessions?session=<id>` answers one agent session
and, in `correlation`, everything recorded about the run it belongs to. The
id is the token's `sessionId`, the audit log's `detail.sessionId` and the
session in an AuthZEN answer.

An agent that hands its token to another agent goes on in a session of that
agent's. `correlation.trail` lists every session of
the run, the first one first, whichever of them was asked for, up to 50.
Each has:

| Member | What it says |
|---|---|
| `agent`, `person`, `sponsor`, `chain` | who acted, for whom, who answers for the agent, and the delegations from this one to the first |
| `audience` | what the session's tokens are for |
| `events` | the tokens issued (by `jti`), the approvals, the risk levels read, the agent hosts, the signals and the end |
| `decisions` | what AuthZEN was asked in the session: the operation, the resource, the answer, the policy with its revision, and the caller's `X-Request-ID` |

A downstream delegation actor that sends the same `X-Request-ID` to AuthZEN and to the tool ties
the decision to the tool call. A signal is a change to the agent (its state,
its risk level, its owner or sponsor), to a delegation or a credential of the
agent's, an approval revoked, or a hold placed or lifted; it is recorded in
each session it is about that has not ended. Tokens are never
recorded: an opaque word or an `access_token=` value is replaced.

## Agent platforms

A **platform** is an outside issuer whose assertions about agents this realm
is to believe. A registration says who is believed and permits nothing by
itself. With none registered, no such assertion is accepted.

A registration is for one of two grants:

| Grant | The assertion names | The registration also needs |
|---|---|---|
| Workload Authorization Grant (`wag`) | One agent of the platform | A sponsor and an agent host |
| Identity Assertion Authorization Grant (`id-jag`) | A person, for an agent's client | The federation relationship whose links say which person that is. On a Resource Authorization Server, that relationship is the one the server configured for the assertion's issuer, not the registration's |

Each one has the issuer, its public keys, and the scopes and audiences its
agents may be given at most. The keys are a JWKS, an https URL of one, or are
found from the metadata the issuer publishes at its own identifier (RFC 8414,
or else OpenID Connect Discovery). The `issuer` in that metadata has to be the
registered one exactly. When one issuer
serves several tenants, each tenant is a registration of its own, told apart
by a claim and its value. The sponsor is a person of the realm. A group cannot
be one.

**Who may present an assertion** is the registration's binding:

| Binding | Who may present an assertion |
|---|---|
| `assertion` | Only the holder of the key the assertion names in `cnf`. A stolen assertion is useless, so choose this where the platform can do it. The console proposes it for a new registration |
| `request` | Whoever proves a key with a DPoP proof or a client certificate. The token is bound to that key. This is what a registration made through `/admin-api` has when it does not say |
| `none` | Anybody, and the token is a bearer token. For a `wag` platform whose agents hold no key |

An assertion that names a key can only be used by its holder, whatever the
binding is.

**Claim rules** let what a `wag` platform says about its agent decide which of
the registration's scopes it gets. Each rule is a claim, the value it has or
lists, the scopes, and the audiences they are for if not all of them:

```json
[
  { "claim": "roles", "value": "reader", "scopes": ["records.read"] },
  { "claim": "roles", "value": "editor", "scopes": ["records.write"],
    "audiences": ["https://records.example.com"] }
]
```

With any rule, a scope no rule allows is not issued, and a grant for which no
rule holds is refused. A rule never adds to what the registration, the
delegation and the policies allow. With none, a platform's claims change
nothing.

A `wag` registration may also create an agent the first time the platform
names it. That is off by default, and needs a limit of 1 to 100 agents
and the operations the new agent's delegation lists.
[Agent tokens](agent-tokens.md#agents-from-an-outside-platform) says what a
request needs.

Only a **Security Administrator** registers, changes, suspends, resumes or
removes a platform: on **Directory → Agents → Platforms**, or with
`/admin-api/agent-platforms` and the `admin:security` scope. The grant, the
issuer and the tenant of a registration cannot be changed. A suspended
registration matches no assertion. Registering, changing or resuming a `wag`
registration is refused while its sponsor is not a person who can sign in. The
page lists the registrations a page at a time; `GET /admin-api/agent-platforms`
answers all of them, or one page with `paging` when `q`, `page` or `per` is
asked.

## Agent hosts

An agent host is where an agent's client runs: an agent runtime, a laptop
fleet, a build system. A downstream delegation actor the agent's delegation
is presented through is not its host. One registered as an application only
has no host; one registered as an agent, such as another AI agent, has a
host of its own.
**An agent whose host is not known is refused.**

**Every host names one application**, the same application object every
protocol uses, by its identifier. The host is found from that application:
the OAuth client that asks for the token belongs to an application, and
exactly one host in the realm has to name it. A client whose application is
on no host, or a client id two applications register with a host each, is an
agent with no host, and no token is issued about it.

**An agent that uses only GNAP is found the same way, through its
application's identifier.** A GNAP client is an application with an
identifier and a GNAP instance identifier (`gnapInstanceId`), and it need
register no OAuth client id. An agent's credential names it by the
application's identifier (an `oauth-client` credential whose `ref` is the
identifier), and the host that names that application is the agent's. A
GNAP request is placed on the host by any name its client goes by: the
application's identifier, its instance identifier, or a client id it
registers. A name that two applications answer to, as an identifier, an
instance identifier or a client id, which can only be one written before
the rule below, puts the agent on both hosts, as a client id two
applications register does: a hold at either stops it, and no token that
needs its one host is issued. The same hosts decide who the
host's own Agent Supervisors supervise. The same is asked of an
AuthZEN evaluation whose subject is an agent. In the console, the **Runs on**
row of the agent's page names its host, or says that none is registered and
leads to [the page that registers one](#registering-a-host--adminagent-hostsnew).

**An application's names are its own.** A write that gives an application
an identifier, an instance identifier or a client id that another
application in the realm already goes by, as any of the three, is refused
(`STS-AGENT-1030`), at every door, and an application entry is always a
direct child of `ou=applications`: an LDAP add, modify or rename that puts
an identifier, an instance identifier or a client id on an entry below one
is refused (`namingViolation`, `STS-AGENT-1034`). The doors are the console, `/admin-api`, an LDIF
import, an LDAP add, modify or rename (`constraintViolation`), and an OpenID
Federation registration. An application's client id may be its own
identifier. **Two applications can rarely share one OAuth client id now**:
the first application to hold a client id is usually named by it (a
registration, or a create from the console), so a second application that
lists it is refused as naming the first one's identifier. Give each
application a client id of its own. A name two applications
shared before this rule is not taken from either, and does not stop their
other changes. Where whether another application goes by the name cannot be
read, the write is refused too (`STS-AGENT-1031`). Two writes that give one
name to two applications at once, on two nodes, cannot both succeed.

**On a host that names Agent Supervisors of its own, an application's names
are a Security Administrator's to change.** Adding or removing an instance
identifier or a client id, or renaming the identifier, moves agents onto or
off that host, so on an application such a host names it is a Security
Administrator's act. A host keeps naming an application after it is deleted,
so deleting an application such a host names, and creating or importing an
application with an identifier or client id such a host names, are treated
the same way.

**Under [two-person approval](admin-console.md#two-person-approval) these
acts are refused, not held**, on the console and `/admin-api`
(`STS-AGENT-1047`) and over LDAP (`STS-AGENT-1032`), wherever another
administrator could decide them. The delete is refused too. Change the host first: take its Agent Supervisors and operation classes
away, or name another application on it, which under two-person approval
a second administrator approves; then make the change, and give the host
its rules back. Where nobody else could decide, the act runs, as
any act two-person approval would hold does.

**Restoring or moving a realm whose applications share names.** A realm
written before this rule may hold two applications that answer to one name.
Both keep working where they are. But importing both into a fresh realm,
from their LDIF exports or over LDAP, is refused at the second one
(`STS-AGENT-1030`). Before you export, find the pairs. The service's log records
a client id that two applications register (`STS-REG-0026`), and the second
import's refusal names the application that already holds the name. For
each pair, take the name off the application that should not answer to it,
or give one application a name of its own, then import again. An agent
whose credential names the old name must then be given the new one.

`POST /admin-api/agent-hosts/create` makes one. It takes a `displayName`,
`owners` and `application`, and optionally `operators`, `roles`,
`spiffeIds`, `supervisors`, the host's
[own Agent Supervisors](agent-governance.md#a-hosts-own-agent-supervisors), and
`operationClasses`, the host's
[own operation classes](agent-governance.md#a-hosts-own-operation-classes),
which a Security Administrator names. In place of `application` it takes a `clientId`, and the host
names the one application that registers that client id; a client id no
application registers, or two do, is refused. The application has to be in
the realm's register.
An owner or an operator is a person or a group in the realm's directory, by
name or distinguished name. `update` changes them, and the last owner cannot
be removed. `delete` removes the host, its sessions and its holds. All
three need `admin:write` and are audited. A host's owners and operators who
are not administrators work in the user portal. An owner, or a member of a
group that owns the host, changes its owners and operators there, and sees its
roles. The owner changes the roles through `POST /account-api/agent-hosts/host`.
An operator sees the host and changes none of the three. An application belongs
to one host: a second host that names it is refused, on any node, and so is one
that names it at the same moment. The application can be named again once its
host lets go of it or is deleted.

**A host made before every host named an application** keeps working by its
client id. It shows the client id where the application would be, and its next
change names an application: the one that registers its client id, where
exactly one does, or the one the change names.

`GET /admin-api/agent-hosts` answers a page of the hosts with their session
counters: `live` now, and `unique` over the host's life. A page has 50 rows
unless `per` asks for another number, 300 at most, and `page` is which one.
`q` finds a host by the beginnings of words of its name, its application or
its client id, all of which have to match, or by its whole id. It does not
find the middle of a word.

`?host=<id>` is one host, with a page of its live `sessions` and one of the
`agents` that run on it: those that name it, those with an active or
suspended credential of the host's client, and those of an outside platform
registered to run there.
`sessionsPage` and `agentsPage` choose the page. `agents` is `null` when they
could not be read, which is not the same as none. The `id` of a session is
what `end-session` takes. It is no token and opens nothing.

In the answer of `GET /admin-api/agents?agent=<id>`, `hosts` says where that
agent runs: one row for each such credential, with the hosts registered for
it, and one for each host it names whose application it acts as. An empty list in a row means that no host is registered. `null` means that
it could not be read.

A realm holds at most 1000 hosts.

### An agent names its host

**Set the application on the host, and leave the agent's own OAuth client
out unless the agent needs an application of its own.** An agent's `host`
names the hosts it runs on, by host id, on `create` and `update` in
`/admin-api/agents`, on the console's agent form, and in SCIM's agent
extension. At most 16 are named. A host that is not in the realm, a
host of another realm among them, is refused (STS-AGENT-1060), and so is an
id longer than 128 characters. Leaving `host` out of an update keeps the
hosts the agent names; an empty list takes them all off.

- **An agent that names a host and has no OAuth client and no outside
  platform's workload of its own acts as the host's application.** The
  host's client ids are the agent's, for every door that asks which agent a
  client is: the token endpoint, token exchange, the identity assertion and
  workload grants, GNAP, WS-Trust, the renewal of an agent's token,
  introspection, an AuthZEN subject and the external authorization check.
  It is asked the same delegation and audience questions as a bound
  client, and its tokens name it the same way.
- **The one agent on a host is that host's client.** With two or more
  agents acting as the host's application, a request with no proof of which
  agent it is, is refused (STS-AGENT-1039), and each agent proves itself
  with a JWT-SVID of its own SPIFFE credential.
- **An agent with an OAuth client of its own uses that application**, and
  the host it names is still its host. Its own client may be of any
  application in the realm, one no host names included. It is how agents
  on one host get different delegated permissions: each that needs its own
  has its own application, and the others act as the host's. Such an agent
  is not counted among the host's client's agents.
- **A client of its own that is suspended or revoked is still its own**:
  the agent does not fall back to the host's application, which could do
  more. Its own client then may not act (STS-AGENT-1061).
- **Suspending an agent that acts as its host's application** stops it at
  every one of those doors (STS-AGENT-0302), and stops nobody else. There
  is no credential of its own to suspend; take the host off the agent, or
  disable the host's application, to stop it otherwise.
- **An agent stored before agents named hosts** keeps working as it did: it
  is on the host its own client's application is named by.

Naming a host is judged as binding the host's application to the agent: an
owner or an operator of the agent may name a host only where they could
bind its application. When a host's client becomes an agent's this way, what
it was issued as an ordinary client is revoked, as for a client bound to an
agent. **Pointing a host at another application while agents act as its
application is the same question for each of them**, so a host's owner may
not widen what an agent may do by moving its host; an administrator may.
Where whether they may cannot be read, the host is not changed
(STS-AGENT-1062).

Several writes to agents that name one host, on any nodes, are each kept:
the hosts an agent names are merged by value, and an agent is found under a
host from an index, never by reading every agent.

### Host sessions

**A session opens when the host's own OAuth client authenticates**, by any
method the client may use: a secret, a signed assertion, a client
certificate, GNAP's key proof, or a WS-Trust credential in product mode. A
client registered as public opens one with the device grant, where the
person who approves the device is who authenticates. Nothing else a
request says opens one, and no `/admin-api` operation does.

There is one session for each grant. A refresh continues it. It ends when
its refresh token expires or is revoked. A grant with no refresh token ends
a day after it was last used, or when its token is revoked. A host that
exchanges other people's tokens works in the session it used last.
`end-session` ends one, and revokes the refresh token and the access tokens
it rests on. A host has at most 1000 live sessions: one more ends the one
used longest ago. The last 5000 are kept, and `unique` counts them all.

## Agent risk

Every decision about an agent reads its risk level: when a token is issued,
renewed or used, and at an AuthZEN evaluation. The level comes from scores this
service holds. **A request cannot state one.** A score of 3 is MEDIUM and one
of 10 is HIGH, by the same two settings as a person's
(`risk.mediumScorePercent`, `risk.highScorePercent`).

| Who scores | When |
|---|---|
| This service (`service`) | A credential of the agent is refused, or an agent session opens. It uses the realm's risk factors: the lists the agent's address is on, five refusals of the agent in an hour, and refused passwords from its network. Seeing nothing is not a score. `risk.assessSignIns` turns it off |
| A federation partner (`federation:…`) | [Its event](#what-a-partner-reports) says that the level changed there |
| An administrator (`administrator`) | `POST /admin-api/agent-risk/assess`, `{"agent": "…", "score": 10, "reason": "…"}` |

Refused credentials alone make an agent MEDIUM and never HIGH with the shipped
factors. Anybody who knows a client id can cause them.

The newest score of each source counts, of a partner the highest, and the highest of these is the level.
A score by an administrator replaces everything before it, and later ones count
again. A score does not lapse. An agent keeps about 128.

`GET /admin-api/agent-risk?agent=` shows the level, the mark below and the
scores. Each has an id, which is also on the audit row of the decision, in
`GET /admin-api/agent-decisions`, and in the record of the session.

### What a level does

The policy `agent-authorization` says. Its template has two fields:

| Field | What it does | Default |
|---|---|---|
| `refuseRisk` | The levels at which the agent is refused | `HIGH` |
| `endSessionRisk` | The levels at which its agent sessions end | `none` |

An agent that is refused can go on with the same token once its level is lower.
A session that has ended does not come back, and every token issued in it stays
refused. Sessions are ended when a score is recorded, not when the policy is
edited. A low level never permits what a policy or a missing delegation
refuses.

### An agent nobody has scored

`agents.unassessedRisk` says what it counts as: `LOW`, which is the default,
`MEDIUM`, `HIGH` or `refuse`. With `refuse` the agent is refused until somebody
has scored it. One agent can have its own:

```
POST /admin-api/agents/setUnassessedRisk
{"id": "…", "risk": "MEDIUM"}
```

An empty `risk` or `default` gives it back to the realm. Only a Security
Administrator changes the setting or an agent's own, and both changes are
audited. Neither applies when the records cannot be read: the agent is then
refused.

### A compromised agent

`POST /admin-api/agent-risk/compromise` marks an agent as compromised and
suspends it, as a partner's [signal](#telling-others-shared-signals) does. It
is issued nothing, and none of its tokens is accepted, whatever its score and
whatever the realm's policy says. **Resuming the agent does not take the mark
off**, and neither does a low score. `POST
/admin-api/agent-risk/clearCompromise` does, and changes nothing else: an agent
that is suspended stays suspended.

An administrator scores an agent and marks one. **Only a Security Administrator
takes a mark off.** The realm's `access-control` policy decides both, and each
is audited. An owner or an operator cannot, and an agent never can.
**Directory → Agents → Risk** (`/admin/agent-risk`) lists the agents that are
marked, a page at a time, and shows one agent's level with the acts. `GET
/admin-api/agent-risk` with no `agent` answers the newest 200 that are marked,
or one page of them with `paging` when `page` or `per` is asked.

The mark is kept on the agent's entry (`stsAgentCompromised`), so it survives a
restart wherever the directory does. The scores survive one in product mode. A
development realm forgets them, as it forgets the tokens it issued, and an
agent nobody has scored counts as `agents.unassessedRisk` says.

### What a partner reports

A federation partner whose signals this realm receives may send CAEP
`risk-level-change` with the agent as its subject. A verified one counts as one
more score, from `federation:` and the relationship, at the realm's own line
for that level. **It can raise the agent's level and never lowers it**: a
partner's later `LOW` changes nothing, and neither does a level below
`agents.unassessedRisk` for an agent that nobody here has assessed. A score by
an administrator replaces it. The `signal-response` policy decides whether it is
taken, by its rule *Events that raise the risk of an AI agent*, and a realm
that saved its own copy of that policy before 1.3.0 has no such rule.
**XACML → Policies** says so beside the policy, until it is created from the
template again.

## Agent metrics

`GET /admin-api/metrics` has the realm's agent figures in `agents`, and
**Metrics → Agents** in the console draws the same ones. They are counters,
kept as the service's other counters are. They decide nothing.

- `unique` is how many different agents the service has seen. An agent
  counts once, and still counts after it is revoked, terminated or deleted.
- `present` is how many have not ended: not revoked, not terminated, not
  expired. `peakPresent` is the highest it has been.
- `registered` and `destroyed`, agent sessions started and ended,
  delegations recorded and revoked, tokens issued and refused,
  authentications accepted and refused, access evaluations permitted and
  denied, approvals requested and spent, and risk decisions.
- `hostSessions` lists the 200 newest host sessions, each with its own
  figures. They stay after the session ends, and a later session does not
  reset them.

Only an agent is counted. A client id, a person and any other workload are
not.

## Restriction holds

A hold stops the agents acting for one person on one host. It is not a
lifecycle: another person's agents on that host, and the same person's
agents on another host, carry on.

`POST /admin-api/agent-holds/place` takes `userId` and `hostId`, and holds
every agent acting for that person there. The person has to be in the realm's
directory and the host in its register. From the moment it is answered, a
request for a token is refused by every process and every node, and a token
the agent already holds is not active. It is active again once the hold is
lifted, if it has not expired. A hold on any host of the agent stops it.
**The hosts of an agent include every host it was issued a token on, and
every host its client ids and platforms were on before they moved**, so a
hold there still stops it after its application is deleted or renamed,
after its client id is taken off the application, after its GNAP instance
identifier is removed or changed, after its host names
another application, or after a platform names another host or is removed,
whether the hold was placed before or after that change. Where that cannot
be recorded, the change is refused (`STS-AGENT-1006`, `STS-AGENT-1007`), at
`/admin-api`, in the console and over LDAP alike. A deleted host that holds
nobody leaves that record an hour after it is first seen gone.
**A hold also stops every agent below it on its delegation chain**, for the
same person, wherever that agent runs: a downstream delegation actor
registered as an agent below the calling agent's delegation, and the token it already holds, are
stopped with the calling agent. The chain is the one the realm stored for the
delegation a token was issued on, never one a request presents. Every host
the agent above has a credential for counts, whatever that credential's
status. So while a revoked client ref of one agent stands, and the same
client is bound to another agent, a hold at the other agent's host also stops
every chain through the first. An agent above it that is marked as
compromised stops it too. **A host with a hold in force at it, for anybody,
is not deleted, and is not given another application or client id**
(`STS-AGENT-0988`, `STS-AGENT-0989`), at `/admin-api` and in the console
alike; once every hold at it is lifted, it may be. A hold placed at the
moment its host is deleted stays in force and is lifted where it stands.
`restore` takes the `holdId` and lifts that hold, whose `status` is then
`cleared`. A hold already lifted is refused, and of several such requests at
once one succeeds. `check` answers whether an agent may proceed on the host
in `hostId`, or on the host of the hold in `holdId`, and not both; a check that
names no user is refused while anybody is held on that host, and so is one
that names a user the directory cannot identify.

`place` and `restore` take a `reason`, one line of at most 1024 characters. It
is kept on the hold and in the audit log, as the words of whoever gave it.

`GET /admin-api/agent-holds` lists the holds, held ones first, by `host`,
`person` and `state`. **A hold is never on an agent, a delegation or a
platform.** `agent`, `delegation` and `platform` answer the holds at the hosts
these run on, and those hosts. The answer says which holds the caller may
lift and where they may place one.

**Directory → Agents → Holds** in the console is that list, and it places and
lifts holds. The page of an agent, of a delegation and of a platform leads
to it. A hold leaves alone what the same agents do for somebody else, or on
another host. To stop more, suspend the
[delegation](agent-delegation.md#in-the-console), suspend or quarantine the
agent, or suspend the [platform](#agent-platforms).

An administrator places and lifts holds. So does an
[Agent Supervisor](agent-governance.md#the-agent-supervisor) in the user
portal. So does an owner or an operator
of that host, with a token that carries `owner:write`, on that host alone; an
administrator can take this away with the `ownerAgentHostActions` parameter
of the access-control policy. An agent never does, whatever its token
carries. The person held cannot lift the hold on themselves, an
administrator included; another administrator or operator does.

A hold stops standing approvals from being used and removes none of them. The
answer lists the ones the person has on that host, or `null` when they cannot
be read.

The person and the host's Agent Supervisors (its
[own](agent-governance.md#a-hosts-own-agent-supervisors), or else the
realm's), or every administrator where there are none, are told when a hold is placed and when it is lifted, by mail and under **Agent notifications** on the
portal. Placing a hold that is already in place, and a refused request to lift
one, tell nobody. A message that cannot be sent is recorded in the audit log
as `agent.notice.failed` and does not undo the hold. A notice is kept for 90
days, and a person keeps their newest 200. At most 100 supervisors or
administrators are told of one hold.

A realm holds at most 10000 holds. Lifted ones make room for new ones. When
every one is still held, a new hold is refused until somebody lifts one: a
hold is never lifted to make room.

## The workload-evidence link

A person who knows what runs behind an agent's SPIFFE credential can say so
from a mailed link, instead of an administrator recording it with
`attestWorkload`. Both store the same record: the SHA-256 digest, the
credential, when it was presented and when it expires. The text is not kept,
and the digest confers no authority.

`POST /admin-api/agent-evidence/offer` takes the `agentId` and an
`addresseeDn`, and mails the link. The person has to be the agent's owner
or in the group that owns it, one of its operators, or an administrator of
the realm, and the message goes to the address their directory entry holds.
The agent needs a SPIFFE credential that is not revoked. An address, a
digest or a text on the request is refused. The answer is the offer's id and
its expiry. No operation returns the link's token: it is in the message, and
the service keeps its hash. Only an administrator, or the agent's owner or
an operator, may offer one. The offer is in the audit log.

The link opens the portal ([The workload-evidence page](user-facing-pages.md#the-workload-evidence-page)). It does not sign
the person in: they sign in as themselves, and have to be the person it was
sent to and still the agent's owner, an operator or an administrator. The
link works once and for fifteen minutes by the server's clock. Evidence that
is refused, such as text that was recorded before, does not use it up.

The realm needs a mail transport ([Mail](mail.md)). Without one, the offer is
refused.

## Telling others: Shared Signals

What happens to an agent is sent over [Shared Signals](shared-signals.md), on
the streams of the realm, like any other CAEP or RISC event: the same
delivery, retries and stream settings.

| What happened | Event |
|---|---|
| a credential was issued, activated, suspended, rotated or revoked | CAEP `credential-change` |
| an agent session ended | CAEP `session-revoked` |
| the agent's risk level changed, by a score, by what a partner reported, or by a new `risk` of its own for as long as nobody has scored it | CAEP `risk-level-change`, with `principal` `AGENT` |
| the agent's lifecycle changed | `agent-status-changed`, with `current_status` and `previous_status` |
| the owner or the sponsor changed | `agent-ownership-changed`, with `role`. It does not name the person |
| a delegation was granted, suspended, resumed or revoked | `agent-delegation-changed`, with `delegation_id` and `change` |
| a hold was placed or lifted | `agent-hold-changed`, with `hold_id` and `change`, `placed` or `restored` |
| an approval was withdrawn, or a standing approval revoked | `agent-approval-revoked`, with `approval_id` |
| the agent's runtime was reported compromised, also when the agent was already stopped; a second report of the same is not sent | `agent-runtime-compromised` |

The types that are not CAEP's are this service's own, and start with
`urn:iya:sts:secevent:event-type:`. A receiver that does not know one ignores
it. `caep.autoEmit` and `caep.autoEmitTypes` apply to the CAEP ones.

**The subject** is a complex subject whose `agent` is
`{ "format": "uri", "uri": "urn:uuid:<agent id>" }`. An ended session adds
`session`. A hold's subject is the `user` and the `agent_host` instead. A
reason an administrator typed is never sent. CAEP has no level for `refuse`, so
an agent that is refused until somebody has scored it is sent as `HIGH`.

**A change of `agents.unassessedRisk` sends nothing.** It can move the level of
every agent in the realm that nobody has scored, and one event for each would
push other events out of the streams, which keep `ssf.maxQueuedEvents` each.
The same holds for `risk.mediumScorePercent` and `risk.highScorePercent`. The
new level is what the next decision about each agent reads.

**An application's own stream** receives an event about an agent when the
application is the agent's OAuth client, or when a delegation to the agent
names the application's audience or resource. It receives a hold when it is
the client of that host, or what a delegation of the held person is for. A
person's own stream receives none of these.

**A partner can report an agent compromised.** A federation partner whose
signals this realm receives may send `agent-runtime-compromised` with the
agent as its subject. A verified one suspends the agent and marks it
compromised, and the audit row names the partner. An agent that is marked is
given no token, and resuming it does not remove the mark. The `signal-response` policy decides this, by its rule
*Events that suspend an AI agent*, so it can be turned off. A realm that saved
its own copy of that policy before 1.3.0 has no such rule until the policy is
created from the template again, and **XACML → Policies** says so. A development realm only records the event
unless `ssf.actOnSignalsInDevelopment` is on.

**An event decides nothing.** The register is read at every use. When a
stream is paused, full or missing, a suspended agent, a revoked delegation or
an ended session is refused all the same, at the token endpoint and by
AuthZEN. A stream keeps
`ssf.maxQueuedEvents` events for a receiver that does not read them, and drops
the oldest after that.

**A downstream delegation actor or a service that acts on an event refuses
the tokens it already has**: those issued up to the event's `event_timestamp`, or the `iat` of the
Security Event Token where there is none. That comparison alone is not enough:

- Both times are whole seconds, so a token of the same second is refused too.
- A token can be issued just after the event although it was decided just
  before, and the clocks of two nodes differ. Refuse what is newer than the
  event by no more than the clock difference you allow, or ask
  [introspection](oauth-oidc.md#introspection-and-revocation) about it.
- Compare each token by its own `iat`. An agent has one for each audience, and
  they are not issued together.
- Events can arrive late and out of order. The newest one about an agent, a
  delegation, a session or a hold counts, not the last to arrive.

Introspection answers what the register says now, so a party that asks it at
each use needs no event.

## Across a cluster

Hosts, their sessions, holds and evidence links are shared by every
process and node of a cell, and in product mode they are kept across a
restart. In a deployment of several cells, hosts and holds are kept in the
global tier, so a hold placed in one cell stops the agent in all of them.

### People in other cells

An agent can be owned, sponsored, operated, or used by somebody who is homed in
another cell. A person's entry is only in the cell they are homed in, so any
other cell asks that cell when it checks the agent. It asks once for a request,
also when a page lists many agents, and it does not keep the answer for the
next one. Somebody who is disabled, or who is taken out of a group, at home has
no more rights in the other cells from their next request on.

* **What is asked.** Whether the person's account is enabled, and which of their
  groups count: the groups that carry a role, that grant a right on agents, or
  that own or operate an agent or a host. No attribute and no credential.
* **The transfer rules apply.** A cell in another jurisdiction is told only
  where the realm lists the transfer, for example `ca>us` in
  `cells.permittedTransfers`, or where its own issuance policy allows it.
* **When the home cell does not answer**, or its rules forbid the answer, the
  request is refused as unavailable (HTTP 503) and can be sent again. Nobody is
  reported as unknown for that reason. An audit record names the cause:
  `STS-CELL-0219` for a cell that did not answer, and `STS-CELL-0220` for a
  transfer that is not permitted. An agent can still be stopped by an
  administrator who is homed in the cell that is asked.

**Approvals.** A transaction that waits for a person stays in the cell the agent
asked in, and the person answers it from the portal of their own cell. How that
looks, and what the transfer rules change, is in
[Agent approvals](agent-approvals.md#in-a-service-of-several-regions).

**A transaction is one in the whole realm.** A transaction of a delegation is
asked for once, approved once, and used for one token, whichever cells the agent
asks in and however many tokens it asks with. The cells share a record of which
transactions were asked for. It names the cell that has the request and holds
digests, not what the transaction says.

* **The same transaction in a second cell** is refused with `invalid_request`
  (`STS-AGENT-0585`), also after it was used. The refusal changes nothing: the
  request still waits, or is still approved, in the first cell. The
  `error_description` says what to do: send the request again where it was first
  asked for, or start a new transaction with another `transaction_id`.
* **The same `transaction_id` with other contents** is refused as a mismatch
  (`STS-AGENT-0491`) in every cell. An agent that has another agent session
  in the second cell gets this answer too, because the session is part of what a
  person approves.
* **When the shared record cannot be read or written**, nobody is asked and
  nothing is issued. The answer is `temporarily_unavailable` (HTTP 503) with
  `STS-AGENT-0496`, and the same request can be sent again. A GNAP client gets
  `request_denied` with HTTP 503 and can continue its grant.
* **A standing approval** is used only in the cell where the person gave it. Its
  runs are counted in the shared record, and a transaction that one of them was
  used for is used in every cell.

When two people act on one agent at the same moment in different processes,
the more severe act stands: a revocation or a suspension is never undone by
a resume that raced it, and a credential recorded or activated meanwhile
follows the agent. Every credential, attestation, operator and capability
either of them added is kept. Resuming the agent afterwards works as usual.

## The console

**Directory → Agents** is one page with a tab for the agents, their hosts, their
delegations, the holds, the platforms, the standing approvals, the risk and
the accountability record. Each tab has an address of its own, such as
`/admin/agent-holds`, so a link to one opens it.

The first tab draws the list and, with `?agent=<id>`, one agent, with tabs for
its overview, its people, its credentials, what it may do, its schemas,
stopping and reviewing it, and its sessions and audit trail.
The filter is a GET. Update, each lifecycle act, and the
credential acts are posted on the page. One agent shows its governance, its
credentials, its attestation digests, its
[schemas](#what-a-request-must-hold) and its newest sessions, with a link to
its [delegations](agent-delegation.md#in-the-console) and the forms for what
binds it, a request for a new sponsor, the quarantine, a review and a shutdown
drill. **The drill stops a live agent**, and the page says so before the button.
**Accountability** is the
[accountability record](agent-governance.md#the-accountability-record). A reader who may not write sees the list
and the agent, and no form.

### Registering an agent — `/admin/agents/new`

**New agent**, above the list, opens the page. The **owner** and the
**sponsor** are required and are marked. The operators, the deputy, the
display name, the purpose, the description and the expiry can wait. The agent
starts [pending](#lifecycle), and the page opens it. `GET
/admin-api/agents/new` answers the same fields, each with whether the create
refuses without it, and the create is `POST /admin-api/agents/create`.

### Agent hosts in the console

**Directory → Agents → Hosts** (`/admin/agent-hosts`) lists the hosts, with a
search, and says of each whether it reports: a session of its client is live,
one was, or none has been opened yet. The page of one host has a tab for its
settings and its own operation classes, the agents that run on it, its live
sessions, its owners, operators and Agent Supervisors, and its removal.

**End** ends one session and revokes the tokens issued in it. **Delete the
host** ends all of them and removes the holds at the host, and its agents are
issued nothing until another host has their client. The button waits for a box
to be ticked. A reader who may not write sees the hosts and no form.

### Registering a host — `/admin/agent-hosts/new`

**New agent host**, above the list, opens the page. The **name** and one
**owner** and the **application** are required. The operators, the
supervisors, the SPIFFE IDs and the roles can wait. The page of an agent whose host is not registered
leads here with its client filled in as the application, and the search
beside the field finds the application when it is named otherwise. `GET /admin-api/agent-hosts/new` answers the same fields,
each with whether the create refuses without it, and the create is `POST
/admin-api/agent-hosts/create`.

### Choosing the people

Every field that names somebody has a search, on this page, on the agent's
own, on an agent host's and on an outside platform's. Type part of a name and press **Find**. The results come five at a time,
and **Use** or **Add** puts one in the field. Nothing is written until the
form is saved.

| Field | Who it can name |
|---|---|
| Owner | One person, one group or one application |
| Sponsor, deputy | One person |
| Operators | People and groups |
| Owners of a host | People and groups |

A name that is not in the directory any more is shown with a note, and stays
until another is chosen.

## Approving one transaction

An operation whose [class](agent-governance.md#what-an-agent-may-do-alone) needs
an approval, and every operation of a delegation whose `approval` is `ciba` or
`webauthn`, is issued nothing until a person has approved the one transaction
the agent names. `ciba` is the name of
the kind only: the realm's CIBA setting does not matter.

**The agent names the transaction in its token exchange**, as the one entry
of `authorization_details` (RFC 9396):

```json
[{ "type": "agent_transaction", "transaction_id": "cleanup-4711",
   "actions": ["delete_record"],
   "identifier": "https://crm.example/records/4711",
   "details": { "name": "Acme Ltd", "reason": "Duplicate" } }]
```

| Member | |
|---|---|
| `transaction_id` | Required. The agent's own id, up to 128 characters |
| `actions` | Required. The operation: a list of exactly one, up to 128 characters |
| `identifier` | Required. The resource it acts on, up to 512 characters |
| `details` | Up to 10 names, each with a text of up to 256 characters. The person sees them exactly as sent. A consequential operation that is no payment has to say why, in `reason`; see [the schemas](#what-a-request-must-hold) |
| `payee`, `amount`, `currency` | For a payment, all three. The amount is a decimal number in a string |

`actions` and `identifier` are RFC 9396's own common members, with its
meaning. Its `locations` and `datatypes` are not used: where the token is good
is its audience. A payment looks like this:

```json
[{ "type": "agent_transaction", "transaction_id": "invoice-4711",
   "actions": ["pay"], "identifier": "https://bank.example/accounts/1",
   "payee": "Acme Ltd", "amount": "125.00", "currency": "EUR" }]
```

No other member is accepted, and a detail cannot be named `payee`, `amount` or
`currency`.

**The operation and the resource must be the delegation's.** Where it lists
operations, the operation is one of them. Where it lists resources, the
resource is one of them, or an address under one that is an address. A list a
delegation was made without is that of the delegation above it. Anything else
is refused before anybody is asked. No claim of the subject token is an approval, or names one. The
type is accepted in a token exchange for an access token and nowhere else.

**The answer of the token endpoint says where the transaction stands.** The
agent repeats the same request until it is answered.

| `error` | Meaning |
|---|---|
| `authorization_pending` | Somebody was asked, and has not answered |
| `access_denied` | It was denied, or its approval was withdrawn |
| `expired_token` | Nobody answered in time, or the approval was not used in time |
| `invalid_grant` | The approval was already spent |
| `invalid_authorization_details` | A transaction that is not whole, that the delegation does not cover, or that is not what [its schema](#what-a-request-must-hold) says |
| `invalid_request` | No transaction, one that differs from what was asked, nobody to ask, an agent that may not act, a transaction that [another cell has](#people-in-other-cells), or one that holds [as many schema versions as it can](#limits) |
| `temporarily_unavailable` (503) | It could not be read whether the transaction was already used, or the schemas could not be read. Nothing was issued or used up, and the same request can be sent again |

**An approval covers what the person saw and nothing else**: the agent, the
delegation, the agent session, the scopes, the audiences and every member
of the transaction. The same `transaction_id` under the same delegation with
anything changed is refused, and nobody is asked again. A `transaction_id` can
be asked about again a day after its request expired, and not before, also
when it was denied.

**An approval is spent once**, on one access token that carries the
transaction, names its operation and no other, lives for at most `agents.approvedTokenLifetimeS` (five minutes)
and has no refresh token. Of several requests at once, on any node, one is
issued a token. Everything else is decided first, and the hold, the
delegation, the agent and its session are read again at that moment, so a
request that is refused for one of them spends nothing.

**Who is asked.** The person who made the delegation. Where an agent, an
application or a group made it, the person at the beginning of the chain, or
else the sponsor. When that person is disabled, or has not answered in the
first half of the time, every enabled member of the delegation's
`backupApproverGroup` who has an email address: at most 100. Whoever may make
the delegation names that group. A delegation made under another cannot name
one: the group of the delegation at the top of the chain counts. With neither,
the request is refused, or expires. The first answer decides.
Who may answer is read again when the answer arrives, and an agent never
answers: a token issued to an agent's client, or through a delegation, is
refused.

**They answer on [Agent approvals](user-facing-pages.md#agent-approvals)** in
the portal. The message they are sent says only that something waits. An
approval needs a sign-in no older than `agents.approvalAuthenticationAgeS`
(five minutes), and a phishing-resistant one, such as a passkey, where the
delegation says `webauthn`. A denial needs neither. An approval can be
withdrawn until it is spent.

A request waits for `agents.approvalLifetimeS` (one hour), at most twenty per
delegation. The audit log records the request, the group it was put to, the
answer, the expiry and the spend, each with who was asked and who answered.

## What a request must hold

Each agent's entry holds **JSON Schemas for its transactions**. A request that
names a transaction is checked against the one for its operation before
anybody is asked, and so is the answer this service gives. **Nobody has to
supply them.** They are made when the agent is registered, and the answer to
the registration does not mention them. `GET /admin-api/agents?agent=<id>` and
the agent's page in the console show every version.

| Use | What it describes | Checked |
|---|---|---|
| `request` | The transaction the agent names | Before a person is asked |
| `issued` | The transaction the token carries | Before the approval is spent |
| `pending` | The answer while a person is asked | Before a person is asked |
| `result` | What a tool answers, when somebody registered it | Never: this service does not see it |

An agent has one of each for every operation (`*`), and a `request` and an
`issued` one for each operation its delegations name. A generated `request`
schema names the operation, the resources of those delegations, and the
members a transaction has. **A consequential operation has to say why**: either
`details.reason` or the three members of a payment.

**A schema only refuses.** Everything that is asked without one is asked as
before: the delegation, the policy, a hold, the agent's lifecycle and the
person. A request a schema accepts can still be refused by any of them.

### Versions

**A stored version is never changed or removed**, by the console, the
management API, SCIM, LDAP or this service, whatever the role. A change is
another version with the next number, and the newest one is what a new request
is checked with. Each says who made it, when, and the digest of its content; a
version that is not what its digest says makes every transaction of the agent
unavailable.

**A delegation makes the next version by itself** when it names an operation or
a resource the newest does not, or makes an operation consequential. A
resource that is no longer delegated stays in the schema and is refused by the
delegation. After 32 resources, or 8 versions for one operation, the schema
stops naming resources and the delegation alone says which.

**A request that waits keeps the version it was checked with**, while its
approval is pending and until it is spent. That never permits more than today:
the delegation, the agent, its holds and the policy are read again at the
moment the approval is spent, and one of them that refuses spends nothing.

### A closer schema

A [Security Administrator](security-administrator.md) can say what the details
of an operation are, with an MCP tool's `inputSchema` or a schema of their own:

```
POST /admin-api/agents/registerSchema
{ "id": "<agent>", "operation": "delete_record", "source": "mcp",
  "schema": "{\"type\":\"object\",\"properties\":{\"count\":{\"type\":\"integer\",\"maximum\":50}},\"required\":[\"count\"]}" }
```

| Member | |
|---|---|
| `operation` | One a delegation of the agent names, or `*` |
| `use` | `request`, the default, or `result` for a tool's `outputSchema` |
| `source` | `administrator`, the default, or `mcp` |
| `schema` | The schema of `details`, up to 16384 characters. Without one, only the reason becomes required |

* **No detail it does not name is accepted** any more, except `reason`. Before
  there is such a schema, the approval page shows the details under *nobody
  described to this service*, so that the person does not take them for
  checked.
* A property is a text, a number, an integer or a boolean. A detail is always
  sent as a text, and is read as what the schema says it is.
* `$ref`, combinations such as `anyOf`, and a pattern that could take long are
  refused, so checking a request never fetches anything and is short. A
  property of another kind is left out where it is optional, and the whole
  schema is refused where it is required.

### An agent registered before there were schemas

It gets its versions at its first transaction. **A missing reason is then
only recorded** (`agent.schema.warned` in the audit log), so that an agent at
work does not stop. The agent's page says so. Registering a version for the
operation `*`, with no schema, makes it a refusal.

### Limits

One agent holds up to 256 versions for requests, 256 for answers, and 262144
characters in all. These are fixed and no setting. **The last quarter is kept
for versions that somebody registers**, so whoever delegates many operations to
an agent cannot keep a stricter version out. **What is stored comes from the
delegations and never from a request**: however many different transactions an
agent names, it gets no further version by that.

From 60 percent the agent's page and the log warn. Past 75 percent an operation
that has its version goes on as before, and one that needs a new version is
refused: with 409 by the management API, and with `invalid_request` by the
token endpoint and by GNAP. No version is removed to make room.

1. **Register a version for that operation** with `registerSchema`. It uses the
   room that was kept. One for `*` needs room for a version of every operation
   it changes.
2. **When that room is used too, only another agent is left, and it starts from
   nothing.** It has another id. The first agent's delegations, approvals,
   standing approvals, credentials, risk and history stay with the first agent:
   each delegation has to be granted again by whoever may grant it. The first
   agent keeps working for the operations that have their version.

### What is a standard's, and what is Iya-STS's

| | |
|---|---|
| **Standard** | JSON Schema 2020-12, the language of every version. RFC 9396's `authorization_details`, with its `type`, `actions` and `identifier`, and its error `invalid_authorization_details`. MCP's `inputSchema` and `outputSchema`, which are JSON Schema |
| **Iya-STS's own** | The type `agent_transaction` and its other members. The record a version is stored in: `operation`, `use`, `version`, `source`, `reason`, `at`, `by`, `digest` and `schema`. The attributes `stsAgentRequestSchema` and `stsAgentResponseSchema`, the rule about the reason, and the act `registerSchema` |

No published standard says how the registration of an agent carries the
schemas of its requests, so that part is built from what the registration and
its delegations already say.

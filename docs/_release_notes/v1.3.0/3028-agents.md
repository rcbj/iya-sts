---
title: "An agent is its own directory entry, with an owner and a lifecycle"
kind: added
issue: 3028
---

An agent is an entry under `ou=agents`. It is not a person, an application,
a service account or a device. It starts pending. An administrator moves it
with an explicit act: activate, suspend, resume, restrict, unrestrict,
expire, revoke or terminate. The owner is a person, a group, or an
application in the same realm, and the sponsor is one enabled person in it.
An agent cannot own or sponsor an agent.
A disabled owner can still be replaced by an active person, a group, or
an application, and the agent can still be revoked or terminated.

Directory → Agents lists them. [Agents](agents.md) says what the entry holds
and which act is allowed from which lifecycle. A credential on that entry
is a reference: an OAuth client id, a certificate fingerprint, or a SPIFFE
ID, and one reference names one agent, also when several nodes record it at
the same moment. The client id is not the agent id. An agent does not administer the
register with its own OAuth client, with `urn:uuid:` of its id, or with
a SPIFFE ID stored on it. An application whose client id is stored on no
agent is not that refusal. A presented token without `admin:write` is
refused on registration, update, and every lifecycle act, and the
attempt is audited. An attestation is stored as a digest, and the same
digest is refused again. A capability is a description. The reference
confers no authority. Registering an agent does not issue a token.

An owner or an operator manages an agent through `/admin-api` without being
an administrator; only the owner, or an administrator, changes the owner, the
sponsor or the operators. An agent may prove its workload in a token exchange
with a JWT-SVID, and a Security Administrator can require an attestation.
`admin.securityGroup` set or reset for a trust realm now needs that role too.

A relationship is an entry under `ou=delegations`. Where a token is issued
about an agent, its `act` claim is that stored chain: the non-Kerberos token
exchange, the grant of an agent platform, a
WS-Trust JWT, and a WS-Trust SAML assertion. A SAML assertion about an agent
names that chain. A token about a person keeps the act the request already
produced, and a SAML assertion about a person still names the RST delegates. A
GNAP derived token's `act` still names the client that derived it, and names
an agent's client as the agent. The chain does not grant anything.

A restricted agent can be suspended or quarantined, and resuming it leaves it
restricted. Only `unrestrict` lifts the restriction.

Only an active or restricted agent is issued a token, and the same is asked
of every agent above it on its delegation chain. An agent that authenticates
as its own OAuth client needs a live delegation whatever `actor_token` it
sends, in every grant that can name somebody else: a GNAP derivation and a
WS-Trust request included. It cannot present a JWT or SAML 2.0 bearer
assertion about a person, and no assertion from another issuer may name an
agent of this realm. A refresh token and a GNAP rotation are decided
on the delegation again. **A person cannot sign in to an agent's own client
without a delegation to that agent**, by authorization code, device grant, CIBA
or GNAP; with one the token names the agent.
**An OAuth client credential that was never
activated, or whose agent is not active, no longer authenticates** at any
endpoint that asks a client who it is.

**A delegation can require a person to approve each transaction.** The agent
names one action in its token exchange, such as deleting a record or paying
an invoice, and waits. The person sees it on the
portal's **Agents** page, with a passkey where the delegation says
so, and the approval is good for one token for exactly that action.

**The person sees which agent acts for them.** A request that came through a
downstream delegation actor names the agent behind it and every agent between, on the page, in the
email, in the audit log and on the session list. What the agent wrote is apart
from what the service checked.

**An enforcement point can tell "ask a person" from "never".** An AuthZEN denial that an
approval would lift carries an obligation that says so, for a caller that
declares `custom` obligations. No other denial gives a reason.

**A person can let one approved action repeat**, up to a date and a number of
runs. It is off until a Security Administrator creates the realm's
`agent-approval` policy. Admin Write cannot create, change or delete that
policy, and keeps every other XACML policy.

**A person can let an approved action repeat**, where a Security Administrator
allows it. The XACML policy
[`agent-approval`](agent-approvals.md#the-policy) decides it, and a realm has
none until one is made. The person fixes the details, gives a number a ceiling, and
chooses for how long and how often, up to 90 days and 100 runs unless the
policy says otherwise. It ends early on a new kind of error or on high risk,
and anything outside its limits asks the person again.

An agent runs on an agent host, and one whose host is not known is refused,
at the token endpoints and by AuthZEN. Administrators manage hosts, hold the
agents of one person on one host and restore them through
`/admin-api/agent-hosts` and `/admin-api/agent-holds`. A hold takes effect in
every process and on every node as soon as it is answered, and is kept across
a restart in product mode.

A delegation passes on only what its delegator holds, read from this
service's own records at the grant and at every use. A role taken from a
person stops what they delegated with it, down the whole chain. A grant,
a suspension or a revocation is seen by every process at once, and only in
its own realm. Two acts on one agent in different processes at once lose
nothing either of them stored, and the more severe one stands. SCIM refuses
a token an agent acts with, as `/admin-api` does, on an entry of the agent
register.

**A Transaction Token says why a chain of calls is happening.** An agent's
client or a downstream delegation actor asks for one with a token exchange. It names the
session, the delegation and the approved action from the realm's own records,
goes beside a tool's access token in the `Txn-Token` header, and is refused
everywhere as an access token or a client's credential. By default only a
client bound to an agent host is issued one. Work that began at another
issuer is still marked as that in the token and in every replacement.
An agent's access token names the delegations above its own in
`relationshipAncestors`, so a tool behind a downstream delegation actor can tell that the two
tokens belong together.
[Transaction Tokens](agent-tokens.md) has the request and the claims.

**In product mode an API's scope is declared before a person can delegate
it.** A scope no application declares is refused with a sentence that says so,
and `STS-AGENT-0740` in the audit log. [Declaring a
scope](agent-delegation.md#declaring-a-scope-so-that-it-can-be-delegated) has
the steps. A GNAP action and a Transaction Token's scope match a permission
declared this way.

An audience and a resource follow the same rule: a delegator passes on only
one whose application they may use themselves, and in product mode only one
that an application registers. **A person delegates to an agent on the
portal**, at `/portal/agent-delegations`, and suspends, resumes and revokes
what they granted; `portalPages.agentDelegations` hides the page.
`agents.personDelegationDepth` (2) is the most agents in a row a person may
allow there. Every change
of a delegation is a row of the audit log and an entry of its history. A token
an agent is issued for a person names each agent of the delegation in `act`.

**An agent runs with nobody present only where its sponsor lets it.** A
delegation has a new limit, `unattended`, off by default and shown in the
portal as **May run with nobody present**. The agent's client credentials grant
is then decided on that delegation, and is refused when the delegation is over.
An operation that needs an approval still needs it.
[An agent that runs with nobody
present](agent-delegation.md#an-agent-that-runs-with-nobody-present) has the
request.

**A realm can demand workload evidence for an operation.** The execution
session records the SPIFFE ID an agent presented as the actor token and when it
runs out, and the session of a downstream delegation actor that exchanges the agent's token goes on
from it. The parameter `evidenceClasses` of the `agent-authorization` policy
names the classes of operations that are refused without it. It is `none` at
first. [Credentials and workload
bindings](agents.md#credentials-and-workload-bindings) has the rules.

**The governance of agents over SCIM**, off by default. With
`scim.agentGovernance` and `scim.agents` on, an Agent carries the lifecycle
state, autonomy level and validity of an individual Internet-Draft,
`draft-kushwaha-scim-agent-governance-00`. A state written there is the same act
as at the management API, and none lifts a restriction.

**Agents over SCIM, and credentials about agents**, both off by default. With
`scim.agents` on, `/scim/v2/Agents` manages the register under the rules of
`/admin-api/agents`: `scim:write` alone changes nothing, and an agent is
refused. Its schema follows an expired individual Internet-Draft, not a
standard. With `oid4vci.agentCredentials` on, the OpenID4VCI issuer offers an
agent, its owner or an administrator a signed credential about the agent or a
delegation to it. The credential grants nothing: the Verifier reads the
register again, and the status list follows it.

**An agent's owner or operator records workload evidence from a mailed link.**
`POST /admin-api/agent-evidence/offer` mails a link to the address the
directory holds. The person signs in to the portal at
`/portal/agent-evidence` and writes the evidence, and the service stores its
digest as `attestWorkload` does. The link works once, for fifteen minutes.

An agent's token is issued in an agent session, which a request can name
and an administrator can end. Ending it, revoking its delegation or suspending
its agent ends its tokens at introspection, renewal and exchange in every
process at once. Introspection leaves out a scope the person has since lost.
A hold on one person's agents at a host no longer stops
another person's agents there.

An agent host's session opens when the host's own client authenticates, and
the metrics page and `GET /admin-api/metrics` now count what agents do, for
the realm and for each host session. **An operator of a host can no longer
change its roles**, and a client id can belong to one host only.

**What an agent may do is decided by an XACML policy of the realm**,
`agent-authorization`, on top of its delegation. An AuthZEN question about an
agent reads the delegation, the session, the lifecycle, the host, the risk and
the approval from this service's own records. An edit of the policy decides
the next question, and a realm with none refuses its agents. Each decision is
kept with its reason and the policy's revision, and read at
`GET /admin-api/agent-decisions`.
A remote PEP never decides an agent, at its AuthZEN endpoints, at `/protected`
or in its reverse proxy: it sends the question to the service, and refuses when
the service cannot answer. **A route of the reverse proxy that agents use now
needs the PEP in `AUTHZEN_PEPS` with the application in its scope, and a
delegation that lists the route's resource and action.**

**An application can delegate to an agent as a person can.** The agent
exchanges the application's own token, and the delegation used is always the
one made by the party that token is about.

A **Security Administrator** can register an outside agent platform: its
issuer, its keys, who answers for it, and the most its agents may be given.
A Workload Authorization Grant or an Identity Assertion Authorization Grant
from it is then redeemed at the token endpoint, on a live delegation and
within the realm's policy. With none registered, neither is accepted. A
registration may let an agent be made at its first use; a grant that would be
refused makes none.

**One id leads an auditor to a whole run.** The session of any token in it,
at `GET /admin-api/agent-sessions?session=`, answers each agent's session in
order, with the person, the sponsor, the hosts, the tokens issued, the
approvals, the signals and each decision with its policy's revision.

**The same policy decides an agent's tokens**, with one built into the service
that holds an agent to its delegation: every issue, renewal and use, in every
grant, GNAP and WS-Trust. A hold, a denial by the policy, a HIGH risk or a
sponsor who is disabled stops a token the agent already has, and it is good
again once that ends. An agent's own client credentials token is decided too,
and its client has to be on an agent host. **A delegation that lists no
operations is issued no token.** A resource in a delegation covers the
addresses beneath it, and an empty list covers nothing. An approval counts for
the one operation and resource that was approved.

**An agent has a risk level**, from scores this service and an administrator
give it. The policy refuses an agent at HIGH, and can end its sessions. A
Security Administrator says what an agent nobody has scored counts as, in
`agents.unassessedRisk` or on one agent. `/admin-api/agent-risk` shows and sets
the scores, and marks an agent as compromised.

**Directory → Agents → Delegations** in the console finds a delegation by its
agent, by the person who delegated or sponsors it and by its state, shows one
with its chain, limits, open sessions, approvals and history, and suspends,
resumes or revokes it with a reason. `GET /admin-api/agent-delegations` answers
that list, and a page of the newest when nothing is named.

**Directory → Agents → Holds** finds the restriction holds that stop an agent, a
delegation's agent or a platform's, places one and lifts one, each with a
reason. It offers only what the caller may do.

A restriction hold covers every agent of one person on one host. An owner or
an operator of the host may place and lift it without being an
administrator, and an agent may not. A hold already lifted is refused. The
person and every administrator of the realm are told, by mail and on the
portal.

What happens to an agent is sent over [Shared Signals](shared-signals.md)
to the streams it concerns: its credentials, risk level, lifecycle, owner and
sponsor, delegations, sessions, holds and standing approvals. A federation partner's
verified `agent-runtime-compromised` event suspends the agent it names, and
its `risk-level-change` can raise the agent's level.
**A realm with a `signal-response` policy of its own has neither rule until it
creates the policy from the template again.** XACML → Policies says so beside
the policy.

**Who may administer an agent is decided by the realm's access-control
policy**, in the management API and in the portal, and so is who may answer an
approval. Its parameters say what an owner and an operator may do. A policy
stored before this release needs no change: the built-in rules are asked beside
it. With no policy deciding, these operations are refused. The person held on a
host no longer lifts that hold themselves, an administrator included, and the
fields that say who owns an agent or what a delegation allows need Admin Write
over LDAP in every mode.

**An agent does not change who answers for it.** With a right to write people,
groups and applications, over SCIM or in the management API, it is refused its
owner, deputy, sponsor and operators, whoever may approve what it asks for,
who answers for the host it runs on, and its own OAuth client or that of an
agent above it. Nested groups are included. A registered client that an agent
holds no longer updates or deletes its registration (RFC 7592).

**An agent does not change what limits agents.** With Admin Write or
`admin:security` it is still refused, over the management API and SCIM, the
settings its rules read, every policy and what policies read, the roles and
groups that give it its rights, who administers this service, undoing a
revocation, resetting every setting at once, and removing a realm. Nor does it
change what the service trusts (certificate authorities, keys, federations,
truststores, SPIFFE, and where secrets are kept), what is recorded and where it
goes, or which credentials, clients, and connections are accepted. An agent's
certificate does not bind to the directory with SASL EXTERNAL, and its SPIFFE
ID does not administer the SPIRE Server API. The rule is
built in: no policy, parameter or setting turns it off.

**A change to an application that was not stored is answered as one.** Client
secrets, observed addresses and certificates, registrations (RFC 7591 and RFC
7592), AuthZEN caller scopes and access types answered success, with an audit
row, when the directory had refused the entry. They answer the refusal now.

**An agent has somebody who answers for it and something that stops it.** The
sponsor is one enabled person, and when that person leaves, their manager is
asked to take over. An owner names a deputy for the time they cannot act. The
realm and the owner list what an agent may never do, which no approval lifts,
and **an operation nobody classified needs a person's approval**: list the
operations your agents may do alone in `agents.operationClasses`. An agent can
be put in quarantine, stopped by rules of its own, reviewed at an interval and
put through a shutdown drill. Two report sources list the agents and their live
delegations, one named person signs the accountability record, and an agent's
history can be exported as a signed chain, which is off unless it is switched
on. [Governance of agents](agent-governance.md) says which of these follow a
published source.

**Three MCP gateways are tested in front of tools, as downstream delegation
actors, with a realm of this service behind them**: agentgateway, ContextForge and ToolHive, each as its project
ships it.
[Downstream delegation actors](downstream-delegation-actors.md#tested-products) has the configuration of
each and what each one cannot do.

Recording an OAuth client on an agent revokes the access and refresh tokens the
client already holds, the ones people signed in to it for included, and is
refused when they cannot be revoked. None of those tokens names the agent.
The console first says how many it found and for how many people, and asks.

The console's *Account API* page reads a document that the operations for
agents made larger. It is sent compressed, because a browser sometimes
stopped receiving so large an answer and the page then never drew.

**Upgrading.** `sts_origin`, `relationshipId` and `relationshipAncestors` are
now names this service gives its own claims. A realm that configured a custom
claim under one of them cannot save it again until it is renamed.

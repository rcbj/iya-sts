---
title: "Governance of agents"
---

# Governance of agents

Who answers for an [agent](agents.md), what it may never do, what it may do
with nobody asked, how it is stopped, and what the realm can show afterwards.

Every decision on this page is made by the realm's [XACML](xacml.md)
policies. The service collects the facts and enforces the answer.

## Where each part comes from

| Part | Basis |
|---|---|
| Inventory, periodic review, assigned responsibility, a person who can stop the agent | The *Govern* and *Manage* functions of the NIST AI Risk Management Framework 1.0, and account management, separation of duties and audit retention in NIST SP 800-53 (AC-2, AC-5, AC-6, AU-11) |
| [The audit trail export](#the-audit-trail) | An individual Internet-Draft, `draft-sharif-agent-audit-trail-12`. No working group has adopted it and it may change. Off by default, and the setting names the revision |
| [Quarantine](#quarantine), [`validFrom`](#a-start-date) and [`autonomyLevel`](#the-autonomy-level) | The states and members of an individual Internet-Draft, `draft-kushwaha-scim-agent-governance-00`. On the agent's entry and in the management API they are this service's own. [Over SCIM](scim.md#the-governance-of-an-agent) they are the draft's, off by default, and the setting names the revision |
| Deputy, sponsorship by one person, operation classes, the never list, the shutdown drill, pause rules, the accountability record, the handover of a sponsorship | This service's own. No specification describes them |

These are tools. Whether using them meets a law, a standard or a contract is
for the people who are bound by it to decide.

## Who answers for an agent

| Role | Who | What it is for |
|---|---|---|
| Owner | A person, a group or an application | Administers the agent |
| Deputy | One enabled person, not the owner | Has the owner's rights while the owner is disabled or gone. In a service of several cells, an owner whose home cell does not answer is not taken for gone. At other times the deputy is told what the owner is told, and has no rights |
| Sponsor | One enabled person. Never a group, an application or an agent | Stands behind the agent and its delegations |
| Operators | People and groups | Run the agent day to day. An operator changes none of the four roles |

The sponsor of a delegation is one enabled person as well. A team is named
among the operators.

**How a group counts.** Where a group is an owner or an operator, its own
members have that role's rights. The members of a group inside that group do
not. The rule that an owner does not [review](#periodic-review) their agent
counts both, at any depth. An application that owns an agent has none of an
owner's rights in the management API, and cannot review the agent either.

### When a sponsor leaves

When a sponsor is disabled or deleted, every agent they sponsor and every
delegation that names them is suspended. The person's `manager` in the
directory is then asked to take over. Nothing moves until that person accepts
on [Agent sponsorships](user-facing-pages.md#agent-sponsorships). Accepting
makes them the sponsor and resumes nothing: whoever may resume the agent does
that as an act of its own. One who declines changes nothing. Where there is no
manager who is an enabled person, the administrators are told.

The owner or an administrator can ask somebody else with
`POST /admin-api/agents/askSponsor`. That replaces the open request. A request
does not expire, and it is answered once.

## Quarantine

An agent in quarantine is refused at every door, as a suspended one is, and
its entry is frozen. Its owner, deputy and operators can neither change it nor
lift the state. An administrator lifts it with `releaseQuarantine`, or an
[Agent Supervisor](#the-agent-supervisor) in the user portal, and the agent is
then **suspended**, so that starting it again is a second act.

## The Agent Supervisor

An Agent Supervisor is a person of the realm who stops agents, lifts what was
stopped, and reviews agents, in the user portal. The role is for somebody with
a business responsibility. It gives no access to the admin console, no scope of
the management API, and no right over people. An administrator can still do
everything a supervisor does.

`roles.agentSupervisorGroup` names the directory group whose members hold the
role. **The setting is a realm's own.** A realm that names no group uses the
name that the default realm gives, for the group of that name in its own
directory, so a supervisor of one realm is nobody in another. **It is empty by default, and nobody is a supervisor until
an administrator names a group**, for example `agent-supervisors`. A group that
was already there gives nobody the role. A change of its members counts as a
change of a group that gives one of this service's own roles: SCIM and an
owner of the group cannot make it, and it waits for a second administrator
where the realm asks for [two-person approval](admin-console.md#two-person-approval).

### A host's own Agent Supervisors

**An [agent host](agents.md#agent-hosts) can name Agent Supervisors of its
own**: people, groups, or both, under *Supervisors* on the host's page in the
console, or as `supervisors` in `/admin-api/agent-hosts/create` and `update`.
For the agents of that host, they take the place of the realm's supervisors.
A host that names none keeps the realm's.

- A person supervises an agent when they supervise any of its hosts. An agent
  on two hosts, one with supervisors of its own and one without, is
  supervised by the host's and by the realm's.
- An agent on no host is supervised by the realm's.
- The realm's supervisors no longer see or act on an agent whose only hosts
  name their own, nor place or lift a hold at such a host.
- A member of a group a host names is a supervisor for as long as they are in
  it. Somebody taken off a host, or out of its group, loses its agents at
  their next request.
- **Nobody supervises a host they own or operate.** An owner or an operator
  cannot be named, directly or through a group they are in, and a supervisor
  cannot be made an owner or an operator of the same host. The change is
  refused with `STS-AGENT-0927`.
- Owners and operators see the supervisors on the host's page in the portal,
  and cannot change them (`STS-AGENT-0928`). Only an administrator does.
- A change is in the audit log with the host. Where the realm asks for
  [two-person approval](admin-console.md#two-person-approval), a change of
  who supervises a host, and a new host with supervisors of its own, wait for
  a second administrator.
- The host's agents are the agents whose credentials name its application,
  so a change of the application's names (adding or removing a GNAP
  instance identifier or an OAuth client id, or renaming its identifier) is
  a Security Administrator's act too. So are deleting the application, and
  creating or importing one the host names, since a host keeps naming an
  application after it is deleted. Under two-person approval these are
  refused rather than held (`STS-AGENT-1047`, and `STS-AGENT-1032` over
  LDAP): change the host's supervisors or classes first, which a second
  administrator approves, then the application.
- Each name has to be a person or a group in the realm's directory. A host
  names at most 64.

[Agent supervision](user-facing-pages.md#agent-supervision) in the portal shows
what waits for somebody: agents in quarantine, holds, reviews that are overdue,
and suspended agents. A supervisor can

- suspend and resume an agent, put it in quarantine, and lift the quarantine
- suspend and resume one of its delegations
- place and lift a [hold](agents.md#restriction-holds)
- do the [periodic review](#periodic-review).

The reason for an act is chosen from a list, and *Other* takes a text. A reason
from the list is stored in English and shown in the reader's language. No
reason is chosen beforehand.

**Resuming an agent brings back neither its credentials nor its delegations.**
Suspending it suspended them too, and until a credential is activated again
the agent cannot sign in with it. The supervisor resumes each delegation that
should work again. A credential is activated by an administrator, or by the
owner or an operator of the agent with
[`activateCredential`](agents.md#the-management-api); there is no button for it
in the portal. For as long as something is suspended, the supervisor's list and
the agent's page say so beside the state, and the page names the credentials
and says who can resume each delegation.

A hold can be placed for a suspended agent too: its page shows the hosts of
its active and its suspended credentials. A revoked credential does not count.

The realm's access-control policy decides each act, and the
[parameters](agents.md#who-may-administer-an-agent-is-a-policy) of its template
narrow them.

**A supervisor lifts nothing on what is their own.** They can stop an agent
that they own, operate, sponsor or are the deputy for. Resuming it, lifting its
quarantine, reviewing it, and lifting a hold on themselves or at a host of
their own are refused, and another supervisor or an administrator does it.

**An agent with more than 200 live delegations is not reviewed in the portal.**
A review answers for every delegation. The agent's page then says that it is
not reviewed there, with the number of its delegations, and shows the first
200. An administrator reviews it, and until then it stays in the list of
overdue reviews once it is due.

A delegation that its delegator suspended in the portal is resumed by the
delegator, and not by a supervisor. **The owner of an agent can resume it after
a supervisor suspended it.** The owner cannot lift a quarantine, so quarantine
is the act that holds against the owner.

Where two supervisors act on the same agent, delegation or hold at the same
time, one act is done. The other person is told who was first, and when. Each
act is in the audit log as `agent.supervision`, with the supervisor's name.

**Supervisors are told in place of the administrators** when a hold is placed
or lifted, when an agent is suspended or put in quarantine, and once when a
review is overdue. Those told are the supervisors of the agent's hosts, or of
the host of the hold: a host's own where it names any, and the realm's
where it does not. Where the realm has no supervisor whose account is enabled,
or the service cannot read who they are, the administrators are told, so
nothing is missed when the last supervisor leaves. At most 100 are told of one
event.

Only a person of the realm is a supervisor. A person of another realm, an
application, an agent, and a token that somebody else acts with never are. A
person whom a [federation](federation.md) partner signs in, and who has an
entry in the realm, is one if an administrator puts them in the group.

## A start date

`validFrom` is the instant from which an agent may be used. Before it, a
reader sees the agent as `pending` and every use is refused. The stored state
does not change when the date is reached.

## The autonomy level

`autonomyLevel` is `autonomous`, `semiAutonomous` or `supervised`. It is a
statement for reviews and reports. No policy is given it, and changing it
changes no decision. What an agent does with nobody asked is decided by the
classes below.

## What an agent may do alone

Every operation has a class:

| Class | Meaning | By default |
|---|---|---|
| `read` | Changes nothing | Runs alone |
| `reversible` | Can be undone | Runs alone, and is recorded |
| `consequential` | Cannot be undone, spends money, or reaches somebody outside the organization | Needs a person's approval of that one action |
| none | Nobody classified it | Needs a person's approval of that one action |

`agents.operationClasses` lists the realm's classes, each as
`operation=class`, such as `list=read, archive=reversible,
sign=consequential`. **It is empty at first, so every operation needs an
approval until it is classified.** An agent and a delegation can have lists of
their own. They can only make an operation stricter.

### A host's own operation classes

An [agent host](agents.md#agent-hosts) can name classes of its own, in the
same `operation=class` form (**Operation classes** on the host's page, or
`operationClasses` in `/admin-api/agent-hosts`). For the agents on that host:

- **Each entry replaces the realm's class of that operation.** A host that
  names `send=consequential` makes `send` need an approval on that host, even
  where the realm says `send=read`, and `send=read` makes it run alone there.
- **An operation the host does not name keeps the realm's class.** A host that
  names nothing, the default, uses the realm's classes.

**In a chain, the strictest class counts.** An operation is looked up on the
host of every agent of the stored delegation chain, and in the realm's own
setting for an agent on no host. Every class any of them gives counts, so if
any one says a person must approve, a person approves. A host lower in a chain
cannot relax what a host above it decided. An agent on more than one host is
looked up on each of them. An operation that one host classes and another
does not is unclassified on the other, which needs an approval too. **The
hosts above are looked up when a hop is made**: at the token exchange and the
issuance, and at a renewal. A call made with a token already issued reads the
classes of its own agent's hosts only, so a class added to a host above takes
effect at the next exchange of the agent below
([agent authorization](agent-authorization.md#what-the-decision-combines)).

**A host's classes reach only the agents they were set for.** They are an
agent's own layer only where the agent holds an **active** OAuth client
credential on the host, and only for the clients of the host's application
that the agent held when a Security Administrator last set the classes or
pointed the host at its application. Every other host still counts, but can
only make an operation stricter, never laxer:

- the host a door names, such as the host of the policy enforcement point
  that asks;
- the host of a credential that is revoked or suspended;
- the host of an outside platform's credential;
- a host reached through a client id added to its application later, or a
  client bound to another agent since;
- a host the agent was issued on that its credential no longer finds,
  because a name left the host's application or the application was deleted.
  A hold there still stops the agent too.

For example, if the realm says `wipe=consequential` and host A says
`wipe=read`, an agent with no active credential on A still needs an approval
for `wipe`, even when it is asked about through A. To take in an agent bound
later, a Security Administrator sends the host's classes again, which is
held under two-person approval like a change to them.

The lookup costs one read of each host of the chain, which the delegation
depth bounds. A host that cannot be read, or whose classes cannot be read
(`STS-AGENT-1011`), refuses the agent. The same classes are asked everywhere
an operation's class matters: the approval an operation needs, the scopes a
token keeps, a token for one approved transaction, AuthZEN and external
authorization, token exchange, and the operations the user portal offers.

An agent of a GNAP client that registers no OAuth client id is on its host
through the application's identifier, which its credential names, and takes
the host's classes the same way. A host with classes of its own counts as a
host with rules of its own for its application: changing the application's
names, deleting the application or creating one the host names is a Security
Administrator's act, and under two-person approval it is refused
(`STS-AGENT-1047`) until the host's classes are changed first.

Only a Security Administrator names or changes a host's classes, as with the
realm's setting; an operator never does (`STS-AGENT-1012`). Pointing a host
that has classes at another application or client id is the same act. A list
that is not `operation=class` is refused (`STS-AGENT-1010`). Under [two-person
approval](admin-console.md), these are all held for a second administrator:
creating a host with classes, changing them, pointing a host that has them
elsewhere, and sending them again so they reach another agent. The held
request names the agents the classes would apply to. The approval rests on
what the host points at and on those agents: if the host is pointed elsewhere,
or a client of it is bound to another agent, before the second administrator
approves, the request is not run. The operations the realm lists in
`GET /admin-api/agent-operations` and the accountability record are the
realm's own; a host's are on the host.

Which classes run alone is the parameter `runsAlone` of the
[`agent-authorization`](agents.md#the-policy) policy. A policy stored before
this release does not have the rule, and the built-in one is asked beside it.

What follows from it at the doors:

- A token exchange that names no transaction gets the operations of the
  delegation that run alone. The others are left out of the token. When none
  is left, the answer is the one for a transaction that is missing.
- An operation that needs an approval is named as
  [one transaction](agents.md#approving-one-transaction). One that runs alone
  is not, and naming it that way is refused.
- Where the delegation asks for an approval as well, the stricter of the two
  counts.
- A delegation that lists no operations gives no token.
- A person's approval of a transaction for an agent also counts for a
  downstream delegation actor
  [registered as an agent](downstream-delegation-actors.md#a-downstream-delegation-actor-also-registered-as-an-agent)
  directly below it, while `agents.approvalCarriesToDownstreamActor` is on,
  which it is by default. That actor's agent has to be on a delegation passed on by
  that agent, its client named in `oauthDownstreamDelegationActor` on that agent's
  application, and asking for the same transaction and audience; and the
  person who approved has to be the one the chain begins with. Only a token
  exchange spends it, and a decision about the actor's agent counts it
  only once it is spent, as one yes of the service's, whichever of the two
  agents it is about. A hold, a suspension or a revocation anywhere in the
  chain still refuses. Turned off, the actor's agent needs an approval of
  its own; a token it was already issued lives out its lifetime.

## What no agent may do

`agents.neverOperations` and `agents.neverResources` are refused to every
agent of the realm. `forbiddenOperations` and `forbiddenResources` on an agent
add to them, for that agent and for every agent below it in a chain. **No
delegation, no approval and no standing approval changes the answer**, and
nobody is asked to approve such an action. The lists of the agents above are
read when each hop is made, at the exchange or issuance; a call made with a
token already issued reads the realm's lists and its own agent's.

An operation is compared without its case. A scope that is an application's
permission is that permission's operation, however it is written: an entry
`shred` refuses the scope `shred` and the permission's whole identifier, such
as `https://api.example/shred`, at every API, at every door that issues,
renews or approves it and at every use of a token that carries it. An entry
written as a whole identifier names that one API's permission: it refuses the
identifier and the bare name asked for at that API's audience, at its
permission base or at a resource beneath either, and not a permission of the
same name at another API. An identifier is compared as an address is, so one
with its scheme or host in another case, a default port, a trailing dot on its
host, a trailing `/`, a query, a fragment, user information or `//` in its
path is the same identifier, and an API's audience is found however its host
is written. Where the declared permissions cannot be read, the request is
refused. A resource is refused when it is one on the list or begins with one.
An entry with a comma cannot be written in the realm's setting; put it on the
agent.

A token names where it is good, which can be broader than one resource.
Where a listed resource lies beneath an address the token is good for, the
resource server has to [ask AuthZEN](agents.md#what-an-agent-may-do) for it to
be refused.

A list that is stored and cannot be read refuses the agent. It is never taken
for an empty one.

## What stops an agent

A person can suspend, quarantine or revoke an agent at any time. Beside that,
an agent can carry conditions of two kinds.

**`pauseConditions`** are sentences for a person to read. The service checks
none of them.

**`pauseRules`** are checked every minute. A rule is what follows, a colon and
a condition:

| Rule | It is met when |
|---|---|
| `suspend:risk` | The agent's risk is HIGH, or it is marked as compromised. An agent refused because nobody assessed it does not meet it |
| `suspend:refusals=20/3600` | 20 of its requests were refused within 3600 seconds |
| `suspend:review`, `suspend:review=14` | Its review is overdue, or overdue by 14 days |
| `suspend:drill=90` | Its last finished shutdown drill was 90 days ago. Without one, the days count from when the agent was registered |

`quarantine:` in place of `suspend:` puts the agent in quarantine. The rule
that was met is the reason recorded with the change. Refusals are counted from
the last change of the agent's state, so one that somebody resumed is not
stopped again for the same ones. Nor is it for the same risk assessment, whose
id is in the recorded reason. A new assessment at HIGH stops it. So does a
compromise mark, for as long as it is on.

## Shutdown drill

A drill shows that suspending an agent stops it, and how quickly.

> **A drill stops a live agent while it runs.** Every request the agent makes
> in that time is refused, and work in progress may fail. Its execution
> sessions end.

`POST /admin-api/agents/runDrill`, or **Shutdown drill** on the agent's
console page, suspends the agent, asks each door until it refuses, keeps the
agent suspended for `seconds` (5 unless you say, at most 30) and restores it.
The doors are the token endpoint, introspection and AuthZEN. The record holds
who ran it, when, the time to the first refusal at each door and the longest.
The times are those of the node that ran the drill.
A door that already refused the agent before the drill is not measured and
not listed: AuthZEN refuses an agent that has no live session.

One drill of an agent runs at a time, on any node. Only what the drill took is
given back: an agent somebody stopped meanwhile stays stopped, and a
restricted agent is restricted again. **A drill that
cannot restore the agent, or that is cut off, leaves it suspended**, and the
agent's page says so.

## Periodic review

`agents.reviewIntervalDays` says how often each agent is reviewed. An
administrator can give one agent an interval of its own. The people of an
agent are reminded two weeks before, and they and the
[supervisors](#the-agent-supervisor), or the administrators, are told once when
it is overdue. An overdue review stops nothing by itself. A pause
rule can.

A review has one answer for the agent and one for **each live delegation**:

| Answer | For the agent | For a delegation |
|---|---|---|
| `confirm` | Nothing changes, and nothing is resumed | Nothing changes |
| `narrow` | It is restricted | It keeps part of what it lists |
| `end` | It is revoked | It is revoked |

A review that leaves a live delegation out is refused. The owner, the deputy
and the operators cannot review the agent, and nor can a member of a group
that is one of them, however the groups are nested. The review is decided on
the agent, its delegations and the reviewer's roles as they are when it is
recorded. A review gives no right: each act in it is allowed only to somebody
who could make it alone.

## What is kept, and for how long

| Setting | Default | What it does |
|---|---|---|
| `agents.decisionRetentionDays` | 30 | How long each decision about an agent is kept. 184 covers any six months |
| `agents.decisionsKept` | 10,000 | The most decisions a realm holds |
| `audit.retentionDays` | 0 | How long every audit event is kept at least, in the database. 0 leaves it to `audit.maxEvents` |

A decision keeps the period that was set when it was written. **What a count
removes before its time is counted and reported**: in `droppedEarly` at
`/admin-api/agent-decisions` and `/admin-api/audit`, and in the audit log.

## The inventory

The [reports](reporting.md#agents-and-their-delegations) have two sources:
`agents`, one row for each agent, and `agentDelegations`, one for each live
delegation. A report shows the agents its reader may read. A role on the
reports application alone shows none.

## The accountability record

One row for each agent of the realm: its purpose, state, owner, deputy,
sponsor and operators, the identity it runs as, what it reaches and who
approves, what it never does, what stops it, its last drill and its last
review.

`agents.accountablePerson` names the one person who signs it. They read it at
`/portal/agent-sponsorships/record` and sign what they were shown, with a
passkey or a security key used within `agents.approvalAuthenticationAgeS`. The
setting gives no right over any agent.

The setting holds a username, and the realm keeps the directory entry that had
it when it was set. The person stays the same when they are renamed, although
the setting still shows the name that was written. When their entry is deleted
nobody signs, and somebody who is given the username later does not either. To
name a new person of the same username, empty the setting first. A name from a
configuration file is matched to an entry the first time it is needed.

The signature is made with a key of the realm, over a statement of who signed,
when, and the digests of the rows. **A row that changes afterwards shows as
not signed**, and so does an agent that was added. A drill or a review is a
change of the row. A change of the realm's lists or of the policy makes the
whole record unsigned.

Administrators read the record on **Directory → Agents → Agent
accountability** and at `GET /admin-api/agent-accountability`. `check=true`
compares every row with what was signed.

## The audit trail

With `agents.auditTrailExport` on,
`GET /admin-api/agent-audit-trail?agent=<id>` exports the decisions,
delegations, approvals and lifecycle changes of one agent as JSON Lines, in
the record format of `draft-sharif-agent-audit-trail-12`. `session=` exports
one agent session, and `from=` and `to=` bound the time.

The service writes the records, never the agent. They hold identifiers and
digests: a person is their subject, a resource is a digest, and the reason of
a decision is read by its id at `/admin-api/agent-decisions`.

**Checking a file.** Each record holds `prev_hash`, the SHA-256 digest of the
record before it, signatures included, in canonical JSON form (RFC 8785). Each
is signed with a key the realm publishes in its [JWK Set](endpoints.md). The
signature is over the record without `signature` and `signature_classical`:

| Signature | What it is computed over |
|---|---|
| ML-DSA-65 | The 32 bytes of the SHA-256 digest of the canonical record |
| ES256 | The canonical record |

Where the realm signs with both, `signature` is ML-DSA-65 and
`signature_classical` is ES256. The last record holds the number of records
and a digest of the whole file.

**What a file proves.** The chain is made when it is exported, and its first
record says so. It shows that nothing was changed, removed or put in another
order after that. It does not show that nothing had been removed before. The
last record says how many decisions of the realm went before their time.

A record has trust level L2 only where the delegation it stands on is recorded
earlier in the same file, and otherwise L1. The draft asks for the version of
the agent's software, which the service does not hold: `agent_version` is
`0.0.0`, and the first record says that it is not known.

More than 5,000 events are refused, not cut. Name a shorter time.

---
title: "Agent delegation"
---

# Agent delegation

> **Draft for 1.3.0**, which is not released yet, so details can still change.

A delegation records that one party passes part of what it holds to one
agent, until a stated time. It is an entry in the realm's directory, under
`ou=delegations`. No token about an agent is issued without a live one, and a
live one does not by itself issue a token.

A delegation is person-to-agent, sponsor-to-agent or agent-to-agent.
[The kinds of agent delegation](agent-identity.md#the-kinds-of-agent-delegation)
defines them. For work that goes on to another authorization server, see
[Cross-domain agent delegation](cross-domain-agents.md).

## Making a delegation

`POST /admin-api/agent-delegations/grant` records one. It needs
`admin:write`.

```json
{
  "delegator": "alice",
  "delegate": "3a681ed4-4f4d-4f80-a220-fba1b08e63f6",
  "sponsor": "alice",
  "scopes": ["payroll.read"],
  "audiences": ["https://payroll.example.com"],
  "operations": ["read"],
  "expiresAt": "2027-03-31T00:00:00Z",
  "approval": "none"
}
```

| Member | Meaning |
|---|---|
| `delegator` | The person, application or agent passing something on |
| `delegate` | The agent receiving it, by its id |
| `sponsor` | Who stands behind the delegation |
| `scopes`, `audiences`, `resources`, `operations` | What is passed on |
| `expiresAt` | When it ends. Required on a delegation that has no parent |
| `notBefore` | When it starts |
| `approval` | `none`, `ciba` or `webauthn`. See [Agent approvals](agent-approvals.md) |
| `backupApproverGroup` | A group of the realm that is asked when the first person cannot answer. Not on a delegation that has a parent |
| `operationClasses` | What its operations do, as `operation=class`. It can only make one stricter. See [What an agent may do alone](agent-governance.md#what-an-agent-may-do-alone) |
| `unattended` | `true` lets the agent run with nobody present. The default is `false`. See [An agent that runs with nobody present](#an-agent-that-runs-with-nobody-present) |
| `depth` | How many hops it covers, itself included. The default is 1: the agent may act and may not pass anything on |
| `delegates` | The agents it may be passed on to |
| `parent` | The delegation this one is made under |

**An empty list passes nothing on.** A delegation with no `scopes` gives no
scope, and **one with no `operations` gives no token at all**: it is refused
when the token is issued, when it is renewed and when it is used. The same
holds for every delegation above it. An approval does not change this.

A scope, an operation and an audience match exactly. A resource matches the
address listed and every address beneath it: `https://api.example.com/v1`
covers `https://api.example.com/v1/reports` and not
`https://api.example.com/v10`.

**The sponsor has to be somebody who is still there.** While the sponsor of the
delegation, of one above it or of the agent is disabled or gone, nothing is
issued on it, and the tokens it gave are not active.

`suspend`, `resume` and `revoke` take the delegation's `id` and, if you like, a
`reason`: one line of at most 1024 characters. The reason is kept in the
delegation's history and in the audit log, and decides nothing.
The full list of members is in the
[management API reference](openapi/).

### Finding one

`GET /admin-api/agent-delegations` answers a page of delegations, newest first.

| Parameter | Lists the delegations |
|---|---|
| `agent` | that this agent received or passed on. Its id |
| `person` | that this person delegated or sponsors. A username or a distinguished name |
| `q` | of the agents and people this text names: a part of an agent's name, a username, or at least three characters of one. Also the id of one delegation |
| `state` | that are `active`, `suspended`, `expired` or `revoked` now |
| `page`, `per` | of one page |

**With no `agent` and no `person`, only the newest 200 of the realm are
listed.** For one agent or one person the newest 10,000 are searched. `more`
is `true` when there are older ones.

`?relationship=<id>` reads one delegation: its limits and what it passes on
now, its history, the chain above it, what was passed on from it, its open
sessions, the requests that wait for approval and its standing approvals.

### In the console

**Directory → Agents → Delegations** draws the same list, with the filter above
it, and the page of one delegation. The page of an agent links to its
delegations and lists the agent's newest sessions, the ended ones included.

An administrator who may write can suspend, resume or revoke a delegation on
its page, with a reason. The history shows the reason in quotation marks beside
who gave it. A reader who may not write sees the same and no form. The
administrators of a trust realm see the delegations of that realm.

Revoking is final, and revokes what was passed on.

**Monitoring → Delegation → the picture** shows the delegations that were
used: who an agent acted for, and what it reached
([Admin console → The pictures](admin-console.md#the-pictures)).

### In the user portal

A person makes, reads, suspends, resumes and revokes their own delegations at
[Agent delegations](user-facing-pages.md#agent-delegations). The person who is
signed in is always the delegator and the sponsor. No form or request names
somebody else. A person has at most 100 delegations active or suspended at once.

#### What the portal offers

A person picks an agent and checks boxes. Everything on the form comes from
what an administrator has configured:

| On the form | Where it comes from |
|---|---|
| The agents, by name | The active [agents](agents.md) the person owns, is the deputy of or operates, and those they have delegated to before. An agent that is [onward only](#an-agent-that-takes-delegations-only-from-another-agent) is left out |
| What it may do | The [permissions](admin-console.md#delegated-permissions) of the applications that the agent's client may act towards (`appAllowedToDelegateTo`), in the words of their descriptions and translations. Where the client has permissions or scopes of its own, only those. One that the person does not hold cannot be checked |
| How it may act | The realm's `agents.operationClasses`, each with whether the realm's rules have the person approve it every time. An operation of `agents.neverOperations` is left out |
| Who acts for it | Not asked. Where `appAllowedToDelegateTo` names the client of another agent, the form says that the agent works through it, and lists it in `delegates`. A gateway is no agent, and is never listed: its client is named in `oauthAgentGateway` instead |
| Where | Not asked. The audiences are those of the applications that define the permissions, and of the applications in between that define none |

So give every permission a description that a person without technical
knowledge understands. `POST /account-api/agent-delegations` fills in the
audiences in the same way when it names none.

**Agents in a row**, under *Technical details*, is the `depth`. Left empty, it is 1, or 2 when
the person names agents the delegation may be passed on to.
`agents.personDelegationDepth` is the most a realm lets a person allow, 2 unless
it is changed. An agent that asks another agent, which then calls a tool through a
gateway, is two in a row: the first agent and the second. A gateway that is an
application named in `oauthAgentGateway` stands in for the agent and adds
none. The access-control policy refuses a deeper grant in the portal, and
an administrator can still make one.

## A delegator passes on what they hold

This service reads what the delegator holds from its own records, when the
delegation is made and again at every use.

| Delegator | Holds |
|---|---|
| A person | A permission one of their roles authorizes, and the scopes that need no role |
| An application | The scopes its client may be issued, less what its roles do not authorize |
| An agent | What is left of what was delegated to it |
| A group | Nothing. A group cannot pass on a scope |

So when Alice loses a role, what she delegated with it stops at the next use,
for every agent below her. When she is given the role back, it works again.
The stored delegation does not change. It shows what was granted, not what is
left of it today.

A protected scope that no role authorizes, such as `scim:write`, is never a
person's to pass on. A scope nobody defines can be passed on only in
development mode.

### Declaring a scope so that it can be delegated

In product mode a delegation can name only a scope that this service knows.
An API's own scope is declared as a permission of the API's application:

1. On the API's application, set `oauthPermissionBaseUri` to the start of its
   permissions' names, ending in `/`, `#` or `:`, such as
   `https://payroll.example.com/`.
2. On the same application, add each permission's name to `oauthPermission`,
   such as `payroll.read`.
3. In the delegation's `scopes`, name the permission by its full identifier,
   `https://payroll.example.com/payroll.read`.

The token has the short name, `payroll.read`, and the base URI as its
audience, so list the base URI among the delegation's `audiences` too.

A person's delegation of a scope that is not declared is refused with "No
application of this realm declares that scope." The audit log records it as
`STS-AGENT-0740`, and the service's log names the scope. A scope that is
declared, and that no role of the person authorizes, is refused with "That
scope is not one the delegator holds." and recorded as `STS-AGENT-0079`.

### Audiences and resources

An audience belongs to the application registered with it, and that
application can name the roles it requires. A delegator holds an audience or a
resource only when this service would issue them a token for that application,
checked at the grant and at each use. In product mode, an audience no
application is registered for is refused.

A resource that is not an absolute URI, such as `payroll-table`, is a tool's own
name for something. No application is asked about it. It limits the delegation,
as an operation does.

**An application that names no required role is open to everybody.** Anyone
can delegate its audience. Give a sensitive API a required role before agents
are allowed near it.

## One agent delegating to another

This is agent-to-agent delegation. An agent can pass on what it was given when its own delegation has a `depth`
above 1 and names the next agent in `delegates`. The new delegation names its
`parent`.

A delegation under another can only be narrower. It cannot:

* add a scope, an audience, a resource, an operation or a further agent;
* start earlier or end later than its parent;
* ask for a weaker approval;
* let its agent run with nobody present where the parent does not. Where the
  parent does, the new one still has to say so;
* go deeper than its parent allows;
* name an agent already on the chain.

Each limit is checked when the delegation is made and again at every use,
against the parent as it is then. A chain is at most 64 delegations long.

## An agent that takes delegations only from another agent

Some agents are meant to be handed work only by other agents, such as a
specialist agent that only a planning agent calls. Such an agent can be marked
**onward only**. It
then takes a delegation only from another agent that hands one on, and nobody
delegates to it directly.

Two kinds of delegation to an agent are told apart here:

* A **direct delegation** is one a person gives an agent themselves: the
  delegator is the person (or another party that is not an agent, such as an
  application), and it is the first link of its chain.
* An **onward delegation** is one an agent hands on to another agent, within a
  delegation it holds that names the second agent in `delegates`. Its
  delegator is an agent, and its chain still begins with the person who gave
  the first agent its delegation.

An agent that is not onward only takes both. An onward-only agent takes only
the second kind.

By default an agent is not onward only. A person may delegate to it directly,
as to every agent before this setting existed. A Security Administrator sets
the mark:

```
POST /admin-api/agents/setOnwardOnly
{"id": "…", "onwardOnly": true}
```

`false` takes it off. In the console it is on the agent's *Limits* tab, and the
agent's *Overview* says which it is. The change is audited. Over LDAP the
attribute is `stsAgentOnwardOnly`, and only a Security Administrator writes
it, in every mode.

While an agent is onward only:

* the user portal does not list it under *Which agent?*;
* a delegation to it from a person, or from any other party that is not an
  agent, is refused, whichever way it is asked for: the portal, the
  `/account-api`, an administrator acting for a person through `/admin-api`
  or the console, and a grant made at an agent platform's first use. The
  refusal is recorded as `STS-AGENT-1048`;
* an agent that holds a delegation naming it in `delegates` can still hand
  that delegation on to it, exactly as before.

**Marking an agent onward only revokes every direct delegation to it.** Each
one is revoked exactly as if it had been withdrawn: what the agent handed on
from it is revoked with it, each has the audit row and the signal a
withdrawal has, and the tokens issued on it are treated as a withdrawal's
are. The answer says how many were revoked, and the act's audit row records
the number. An onward delegation to it, handed on by another agent, is left as
it is.

**Taking the mark off restores nothing.** A revoked delegation stays revoked;
the person delegates again if they want to. The mark is also checked at every
use, as every other limit is, so a delegation that was being granted at the
very moment the agent was marked is refused at its first use with
`STS-AGENT-1048` if it was not revoked.

Over SCIM, the Agent resource carries the mark as `onwardOnly` in this
service's extension, `urn:ietf:params:scim:schemas:extension:iya-sts:2.0:Agent`.
Only a caller holding the Security Administrator role changes it there, and a
change has the same effect as above.

## An agent that runs with nobody present

This is sponsor-to-agent delegation that is `unattended`. An
agent that works on a schedule has no person's token to exchange. Its
sponsor makes it a delegation with `unattended` set to `true`, or ticks **May
run with nobody present** in the portal. The agent then asks for a token with
its own credential alone:

```
POST /oauth2/token
grant_type=client_credentials&scope=ledger.read&resource=https://ledger.example.com
```

The token is about the agent: `sub` is the agent, and `situation` is
`agent-for-sponsor`. It has a `relationshipId` and a `sessionId`, and no more
than the delegation passes on. There is no refresh token. The agent has to run
on a known [agent host](agents.md#agent-hosts).

* **Only the agent's sponsor can grant this.** When the agent gets a new
  sponsor, what the former one granted stops, and the new sponsor grants it
  again.
* **An agent that was let once has no token of its own again.** While the
  delegation is suspended, expired or revoked, or when the term was taken
  away, the request is refused. It does not fall back to a token that no
  delegation limits. Tokens it holds of its own stop when the delegation is
  made.
* **The agent's client needs a role for each permission.** A client that asks
  for itself is issued a permission of an API only where one of its
  [roles](oauth-oidc.md#permissions-on-another-application-delegated-or-the-applications-own)
  authorizes it. The delegation does not replace that. The request names the
  permission by its full identifier.
* **An operation that needs a person's approval still needs it.** The agent
  names the action in `authorization_details`, and waits, as in
  [Agent approvals](agent-approvals.md).
* With several such delegations the request names one in `agent_delegation`,
  or a session of it in `agent_session`. Without a name it is refused. One
  that another agent passed on is used only when it is named, and takes
  nothing from the agent's own token.

In GNAP the agent's client asks for a token with no user, and names a
delegation in `agent_delegation` beside `access_token`. In WS-Trust it issues a
token about itself. A WS-Trust request can name neither a delegation nor an
action, so with several delegations, or where an approval is needed, it is
refused there.

An agent that nobody ever gave such a delegation has a token of its own, which
acts for nobody. See [What an agent may do](agents.md#what-an-agent-may-do).

## Withdrawing it

The states of a delegation are in
[Object lifecycles](object-lifecycles.md#agent-delegation).

Revoking a delegation revokes every delegation made under it. The next token
request below it is refused, on every process and node of the cell.

If the same delegation is made twice at the same moment, one of the two is
used, and revoking either one ends both.

A token that was already issued is not recalled by the delegation alone. Its
lifetime is short, and [introspection](agent-tokens.md#what-the-token-says)
reads the delegation again.

## Delegation without an agent

When no party is an agent, nothing on this page applies. The rules for
applications and people are in
[Delegation and impersonation](delegation.md). A token whose `act` names an
agent is not one of these, even when the client that presents it is no
agent: such a client cannot exchange it (`STS-AGENT-0110`) unless the agent's
application names it in `oauthAgentGateway` and the token is addressed to it.
It then [stands in for the agent](agent-tokens.md) on this delegation.

---
title: "Agent delegation"
---

# Agent delegation

> **Draft for 1.3.0.** A heading marked *(planned)* is not in the service
> yet. [Agent identity](agent-identity.md#status) lists what is in place.

A delegation records that one party passes part of what it holds to one
agent, until a stated time. It is an entry in the realm's directory, under
`ou=delegations`. No token about an agent is issued without a live one, and a
live one does not by itself issue a token.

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
| `depth` | How many hops it covers, itself included. The default is 1: the agent may act and may not pass anything on |
| `delegates` | The agents it may be passed on to |
| `parent` | The delegation this one is made under |

`suspend`, `resume` and `revoke` take the delegation's `id`, and
`GET /admin-api/agent-delegations?relationship=<id>` reads one with its
history. The full list of members is in the
[management API reference](openapi/).

### In the user portal *(planned)*

A person makes, reads, suspends, resumes and revokes their own delegations in
the portal. The person who is signed in is always the delegator. No form or
request names somebody else.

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

### Audiences and resources *(planned)*

An audience belongs to the application registered with it, and that
application can name the roles it requires. A delegator will hold an audience
or a resource only when they hold a role its application requires, checked at
the grant and at each use. In product mode, an audience no application is
registered for is refused.

**An application that names no required role is open to everybody.** Anyone
can delegate its audience. Give a sensitive API a required role before agents
are allowed near it.

## One agent delegating to another

An agent can pass on what it was given when its own delegation has a `depth`
above 1 and names the next agent in `delegates`. The new delegation names its
`parent`.

A delegation under another can only be narrower. It cannot:

* add a scope, an audience, a resource, an operation or a further agent;
* start earlier or end later than its parent;
* ask for a weaker approval;
* go deeper than its parent allows;
* name an agent already on the chain.

Each limit is checked when the delegation is made and again at every use,
against the parent as it is then. A chain is at most 64 delegations long.

## Withdrawing it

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
[Delegation and impersonation](delegation.md).

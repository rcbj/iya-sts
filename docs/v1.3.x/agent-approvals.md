---
title: "Agent approvals"
---

# Agent approvals

> **Draft for 1.3.0.** Approval of one transaction is in place. What is marked
> *(planned)* is still being built.
> [Agent identity](agent-identity.md#status) lists the state of each part.

Some actions should wait for a person. A delegation can say so with
`approval`:

| Value | Before the agent's token is issued |
|---|---|
| `none` | Nothing is asked |
| `ciba` | A person approves the action |
| `webauthn` | A person approves it with a passkey or a security key |

## One transaction

This is the default in every realm. The agent names one action in its token
exchange, waits while a person decides, and then gets one token for it.

1. The agent sends `authorization_details` with the operation, the resource
   and whatever else the person should know. That can be deleting a record,
   sending a contract or paying an invoice. The members are in
   [Approving one transaction](agents.md#approving-one-transaction).
2. The answer is `authorization_pending`, and a person is asked.
3. The person signs in to the user portal and opens **Agent approvals**. The
   page shows the agent, whom it acts for, the operation, the resource, every
   detail as the agent sent it, the permissions, the risk and the time left.
   A payment also shows its payee, amount and currency.
4. The agent repeats its request. Once approved, it is issued one short token.

The agent never handles the person's credential, and the realm's
[CIBA](oauth-oidc.md#backchannel-sign-in-openid-connect-ciba-core-10) setting
does not matter: `ciba` is the name of the kind only.

An approval is for one action, and it is spent once. It is bound to the agent,
the delegation, the session, the operation, the resource and every detail.
Anything different is another action, and needs another approval.

An approval is refused when it has expired, was denied, was already spent, or
was answered by somebody who was not asked. **An agent cannot approve its own
action**, with its own client or any other credential bound to it.

**A transaction id is asked about once.** The same id is not put to anybody
again until 24 hours after its request expired, even when it was denied. An
agent cannot repeat a question until somebody says yes.

### Who is asked

The person who made the delegation is asked. When a group, an application or
another agent made it, that is the person at the start of the chain, or the
sponsor when the sponsor is a person.

When that person is not available, everybody in the group with an email
address in the directory is asked, and the first answer decides. Not available
means that the account is disabled, or that nobody answered in the first half
of the time. With nobody to ask, the action is refused.

The mail only says that something is waiting. The answer is given signed in.

Approving needs a sign-in of the last five minutes, and with `webauthn` one
with a passkey or a security key. An approval that the agent has not used yet
can be withdrawn on the same page.

### What an approval does not do

Approving does not widen the delegation. An action outside it stays refused.

## A recurring activity *(planned)*

Asking every Friday about the same payment teaches people to press *Approve*
without reading. A standing approval covers one recurring activity instead:
one agent, one operation, one resource, and its limits.

It is **off by default**. A security administrator turns it on for the realm,
with `POST /admin-api/agent-standing/enable`. A realm administrator cannot.

Every run is still decided. The delegation, the credential and the session are
read again each time. The standing approval ends at the first of these:

| Limit | Default |
|---|---|
| A date | 90 days after the approval. A later one is refused |
| A number of runs | 100. The 101st is refused |
| A new kind of error | The first one not seen before under this approval |
| A rise in risk | A run whose risk level is HIGH |

Leaving out a limit gives the default. It never means *no limit*.

A run outside the limits, such as another payee or a larger amount, needs a
one-transaction approval. Revoking the standing approval stops the next run.

### Example

Alice's assistant pays the same contractor 400 USD every Friday. She approves
that once. Each Friday the payment goes through without a question. When the
invoice is 450 USD, she is asked about that payment.

## In the user portal *(planned)*

A person sees what is waiting, and approves or rejects it, on
`/portal/agent-approvals`. Notices about their agents are on
`/portal/agent-notifications`. Sign-in requests stay on their own page.

## When something goes wrong

A [restriction hold](agents.md#restriction-holds) stops every agent acting for
one person on one host, and tells that person and an administrator. Standing
approvals are kept through a hold, so nothing has to be approved again when
the hold is lifted.

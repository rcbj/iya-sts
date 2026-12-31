---
title: "Agent approvals"
---

# Agent approvals

> **Draft for 1.3.0.** Approval of one transaction and standing approvals are
> in place for token exchange and for GNAP. Approval of one transaction is also
> in place for an identity assertion redeemed at a Resource Authorization
> Server ([through a downstream delegation actor](#through-a-downstream-delegation-actor)). A call through a gateway that asks
> by external authorization can also wait for an approval
> ([a call that waits](external-authorization.md#a-call-that-waits)).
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
3. The person signs in to the user portal and opens **Agents**, tab **Approvals**. The
   page has two parts. *Checked by this service* is what the service knows
   itself: the agent that acts for the person, the agents the request came
   through, the operation and the resource, the
   permissions, the risk and the time left. *What the agent says* is what
   the agent wrote: the transaction's id, every detail as it was sent and,
   for a payment, its payee, amount and currency.
4. The agent repeats its request. Once approved, it is issued one short token.

The email that says something waits names the same agents, by the names they
are registered under, and links to the page.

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

#### How they are told

Nobody has to keep a page open and look. Each person who is asked is told in
two ways at once:

| Where | What happens |
|---|---|
| By email | A message says that something waits, names the agents, and says which operation is asked for on which application. Its link opens **Agents**, tab **Approvals**, in the user portal, after the sign-in |
| In the user portal, if it is open | A banner at the top of any page says so and links to the page. Whoever has the page itself open sees the request appear in the list. When somebody else has answered, it goes from the list the same way |

The email needs [mail](mail.md) to be set up, and the realm needs
`global.publicBaseUrl` for the link; without that address the message goes out
without a link. The details, such as an amount, are only on the page. The link
signs nobody in and approves nothing: the answer is given signed in.

The portal is told by a [Shared Signals event](shared-signals.md#something-waits-for-a-person).

Approving needs a sign-in of the last five minutes, and with `webauthn` one
with a passkey or a security key. An approval that the agent has not used yet
can be withdrawn on the same page.

What counts is what the delegation asks for when the approval is given and
again when it is used. Where a delegation has come to ask for `webauthn`, an
approval that was given as `ciba` is not used, and neither is a standing one:
the agent names the transaction under a new `transaction_id`, and the person
is asked again.

### Stopping the agent

*Deny* refuses one action, and the agent goes on with the rest. **Deny and end
the session** also stops what the agent is doing: the agent session the
request was made in ends, and its tokens stop working the next time this
service is asked about them. Nothing else ends. The delegation stays, and so
do the agent's other sessions, so the agent can start again under the same
delegation.

The denial stands even when the session cannot be ended, and the page says
when that happened. A client of the account API sends `endSession` with a
`deny`, and reads `sessionEnded` in the answer.

### What an approval does not do

Approving does not widen the delegation. An action outside it stays refused.
An approval is for one operation on one resource, and it counts for no other,
at an enforcement point too.

### What the token is for

The token issued on an approval is for the service the transaction's
resource is, or is under. That service is the nearest address over the
resource, from the resource itself up to its origin, that an application
names as its audience or as its permission base. A resource whose path has
more than 32 segments is not looked through: asked for with no audience,
it gets a token for the resource itself.

Of the scopes that name an operation, the token keeps the approved one and
those the realm classes only `read`. The approved operation's scope is kept
in one of two forms:

* its bare name (`pay`), where every audience of the token is that service;
* the permission's whole identifier, where the permission's base is that
  service or an address over the resource.

A permission is the operation of its own name. A permission
`orders.send` is the operation `orders.send`, not `send`: a transaction
approved for `send` does not keep it. **Name the operation in the
transaction (`actions`) and in `agents.operationClasses` as the permission
is named**, or name the permission after its operation.

An application's permission is not kept by its whole identifier when its
permission base is another address than the one it serves. That
identifier names the base as the token's audience, and the token is for
the transaction's service alone. The token is still issued, with its
operation and its transaction. **Give an application that agents are
approved for a permission base under its resource address**, or have the
agent ask for the bare name with the application's audience as the
`resource`. Over CIBA, a request whose only operation scopes are such
identifiers leaves nothing to approve, and is refused before anybody is
asked (`STS-AGENT-0490`).

A transaction's resource can be a name rather than an address (anything
but an `http` or `https` URL, `urn:` names included), such as the
MCP tool `pay` in [a call that needs an approval](external-authorization.md#a-call-that-needs-an-approval).
A name is under no address, so the token is for the application the
request names: its one `resource` (or `audience`) must be the address of
one application whose gateway rules name that tool for the transaction's
operation. The token is for that application alone, with only its
scopes. A request with no audience, with several, with an address no
application answers to, or with an application whose rules do not name
the tool, is refused with `invalid_target` (`STS-AGENT-0985`). The name
itself is never the token's audience.

<a id="through-a-gateway"></a>

### Through a downstream delegation actor

The approval belongs to the agent's delegation, and the agent asks for it. A
[downstream delegation actor](downstream-delegation-actors.md) the delegation
is presented through, a product in front of tools or another agent, is not
asked, and it asks for nothing.

Over agentgateway, an MCP gateway acting as the downstream delegation actor, the assistant gets its token from the payroll service's
Resource Authorization Server:

1. The assistant asks the realm for an identity assertion (ID-JAG) that
   carries the one transaction: an `agent_transaction` entry in
   `authorization_details`
   ([An assertion that carries one transaction](agent-tokens.md#an-assertion-that-carries-one-transaction)).
2. It redeems the assertion at the Resource Authorization Server. While the
   person has not answered, the redemption answers `authorization_pending`.
   The draft defines no such wait: it is an extension of Iya-STS's
   ([how it differs from an ordinary exchange](agent-tokens.md#how-it-differs-from-an-ordinary-token-exchange)).
3. The person signs in to the user portal, with a passkey or any other MFA
   method the realm allows, and approves it on the **Approvals** tab, as above.
4. The assistant presents the assertion again and gets its token, bound to
   its own key. It calls through agentgateway with that token, and the
   gateway makes its ordinary token exchange for the tool, decided on the
   assistant's delegation.

On each call agentgateway asks Iya-STS by
[external authorization](external-authorization.md) and passes on the
`Authorization` header and the DPoP proof. Because the token is bound to the
assistant's key, Iya-STS checks the proof, so a copy of the token gets nobody
a tool. The approved call is made once.

### Asked before every call

An agent's call can pass through other parties before it reaches the one that
does the work. In front may be one or more **downstream delegation actors**:
an AI gateway, an MCP gateway, or another AI agent that passes a task on over
A2A. At the end is the **acting party**: the service provider, the MCP tool,
or the A2A agent that performs the approved operation. Any of them may ask
Iya-STS by [AuthZEN](authzen.md) before every call. The rule is the same
whatever they are:

* **A downstream delegation actor checks the approved token.** It names the
  token it was shown in `context.sts_agent`: its `jti`, and its `ath`, the
  base64url SHA-256 of the token as DPoP defines it (RFC 9449 section 4.2),
  which shows it holds the token. Where a person's approval was spent on that
  very token, the approved operation, on the approved resource, is answered
  yes as often as the actor asks, until the token expires, and nothing is
  spent. A retry is answered the same way.
* **The acting party still asks for itself**, as it did before, naming the
  transaction it is about to perform. Its answer is the same whether or not
  anybody checked in front of it, so the approval is counted where the work is
  done.

Iya-STS does not need to know which party in the chain is which: a question
that shows the token is a check, and a question that does not is decided as it
always was.

What makes it sound:

* **One approval, one token.** The approval is spent once, when the token is
  issued, by one statement on the cluster's claim store that every node
  agrees on at once. Only the token minted on that spend is recorded on the
  approval, by its `jti`, its expiry and its hash, never the token itself. An
  operation that fails after the spend gives the spend back, and the record
  with it.
* **A check is read, never written.** Each check verifies that the spend
  still stands in the claim store, that the token has not expired or been
  revoked, that the agent, the delegation and the session still allow it (a
  hold is a no), that the caller may ask about the application the token was
  issued to, and that the question is about the approved operation. A node
  that has not yet heard of the approval answers no.
* **A `jti` alone is not enough.** A `jti` is an identifier and can turn up
  where the token does not, in a log for example, so a check without the
  token's hash, or with another token's, is a no.
* **Doing the work once is the acting party's part.** The same token may reach
  it more than once. Its token exchange is answered with the same token, with
  the same `jti`, so an acting party that refuses a `jti` it has already acted
  on does the approved work once. RFC 7523 and the ID-JAG draft leave this
  check to the receiver in the same way. An acting party that runs as several
  instances keeps that record where all of them can see it.
* **The acting party asks without the token.** Showing the token makes a
  question a check, and a check spends nothing. A party that does the work and
  only checks therefore skips its own once, just as a party that does not ask
  at all would, so an acting party sends neither `jti` nor `ath`.

## A recurring activity

Asking every Friday about the same thing teaches people to press *Approve*
without reading. A **standing approval** covers one recurring activity
instead: one agent, under one delegation, doing one operation on one resource,
within limits.

It is **off by default**. A security administrator allows it with the policy
[`agent-approval`](#the-policy).

**Only a person's own approval starts one.** When the policy allows it, the
request on the **Approvals** tab has a second choice: *Let this repeat*. The
person fixes what may differ from one run to the next. No administrator, no
API client and no agent can give one.

| For each detail, the person chooses | A run is covered when |
|---|---|
| The same value *(the default)* | It carries exactly that value |
| Up to this value, for a number | It carries a number no larger |
| Any value | Whatever it says, and also when it is left out |

The operation, the resource, the permissions and where the token is used are
always fixed. A payment is the same rule: its payee and its currency are
always fixed, and its amount is a ceiling unless the person fixes that too. A
run that lacks a detail the person fixed or capped, or adds one, is outside the
limits.

Every run is still decided, and is still one transaction with an id of its
own. The delegation, the credential, the session and any hold are read again
each time. A run is counted once across all nodes. When it cannot be counted,
nothing is issued.

A standing approval ends at the first of these:

| Limit | Default | The policy may set |
|---|---|---|
| A date | 90 days after the approval | 1 to 366 days |
| A number of runs | 100, the approved action included. The next one asks a person | 1 to 1000 |
| A new kind of error | The first refusal of a kind not seen before under this approval | Whether it ends one |
| A rise in risk | A run whose risk level is HIGH | HIGH, or MEDIUM |

When its delegation has ended and another takes its place, the old
delegation's approvals are ended by the next clean-up, which runs every
minute. No run was let through on them before that: a run is decided on its
delegation first.

A run that is refused counts wherever it was asked for: a token exchange, a
run with nobody present, a GNAP grant or a Transaction Token. A risk that ends
it does so also when another rule refuses the run first, and when it was put
back after a review.
The risk is read when a run is asked for: one that rose and fell again between
two runs ends nothing.

Leaving out a limit gives the policy's. It never means *no limit*. When the
policy is made stricter, or is switched off, that counts from the next run.

**A run outside the limits is not refused. It asks the person** about that one
transaction, as if there were no standing approval.

### The policy

`agent-approval` is an [XACML](xacml.md) policy in the realm's repository. A
realm has none until a security administrator makes one from the template
*Standing approvals (AI agents)*, on the console or with
`POST /admin-api/xacml/create-from-template`. Missing, disabled or damaged, it
allows no standing approval.

| The template asks | It means | Default |
|---|---|---|
| `personChooses` | The person chooses how long and how many runs. Off, they get exactly the limits below | no |
| `administratorChooses` | An administrator may shorten a schedule | no |
| `maxDays` | The longest it may last, 1 to 366 days | 90 |
| `maxRuns` | The most runs it may cover, 1 to 1000 | 100 |
| `endOnNewError` | It ends on the first refusal of a kind it has not met | yes |
| `endAtRisk` | The risk level that ends it, `HIGH` or `MEDIUM` | `HIGH` |

One agent can have another policy. A security administrator names it on the
agent's page in the console, or with
`POST /admin-api/agents/setApprovalPolicy`,
`{"id": "…", "policy": "monthly"}`, and the agent's owner and its operators
cannot. An agent whose named policy is gone may repeat nothing. The policy it
names has to be a single XACML policy that sets the limits, as the template's
does. A policy set, or a policy of another kind, is refused, and one that
becomes so later allows nothing.

**Only a [security administrator](security-administrator.md) can create,
change, enable, disable, rename or delete such a policy**, on the console, with
the management API (`admin:security`) or over LDAP. A realm administrator with
Admin Write is refused, also when the change would turn an ordinary policy into
one of these. Every other XACML policy stays with Admin Write, the realm's
`agent-authorization` among them, and that one can only narrow what may repeat.

**The realm's policy [`agent-authorization`](agents.md#the-policy) is asked as
well, and both have to permit.** They are asked twice: with the action
`let-repeat` when a person approves, and with `repeat` before every run. Each
sees the attributes every agent policy sees, and these:

| Attribute | What it holds |
|---|---|
| `urn:sts:xacml:agent:repeat-days` | For how many days, an integer |
| `urn:sts:xacml:agent:repeat-runs` | How many runs, or the number of the run that is asked about |
| `urn:sts:xacml:agent:repeat-chosen-by` | `policy`, `person` or `administrator`: who chose the schedule |
| `urn:sts:xacml:agent:repeat-new-error` | Whether a new kind of error was met |

A policy of your own states its limits in the advice of its Permit, as the
template does. A Permit that states none allows nothing.

### Ending one

The person revokes it on the **Approvals** tab, where everything that still
repeats is listed. Withdrawing the approval that started it ends it too. The
next run asks again.

Administrators see them on **Directory → Agents → Standing approvals** of the console, or
at `GET /admin-api/agent-standing`, can revoke one,
and can shorten its schedule where the policy allows that. They can never
lengthen it. After a review, one that ended on an error or on risk can be put
back with `POST /admin-api/agent-standing/restore`, with the runs it had left.

### Example: tidying up

A support agent deletes the export files it made. Alice approves *delete* on
`https://files.example/exports`, with the detail `reason` fixed to *expired*
and `megabytes` up to 500, for 30 days. Each night the agent deletes them
without a question. The night the reason says *cancelled*, or the size is 900,
Alice is asked about that one.

### Example: a payment

Alice's assistant pays the same contractor 400 USD every Friday. She approves
that once and lets it repeat. When the invoice is 450 USD, she is asked about
that payment.

## With CIBA

An agent does not have to repeat its token request until somebody has
answered. Its client can ask for the approval at the backchannel
authentication endpoint (OpenID Connect CIBA Core 1.0), and is then told by
poll, ping or push, as it registered:

```
POST /oauth2/bc-authorize
Content-Type: application/x-www-form-urlencoded

scope=openid payroll.pay
&login_hint=alice
&binding_message=Invoice 4711
&authorization_details=[{"type":"agent_transaction",
  "transaction_id":"pay-4711","actions":["pay"],
  "identifier":"https://payroll.example.com",
  "payee":"contractor","amount":"100.00","currency":"USD"}]
```

`login_hint` names the person the agent acts for. `resource` names the service
where the delegation has more than one, and `agent_session` the execution
session. The client is the agent's own.

- **It is the same approval.** The request appears under **Agents >
  Approvals**, goes to the same people, and one answer counts, however it was
  asked for. A token exchange that names the same transaction finds it.
- The page shows the `binding_message` as the agent's own words, beside the
  transaction. What is approved is the transaction.
- The token is for that one transaction. No refresh token comes with it, and no
  ID Token: a backup approver may have answered, so the answer proves nothing
  about how the person signed in.
- A denial is `access_denied`, and a request nobody answered in time is
  `expired_token`. A client that registered for ping is notified of those too,
  and one that registered for push is sent the error.
- An operation that needs nobody's approval is refused here: ask for its token
  directly.

Iya-STS has no phone app of its own, so nothing is pushed to a phone. People
are told [as for every approval](#how-they-are-told).

## With GNAP

A GNAP client asks for a transaction as an access right of type
`agent_transaction`, with the same members, beside the rights the token is to
carry:

```json
{
  "access_token": {
    "access": [
      { "type": "crm", "actions": ["read"],
        "locations": ["https://crm.example.com"] },
      { "type": "agent_transaction", "transaction_id": "export-0412",
        "actions": ["export"],
        "identifier": "https://crm.example.com/contacts",
        "details": { "format": "csv" } }
    ]
  }
}
```

A request names one transaction, for one access token. While a person is
asked, the answer holds only `continue`, and the client polls at the pace its
`wait` gives. The approved token's access carries the transaction, and the
token cannot be rotated.

**The grant stays.** For the next transaction, the client modifies the same
grant (RFC 9635, section 5.3) and names a new `transaction_id`. Inside a
standing approval, the token is in that answer. Outside its limits, the grant
is pending again and a person is asked. A transaction that is denied does not
end the grant.

A token derived from another one (RFC 9767, section 4) can wait for an approval
too, for as long as the original token is active. An agent with a recurring
activity needs a grant of its own, which the person approves once.

## In the user portal

A person sees what is waiting, approves or denies it, and revokes what still
repeats on `/portal/agent-approvals`. Notices about their agents are on
`/portal/agent-notifications`. Sign-in requests stay on their own page.

An approval can need a newer sign-in, or a passkey. The page says so above the
button. After **Approve**, the page stays and says why it needs the sign-in.
**Continue** opens a window for it, and the approval is sent when the person
has signed in there. When they cancel, nothing is sent.

A browser that opens no window goes to the sign-in instead and comes back to
this page. **Nothing is approved yet at that point.** The request says that the
approval was not sent, and the person presses **Approve** again.

The page of a delegation, under `/portal/agent-delegations`, says who else can
ask. A delegation with `approval` `none` does not end the asking: the realm's
policy can need an approval for an operation, and so can another delegation of
the chain. Where the realm's policy asks each time for an operation the
delegation lists, the page names that operation.

### In a service of several regions

An agent can ask in a region other than the one the person is homed in. The
request stays there. When the person opens **Agent approvals**, the portal asks
every other region at once what waits for them, and shows one list. The answer
is sent to the region that holds the request, and that region decides: it asks
its own policy, and it measures the age of the sign-in by its own clock and its
own setting.

* **The transfer rules apply.** A request leaves its region only where the realm
  permits the transfer to the person's home, in `cells.permittedTransfers`.
  Where it does not, the page shows how many requests wait there, says why it
  shows no more, and links to that region's own page. With
  `cells.hardGeofence` on, there is no link, and the person cannot answer from
  there.
* **A region that does not answer in three seconds** is named as a gap: the
  page says that something may be missing. It never says that nothing waits
  when it does not know.
* **When the outcome is not known.** A connection can fail after the answer was
  sent. The page then says so and reads the list again. The service does not
  send the answer a second time.
* **Messages.** The person's home sends the message that something waits. It
  names the agents only where the transfer is permitted.

| Code | Meaning |
|---|---|
| `STS-CELL-0222` | A cell did not say what waits there. Logged once until it changes. |
| `STS-CELL-0223` | A cell tells another only the number, because the transfer is not permitted. |
| `STS-CELL-0224` | An answer was sent and its outcome is not known. |
| `STS-CELL-0225` | An answer could not be sent. Nothing was recorded. |
| `STS-CELL-0226` | A request named a region that is none for this person. |
| `STS-CELL-0227` | A cell asked about a person who is not homed there. |
| `STS-CELL-0228` | An approver homed in another cell could not be told. The request is on their list. |

## When something goes wrong

A [restriction hold](agents.md#restriction-holds) stops every agent acting for
one person on one host, and tells that person and an administrator. Standing
approvals are kept through a hold, so nothing has to be approved again when
the hold is lifted.

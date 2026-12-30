---
title: "KAIF, the Kindred Agent Identity Framework (draft)"
---

# KAIF, the Kindred Agent Identity Framework (draft)

> **Draft for 1.3.0**, which is not released yet, so details can still change.

KAIF is an individual Internet-Draft,
[draft-lundholm-kaif-00](https://datatracker.ietf.org/doc/draft-lundholm-kaif/).
It is not a standard, and a later revision can change it. Iya-STS implements
revision 00 **with the differences listed on this page**, and it is off in
every realm until you turn it on.

With KAIF a person authorizes an AI agent to act for them:

1. An application the person signed in to asks for a **delegation grant**,
   with the person's ID token. The grant names one agent and what it may do.
2. The agent exchanges the grant, together with its own **JWT-SVID** (a signed
   token that proves its SPIFFE identity), for a short **access token**.
3. An API asks Iya-STS whether the token is good, and learns the person, the
   agent, and how far down a chain of agents the work has gone.

KAIF uses the same agents, delegations, policy, holds and audit log as every
other agent protocol here. [Agent identity](agent-identity.md) describes them.

## Set it up

Everything below works on a container started as
[Getting started](getting-started.md) describes. The examples write `$STS` for
the realm's address, such as `https://sts.example.com` or
`https://sts.example.com/realm/acme`. Calls to `/admin-api` need an
administrator's token ([Management API](management-api.md)); the console has
the same controls.

1. **Turn KAIF on in the realm.** On the console, open **Protocols > KAIF
   (draft)** and set `oauth2.kaif` to `00`. Or:

   ```bash
   curl -X POST $STS/admin-api/config/set \
     -H 'Content-Type: application/json' \
     -d '{"key": "oauth2.kaif", "value": "00"}'
   ```

2. **Register the applications.** You need the web application the person signs
   in to, the application the agent runs in, and the API the token is for. The
   agent's application needs the token exchange grant type and may delegate to
   the API ([Applications](applications.md)). In product mode the exchange is
   refused without that. All three need the scopes.

3. **Register the agent** and activate it. Give it its application's client
   as a credential, and register the host it runs on
   ([Registering an agent](agents.md)).

4. **Give the agent a SPIFFE identity.** Create a workload entry for it, then
   record the SPIFFE ID as a credential of the agent
   ([SPIFFE](spiffe.md)):

   ```bash
   curl -X POST $STS/admin-api/agents/issueCredential \
     -H 'Content-Type: application/json' \
     -d '{"id": "AGENT_ID", "kind": "spiffe",
          "ref": "spiffe://example.org/agent/reader"}'
   ```

5. **Make the delegation.** The person lets the agent act for them on
   **Agent delegations** in the user portal, or an administrator does it
   ([Agent delegation](agent-delegation.md)). It lists the scopes, the
   audience and the operations. A scope may have `*` for a part, such as
   `vault:read:*`. A pattern never covers a scope that needs a role, or one
   of the service's own protected scopes: list those by name. An agent that
   asks for a pattern with such a scope inside it is refused. In product mode
   the API has to declare each scope a person delegates, and a pattern is
   declared the same way, as a permission of its own. A declared permission is
   an operation, so give it a class that runs without an approval in
   `agents.operationClasses` ([Agent governance](agent-governance.md)).

6. **Set the agent's tier**, unless PROVISIONAL is what you want. A Security
   Administrator sets it on the agent's page, as a number from 0 to 1:

   ```bash
   curl -X POST $STS/admin-api/agents/setAuthorizationTier \
     -H 'Content-Type: application/json' \
     -d '{"id": "AGENT_ID", "tier": "0.8"}'
   ```

## Ask for a grant

The web application sends the person's ID token. It must come from the person
signing in to that application, and the person must still be signed in. An ID
token from a token exchange, or from a grant that uses another issuer's
assertion, is refused.

```bash
curl -X POST $STS/provision \
  -H 'Content-Type: application/json' \
  -d '{"client_id": "WEB_APP", "client_secret": "SECRET",
       "id_token": "ID_TOKEN",
       "agent_id": "spiffe://example.org/agent/reader",
       "scope": "vault:read:*", "ttl_seconds": 3600}'
```

```json
{
  "delegation_id": "...",
  "delegation_token": "eyJ...",
  "expires_at": 1798700000,
  "agent_id": "spiffe://example.org/agent/reader",
  "scope": "vault:read:*"
}
```

`ttl_seconds` is between 60 and 86400. Send `"may_sub_delegate": true` to let
the agent pass work on to another agent. The delegation has to allow a depth
of at least two for that.

The answer is `access_denied` when no delegation from this person to this
agent covers the request. The audit log says which part was missing.

## Exchange it for an access token

The agent fetches a JWT-SVID whose audience is the token endpoint, and
exchanges the grant:

```bash
curl -X POST $STS/oauth2/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token=DELEGATION_TOKEN \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d actor_token=JWT_SVID \
  -d actor_token_type=urn:ietf:params:oauth:token-type:jwt \
  -d audience=https://vault.example.com/ \
  -d scope=vault:read:keys \
  -d client_id=AGENT_APP -d client_secret=SECRET
```

Name exactly one audience. Without `scope` the token has the grant's scopes.
No ID token or refresh token comes with it.

A pattern does not get around the realm's rules. When you ask for
`vault:delete:keys` under a delegated `vault:*:*`, the never list, the
operation classes and the agent policy are asked about `vault:delete:keys`.
When you ask for a pattern itself, they are also asked about every operation
inside it that is on the never list, has a class, or is a permission of the
API, and the pattern is refused if one of those is. An entry of the never list
or of the classes may be a pattern too: `vault:delete:*` bars every scope
inside it. A policy rule of your own
about one scope is not applied to a pattern that covers it, so ask for scopes
by name where you have such rules. An operation
that needs a person's approval is always refused here, because a KAIF request
has no way to ask for one. These rules are asked at the exchange, not when the
grant is issued, so a grant that names such an operation buys no token for it.

The access token says:

| Claim | What it is |
|---|---|
| `sub` | The person, by this service's stable identifier |
| `email` | The person's address, when they have one |
| `actor` | The agent's SPIFFE ID, and a hash of the JWT-SVID it presented |
| `act` | The same agent, in the form RFC-8693 defines, with the agents before it inside |
| `may_act` | The agent's SPIFFE ID |
| `may_sub_delegate` | Whether the agent may pass the work on |
| `kaif` | The tier, the depth, the delegation, the chain of principals, and `derived_from`: the ids of the grant and the tokens this one came from |

## Authorization tiers

The tier decides how long a token lives and how many further agents the work
may reach.

| Tier | Value | Longest token | Further agents |
|---|---|---|---|
| PROVISIONAL | 0 to 0.49 | 5 minutes | none |
| STANDARD | 0.5 to 0.69 | 10 minutes | none |
| VERIFIED | 0.7 to 0.89 | 15 minutes | 2 |
| TRUSTED | 0.9 to 1 | 15 minutes | 3 |

A value between two rows, such as 0.495, is the lower tier. An agent nobody
has rated is PROVISIONAL.

## Pass work on to another agent

A second agent exchanges the **first agent's access token**, with its own
JWT-SVID. This works when all of the following hold:

* the grant was issued with `may_sub_delegate`;
* a delegation from the first agent to the second is in force, made under the
  first one;
* both agents' tiers allow the depth;
* the second agent is not already in the chain.

The second token never has more scope or a later end than the first.

When the first token is bound to a key or a certificate, the second agent does
not prove that key, which it cannot hold. It proves its own identity, and the
delegation from the first agent to it is what allows the exchange.

## Check and revoke

An API checks a token at `/oauth2/introspect`, which answers `active`, the
claims above and the scope. A token is checked again at every use: it stops
being active when the delegation ends, the agent is suspended, a scope is
withdrawn, or KAIF is turned off. A Transaction Token made from it cannot be
replaced after that either.

`/oauth2/revoke` takes the grant or an access token. Revoking a grant ends
every access token that came from it, including the ones further down a chain.

## The metadata

`$STS/.well-known/kaif-metadata.json` lists the endpoints, the client
authentication methods, the algorithms and the tiers. Read the endpoints from
there rather than building them.

## The audit entries

Each grant, access token and revocation is a row of the audit log
(`agent.kaif.provisioned`, `agent.kaif.issued`, `agent.kaif.revoked`) whose
detail holds the draft's entry:

| Member | What it is |
|---|---|
| `kaifAction` | `DELEGATION_PROVISIONED`, `TOKEN_ISSUED` or `TOKEN_REVOKED` |
| `entryId`, `ts` | The entry's own id, and when it was written |
| `agentId`, `humanId` | The agent's SPIFFE ID, and the person's identifier |
| `entry` | The detail as text, exactly as it was hashed |
| `prevHash`, `hash` | The hash of the entry before, and this entry's |

`hash` is the SHA-256, in hexadecimal, of `prevHash`, `ts`, `kaifAction` and
`entry`, one directly after the other. Anybody with the rows can check them:

```bash
printf '%s' "$prevHash$ts$kaifAction$entry" | sha256sum
```

The first entry's `prevHash` is 64 zeros. Each process of each realm has a
chain of its own, so a cluster has several; `prevHash` says which entry
follows which. The rows are also covered by the audit log's own keyed
checksum.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `oauth2.kaif` | `off` | `00` turns the draft's revision 00 on in a realm |
| `oauth2.kaifClientAuthentication` | `required` | `optional` accepts the JWT-SVID without the application's own authentication, as the draft's example does. Whoever holds a grant and an unexpired SVID then gets a token. A request that names an application still has to authenticate as it |
| `oauth2.kaifClockSkewS` | `10` | How many seconds a clock may be off, from 1 to 300. An application's `oauthKaifClockSkewS` is used in its place |

A grant or a JWT-SVID that ended within the skew is still accepted, and the
token it buys ends when the skew does. A clock that is wrong by more than that
makes good grants and SVIDs fail.
[NTP and DNS](sizing.md#ntp-and-dns) says how to keep the hosts on time.

## Where Iya-STS differs from the draft

| The draft | Iya-STS | Why |
|---|---|---|
| An ID token is enough to authorize an agent | A delegation must already exist | Every application a person signs in to holds an ID token, so any of them could authorize an agent |
| The agent's SVID alone gets a token | The application authenticates too, unless the realm turns that off | A stolen grant and SVID are not enough |
| Tokens are signed with RS256 only | The realm's algorithm, ES384 by default | Set the realm to RS256 for a client that reads nothing else |
| `sub` is an email address | `sub` is a stable identifier, and `email` is a claim of its own | An address can change, or be given to somebody else |
| Text and table disagree on whether a STANDARD agent may delegate | It may not | The stricter reading |
| Clock skew is fixed | It is a setting, 10 seconds by default | Deployments differ |
| Its own endpoint paths | The paths this service has, named in the metadata | One token endpoint for every protocol |
| A revocation is answered with JSON | An empty 200 | RFC-7009 says so |
| Introspection and revocation take JSON | They take a form | RFC-7662 and RFC-7009 say so |
| A key set may be cached for a time | `Cache-Control: no-store` | A withdrawn key stops being used at once |
| The certificate thumbprint has a prefix | Plain base64url in `cnf` | RFC-8705 says so |
| `rollback_window` | Left out | The draft gives it no behavior |
| One audit chain | One for each realm and process | Issuing a token does not wait for every other |

These readings are stricter where the draft leaves room: `*` covers exactly
one part of a scope; one audience has to be named; `authorization_details` is
refused; and the depth is held to the tiers of both agents in a hand-over.

## What is refused

| Error | Status | When |
|---|---|---|
| `invalid_request` | 400 | A parameter is missing or malformed, or KAIF is off |
| `invalid_client` | 401 | The JWT-SVID or the application's authentication is not good |
| `invalid_grant` | 400 | The grant or token is not good, has ended, or is another agent's |
| `invalid_scope` | 400 | More than the grant has, or something the realm's rules do not allow |
| `invalid_target` | 400 | The agent's application may not delegate to that API |
| `insufficient_trust` | 403 | The agent's tier does not allow passing work on |
| `delegation_depth_exceeded` | 403 | The chain would be deeper than allowed |
| `temporarily_unavailable` | 503 | Something the decision needs could not be read. Try again |

The audit log names the exact reason with an
[error code](error-codes.md) that starts `STS-KAIF`.

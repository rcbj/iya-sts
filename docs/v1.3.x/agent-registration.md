---
title: "Agents that register themselves"
---

# Agents that register themselves

An agent can ask a realm for its own registration. It uses OAuth 2.0 Dynamic
Client Registration ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)) and
one extension member, `agent_registration`. One request makes an OAuth client
and a pending [agent](agents.md) that holds it, or it makes neither.

**A registration is a request, and never a permission.** The agent is
*pending*. No token is issued to it until its owner or an administrator
activates it. What it may do for a person is then decided by a
[delegation](agent-delegation.md), as for any other agent.

## What is RFC 7591, and what is ours

**This page is the specification of our extension.** It is version `1`. It is
not a standard, and it is not a draft of one: no adopted specification covers
the registration of an agent.

| Part | Where it comes from |
|---|---|
| The endpoint, the client metadata, the answer and its status codes | RFC 7591 |
| Reading, changing and deleting the registration | RFC 7592 |
| The software statement, and that its claims take precedence | RFC 7591 section 2.3 and section 3.1.1 |
| How a client finds the endpoint | RFC 8414, `registration_endpoint` |
| `agent_registration`, and everything in it | This extension |
| `agent_registration_versions_supported` in the server metadata | This extension |
| That an agent is made with the client | This extension |

RFC 7591 section 2 lets a client send members that a server does not know,
and the server ignores them. So a registration without `agent_registration`
is what it always was, and a server that does not know the member registers
an ordinary client. **An agent was registered only where the answer carries
`agent_registration.agent_id`.**

## Turning it on

It is off by default.

| Setting | Default | What it does |
|---|---|---|
| `agents.registrationSponsor` | empty | The username of the person who is the owner and the sponsor of every agent that registers itself. Empty turns the extension off. Only a Security Administrator may change it |
| `agents.registrationsWaiting` | `20` | How many such agents may be pending at once |

The rules for [client registration](applications.md) apply first. In product
mode the endpoint is closed except to a trusted software statement, unless
`oauth2.openRegistration` is on.

Then the realm's access-control policy decides. Its parameter
`agentRegistrants` lists whose agents may register themselves:

| Value | Whose agents |
|---|---|
| `publisher` (the default) | An agent described in a software statement that the realm trusts |
| `anyone` | An agent described by the request alone |
| `none` | Nobody's |

## The request

The client sends its metadata to the registration endpoint, with this member:

| Member of `agent_registration` | Type | Required | Meaning |
|---|---|---|---|
| `version` | string | yes | `"1"` |
| `name` | string, at most 256 characters | yes | What people see |
| `purpose` | string, at most 1024 | yes | What the agent is for |
| `description` | string, at most 1024 | no | More about it |
| `instance_id` | string, at most 256 | no | Which instance of the software this is. One instance is registered once |
| `operations` | array of at most 64 strings | no | The operations it would ask for |
| `resources` | array of at most 64 strings | no | The resources it would use |
| `owner` | string, at most 256 | no | The username of the person it proposes as its owner |
| `sponsor` | string, at most 256 | no | The username of the person it proposes as its sponsor |

A member that version `1` does not define is refused, and nothing is
registered.

`owner` and `sponsor` are accepted only in a trusted software statement.
Otherwise anybody could use the endpoint to send people requests.

```http
POST /oauth2/register HTTP/1.1
Content-Type: application/json

{
  "client_name": "Payroll assistant",
  "grant_types": ["authorization_code", "refresh_token"],
  "redirect_uris": ["https://assistant.example.com/callback"],
  "software_statement": "eyJhbGciOiJQUzI1NiJ9..."
}
```

The claims of that software statement, which the software's publisher signed:

```json
{
  "iss": "https://publisher.example.com/",
  "software_id": "payroll-assistant",
  "agent_registration": {
    "version": "1",
    "name": "Payroll assistant",
    "purpose": "Finds the exceptions in this week's payroll.",
    "operations": ["read"],
    "resources": ["https://payroll.example.com/"],
    "sponsor": "dana"
  }
}
```

A software statement can carry the member whole or not at all: where a
trusted statement has it, the one beside the statement is not read.

## The answer

It is RFC 7591's, with two members added to `agent_registration`:

| Member | Meaning |
|---|---|
| `agent_id` | The agent, as a `urn:uuid:` URN. It is the `sub` of the agent in tokens |
| `agent_status` | `pending`. It is in this answer only, because it changes |

```json
{
  "client_id": "sts-client-5f0c...",
  "client_secret": "...",
  "registration_client_uri": "https://sts.example.com/oauth2/register/sts-client-5f0c...",
  "registration_access_token": "...",
  "agent_registration": {
    "version": "1",
    "name": "Payroll assistant",
    "purpose": "Finds the exceptions in this week's payroll.",
    "operations": ["read"],
    "resources": ["https://payroll.example.com/"],
    "sponsor": "dana",
    "agent_id": "urn:uuid:6d0b2c0e-5a53-4f0b-9a55-0b7f0a3f1c11",
    "agent_status": "pending"
  }
}
```

The answer does not say whether the person named as the sponsor exists.

## The refusals

| Status | `error` | When |
|---|---|---|
| 403 | `access_denied` | The policy does not let this caller register an agent |
| 400 | `invalid_client_metadata` | The member is not as version `1` has it, it names a person outside a trusted software statement, or this instance is registered already |
| 503 | `temporarily_unavailable` | As many agents wait as may, another agent is being registered at that moment, or the agent could not be made |

Any other refusal is RFC 7591's.

## What happens next

1. The agent is pending. Its owner and its sponsor are the person that
   `agents.registrationSponsor` names.
2. The person proposed as the sponsor is asked in the user portal, and becomes
   the sponsor by accepting. Declining changes nothing.
3. The proposed owner, the operations and the resources are only a proposal.
   They stay on the client's registration for whoever decides. Nothing in this
   service grants them by itself.
4. The owner or an administrator activates the agent, or ends it.
5. The agent's client starts inactive, because the agent was pending when it
   was recorded. The owner or an administrator activates that credential once
   the agent is active: on the agent's page in the console, or with
   [`activateCredential`](agents.md#the-management-api). Until then the client
   cannot sign in.

## What the registration access token does not do

RFC 7592 gives a client a token to manage its own registration. For the client
of an agent, that token reads the registration. It does not change or delete
it, so it changes neither the owner nor the sponsor, and it does not activate
the agent. An administrator or the owner does those things.

## How a client finds out

Where the extension is on, the server metadata
([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)) says so:

```json
{
  "registration_endpoint": "https://sts.example.com/oauth2/register",
  "agent_registration_versions_supported": ["1"]
}
```

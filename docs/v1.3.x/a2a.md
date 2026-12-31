---
title: "Agent Cards for the A2A protocol"
---

# Agent Cards for the A2A protocol

The [Agent2Agent (A2A) protocol](https://a2a-protocol.org/latest/specification/)
lets a client, or another agent, give an agent work. Before it does, it reads
the agent's **Agent Card**: a JSON document that says what the agent does, at
which address it answers, and which access token it takes.

Iya-STS keeps the card of each [agent](agents.md) it knows. It signs the card,
publishes it, and lists it in a registry for the callers you admit. The agent
itself answers the A2A messages. Iya-STS does not.

**A new card is shown to nobody.** An administrator says who may see it.

## Setting it up

The example is an agent called *Ledger agent* in the realm `acme`, whose OAuth
client is `ledger-agent`. It answers A2A at `https://ledger.example/a2a`.

You need an agent that is [registered and active](agents.md#lifecycle), with an
OAuth client as one of its [credentials](agents.md#credentials-and-workload-bindings).

1. **Write the card.** Leave out anything about security: Iya-STS adds it.

   ```json
   {
     "name": "Ledger agent",
     "description": "Posts entries to the general ledger and reads balances.",
     "version": "1.0.0",
     "supportedInterfaces": [
       { "url": "https://ledger.example/a2a",
         "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }
     ],
     "capabilities": { "streaming": true },
     "defaultInputModes": ["application/json"],
     "defaultOutputModes": ["application/json"],
     "skills": [
       { "id": "post-entry", "name": "Post an entry",
         "description": "Posts one entry.", "tags": ["ledger"] },
       { "id": "read-balance", "name": "Read a balance",
         "description": "Reads the balance of one account.",
         "tags": ["ledger"] }
     ]
   }
   ```

2. **Store it.** In the console, open **Directory → Agents**, the agent, then
   the **Agent Card** tab. Paste the card, choose who it is shown to, and press
   **Save Agent Card**. The management API does the same:

   ```bash
   curl -X POST https://localhost:8081/realm/acme/admin-api/agents/setCard \
     -H "Authorization: Bearer $ADMIN_TOKEN" \
     -H 'Content-Type: application/json' \
     --data "$(jq -n --arg id "$AGENT_ID" --rawfile card card.json \
       '{id: $id, card: $card, visibility: "registry"}')"
   ```

3. **Give each skill a scope of its own**, if a token should be limited to one
   skill. The application `ledger-agent` needs a permission base URI, such as
   `api://ledger/`. Then press **Make the skills permissions**, or call
   `POST /admin-api/agents/importCardSkills` with the agent's `id`. The
   application gets the permissions `api://ledger/post-entry` and
   `api://ledger/read-balance`, and the published card asks for the matching
   one at each skill. Nobody holds a new permission until you
   [grant it](delegation.md).

4. **Read the published card.**

   ```bash
   curl https://localhost:8081/realm/acme/a2a/agents/$AGENT_ID/agent-card.json \
     -H "Authorization: Bearer $TOKEN"
   ```

## Who sees a card

| Shown to | Who that is |
|---|---|
| `nobody` | The default. The card is kept and not published. |
| `registry` | A caller with an access token of this realm, if the realm's access-control policy admits that kind of caller. |
| `everybody` | Anyone, with no token. |

Any other request gets the same 404, whether the agent, its card or the right to
see it is what is missing. A card is also a 404 while the
[agent policies](agent-authorization.md) do not let the agent work, for example
when it is suspended, on [hold](agents.md#restriction-holds), or marked as
compromised.

The access token must be meant for this realm. A client asks for one with
`resource=https://localhost:8081/realm/acme/resource`.

**Which kinds of caller read the registry** is the `agentCardReaders` parameter
of the realm's [access-control policy](agents.md#who-may-administer-an-agent-is-a-policy):

| Word | Caller |
|---|---|
| `agent` | An agent, for itself or for somebody |
| `application` | A client with a token of its own |
| `person` | A client with a person's token |

All three are admitted at first. `none` leaves only the cards shown to
everybody.

**Who stores a card** is a question to the same policy. An administrator may. An
agent's owner may when you add `setCard` and `importCardSkills` to
`ownerAgentActions`.

## The registry

`GET /a2a/registry/agents` lists the cards the caller may see.

| Parameter | What it finds |
|---|---|
| `skill` | Cards with a skill of this id |
| `tag` | Cards with a skill that has this tag |
| `q` | Cards whose name, or whose skills' names, have every one of these words |
| `limit` | At most this many are read for the page: 1 to 50, and 20 if you leave it out |
| `cursor` | The `next` of the page before |

```bash
curl "https://localhost:8081/realm/acme/a2a/registry/agents?tag=ledger" \
  -H "Authorization: Bearer $TOKEN"
```

```json
{
  "agents": [
    { "id": "8ce1d091-16f1-4e23-ade5-90540ce38f8b",
      "name": "Ledger agent",
      "description": "Posts entries to the general ledger and reads balances.",
      "version": "1.0.0",
      "skills": [
        { "id": "post-entry", "name": "Post an entry", "tags": ["ledger"] },
        { "id": "read-balance", "name": "Read a balance", "tags": ["ledger"] }
      ],
      "url": "https://localhost:8081/realm/acme/a2a/agents/8ce1d091-16f1-4e23-ade5-90540ce38f8b/agent-card.json" }
  ],
  "next": null
}
```

Upper and lower case are the same. A page can hold fewer agents than `limit`, or
none, while `next` still names another page: cards you may not see are left out
after they are read. Go on until `next` is `null`.

A2A describes registries and does not define an interface for one, so this one
is Iya-STS's own.

## What Iya-STS adds to a card

A card that has no `securitySchemes` and no security requirement is published
with these three schemes. A client may use any one of them.

| Scheme | What it says |
|---|---|
| `oauth2` | The authorization code flow with PKCE, at this realm |
| `oauth2ClientCredentials` | The client credentials flow, at this realm |
| `openIdConnect` | The realm's OpenID Connect discovery document |

A card that says anything about security is published as you wrote it.

## The signature

Each card is signed as section 8.4 of A2A 1.0 describes: a JWS over the
card's canonical form (RFC-8785), in `signatures`. The keys sign cards and
nothing else. They are at `/a2a/jwks`, which each signature names in `jku`.

ES256 is the default. Add `ML-DSA-65` to `a2a.signingAlgorithms` to put a
post-quantum signature beside it.

The keys are rotated with the credential signers
(`keys.credentialSignerRotationIntervalDays`). `/a2a/jwks` has the newest two of
each algorithm, so a second rotation takes a key out for good.

**A client should not trust a `jku` by itself.** It is part of the card, so it
only means something when its address is this realm's.

The A2A Python SDK (1.4.1) removes every empty text, list and map from a card
before it checks the signature. The specification keeps the required ones. A
card Iya-STS completes holds nothing empty, so it verifies either way. If you
write the security section of a card yourself, leave no scope list and no
`scopes` map empty in it, or that SDK refuses the signature.

## Checking a card from elsewhere

If you registered the [agent platform](agents.md#agent-platforms) that issued a
card, Iya-STS can check the card with that platform's keys. Open the platform in
the console and use **Check an Agent Card**, or call the management API:

```bash
curl -X POST https://localhost:8081/realm/acme/admin-api/agents/verifyCard \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  --data "$(jq -n --arg platform "$PLATFORM_ID" --rawfile card card.json \
    '{card: $card, platform: $platform}')"
```

`verified` says whether a signature matches. `conforms` says whether the card
follows A2A 1.0. Without `platform`, the card is checked with this realm's own
keys. Iya-STS never fetches a key from an address in the card.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `a2a.enabled` | `true` | Publishes the cards you showed to somebody. Off, the addresses answer 404 and the cards are kept. |
| `a2a.signingAlgorithms` | `ES256` | One signature for each: `ES256`, `ML-DSA-65`. |
| `a2a.cardMaxAgeS` | `300` | How many seconds a client may keep a card. A card you change or take away can be in use for that long. |

## Limits

A card is at most 64 KB, with at most 100 entries in a list. Every address in it
is `https`, except on the local machine. A card with a member that A2A 1.0 does
not define is refused: put your own data in an extension's `params`.

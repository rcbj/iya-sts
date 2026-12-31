# a2a/

The Agent Cards of a realm's agents (#3721), for the Agent2Agent protocol 1.0.
Iya-STS is the identity provider here and never the agent: it answers no A2A
message.

| File | What it is |
|---|---|
| `agent_card.ts` | The card itself, pure: what A2A 1.0 allows in one, member by member (`MESSAGES`), its canonical form, a signature and its check. |
| `agent_cards.ts` | What a realm does with cards: judging one, what is published, who is shown it, the registry, and a card from elsewhere. |
| `a2a_service.ts` | The three routes. |
| `properties.ts` | The constants. |

The card is `stsAgentCard` on the agent's entry and is written by
`common/agents.ts`'s `setCard` alone. There is no store here.

## The rules

* **A card is not at `/.well-known/agent-card.json`.** That address is the
  agent's own host's. This service publishes cards of many agents.
* **Every reason not to show a card is one 404 with one body.** `card()` judges
  a token before it says anything of the card, so a bad token is refused the
  same whether there is a card or not.
* **`works()` asks the agent policies as a credential about the agent**
  (`ACTION.USE`, grant `agent-credential`), which is the one question the
  boundary allows on no delegation. It records nothing. Any other grant is
  refused as `undelegated`.
* **The canonical form drops a member at its default unless the
  specification requires the member or marks it optional.** Signing the JSON
  as it was typed verifies nowhere else. `tests/a2a_agent_cards.js` holds the
  specification's worked example.
* **An unknown member is refused.** A verifier built from the proto drops it
  before it canonicalises, so a card holding one would verify for nobody.
* **`jku` is never followed**, here or for a card from elsewhere. The keys of
  an outside card are the registered platform's (`AgentPlatformGrant
  .keySetOf()`).
* **The card keys are in the credential signers' list** (group `agent-card`,
  `common/credential_signer.js`), so they rotate and are stored as those are,
  and are left out of the realm's credential key set and of the Verifier's.
  `/a2a/jwks` has the newest two of each algorithm.
* **The ETag is weak and is of what went into the signature**, not of the
  bytes: an ECDSA signature differs each time, and two nodes sign the same card.
* **The registry says no total.** It would count cards the caller is not shown.
  The directory's agent index finds the cards (`filedUnder()`), and a page
  reads its own entries and no others.
* **Who reads the registry is `agentCardReaders`** in the access-control
  template (`xacml/agent_admin_rules.ts`). A stored policy from before it takes
  the built-in rule with it (`heldBy()` says when).

`docs/v1.3.x/a2a.md` is the user's half.

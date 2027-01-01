---
title: A downstream delegation actor can check an approved token before every call
kind: added
issue: 3730
---
A downstream delegation actor, such as an AI gateway, an MCP gateway or an
agent that passes a task on over A2A, can check the token it was shown in an
AuthZEN question. It names the token's `jti` and its hash, as DPoP's `ath`, in
`context.sts_agent`. When a person's approval was spent on that very token,
Iya-STS answers yes for the approved operation as often as the actor asks,
until the token expires, and spends nothing. The party that performs the
operation still asks for itself, as before, and is answered the same whether
or not anybody checked in front of it.

Each approval is still spent once, on one token, and the approval records that
token's `jti`, expiry and hash, never the token. A check also needs the spend
to stand in the cluster's claim store, the token not to be revoked, the agent,
the delegation and the session to allow it, and the caller to be allowed to ask
about the application the token was issued to. A question that names no token
is decided exactly as before. LiteLLM's guardrail in the agent end-to-end
scenarios sends it.

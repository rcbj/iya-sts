---
title: A downstream delegation actor that asks before every call is answered on the approved token
kind: added
issue: 3730
---
A downstream delegation actor, such as an AI gateway or another AI agent,
can name the `jti` of the token it was shown in an AuthZEN question, in
`context.sts_agent.jti`. When a person's approval was
spent on that very token, Iya-STS decides the approved operation on that
approval. It answers yes as often as the question is asked, until the token
expires, and spends nothing. Each approval is still spent once, on one token,
and the approval is recorded with that token's `jti`.

The yes holds only while every one of these is true: the spend still stands in
the cluster's claim store, the token was not revoked, the agent, the delegation
and the session still allow it, and the caller may ask about the application
the token was issued to. A question that names no `jti`, or a `jti` no approval
was spent on, is decided exactly as before. LiteLLM's guardrail in the
agent end-to-end scenarios sends it.

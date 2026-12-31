---
title: An agent can be recorded with its own public key, and proves itself with its key or its certificate
kind: added
issue: 3597
---
An agent can now hold a **public key** as one of its credentials
(`public-key`), in `/admin-api/agents` and on the console's agent page. Send
the key's RFC 9278 JWK Thumbprint URI, or the public key as a JWK or an SPKI
PEM. Iya-STS records only the thumbprint and never the key, and refuses a
private or symmetric key.

Besides a JWT-SVID, Iya-STS now checks three more ways an agent proves which
agent it is when several agents share one host's client:

- an RFC 8693 actor token the agent signs with its own key, with that key in
  the token's header, addressed to the realm's configured token endpoint or
  issuer, short-lived, and accepted once;
- a DPoP proof made with the agent's own key (RFC 9449);
- the agent's own certificate on the TLS connection (RFC 8705), matched by
  its recorded fingerprint.

Each must match an active credential of exactly one active agent on the
client's host. The checks are the same in development and product mode, and
the refusals are STS-AGENT-1080 to STS-AGENT-1087. The token endpoint reads
an actor token or a JWT-SVID on a token exchange, a DPoP proof it has already
verified, and the connection's certificate. Two proofs that name different
agents are refused, and neither actor token is spent. A key or a certificate
that is not an agent's credential proves nothing.

**After upgrading:** nothing changes until an administrator records a
public key or a certificate on an agent.

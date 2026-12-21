---
title: "An agent is its own directory entry, with an owner and a lifecycle"
kind: added
issue: 3028
---

An agent is an entry under `ou=agents`. It is not a person, an application,
a service account or a device. It starts pending. An administrator moves it
with an explicit act: activate, suspend, resume, restrict, expire, revoke
or terminate. The owner and the sponsor are people in the same realm. An
agent cannot own or sponsor an agent. A disabled owner can still be
replaced, and the agent can still be revoked or terminated.

Directory → Agents lists them. [Agents](agents.md) says what the entry holds
and which act is allowed from which lifecycle. A credential on that entry
is a reference: an OAuth client id, a certificate fingerprint, or a SPIFFE
ID. The client id is not the agent id, and that client credential does not
administer the register. An attestation is stored as a digest, and the same
digest is refused again. A capability is a description. The reference
confers no authority. Registering an agent does not issue a token.

A delegation, a session, a token exchange, a workload grant, an identity
assertion, an AuthZEN agent subject, a SCIM Agent, a verifiable credential
and a gateway are not in this change.

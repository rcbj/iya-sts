---
title: "What a failed operation spent stays spent"
kind: behaviour-change
issue: 1590
pr: 2751
---

When an operation fails and is rolled back, a value it spent is no longer
put back with the rest:

* a DPoP proof's `jti` and a DPoP nonce;
* the PKCE challenge and OpenID Connect `nonce` an authorization carried
  (RFC 9700 mode's reuse check);
* an OpenID4VCI `c_nonce` and an ACME `Replay-Nonce`;
* a GNAP signed request, a Kerberos authenticator, a YK-VAL nonce, and a
  SCIM Digest nonce, nonce count or HOBA signature;
* a rate-limit window's count of attempts;
* a revoked token, artifact, access-token status or biscuit;
* a person's count of wrong emailed codes and links.

So a proof, nonce or signature presented to a request that then fails with
a `5xx` cannot be presented again; a client sends a fresh one with its
retry, as each of those protocols already requires. Everything else the
operation changed is still rolled back, an authorization code's redemption
included: a token request answered `503` can be retried with the same code,
and only one set of tokens is ever issued for it. A person's emailed-factor failure count now stays at the limit when
the limit turns the factor off, and opting in again resets it.

A TOTP time step, an HOTP counter, a WebAuthn signature counter and
challenge, a recovery code, a used assertion and a one-time transaction id
were already never rolled back.

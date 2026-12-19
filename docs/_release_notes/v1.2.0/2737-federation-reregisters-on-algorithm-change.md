---
title: "A self-registered federation client registers again when its signing algorithm changes"
kind: fixed
issue: 2737
pr: 2742
---

A relationship with `fedRegister` on registered itself at the partner once,
and never again while its client was registered with that issuer. Changing
its `fedFapiSigningAlg` or `fedRequestObjectSigningAlg` afterwards, turning
`keys.postQuantumSigning` on or off under a post-quantum choice, or rotating
the realm's key left the partner holding the old key and algorithm. Every
later `private_key_jwt` and Request Object was then signed under a key the
partner had never registered, and every sign-in failed there.

The registration now records what the client signs with. The next sign-in
after any of those changes sends a fresh registration (RFC 7591) and uses
the new `client_id` the partner answers. Two sign-ins at once register once:
the second waits for the first, and is refused with `STS-FED-0271` only if
that registration does not finish in time.

A client registered before this release, or written by hand, is taken to
hold what the relationship would register now, so upgrading registers
nothing. If you changed a relationship's algorithm before upgrading, use
**Register at the partner** (`register-partner` on `/admin-api`) once.

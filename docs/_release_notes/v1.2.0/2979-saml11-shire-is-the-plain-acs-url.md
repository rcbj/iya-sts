---
title: "A SAML 1.1 federation sends the plain assertion consumer URL as its shire"
kind: fixed
issue: 2979
pr: 2983
---

A sign-in this service starts at a SAML 1.1 partner now sends `shire` as
the relationship's plain assertion consumer service URL,
`/federation/acs/{id}`. Until now it carried the sign-in's `?fedctx=` handle
as well, and a partner that compares the shire exactly against the address
it registered refused every such sign-in — this service's own SAML 1.1
identity provider among them, in product mode, so two realms could not
federate over SAML 1.1. As the SAML 1.1 Browser/POST profile has it, the
state travels only in `TARGET`, which the partner returns unchanged with the
response, and the assertion consumer service reads the handle from there.

**Upgrading.** Nothing to do. A partner registers the plain address, as
it always should have; a sign-in started before the upgrade and finished
after it still completes. See [Federation](federation.md).

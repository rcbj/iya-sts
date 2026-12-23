---
title: "A partner's answer is good once, in one browser, at one address"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
A SAML or WS-Federation assertion could be used a second time when the sign-in
it was for ended in a redirect, or in the last moments of its validity. It is
now spent either way.

A WS-Federation answer is refused when it arrives in another browser (product
mode), belongs to another relationship's sign-in, or names a person the partner
authenticated too long ago, as a SAML answer already was. For SAML 2.0 the
signed assertion's own issuer, `Recipient`, expiry and `InResponseTo` are what
is checked, and a `Response` whose `Destination` is another address is refused.
**A SAML 2.0 partner whose bearer confirmation has no `Recipient` or no
`NotOnOrAfter` is refused**: the Web Browser SSO profile requires both. An
assertion that states no end is accepted for `federation.requestTtlMin`.

A partner using FAPI message signing is refused an unsigned answer.

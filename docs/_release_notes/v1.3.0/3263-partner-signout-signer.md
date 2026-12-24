---
title: "A partner's sign-out from a withdrawn key"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A sign-out signed with a key whose certificate has been revoked is refused, as a
sign-in already was. So are a LogoutRequest that names no issuer, and one whose
`NotOnOrAfter` is not a time. A partner can no longer add people to a group that
a policy names with escaped characters.

---
title: "An application's subject type and step-up values are checked over LDAP"
kind: security
issue: 3733
backport: "1.2.x, 1.1.x"
---

**Values written over LDAP.** An add or a modify that gives an application's
`oauthSubjectType`, `oauthStepUpAcrValues` or `oauthStepUpMaxAge` a value the
console does not take, or a second value, is refused with
`constraintViolation` (19, `STS-REG-0395`), and nothing is stored. Each
attribute is written under its own name, with no option such as `;binary`.
Change a value with a `replace`. An entry that already holds another value can
still be changed, and that value can be replaced or deleted.

**Attribute names.** An add, a modify or a rename that gives an attribute the
name `constructor` or `__proto__` is refused with `undefinedAttributeType`
(17, `STS-LDAP-0313`). An attribute already held under one can be deleted.

**Values already stored.** An empty `oauthSubjectType` is `public`, and
`public` is read in any case. For any other value than `public`, `pairwise` or
`ephemeral`, or several that mean different types, Iya-STS cannot say which
`sub` the client should be told. It issues that client nothing about a person
until the value is corrected or cleared: the client is answered
`unauthorized_client`, and `invalid_token` at UserInfo. A `client_credentials`
token about the client itself is still issued, except to an agent's client.
What the client already holds is not revoked and works again after the
correction, except an authorization code presented meanwhile. Sign-out,
revocation and introspection go on as usual.

**Before you upgrade, look for `STS-REG-0396` in the log of 1.2.x or 1.1.x**,
in the releases that carry this change. It names each application concerned
and what it holds. Correct such a value with care: `public` keeps the `sub` a
client served as public already has, and `pairwise` or `ephemeral` gives its
users another one.

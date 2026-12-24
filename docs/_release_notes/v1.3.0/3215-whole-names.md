---
title: "A person is read by the whole name the directory holds"
kind: security
issue: 3215
backport: "1.2.x, 1.1.x"
---

A username that contains an `@`, such as `alice@two.example`, is now the name of
one person everywhere. Groups, roles, claims, consent, the account's state,
sessions and sign-out are read from the entry that holds the whole name. A name
that no entry holds is nobody's.

* A principal of the realm's own Kerberos realm, such as `alice@EXAMPLE.COM`
  where `krb5.realm` is `EXAMPLE.COM`, is still that realm's `alice`. The realm
  is compared exactly. A principal of another Kerberos realm is a person of its
  own, by its whole name.
* The subject of an RFC 7523, SAML or WS-Trust assertion is the whole name. In
  product mode a subject that no entry holds is refused.
* At the sign-in screen, the password grant and a UsernameToken, development
  mode still signs in the part before the `@`, but only where no entry holds
  the whole name. Product mode uses what was typed, as before.
* A federation partner's value is looked up as the whole name first. Only where
  no entry holds it is the part before the last `@` looked up, under the
  relationship's subject policy as before.
* **Users** shows each such name as a row of its own.

After upgrading:

* If a partner, an assertion issuer or another Kerberos realm names your people
  as `name@domain` and you relied on that reaching the account `name`, create
  the account under the whole name, add the whole name as a
  [sign-in name](people.md#sign-in-names) of the account, or have the issuer
  send the account's own name.
* If any of your usernames contain an `@`, look at the account whose name is
  the part before it. On that account's page, review the consents, the sessions
  and the audit log's rows, and withdraw a consent the person does not
  recognize. A person whose consent is not found is asked again. Nothing is
  moved or deleted by the upgrade.
* If you disabled or signed out an account whose name contains an `@`, check
  that account and do it again if it is still active.

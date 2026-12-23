---
title: "A person's OpenPGP key can no longer be written over LDAP"
kind: behaviour-change
issue: 3189
pr: 3211
---

An LDAP add or modify that names `stsOpenPgpKey`, `stsOpenPgpFingerprint` or
`stsOpenPgpKeyInfo`, or the classical key kept beside a post-quantum one
(`stsOpenPgpClassicalKey`, `stsOpenPgpClassicalKeyInfo`), is now refused with
`unwillingToPerform` (53), for every bind in both modes, as it already is for
passkeys and authenticator apps. An OpenPGP key is stored only once it has
signed a challenge, and an LDAP write skipped that check.

**A script that sets or removes these attributes with `ldapmodify` stops
working.** Register and remove keys in the portal, on the person's page in the
console, or through `/admin-api`. Keys already on an entry stay, and the
attributes can still be read over LDAP.

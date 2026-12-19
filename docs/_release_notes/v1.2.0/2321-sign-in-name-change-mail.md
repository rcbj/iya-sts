---
title: "A person is told when their username or sign-in names change"
kind: security
issue: 2321
pr: 2367
backport: "none — the feature is new in 1.2.0"
---
Renaming a person's entry (an LDAP modify DN, or a `uid` replaced or
removed), and adding or removing one of their other sign-in names through
`POST /admin-api/users/set-pseudonyms` or the portal, now sends the
credential-change notice to the address on record (ASVS 5.0.0 6.3.7). For a
rename the notice names the old and the new username and goes to the address
the entry holds after the rename. It follows `mail.credentialChangeNotices`
and `mail.securityNotices`, is sent only where a mail transport is
configured, and is deduplicated like every credential-change notice. See
[Mail](mail.md).

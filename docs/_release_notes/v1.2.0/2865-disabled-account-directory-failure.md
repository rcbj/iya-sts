---
title: A disabled account stays refused when the directory cannot be read
kind: security
issue: 2865
pr: 2874
backport: "1.1.x"
---
When the directory could not be read, the check of whether an account is
disabled answered "not disabled", so a disabled account could sign in, be
issued tokens, bind over LDAP or be issued a Kerberos ticket for as long as
the read failed. It now answers "disabled": every door refuses the person and
logs `STS-AUTHN-0642` (or `STS-KRB-0272` at the KDC). While the directory
cannot be read, everybody it is asked about is refused until it answers. A
session already held is not honoured during that time but is not ended, and
signing out still ends it.

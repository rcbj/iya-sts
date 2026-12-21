---
title: "A person's Kerberos keys are derived with 600,000 PBKDF2 iterations in product"
kind: security
issue: 2404
pr: 2408
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
A person's Kerberos keys for the RFC 8009 enctypes
(aes128-cts-hmac-sha256-128 and aes256-cts-hmac-sha384-192) are derived with
`krb5.s2kIterations` PBKDF2 iterations: 600,000 in product, RFC 8009's 32,768
in development (ASVS 5.0.0 11.4.2, 11.4.4). 600,000 is OWASP's figure for
PBKDF2-HMAC-SHA256, which aes128-cts-hmac-sha256-128 uses;
aes256-cts-hmac-sha384-192 uses the same count. The KDC advertises a count other
than the default in ETYPE-INFO2's `s2kparams`, whatever `krb5.s2kparams`
says, so MIT Kerberos and Heimdal clients derive the same key. The RFC 3962
enctypes keep 4,096. ASVS 5.0.0 11.4.2 stays Partial: development still uses
32,768, the RFC 3962 enctypes stay at 4,096, and a stored key keeps its count
until it is next derived.

**Keys already stored are derived again, and that changes their key
version.** A stored key keeps its old count until the next time the person's
password is set, or verified by a sign-in that carries it (the sign-in
screen, an LDAP bind, SCIM, WS-Trust). That sign-in derives the keys at the
new count under the next key version (kvno). The previous version is kept
only to open tickets already issued with it, for one ticket lifetime. So:

* **A person keytab exported before the upgrade stops working at the
  person's next such sign-in.** `kinit -k` with a keytab at the old kvno is
  then refused. Whoever exported one is warned beforehand: the portal's
  Kerberos page and their console page say the keytab will stop working
  after their next sign-in with their password, and afterwards that it is
  out of date (kvno N, current M). Exporting a new one from
  `/portal/kerberos` clears the warning. The re-derivation is recorded as
  `krb5.keytab.superseded` (`STS-KRB-0265`). Keytabs exported before 1.2.0
  are found in the audit log (`krb5.keytab-export-backfill`); where the
  audit log no longer reaches back to a person's last key derivation, the
  person is told their keytab *may* stop working, so nobody who exported
  one goes unwarned. A key is never derived back down to a lower count.
* **A person who signs in only with Kerberos is never moved to the new
  count.** A Kerberos AS exchange does not carry the password, so nothing
  derives the key again. That person keeps the old count until their
  password is next set or verified at one of the doors above.

**In a cluster, every KDC node must run 1.2.0 or later before any key moves
to the new count.** A 1.1.x node would advertise the default count for a
re-derived key, so a client sent to it would derive another key and be
refused, and it would drop the stored count if it rewrote the record. So
the service checks the version every live cluster member reports and derives
at the default count until all of them report 1.2.0 or later. Upgrade every
node before you expect keys to move. A 1.1.x node that joins after some keys
have moved cannot be held back: do not add an older node to an upgraded
cluster. The check reads the membership as of the last heartbeat, so a node
that joined within that heartbeat is seen at the next derivation.

**Upgrading.** Nothing to run. Upgrade every node of a cluster before you
expect keys to move; the service holds them at the default count until then.

See
[Kerberos keys derived from a password](key-management.md#kerberos-keys-derived-from-a-password).

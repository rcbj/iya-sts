---
title: "A person's generated assertion key is no longer kept on their entry"
kind: security
issue: 3036
pr: 3058
backport: "1.1.x"
---
When this service generates an RFC 7523 or RFC 7522 assertion key pair for a
person (from `/portal/signing-key`, the person's Credentials section on
`/admin/users`, or `/admin-api/pki/issue` with `target: "person"`), the
private key is now handed over once and not stored. Until now a sealed copy
was also written to the person's entry (`stsAssertionPrivateKey`,
`stsSamlAssertionPrivateKey`), so the service held the key as well as the
person. The [key management policy](key-management.md#who-may-hold-a-key) already
said this key has one holder (ASVS 5.0.0 11.1.1). Nothing ever read the kept
copy back: no page, export or download offered it again.

**What changes for a person who relied on a kept copy:** nothing they could
use. The copy could not be shown, downloaded or used to sign. If a person
loses the key file, revoke the key pair and issue a new one, as before. The
console and `/admin-api/users` now report `privateKeyHeld: false` for a key
pair issued from now on.

**Copies stored by earlier versions are left in place** (decided by the
owner): each one stays on the entry until its key pair is revoked, replaced
or expires, then goes with it, as before. Nothing is deleted on upgrade. To
remove one now, revoke that key pair and issue another.

An application's assertion key pair is unchanged: it is still kept, sealed,
so that an administrator can collect it.

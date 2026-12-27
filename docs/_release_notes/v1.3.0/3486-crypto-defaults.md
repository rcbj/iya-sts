---
title: "Cryptographic defaults are stricter, and each can be restored"
kind: behaviour-change
issue: 3486
pr: 3490
---

A product install now refuses several things a 1.2.x install accepted, and
each refusal has a setting that puts the old behaviour back. Development
mode keeps the old behaviour except where a setting is off in both modes.
An upgrade is not a no-op: read the list and turn on what a deployment
still needs.

Recorded RSA partner keys under the floor stop verifying until
`saml.xmlSignatureRsaHonourGrandfathered` is turned back on, or each key's
digest is added to `saml.xmlSignatureRsaExemptKeys`. The setting was on
through 1.2.x and is off by default since 1.3.0.
`keys.peerRsaHonourGrandfathered` follows it until that one is set on its
own. See [Key management](key-management.md#peers-rsa-keys).

In product, the FIDO MDS3 BLOB is held to `keys.peerRsaMinBits` (3072)
while `risk.mdsAcceptRsa2048` is off, so FIDO's current RSA-2048 BLOB is
refused until that setting is turned on. Development stays on.

An ACME account's RSA key must be at least `acme.minAccountRsaBits`, which
is 3072 in product and 2048 in development. Set it to 2048 to keep the
RSA-2048 account keys many clients use, without lowering
`keys.peerRsaMinBits` for every other peer key. Both account registration
and the account signature use this number. See
[ACME](acme.md#configuration).

In product, an RSA passkey and a webauthn-attestation certificate are held
to `keys.peerRsaMinBits` while `webauthn.acceptRsa2048` is off. Windows
Hello and a TPM attestation key are RSA-2048, and they stop verifying
until the setting is turned on. Development stays on. A key under 2048
bits is refused either way. This service's own keys stay at 2048. See
[Passkeys](passkeys.md#algorithms-classical-and-post-quantum).

A PKCS#10 certificate request is parsed against `keys.peerRsaMinBits` as
well as issued against it. In product an RSA-2048 request is refused
(`STS-ENROLL-0031`) unless that floor is lowered.

A wallet sign-in asks for `dc+sd-jwt`, `jwt_vc_json` and `mso_mdoc`. It
no longer asks for `ldp_vc` unless that name is in `oid4vp.signInFormats`,
which is how a sign-in asks for bbs-2023. The verifier still publishes
`ldp_vc`.

An application's issued RFC 7523 or RFC 7522 assertion private key is not
stored. The issue answer carries `privateKeyPem` once. Turn
`keys.retainApplicationAssertionPrivateKey` on to keep the sealed copy on
the entry; the answer then does not repeat it. This service's own console,
portal and debugger keys are always stored. A person's issued key is
unchanged. A key already stored stays until it is replaced. See
[PKI](pki.md#what-issuing-writes-and-what-it-forgets) and
[Key management](key-management.md#who-may-hold-a-key).

The cryptographic inventory is unchanged. ASVS 5.0.0 requirement 11.1.3
stays partial: a walker cannot decide every use of cryptography, because
it cannot see a method on an object that already exists, a value passed
across a function, arithmetic written by hand outside the named set, or a
package name built at runtime. Requirement 11.2.4 is unchanged. None of
these rows is marked met.

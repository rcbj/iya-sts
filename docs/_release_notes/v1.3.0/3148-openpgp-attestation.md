---
title: "A YubiKey's attestation of an OpenPGP key records the device that holds it"
kind: added
issue: 3148
pr: 3172
---

A YubiKey with firmware 5.2 or later can attest the OpenPGP keys it generated.
A person, or an administrator for them, can now send that attestation when
registering an OpenPGP key, or later for the key already registered. The
YubiKey is recorded with the key, so reporting it lost or stolen removes the
key and blocks it in the realm.

`openpgp.requireAttestation`, off by default, registers only keys attested this
way. `openpgp.attestationAnchors` replaces the two Yubico roots the service
ships with.

Reporting a device lost now also removes a classical OpenPGP key from it that
was being kept beside a post-quantum one.

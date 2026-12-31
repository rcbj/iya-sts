---
title: "Product mode refuses SHA-1 and short RSA keys in SPIFFE node attestation"
kind: security
issue: 3685
backport: "none — a changed default"
---
The `sshpop` and `tpm_devid` node attestors refuse a signature over SHA-1 and an RSA key
under 2048 bits in product mode (`STS-SPIFFE-0162`). Development mode still accepts them.

**Before you upgrade:** a SPIRE agent that attests with `sshpop` and an RSA host key signs
over SHA-1, so it is refused after the upgrade. Give that host an ECDSA or Ed25519 host key
and certificate, or set `spiffe.allowWeakAttestation`
(`STS_SPIFFE_ALLOW_WEAK_ATTESTATION=true`).

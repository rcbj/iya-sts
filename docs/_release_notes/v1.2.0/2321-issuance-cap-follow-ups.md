---
title: "Certificate caps: owed revocations, no register walk, and SSH requests that name nobody"
kind: behaviour-change
issue: 2321
pr: 2382
---
Follow-ups to the per-person certificate caps:

* **An SSH user certificate request that names no person is refused**,
  HTTP 400 (`STS-SSHCA-0013`). Without a person there is nobody to count
  the certificate against. See [PKI](pki.md).
* **A revocation that fails is no longer lost.** A TLS client or
  message-signing certificate replaced by a rotation (`replaces`), or one an
  issuance made and could not keep, is written down as owed before it is
  revoked. If the revocation fails it is logged (`STS-PKI-0325`) and the new
  `pki.tls-owed-revocations` job makes it within minutes, with nobody
  acting. A replaced certificate no longer stays valid beside its successor
  if the process stops between the two.
* **An issuance never walks the whole certificate register.** In a realm
  whose register holds more than 200 certificates, the first issuance after
  an upgrade may be refused with HTTP 503 (`STS-PKI-0324`) for the moment
  the count is being filled in the background. A replaced certificate is not
  counted again when that count is filled.
* **ACME External Account Binding keys** are created one at a time per
  entry on every node, so the 50-key limit holds under concurrent requests
  (HTTP 429, `STS-PKI-0317`, for a second create while one is running).

---
title: "The key-encryption key's key services reached through the crypto module"
kind: changed
issue: 2647
pr: 2648
---

Every operation a key management service or a hardware security module
performs on the key-encryption key — AWS KMS, Google Cloud KMS, an Azure Key
Vault or Managed HSM key, Vault's or OpenBao's Transit engine, and a PKCS#11
token — is now made through the service's one cryptographic module, which
also loads the packages that reach them. Nothing an operator configures or
sees changes: the same requests go to the same services with the same
parameters, the packages are still optional and loaded only when a provider
needs one, and a missing one is still reported with the package to install.
See [Keys in a hardware security module](hsm.md) and the
[cryptographic inventory](crypto-inventory.md).

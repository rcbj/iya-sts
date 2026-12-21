---
title: "Cryptography hardening"
kind: security
issue: 2431
pr: 2434
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

A review of the service's cryptography led to stricter checks in several
signature verification, attestation, token and key-handling paths, and in how
values sealed at rest are opened. Some inputs that were accepted before are
now refused, each under an error code of its own
([Error codes](error-codes.md)). The
[Cryptographic inventory](crypto-inventory.md) and the related pages were
corrected to match the code.

**Upgrading.** Nothing to run. Data already stored keeps working.

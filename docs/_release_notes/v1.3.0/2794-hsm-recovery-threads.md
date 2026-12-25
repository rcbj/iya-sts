---
title: "A signing key in an HSM: recovering from a lost device no longer disturbs calls in progress"
kind: fixed
issue: 2794
pr: 3284
---

When the connection to a hardware security module (HSM) is lost, the service
initialises the PKCS#11 module again. It now does so only when no other part of
the process is using the module, and what is asked for meanwhile waits and is
then carried out. Before, a call in progress could fail with
`CKR_SLOT_ID_INVALID` or `CKR_USER_PIN_NOT_INITIALIZED`, and with some modules
the process could stop. The same could happen while the service was starting.

* If the device is lost while a key pair is being made, the service looks for
  the pair on the token before it makes one, so no second pair is left there.
* When the list of what the token offers cannot be read, the error now says so.
  It said that the token does not offer the mechanism.
* A call that the module never answers delays the recovery by at most 15
  seconds, logged as `STS-KEYS-0213`.

There is nothing to do after upgrading.

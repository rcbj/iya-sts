---
title: "The passkey lane under the person's own handle is called primary"
kind: changed
issue: 2444
pr: 2445
---

Where a realm offers a classical and a post-quantum passkey side by side,
the lane under the person's own user handle is now called **`primary`**
(it was `classical`); the second lane is still `pqc`. The lane names the
handle a passkey is made under, not its algorithm, and in a realm with one
lane it holds ML-DSA passkeys too.

Every answer now says `primary`: the Account API, the sign-in API, the
management API, the passkey report and new audit rows. Nothing has to
change on upgrade:

* `classical` is still accepted wherever a lane is given, and read as
  `primary`; the API models keep it as a deprecated value.
* Audit rows written before 1.2.0 with `lane` `classical` count as
  `primary` in the passkey ceremonies report and in a report filter on the
  lane, and the passkey report's history merges the two.
* The XACML attribute `urn:sts:xacml:passkey:lane` carries both `primary`
  and `classical` for the primary lane, so existing rules keep matching.
* Stored passkeys are unchanged.

The word *classical* where it names an algorithm (`classical-only`, the
classical retry, `noPasskeyFallback: "classical"`) is unchanged. See
[The lane's old name](passkeys.md#the-lanes-old-name-classical).

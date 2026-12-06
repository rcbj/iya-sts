---
title: "Switches for seven user-portal offers"
kind: added
issue: 2446
---

Seven settings, each on by default, say whether a realm offers a user-portal
surface that had no switch of its own. A realm that changes nothing keeps the
portal it has today.

| Setting | Portal surface |
|---|---|
| `oid4vci.enabled` | Add to your wallet. Not the W3C VC API, wallet sign-in or self-issued sign-in. |
| `hardwareTokens.offered` | The Hardware tokens tab, for a person who holds none. |
| `piv.offered` | The PIV tab. Sign-in with a smart card is unchanged. |
| `pki.sshUserCaOffered` | The SSH tab, asking this realm's SSH user CA for a certificate. |
| `openpgp.offered` | An OpenPGP key and the Web Key Directory opt-in. Publishing the directory stays `openpgp.wkd`. |
| `delegation.enabled` | Who may act for you. The audit cap stays `delegation.maxRecords`. |
| `oauth2.claimsAggregation` | Connected claim sources. |

Each is drawn with the settings of that protocol. See
[Every setting](configuration.md).

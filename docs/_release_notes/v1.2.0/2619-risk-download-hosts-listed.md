---
title: "the risk downloads ask the outbound host list like every other call"
kind: behaviour-change
issue: 2619
---

The hosts of `devices.androidStatusUrl`, `risk.mdsUrl` and
`risk.breachApiUrl` are dialled only when `security.outboundAllowedHosts`
names them, as every other outbound host is. Earlier 1.2.0 builds dialled
them whatever the list said, and a private address they resolved to was
dialled even when the list did not admit it. In product a name that
resolves to an internal address is now dialled only when the list admits
that address too, and the connection is pinned to it.

**The product default names them**, so a new install still downloads:
`private,loopback,android.googleapis.com,api.pwnedpasswords.com,mds3.fidoalliance.org`.
`mds3.fidoalliance.org` is listed although `risk.mdsUrl` is empty by
default, so that setting it to FIDO's address needs no second change.
Development's default, `*`, is unchanged.

An install upgraded from 1.1.x through its upgrade script is unaffected: under
`security.outboundEmptyMeansAny` a list that names no host but those three
is read as `*`, as before. Release 1.1.x itself refused those hosts whenever
its list was not empty and did not name them.

#### A list you wrote for product

A list you write replaces the default, so it no longer reaches the three
downloads unless it names their hosts. Each refusal is logged with its code:

| Download | What happens | Code |
|---|---|---|
| Google's Android attestation status list | The `devices.android-status-refresh` run fails; the active list stays until it is stale | `STS-RISK-0046` |
| The FIDO MDS3 BLOB | The `risk.mds-refresh` run fails; the active BLOB stays | `STS-RISK-0027` |
| The Pwned Passwords range API | The password is set unscreened (the check fails open) | `STS-AUTHN-0224` |

The failed runs show on Monitoring → Scheduler, and each log line names
`security.outboundAllowedHosts`.

**A list naming one partner.**

| | `security.outboundAllowedHosts` | Dialled |
|---|---|---|
| Before | `api.partner.com,private,loopback` | `api.partner.com`, private and loopback addresses, and the three download hosts |
| After | `api.partner.com,private,loopback` | `api.partner.com`, private and loopback addresses. The Android status list and breached-password check are refused |
| The fix | `api.partner.com,private,loopback,android.googleapis.com,api.pwnedpasswords.com` | All of the above again. Add `mds3.fidoalliance.org` if `risk.mdsUrl` is set to FIDO's address |

**A mirror of the Pwned Passwords API.**

| `risk.breachApiUrl` | `security.outboundAllowedHosts` | Dialled |
|---|---|---|
| `https://hibp.internal.example/range/` | `private,loopback` plus the default hosts | Refused: the mirror's host is not named |
| `https://hibp.internal.example/range/` | `hibp.internal.example,10.40.0.0/16` | The mirror, when it resolves inside `10.40.0.0/16` |

See [The risk downloads](communications.md#the-risk-downloads).

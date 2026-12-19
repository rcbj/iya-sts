---
title: "Each risk download's URL admits its own host, for that download only"
kind: security
issue: 2619
pr: 2625
backport: "none — the fault was in earlier 1.2.0 builds only"
---

`devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl` each admit
their own host for their own download, and for nothing else. Earlier 1.2.0
builds let every caller dial those three hosts whatever
`security.outboundAllowedHosts` said, and dialled a private address they
resolved to even when the list did not admit it. Now:

* the Android attestation status list, the FIDO MDS3 BLOB and the Pwned
  Passwords range API are still downloaded when the list does not name
  their hosts;
* any other call to the same host, such as a client's `jwks_uri` on
  `android.googleapis.com`, needs an entry on the list like any other host;
* in product a host that resolves to a private, loopback, link-local or
  reserved address is dialled only when the list admits that address, and
  the connection is pinned to it. A cloud metadata address stays refused;
* a URL that names an IP address instead of a host name admits nothing.

**Nothing you have configured stops working.** The product default stays
`private,loopback`, a list you wrote does not need the three hosts, and an
install upgraded from 1.1.x reads its list as before. Clearing one of those
URLs still turns that download off, and that is how its admission is removed.

| `security.outboundAllowedHosts` | `devices.androidStatusUrl` | Downloaded | A `jwks_uri` on `android.googleapis.com` |
|---|---|---|---|
| `private,loopback,api.partner.com` | the default, `https://android.googleapis.com/attestation/status` | Yes | Refused: the list does not name it |
| `private,loopback,api.partner.com` | empty | No: the download is off | Refused |

**A mirror inside your network.** With `risk.breachApiUrl` set to
`https://hibp.internal.example/range/`, the mirror's host is admitted for
the check. In product its address must still be on the list: keep `private`,
or add a CIDR such as `10.40.0.0/16`. A refused check sets the password
unscreened and logs `STS-AUTHN-0224`; a refused job fails its run under
`STS-RISK-0046` or `STS-RISK-0027`.

See [The risk downloads](communications.md#the-risk-downloads).

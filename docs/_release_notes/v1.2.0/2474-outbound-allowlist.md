---
title: "An unlisted public IP or domain name is not dialled"
kind: behaviour-change
issue: 2474
pr: 2476
---

A public IP address or a domain name is dialled only when
`security.outboundAllowedHosts` names it. Product defaults that list to
`private,loopback`, which names no host. Development still defaults it to
`*`, which allows any host name and does not name a public IP address: write
the address itself. A listed public
IP is dialled, and product pins the connection.

A private, loopback, link-local or reserved address is dialled in product
when the list admits it (#2587). `devices.androidStatusUrl`, `risk.mdsUrl`
and `risk.breachApiUrl` each admit their own host for their own download
only, when they are not listed, an empty list included; any other call to
that host needs the list, and so does a private address it resolves to in
product (#2619). Clearing one of those URLs is how that download is turned
off. A cloud metadata address stays refused in product, even when the list
names it.

An empty list no longer stops those three downloads. Set the list with `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS`.
See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

---
title: "an unlisted public IP or domain name is not dialled"
kind: behaviour-change
issue: 2474
---

A public IP address or a domain name is dialled only when
`security.outboundAllowedHosts` names it. Product defaults that list to
empty. Development still defaults it to `*`, which allows any host name and
does not name a public IP address: write the address itself. A listed public
IP is dialled, and product pins the connection.

A private, loopback, link-local or reserved address stays diallable without
being listed, unless `security.blockPrivateAddresses` is on. The hosts of
`devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl` stay
diallable when they are not listed, an empty list included. Clearing one of
those URLs is how that download is turned off. A cloud metadata address
stays refused in product, even when the list names it.

An empty list no longer blocks those three hosts, and it no longer blocks a
private address. Set the list with `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS`.
See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

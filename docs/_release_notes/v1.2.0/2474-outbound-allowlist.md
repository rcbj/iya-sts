---
title: "an unlisted public IP or domain name is not dialled"
kind: behaviour-change
issue: 2474
---

A public IP address or a domain name is dialled only when
`security.outboundAllowedHosts` names it. Product defaults that list to
`private,loopback` and the three hosts its risk downloads use (#2619).
Development still defaults it to
`*`, which allows any host name and does not name a public IP address: write
the address itself. A listed public
IP is dialled, and product pins the connection.

A private, loopback, link-local or reserved address is dialled in product
when the list admits it (#2587). The hosts of
`devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl` are listed
like any other (#2619). A cloud metadata address stays refused in product,
even when the list names it.

Set the list with `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS`.
See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

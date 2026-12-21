---
title: "An upgraded install reads an empty outbound host list as any host name"
kind: behaviour-change
issue: 2481
pr: 2476
---

1.2.0 defaults `security.outboundAllowedHosts` to empty in product, and an
empty list dials no public IP address and no domain name. Release 1.1.x read
an empty list, its default, as any public host. So the upgrade script a
1.1.x database store runs before 1.2.0 starts, `postgres/upgrade-1.1.0.sql`
or `mariadb/upgrade-1.1.0.sql`, stores a marker,
`security.outboundEmptyMeansAny` = `true`, where no value is stored. With it,
an empty effective list is read as `*`, any host name, in every realm, and
`STS-FED-0254` is logged once per realm saying so. A list that names hosts
is used as written, wherever it is set, and a new install has no marker.
`*` names any host name and does not name a public IP address, which 1.1.x
refused in product too.

The scripts write no list. A stored `*` would be a runtime override, above
`STS_SECURITY_OUTBOUND_ALLOWED_HOSTS` and the appconfig files, and would
widen a narrow list a 1.1.x install took from either of them. To tighten an
upgraded install, name the hosts this service dials, or turn
`security.outboundEmptyMeansAny` off. An ldif store has no upgrade script,
and the in-memory store keeps nothing: there, set the marker, `*` or the
hosts before starting 1.2.0.

An IPv6 entry is compared as the address it names: `[2001:DB8::1]` and
`2001:db8:0::1` are the same entry. See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

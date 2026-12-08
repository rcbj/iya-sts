---
title: "an upgraded product install keeps dialling every host name"
kind: behaviour-change
issue: 2481
---

1.2.0 defaults `security.outboundAllowedHosts` to empty in product, and an
empty list dials no public IP address and no domain name. Release 1.1.x read
an empty list, its default, as any public host. So the upgrade script a
1.1.x database store runs before 1.2.0 starts, `postgres/upgrade-1.1.0.sql`
or `mariadb/upgrade-1.1.0.sql`, stores `*` for the default realm where no
value is stored or the stored value names no host, and `*` in a realm that
stores an empty list. A list that names hosts is kept, and a new install
starts empty. `*` names any host name and does not name a public IP
address, which 1.1.x refused in product too.

**Upgrade warning.** An ldif store has no upgrade script, and a value set by
`STS_SECURITY_OUTBOUND_ALLOWED_HOSTS` or in an appconfig file is above the
store: 1.1.x's `env/defaults.js` carries `outboundAllowedHosts: ""`, which
now dials no public host. Set `*`, or the hosts this service dials, there
before starting 1.2.0. To reach the new default on an upgraded store, set
the list to those hosts.

An IPv6 entry is compared as the address it names: `[2001:DB8::1]` and
`2001:db8:0::1` are the same entry. See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

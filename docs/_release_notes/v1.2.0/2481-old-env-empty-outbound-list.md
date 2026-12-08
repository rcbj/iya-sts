---
title: "a 1.1.x env/ that sets the outbound host list empty now refuses every public host"
kind: behaviour-change
issue: 2481
---

Release 1.1.x's `env/defaults.js` carries `outboundAllowedHosts: ""`, which
in 1.1.x meant any public host. In 1.2.0 an empty
`security.outboundAllowedHosts` refuses every public IP address and every
domain name, in both modes. So a 1.1.x `env/` directory mounted over a 1.2.0
image, or an empty `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS`, stops this service
dialling partners, clients' key sets, `request_uri`s, Shared Signals and GNAP
push addresses, and revocation addresses by name. The start logs no warning
about it.

Where the upgrade script stored `*` in a PostgreSQL or MariaDB store, that
stored value wins and nothing changes. It bites on the in-memory store, on an
ldif store, and after a stored value is reset. Each refused dial carries the
reason `"<host>" is not in security.outboundAllowedHosts.` under the code of
the feature that made it, for example `STS-PKI-0326`, `STS-OAUTH-1004`,
`STS-SSF-0158` or `STS-GNAP-0606`.

To keep 1.1.x's behaviour, set the list to `*` in the file `CONFIG_FILE` names
or in `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS`, or list the hosts this service
dials, and stop carrying the 1.1.x `env/defaults.js`. See
[From 1.1.x: an empty `security.outboundAllowedHosts` now refuses every public host](configuration.md#from-11x-an-empty-securityoutboundallowedhosts-now-refuses-every-public-host).

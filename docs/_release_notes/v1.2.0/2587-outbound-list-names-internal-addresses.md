---
title: "the outbound host list names internal addresses, and replaces security.blockPrivateAddresses"
kind: behaviour-change
issue: 2587
---

`security.outboundAllowedHosts` now names every destination this service may
dial, internal ones included. Besides `*`, a host name and a leading-dot
domain, an entry may be an IP address, a CIDR (`10.20.0.0/16`,
`fd00:1::/48`), or one of four groups: `private` (RFC 1918, RFC 6598's
`100.64.0.0/10` and IPv6 unique-local `fc00::/7`), `loopback`, `link-local`
and `reserved`. A malformed entry, a URL, a port or a wildcard such as
`*.example.com` is refused when the list is saved (`STS-FED-0257`).

In product a private, loopback, link-local or reserved address — written in
a URL, or any address a name resolves to — is dialled only when the list
admits it, and the connection is pinned to the address that was checked. A
name that resolves to an internal address the list does not admit is refused,
even when its other addresses are public. This holds for the destinations an
administrator configures too: a mail relay, a database, a PEP. A public IP
address may now be admitted by a CIDR as well as by the address itself. A
cloud metadata address stays refused in product whatever the list says.

**The product default is `private,loopback`**, so a new install dials private
and loopback addresses as before. Link-local and reserved addresses are no
longer dialled by default in product; add `link-local` or `reserved` (or a
CIDR) to dial one. A list you write replaces the default: keep `private` and
`loopback` in it to go on dialling those addresses. Development is unchanged:
`*` by default, and an internal address is dialled whatever the list says.

`*` still names any host name and no public IP address, and it admits every
internal address, so a list holding `*` dials what it dialled before.

An install upgraded from 1.1.x through its upgrade script carries
`security.outboundEmptyMeansAny`. Under it a list that names no host is read
as `*`, and a list that names hosts but no internal address admits every
internal address, so the upgraded install dials what it dialled before
(`STS-FED-0254`).

**`security.blockPrivateAddresses` is deprecated.** A deployment that turned
it on keeps its rule — an internal address a caller or a published document
named is refused in product, one an administrator configured is dialled — and
`STS-FED-0256` is logged once per realm. Turn it off and name the internal
addresses in the list instead.

See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

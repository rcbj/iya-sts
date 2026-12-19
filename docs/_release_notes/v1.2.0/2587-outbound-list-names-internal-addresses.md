---
title: "The outbound host list names internal addresses"
kind: behaviour-change
issue: 2587
pr: 2593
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

`security.blockPrivateAddresses`, added during 1.2.0 development and never
released, is removed. A pre-release develop install that set it should name
the internal addresses it may dial in the list instead.

#### Installs the 1.1.x marker does not cover

Only the 1.1.x upgrade script stores the marker. A product install built from
pre-release develop, and an install whose settings come from an LDIF or an
appconfig file rather than the upgrade script, do not have it. On such an
install, a list you wrote that names only host names now refuses every
internal destination, the ones you configured included. Each refusal is
logged with its code:

| Destination | Code |
|---|---|
| A mail relay on a 10.x address (`mail.smtpHost`) | `STS-MAIL-0250` |
| An attribute source's database | `STS-ATTR-0016` |
| A remote PEP's notify URL | `STS-XACML-0066` |
| An audit export syslog target written as an address, such as an rsyslog on `172.29.0.1` | `STS-AUDIT-0005` |
| A federation partner's back channel | `STS-FED-0255` |
| An outbound SCIM provider, the ICAP scanner, a Vault secret destination | `STS-SCIMC-0036`, `STS-CORE-0187`, `STS-SECDEST-0019` |

Add the groups, CIDRs or addresses those destinations live at to the list.
Some examples, all in product:

**A list naming one partner.**

| | `security.outboundAllowedHosts` | Dialled |
|---|---|---|
| Before | `api.partner.com` | `api.partner.com`, and any private or loopback address |
| After | `api.partner.com` | `api.partner.com` only |
| The fix | `api.partner.com,private,loopback` | `api.partner.com`, and any private or loopback address |

**Narrowing the internal half to one subnet.**

| `security.outboundAllowedHosts` | Dialled |
|---|---|
| `api.partner.com,10.20.0.0/16` | `api.partner.com`, and `10.20.0.0` to `10.20.255.255`. Not the rest of RFC 1918 (`10.30.0.1`, `192.168.1.10`), and not loopback |

**The default, unset.**

| `security.outboundAllowedHosts` | Dialled |
|---|---|
| Unset (`private,loopback`) | Private and loopback addresses, as before. A link-local address such as `169.254.10.10` is no longer dialled |
| `private,loopback,link-local` | Those, and link-local addresses |

See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

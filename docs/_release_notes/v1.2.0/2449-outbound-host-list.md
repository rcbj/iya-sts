---
title: "an empty outbound host list blocks every host, and product dials a private address"
kind: behaviour-change
issue: 2449
---
> **Upgrade warning: product now dials private and link-local addresses.**
> Before 1.2.0 product refused every loopback, private, link-local and
> reserved address. From 1.2.0 it dials them unless
> `security.blockPrivateAddresses` is on. A URL a caller supplies (a
> `jwks_uri`, a `request_uri`, a back-channel logout address, a CRL address
> in a certificate) can then reach anything inside your network that the
> service's host can reach. Cloud metadata addresses stay refused in product,
> but a provider may add one. **On a cloud deployment, set
> `STS_SECURITY_BLOCK_PRIVATE_ADDRESSES=true` before you upgrade**, and name
> any internal revocation host in `pki.revocationInternalHosts`. See
> [Cloud metadata addresses](communications.md#limit-the-hosts-this-service-dials).

A fresh instance still dials the hosts a deployment needs.
`security.outboundAllowedHosts` is `*`, the exact token for any host name,
and `security.blockPrivateAddresses` is off. In product a private, loopback,
link-local or reserved address is dialled and the connection is pinned. A
literal public IP address and a cloud metadata address are refused. Development
dials every address the list allows and leaves the connection unpinned.

Clear the host list, or leave only spaces and commas, and every host that
list governs is blocked, in both modes. That includes the hosts of
`devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl`, and the
CRL, OCSP and LDAP revocation addresses a certificate names. A list that
names other hosts still leaves those three risk-download hosts diallable,
including a literal public IP or a private address while the private-address
switch is on. A cloud metadata address stays refused in product.

Turn `security.blockPrivateAddresses` on to refuse a private, loopback,
link-local or reserved address in product. Set the list with
`STS_SECURITY_OUTBOUND_ALLOWED_HOSTS` and the switch with
`STS_SECURITY_BLOCK_PRIVATE_ADDRESSES`. See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

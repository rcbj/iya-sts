---
title: "an empty outbound host list blocks every host, and product dials a private address"
kind: behaviour-change
issue: 2449
---
> **Upgrade warning: product now dials private and loopback addresses.**
> Before 1.2.0 product refused every loopback, private, link-local and
> reserved address. From 1.2.0 it dials the ones `security.outboundAllowedHosts`
> admits, and its product default, `private,loopback`, admits private and
> loopback addresses. A URL a caller supplies (a `jwks_uri`, a `request_uri`,
> a back-channel logout address, a CRL address in a certificate) can then
> reach anything at those addresses that the service's host can reach. Cloud
> metadata addresses stay refused in product, but a provider may add one.
> **On a cloud deployment, narrow the list's internal entries before you
> upgrade** — replace `private` with the CIDRs you dial, or leave it out —
> and name any internal revocation host in `pki.revocationInternalHosts`. See
> [Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

A fresh instance still dials the hosts a deployment needs. In product a
private or loopback address the list admits is dialled and the connection is
pinned (see the note for #2587 on how the list names internal addresses). A
literal public IP address and a cloud metadata address are refused. Development
dials every address the list allows and leaves the connection unpinned.

Clear the host list, or leave only spaces and commas, and every host that
list governs is blocked, in both modes. That includes the hosts of
`devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl`, and the
CRL, OCSP and LDAP revocation addresses a certificate names. A list that
names other hosts still leaves those three risk-download hosts diallable,
including a literal public IP or a private address the list does not
admit. A cloud metadata address stays refused in product.

Set the list with `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS`. See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

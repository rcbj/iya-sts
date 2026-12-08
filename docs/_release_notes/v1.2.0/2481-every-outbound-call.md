---
title: "every outbound call asks the outbound host list"
kind: behaviour-change
issue: 2481
---

`security.outboundAllowedHosts` now governs every outbound call this service
makes, including the destinations an administrator configures:

- a federation partner's token, UserInfo, key set and discovery addresses
- SPIFFE's Kubernetes, kubelet, cloud and Sigstore requests
- claims providers, the AuthZEN external PDP and the CSP report forwarder
- an outbound SCIM client
- an XACML PEP's notify URL
- an audit export destination
- the SMTP relay and the ICAP malware scanner
- a Vault or OpenBao secret destination
- an attribute source's database

In product, where the list is empty by default, name each of these hosts
before upgrading, or they are refused. Each refusal has its own code:
`STS-FED-0255`, `STS-SCIMC-0036`, `STS-XACML-0066`, `STS-AUDIT-0005`,
`STS-MAIL-0250`, `STS-CORE-0187`, `STS-SECDEST-0019` and `STS-ATTR-0016`. A
1.1.x install upgraded through its upgrade script has the marker
`security.outboundEmptyMeansAny`, under which an empty list still allows any
host name.

A private address an administrator configured is still dialled, whatever
`security.blockPrivateAddresses` says. In product a cloud metadata address
is refused, and the connection is pinned to the address that was checked.

The list does not govern:

- the database and secret store this service starts from
- the cloud provider SDKs
- the container's own task metadata
- the peer cells of one deployment

See [Every outbound call asks the list](communications.md#every-outbound-call-asks-the-list).

---
title: "Every outbound call asks the outbound host list"
kind: behaviour-change
issue: 2481
pr: 2515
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
- the cloud provider SDKs that accept a connection agent: AWS KMS, Secrets
  Manager and SES, Azure Key Vault and Communication Services, Gmail, and the
  SPIFFE AWS and Azure attestors

A cloud provider's own service domains need no entry for that provider's
SDK: `*.amazonaws.com` for AWS, `*.googleapis.com` for Google Cloud, and an
Azure vault, Communication Services resource, `login.microsoftonline.com`
and `management.azure.com` for Azure. An endpoint override such as
`AWS_ENDPOINT_URL` must be listed.

In product, where the list is empty by default, name each of the other
hosts before upgrading, or they are refused. Each refusal has its own code:
`STS-FED-0255`, `STS-SCIMC-0036`, `STS-XACML-0066`, `STS-AUDIT-0005`,
`STS-MAIL-0250`, `STS-CORE-0187`, `STS-SECDEST-0019`, `STS-ATTR-0016` and
`STS-CORE-0188`. A 1.1.x install upgraded through its upgrade script has the
marker `security.outboundEmptyMeansAny`, under which an empty list still
allows any host name.

A private or loopback address an administrator configured is dialled under
the product default `private,loopback` (#2587). In product a cloud metadata address
is refused, and the connection is pinned to the address that was checked.

The list does not govern the following. Some are held to a narrower rule:

- the database and secret store this service starts from
- Google Cloud's gRPC clients, whose endpoint is always Google's own
- the cloud credential providers, which reach the platform's identity
  endpoint
- the container's own ECS task metadata, which is now read only from the ECS
  agent's own address or an address that is not link-local (`STS-CORE-0189`)
- the peer cells of one deployment. In product a peer is no longer dialled
  at a cloud metadata address or by a name that did not resolve
  (`STS-CELL-0070`)

See [Every outbound call asks the list](communications.md#every-outbound-call-asks-the-list).

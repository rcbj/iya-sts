---
title: "Every cloud metadata address is refused in product, in every spelling"
kind: security
issue: 2480
pr: 2485
backport: "1.1.x"
---

Product refused one cloud metadata address, `169.254.169.254`, and four
names. It now refuses every address a provider documents as a metadata or
credentials endpoint: the Amazon ECS task credentials (`169.254.170.2`), the
Amazon EKS Pod Identity agent (`169.254.170.23`, `fd00:ec2::23`), Amazon EC2
over IPv6 (`fd00:ec2::254`), Google Compute Engine over IPv6
(`fd20:ce::254`), Alibaba Cloud (`100.100.100.200`), Oracle Cloud
Infrastructure Classic (`192.0.0.192`), the Azure WireServer
(`168.63.129.16`) and the name `metadata.tencentyun.com`. Every spelling of
an address counts, including an IPv4 address written inside an IPv6 one and
the numeric shorthands a URL accepts, and so does the address a host name
resolves to. The connection then goes to the address that was checked.

A host named in `pki.revocationInternalHosts` is still dialled although it
is private, but in product it is refused when it is, or resolves to, a cloud
metadata address, and its connection is now pinned to the address that was
checked. Audit export destinations use the same list.

Development is unchanged: it checks and pins no address. See
[Cloud metadata addresses](communications.md#limit-the-hosts-this-service-dials).

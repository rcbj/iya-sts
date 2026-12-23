---
title: "SPIFFE renewals, listener certificates and the status page"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
A SPIFFE agent banned or deleted while its renewal is being signed gets no
SVID. The SPIRE Server API and Broker API listeners replace their own
certificate once it is past half its life (the job
`spiffe.listener-certificate`), so a service that has been up for a day no
longer presents an expired one. `GET /spiffe` and a realm's own console show
that realm's sockets and connections only.

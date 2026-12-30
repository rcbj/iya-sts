---
title: "The Shared Signals page lists streams in development mode only"
kind: security
issue: 3643
pr: 3644
backport: "1.2.x, 1.1.x"
---
`GET /ssf` describes the transmitter in every mode. Its streams and the hosts a
push may go to are listed there in development mode only. The console's Shared
Signals page and its `/admin-api` operation show both in every mode; a program
that read them from `GET /ssf` uses that operation.

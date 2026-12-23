---
title: "Devices: one key, one device, on every node"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
On several nodes, two registrations of one key at once could make two devices.
An Apple App Attest statement is no longer accepted on an Android root in a
shared truststore, nor the other way round. The devices of a person with a
compromised device are listed again; the answer was an error.

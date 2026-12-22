---
title: "SPIFFE node attestation holds what it pinned"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
An AWS instance identity document must be signed by the pinned AWS
certificate itself. The keys fetched for Google and Azure attestation are kept
per address. A registration entry holding a selector this service cannot read
matches no workload, a banned agent stays banned however many agents there are,
and a JWT-SVID with no expiry is not valid.

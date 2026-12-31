---
title: "Node-forge, grpc-js, express, pg and pkijs are raised"
kind: security
issue: 3691
backport: "1.2.x, 1.1.x"
---
`node-forge` is 1.7.0, past every advisory published against it up to 2026-12-30, and
`@grpc/grpc-js` is 1.14.7, past GHSA-f596-whhp-79r4. `express` is 4.22.3, `pg` is 8.23.1 and
`pkijs` is 3.4.3. Nothing needs to be configured. `node-forge` now refuses some malformed
certificates and certificate requests it used to read, such as one with extra elements after
its signature.

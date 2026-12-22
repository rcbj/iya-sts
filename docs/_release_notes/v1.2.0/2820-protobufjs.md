---
title: "protobufjs 7.6.6"
kind: dependency
issue: 2820
pr: 2834
backport: "1.1.x"
---
protobufjs is updated from 7.6.5 to 7.6.6, which fixes two moderate
advisories: GHSA-vr58-973w-rrxh (unbounded recursion in `Any.fromObject`)
and GHSA-85hq-9rm8-3w8q (malformed protobuf input decoded across field and
message boundaries). It decodes the gRPC messages of the SPIFFE Workload
API, SPIRE Server API and Broker API. Only the lockfile changes; nothing to
configure.

---
title: "node-forge 1.4.4"
kind: dependency
issue: 2656
pr: 2657
backport: "1.1.x"
---
node-forge is updated from 1.4.2 to 1.4.4, which fixes GHSA-w4xr-hqv8-ch44
(moderate): a TLS client built on node-forge could crash on a ServerHello
naming a compression method it does not support.

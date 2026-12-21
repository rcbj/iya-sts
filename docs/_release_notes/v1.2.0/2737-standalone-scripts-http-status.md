---
title: "The companion, the test peer and the host-side scripts start again"
kind: fixed
issue: 2737
pr: 2739
---

The development companion and test-peer containers, the client lab, the
deployment and utility scripts and the secret-store seeder named their HTTP
statuses from a module that is compiled only inside the service image, so
each stopped at start where that module was not compiled. They carry the
values they use.

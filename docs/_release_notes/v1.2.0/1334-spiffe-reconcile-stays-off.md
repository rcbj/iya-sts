---
title: "SPIFFE target reconcile stays quiet when its AWS clients are absent"
kind: fixed
issue: 1334
pr: 2430
---

On an ECS task whose image was built without
`@aws-sdk/client-elastic-load-balancing-v2` and `@aws-sdk/client-ecs`,
`spiffe.target-reconcile` no longer fails every 15 seconds. The job stays
off. The scheduler page names the missing clients, and the log records
that once per process. A reconcile that does run and then fails is still
`STS-CLUSTER-0027`, logged once while the failure lasts.

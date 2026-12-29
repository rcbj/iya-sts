---
title: "Report jobs of a node that is gone, and of an owner who lost the right"
kind: fixed
issue: 3263
backport: "1.2.x"
---
In a cluster, a report job that was running when its node stopped stayed
*running* for ever, and kept its place in `report.maxConcurrentPerRealm` and
`report.maxConcurrentPerSubject`: after enough of them no report of that realm
ran. The job is now failed (`STS-REPORT-0025`) once its node has left the
cluster. Such jobs left by an earlier version are failed by the first run of
`report.retention`.

Also:

- when a run of `report.drain` goes on longer than `scheduler.runTimeoutS`, the
  jobs still queued wait for the next run. They were failed before.
- a queued job whose owner may no longer run reports is not run. It fails as
  forbidden (`STS-REPORT-0028`), as a schedule of theirs already did.

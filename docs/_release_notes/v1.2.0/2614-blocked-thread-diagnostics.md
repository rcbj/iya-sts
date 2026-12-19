---
title: "A blocked event loop names its thread and what it was running"
kind: added
issue: 2614
pr: 2623
---

The warning that a process's event loop was blocked (`STS-STORE-0068`) now
names the node and the thread: `front`, or a request worker by its pool
and position, such as `protocol worker 3 (thread 9)`. Until now every
thread logged under the same process id.

When a thread is blocked for longer than `persistence.blockReportMs`
(`STS_PERSISTENCE_BLOCK_REPORT_MS`, 5000 ms by default, 0 to turn it off),
a second warning (`STS-STORE-0192`) lists what that thread had in flight:
each request's method and path, without its query string, and each
scheduler job with its realm. It also lists the longest that finished in
the same 10-second window. A blocked loop cannot report while it is
blocked, so this list is written after the block ends.

The scheduler also logs each run's end, naming the job, the realm, the
node and the thread it ran on, with its start time and duration. A run of
a second or more is logged at `info`, and a shorter one at `debug`. See
[Every setting](configuration.md#every-setting).

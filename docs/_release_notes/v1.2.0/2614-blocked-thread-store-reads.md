---
title: "A blocked event loop's report says how long it waited on the database"
kind: added
issue: 2614
pr: 2948
---

The warning that lists what a blocked thread was running (`STS-STORE-0192`)
now also gives the synchronous store reads that thread made in the same
10-second window: how many, how long they waited in all, and the kinds that
waited longest, each by its query and, for a store read on demand, the
store it read. A synchronous read holds the whole event loop while it
waits, so reads that add up to the block mean the database was the cause,
and reads that do not mean the thread was computing. No value that was
asked about is written to the line.

A run of the console's, portal's and reports application's own signal
collection (the `ssf.internal-poll` scheduler job) whose synchronous steps
hold its thread for a second or more now says where at `info`: the time
spent finding what was waiting, and the time spent on the events it took,
split into reading and verifying, acting on them, recording and auditing,
with the longest single event.

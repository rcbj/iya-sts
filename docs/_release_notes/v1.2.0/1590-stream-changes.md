---
title: "a paused or deleted Shared Signals stream stays so, and a failed change leaves it as it was"
kind: fixed
issue: 1590
---

A request to pause, disable or reconfigure a Shared Signals stream that then
failed could leave the change in force. The stream is now put back as it was.

In a cluster, a node that recorded the outcome of a push before it had heard
of a change made at another node could undo that change: a paused stream was
enabled again, or a deleted one came back. The newer configuration is now
kept, with both nodes' counts, and a deleted stream stays deleted.

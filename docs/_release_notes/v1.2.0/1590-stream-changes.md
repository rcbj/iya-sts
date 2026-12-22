---
title: "A paused or deleted Shared Signals stream stays so, and a failed change leaves it as it was"
kind: fixed
issue: 1590
pr: 2797
---

A request to pause, disable or reconfigure a Shared Signals stream that then
failed could leave the change in force. The stream is now put back as it was.

In a cluster, a node that recorded the outcome of a push before it had heard
of a change made at another node could undo that change: a paused stream was
enabled again, or a deleted one came back. A change is now kept,
with both nodes' counts, and a deleted stream stays deleted. Changes of
different parts of one stream made at two nodes at the same moment, such as a
pause and an added subject, all stand. This holds once every node runs this
version.

A change could also be lost at the node that made it: another node's older
copy of the stream, arriving before the change was saved, was saved instead of
it. And any record whose deletion is final, such as a stream or an
authorization, could reappear at the node that had deleted it until that node
was restarted. Neither happens now.

---
title: "An operation's mail, Logout Tokens, SETs and SCIM pushes leave only once it has committed"
kind: behaviour-change
issue: 1590
pr: 2765
---

Messages that an operation sends to an outside party are now first
attempted after the operation commits, and never if it is rolled back. This
covers back-channel Logout Tokens, CIBA notifications, OpenID provider
commands, outbound SCIM pushes and Security Event Tokens pushed to an SSF
receiver; mail already worked this way. Before, a message could leave while
the operation was still running, and could report something that was then
undone.

An SSF event raised by an operation now answers `deferred: true` and is
pushed a moment later. An administrator's own send from the console or
`/admin-api` (the verification event, a stream's status change, a
transmitted event, a CAEP or RISC event emitted by hand and an announcement)
is still pushed at once, and its answer still reports whether it was
delivered.

A rolled-back operation that had written anything now appears once in the
audit log as `persistence.unit-rolled-back`, naming the operation and why it
failed. The rows of its steps stay, and this row says that what they record
does not stand.

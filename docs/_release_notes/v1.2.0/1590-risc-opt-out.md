---
title: A RISC opt-out stands on every node
kind: fixed
issue: 1590
pr: 2826
---
On a service of several nodes, an account holder who opted out of RISC
events on the portal could find the opt-out undone. This happened when an
event about the account, such as an administrator disabling it, was recorded
at another node at about the same moment. The account was then sent events it
had opted out of. Now the holder's opt-out stands against another node's
event about the account. Clearing the RISC register from the console still
removes opt-outs another node recorded (#2841).

**After upgrading a service of several nodes**, check the accounts whose
holders opted out. The audit log records each move (`portal.risc.*`).
Compare it with each account's opt state under **Signals → RISC accounts**
(`GET /admin-api/risc/accounts`), and ask a holder whose opt-out is missing
to opt out again.

**Finish upgrading every node first.** While some nodes run the older
version, an opt move made at one of them is still decided by when it was
written, as before.

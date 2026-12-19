---
title: "Clearing the RISC register no longer removes an opt-out another node recorded"
kind: fixed
issue: 2841
pr: 2860
---

On several nodes over one store, clearing the RISC account register at one
node, or the register's cap evicting a row, deleted the register's row in
the store whatever another node had just written there. An account holder's
opt-out recorded at the other node a moment earlier was lost with it, and
the account was sent the events it had opted out of.

A dropped row is now kept as a marker that the nodes' rows are merged into,
so an opt-out recorded at another node stays with the account. Markers
count against `risc.maxAccountsTracked`, and an opted-in marker is removed
a day later by the `risc.opt-out-effective` job. An opt-out made under an
account's old name at another node at the moment of a rename still stays
with the old name.

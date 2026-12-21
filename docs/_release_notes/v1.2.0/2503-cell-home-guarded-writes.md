---
title: "A checked directory write to a visiting person is decided by their home cell"
kind: fixed
issue: 2503
pr: 2513
---

In a deployment of cells, a person may visit a cell other than their home
cell. Some directory writes are correct only if the entry has not changed
since it was read. When such a write was made to a visiting person, the
visiting cell refused it, because it could not check it. Now the visiting
cell sends the write home with what it compared and the values it read.
Home checks it against the entry it holds, under its own store's row lock.
The visiting cell waits for home's answer before reporting the result. Of a
visiting cell and the home cell's own nodes making the change at once,
exactly one write holds. A visiting cell whose write did not hold shows the
value home holds.

If home cannot be asked, the write is refused and logged as
`STS-CELL-0214`. The same applies if home runs an earlier version that does
not know the new message. The write is never made without the check. A check
that did not hold at home is logged there at info as `STS-CELL-0215`.

**Upgrading.** Nothing to run. Upgrade every cell to 1.2.0. Until a
person's home cell runs it, such a write to that person in a visiting cell
is refused, as before.

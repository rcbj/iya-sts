---
title: "A write at another cell is undone when the operation here is not recorded"
kind: behaviour-change
issue: 1590
pr: 2919
---

In a service deployed as cells, two operations change something at another
cell for a request served here. They are now made with this cell's own writes
committed, and undone at the other cell when their result cannot be recorded
here.

* **A GNAP grant taken over from the cell that minted it**, when the resource
  owner's browser is pinned to this cell, is handed back to that cell if it
  cannot be recorded here or the process stops first. Before, the grant was
  then held by no cell, and the client had to start again. A grant whose
  hand-over got no answer is still lost, and is written to the audit log as
  `persistence.remote-compensation`.
* **A pushed authorization request handed to a person's home cell** is deleted
  there again if the hand-over was not finished.
* Three new log codes: `STS-CELL-0216` (a grant handed back), `STS-CELL-0217`
  (a grant handed back that this cell did not hand over, not taken) and
  `STS-CELL-0218` (a handed-over pushed request deleted).

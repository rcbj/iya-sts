---
title: "Deliveries between cells that were queued when a node stopped are taken up again when it starts"
kind: fixed
issue: 3223
pr: 3224
backport: "1.2.x, 1.1.x"
---
In a deployment of cells, what one cell had queued for another when a node
stopped is sent after the node starts again. It used to wait until the cell
queued something new. A service that is not deployed as cells is not
affected.

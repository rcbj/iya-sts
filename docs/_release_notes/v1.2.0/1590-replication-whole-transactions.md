---
title: "In a cluster, other nodes receive one transaction's changes together"
kind: fixed
issue: 1590
pr: 2907
---

Each node in a cluster reads other nodes' changes from the shared change
log in pages. A page could end in the middle of one transaction's changes,
so for a moment a node held part of another node's operation, such as a
realm without all of its entries. Now a full page is extended to the end
of every transaction it contains, so each transaction's changes reach a
node in a single page. This uses the transaction number added to the
change log in schema version 35.

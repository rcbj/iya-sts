---
title: "A rolled-back operation no longer brings back a token revoked at another node"
kind: security
issue: 1590
pr: 2792
backport: "none — the rollback of units of work (#1590) is new in 1.2.0"
---

Two more cases of the same kind as a session signed out at another node. A
refresh token ended at one node, while an operation at another had removed it
and then failed, was put back there. An opaque access token revoked at one
node read as not revoked at another, after an operation there on the same
token failed. In both cases it lasted until that node's next save, normally
a few milliseconds. The database kept the token ended or revoked throughout.

A rollback now leaves both as the other node left them.

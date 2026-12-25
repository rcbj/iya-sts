---
title: "Shared Signals: several CAEP events about one session at the same time"
kind: fixed
issue: 3295
pr: 3305
---
When several CAEP events about one session were sent at the same moment, one
of the operations could be rolled back and answered 503. The record of the
events about a session no longer ties those operations to each other. It
counts an event when it is signed. RISC events about one account are #3385.

---
title: "An operation's rows reach the database only once its answer is handed over"
kind: behaviour-change
issue: 1590
pr: 2760
---

While an operation is still running, the rows it writes to the database
(minted tokens, sessions, codes and directory entries) now stay in memory.
They are written when its answer is handed over to wait for the store. An
operation that fails and is rolled back now never wrote anything to the
database, so other nodes and request workers never see a value it
withdrew. Until now the rows were written and then written back over.

Other requests do not wait for an operation that is still running. An
operation that runs for two minutes without answering has its rows written
anyway, as before. Realm fields, settings and certificate authority rows
keep the earlier behaviour: they are written as they change, and a rolled
back operation's value is written back over.

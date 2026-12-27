---
title: "A received signal is answered even when it cannot be decided at once"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
When a CAEP or RISC event arrives, from a federation partner or at this
service's own applications, and the `signal-response` policy cannot be asked
or cannot say (`STS-SSF-0110`), the event is accepted and stays owed its
reactions (`STS-SSF-0173`). The new `ssf.owed-signals` job decides again every
minute, in the order one person's events happened, and takes each reaction
once. A disabled `signal-response` policy still takes none.

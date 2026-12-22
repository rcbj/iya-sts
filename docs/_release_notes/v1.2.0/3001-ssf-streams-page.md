---
title: "The console lists Shared Signals streams as a table, each with a page of its own, and counts them under Monitoring"
kind: changed
issue: 3001
---
On **Protocols → Shared Signals**, the Shared Signals tab lists the
transmitter's streams as a paged table instead of a card per stream. The
columns are stream, audience, delivery, state, event types, delivered,
waiting and dead letters. Each row opens the stream's own page,
`/admin/ssf/stream?stream=<id>`, with its subjects, queue, dead letters,
history and its controls: verify, set the status, transmit, revive, drop its
dead letters and delete. The counters that were on the Shared Signals, CAEP
and RISC tabs moved to a new page, **Monitoring → Shared Signals →
Overview** (`/admin/ssf/overview`). The stream links on **Dead letters**
open the stream's page. The management API is unchanged. See
[Configure Shared Signals](configure-shared-signals.md#where-things-are).

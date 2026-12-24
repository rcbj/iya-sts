---
title: "Collecting Shared Signals no longer holds up other requests"
kind: fixed
issue: 2614
---

The admin console, the user portal and the reports application collect the
security events of their streams in a background job. Where a person held
thousands of tokens, one batch of events about that person could stop a
process from answering anything else for many seconds. The job now lets other
work run between events and while it acts on one, and it reads only the tokens
of the application that received the event.

* An event is acknowledged only once what it ended is written to the store. If
  the node stops before that, the event is collected and acted on again.
* When the store cannot say which sessions and tokens an event ends, the event
  stays on its stream and is taken again at the next run. It used to be
  acknowledged having ended nothing. The log then carries `STS-SSF-0176`. After
  ten minutes the event is recorded as failed, with `STS-SSF-0111`, as before.

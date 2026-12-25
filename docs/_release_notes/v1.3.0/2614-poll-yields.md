---
title: "Collecting Shared Signals no longer holds up other requests"
kind: fixed
issue: 2614
pr: 3331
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
  stays on its stream until it can. It used to be acknowledged having ended
  nothing. The log carries `STS-SSF-0176` when that begins. A stream holds
  `ssf.maxQueuedEvents` events; past that the oldest is dropped, as before.
* Every token an event ends is now revoked, however many the person holds.
  The same holds for signing a person out everywhere, for taking a role, a
  group or a permission away, for a compromised device, for a withdrawn
  signing key and for the console's revocation of a subject. Where the
  change itself cannot wait for all of them, a background job revokes the
  rest, starting within seconds.
* An event that fails for another reason is recorded as failed, as before, and
  is now logged as an error, with `STS-SSF-0111`, once for as long as the
  reason stays the same.

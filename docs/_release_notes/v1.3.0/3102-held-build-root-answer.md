---
title: "A held Root replacement answer survives a cut connection, and a second replacement does not hold it"
kind: fixed
issue: 3102
pr: 3139
backport: "1.2.x, 1.1.x"
---
In 1.2.0, the answer to `POST /admin-api/pki/build-root` (and to
**Replace the Root** on **Protocols → PKI**) waits until the main port
presents a chain under the new Root. Three things could go wrong while it
waited:

* If the connection between the front process and the request worker was
  cut while the answer waited, the client was left waiting for an answer
  that never came.
* The request could be counted as unanswered, although the Root had been
  replaced.
* When two Root replacements ran back to back on two workers, the first
  answer could wait the whole 20 seconds and log `STS-WORKER-0060`,
  although the main port already presented the later Root's chain.

Now an answer whose connection fails while it waits ends as a cut-off
answer (`STS-WORKER-0029`). It is never a `502`, because the Root was
replaced. A client that leaves while its answer waits is forwarded
nothing. And each answer names the Root its act replaced, so a later
Root ends the wait at once.

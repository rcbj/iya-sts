---
title: A held act whose request worker died is ended within the abandon delay
kind: fixed
issue: 2825
pr: 2932
---

When an approved two-person act was running in a request worker that died
(for example, out of memory) while its node kept running, the act stayed
approved for up to a day before it was ended, and nobody could approve it
again in that time. The node now records which worker thread runs each act
and notes the workers it replaces, so such an act is ended as "the service
stopped" once the usual abandon delay has passed.

This is not backported to 1.1.x, which has no per-thread runner for a held
act (#2809): there an act is ended by the same day's limit it always was.

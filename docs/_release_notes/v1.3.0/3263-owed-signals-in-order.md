---
title: "Two signals received at the same moment are acted on in order"
kind: fixed
issue: 3263
backport: "1.2.x, 1.1.x"
---

A received security event that waits to be decided on is acted on in the order
it arrived. Two that arrived within one millisecond could be taken the other
way round, so that an account a partner disabled and enabled again could end
up in the wrong state. They are now taken in the order they were received.

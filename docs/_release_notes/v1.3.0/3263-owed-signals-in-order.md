---
title: "Signals about one account that wait to be decided on are taken in the order they happened"
kind: fixed
issue: 3263
backport: "1.2.x, 1.1.x"
---

A received security event that waits to be decided on was acted on in the order
it arrived. Two about one account that a partner sent at the same moment could
be taken the other way round, so that an account the partner disabled and
enabled again could end up in the wrong state. They are now taken in the order
the events say they happened, or else in the order their tokens were issued,
and in the order of arrival where that is the same.

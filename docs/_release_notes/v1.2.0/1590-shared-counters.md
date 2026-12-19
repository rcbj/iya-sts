---
title: "One failed request no longer fails others at the same moment"
kind: fixed
issue: 1590
pr: 2777
---

Requests that were being answered at the same moment could depend on each
other through a monitoring counter: every token issued in a trust realm wrote
the same counter, and so did every request of one OAuth client. If one of
them failed with a server error, the others were undone and answered 503, and
each answer waited for the others. The counters no longer take part in an
operation.

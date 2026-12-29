---
title: "The service always ends when it is told to stop"
kind: fixed
issue: 3562
backport: "1.2.x, 1.1.x"
---

A process that was ending could wait forever for one of the JavaScript
engine's background compilers, about once in 300 times on a busy machine. The
service now runs without those two compilers, so a stop, or a start that is
refused, always ends the process. Nothing has to be configured.

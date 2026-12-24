---
title: "A warning when a lost device's serial number is also recorded under another maker"
kind: added
issue: 3182
pr: 3198
---

When a hardware device is reported lost or stolen and a record in use has the
same serial number under another maker's name, the administrator is told which
one, in the answer and on the device's row in **Directory → Hardware tokens**
(`sameSerial` in the admin API). It is not blocked: two makers can use one
number. If it is the same device, report it too.

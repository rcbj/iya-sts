---
title: "A conditional access decision's audit row names the person"
kind: fixed
issue: 3685
backport: "1.2.x"
---
The audit row of a conditional access decision (`conditional-access.decide`) now carries the
person it was about as its actor, so the log can be searched by them.

---
title: "The home cell is asked about the person an identity assertion is for"
kind: security
issue: 3602
backport: "none — identity assertions are new in 1.3.0"
---

In a deployment of several cells, the cell a person is homed in is asked about
them before an identity assertion is issued, and again before it is renewed,
whatever kind of token names them. Everything else is judged after home has
answered. Where the person cannot be looked up, the answer is a 503 and the
same request may be sent again.

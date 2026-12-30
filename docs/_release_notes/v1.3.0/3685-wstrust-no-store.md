---
title: "A WS-Trust answer is not cached"
kind: security
issue: 3685
backport: "1.2.x, 1.1.x"
---
The WS-Trust endpoint's answer, which may carry a token, is sent with
`Cache-Control: no-store`.

---
title: "WS-Trust reads a delegation from the signed assertion alone"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
WS-Trust reads the audiences and the delegates of an `OnBehalfOf` or `ActAs`
from the assertion whose signature was verified, and nothing beside it. An
answer is written in a WS-Trust namespace this service speaks. **Upgrade if you
accept WS-Trust `OnBehalfOf` or `ActAs`.**

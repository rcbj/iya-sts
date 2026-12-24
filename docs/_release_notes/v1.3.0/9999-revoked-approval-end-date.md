---
title: "A revoked approval no longer shows an end date to its requester"
kind: fixed
issue: 9999
backport: "1.2.x"
---
On `/portal/access-request` a person whose approved access request had since
been revoked was still shown until when the approval lasts. The approval itself
had ended: only the page was wrong.

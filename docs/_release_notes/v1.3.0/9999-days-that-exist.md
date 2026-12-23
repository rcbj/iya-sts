---
title: "A date that does not exist is refused"
kind: fixed
issue: 9999
backport: "1.2.x, 1.1.x"
---
A date such as 31 February was read as a day in March. A person's share of a
resource (UMA) could so last up to three days longer than they wrote, and an
access limit or an identity verification could carry such a date. It is refused
now, as any other date that cannot be read.

---
title: "A GNAP application hears about the person whose address it is"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
An event that named somebody by e-mail address was matched on the part before
the `@`, so it could reach an application approved by another person with that
username.

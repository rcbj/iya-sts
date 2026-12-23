---
title: "A synchronous report over an AuthZEN search answers"
kind: fixed
issue: 3028
---

A report on `authzenSubjects`, `authzenResources` or `authzenActions` that was
asked for synchronously was always refused, because the search was not told who
asked. It now answers with the rights of the person who asked. An owner from
another realm is refused as before. A report an application owns is refused
too, whichever way it runs: the search asks about a person by name.

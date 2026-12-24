---
title: "ALFA that would lose a rule is refused"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A rule written directly in an ALFA policyset, or a policy written in a policy,
was dropped without a word on import. It is now refused. ALFA and XACML
documents nested more than 100 levels deep are refused, here and in the remote
enforcement container, which could be stopped by one.

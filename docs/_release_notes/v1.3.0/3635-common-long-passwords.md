---
title: "More common passwords are refused without a network"
kind: changed
issue: 3635
pr: 3636
---
A second bundled list holds the ten thousand most common passwords of 12
characters or more, the shortest product mode accepts by default. A password on
it is refused when it is set, as one on the first list is, whether or not Pwned
Passwords can be reached. Passwords already set are not affected, unless
`risk.breachCheckAtSignIn` is on: a person signing in with a listed one is
asked to change it. The list is from SecLists, under the MIT licence.

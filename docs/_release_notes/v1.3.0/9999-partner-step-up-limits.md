---
title: "A step-up after a federation partner is answered by a held second factor only"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
A conditional access policy that asks a second factor of the whole realm
refused a person a partner had signed in, where it now asks for the factor
they hold here. A person who holds none is refused: a second factor can no
longer be enrolled in the middle of a partner's sign-in, also where one is
required of the account. A password is refused as the answer to a step that
does not offer it.

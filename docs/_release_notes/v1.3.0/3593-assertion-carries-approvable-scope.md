---
title: An identity assertion with a transaction carries its operation's scope
kind: fixed
issue: 3593
---
An agent's client that asks for an identity assertion with one transaction in
`authorization_details` keeps the scope of the operation a person has to
approve, so the token issued after the approval can be used for it. The scope of
any other operation that needs an approval is left out, as it is without a
transaction. A transaction nobody may approve is refused when the assertion is
asked for.

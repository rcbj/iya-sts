---
title: An identity assertion with a transaction carries its operation's scope
kind: fixed
issue: 3593
---
An agent's client that asks for an identity assertion with one transaction in
`authorization_details` keeps the scope of the operation a person has to
approve, so the token issued after the approval can be used for it. Without a
transaction to be approved, that scope is left out as before. A transaction
nobody may approve is refused when the assertion is asked for.

---
title: An identity assertion for a downstream delegation actor can carry a transaction behind it
kind: fixed
issue: 3611
---
An agent that calls a service through a downstream delegation actor, such as
an MCP gateway, can ask for an identity assertion for that actor with one
transaction at the service behind it. The actor's scope for that operation is
carried, so the person is asked and the token issued after the approval can
be used at the actor. This holds where the actor's application lists the
service's application in `appAllowedToDelegateTo` and both define a
permission with the operation's name. One approval is for one actor. The
actor's other permissions are left out, and it must read the transaction in
`authorization_details` to know which call was approved.

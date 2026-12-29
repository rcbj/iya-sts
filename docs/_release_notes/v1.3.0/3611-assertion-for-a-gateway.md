---
title: An identity assertion for a gateway can carry a transaction behind it
kind: fixed
issue: 3611
---
An agent that calls a service through a gateway can ask for an identity
assertion for the gateway with one transaction at the service behind it. The
gateway's scope for that operation is carried, so the person is asked and the
token issued after the approval can be used at the gateway. This holds where
the gateway's application lists the service's application in
`appAllowedToDelegateTo` and both define a permission with the operation's
name. One approval is for one gateway. The gateway's other permissions are left
out, and it must read the transaction in `authorization_details` to know which
call was approved.

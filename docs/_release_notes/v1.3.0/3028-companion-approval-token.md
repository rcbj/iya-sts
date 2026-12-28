---
title: "The companion's assistant asks for the token a published gateway said a person must approve"
kind: changed
issue: 3028
---

When a published gateway answers a tool call with HTTP 403 and
`approval_required`, the companion's assistant asks the token endpoint
for one access token carrying that operation as an agent transaction,
and sends the call again once the token is issued. Until the person
approves, the task waits. The same call keeps one transaction id, so
asking again does not send another message. The lab's own gateway is
unchanged: it still says `approval-pending`, and the assistant waits
with the token it already holds.

Where the lab is told about a resource authorization server, the
assistant issues the identity assertion and does not redeem it. The
access token the gateway is shown is issued by this authorization
server. The payroll service accepts that server's issuer as well.

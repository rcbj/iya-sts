---
title: The demonstration tool service says when a person has to approve a call
kind: changed
issue: 3028
---
In the development-only companion container, a tool service that asks Iya-STS
for the decision itself now tells its caller when the call is refused only
because a person has to approve it. The answer is a tool error with the same
`approval_required` body that a gateway gets from external authorization, so
an assistant behind a gateway that asks nobody can still get the approval.

Nothing has to be changed after upgrading.

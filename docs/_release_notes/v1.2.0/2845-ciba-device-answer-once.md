---
title: "A CIBA or device sign-in is answered once, on every node"
kind: security
issue: 2845
pr: 2927
backport: "none — rcbj decided on 2026-12-18 that 1.1.x keeps its behaviour"
---
On several nodes, a person's approval and denial of the same CIBA request
or device sign-in, given at two nodes at about the same time, were both
accepted. The second was answered as having worked, although the client
might already have been issued tokens for the first. A person's answer is
now recorded once across the cluster: a second answer is refused and the
person is told the request was already answered (`STS-OAUTH-1032`). If the
cluster cannot confirm that no other answer was given, the answer is
refused and can be given again (`STS-OAUTH-1033`). On the portal's device
page, an already-answered code no longer counts as a wrong code. No
setting, no upgrade step.

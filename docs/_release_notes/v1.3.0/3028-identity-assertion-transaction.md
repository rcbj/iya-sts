---
title: "An identity assertion can carry one transaction, approved where it is redeemed"
kind: added
issue: 3028
---

An agent's own client can ask for an identity assertion (ID-JAG) that carries
one `agent_transaction` entry in its `authorization_details`, as the draft
allows. The realm issues it only where the person's delegation to that agent
covers the transaction (`STS-AGENT-0909` to `STS-AGENT-0911` otherwise). The
Resource Authorization Server asks the person when the assertion is redeemed,
answers `authorization_pending` until they approve, and then issues one token
for that operation alone, with no refresh token, and spends the approval once
(`STS-AGENT-0912` for a claim that is not one transaction). The agentgateway
tutorial now follows the draft's flow: the assistant redeems its identity
assertion at the payroll Resource Authorization Server for its token to
agentgateway, its downstream delegation actor.

---
title: "One command runs the ContextForge tutorial on your own machine"
kind: added
issue: 3656
pr: 3662
---
`tests/agent-gateways/contextforge-demo.sh up` starts Iya-STS in product mode
with postgres, ContextForge 1.1.3, Mailpit and a companion with the payroll
service and the assistant's model. It then sets up the tutorial's realm (its
people, the agent, the applications and the payroll Resource Authorization
Server) and ContextForge, once: the realm as its sign-in provider, with a
default role every person gets at their first call. ContextForge is
registered as an agent as well as an application, and sends a token about
itself, got with client credentials, as the actor token in each exchange;
the assistant hands it a delegation below each of Alice's. ContextForge
runs as one worker process, so the provider applies at once. It prints each person's
user name, password and authenticator-app secret, generated for that run, and
the values Alice delegates with. `status` says what runs, and `down` removes
all of it with the run's secrets. Every port is published on `127.0.0.1`. See
[Try the ContextForge tutorial yourself](contextforge-tutorial-hands-on.md).

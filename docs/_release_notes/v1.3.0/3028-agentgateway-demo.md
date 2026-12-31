---
title: "One command runs the agentgateway tutorial on your own machine"
kind: added
issue: 3028
---
`tests/agent-gateways/agentgateway-demo.sh up` starts Iya-STS with postgres,
agentgateway 1.8.1, Mailpit and a companion with the payroll service and the
assistant's model. It then sets up the tutorial's realm: its people, the
agent, the applications and the payroll Resource Authorization Server. It
prints what to do next: the portal and console addresses, the values Alice
delegates with, the assistant's page and Mailpit's. `status` says what runs,
and `down` removes all of it. Every port is published on `127.0.0.1`, and each
can be changed. The service runs in development mode, so this is for local
evaluation only. See [Run the example yourself](downstream-delegation-actors.md#run-the-example-yourself)
and [the tutorial videos](agentgateway-tutorial-video.md).

---
title: An agent can take delegations only from another agent
kind: added
issue: 3676
pr: 3677
---
A Security Administrator can mark an agent [onward
only](agent-delegation.md#an-agent-that-takes-delegations-only-from-another-agent)
with `POST /admin-api/agents/setOnwardOnly`, or on the agent's *Limits* tab in
the console. Such an agent takes a delegation only from another agent that
hands one on. The user portal does not offer it, and a delegation to it from a
person is refused whichever way it is asked for, under `STS-AGENT-1048`. An
agent's own hand-off to it works as before.

The mark is off by default, so every agent behaves as it did. A delegation a
person gave an agent before it was marked is kept, and is not honoured while
the mark is on. The agent's view in `/admin-api` gains `onwardOnly`, and its
directory entry the attribute `stsAgentOnwardOnly`.

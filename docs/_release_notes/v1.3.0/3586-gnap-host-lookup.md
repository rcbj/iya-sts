---
title: An agent that uses only GNAP is found on its host
kind: fixed
issue: 3586
---
An agent's host is found through any name its application goes by: an
OAuth client id it registers, the application's identifier, or its GNAP
instance identifier (`gnapInstanceId`). An agent that uses only GNAP, whose
credential names its application by the identifier, is on the host that
names that application, so a hold at that host stops it, the host's own
Agent Supervisors supervise it, and the hosts it was issued on are recorded.

A name that two applications answer to puts the agent on both hosts, as a
client id two applications register does. Before an application's
identifier or instance identifier leaves it, and before the application is
deleted, the hosts those names were on are kept, so a hold there still
stops the agent afterwards; where that cannot be recorded, the change is
refused (`STS-AGENT-1006`).

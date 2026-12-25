---
title: "The agentgateway example asks by Envoy external authorization"
kind: changed
issue: 3334
---

The documented and tested way to put agentgateway in front of tools now uses
the external authorization it has built in. The gateway needs the address of
the realm and a certificate, and the rules for its tools are kept in the realm.
Its own token exchange works beside it. Asking by AuthZEN stays documented, for
a gateway that has to shorten the list of tools.

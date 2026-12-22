---
title: AuthZEN access requests gain a dependent catalog, standing subscriptions and actor assertions
kind: added
issue: 2022
pr: 2970
---

Four more optional parts of AuthZEN access requests, each behind its own
setting, off by default:

* `authzen.accessRequestCatalogScopes`: the Catalog Profile's
  `scope_params`. A second catalog field,
  `requested_access.entitlement_scope`, is scoped by the entitlement
  chosen, and a submission must pick one of that entitlement's values.
* `authzen.accessRequestStandingCallbacks`: an application's callback URL
  marked `subscribe` receives every event of the requests it submits
  without a callback of its own.
* `authzen.accessRequestSignals`: an application's finished request sends
  this service's own `access-request-finished` event to the Shared Signals
  streams the application owns.
* `authzen.accessRequestActorAssertions`: `client.actor.assertion`, a JWT
  from the issuer vouching for the actor chain. It is verified against a
  key set bound to that issuer through the new `authzen-actor-assertion`
  truststore use case, and spent once.

Each event and each assertion is handled once across the cluster. The
subscriptions and the actor assertion are this service's own design,
pending the drafts. A bundle denial with the bulk `binding_hash`, and
agent-protocol catalogs, wait for the drafts.

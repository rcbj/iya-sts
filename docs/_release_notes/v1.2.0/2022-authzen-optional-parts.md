---
title: AuthZEN access requests route to an actor's owners, describe catalog items, and call back on a bulk request
kind: added
issue: 2022
pr: 2951
---

Three more optional parts of the AuthZEN Access Request and Approval drafts,
each behind its own setting, off by default:

* `authzen.accessRequestActorRouting`: the policy's advice
  `approver-actor-owners` routes approval to the owners of the applications
  and service accounts a request's verified actor chain names.
* `authzen.accessRequestCatalogItemFields`: a Catalog Item carries
  `risk_level` and `owner` from the advice, and `granted` where the subject
  already holds a live approval of that entitlement.
* `authzen.accessRequestBulkCallbacks`: a bulk access request may carry a
  callback, sent once for the bundle's aggregate status, `partial`
  included, with each item's status and result.

A bundle denial with the bulk `binding_hash`, `scope_params`,
agent-protocol catalogs, other proofs of an actor chain and deployment-level
event subscriptions are still not built; the drafts leave each one's wire
form undefined.

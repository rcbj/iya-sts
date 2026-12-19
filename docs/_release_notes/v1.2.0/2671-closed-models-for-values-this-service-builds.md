---
title: "Four more answers have closed models: what this service builds is no longer free-form"
kind: behaviour-change
issue: 2671
pr: 2677
---
Four values in the Management API's answers were free-form, though this
service builds each of them, and now have closed models:

- **Monitoring → Cluster, another cell** (`GET /admin-api/cluster`,
  `status.otherCells`): a cell's summary is relayed only when that cell runs
  the same build as this one. A cell on another build is drawn with its
  build and the note that its summary is not shown; its row carries `build`
  and no `summary` ([Cells](cells.md#seeing-every-cell-from-one-console)).
- **Two-person approval** (`GET /admin-api/approvals`, and the answers of
  approve, refuse and withdraw): a held act's `body` is held to the request
  model of the operation it names, and an approved act's `result` to that
  operation's answers.
- **An authorization server's drill-down** (`GET
  /admin-api/authorization-servers?profile=`): `capabilities` is now what
  this service builds of the server's document, held to RFC 8414's members;
  an overridden member is in `overrides` beside it, and no longer in
  `capabilities` too. The published document is the two together, as
  before. **UMA** (`GET /admin-api/uma`): `endpoints` is the document as
  this service builds it, without a profile's overrides, which move no
  endpoint.
- **An XACML Status** on the role preview and the role eligibility test:
  its code is one of XACML's four and its message a string; only a
  StatusDetail stays free-form.

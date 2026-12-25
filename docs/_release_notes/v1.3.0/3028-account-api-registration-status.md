---
title: The account API asks for the registration status too
kind: behaviour-change
issue: 3028
---
The account API now asks whether an access token still stands in the same place
as the management API and the reports API. A token whose account's registration
status does not let it sign in is refused with 401, and is recorded under
`STS-SREG-0014` with an `authentication.refused` audit event. Until now only
the other two APIs asked for the status.

Nothing has to be changed after upgrading.

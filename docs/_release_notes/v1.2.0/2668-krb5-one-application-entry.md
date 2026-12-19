---
title: "An application that lists an SPN is that Kerberos service"
kind: changed
issue: 2668
pr: 2675
---
One application entry is the whole application across protocols. An
application that lists an SPN on `krb5ServicePrincipalName` is now that
Kerberos service everywhere: `create-service`, `rotate-service`,
`delete-service` and `drop-previous-service-keys` keep the service's keys on
that application's entry (the answers and the **Principals** tab name it as
`application`), the KDC issues and accepts under them, and the delegation
rules (`appAllowedToDelegateTo`, `appAllowedToActOnBehalfOf`,
`appDelegationSemantics`, `krb5TrustedForDelegation`), `appRequiredRole` and
the PAC's application claims are read off it. The delegation register and the
map name the application, so one application is one box; the PAC's
`S4U_DELEGATION_INFO` still names each transited service as `SPN@REALM`.
`appAllowedToDelegateTo` and `appAllowedToActOnBehalfOf` may name a Kerberos
service by its application identifier or by its `SPN@REALM`.

Nothing that existed changes: where an entry whose identifier is `SPN@REALM`
exists it is still the service, and an SPN no application lists still gets
such an entry from `create-service`. A key act is refused when two entries
claim one SPN, and when the listing application already holds another SPN's
key (one entry holds one service key). No upgrade script is needed. See
[A service principal and its keytab](configure-kerberos.md#a-service-principal-and-its-keytab).

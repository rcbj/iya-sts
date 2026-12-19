---
title: "A policy or an attribute that narrows what is granted re-decides the live tokens"
kind: behaviour-change
issue: 2321
pr: 2387
---
In product mode (`oauth2.revokeOnAuthorizationChange`, `auto`), a change to a
policy that decides issuance, or to an attribute of a person that such a
policy reads, now decides the live tokens it governs again against the policy
as it stands, and revokes the ones it now refuses. Until now only taking a
role, a membership or a permission away revoked anything; narrowing an XACML
issuance policy, a dynamic role's eligibility policy or an application's
fine-grained authorization policy, or changing a person's attribute such a
policy reads, left every issued token its old authorization until it expired
or was next refreshed. A realm-wide policy is decided again by the
`oauth2.authorization-revocation` job, a page of the token register at a
time; a role's or an application's policy finds the tokens filed under the
role or the detail type (two new index keys on the token register); an
attribute change decides that person's tokens before the write answers.
A narrowed token stops working when the job reaches it or at its next
refresh, whichever comes first; no endpoint decides a presented token again.
A realm-wide walk covers at most 10 000 records a run, and several realm
policy changes waiting are walked once. Each change writes one
`oauth2.authorization-change-revoked` audit row with its counts. Development
mode is unchanged. New error codes `STS-OAUTH-1028` and `STS-OAUTH-1029`.
ASVS 5.0.0 8.3.2; see [When a policy or an attribute narrows what is
granted](authorization.md#when-a-policy-or-an-attribute-narrows-what-is-granted).

---
title: "An auto-arm window for the administrators' device requirement, and a refusal at HIGH risk, both off by default"
kind: security
issue: 2179
pr: 2343
backport: "none — the feature is new in 1.2.0"
---

Two settings for ASVS 5.0.0 8.4.2, both off by default, so nothing changes
until you turn one on.

`devices.adminRequirementArmAfterDays` (0, off). The requirement that
administrators use a compliant registered device in product mode arms only
when a console administrator first signs in from one, so a realm where
nobody does never enforces it. Above 0, the next console administrator
admitted starts a window of that many days, and when it closes the
requirement arms whether or not anybody has proven a compliant device.
Directory → Devices shows the date and the time left, and
`GET /admin-api/device-registration` answers the same. The way back in for
a realm it locks out is the deployment's management credential through
`/admin-api`. [Devices](devices.md) has the details.

`risk.refuseProtectedHighWithoutStepUp` (off). The admin console is never
refused on risk: at HIGH, an administrator who holds no second factor is
permitted with an alarm (`STS-RISK-0038`). On, that authentication is
refused instead, recorded as `STS-RISK-0058`; MEDIUM keeps the alarm.
[Risk scoring](risk-scoring.md) has the details. A realm that keeps its own
`role-issuance` document must rebuild it from the template to get the rule.

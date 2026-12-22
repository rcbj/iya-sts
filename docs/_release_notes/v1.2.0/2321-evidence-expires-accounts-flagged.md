---
title: "Identity-verification evidence expires, and dormant and disabled accounts are flagged"
kind: security
issue: 2321
pr: 2375
backport: "none — the feature is new in 1.2.0"
---
ASVS 5.0.0 14.2.7: each class of data is kept only as long as its retention.

The evidence on a person's identity verifications (document numbers, issuers,
serials) is removed `oauth2.idaEvidenceRetentionDays` after the verification
(730 days by default; 0 keeps it) by a daily job. The record keeps its trust
framework, assurance level, time, process and verified claims, so what a
relying party is released does not change, and says when the evidence went.
Each removal is audited without the values.

Directory → Account review and `GET /admin-api/account-review` list, paged, the
accounts with no activity (a sign-in, a refresh token redeemed, a sign-on
session used again) for `account.dormantAfterDays` (365) and those disabled for
more than `account.disabledReviewAfterDays` (90). The service now records each
person's last activity. An optional job deletes listed accounts after
`account.deleteDormantAfterDays` more; it is 0, off, by default, so an upgrade
deletes nobody. It deletes only the person who was listed, never anybody still
holding a session or a token, and leaves administrators and SCIM- or
partner-provisioned people alone unless `account.deleteIncludes` names them. See [Data classification](data-classification.md#retention).

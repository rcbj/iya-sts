---
title: "A token of a revoked OAuth grant can no longer be restored"
kind: security
issue: 1590
pr: 2852
backport: "1.1.x"
---

The console's NON-SPEC restore of a revoked token (`/admin/tokens` and
`/admin/logout`, and `POST /admin-api/tokens/restore` and
`POST /admin-api/logout/restore-token`) now refuses a token that was issued
under an OAuth grant that has been revoked. Such a token stays refused
while the grant's revocation is kept, so the restore used to report success
and change nothing in the grant's own cell, while it took the token off the
list of revoked tokens that every other cell and the status list read. The
refusal is recorded as STS-ADMIN-1132. It holds in every cell: a token
revoked because its grant was revoked says so on its revocation, which every
cell reads, so a restore served by a cell that does not hold the grant is
refused too. A restore of a whole set (`restore-set`) that holds such a
token is refused and restores nothing. A token of a grant that is still
live is restored as before.

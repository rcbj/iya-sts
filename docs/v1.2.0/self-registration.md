---
title: Self-registration
---

# Self-registration

A trust realm can let a person create their own account. The capability is
off in every realm until an administrator turns `selfService.enabled` on.
Turning that switch on does not turn the other self-service switches on.

Self-registration cannot create an administrator. No admin role, no admin
group, and no administrative attribute is written for a person who
registers.

The console page is **Directory → Registration** (`/admin/registration`).
It lists people whose registration is still unfinished and the federation
links recorded on directory entries. An administrator can approve or reject
a registration, and can revoke a link, after the master switch is off, so a
pending person is not stuck.

The public doors are anonymous. A native registration asks for a password
and the names the realm requires. A social registration uses a relationship
an administrator marked for it. Verification, consent, profile changes,
linking, export, session management and account deletion are each their own
switch, and each stays off until it is turned on.

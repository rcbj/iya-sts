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
pending person is not stuck. The same acts are on `/admin-api/registration`.

The public doors are anonymous. A native registration asks for a password
and the names the realm requires. A social registration uses a relationship
an administrator marked for it. Verification, consent, profile changes,
linking, export, session management and account deletion are each their own
switch, and each stays off until it is turned on.

## The settings

Every setting is per realm and changes without a restart. They are on the
console's **Configuration** page in the *Self-service* group, and in
`/admin-api/config`.

### The switches

| Setting | Default | What it does |
|---|---|---|
| `selfService.enabled` | off | The master switch. While it is off no self-service door answers, whatever the switches below say. |
| `selfService.nativeRegistration` | off | A person may create an account with a username and a password (`POST /authn-api/register/native`). |
| `selfService.socialRegistration` | off | A person may create an account through a federation relationship this realm offers for registration. It starts at `POST /authn-api/register/social/start` and finishes only at the relationship's own callback. |
| `selfService.identityLinking` | off | A signed-in person may link or unlink a provider subject through `/account-api/self-service/links`. |
| `selfService.profileManagement` | off | A signed-in person may change their own profile through `/account-api/self-service/profile`. |
| `selfService.authenticationManagement` | off | A signed-in person may list and remove their own authentication mechanisms. The last usable one cannot be removed. |
| `selfService.emailVerificationRequired` | off | A new account stays `pending-verification` until the person follows the link mailed to the address. An address the provider proved skips this. |
| `selfService.administratorApprovalRequired` | off | A new account stays `pending-approval` until an administrator approves it. Approval does not skip an unverified address. |
| `selfService.termsAcceptanceRequired` | off | A registration must carry the current `selfService.termsVersion`. |
| `selfService.privacyConsentRequired` | off | A registration must carry the current `selfService.privacyVersion`. |
| `selfService.marketingConsent` | off | The form offers an optional marketing box. It never decides whether registration succeeds. |
| `selfService.botProtection` | off | Registration requires the bot verifier. The shipped verifier is empty, so turning this on refuses registration until one is configured. |
| `selfService.accountDeletion` | off | A signed-in person may ask for their account to be deleted. The request disables the account; the retention job deletes it later. |
| `selfService.sessionManagement` | off | A signed-in person may list their sign-on sessions and end one. |
| `selfService.risk` | off | Registration asks the risk engine and refuses when it does not allow the create. |

### The values

| Setting | Default | What it does |
|---|---|---|
| `selfService.defaultAccountStatus` | `inactive` | The status of a new account when neither verification nor approval is required: `inactive` or `active`. A required gate wins over `active`. |
| `selfService.defaultRoles` | empty | Roles a person who registers is given. An administrative role is refused when the setting is written. |
| `selfService.defaultGroups` | empty | Groups a person who registers is put in. An administrative group is refused when the setting is written. |
| `selfService.registrationExpiration` | `1440` | Minutes an unverified `pending` or `pending-verification` registration is kept. `0` deletes nobody. Each realm's own value is read when the job runs. |
| `selfService.allowedEmailDomains` | empty | The domains an address may use. Empty accepts any. |
| `selfService.requiredAttributes` | empty | Attributes a registration must send, besides `sn` and `cn` or `givenName`. Only the attributes a person may assert about themselves (below). |
| `selfService.identitiesPerProvider` | `1` | How many subjects of one relationship one person may link (1 to 10). |
| `selfService.deletionRetentionDays` | `30` | Days a deletion request waits before the job deletes the account. `0` means the next run. |
| `selfService.attemptsPerAddress` | `10` | Registration attempts one address may make in the shared attempt window, beside the shared cap. `0` skips only this cap. |
| `selfService.termsVersion`, `selfService.termsUrl` | empty | The terms a registration accepts, and where they are published. Both are public on the discovery document while terms are required. |
| `selfService.privacyVersion`, `selfService.privacyUrl` | empty | The same for the privacy notice. |

The hosted registration page draws the terms and privacy boxes above both
the native form and the provider buttons, so a realm that requires them can
still be registered with at a provider.

## What a person may set

A registration, and a later profile change, may set only what a person
asserts about themselves: `givenName`, `sn`, `cn`, `displayName`,
`middleName`, `telephoneNumber`, `mobile`, `preferredLanguage`, `timeZone`,
`street`, `l`, `st`, `postalCode`, `c` and `postalAddress`. A registration
may also give `mail`; a profile change may not (an address changes through
the portal's verified address change).

Anything else is refused with a 400, not silently dropped. That includes
`title`, `employeeType`, `employeeNumber`, `departmentNumber`, `o`, `ou`
and `uid`: applications authorize on those, so they are an administrator's
to set. A body that names one attribute twice, in two spellings (`mail`
and `MAIL`, or `mail` and `email`), or both at the top level and under
`attributes`, is refused too.

A profile change is checked whole before anything is written. When one of
its writes fails, the ones before it are put back.

## Usernames

A username is 2 to 64 ASCII letters, digits, dots, hyphens or underscores,
starting with a letter or a digit. So it cannot be an address, cannot hold
a letter from another script that looks like a Latin one, and cannot hold
an invisible character.

Reserved names are refused: the administrator names (`admin`,
`administrator`, `root`, `sysadmin`, `superuser`), the Kerberos principals
(`krbtgt`, `kadmin`, `changepw`), role mailboxes (`postmaster`,
`hostmaster`, `webmaster`, `abuse`, `noreply`, `security`, `support` and
others), and the realm's own bootstrap administrator. A name is compared
after folding case, dropping dots, hyphens and underscores, and reading the
digits that pass for letters (`0` as `o`, `1` as `l`, and so on), so
`Adm1n` and `a.d.m.i.n` are refused as `admin` is, and so is a name that
starts with `admin`. Digits at either end are dropped before the reserved
names are compared, so `0admin`, `root2`, `guest1` and `sts-admin2` are
refused too.

A name that folds to an existing person's name is taken: with `alice` in
the realm, `a1ice` and `A.lice` are refused as `alice` is. `alice2` is a
different name.

## Security behaviour

**The same answer for an address that is held and one that is not.** A
registration that names an address somebody in the realm already holds is
answered exactly as a new registration is: the same status code and the
same body. Nobody is created. When `mail.securityNotices` is on and mail
is configured, each person holding the address is sent the
*Somebody tried to register your address* notice instead. The audit log
records the attempt under `STS-SREG-0003`. A username that is taken or
reserved is still refused, with one sentence for every reason, and the
username is checked before the address.

The likeness goes past the first answer. The password is hashed as a
create would hash it, so the two take about the same time. The username is
reserved as a create would take it, so registering it again with another
address is refused as a taken name: for the registration expiration when
the account would have needed verification, otherwise for thirty days.
When verification is required and no link can be mailed in the realm (no
mail transport, or no public base URL), both are refused alike. When a link
for one person cannot be queued, the registration still answers 201; the
person stays pending verification until the expiry job removes them, and
the audit log records the mail code.

**Each field is one value.** `mail` is exactly one address. A list, an
empty or null entry, a value that is not text, `attributes` that is not an
object, and an attribute nobody may set (top level or under `attributes`,
including `__proto__`) are refused with 400 rather than dropped.

**One person per name and per address, on every node.** A registration
claims its username, its address and, for a social registration, its
provider subject in the cluster's claim store before it looks for a holder,
catches up with the store, and then checks. Two registrations of one
address at the same time, on one node or two, make one person.

**Pending accounts cannot sign in.** Until the account's status is
`active`, it is refused at every door: the sign-in screen (with a password
or a passkey), every token grant, an LDAP bind, Kerberos, the management
API's bearer check, and every assertion or token the issuance gate decides.
The door answers as it answers a wrong password. If the status cannot be
read, the account is refused. This is the registration status, not the
disabled-account flag.

**No anonymous finish.** A social registration finishes only at the
relationship's callback, from the provider's verified answer, bound to the
browser that started it. There is no JSON door that takes a provider
subject from a request body.

**Recent sign-in.** Every `/account-api/self-service` operation asks for a
sign-in within `account.recentAuthMinutes`, as the portal operations they
mirror do, and answers a step-up otherwise. Starting a provider link also
needs a sign-on session, a session risk scoring does not doubt, and a
sign-in within `federation.connectRecentAuthMinutes`. Approving and
rejecting a registration on `/admin-api` asks for a recent administrator
sign-in (401 `insufficient_user_authentication` otherwise).

**The jobs check again before they delete.** The expiry job runs every
five minutes in every realm and reads that realm's
`selfService.registrationExpiration` when it runs. The retention job runs
daily. Each takes the person's registration lock, reads the person again,
and deletes only when the reason still holds: still pending, still
unverified and still old; or still asked for, still due and still disabled.
Approve and reject take the same lock and write only if the status is
still the one they read. Verifying an address takes it too, so a
verification that is in flight is never deleted by the expiry job.

**A deletion request can be cancelled.** Enabling an account that asked to
be deleted cancels the request, whichever door enables it: the console,
`/admin-api`, SCIM `active: true` or an LDAP modify. An account disabled
again later is kept by the retention job; the person has to ask again.

## Not done

* No challenge is mailed to an address that is already held; its holder is
  told instead.
* The time a held-address answer takes is made close to a create's by doing
  the same password hash, not made equal: the directory write is skipped.
* A username a held-address answer reserved is free again after thirty days
  when no expiry applies, while a real account keeps its name.

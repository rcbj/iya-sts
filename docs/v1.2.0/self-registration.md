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
| `selfService.maxPendingRegistrations` | `200` | How many self-registered accounts nobody has activated (`pending`, `pending-verification`, `pending-approval`, `inactive`) the realm holds at most, 0 to 1000. Past it every registration that would add one is refused with the same answer, whether its address is held or not. An administrator's own create is not counted or refused. `0` is no limit. |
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

A name that differs from an existing person's name only in case and in
dots, hyphens and underscores is taken: with `alice` in the realm, `Al.ice`
and `al_ice` are refused as `alice` is. Nothing else is folded against the
people already here, so `bili` beside `bill`, `a1ice` beside `alice` and
`alice2` are different names. The lookalike folding above is for the
reserved names only.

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
address is refused as a taken name, for a day at most (the registration
expiration when that is shorter). One held address reserves at most three
names at a time; past that the answer is still the same and nothing is
reserved.
When verification is required and no link can be mailed in the realm (no
mail transport, or no public base URL), both are refused alike. When a link
for one person cannot be queued, the registration still answers 201; the
person stays pending verification, and the audit log records the mail code.

**A new link can be asked for.** `POST /authn-api/register/resend` with
`{"mail": "<address>"}` mails a new verification link when a registration
waiting for verification holds the address, and answers the same 202
whether or not one does. It is limited per client and per address as
registration is.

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
still the one they read. Verifying an address takes it too, at every door
(the mailed link and `/authn/register/verify`), so a verification that is
in flight is never deleted by the expiry job; a link followed while the lock
is held is refused and can be followed again. When the retention job cannot
read whether an account is still disabled, it keeps the account.

**A deletion request can be cancelled.** Enabling an account that asked to
be deleted cancels the request, whichever door enables it: the console,
`/admin-api`, SCIM `active: true` or an LDAP modify. An account disabled
again later is kept by the retention job; the person has to ask again.

## Not done

* No challenge is mailed to an address that is already held; its holder is
  told instead.
* The time a held-address answer takes is made close to a create's, not
  equal. What is equalised: the password hash, and, when verification is
  required, the link token drawn and hashed. What is not: the directory
  writes (the entry, its groups, the link's three flags) and queuing the
  mail, which a held address never does.
* **The username check can be forced into an answer about the address.**
  Whoever spends an address's three name reservations (three held-address
  registrations with three names) can then register a fourth name with
  that address and the same name again with another one: a 201 the second
  time says the address is held. This takes a handful of requests, inside
  the default rate limits. It is the accepted cost of the reservation cap,
  which stops one known address from reserving names without limit.
* A username a held-address answer reserved is free again after a day (or
  the registration expiration), and past three names per held address
  nothing is reserved, while a real account keeps its name. Registering the
  name again then shows the address was held; that is the accepted cost of
  not letting one known address reserve names for long.
* In a process that reads the directory through a database window (a
  postgres store, `ldap.workerDirectory=auto`), a name is compared with
  the people already in the realm through a key the store holds for each
  name's fold. People created before this build get that key from a
  one-time scheduler job, `persistence.username-fold-key-backfill`, which
  walks the directory a page at a time after the upgrade and is off once
  it has finished (Monitoring → Scheduler shows it). Until it reaches a
  person, a name that only folds to theirs is not refused there; the
  exact name always is. The same job gives the key the quota counts to an
  unactivated registration written by an earlier build.
* `inactive` is an account waiting for an administrator to activate it, so
  it never expires; it counts against `selfService.maxPendingRegistrations`
  instead. Two registrations at the same moment can each take the last
  place, so the realm can pass the quota by the registrations in flight.
* The resend answers at once either way, but a link is queued only for a
  pending registration, so its timing is not made equal.

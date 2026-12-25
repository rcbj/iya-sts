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

The public doors are anonymous. A native registration is **email first**:
the person gives an address, is mailed a link, and chooses a username and a
password when they open it. A social registration uses a relationship an
administrator marked for it. Verification, consent, profile changes,
linking, export, session management and account deletion are each their own
switch, and each stays off until it is turned on.

## Native registration, email first

1. **Step 1, the address.** The registration page asks for an email address
   only, and sends it to `POST /authn-api/register/start` as
   `{"mail": "<address>"}`. The answer is always the same `202` "check your
   mail", whether the address is free, held by an account, disabled or
   pending. Nothing is written to the directory and no username is
   reserved.
   * An address nobody holds is mailed a single-use link to
     `/authn/register#token=...`. It lasts `mail.verificationTtlMinutes`.
     Asking again mails a new link, and the three newest links mailed to
     an address all work; an older one stops working only once a newer
     one has actually been mailed. A request the mail ceilings
     (`mail.ratePerCategory`, `mail.ratePerRecipient`) refuse mails
     nothing and leaves every link already mailed working, so asking
     again and again cannot lock the address out.
   * An address an account holds is mailed the *Somebody tried to register
     your address* notice instead, which tells its owner to sign in or
     reset their password. Only the owner can read it.
   * The answer is sent first and the address is looked at after, so a
     held address and a free one are answered in the same time. The work
     done after the answer (the lookup, the mail) can still leave a faint
     trace in the timing of a later request to the same node; that was
     weighed and accepted (2026-12-17).
2. **Step 2, the account.** The link opens the registration page, which
   takes the token off the address bar and asks for a username, a password
   and the names the realm requires, with the consent boxes. They are sent
   with the token to `POST /authn-api/register/native`. The address is the
   link's: the form has no box for it, and a body naming another address is
   refused. The person is created with that address **verified**, and then
   takes the usual status: `pending-approval` when approval is required,
   otherwise `selfService.defaultAccountStatus`.
   * The password is held to the realm's password policy and, in product
     mode, checked against Pwned Passwords as at every other door that sets
     one ([Breached passwords](risk-scoring.md#breached-passwords)). One
     that has appeared in a data breach is refused and no account is made.
   * Here a name that is taken, reserved or too like another is said to be
     so, and so is an address that has gained an account since step 1:
     the caller has proved they own the address.
   * The link is held for the length of one submit, on every node: two
     submits of one link cannot both create an account, and the second is
     told the link is in use. It is spent only when the account is made. A
     submit that is refused (a taken name, a weak password) leaves it
     usable until it expires, five refusals at most.

**A realm with no mail provider has no native registration.** Native
registration cannot be turned on (the master switch and
`selfService.nativeRegistration` both on) while the realm has no mail
transport, or no `global.publicBaseUrl` to build the link on: the console's
Save and `POST /admin-api/config/set` refuse it (`STS-SREG-0033`). If mail
is removed later, both steps are refused as unavailable (`STS-SREG-0034`,
on the audit row and in the log), and the discovery document stops
offering native registration. Social registration does not need mail, and
signing in with an account already linked to a provider is not affected.

## The settings

Every setting is per realm and changes without a restart. They are on the
console's **Configuration** page in the *Self-service* group, and in
`/admin-api/config`.

### The switches

| Setting | Default | What it does |
|---|---|---|
| `selfService.enabled` | off | The master switch. While it is off no self-service door answers, whatever the switches below say. |
| `selfService.nativeRegistration` | off | A person may create an account with a username and a password, email first (`POST /authn-api/register/start`, then `POST /authn-api/register/native`). Needs a mail provider in the realm (above). |
| `selfService.socialRegistration` | off | A person may create an account through a federation relationship this realm offers for registration. It starts at `POST /authn-api/register/social/start` and finishes only at the relationship's own callback. |
| `selfService.identityLinking` | off | A signed-in person may link or unlink a provider subject through `/account-api/self-service/links`. |
| `selfService.profileManagement` | off | A signed-in person may change their own profile through `/account-api/self-service/profile`. |
| `selfService.authenticationManagement` | off | A signed-in person may list and remove their own authentication mechanisms. The last usable one cannot be removed. |
| `selfService.emailVerificationRequired` | off | A new social account stays `pending-verification` until the person follows the link mailed to the address. An address the provider proved skips this. A native account's address is always verified: it was proved at step 1. |
| `selfService.administratorApprovalRequired` | off | A new account stays `pending-approval` until an administrator approves it. Approval does not skip an unverified address. |
| `selfService.termsAcceptanceRequired` | off | A registration must carry the current `selfService.termsVersion`. |
| `selfService.privacyConsentRequired` | off | A registration must carry the current `selfService.privacyVersion`. |
| `selfService.marketingConsent` | off | The form offers an optional marketing box. It never decides whether registration succeeds. The self-service page offers the same choice later to a person who has not agreed (below). |
| `selfService.reacceptance` | off | A person whose recorded acceptance names an older terms or privacy-notice version than the one required now is asked to accept the new one when they next sign in ([When the terms change](#when-the-terms-change)). |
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
| `selfService.maxSignupsPerHour` | `500` | How many native sign-ups (step 1) the realm admits in any sixty minutes, 1 to 10000: a rolling window, counted by every node together, so two nodes at the limit cannot both admit one more. Every step 1 counts, held address or free, and it counts for the full hour whatever becomes of its link. It is the backstop. One address holds three live links at most. Past it a new step 1 is refused (`503`), whatever the address, before the address is looked at, until the oldest counted one is an hour old; nothing older is dropped. A store that cannot be asked refuses too. Expired links are removed by the scheduler and are never accepted after their time. Until 2026-12-17 this was `selfService.maxPendingSignups`, a count of the unopened links, each held for its whole lifetime (a day by default). |
| `selfService.maxSignupsPerHourPerClient` | `10` | How many native sign-ups one client address may make in any sixty minutes, 1 to 10000, counted the same way. Every step 1 counts, whether the address is held or free, so where the limit starts says nothing about an address. Past it that client's step 1 is refused (`429`) before the address is looked at, so one client cannot fill the realm's limit with junk addresses or mail strangers in bulk; a refused step 1 is not counted against the realm. The client address is the one the rate limits read: with `global.trustProxy` on and `global.trustedProxies` empty, outside product mode, the left-most `X-Forwarded-For` entry is believed from any peer, so a client can name a fresh address on every request. Set `global.trustedProxies` behind a proxy. Until 2026-12-17 this was `selfService.maxPendingSignupsPerClient`, a count of the client's unopened links. |
| `selfService.allowedEmailDomains` | empty | The domains an address may use. Empty accepts any. |
| `selfService.requiredAttributes` | empty | Attributes a registration must send, besides `sn` and `cn` or `givenName`. Only the attributes a person may assert about themselves (below). |
| `selfService.identitiesPerProvider` | `1` | How many subjects of one relationship one person may link (1 to 10). |
| `selfService.deletionRetentionDays` | `30` | Days a deletion request waits before the job deletes the account. `0` means the next run. |
| `selfService.attemptsPerAddress` | `10` | Registration attempts one address may make in the shared attempt window, beside the shared cap. `0` skips only this cap. With the per-client cap it is what stops step 1 being used to mail-bomb an address. The address is counted as its mailbox: lower case, with a `+tag` dropped, so `bomb+1@` and `bomb+2@` share one count (the mail goes to the address as typed). |
| `selfService.termsVersion`, `selfService.termsUrl` | empty | The terms a registration accepts, and where they are published. Both are public on the discovery document while terms are required. |
| `selfService.privacyVersion`, `selfService.privacyUrl` | empty | The same for the privacy notice. |

The hosted registration page draws the terms and privacy boxes on native
step 2 and above the provider buttons, so a realm that requires them can
still be registered with at a provider.

## What a person may set

A registration, and a later profile change, may set only what a person
asserts about themselves: `givenName`, `sn`, `cn`, `displayName`,
`middleName`, `telephoneNumber`, `mobile`, `preferredLanguage`, `timeZone`,
`street`, `l`, `st`, `postalCode`, `c` and `postalAddress`. A native
registration's `mail` is the address its link was sent to; a social one
may give `mail`; a profile change may not (an address changes through the
portal's verified address change).

**A profile change may not change a person's name** (`cn` or `sn`, since
1.2.0): they are protected fields of the directory, so the change is
refused with a 403 unless the person holds ADMIN_WRITE. A person's name is
changed by an administrator, on the console or through `/admin-api`, or by a
provisioning application over SCIM. See
[LDAP, Protected fields](ldap.md#protected-fields).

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

## The hosted self-service page

A person who is signed in finds **Self-service** under *Your account* in the
user portal (`/portal/self-service`). The page is in the column only while
`selfService.enabled` is on, and an administrator can also hide it with
`portalPages.selfService`. It is drawn from `GET /account-api/self-service`,
which a custom application can call the same way.

The page shows one part for each switch that is on, and nothing for a
switch that is off:

| Part | Switch | What it does |
|---|---|---|
| Your profile | `selfService.profileManagement` | Each attribute a person may set (above) is its own form, so saving one changes only that attribute. A value held several times is one line each. |
| How you sign in | `selfService.authenticationManagement` | Lists the password, each passkey and an authenticator app, each with Remove. The last way in cannot be removed. |
| Linked providers | `selfService.identityLinking` | Lists the providers linked to the account, with Disconnect when `selfService.authenticationManagement` is on too, and a Connect button for each provider the realm offers. Connecting asks for a recent sign-in, and comes back to this page. |
| Your sessions | `selfService.sessionManagement` | Lists the sign-on sessions, the current one marked, each with End. |
| Your data | the master switch | Download my data saves the export as `account-export.json`. A person whose latest marketing answer was yes is offered a withdrawal; one who has not agreed is offered an opt-in while `selfService.marketingConsent` is on. |
| Delete this account | `selfService.accountDeletion` | A box to tick and a button. The account is disabled at once and the browser is signed out; the retention job deletes it later. |

Every button calls the `/account-api/self-service` operation that a
custom application would call, so the rules are the same: each one asks
for a recent sign-in, and a refusal is drawn as the operation answered it.
Every operation answers in the person's language, as the other portal
operations do, including the sentence that says why a profile value was
refused.

**Marketing, both ways.** The opt-in (`POST
/account-api/self-service/marketing/accept`) and the withdrawal (`POST
/account-api/self-service/marketing/withdraw`) each add one line to the
person's consent record — `marketing <version>` or `marketing-withdrawn
<version>`, with the version the caller names (`1` and `withdrawn` when it
names none) — and never remove an earlier one, so the record says what was
agreed and when. Each change is made under the person's registration lock,
on every node: asking for what is already the person's choice adds nothing
and answers the same success, so two tabs agreeing at once record one line.
If another change to the account holds the lock, the answer is `409` and
nothing is written (`STS-SREG-0047`).

## When the terms change

When an operator raises `selfService.termsVersion` or
`selfService.privacyVersion`, people who accepted the older version can be
asked to accept the new one. Turn on `selfService.reacceptance` (off by
default; the master switch has to be on too). A version is asked for only
while its own requirement is on (`selfService.termsAcceptanceRequired`,
`selfService.privacyConsentRequired`).

* **Who is asked.** A person whose latest recorded acceptance of that kind
  names a different version. A person with no recorded acceptance (made by
  an administrator, imported, or registered while the requirement was off)
  is not asked.
* **When.** After they sign in at the sign-in screen, once every factor and
  the role step are done and before any [post-login
  activity](post-login-activities.md). The session is held, not started, so
  it cannot be taken to the application without an answer. The page
  (`/authn/terms`) names each new version and links to it where
  `selfService.termsUrl` or `selfService.privacyUrl` is set.
* **Accept** records the versions shown (`terms <version>`, `privacy
  <version>`) and the sign-in continues. **Decline** records nothing,
  starts no session, and returns to the sign-in screen saying why
  (`STS-SREG-0043`); the person is asked again at the next sign-in.
* **A version changed while the page was open** is not accepted: nothing is
  recorded and the page is drawn again with the version required now
  (`STS-SREG-0044`). An acceptance is recorded under the person's
  registration lock, so two tabs answering at once record the new version
  once; an acceptance that cannot be recorded leaves the page to answer
  again (`409`, `STS-SREG-0045`).
* **A sign-in that does not pass through the sign-in screen** — through a
  partner, a wallet, Kerberos or a certificate — is not interrupted and not
  refused (`STS-SREG-0046`, logged): the person is asked the next time they
  sign in at the screen. Refusing it would shut out, for as long as the
  versions differ, someone who only ever signs in through a partner.

## Security behaviour

The states of a registration are in
[Object lifecycles](object-lifecycles.md#self-registration).

**Step 1 says nothing about the address.** Its answer is the same `202`
for every address, and what is mailed goes to the address itself, so only
its owner learns whether it holds an account. The attempt on a held
address is recorded under `STS-SREG-0003`. A refusal at step 1 is about the
request or the realm (its shape, the domain list, the rate limits, the
switches, mail, `selfService.maxSignupsPerHour`) and is decided before the
address is looked up.

**The limits can be turned against an address's owner.** Requests from
several clients naming one address use up that address's count, and the
owner's own step 1 is then refused (`429`) until the window passes. That
is accepted: the alternative is an address that can be mailed without
limit. The owner's links already mailed keep working.

**Sign-up links are kept as hashes.** A pending sign-up is a record, not a
directory entry: the digest of its link's token, the address, the realm,
the expiry and how many submits have failed. The token is in the mail and
nowhere in the store. The outbox holds the mail's body only while it is
waiting or captured: it is cleared when the link is spent, dropped or
expires (the outbox sweep clears any sign-up mail older than
`mail.verificationTtlMinutes`, whatever removed the link), and a sign-up
mail that cannot be delivered keeps no body (the person asks again). The records are per realm and, in a service deployed
as cells, kept in the cell that mailed the link; step 2 is sent there.

**A name that might be taken is not free.** On a postgres store, until
the one-time fold-key job (`persistence.username-fold-key-backfill`) has
finished after an upgrade, a name that would only fold to an existing
person's cannot be ruled out, and step 2 answers `503` "The directory is
being indexed. Try again in a few minutes." (`STS-SREG-0041`). The link
can be tried again, and the refusal does not count against it.

**Step 2 is where a name is judged.** A username that is taken, reserved
or too like an existing one is refused with a sentence that says so, and
an address that gained an account after step 1 is refused too. The name is
claimed across the cluster with the same claim an administrator's create
takes, so a registration and an administrator creating the same name at
the same moment make one person.

**A new link can be asked for.** For native registration, step 1 again
mails a new link and the old one stops working. For a social registration
waiting for verification, `POST /authn-api/register/resend` with
`{"mail": "<address>"}` mails a new verification link when such a
registration holds the address, and answers the same 202 whether or not
one does. Both are limited per client and per address.

**Each field is one value.** `mail` is exactly one address, at step 1 and
on a social start. A list, an
empty or null entry, a value that is not text, `attributes` that is not an
object, and an attribute nobody may set (top level or under `attributes`,
including `__proto__`) are refused with 400 rather than dropped.

**One person per name and per address, on every node.** A registration
claims its username, its address and, for a social registration, its
provider subject in the cluster's claim store before it looks for a holder,
catches up with the store, and then checks. Two registrations of one
address or one name at the same time, on one node or two, make one person.
A social registration naming an address an account holds is refused, and
the holders are sent the notice.

**Pending accounts cannot sign in.** Until the account's status is
`active`, it is refused at every door: the sign-in screen (with a password
or a passkey), every token grant, an LDAP bind, Kerberos, the bearer checks
of the management API, the reports API and the account API, and every
assertion or token the issuance gate decides.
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
* Step 1 and the resend answer before they do their work, and the work
  starts only once the answer has been sent, so the answer's time does
  not depend on the address. The work itself (the mail queued, a lock
  taken) is not equalised: someone who can watch the service's load, or
  time a later request that a database store holds for that work's
  commit, could still observe it.
* A name is compared with existing people's folds when step 2 runs; an
  administrator creating a name that only FOLDS to the one being registered
  at the same moment is not kept apart (the exact name is).
* In a process that reads the directory through a database window (a
  postgres store, `ldap.workerDirectory=auto`), a name is compared with
  the people already in the realm through a key the store holds for each
  name's fold. People created before this build get that key from a
  one-time scheduler job, `persistence.username-fold-key-backfill`, which
  walks the directory a page at a time after the upgrade and is off once
  it has finished (Monitoring → Scheduler shows it). Until it has
  finished, native registration of a name that does not exactly match an
  existing person is refused with a sentence to try again (above). The
  same job gives the key the quota counts to an unactivated registration
  written by an earlier build.
* `inactive` is an account waiting for an administrator to activate it, so
  it never expires; it counts against `selfService.maxPendingRegistrations`
  instead. Two registrations at the same moment can each take the last
  place, so the realm can pass the quota by the registrations in flight.
* A social registration that needs a verification link in a realm that
  cannot mail is still created, and waits `pending-verification` until mail
  works and a link is asked for, or until the expiry job removes it.

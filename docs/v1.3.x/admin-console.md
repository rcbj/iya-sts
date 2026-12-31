---
title: Admin console
---

# Admin console

`GET /admin` is an operator's view of the running service. The pages under it
exist for something the protocol endpoints cannot do: the interesting behaviour
of a client is what it does when something changes *underneath* it. A client
that gets a good token and reads it correctly has been tested against the easy
half. What it does when the token it holds stops being valid, or when the token
it reads grows a claim it was not expecting, is the other half, and the console
is how you cause either without editing this service and restarting it.

**The console is a static application over the [management
API](management-api.md).** `/admin` and every page under it answer the same
document, and its script draws each page from that page's `/admin-api`
operation and sends each form to the operation that is that control. So
everything the console shows, a script can read from `/admin-api`, and
everything it does, a script can do there: a console reachable only by
clicking would be one no test could assert against. The page needs its
script; with scripts blocked it says so and draws nothing else.

This page covers who may use the console, how it is laid out, and the pages
whose behaviour needs explaining. Pages that belong to one protocol are
documented on that protocol's page — the table on the [Overview](index.md)
maps each **Protocols** page to its documentation — and the application
registry has a page of its own, [Applications](applications.md).

## Who may use the console

**Every page and every form under `/admin` needs a sign-in and one of three
roles**:

* **Admin Read** may look at every page and change nothing.
* **Admin Write** may post every form except the ones that change security.
  **Write implies read**, because a role that could change a page it was not
  allowed to see would be a trap rather than a permission.
* **Security Administrator** may change security: save or reset a policy on
  **Directory → Policies**, name a policy on an application, group or person,
  grant or revoke this role, and act on the account of a person who holds it.
  Admin Write cannot do any of these. It implies read and **not** write, so it
  can be given to somebody who is not otherwise an administrator. See
  [the Security Administrator](security-administrator.md).

The console signs in **in your browser, as a client of this service's own
authorization server**: the page sends you to `/oauth2/authorize` as the
seeded public client `sts-admin-console`, with PKCE, you sign in at the
sign-in screen, and the code comes back to `/admin/callback`, where the page
redeems it for an access token audienced to the realm's `/admin-api`. The
token is **DPoP-bound** to a key the browser will not export, held in memory
only, and renewed with the refresh grant; a reload signs in again, silently
while your sign-on session lasts. The console keeps no session of its own:
**Sign out** ends the sign-on session at `/logout`, and with it the console's
tokens. See [Sessions](sessions.md) and [Signing out](signing-out.md).

**The console signs in with read scopes only** (`openid admin:read
admin:console`), so browsing a page gives the browser no right to change
anything. The first time you save something, the management API refuses the
read token with `insufficient_scope`, naming the scope the change needs, and
the console asks the authorization server for it in a small window of its
own: silently (`prompt=none`) for `admin:write` while your sign-on session
lasts, and for `admin:security` only on a fresh sign-in: silently if you
signed in within the last five minutes (`max_age=300`), and otherwise by
signing in again in that window (`prompt=login`, `max_age=0`). A bar over the page says what is happening, and offers
**Continue** if the browser blocked the window or a sign-in is needed. The
change you pressed waits in memory and is sent once the scope is in hand.
The write token is used for changes only, is never refreshed, and is
dropped after ten minutes or at its own expiry, whichever is first; reads
keep using the read token. Forms are drawn from what your roles allow
(`holds` on `GET /admin-api/me`), not from what the read token carries.

On a service with trust realms, the plain `/admin` first asks which realm;
`/admin?realm=default` skips the question, and a realm's own console is at
`/realm/<id>/admin`.

**Your own account is one click away, with no second sign-in.** The account
menu links to the user portal of the realm you signed in through, which signs
you in from the same sign-on session the console used. A realm's own
administrator who opens the plain `/portal` is sent to their realm's portal.

**Switch user** is in the same menu, with
[several accounts in one browser](multiple-accounts.md) turned on in the
realm (`authn.multipleAccounts`, on by default): the other accounts signed
in to this browser, each a press away, and **Sign in with another account**.
The account the tab leaves stays signed in, and other tabs keep theirs.
The account switched to gets exactly what its own roles give it — a person
holding no console role gets the console's usual answer for them, and an
account the console refuses outright gets a page that says so with the same
Switch user list and Sign out, so the way back is on the page. Switching is
not the *Sign in again* window that appears when a session ends: that one
signs the tab's own account in again and refuses anybody else.

**A sign-in that leaves the page keeps a form's choices and nothing typed.**
When the console sends the browser away to sign in and back, the form on the
page comes back with its ticks, radio buttons and menus as they were. Text typed into it is
not kept in the browser's storage, so type it again.

**There is no setting that turns the gate off.** What `global.mode` changes is
whether the password typed at the sign-in screen is *checked*:

* **In development mode** no password is checked, so the gate is a turnstile
  and not a lock: it proves that somebody *typed* a name that holds a role.
  What it buys is what a test service is for — a client, or a person, can be
  driven through the sign-in, a 401 with no token, a 403 with the wrong role,
  and a role model that can be granted and revoked.
* **In product mode** the password is verified, and the console is the
  administrative surface of a deployed identity service.

### The roles are three directory groups

The three roles are **three ordinary groups in the embedded directory** —
`admin.readGroup`, `admin.writeGroup` and `admin.securityGroup`,
`cn=admin-read`, `cn=admin-write` and `cn=security-admin` by default — not a
store of the console's own. So there are **four doors onto
one membership**, and a grant made through any of them is visible through all
of them:

* the **Admin roles** page, `/admin/rbac`;
* `POST /admin-api/rbac/grant` (and `revoke`);
* an `ldapmodify` on 389 or 636 — in product mode bound as somebody who
  already holds Admin Write (see `ldap.selfWritableAttributes` on
  [LDAP](ldap.md));
* a SCIM `PATCH` of the group.

A role no test can grant is a role no test can exercise.

**A role is granted only to a person who exists.** On `/admin/rbac` and at
`POST /admin-api/rbac/grant` a name with no entry in the realm's directory is
refused (400, `reason: "noSuchPerson"`, recorded as `STS-ADMIN-0920`) and
nothing is written. Create the person first, on Directory → Users or with
`POST /admin-api/users/create`, and grant the role then — so that somebody
created later under an old name inherits no role.

**On `/admin/rbac` you find the person by typing part of a username.** Where
the directory is kept in the database, a search's count stops at 100,000:
past that the page says *more than 100,000 matches* and pages only through
the first 100,000, so type more of the name to narrow it.
`GET /admin-api/rbac` says the same with `candidateSearch.countCapped`.
On PostgreSQL a search of three letters or digits or more is answered from
the login-name index, so a rare name is found at once however many people
the realm holds; one or two characters, or any search on MariaDB, reads
through the realm's people instead.

**Each trust realm has administrators of its own, confined to it.** The
console asks the roster of the realm a person signed in through; the default
realm's roster is the service roster over every realm. A realm's own
administrators cannot reach anything about the process as a whole.
[Trust realms](trust-realms.md) covers it.

### The bootstrap administrator

In product mode a default name (`admin`, `root`, `sa`, `administrator`, or none)
is replaced by an unpredictable generated name. Set `admin.bootstrapUsername` to
choose your own (`admin.allowDefaultUsername` keeps a default name, for a test
stack).

At startup the service makes the bootstrap administrator (`admin.bootstrapUsername`,
**`admin`** in development) in the
default realm if it is absent, puts it in the Admin Read, Admin Write and
Security Administrator groups (a trust realm's own bootstrap administrator
gets the first two only), and marks a newly created account
`pwdReset: TRUE`, so its first sign-in asks for a new password
before anything else. In development any password gets it to that screen; in
product mode its password is `admin.bootstrapPassword`, or one generated at the
first start. A generated one is written, with the name, to the file
`bootstrap-admin-password` in `persistence.dataDir` as `name:password`, readable
only by the service, and the log names the account and says where; a trust
realm's is `bootstrap-admin-password-<realm id>`. A later start deletes a file
once the password in it no longer opens its account, which is once the account
has chosen its new password at the first sign-in. Until then a restart leaves
it, so that a node starting beside the one that wrote it, on a shared data
directory, does not delete a password nobody has read. `admin.logBootstrapPassword` writes
it to the log instead, which only a test stack should do. In product mode it
must also set up a second factor at that first sign-in (see
[Authentication](authentication.md#requiring-a-second-factor-of-everybody)). It cannot be deleted or renamed through the console,
`/admin-api`, SCIM or LDAP. Taking `admin` out of the role groups is still
possible, and is on you.

**In development mode, until `admin` first signs in to `/admin`, anybody who
signs in holds every console role** (in a trust realm, Admin Read and Admin
Write), and every page says so in a banner. Its first
console sign-in ends that window for everybody who holds no role, which is why
the screen tells you to grant yourself a role first if you will need the
console afterwards. `admin.openWhenEmpty` turns the window off. Where no
bootstrap administrator was seeded, the console is open while *none* of the
role groups has a member. A deployment whose roster already had members when `admin` was
first seeded has the window closed at once.

**Product mode never opens that window**, whatever `admin.openWhenEmpty` says —
only the roster decides, and at first the roster is `admin` alone. Until
`admin` has claimed the console, its roles are honoured only from a
**password** sign-in through its own realm, and only that sign-in claims it:

* a federation partner asserting `admin`, a certificate whose CN is `admin`, a
  wallet or a Kerberos ticket holds nothing (`bootstrap_password_required`,
  `STS-ADMIN-0796`);
* anybody else is refused until granted a role (`STS-ADMIN-0797`);
* the embedded debugger waits for the claim (`STS-DBG-0033`);
* a realm with no bootstrap administrator and an empty roster is closed and
  logged at startup (`STS-ADMIN-0798`) — `POST /admin-api/rbac/grant` with an
  `admin:write` token is the way in.

### What the roles grant, and what they do not

**What the role groups grant is the admin console** (and the embedded debugger).
They appear on `/admin/groups` like any other group, deliberately: a membership
store the console kept for itself could not be seen by an `ldapmodify` and
would drift from the directory with nothing comparing the two. Outside `/admin`
they grant nothing: no token's scopes change, no assertion gains an attribute,
no Kerberos PAC is affected, and a member of `admin-write` gets the same answer
from `/oauth2/token` as anybody else. `groups.claim` carries `admin-write` into a
token exactly as it carries `developers`, and nothing reads it there.

### The management API is gated separately

`/admin-api` requires an OAuth 2.0 access token, not a console session, so it
is the way back in when nobody holding a role can sign in: the screen that
grants a role is behind the gate that role opens, and
`POST /admin-api/rbac/grant` with an `admin:write` token is not. See
[Management API](management-api.md), including what `adminApi.authRequired`
does in each mode.

**Do not put a development-mode instance on a public address.** No password is
checked there, so anybody who can reach the port can sign in as anybody,
including an administrator, and the console can revoke tokens, add claims to
every future token and assertion, and create people in the directory.

### Two-person approval

**Off by default.** Turn on `admin.dualControl` on **Admin roles**, in the
realm it should hold (each realm has its own setting). While it is on, the
high-risk acts below are not done when an administrator asks for them. Each
one is stored and waits on **Pending approvals** (`/admin/approvals`) until a
second, different administrator who holds the same authority approves or
refuses it. Approved, it then runs as the first administrator's act.

**Only in product mode.** A realm in development mode holds nothing: with
`admin.dualControl` on, every act below runs when its one administrator asks,
and the audit log records that nobody else approved it and why
(`STS-ADMIN-1161`). LDAP and SCIM make the changes they would refuse in
product, recorded the same way. An act that touches a realm in product mode,
such as one asked in a development realm that runs in a product one, still
waits. **Mode** (`/admin/mode`) shows the control as on but not in force.

| Act | Held when |
|---|---|
| Removing a trust realm | always |
| Granting an administrator role (`/admin/rbac`, a member of `ADMIN_READ`, `ADMIN_WRITE` or `SECURITY_ADMIN` on `/admin/roles` or a client conferring one, a member of one of their groups) | always, for those roles |
| Changing which group holds an administrator role (`admin.readGroup`, `admin.writeGroup`, `admin.securityGroup`) | always, whoever is in the group |
| Naming the realm's [Agent Supervisors](agent-governance.md#the-agent-supervisor) (`roles.agentSupervisorGroup`), or adding a member to their group | always |
| Creating an agent host with [Agent Supervisors of its own](agent-governance.md#a-hosts-own-agent-supervisors), or changing a host's | always |
| Revoking Admin Write or Security Administrator from one of its last two holders | when it would leave fewer than two |
| Re-keying the Root, an Intermediate's branch or an Issuing CA | always |
| Revoking a CA certificate (a serial on the Root's or an Intermediate's list) | always |
| Revoking the certificate of a key the realm signs with now or next (credential signers included), or of a retired one as `keyCompromise` | always, for those certificates |
| Importing a CA, and adding or removing a client-certificate or signer trust anchor | always |
| Rotating signing keys on demand or as compromised, importing (pinning) a signing key, retiring (unpinning) one | always |
| Rotating the key-encryption key | always |
| Running the scheduler job that does either rotation (**Run now**, or `POST /admin-api/scheduler/run`) | always, for those jobs |
| Turning `admin.dualControl` off, or changing `admin.dualControlLifetimeHours` | always |
| Taking the realm out of product mode (`global.mode` set to anything but `product`, or reset) | always, since development holds nothing; the held act says so to its approver |
| Turning `scim.protectAdministrators` off, set, reset or removed from a realm | when it is on and would then be off |

**A realm created with the control undone is refused** while the default realm
is in product mode and somebody else could approve: a `create` whose
`overrides` hold anything the table above holds on a realm that exists
(`global.mode` other than `product`, `admin.dualControl` off, a changed
`admin.dualControlLifetimeHours`) answers `400`, recorded as `STS-ADMIN-1164`,
and nothing is created. Create the realm without that override (a realm given
none reads the default realm's settings), then set it on the realm, which waits
for a second administrator like any other such write. With the default realm in
development mode, the create goes on.

A value a setting does not take, such as `global.mode` set to `Development`,
is refused at once by the write itself, never held first.

**LDAP and SCIM refuse what they cannot hold.** Neither can keep a change
waiting for a second administrator, so while two-person approval is on both
refuse a change that would give somebody an administrator role: a member added
to one of the three groups, one of those groups created or renamed with members
in it, or an application added to the role. LDAP answers `unwillingToPerform`
(53), recorded as `STS-LDAP-0310`; SCIM answers `403`, recorded as
`STS-SCIM-0097`, whatever `scim.protectAdministrators` says. The message says to
make the change on the console, where it is held. Everything else about those
groups is written as before, and with two-person approval off nothing changes.

**A name an administrator role already lists is not given to a new person or
application** while two-person approval is on, whichever door makes it: the
console, the management API, an import, a registration or a first federated
sign-in. It is refused and recorded as `STS-LDAP-0311` (`STS-LDAP-0310` over
LDAP, `STS-SCIM-0097` over SCIM). Take the name off the role's group, or off
the role, and make the entry again.

An act that a realm's own administrator may not make, such as re-keying the
Root CA or rotating the key-encryption key, waits in the default realm
whichever realm's address it was asked at, and a service administrator
decides it there.

An act on one realm asked for as a service administrator (removing the realm,
**Run now** of a job in it, writing its two-person approval settings or
resetting all of its settings) also waits in the default realm. While
two-person approval is on in the realm it is about, that realm's
administrators see it on their own **Pending approvals** and may decide it as
well. That holds when a write of the realm's settings also changes one that
names the whole service, such as `global.mode`, and it still holds for a
waiting act if the realm's two-person approval is turned off later.

A few settings have one value for every realm, such as `realms.*` and
`workers.*`. Change those in a request of their own: one that changes both such
a setting and a realm's two-person approval is refused.

Whether a service-wide act waits depends on two-person approval in the default
realm, whichever realm's address it is asked at.

A service administrator's act on a realm waits when two-person approval is on
in the default realm **or** in that realm, whichever address it is asked at.
Where only the default realm's is on, the act waits there, and only a service
administrator decides it. A realm that turns two-person approval off does so
for its own administrators, whose acts follow the realm's setting alone.

**What the first administrator sees.** The console says the act is waiting. A
program calling `/admin-api` gets HTTP **202** with `pending: true`,
`approval.id`, and a `Location` header naming
`GET /admin-api/approvals?id=…`. Nothing has been done yet.

**Deciding.** On Pending approvals, or with
`POST /admin-api/approvals/approve`, `…/refuse` or `…/withdraw` and
`{ "id": "dc_…" }`:

* **Approve or refuse.** Who may decide:
  * A person, not an application.
  * Not the administrator who asked.
  * Someone who holds the authority the act needs: Admin Write, or Security
    Administrator for a security change.
* **Approving needs a recent sign-in.** It asks for one within
  `account.recentAuthMinutes`, and the console signs you in again first if
  needed.
* **What happens on approval.** The act runs through the same operation, as
  the requester's act, against the state as it is at that moment, so an act
  that is no longer possible is refused then. It does not run if the
  requester has since lost the authority. Nor does an act that gives an
  administrator role if the role, its group, or the members of a group about
  to hold it have changed since it was asked for: it is listed as `failed`
  (`STS-ADMIN-1140`), and is asked for again.
* **An administrator role's group, or the Agent Supervisors', is created with
  nobody in it.** With members the create is refused (`STS-ADMIN-1142`). Each
  member is added afterwards, and each waits for the second administrator.
* **An application an agent host with Agent Supervisors or operation classes
  of its own names keeps its names.** Changing its identifier, a GNAP
  instance identifier or an OAuth client id, deleting it, and creating or
  importing one such a host names are refused (`STS-AGENT-1047`). Change the
  host first (take its supervisors and classes away, or name another
  application on it), which waits for the second administrator; then make
  the change ([Agent hosts](agents.md#agent-hosts)).
* **Withdraw.** Only the administrator who asked may withdraw the act.
* **Expiry.** An act nobody decides expires after
  `admin.dualControlLifetimeHours` (24 by default) and never runs. Ask
  again.
* **One decision.** The first decision stands, on every node. Somebody who
  decides at the same moment is told how the act was decided, and nothing
  runs twice.
* **If the act does not complete.** The act is listed as `failed` with the
  reason, and cannot be approved again; ask for it again. An act that failed
  with an error is undone, and the reason says so. If the service stopped
  while the act was running, the reason says the outcome is not known.
  Check whether the change was made before you ask again.
* **If the act is slow.** An act that has not finished after two minutes,
  such as rotating the key-encryption key, keeps running. The approval
  answers that it is still running, the act stays approved, and nobody can
  approve it again. Read it later to see how it ended.

Every step is in the audit log under `admin.dual-control.*`, and an approved
act's row names both administrators.

**A realm cannot be locked out.** When fewer than two people could decide an
act (nobody but the requester holds the authority, or the management API is
open in development), the act runs at once. So in a fresh configuration, where
the default realm has one administrator, that administrator's acts run on
their own word, even in product mode, until a second administrator holds the
authority. Another realm always has the service's administrators besides its
own to decide its acts. The service's administrators
count for an act in any realm, and so does every realm whose administrators
may decide it. Somebody with the requester's name in the other realm is taken
for the requester. The audit row says nobody
approved it (`STS-ADMIN-0976`, `STS-ADMIN-0977`). **Mode** (`/admin/mode`)
shows whether two-person approval is on and in force, and how many people
could decide each kind of act.

* **Why acts run instead of the setting being refused.** Refusing to turn the
  setting on with one administrator would only check the roster on that day.
  A realm whose administrators later left would have every held act waiting
  for ever, including turning the setting off.
* **The remaining gap.** LDAP and SCIM give nobody an administrator role
  while two-person approval is on, but administrators can still be removed
  over LDAP, over SCIM or by deleting the person, and two-person approval does
  not see those changes. Watch for the audit row and the Mode page.

## How the console is laid out

### The navigation

The navigation is a grouped list down the left, and every section of it is
**collapsed until you open it**. Click (or press Enter or Space on) a section's
heading to open it; opening one closes whichever was open, so only one is open
at a time. Loading a page (a reload or a new tab) opens the section that holds
it; after that the section you opened stays open as you move between console
pages in that tab, until you close it or open another. The section holding the
page you are on is marked by a rule down its left even while it is collapsed.
The [user portal](user-facing-pages.md#the-user-portal)'s column works the same
way. Its five sections:

* **Overview** — `/admin`, the one page whose job is to point at the others.
  It is a section of one on purpose: it cannot sit under a heading naming a
  kind of content.
* **Protocols** — a page, or a group of pages, per protocol family: OAuth2 /
  OIDC (settings, authorization servers, token lifetimes, custom claims,
  UserInfo claims), SAML (Metadata, Global settings, Shared profile
  settings, SAML 2.0 IdP, SAML 1.1 IdP, IdP-Initiated SSO, Assertions and
  Attributes tabs), Verifiable Credentials, XACML (Metadata, Settings,
  Policies, Policy editor, Remote PEPs and Try a decision tabs), SCIM, SSF
  (Metadata, Shared Signals, CAEP and RISC tabs), Kerberos (Metadata, Settings,
  PAC claims and Principals tabs), Delegation, Federation, OpenID
  Federation, Provider Commands, Claims Providers, GNAP, UMA 2.0, the
  second factors, the hardware-token mechanisms (Hardware tokens, PIV,
  YubiKey OTP and OATH tokens, each a Metadata and a Settings tab), Device
  registration, LDAP, WS-Trust, WS-Federation, PKI, SSH user certificates,
  OpenPGP, Cert issuance (Metadata, ACME, EST, SCEP and SPIFFE tabs, the
  SPIFFE tab's sub-tabs the trust domain, registration entries, agents and
  brokers), TLS, PKI trust and the client-certificate truststore.
  [Overview](index.md#protocols-by-the-admin-consoles-protocols-menu)
  maps each to its documentation.
  Every page under Protocols is drawn as tabs, and the first tab is
  **Metadata**: the realm's endpoints for that protocol and what explains it
  or reports its state. The other tabs are the registers, forms and settings.
* **Directory** — users, groups, roles, applications, devices, account
  review, hardware tokens, OpenPGP keys, attribute sources, secret
  destinations, post-login activities, policies, and *As the directory
  holds it*: the raw entries under each container and the directory
  service itself.
  A page with more than one section is drawn as tabs, Metadata first (its
  tiles, notes and the container's schema), then the list, its forms and its
  settings. Monitoring and Server configuration follow the same rule: the
  lead, notes and tiles on Metadata, each table, chart or list a tab.
* **Monitoring** — metrics, sessions, tokens, used assertions, delegation,
  the Shared Signals monitors, consent, grants, XACML decisions, Remote
  PEPs, GNAP grants, the enrollment monitors, Verifiable Credentials,
  passkeys, OAuth activity, SCIM metrics, sign-out, the database,
  encryption, the secret store, caches, the worker pools, node health, the
  TLS connection, CSP reports, the scheduler, devices, service accounts,
  the mail outbox, risk, risk scoring, geolocation, the audit log, the
  audit export and the error codes.
* **Server configuration** — trust realms, the configuration dump,
  configuration, portal pages, mode, persistence, cluster, listeners,
  malware scanning, cells, mail, the broadcast announcement, sign-in
  appearance, admin roles, pending approvals, the protocol debugger, the
  service metadata, the API explorer, the account API, key pairs and
  cryptography.

A console page is filed by the question it answers, which is why the three
Monitoring pages that describe what the service did — how much
(`/admin/metrics`), what came out (`/admin/tokens`), and what happened in order
(`/admin/audit`) — sit together.

### The breadcrumb trail

Every page carries one line under the navigation — `Admin console ›
Applications › rfc9700-debugger` — including `/admin` itself, where it is the
single crumb. The navigation answers *what else is there*; the trail answers
*where am I and how do I get back*.

* On a drill-down, the section's own tab is a link too — still bold because
  you are inside that section, and underlined so it cannot be read as
  unclickable.
* **The last crumb is never a link**: it is the page being drawn.
* A long last crumb is cut to 44 characters with the whole of it in the
  tooltip, because a `did:jwk` is hundreds of characters with nowhere to break.
* The trail has no crumb for a section, because a section has no page of its
  own and a crumb that could not be a link would be a dead one.
* **On a tabbed page the trail ends at the open tab and sub-tab** —
  *Admin console › XACML › Remote PEPs › the PEP › Listener › Create a new
  listener*. The page's own crumb then links to the page (its first tab),
  each tab crumb to that tab, and the trail follows every tab you press. With
  no tab chosen in the address it names the first tab.

**The trail goes back to the list *as you left it*.** A drill-down link is
built with the filter and page you were looking at —
`?q=client&per=25&page=3&application=beta` — and the trail's section crumb
spends exactly that, so *back* lands on page 3 of that filter.

* Which parameters belong to a list is a **whitelist per section**, because
  what comes out of it goes into a URL this service hands to a browser.
* Every control on a drill-down carries the whole current query, so paging the
  tables on a user's page keeps it.
* The *rows per table* form carries the filter as hidden inputs, but **not**
  the list's page, since changing `per` changes what page 4 means.
* Every form on the application and authorization-server drill-downs carries
  the list as one opaque `back` field, which the handler **rebuilds** through
  the same whitelist rather than echoing. A redirect target taken from a
  request body would be an open redirect, and one carrying a newline a header
  injection; the worst a hand-written `back` can reach is another page of the
  same list.
* Four views take a trail leaf — the four that drill in: `?user=`, `?group=`,
  `?application=` and `?profile=`. A parameter that only *filters* a list does
  not; the filter has its own **clear** link.
* The page's operation ignores all of it: a caller has the URL it asked for.

### Paging

Lists are **filtered and then paged**, with `?page=` and `?per=` — in that
order, because paging and then filtering gives a page 2 whose length depends on
page 1. `?per=` is capped, so a typed `?per=5000` cannot draw the page the cap
exists to prevent.

* **An out-of-range page is clamped to the last one** rather than answered with
  an empty table — a revocation can shorten the list between two clicks, and an
  empty table would read as "nothing matched".
* **A filter form carries no page number**, so changing a filter or the page
  size returns to page 1.
* **Every button acts on an identifier, never a row number**, so a row issued
  or revoked between the render and the click cannot make the wrong one the
  target.
* The page's operation answers `page`, `pages` and `matched`, so a test can
  walk the whole list.

**A drill-down with several lists pages each separately.** `?user=` answers
with five lists and `?group=` with two, so each list has a page parameter
**named after the array it moves** — `sessionsPage`,
`tokensOnEndedSessionsPage`, `tokensWithNoSessionPage`, `artifactsPage`,
`membersPage`, `claimedPage` — while `?per=` stays shared, because *rows per
table* is one choice for a page. Moving one list leaves the others where they
were. A session's own token table is moved by `session-<session id>Page`,
named after the session rather than numbered, so the link still moves the same
session after the list around it has changed. Session blocks start at five per
page, because each is itself a table.

Three lists on those pages are deliberately **not** paged: the spellings an
identity has been seen under, the protocols it authenticated through, and its
authentication events. The first two are bounded by how many exist, the third
is capped at fifty, and all three are on the `user` object that goes out whole
in the JSON reply.

**The management API pages the same way.** `GET /admin-api/users` and
`GET /admin-api/groups` take the same parameters and reply with a
`<name>Paging` object beside each array — `sessionsPaging`, `membersPaging`, and
so on — carrying `page`, `pages`, `perPage`, `firstRow`, `lastRow` and `total`,
with `param` (the query parameter that moves that list) and `noun` (what its
rows are counted in).
Each session carries its own `tokensPaging`. The counts around them stay counts
of the whole list: a group's `memberCount`, `presentCount` and `danglingCount`.
The `session-<id>Page` parameter is described in the operation's prose rather
than listed, because OpenAPI has no way to spell a query parameter whose name
is built at runtime.

**The console needs JavaScript**: it is one page whose script
(`/admin/console.js`, admitted by its hash and the response's nonce, never by
`'self'`) draws every page from `/admin-api`. Paging is still links and query
parameters, and the console's script lays the diagrams out in the browser.
The [API explorer](management-api.md#the-explorer) loads a script of its own
as well.

## Directory

### Users — `/admin/users`

**`/admin/users` answers *who has this service seen, and what do they hold
right now?*** It lists every userid presented in an interaction that
**succeeded**:

* the name typed at the sign-in screen, or on a password grant;
* the subject of a WS-Security `UsernameToken` or a WS-Trust `OnBehalfOf`;
* the client principal in a Kerberos AS-REQ, or in an AP-REQ this service
  accepted (over a raw socket or through SPNEGO);
* the subject of an exchanged token.

A request that was *refused* records nothing, so this is a list of identities
that got somewhere, not of names that were tried. Applications are never listed
here — they are on [Applications](applications.md).

**The page is drawn as tabs.** **Metadata** holds the tiles and the notes
about them, **Users** the list and the Create a user box, and **Settings**
holds the [Profile photos](configuration.md#profile-photos)
settings: whether a person may set their own photo on the portal, whether a
federation partner's photo is copied, and the size and pixel limits. They are
answered as `settings` on `GET /admin-api/users` and saved through
`POST /admin-api/config/set-many`.

**The tiles count the realm's whole directory; the list is capped.** The
list reads at most the first 5,000 directory people (`credentials.factorScanLimit`)
and adds everybody this service has seen, so the footer's *known in total* is
the list's length. The footer says when the list is capped and shows the
directory's own count beside it, which is `directoryPeople` on
`GET /admin-api/users`. Compare that figure, not `known`, with `totalResults`
from `GET /scim/v2/Users`. With a database, the directory may keep its counts
for up to ten seconds against changes another process committed. A note under
the tiles shows when they were counted and how old they are, and the API
carries the same as `directoryCountedAt` and `directoryCountsKeptFor`.

`?user=<name>` drills into one person's page, **drawn as tabs**:

| Tab | What it holds |
|---|---|
| **Overview** | the tiles, the names they were seen under, and every authentication with the method that performed it, most recent first and ten a page |
| **Authentication attempts** | every attempt by this person in the audit log, across every application and protocol: credentials accepted and refused — at the sign-in screen, the token endpoint (password grant, RFC 7523, RFC 7522), WS-Trust, Kerberos, LDAP, a TLS client certificate and SPNEGO — sessions refused, and an existing session presented to an application for single sign-on (method *existing session*), ten a page by default |
| **Sessions & tokens** | each sign-on session with the tokens issued on it, the tokens on no session, and the assertions, tickets and credentials; and a line counting the authentications that started no session and issued nothing (a TLS client certificate on a request, an LDAP bind, a SCIM or SPIFFE caller's credential), each of which is on Authentication attempts. Each table shows ten rows a page and the session blocks five, with the usual pager; the rows-per-page box changes both |
| **Attributes** | their attributes as typed fields, one sub-tab per group — Name, Contact, Organization, Address, Identity, Policies, Custom, Other — each with its own **Save**, and the address on Contact |
| **Credentials** | sub-tabs for second factors, the password controls, signing key pairs and Kerberos, then one per token and key kind: Hardware tokens, OATH tokens, YubiKey OTP, PIV, Certificate sign-in (the person's `stsCertificateBinding` values, derived from their certificate), SSH user certificates, and OpenPGP and S/MIME |
| **Federation links** | the partners' subjects that sign them in |
| **Directory entry** | the LDAP object, every attribute, and *Change one attribute by name* |
| **Sign out** | sign them out of everything, or revoke their tokens and nothing else |

A control's answer comes back to the tab it was pressed on.

The drill-down holds the names they were seen under, every
authentication with the method that performed it, each sign-on session they
hold **with the tokens issued on that session underneath it**, the tokens that
belong to no session, and the assertions, tickets and credentials issued to
them. A **revoke-user** button invalidates everything revocable for that
identity under any of its spellings. The list has *Valid*, *Expired* and
*Revoked* columns, and the drill-down a matching tile, because "12 issued, 1
valid" does not say what the other eleven are.

**What one row is.** One person reaches this service as `alice` at the
sign-in screen, `urn:uuid:<entryUUID>` in every token, `alice` as a SAML
`NameID` and `alice@EXAMPLE.COM` as a Kerberos principal. The row is keyed on
the person's **whole name**: a `urn:uuid:` subject is resolved through the
directory to the entry's current name (so a rename does not split one person
into two rows), the older `urn:sts:user:` prefix is still read and stripped, and
a principal of this realm's own Kerberos realm is its person, with the realm in
the Realms column. Any other name with an `@`, such as `alice@two.example` or a
principal of another Kerberos realm, is a person of its own and a row of its
own. Case is never collapsed. A live sign-in name reaches
that same row. [People](people.md#sign-in-names).

**The list is built from three sources**: the authentications recorded, every
token's `sub`/`username`, and every artifact's subject. An identity can be
issued something without ever authenticating here — a token exchange presents
somebody else's token, a WS-Trust `OnBehalfOf` names a delegated subject, an
anonymous RST issues an assertion for `anonymous`, and a Kerberos S4U2Self ticket
is for a user who was never near this KDC. Such a row is listed and **marked
as never authenticated**. The methods column is honest in the same way: in
development "sign-in screen (password)" checked nothing, while "AS-REQ with
PA-ENC-TIMESTAMP" did, and an S4U row says the user was not there and names the
service that asked in their stead.

**Putting a token under a session uses nothing on the wire.** No token carries
a session identifier for the console's sake. The session is carried where it
genuinely exists: on the authorization code, through the token endpoint, and
through a **refresh**, which is looked up by the refresh token's own `jti` so
that later generations stay under their session. A grant that never had a
session — `password`, `client_credentials`, the pre-authorized code and token
exchange — is shown as issued with no browser session at all. Tokens naming a
session that has since ended get their own heading: the session expired and the
tokens it produced outlived it, which is the ordinary end state.

#### The person's directory entry

A person's page also shows their **LDAP object**. Every person who authenticates
anywhere here has an entry at `uid=<name>,ou=users,<base>` ([LDAP](ldap.md)),
and the two are the same authentication seen from two sides. What is shown is
the entry itself: its DN, where it came from (`seed` or `authentication`), its
two generalized-time stamps in the directory's own format, and **every
attribute with every value, the operational ones included**. `GET
/admin-api/users?user=` carries the same object under `ldap`, a credential's
value masked as no GET carries one.

Where there is no entry, the section says **which** of five reasons it is:
auto-creation is switched off; the identity is a *client*, not a person; it has
never authenticated here (it is only the subject of something issued);
everything it has done here is an *LDAP bind*, which presents a DN rather than a
user name; or the entry was deleted or renamed through the protocol. It also
lists any **other** entry outside `ou=users` whose `uid` names the same person,
and says so loudly when the directory's listener is down — the entry can be in
this process's store while no client can connect to read it. A build without
the directory says "no directory is loaded", which is a different answer from an
entry that is not there.

#### Changing a person's attributes

The **Attributes** tab draws every attribute that may be changed as a typed
field, the way an [application's](applications.md) configuration is drawn:
one sub-tab per group, each a form with its own **Save**. **Policies** is
where this person names a policy of a kind a person can name: the attribute
policy (`stsAttributePolicy`) and, for a service account, the
service-account policy (`stsServiceAccountPolicy`). See
[Policies](policies.md#who-names-which-kind). **Custom** is the realm's own
attributes, defined on Directory → Policies → Attribute policy. A single-valued
attribute is a text box (empty clears it); a multi-valued one is one box per
value, with **+** to add a box and the bin to delete one. Every box shows an
example of a valid value, and every field's name carries a tooltip saying
what it is and what it takes. **Save** writes what changed on that tab and
nothing else, all or nothing: when one attribute is refused, what the save had
already changed is put back, and the refusal says so (or names any value that
could not be put back). A refused save comes back with every box as you left
it. It needs **Admin Write**.
`POST /admin-api/users/update-fields` is the same save, with `fields` naming
each attribute and its value or values.

The address is set by its own form on the **Contact** sub-tab, because an
address an administrator sets is marked verified and the former address is
told.

On the **Directory entry** tab, **Change one attribute by name** keeps the
three single-attribute controls: **Set** replaces every value of an
attribute with one (an empty value removes it), **Add to** appends a value to
an attribute that holds several, and **Remove from** takes one value off.
`POST /admin-api/users/set-attribute`, `/add-attribute` and
`/remove-attribute` are the same three, and
`GET /admin-api/users?user=<name>` publishes the list under
`attributeEditor`, with what each attribute holds, its group and an example.

**Creating a person** (`/admin/users/new`) draws the same fields under the
same group headings, in a simplified view (names and contact details) and an
advanced view (every field). A value a create writes is held
to the same rules as an edit.

**What may be changed** is the person schema — `person`,
`organizationalPerson`, `inetOrgPerson` and the Identity Assurance claims —
and the credential catalogue, less what has a door of its own or is not text:

| Not offered | Use instead |
|---|---|
| `userPassword` | the password controls on the same page, or `POST /admin-api/users/set-password`, which hashes it |
| `mail` | **Set the address**, in the same section (`POST /admin-api/users/set-mail`), which marks the address verified and tells the former one |
| `uid`, and the attribute the entry's DN is named by | nothing: a rename is not an attribute edit |
| `userCertificate` | **Stored certificates** on the Credentials tab (Key pairs) |
| the other certificates, photographs, `audio`, `userPKCS12` | an LDAP client: their values are binary |
| group memberships, credentials, what sign-ins record | Groups, the credential controls |
| `stsHardwareToken`, `stsOathToken`, `stsYubiOtpToken`, `stsSshUserCertificate` | the token and key sub-tabs of Credentials (below). An edit by LDAP or SCIM that removes one gives the token up or revokes the certificate; one that adds or changes one is refused ([Hardware tokens](hardware-tokens.md#where-each-kind-lives)) |

**What a value must look like.** `cn` and `sn` can never be emptied (RFC 4519
requires them of every person). An attribute its schema declares single-valued
— `displayName`, `employeeNumber`, `preferredLanguage`, `c`,
`schacDateOfBirth`, and this service's own employee status and place of birth
— is set, never added to. A country is an ISO 3166-1 alpha-2 code (stored
upper-case), a date of birth a real date (`YYYY-MM-DD` is accepted and stored
as `YYYYMMDD`), `preferredLanguage` a language range, `labeledURI` an http or
https URL with an optional label, and `manager`, `secretary` and `seeAlso` a
DN — checked for its shape only: unlike a group's members, these are not
looked up in the directory. No value may hold a line break or exceed 1024 characters.

A change is reported to [Shared Signals](shared-signals.md) as a SCIM or LDAP
write of the same attribute is. An identity verification covers a value only
while the entry still holds it, so changing a verified value lets that
verification lapse for it.

#### Exporting and importing a person as LDIF

A person's page has an **Import / export** tab (Admin Write), the same
tab an [application's page](applications.md#exporting-and-importing-an-application-as-ldif)
has. It moves one person between realms, or between two deployments of
this service, as an [RFC 2849](https://www.rfc-editor.org/rfc/rfc2849)
LDIF file of one record: the entry's DN (`uid=<name>,ou=users,…`), its
object classes and its attributes.

**Export** writes the attributes a create takes: the person schema, the
credential catalogue's attributes and the realm's custom attributes, the
same fields as the Attributes tab and `/admin/users/new`. It does not
write what this service *recorded* about the person, such as sign-in
methods, federation sightings, consents, the account's flags and pending
links. It also writes no group memberships, because a membership is on
the group's entry and a group in another realm is a different group, and
no `entryUUID`.

* **By default no credential material is exported.** The comments at the
  top of the file name what was left out.
* **Include credential material** writes them **unencrypted**: the
  password as its stored hash, the authenticator app's secret (opened
  where it is sealed at rest), passkeys and their user handles, recovery
  codes, app passwords, stored client certificates, HOBA keys and the
  CIBA user code's hash. Treat the file as you would those secrets.
* **Some credentials are never exported**: Kerberos keys, signing key
  pairs and enrolled certificates (each certified under this realm's
  authority), ACME and SCEP enrolment secrets, published DIDs and
  self-issued subjects. Make them again where the person is imported.

**Import** takes a file (or pasted LDIF) of exactly one person's entry and
creates that person **in the realm the console is in**, through the same
create as `/admin/users/new`, so the realm's
[attribute policy](policies.md) applies.

* **An existing username is refused** (`STS-LDAP-0218`). An import never
  overwrites, so it cannot change the person whose page it was started
  from.
* **A new subject is minted.** A file carrying `entryUUID` is refused, and
  so is one carrying anything an export does not write (`STS-LDAP-0219`).
* **A password is taken only as the hash this service stores.** A hash
  cannot be checked against the password policy, so a clear password in
  the file is refused (`STS-LDAP-0220`); set one with `set-password`
  after the import. A passkey user handle or a certificate that somebody
  in the realm already holds is refused the same way. Nothing is created
  when a file is refused.
* **No Kerberos key is derived from a hash.** The imported person has
  none until their password is set again.
* A CAEP credential-change is sent for each kind of credential that came
  in. Both acts are audited (`user.export`, `user.import`) with attribute
  names, never a value. Both need a recent sign-in.

The API is `POST /admin-api/users/export-ldif`
(`{"user": "…", "credentials": true}`, answering the LDIF as `ldif` and as
a file) and `POST /admin-api/users/import-ldif` (`{"ldif": "…"}`).

#### Deleting a person

A person's page has a **Delete** tab (Admin Write), last, as an
[application's page](applications.md) has its **Remove** tab. **A delete
cannot be undone.** The button stays disabled until you tick the box
saying so.

The console, `POST /admin-api/users/delete` (`{"user": "…"}`), SCIM's
`DELETE /scim/v2/Users/{id}` and an LDAP delete are one act:

* The entry goes, with everything stored on it: credentials, passkeys,
  certificates and the profile photo.
* Every group and role that named the person lets them go, and so does
  every owner list. A service account whose last owner this was is owned by
  the realm's Admin Write group (see [Service accounts](service-accounts.md)).
* RISC receivers are sent `account-purged`.
* Everything the person held is ended, as a disable ends it: sign-on
  sessions (with CAEP `session-revoked` and back-channel Logout Tokens),
  tokens, codes and connections.
* The person's devices are removed and their certificates revoked.
* What was kept under the person's name goes too: post-login progress,
  declined mail categories, federation blocks, GNAP approvals, the row on
  the Users list, pending enrolments and allowed authorization details.
* Somebody made again under the same name starts with nothing: a new
  subject, no groups, no roles, and a fresh RISC register row (the deleted
  account's is kept under its old subject).

It is refused for:

| Refusal | Code |
|---|---|
| Nobody of that name in this realm | `STS-LDAP-0013` |
| The realm's bootstrap administrator | `STS-LDAP-0077` |
| An entry with entries beneath it | `STS-LDAP-0014` |
| Your own entry | `STS-ADMIN-0943` |
| The last person the realm's roster lists for Admin Write or the Security Administrator | `STS-ADMIN-0944` |

The last two are the console's and the API's only: SCIM and LDAP have no
administrator to protect. Deleting a person who holds the Security
Administrator's role takes that role
([Security administrator](security-administrator.md)). The delete needs a
recent sign-in, and its audit row is `user.delete`.

#### Creating a person — `/admin/users/new`

The list page has one control: a name, and a button to **`/admin/users/new`**,
where the person is described. It is a box for every attribute a person here
can carry — the same catalogue *Credential claims* chooses from, so a value typed
here is the value an issued credential asserts. **An empty box records no
value.**

**The username, at the top of the form, is the entry's `uid`** and is always
required; it is the only place a `uid` is typed. **Every field in the grid
that the realm's attribute policy (*Directory → Policies → Attribute policy*,
below) requires is outlined in red and marked *required*:** `cn` and `sn`
always, and whatever the realm adds. Those fields are drawn in the simplified
view as well. The *required* tile counts them, with the username. In product
mode a create without one is refused; in development mode the policy is shown
and not enforced. A `cn` left empty is made from the
given name and surname. **A refused create keeps every box as you typed it**.
**On every Directory → Users page and tab, a refusal floats in the banner at
the top of the window**, as on the application pages. That covers a create, a
Fill, a person's attributes, the Service account owners and destination, and
*Closed to its owners*. So the reason stays in view however far down the form
you were.

**Fill with example data** writes what this service would invent into the
boxes you left empty, touching nothing you filled in and creating nobody. It is
development-mode only, and computed on the server. Leaving a field empty is not
a promise it stays empty: **Populate** on *Credential claims* fills every
missing selected attribute on every person.

**It is also where somebody is given a way in.** Four choices:

* **a password generated and shown once** — the default, here and on
  `POST /admin-api/users/create` when `credential` is not sent, drawn from the
  system's cryptographic random generator until it satisfies this realm's
  password policy;
* a password you type, held to that policy in product mode;
* no credential at all (enough in development mode, and what
  `credential: none` asks for);
* **no credential and a single-use, time-limited activation link, shown once**,
  at which the person chooses a password, a security key or both at
  `/portal/activate`.

A generated password or link is shown in the body of the page that comes back,
never in a redirect, because a secret in a URL is a secret in the browser's
history and every proxy log. It has a **Copy** button under it. That page's
breadcrumb trail reads *Admin console › Users › (the new username) › User
created*, so the users list and the new person's page are each one click away. Issuing another activation link invalidates the
first, which is also how a lost one is replaced.

**The form is more than the claim catalogue.** *Credential claims* chooses
from forty claim-bearing attributes; the create also takes every attribute
the person's **Attributes** tab edits, held to the same rules, so `roomNumber`,
`manager`, `carLicense` and the rest of `inetOrgPerson` can be set here as
well as over **SCIM** or **LDAP**. All of them are drawn on the person's own
`/portal` Overview, with the LDAP name and RFC under each.

**A username that is already there is refused**, naming the entry that holds
it — the same refusal an `ldapadd` gets (`LDAP_ENTRY_ALREADY_EXISTS`, 68),
because both call one function. `POST /admin-api/users/create` takes the same
attributes, and `GET /admin-api/users/new` publishes the catalogue it validates
them against. **The new person does not appear in the users list** until they
authenticate somewhere: that list is who this service has *seen*, and the entry
is what the directory *holds*.

#### Password and second factors

A person's page has a *Password and second factors* section, drawn for a holder
of Admin Write. Each control is an action on `POST /admin/users` and on
`POST /admin-api/users/{action}`:

* **Disable the account** / **Enable the account** writes the password-policy
  lock `pwdAccountLockedTime` on the entry, reported as *Account: DISABLED*.
  While it is set **every door refuses that person**: a password anywhere (the
  sign-in screen, an LDAP bind, the OAuth password grant, a WS-Trust
  UsernameToken, SCIM and SSF Basic, EST), a session from any sign-in (a
  security key, federation, SPNEGO, a client certificate, a wallet), a Kerberos
  AS-REQ (`KDC_ERR_CLIENT_REVOKED`), every token grant made on their behalf
  including a refresh, every assertion, and the management API. Disabling also
  **ends everything they hold**, as a global logout does: their sessions (with
  back-channel Logout Tokens to their relying parties and CAEP
  `session-revoked`), tokens, outstanding codes, directory connections and
  Kerberos tickets; RISC receivers are told `account-disabled`. **SCIM's
  `active: false` is the same act**, and `active: true` the enable.
* **Reset password** generates a password this realm's policy accepts, stores
  it, marks it for change at the next sign-in (`pwdReset`), withdraws any reset
  link, signs the person out everywhere, and shows the password **once**.
* **Send a reset link** removes the current password (into the history, so it
  cannot be set again), signs the person out everywhere, and shows a single-use
  link to `/portal/reset-password` once. It lasts
  `security.passwordResetTtlMinutes`; issuing another replaces it. With **mail
  the link** ticked (`deliver: "mail"` on the API) it is mailed to the address
  on the person's entry and not shown to the administrator at all. A person may
  also ask for one at `/portal/forgot-password` ([Mail](mail.md)).
* **Remove every passkey** (until
  [#1135](https://github.com/rcbj/iya-sts/issues/1135) "disable passwordless
  sign-in", which removed only the keys enrolled to sign in on their own; a
  passkey has no role now) removes every passkey the person holds, leaving
  their password, authenticator app and recovery codes, and ends the sessions
  each removed passkey signed in. Every other session stays.
* **Disable all MFA** removes the authenticator app, every passkey and the
  recovery codes, and ends the sessions each of those signed in. A session a
  password alone signed in stays.
* Both are withheld from the page where the person has no password and
  passkeys may be a first factor in the realm, and `/admin-api` refuses them
  there (`STS-AUTHN-0161`), so neither can lock anybody out.
* **Require MFA** / **Stop requiring MFA** marks the person (`stsMfaRequired`),
  so the sign-in screen makes them enrol an authenticator app or a security key
  at `/authn/mfa-setup` before it starts a session. The authentication policy's
  `requireSecondFactor: always` does the same for everybody in the realm. In
  product mode either one also refuses the person's own password at the five
  password-only doors (LDAP bind, WS-Trust, SCIM, SSF and EST Basic), where an
  app password is used instead.
* **App passwords** lists the person's app passwords — name, id, the doors each
  is scoped to, when made and last used, never the password — with **Revoke**
  per row, and **Make an app password** generates one scoped to the doors
  ticked and shows it once. `POST /admin-api/users/create-app-password` and
  `revoke-app-password`, and `GET /admin-api/users/app-passwords` (paged), are
  the same acts. See [Authentication](authentication.md#the-password-only-doors-and-app-passwords).
* **Stored certificates** lists the certificates stored in the person's
  `userCertificate` — subject, issuer, validity and SHA-256 — with
  **Remove** per row, and a box to paste one more (PEM) and **Store** it. A
  certificate from an outside certificate authority in the client
  truststore signs its holder in only while it is stored on their entry and
  no other ([TLS](tls.md#a-certificate-from-an-outside-certificate-authority)).
  A certificate already stored on another entry is refused
  (`STS-ADMIN-0899`), as is anything that is not one X.509 certificate
  (`STS-ADMIN-0897`). `POST /admin-api/users/add-certificate` and
  `remove-certificate`, and `GET /admin-api/users/certificates`, are the same
  acts; each sends a CAEP `credential-change` of type `x509`. An
  application's are the **Stored certificates** block of the **Credentials**
  section of its page, through `/admin-api/applications/add-certificate` and
  `remove-certificate` ([Applications](applications.md#the-console-page-and-the-api)).
* **Message-signing certificates** lists the certificates the realm's
  Message Signing Issuing CA issued the person — what they sign a WS-Trust
  request with — with **Revoke** per valid row, and a form (a label, the key
  algorithm, a file password twice) that issues one and answers with its
  `.p12`, key and chain as downloads, once. Only an administrator issues one;
  the person has no door to it on the portal (#521). `POST
  /admin-api/users/issue-signing-certificate` and
  `revoke-signing-certificate` are the same acts, and `mfa.signing` of the
  person's `GET /admin-api/users` answer is the list. An application's are on
  the **Credentials** section of its page, through
  `/admin-api/applications/issue-signing-certificate` and
  `revoke-signing-certificate`. See
  [PKI](pki.md#a-message-signing-certificate-for-a-ws-trust-requester).
* **TLS client certificates** lists the certificates the realm's TLS Client
  Issuing CA issued the person, with **Revoke** per valid row, and a form (a
  label, the key algorithm, a file password twice) that issues one. The
  subject is the person's directory name, and the subjectAltName is
  `urn:sts:person:<username>` (`urn:sts:sa:<username>` for a service
  account), which is what admits a remote PEP that
  presents the certificate. The leaf is not stored in `userCertificate`.
  The answer is the `.p12`, the key and the chain, once.
  `POST /admin-api/users/issue-tls-client-certificate` and
  `revoke-tls-client-certificate` are the same acts, and `mfa.tls` of the
  person's `GET /admin-api/users` answer is the list. An application's TLS
  client certificate stays on its own page.

Stored certificates, message-signing certificates and TLS client certificates
are the Key pairs sub-tab, with the person's S/MIME and SSH user certificates
listed read-only beside them. Self-issued IDs, with the published DIDs, are the
sub-tab after it.

The token and key sub-tabs (#2052) are the central Directory pages with the
person fixed, drawn by the same code and posting to the same `/admin-api`
operations, and an answer comes back to the sub-tab:

| Sub-tab | What it holds | The central page |
|---|---|---|
| **Hardware tokens** | the person's tokens, each with **Report lost** | Directory → Hardware tokens, Tokens tab |
| **OATH tokens** | the OATH tokens assigned to them, **Assign** by token key, and their one-time code token with **Clear** | the OATH tab |
| **YubiKey OTP** | their YubiKey OTP with **Clear**, and **Assign** an imported YubiKey by serial | `POST /admin-api/hardware-tokens/assign-yubiotp` |
| **PIV** | the enrolment form for them, and their escrowed keys with **Recover key** | the Enrol PIV and Escrowed keys tabs |
| **SSH user certificates** | their certificates, each with **Revoke** | the SSH tab |
| **OpenPGP and S/MIME** | their key, its Web Key Directory publication, their mail encryption and S/MIME certificate, and registering a key | Directory → OpenPGP keys |

The one-time code token and the YubiKey OTP moved there from **Second
factors**. The central pages stay as they were.

Every one of them sends Shared Signals to the streams that asked: a CAEP
`credential-change` for each credential created, updated or removed, a RISC
`account-credential-change-required` for a reset and a reset link, RISC
`recovery-activated` for a reset link, RISC `credential-compromise` when the
reset is marked as caused by one, and RISC `recovery-information-changed` when
recovery codes go. The per-item **Clear** buttons and **Set password** send them
too, and so does completing a reset link. `caep.autoEmitTypes` and
`risc.autoEmitTypes` name these types by default. See
[CAEP events](caep-events.md).

### Policies — `/admin/policies`

**Directory → Policies** holds every kind of policy a realm has.
[Policies](policies.md) is the account of the seven kinds and of how a named
policy is chosen: the holder names it, and the lowest precedence applies.
`GET /admin-api/policies` answers each kind as a member, and
`POST /admin-api/policies/save-<kind>-policy` and `reset-<kind>-policy`
write them, where the kind is `password`, `authn`, `serviceAccount`,
`passkey`, `locale`, `attributes` or `postLogin`. The page is one tab per
kind, and each of those tabs has the sub-tabs **Default**, **Named
policies** and **New policy**. A last tab, **All profiles**, lists every
profile of every kind. The authentication policy's named profiles use
`save-named-authn-policy` and `delete-named-authn-policy`.

**A list with a fixed set of values is chosen, not typed.** The passkey
policy's registration and attestation algorithms, its hints and the
post-login policy's PIV slots are each drawn as a table: tick what is used
and number it, 1 first. Ticking nothing means `none`, or for the
registration algorithms the realm's own list. The API still takes the one
comma-separated value, in order. The settings pages draw every list of
algorithms the same way, `keys.signingAlgorithms` (the realm's token
signing algorithms) and `tls.signatureAlgorithms` among them; a list
ticked empty there is put back with **Reset**. So are the lists of
encryption algorithms: the Kerberos encryption types (`krb5.enctypes`, each
number drawn with its name), the OpenID4VCI content encryption lists
(`oid4vci.requestEncryptionEncValues` and
`oid4vci.responseEncryptionEncValues`), the decryption keys a realm holds
(`keys.encryptionKemAlgs`) and the OpenID4VP response encryption keys.
So are the TLS 1.2 cipher suites (`tls.ciphers`) and the key-exchange
groups (`tls.groups`), and each listener's copy of them, with a note on
each value saying what BCP 195 and FAPI 2.0 make of a suite, or whether a
group is post-quantum. Both are restart-only, so the page shows them and
does not change them; set them in the environment or the appconfig file
as before. Both still take any OpenSSL string. Where a value holds
something the boxes cannot show, the page shows the value as it is set
under the boxes. That covers a cipher keyword or exclusion (`HIGH`,
`!aNULL`), a group the list does not offer, or the `/` between group
tuples, which the default `tls.groups` uses.

#### Creating a named policy — `/admin/policies/new`

A kind's **New policy** sub-tab takes you to `/admin/policies/new?kind=<kind>`,
the kind's create form. **The name is always required**: the form is
refused without one ("A name is required."), and so is a save through the
management API that sends an empty or null `profile`. A management API save
that leaves `profile` out edits the *default* policy, as it always has. A
named authentication policy is never called `default`. It is
outlined in red and marked *required*, as on `/admin/users/new`, and so is
each of the kind's fields that the save refuses without; the note above the
form names them. A field whose
value is kept when it is left out (a password policy's hash costs, some of the
passkey policy's) is optional, and so are the precedence (100 when empty) and
the description. A yes or no is two choices, and No is checked when the
answer is no, so it is not marked required. A refused save keeps every box
as you typed it; a save lands you on the kind's *Named
policies*. `GET /admin-api/policies/new?kind=<kind>` answers the same fields,
each with `required`.

**The password policy** is a minimum length (12) and how many previous
passwords may not be reused (5). Its composition rules (a minimum number of
symbols, an uppercase letter, a number) are always 0 and off: a policy that
asks for any of them is refused, because a password of any composition is
accepted (ASVS 5.0.0 6.2.5). It is the **default profile**,
stored as `cn=default,ou=passwordPolicies` in the realm's directory in the shape
of draft-behera-ldap-password-policy (`pwdMinLength`, `pwdInHistory`, with
`pwdHistory` and `pwdChangedTime` kept on each person), with the composition
rules as this service's own `stsPwd*` attributes. It also chooses how a new
password is hashed: scrypt at N=2^15, r=8, p=3 by default, or argon2id, with
each algorithm's parameters. A stored hash in another algorithm, or in the
same algorithm at a strictly lower cost, is hashed again at the person's next
verified sign-in. A same-algorithm hash already at least that cost is left.
Until it is saved the built-in
defaults are in force. **It is enforced in product mode only**, at every door
that sets a password: the console, `/admin-api`, `/portal/password`,
`/portal/activate` and an LDAP add or modify of `userPassword`, which is hashed
on the way in. Development mode applies no rule and records the history anyway.
[LDAP](ldap.md#the-password-policy-is-a-directory-entry) has more. The tab is
three sub-tabs, **Default**, **Named policies** and **New policy**: a named
password policy has every rule and a precedence, and applies to the members
of a group naming it (`stsPasswordPolicy`) and to a password chosen while
signing in to an application naming it (`appPasswordPolicy`) — see
[Authentication](authentication.md#different-password-rules-for-different-applications-or-groups).

**The authentication policy** (#64) is a separate policy on the same page:

* which mechanisms the realm accepts as a **first** factor — a password, a
  passkey, a TLS client certificate, a Kerberos ticket, a wallet, a federation
  partner, an emailed code, an emailed sign-in link;
* which it accepts as a **second** — a password after another factor, a
  security key, an authenticator app, a recovery code, a wallet, an emailed
  code or link;
* whether a second factor is required of everybody
  (`requireSecondFactor: always`) or of those who hold one (`if-held`);
* what an administrator (Admin Read, Admin Write or Security Administrator)
  who holds none meets at
  sign-in (`requireSecondFactorForAdministrators`): an offer they can
  **Ignore** (`offer`, the default for now), a requirement (`always`, which
  the built-in administrator is only ever offered), or nothing more than
  anybody else (`if-held`). See
  [Authentication](authentication.md#a-second-factor-for-administrators).

It is `cn=default,ou=authnPolicies`. **A realm with none of its own follows the
default realm's**, and the built-in defaults apply where neither exists.

**The emailed code and the emailed sign-in link are off by default**, because
NIST SP 800-63B-4 section 3.1.3.1 says email SHALL NOT be used for out-of-band
authentication; the page says so beside them. Turned on, they are offered only
where the realm can send mail, and only to a person whose address is
**verified**. As a second factor a person opts in on `/portal/mfa`; as a first
factor the sign-in screen offers "Email me a sign-in code" and "Email me a
sign-in link" beside the password, and answers an unknown account with the same
page as a real one. A code is six digits, and a link is a single-use URL that
works only in the browser that asked for it; each is kept as a scrypt hash,
valid for at most ten minutes and spent once, and a person's emailed factor is
turned off after `emailFailureLimit` consecutive failures. An emailed factor is
`amr ["otp"]` and never satisfies a risk step-up.

**Which addresses are verified.** An address an administrator sets (the
console, `/admin-api/users/create` or `set-mail`), SCIM provisions, an
administrator writes over LDAP, or a federation partner sends (unless it says
`email_verified: false`) is verified as written. An address a *person*
provides is verified by following a link: on `/portal/email` the new address
stays pending until they do, and the old one is told when it changes. See
[Authentication](authentication.md) and [Mail](mail.md).

**The attribute policy** (#396) says what every person in the realm must
hold. `uid`, `cn` and `sn` are always required; by default `givenName` and
`mail` are too, and the tab lists every attribute a person may be given with a
**Required** box, so a realm can require more (an employee number, a custom
attribute) or less (no address). It is `cn=default,ou=attributePolicies`, and a
realm with none of its own follows the default realm's. **It is enforced in
product mode only**: a person created without a required attribute is refused
at every door — this console, `POST /admin-api/users/create`, SCIM, an LDAP add,
the bulk import — and a federated newcomer whose partner did not send one is
not created; an edit may not take a required value away. A `cn` left empty is
made from the given name and surname. A person created before an attribute was
required is not refused anything for it; `GET /admin-api/policies?missing=count`
counts them, and the tab gives the LDAP filter that finds them. A service
account and the bootstrap administrator are exempt.

**Named attribute policies** (#1241) let one realm require different things
of different people. The tab has four sub-tabs: **Default**, **Named
policies**, **New policy** and **Custom attributes**. A named policy is a
required list and a precedence from 1 to 1000. It belongs to the realm and is
never inherited. Two kinds of entry name one through `stsAttributePolicy`:

* **a person**, on the **Policies** tab of their page, or at a create (the
  console, `POST /admin-api/users/create` with `attributes`);
* **a group**, on the group's page or with
  `POST /admin-api/groups/set-policy`.

When the person and their groups name several policies, the one with the
lowest precedence applies, with ties broken by name. When they name none,
`default` applies.

**When a person is created**, the policy is chosen from the reference the
create writes and any group that already lists the new DN. **When a person is
edited**, it is chosen from their reference as the edit leaves it and the
groups they are in.

A reference to a policy the realm does not hold selects nothing: the rest
decide, and the service logs it as STS-LDAP-0196. A named policy that a person
or group still names cannot be removed (STS-LDAP-0197). Its entry on **Named
policies** lists who names it. The count of people who lack a required
attribute holds each person to their own policy.

**Masked values.** A person's telephone numbers, home address, date and
place of birth, identity evidence and the custom attributes marked masked
are drawn as dots with a **Show** button on their page, on the Directory
entry tab and on the directory pages under Directory → LDAP. Show reveals
that one value and records `directory.value-revealed` in the audit log
(who, which entry, which attribute; never the value), except on your own
entry. Masking keeps the value off the screen; it does not keep it from the
browser, which already holds it, and the row records a Show pressed in the
console, not access to the data: the API, the exports and the reports carry
the whole value, so a missing row does not mean nobody saw it. A masked
field on the Attributes tab is behind Show too and is saved unchanged while
hidden. `security.maskSensitiveValues` turns it off for the realm. See
[Masked in the user interface](data-classification.md#masked-in-the-user-interface).

**Custom attributes** are defined on the same tab: a name, a label, a syntax
(`string`, `integer`, `boolean`, `date`, `email`, `uri` or `dn`) and whether it
holds one value or several. A custom attribute can then be set on a person's
page and at `/admin/users/new`, is checked against its syntax, and may be
required. They belong to the realm (`ou=attributeDefinitions`) and are not
inherited. `POST /admin-api/policies/define-person-attribute` and
`remove-person-attribute` do the same over the API; a custom attribute cannot be
removed while anybody holds a value of it or any of the realm's policies
requires it. The **User portal** column says whether the person sees the
attribute on the portal, and whether they may change it there; both are off
by default, and the define form has a box for each. **Masked** draws its
values masked with a Show button on the console and the portal (off by
default). **Change** on a row edits
the label, the description and those boxes
(`update-person-attribute`); letting the person change it also shows it. The
syntax and whether it holds several values are fixed once it is defined.
`/admin/users/new` and a person's Attributes tab outline every required field
in red and mark it *required*.

**The passkey policy** is described row by row under
[the passkey policy](authentication.md#the-passkey-policy) and, with recipes, in
[Passkeys](passkeys.md). One row changes what a person sees at sign-in while a
post-quantum passkey is required: **Passkeys a sign-in names where a
post-quantum one is required** (`postQuantumAllowCredentials`, #946) —
`realm` (follow `webauthn.postQuantumAllowCredentials` on Protocols →
WebAuthn), `narrow` or `list-and-refuse`
([Narrow, or list and refuse](passkeys.md#narrow-or-list-and-refuse)).

**The post-login activity policy** (#1096) asks the people it reaches to do
something after they sign in, before they are sent back to the application:
move their mail encryption to a post-quantum key, enrol new PIV slot
certificates, or register a post-quantum (ML-DSA) passkey. It is off by
default, has a
`default` profile and named profiles that groups and applications name,
ranked by precedence, and
says how long Skip puts it off, when it becomes required, what a person with
no passkey is asked, and how a classical passkey is moved (upgraded in place
or added alongside), with a block of fields per activity. See
[Post-login activities](post-login-activities.md) and the walk-through in
[Passkeys](passkeys.md#post-login-activities-moving-people-to-post-quantum-passkeys).

### Post-login activities — `/admin/post-login-activities`

[Start a post-login activity](post-login-activities.md#starting-an-activity)
for the realm or for groups, then pause, resume or end it. On the **Start an
activity** tab, search for groups (twenty results a page) and pick one or more
to build the list; the activity reaches the members of every group on it, each
person once, or everybody when the list is empty. A scheduler job mails each
person the activity is due for a reminder to sign in, every so many days up to
a maximum per person. The **Activities** tab lists each started activity with
its groups and its own counts; who was mailed and where each person stands is
the `postLoginProgress` report in [Reports](reporting.md#postloginprogress),
not a console page. `GET /admin-api/post-login-activities` and
`POST /admin-api/post-login-activities/{start,pause,resume,end}`.

### Groups — `/admin/groups`

`/admin/groups` reports the *directory* rather than what this service has
issued. It lists every group with what it is made of, and `?group=<dn>` drills
into one: every attribute the entry holds, operational ones included, and every
member resolved to the entry it names.

**Three controls.** **New group**, on the list's *Create a group* tab, takes
you to `/admin/groups/new` (below). **Add a member** and **Email address** are
on the drill-down. `POST /admin-api/groups/create`,
`POST /admin-api/groups/add-member` and `POST /admin-api/groups/set-mail` are
the same acts.

#### Creating a group — `/admin/groups/new`

The form puts a `groupOfNames` at `cn=<name>,ou=groups` in the realm you are
in. **The `cn` is the one required field**, outlined in red and marked
*required* as on `/admin/users/new`; the note above the form names it. The
rest are optional: a **description**, the group's own **email address** (its
`mail` attribute) and its **members**, one per line or comma-separated, each a
user name or any DN (a group can hold another group, and no user name names
one). **A refused create keeps every box as you typed it**, with the reason in
the banner at the top of the window; a create lands you on the group it made.
`GET /admin-api/groups/new` answers the same fields, each with `required`.

**The email address is where a report shared with the group is sent.** A
report definition shared with the group (the reports application,
[Reports](reporting.md)) emails its result notices to this address when a
job of it finishes with Notify on; a shared group with no address is
written up as `STS-REPORT-0037` when a notice is due. The box takes one
address, `local-part@domain`; an emptied box removes the attribute. Nothing
else reads it.

**Policies this group names.** On the drill-down, below the email address,
one choice per kind of policy a group may name. A group may name six:

| Attribute | Kind |
|---|---|
| `stsPasswordPolicy` | [Password](policies.md#password-policy) |
| `stsAuthnPolicy` | [Authentication](policies.md#authentication-policy) |
| `stsPasskeyPolicy` | [Passkey](policies.md#passkey-policy) |
| `stsLocalePolicy` | [Locale](policies.md#locale-policy) |
| `stsAttributePolicy` | [Attribute](policies.md#the-attribute-policy) |
| `stsPostLoginPolicy` | [Post-login](policies.md#post-login-activity-policy) |

Each offers `default` and the realm's named policies of that kind. **Save**
writes the choice onto the group's own entry. `POST
/admin-api/groups/set-policy` is the same act, with `attribute` naming the
row. The policy a group names competes, by precedence, with the policy the
application names and, for the attribute policy, with the policy the person
names. [Who names which kind](policies.md#who-names-which-kind) is the whole
rule. A named policy a group still names cannot be removed until the group
names `default` or another policy.

Three behaviours are the directory being consistent with itself:

* **A member that names nothing is refused.** A group lists only people,
  groups and applications that exist, deleting one takes it out of every group
  that listed it, and renaming one moves it in every group.
* **An empty group is allowed**, although RFC 4519 makes `member` MUST on a
  `groupOfNames`: SCIM already creates one, and the two doors should not
  disagree about what the directory holds.
* **Adding somebody already in the group changes nothing and is not an error**,
  so a script that adds on every run does not fail on its second.

Removing a member is an `ldapmodify`, a SCIM `PATCH`, or **Admin roles** for
the console's role groups; deleting a group is an `ldapdelete` or a SCIM `DELETE`.

**Owners.** A group's page has two tabs: **Group**, which is everything
described above, and **Owners**. A group's owners are its `owner` values
(RFC 4519), and each one names a person or a group in the realm. To add one:

1. Choose **people** or **groups** and type part of a username or a group's
   name.
2. Press **Find**. The results show five at a time, with **Previous** and
   **Next**.
3. Press **Add** beside the one you want.

**Add** and **Remove** save the change as soon as you press them, and the
search results stay on the page so you can add several in a row. Unlike a
member, an owner must name somebody who exists in the realm. A group cannot
own itself, and it can name at most 25 owners; for more, name a group. An
owner grants nothing, because nothing in this service reads `owner` to decide
anything. `POST /admin-api/groups/add-owner` and
`POST /admin-api/groups/remove-owner` are the same acts, and the group's
answer from `GET /admin-api/groups?group=` carries its `owners`.

**A role's page.** On **Directory → Roles**, each name under *Roles you have
made* opens that role's page, `/admin/roles?role=<name>`. It has two tabs:

* **Role** shows everything known about the role: its kind, the application it
  belongs to (if any), its display name and description, who may hold it, its
  id and DN, when it was created and last changed, every member by kind, what
  it authorizes, the clients that confer it, the applications that require it,
  and its directory entry. Members, permissions and conferring clients are
  still changed on the Roles page.
* **Owners** works the way a group's Owners tab does: find a person or a group
  and press **Add**, or press **Remove**, and each change is saved at once. A
  role can name at most 25 owners, and an owner grants nothing.
  `POST /admin-api/roles/add-owner` and `POST /admin-api/roles/remove-owner`
  are the same acts, and `GET /admin-api/roles?role=` answers the role in full
  as `role`.

**An application's owners.** An application's page has an **Owners** tab
too, after **Roles**, which works the same way: find a person or a group and
press **Add**, or press **Remove**, and each change is saved at once. The
owners are the application's `appOwner` values; at most 25, and an owner
grants nothing. `POST /admin-api/applications/add-owner` and
`POST /admin-api/applications/remove-owner` are the same acts.

**What counts as a group is two rules.** An entry under `ou=groups`, *or* an
entry carrying a group `objectClass` (`groupOfNames`, `groupOfUniqueNames`,
`posixGroup`, `groupOfURLs`) wherever it sits. The directory is schemaless, so
either rule alone would lose one of those cases. The list says which rule caught
each row.

**Membership is read from `member`, `uniqueMember` and `memberUid` together.**
`memberUid` holds a bare user name where the other two hold a DN, so it is
resolved under `ou=users`. Every member names an entry this directory holds:
a member that names nothing is refused, and a delete or a rename keeps every
group in step. Two things are shown rather than smoothed over:

* a member that is itself a **group**. Nesting is shown and never expanded: the
  row links to that group's page and nobody inside it is counted, because
  nothing in this service walks a group tree.
* an entry whose own **`memberOf`** names a group that does not list it back.
  In directories that have `memberOf` the server keeps it in step with
  `member`; this one does not keep `memberOf` (#1622). Those entries are listed
  under their own heading.

**A member links to `/admin/users` only for somebody this service has seen
authenticate**, and is marked *never here* otherwise. The directory holds an
entry for whoever somebody wrote one for — including `alice`, `bob` and `carol`,
who are seeded in development — while the users page holds whoever has
presented a credential.

#### What a group grants

**A group grants nothing by being a group.** What a group grants is what a role
or a roster names it for: the three console roles (above), the XACML
`REMOTE_PEPS` and `XACML_USER` rosters ([XACML](xacml.md)), and a configured
role's group members (`/admin/roles`). Both pages say so where a reader will
see it.

**A token can carry a group, which is a different sentence.** With
`groups.claim` on — the default — every OAuth 2.0 access token, OIDC ID Token,
SAML 2.0 assertion and SAML 1.1 assertion carries a claim naming the groups its
subject is in, read from these entries when the token is minted. Carrying a
fact is not acting on it. No Kerberos PAC carries a group. It is worth carrying
because a groups claim is one of the few things a relying party actually
branches on, and a client that has never seen one — or has seen names where the
next identity provider will send DNs — has never run that code.

* **The claim is omitted for somebody in no group** — absent, not an empty
  array — so a caller who has never touched `ou=groups` gets the tokens it
  always got.
* **Membership is read per token and never cached**: an `ldapmodify` changes
  the very next token.
* **Membership is what the group lists** — `member`, `uniqueMember` and
  `memberUid`. The person's own `memberOf` is the directory's back-link of
  those groups and grants nothing of its own (1.2.0); `groups.claimFromMemberOf`,
  which chose whether a `memberOf` the group did not return counted, is
  retired and ignored. A group listing a DN that is not stored still counts.
* **`groups.claimValue` chooses `cn` or the whole DN**, because an OIDC
  provider usually sends names and Active Directory sends DNs.
* **A large claim is referenced, not cut** (`groups.claimMaxBytes`, 4096
  bytes by default). An access token travels in a header, and most servers
  refuse one over 8 KiB with a `431`. Past the cap an access token or ID Token
  carries OpenID Connect Core section 5.6.2's `_claim_names` and
  `_claim_sources` instead of the list. They point at the realm's
  `/oauth2/groups`, which answers the list as a signed JWT for the access
  token presented. Only a token carrying that reference may ask, and it gets
  exactly what it would have carried below the cap, after the client's own
  settings and release filter. UserInfo and SAML assertions always carry the
  whole list.

A typed custom claim and a ticked directory attribute of the same name both
**win over** it. `groups.claimName` naming something this service sets itself
(`exp`, `scope`, …) is **refused at issuance**, and `/admin/claims` says why.
In an assertion the claim is **one `<Attribute>` with several
`<AttributeValue>` children**; one element per group with the same name would
leave a relying party reading the first. The settings are on [LDAP](ldap.md).

### Roles — `/admin/roles`

`/admin/roles` is the realm's role register. The page is tabs. **Metadata**
lists the built-in roles and who holds each. **Roles** lists the roles that
have been made, who holds each, and what each authorizes; a name opens
`/admin/roles?role=<name>`. **Create** takes you to `/admin/roles/new`
(below). **Members** adds a holder: a person, a group, or an application. A
person or a group need not exist yet. **Authorizes** names a permission the
role grants. That is not Admin roles (`/admin/rbac`), which is who may use the
console. **Requiring** lists the applications that require the role.
**Preview** asks what would be issued for an application and a subject.
**Settings** is the role settings.

A role's own page has two tabs, **Role** and **Owners**. Role shows the role,
its members, what it authorizes, and its directory entry. Owners finds a
person or a group. A role can name at most 25 owners, and an owner grants
nothing by being named.

#### Creating a role — `/admin/roles/new`

The form makes a role, optionally for one application, with a display name
and who may hold it (people, applications, or both). **The name is the one
required field**, outlined in red and marked *required* as on
`/admin/users/new`; the rest are optional. A role for an application is
registered as `<name>@<application>`, and the application must exist. A
refused create keeps every box as you typed it; a create lands you on the
role's page. `GET /admin-api/roles/new` answers the same fields, each with
`required`.

### Applications — `/admin/applications`

The other side of `/admin/users`: every OAuth client, OpenID Connect relying
party, SAML service provider, WS-Federation application, WS-Trust relying
party, OpenID4VP verifier and Kerberos service, one entry per identifier. It is
a **registry** that lives in the directory, so an `ldapmodify` there changes
what the protocol endpoints do. It carries forms to create an application before
it connects and to change what it is *allowed* to do — never its counters or
sightings. An application's **Authentication attempts** tab lists the audit
log's attempts that name it: credentials accepted and refused, sessions
refused, and a person's existing session presented to it for single sign-on
(method *existing session*), which asks for no credential and was on neither
tab before. Its **Fine-grained authorization** tab holds the XACML policy
the application owns for the details of its access types, with the switch
that enforces it, and its **Access types** tab maps each type's members to
XACML attributes; [Fine-grained authorization](fga.md#the-console-and-the-api)
walks through both. [Applications](applications.md) documents the page,
`/admin/applications/new`, the schema and CORS.

### Account review — `/admin/account-review`

The people of the realm who have not signed in, redeemed a refresh token or
come back to a sign-on session for
`account.dormantAfterDays` (365 days) and the accounts disabled for more than
`account.disabledReviewAfterDays` (90 days), on two tabs of one list, a page at
a time. Each row links to the person's page, where you decide what to do, and
says when they were last seen and what that time is: an observed sign-in, a
multi-factor sign-in recorded before 1.2.0, or the account's creation. Listing
changes nothing. The optional delete, `account.deleteDormantAfterDays`, is off
(0) by default; the page's settings turn it on. It never deletes anybody still
holding a session or a token, and administrators and SCIM- or
partner-provisioned people stay listed but undeleted unless
`account.deleteIncludes` names them. `GET
/admin-api/account-review` answers the same page. See
[Data classification](data-classification.md#retention).

### Hardware tokens — `/admin/hardware-tokens`, and OpenPGP keys — `/admin/openpgp`

The registers of what people carry, filed under Directory because each is
somebody's; the mechanisms' settings are six Protocols pages
([below](#protocols-pages-worth-explaining)).
**Directory → Hardware tokens** has six tabs after Metadata:

| Tab | What it holds | API |
|---|---|---|
| **Hardware tokens** | every token the realm recorded from an attestation, by status, searched by serial or person, with **Report lost** | `GET /admin-api/hardware-tokens`, `POST …/lost` |
| **OATH tokens** | the inventory of imported PSKC tokens, the import form, **Assign** on an unassigned one and **Remove** on one not assigned | `GET …/oath`, `POST …/import-pskc`, `assign-oath`, `remove-oath` |
| **YubiKey OTP** | the inventory of imported YubiKey OTPs, searched by serial or person, the CSV import form, **Assign** (a person and one OTP) on an unassigned one and **Remove** on one not assigned | `GET …/yubiotp`, `POST …/import-yubiotp`, `assign-yubiotp`, `remove-yubiotp` |
| **Enrol PIV** | the PIV enrolment form for a named person: the slot profile, the request and the two attestation certificates | `POST …/enrol-piv` |
| **Escrowed keys** | a person's escrowed `piv-key-management` certificates, each with **Recover key** | `GET …/escrowed`, `POST …/recover-key` |
| **SSH certificates** | a person's SSH user certificates, each with **Revoke**, and the **Issue a certificate** form: a person, one public key, principals and a lifetime | `GET …/ssh-certificates`, `POST …/revoke-ssh`, `POST …/issue-ssh` |

The person's YubiKey OTP sub-tab lists the imported YubiKey OTPs on their
entry and assigns one by serial; their SSH sub-tab lists their certificates
and issues one with the person fixed. **Directory → OpenPGP keys** shows one person's OpenPGP
key, its Web Key Directory publication, their S/MIME certificate and their
mail encryption, and registers a key from a challenge they signed. Both
pages' per-person halves are also the person's Credentials sub-tabs
([above](#password-and-second-factors)). What they mean is in
[Hardware tokens](hardware-tokens.md), [One-time code tokens](one-time-code-tokens.md),
[YubiKey OTP](yubiotp.md), [PKI](pki.md#openssh-user-certificates) and
[OpenPGP and S/MIME](openpgp.md).

## Monitoring

### Metrics — `/admin/metrics`

`/admin/metrics` counts endpoint calls by the **route Express matched** — the
pattern `/oauth2/register/:client_id`, not the URL, or every registered client
would get a row — with the status classes, the average and worst latency, and
when each was last called. Then every token by `typ`, with how many are valid,
expired, revoked, not yet valid and DPoP-bound, and every assertion, ticket
and credential the same way.

**A `GET` or `HEAD` of `/healthcheck` answered 200 is not counted as a call** —
not in the total, not in the table, on either listener that serves it. Behind a
load balancer those probes would be nearly every call the page reported. They
go up a tile of their own, *successful health probes*. A probe answering
anything else is a call, and shows: that is a node reporting itself unhealthy.
It is the same rule the audit log follows, read from the same list.

All of it is computed **when the page is drawn**, not kept up to date as things
happen. "Valid" and "expired" are functions of the clock, so a counter
incremented at issuance would be wrong a second later.

**Sessions are reported twice, and the two numbers disagree on purpose.** A
*sign-on session* is real: a browser holding a session cookie
([Sessions](sessions.md)). An *artifact-derived session* is an inference, and
the page states its definition: a subject has one in a protocol family when
that family has issued it at least one artifact that is still valid. A
`client_credentials` token is the second and not the first (no person, no
browser); a browser that signed in but was issued nothing is the first and not
the second; a Kerberos client is never the first. Within Kerberos a **TGT
counts as the session and a service ticket does not** — the TGT is the
credential the session consists of, and a service ticket is one use of it.

### Tokens — `/admin/tokens`

`/admin/tokens` lists what was issued and invalidates what can be. It lists
**every JWT, SAML assertion, Kerberos ticket and SPIFFE SVID, in one table,
newest first** — assertions whether WS-Trust or a WS-Federation sign-in issued
them. One table rather than four, because a WS-Federation sign-in that produces
an ID Token and a SAML 1.1 assertion is *one event*. A filter for the family
sits beside the one for the kind, and the kind list is grouped by family and
built from the same structure, so the two cannot disagree. Expiry is normalised
to milliseconds, so one table can sort a JWT's `exp` (seconds) beside an
artifact's expiry.

**A row is one issuance, not one credential.** Redeeming an authorization code
returns an access token, a refresh token and an ID Token in one reply;
`response_type=id_token token` returns two in one fragment. OAuth 2.0 and OIDC
are the only families that do this, so every other row is a *set of one*.

* The grouping comes from an identifier the **issuer** stated when it built
  the reply — never from two rows sitting close together in time, which could
  merge two people's replies. The identifier is in no token and is not a claim.
* **A set is one response, not one grant.** A refresh makes a new set beside
  the old one; the refresh lineage joining the generations is drawn on each
  credential's own page.
* **State** reads `mixed` when members disagree (an access token and its
  refresh token have very different lifetimes); **Expires** shows the first
  member to go and the last; **Detail** is the access token's scope.
* A filter matches a set when *any* member matches, and the neighbours come
  with it.
* `/admin/tokens/set` opens a reply, member by member, with each credential's
  own identifier, expiry and button. **Revoke set** revokes every revocable
  member in one act, into the same revocation set `/oauth2/revoke` writes to, so
  nobody revokes two credentials of three and leaves a refresh token able to
  mint another. A set holding nothing revocable is refused rather than
  answered "revoked 0".

**Only the JWTs have a button, and the rows without one are the reason to list
them.** Nothing consults this service about a SAML assertion or a Kerberos
ticket: an assertion is valid because its signature verifies and its
`Conditions` hold, and a ticket because the service it names can decrypt it. A
SPIFFE SVID has no revocation either — the answer there is a short lifetime and
rotation. The only thing that ends one is its own expiry, and this page is where
you see when that is. Each such row carries the reason in place of a button.

Because a column can mean slightly different things per family — `Detail` is a
scope, or whether an assertion was signed, or a ticket's enc-type — the page
carries **a legend**. A Kerberos ticket has **no identifier** to put in the
`jti` column: none exists for anyone to quote. **OpenID4VCI credentials are not
in the table**, only counted on the metrics page; that is a gap, and the page
says so.

**Invalidation** is one `jti`, a whole kind, everything for one subject, or
everything. **It is the same revocation `/oauth2/revoke` performs**: there is
one set of revoked jtis in the service. A token revoked here is reported
inactive by introspection, refused by UserInfo with `invalid_token`, and fails
the refresh grant with `invalid_grant`, immediately.

**A revoke or restore button returns to the page and filter it was clicked
on**, carried as a hidden `back` field and rebuilt rather than echoed. Only
`family`, `kind`, `state`, `per` and `page` survive the rebuild, each
re-encoded — plus, on the users branch, any parameter whose name *ends in*
`Page` and whose value parses as a positive integer (the session blocks' page
parameters are named after the session, so their names are data). The bulk
buttons keep the filter and drop the page. In the JSON reply, the rows are in
**`issued`**, each naming its `family`.

Three further details:

* **It keeps the claims, never the credential** — not the signed token, the
  assertion XML or the ticket. A page rendering a thousand live credentials
  would leak them, and the `jti` is all a button needs.
* **Pasting a whole token works, and its signature is not verified.** The only
  thing read out of it is the `jti`, which is looked up in this service's own
  registry; a forged token yields a jti never issued, and revoking it
  invalidates nothing. RFC 7009's endpoint *does* verify, because there the
  token is a credential being presented.
* **Restore is offered and labelled NON-SPEC.** No authorization server can
  undo a revocation, since a resource server may have cached the refusal; the
  button exists so a test can get back to a working token without a restart
  (which in development mode also loses the signing key).

### Delegation — `/admin/delegation`

`/admin/delegation` answers *who acted on whose behalf, through what, to reach
what.* Three protocol families here can delegate, and each names it
differently: Kerberos has S4U2Self, two flavours of S4U2Proxy and a forwarded
TGT; WS-Trust has `OnBehalfOf` and `ActAs`; OAuth 2.0 Token Exchange has
impersonation and delegation. All eight are recorded against **one model**,
because the question is protocol-independent: *alice never touched the back end,
so why is there a ticket to it in her name, and who asked for it?*

Every act names three **layers**: the *initial identity* the credential is
about, the *intermediary* acting on their behalf, and the *target* being
reached. A layer can be a person, an application, or both — the middle one
routinely is: `HTTP/frontend.example.com` has an entry under `ou=users`
because it authenticates, and one under `ou=applications` because tickets are
issued for it, and the page links to whichever exist. An application marked
*not in the registry* is not an error: an RFC 8693 `audience` nobody has
otherwise mentioned is exactly that.

**Impersonation versus delegation is the axis to read first.** Under a
delegation the credential CARRIES the chain — an `act` claim, a composite
`ActAs`, `S4U_DELEGATION_INFO` in the PAC — so the far end can see who is really
asking. Under an impersonation nothing does, so **this page is the only place
that fact is visible**: nothing in the token, at the resource server or in a
log can recover that a middle tier was involved.

**Refusals are recorded, and are most of what it is for.** A refused
delegation names the two accounts, the attributes and which was missing, at the
moment the decision was made, with the same text the client was sent. It
appears in no other list here, because nothing was accepted.

**The policy tables are configuration rather than history** — *who MAY act
for whom, and as what*. The controls are the same for Kerberos, WS-Trust and
RFC 8693 ([Delegation and impersonation](delegation.md)): the pairs
(`appAllowedToDelegateTo` on the source, `appAllowedToActOnBehalfOf` on the
target), the actors with their allowed and default semantics and subject
groups, the people and applications that are never delegated, and the
protected groups. They answer *why would this be refused* before anybody has
tried. Also `GET /admin-api/delegation/policy`, paged.

Every act says in its own column whether it was policed.

**Every table on `/admin/delegation` is paged at ten rows** and they share one
`?per=`. Each has a page parameter of its own (`?page=`, `?chainsPage=`,
`?permissionsPage=`, `?grantsPage=`, `?pairsPage=`, `?flagsPage=`,
`?mechanismsPage=`), so moving one leaves the others. The page's operation
still carries every list whole, with `allowed.filter` and `allowed.paging` reporting
what the browser was shown.

The data is also at `GET /admin-api/delegation`, with the acts, the distinct
*chains* among them (one per edge of the picture) and the policy. Acts are
capped by `delegation.maxRecords`.

#### The pictures

**`/admin/delegation/map`** draws the acts as a diagram, laid out in the
browser (below). It has **two bands**: the parties on one plane, in chain order, and this
service in a band of its own above them, with its lines dropping onto whoever it
issued to.

* Every party is on one centreline. A line between **neighbours** lies along
  it; anything else **arcs under it** in a lane of its own.
* A **stick figure** is a party with an entry under `ou=users`, a **rectangle**
  one under `ou=applications`, a **rectangle with a figure inside** a party that
  is both, and a **hexagon** this service, labelled with the trust realm.
* A **rectangle with a robot's head inside** is an [AI agent](agents.md),
  under its display name, with where it is in its lifecycle, and it leads
  to the agent's page. An agent is drawn **inside the box of the
  application it acts through** (the application of its OAuth client): the
  application's name across the top and its agents in one row under it, as
  many as there are. A line that names an agent ends on the agent's own
  box; a line that names the application ends on the outer box. An agent
  with no application is a box of its own.
* *Acts for* is the delegation relationship — amber for an impersonation,
  green for a delegation. *Reaches* is what the credential was FOR: its
  audience. A dashed grey line from the hexagon is this service having issued
  to whoever asked. A **broken** line jumps a party nobody named — a forwarded
  TGT. **Red** is a chain nothing was ever issued on. A party neither store
  knows is drawn dashed. A party that reached *itself* (S4U2Self) is marked on
  the box.

Under the picture is the same thing in words — every party with its links,
every relationship as a row, and **every credential that came out** (kind and
identifier only, never the credential). It takes the table's five filters and is
drawn from everything that matched, not one page. Its operation answers the
whole graph (also the `graph` member of `GET /admin-api/delegation`), and the
page's SVG link saves the drawing on its own.

**`/admin/delegation/chain`** draws one relationship on its own, linked from
every row. It carries the chain's key rather than a row number, so a link in a
ticket keeps describing the same relationship; a chain whose acts have all
aged out says so rather than answering 404.

**`/admin/delegation/application`** asks *what has been issued because of this
application*: every act it took part in **in any role**, the picture of every
relationship it is in, and every delegated credential that came out, each with
the role the application had. A middle tier is the *intermediary* of chains it
acts on and the *target* of ones that reach it, and offering only what was
issued FOR it would hide what was issued THROUGH it. The chooser is a **search
box over a scrolling pane of at most twenty matches**, searching every spelling
an act presented.

**`/admin/delegation/user`** is drawn from more than the delegation register:
*what has this service done in one person's name, end to end.* Most of that is
not delegation — an authorization code grant, an AS-REQ or a SAML assertion is
not an act — so it draws **every credential ever issued naming them** (JWT,
SAML assertion, Kerberos ticket, SVID, verifiable credential) as a line to the
application holding it, **labelled with the grant or flow that produced it**
and the section that defines it (`authorization_code` beside RFC 6749 §4.1,
`refresh_token` beside §6, `client_credentials`, the password grant, implicit
and hybrid responses, OpenID4VCI's pre-authorized code, RFC 8693 token
exchange). The same person search accepts any spelling — `alice`,
`alice@EXAMPLE.COM` and `urn:sts:user:alice` find one person.

* A **dotted** line into the hexagon is them signing in, one per protocol
  family with the method on it.
* **A solid line out of an application is what its credential is addressed
  to**: an access token issued to a web front end with
  `aud: https://apigw1.example.com` draws a line to the API gateway, labelled
  with the grant. The audience is looked up in the registry by registered
  audience and then by `client_id`, so `https://apigw1.example.com` and the
  bare `apigw1` a scope produces land on one box; the string the token carries
  is in the tooltip. Several audiences draw several lines; an audience that is
  this service's own (a refresh token, or the `<base>/resource` stand-in) draws
  none.
* **That line says what the token may do at the far end**: the delegated
  permissions on its `scope` claim, or `default permissions`. It reports what
  was ISSUED, not what was granted — with enforcement off a token can carry a
  permission its client was never granted.
* An RFC 8693 exchange writes a row in both registers for one credential, so it
  is drawn once, on its delegation line, and the number left off is printed. A
  Kerberos S4U ticket has no identifier to collapse the two on, and the page
  says so.
* The chooser offers the identity register **unioned** with the delegation one,
  so it offers people nothing was issued to: an S4U2Self or an `OnBehalfOf`
  names somebody who was never present, which is the row worth opening.

`/admin/users` links to it; that page is the ledger, where a token is revoked,
and this one is the relationships. Every delegation page is drawn from an
operation under `/admin-api/delegation`, saves its drawing as an SVG file, and
links back to the table carrying whatever filter you left it with.

**No picture has a script of its own.** The console lays each picture out in
the browser, with the same code that draws the SVG an `/admin-api` answer
carries, and [`@dagrejs/dagre`](https://github.com/dagrejs/dagre) does the
layout. The page shows that drawing. `?format=svg` saves it as a file, and
with a language selected the file is in that language. A picture does not
pan, zoom or drag: the filter is how a busy one is made readable, and the
saved file is how it is opened in something that zooms.

### Delegated permissions

**A third register on `/admin/delegation`, and the one you type** — on
Protocols → Delegation and each application's page; `/admin/delegation`
draws it read-only. The acts are what happened, and the Kerberos table is
somebody else's configuration; this is configuration of this service's own.
The page draws all three under headings
saying which is which.

* A **resource** application exposes an API: a base URI
  (`oauthPermissionBaseUri` — an absolute URI such as `api://<guid>` or
  `https://example.com/`) and a list of permissions (`oauthPermission`).
  A permission is identified by the two joined — `https://example.com/` and
  `write` make `https://example.com/write`.
* A **client** application is granted some of them
  (`oauthDelegatedPermission`).

All three are ordinary attributes on entries in `ou=applications`, so an
`ldapmodify` is a configuration change.

**A permission must be DEFINED before it can be GRANTED** — the one ordering
rule, checked in one place so the console form, `POST /admin-api/permissions/…`
and the generic attribute editor on `/admin/applications` cannot disagree.

**`/admin/delegation` shows this register and does not change it** (since
2026-10-01). The controls are in two places, and every form posts to one
handler, `POST /admin/delegation-settings`, which is
`POST /admin-api/permissions/{action}` on the management API:

* **Protocols → Delegation** (`/admin/delegation-settings`) is the register
  for every application: *Expose an API*, *Define a permission*, each
  permission's *Remove* and each grant's *Revoke* — and the
  `delegation.maxRecords` setting.
* **An application's own *Permissions* tab** (Directory → Applications)
  configures both halves for that application only. As a **client** it shows
  what it holds, with *Revoke*, and grants it another application's
  permission. As a **resource** it sets its base URI, defines and removes its
  own permissions, and lists which other applications hold them, with
  *Revoke* and a grant of one of ITS permissions to another application,
  which you find with a search box and pick from a paged list of matches.

Granting is only on an application's page, because there one half of the pair
is settled by the URL: a grant written to the resource instead of the client
would still succeed and be wrong only at the token endpoint, later. No select
offers an application its own permission, or one it already holds.

The two tables of this register have a **search over the application name**:
`?permq=` matches the application that EXPOSES a permission, and `?grantq=`
matches **both ends** of a grant. Both match the display name and the
identifier.

**A client asks for a permission as an ordinary OAuth scope, and the access
token says both halves:**

```
scope=openid https://example.com/write https://example.com/read
   ->   "aud":   "https://example.com/"
        "scope": "openid read write"
```

The base URI becomes the audience and the permission NAME becomes the scope, so
a resource server checks `aud` once and then reads bare permission names.

**In product mode an ungranted permission is refused** (`invalid_scope`),
whatever the setting says. **In development it refuses nothing by default**:
with `oauth2.delegatedPermissionsEnforced` off, an ungranted permission is
honoured, logged as ungranted and marked on the console. With it on, the request
is refused `invalid_scope` at the authorization endpoint, and at the token
endpoint for grants that never reach it. A grant already issued is not
re-judged. A grant you REVOKE does revoke, in product mode, the outstanding
tokens that carry the permission (see [When an authorization is taken
away](authorization.md#when-an-authorization-is-taken-away)).

One-to-many and many-to-one need no store of their own: three permissions
granted to one client are three values on its entry; one permission granted to
three clients is one value on each. A grant naming a permission no application
defines is shown as **dangling**.

**`/admin/delegation/allowed` draws the register.** Every box is an
application, with no person and no service on it — a permission says *this
client may reach that API as whoever is signed in*, and nothing has been issued.
A line is **dashed** until the client has actually asked for that permission.

Under it are the **groupings**. A group is a set of applications reachable from
one another by following grants **ignoring direction**: holding a permission on
an API grants nobody that API's own permissions, so following arrows would
answer a chain question the register cannot pose, while following either way
puts an API and the front ends holding permissions on it in ONE group. Three
states make a group of one: an API nobody has been granted, a client holding
only dangling grants, and an application granted its own permission. A group is
named after the member whose identifier sorts first, so adding a grant inside a
group does not rename it. A search covers every application the register
touches, and a paged table lists the groups; clicking one opens
**`/admin/delegation/cluster`**, which draws that group alone with its members,
every permission it exposes and every grant in it.
`GET /admin-api/permissions/groups` is the same — every group with its counts,
or `?application=` for one application's group with its rows and graph. Neither
picture has a form on it.

### Verifiable Credentials — `/admin/vc/monitor`

What this realm's credential issuer has issued, and whether each credential is
still good. The **Metadata** tab counts the credentials that carry a
status-list index and how many are valid, suspended and revoked, and says where
the Token Status List, its aggregation and the two Bitstring Status Lists are
served, each Bitstring list with a **Publish now**. The **Credentials** tab
lists every live credential, newest first and paged, with its index, format,
configuration, status and who set it, and **Suspend**, **Reinstate** and
**Revoke** on each row. A revoked credential is INVALID, which is final; a
suspended one can be reinstated. Either stops it signing anybody in at
`/authn/wallet`. A credential revoked on **Tokens** shows INVALID here too: the
status is computed from both, so the two pages cannot disagree.

It was the **Credential status** tab of Protocols → Verifiable Credentials
until #752, and moved here beside the other families' Monitoring pages. Its old
addresses, `/admin/vc#vc-tab-status` and `/admin/vc-status`, open it. The
settings the lists are built with, `oid4vci.statusListTtlS` and
`oid4vci.statusListLifetimeS`, stay on the OpenID4VCI tab of `/admin/vc`. The
page is a realm's own, so a realm administrator sees it for their realm. API:
`GET /admin-api/vc-status` and
`POST /admin-api/vc-status/{suspend,reinstate,revoke,publish}`.

### Passkeys — `/admin/passkey-report`

Who in this realm holds which kind of passkey, and so how far a move to
post-quantum passkeys has come. A person's **kind** is the signature
algorithm of their passkeys, as recorded when each was registered: ML-DSA-44,
ML-DSA-65 and ML-DSA-87 are post-quantum, everything else (ES256, RS256,
EdDSA, …) is classical. The lane a passkey was made in
([side by side](passkeys.md#a-classical-and-a-post-quantum-passkey-side-by-side))
is shown, but never decides the kind.

* **Metadata** says where the numbers came from: when the realm was last
  counted, how many passkey holders that count read, and how many changes have
  been noted since. It carries the filter and **Recount now**.
* **People** counts everybody in the realm as **post-quantum only**,
  **classical only**, **both** or **none**, with each kind's share. *Post-quantum
  only* and *both* are the people who could still sign in with a passkey if
  classical ones were refused; *classical only* are the people a
  `postQuantumRequired` rule would refuse.
* **Algorithms** counts every passkey by algorithm (its JOSE name and COSE
  number) and lane.
* **Models** lists each authenticator model by its AAGUID, with its name where
  one is known, and the algorithms its passkeys use. *Not reported* is the
  passkeys whose authenticator named no model.
* **Profiles** shows what each [passkey policy](authentication.md#the-passkey-policy)
  profile asks (`postQuantumRequired`), and the groups and applications that
  name it. A named profile a group names has a link to count its population,
  the members of those groups.
* **Attestation** counts passkeys by the signature algorithm of the
  attestation certificate (the leaf, #941). A passkey registered before that
  algorithm was stored, or one whose attestation carried no certificate, is
  not in the table. ML-DSA-44, ML-DSA-65 and ML-DSA-87 are shown with their
  COSE identifiers. Other certificate algorithms have none. A row is
  post-quantum when that certificate's signature is.
* **List** appears when you click *list them* beside any count: the people
  behind it, a page at a time, with **Export CSV** and **Export JSON**.

**How the numbers are kept.** The realm is recounted once a day (the
scheduler job `passkeys.report-recount`, which reads only the people who hold
a passkey), the first time soon after the service starts; between recounts
every passkey enrolled, removed or deleted with its person is added as it
happens. Opening
the page never reads the directory, however many people it holds. A bulk
import or a restore of the directory is seen at the next recount — press
**Recount now** after one. The recount is queued on the scheduler, and
Monitoring → Scheduler shows the run.

**Filters.** One at a time:

* **Group** (a cn or a DN): the group's members are read and counted. At most
  50,000 members are read; the page says when a group is larger.
* **Passkey profile**: the members of the groups a named profile selects. The
  `default` profile cannot be chosen — it is what applies to everybody no named
  profile selects.
* **Application**: anybody may sign in to an application, so the counts are
  the realm's. The page adds which passkey profile governs the application's
  sign-ins, and how many group-selected profiles could still win for a person.

**The lists** are read in order from where the page before stopped, so use
**Next page** rather than typing a page number. A list reads at most 20,000
people per page; when a filter is rare and the page stopped before it was
full, it says so — go on to the next page, or narrow the filter. An export
carries at most 100,000 rows and holds no key material. A cell that a
spreadsheet would read as a formula is written with an apostrophe in front.

**Reading the move to post-quantum passkeys.** Watch *classical only* fall
and *post-quantum only* plus *both* rise. Before you set `postQuantumRequired`
to `sign-in` for a profile, count that profile's population and list its
*classical only* people: they are the ones who would be refused. See
[Requiring a post-quantum passkey](passkeys.md#requiring-a-post-quantum-passkey).

The page is a realm's own, so a realm's administrator sees their realm. API:
`GET /admin-api/passkey-report` (the same answer, with `group`, `profile`,
`application`, `list`, `page`, `per` and `from`),
`GET /admin-api/passkey-report/export` and
`POST /admin-api/passkey-report/recount`; the parameters are in
`GET /admin-api/openapi.json`.

### Worker pools — `/admin/worker-pools`

`/admin/worker-pools` shows the two pools of worker threads this node runs
([the worker pools](architecture.md#the-request-dispatcher-and-the-worker-pools)):
the request pool (`workers.requestCount`) and the console and portal's own
pool (`workers.surfaceCount`). For each it gives:

* the workers it has now, how many are **busy** and how many **free**;
* its **maximum** (the setting) and its **initial** size — what it was started
  with;
* **restarts and crashes**: every thread the pool started, the workers that
  exited when nobody asked (and how many of those never started) apart from
  the ones the pool stopped or retired, and how many it replaced;
* the **average response time**, from dispatch to the end of the answer, with
  a recent average beside the one since start.

A pool that is off says so in a sentence rather than showing zeros. The
figures are **this node's**, since each node of a cluster has its own pools,
and the page is always drawn by the node's front process, which holds them.
Post-quantum signing and password hashing are not a pool: they run on
libuv's thread pool inside each process (#363). It is read-only; the sizes
are set on Configuration. A realm's own administrator is refused it.
`GET /admin-api/worker-pools` answers the same figures.

### Node health — `/admin/node-health`

`/admin/node-health` shows the container this node runs in and every Node.js
process in it:

* **CPU** — the container's utilisation, measured from its cgroup (v2, or
  v1 as on AWS Fargate — the page says which) over a short interval, as a
  percentage of its CPU quota. With no quota of its own it is a percentage of
  the ECS task's vCPUs on Amazon ECS, and of the CPUs the host gives it
  elsewhere; the page says which. Where the cgroup cannot be read at all but
  the ECS agent answers, the figures are the agent's, and labelled so. How often the quota held it
  back (throttling) beside it.
* **Memory** — what the container uses against its limit (the ECS task's
  memory when the container has none of its own, as on Fargate), and how much of it
  is the processes' own memory, page cache the kernel can reclaim, and the
  kernel's; how many processes the kernel killed at the limit.
* **Node.js processes** — for the front process, each request and console
  worker, each post-quantum child and the protocol debugger's api: resident
  memory, and for the Node.js processes that report it the heap used and
  allocated, external memory and array buffers, with the totals. A worker
  that did not answer within a second is listed as such.
* **ECS task metadata** — on Amazon ECS (Fargate included), the agent's own
  figures for the container and the task's limits, as a cross-check; it
  needs no IAM permission. Elsewhere the page says there is no endpoint.
* **The machine** — load average and free memory of the machine the container
  runs on, labelled as the machine's: on Fargate that is the micro-VM, and it
  says nothing about the container's limit.

A source that is not there — no cgroup v2, not Linux, no ECS endpoint — is
said in a sentence rather than drawn as zeros. The figures are **this
node's**, drawn by its front process. A realm's own administrator is refused
it. `GET /admin-api/node-health` answers the same figures.

**Garbage collection on demand.** The page has one control: **Collect garbage
in every process and worker thread**, above the processes table, and a
**Collect** button on the front process's row and on each worker thread's.
Each runs a full V8 garbage collection — in every isolate of this node, or in
that one — and draws, above the table, each isolate's heap before and after,
what it freed and how long it paused. Only this node's front process and its
own worker threads are collected, never another node of a cluster nor the
protocol debugger's api process. **A full collection stops the thread it runs
in until it finishes, and in the front process that pauses every listener of
the node**: it is a diagnostic, for telling memory that is garbage from memory
that is held, not something to run on a schedule. The buttons are drawn for a
service administrator who may write (Admin Write), in both modes, and every
press is recorded in the audit log (`node-health.collect-garbage`).
`POST /admin-api/node-health/collect-garbage` does the same, with `target`
`all` (the default), `front` or a worker thread's `threadId`.

### Every cluster node on both pages

In a cluster, Worker pools and Node health show **every node, by name**
(`node-a`, `node-b`, … — `STS_CLUSTER_NODE_NAME`), never by address. The node
that draws the page shows its own figures live; every other node's come from
the snapshot it writes to the shared database every 15 seconds, each stamped
with its age. A node whose snapshot is more than 45 seconds old is marked
**stale**, one the cluster no longer lists is marked **gone** — and is removed a day
after its last snapshot (`cluster.nodeSnapshotRetentionHours`), which its
section says — and one that has not written a snapshot yet says so. Above the nodes,
the cluster's totals: each pool's workers, busy and free, and crashes; the
containers' memory against their limits, CPU, and the processes. Add
`?node=<name>` to see one node. With no cluster the pages show the one node,
and say there is no cluster.

### Audit log — `/admin/audit`

`/admin/audit` is the one page that reports **history** rather than state.
Every other page answers a question about now; only this one answers *when*,
*by whom*, and *in what order*. `/admin/metrics` says the directory holds eleven
entries; this page says a twelfth was created at 14:02 and deleted at 14:03 by
somebody bound as `uid=carol` over LDAPS, and that a token was revoked from the
console in the same minute.

**Thirteen categories.** The six every deployment fills:

* **Authentication** — a credential *accepted*, in any protocol family.
* **Session** — a browser sign-on session created or ended, shared by every
  protocol that uses one, so a `wsignout1.0`, an `/oauth2/logout` and a
  `/saml2/slo` produce the same row. It also carries `logout.global` and
  `logout.selective` from `/logout`: **one row per act, not per thing ended**
  (each session ended already wrote its own `session.end`); what they add is
  that these were one act and how much could *not* be ended.
* **Directory** — every LDAP operation, over 389 and 636 alike.
* **Admin** and **API** — the console and `/admin-api`.
* **Protocol** — every other endpoint.

And seven more: **Applications** (an application seen for the first time,
or recording something new), **SPIFFE**, **Shared Signals** (streams and
every event sent or received), **XACML** (decisions, and what a PEP did with
them), **Service** (failures of what the service does on its own, such as
persistence and key handling), **Mail** and **Transactions**.

Each arrives through a funnel the service already had: one point every
protocol passes through when a credential is accepted, and the call log every
answered request passes through. Only the directory records per operation,
because what a row says differs — a modify names its changed attributes, a
search how many entries came back. Whether an added entry is a user, a group or
something else is decided by **placement**, since the directory is schemaless,
by the same rule `/admin/groups` uses.

**No credential is ever recorded.** Not a password, a bearer token, an
assertion, or any request or response body. A modify names the attributes it
changed and never their values; a compare says whether it matched and not what
was tried; a refused bind carries the DN, not the password or its length. An
authorization `code` or an `id_token_hint` in a query string is replaced with
`(redacted)`. The one field read from an admin request body is `action`, by
name and capped in length, because those bodies carry pasted JWTs.

**One act usually produces several rows, and they are not duplicates.**
Signing in at `/authn/login` writes three: the HTTP call, the credential
accepted, and the session that came out. A Kerberos AS-REQ authenticates
somebody and starts no session; an LDAP bind does both with no HTTP request; a
`wsignout1.0` against an expired session is a `session.end` marked `refused`.

**Three outcomes, not two.** A `refused` is this service working and saying no,
which is most of what somebody debugging a client wants to see; an `error` is
this service failing. Merging them would bury the row worth paging somebody
about.

**The page observes itself.** Drawing it is console access, so it records an
`admin.view` event and the list is one row longer than when you asked. That is
stated rather than suppressed; `?category=` reads past it.

**A management API call names the subject of its token**: the person it was
issued for, or the client's id for a `client_credentials` token. A caller
cannot name somebody else.

Filtering is by category, action, outcome, actor and free text, and the filter
vocabulary is read from the table the log records against. The actor filter is
a **substring**, because the actor on a directory row is a bind DN and on a
Kerberos row `alice@REALM`; where an identity has been normalised, the row
carries both the key and the form presented. Paging is `?page=` and `?per=`.
**Resume by `at`, not by `seq`.** `seq` is unique across every process of the
service and never reused, and it rises within each process. It is not one
order across processes: a request worker is a thread with a heap of its own
and numbers from a block of its own, so an event recorded later on another
worker can carry a smaller number. "Everything after 4,102" misses that event.
Read what is new by `at`, with `seq` and `origin` as the tie-break. The
operation carries `oldestSeq` and `newestSeq`, the numbers of the oldest and
newest events held by time, and `dropped`, how many the cap discarded. A gap
in the numbers is unused space in another worker's block, not a count of
discarded events.

Two things it deliberately does not have:

* **No client address.** Reached over a container bridge or a published port,
  the address is a fact about the network, not the caller. A row names the
  **channel** instead — `http`, `ldap`, `ldaps`, `grpc` for the SPIFFE gRPC
  surfaces, or `internal` for what the service did on its own.
* **No clear button**, here or on the API. An erase control would make an audit
  log unable to answer the one question it exists for.

Two settings, on the page itself, take effect immediately:
`audit.maxEvents` (5,000) is the cap, and what was dropped is counted and shown
— lowering it discards the excess on the next event. `audit.protocolCalls` (on)
is whether ordinary protocol calls get a row at all; they are the noisiest
category (every JWKS poll is one), and turning them off leaves the other
categories and `/admin/metrics` untouched.

The log is held per trust realm, in memory, and in product mode on postgres it
is kept in the store with the rest of the minted state
([Persistence](persistence.md)).

### Audit export — `/admin/audit-export`

Monitoring → Audit export configures where this process delivers its own
audit events, and shows how far that delivery has got. The same controls are
`GET /admin-api/audit-export` (Admin Read, `admin:read`) and
`POST /admin-api/audit-export/{add,update,remove,enable,disable,test}`
(Admin Write, `admin:write`). The settings on the page are
[Audit export](configuration.md#audit-export). Worked examples for syslog,
a file, a webhook, Splunk HEC and LogRhythm are on
[Audit export destinations](audit-export.md).

A destination is syslog (TCP by default, or UDP, or TLS; product mode accepts
TLS only unless `audit.allowPlainSyslog` is on), a filesystem path,
a webhook, Splunk HEC, or LogRhythm, which uses the syslog adapter. Each
process delivers the events in its own audit ring. The figures on this page
are this process: queue depth, delivered, awaiting, retrying, permanently
failed, dropped, latency and availability. Another process has its own.

The event id a destination receives is this process's origin and the event's
`seq`. A numeric gap in `seq` is unused space in another worker's block, the
same fact the audit log states above. Delivery keeps a bookmark of the next
event it meant to send. When that bookmark is gone from this process's ring,
one dropped episode is recorded and delivery continues from what the ring
still holds.

Delivery is at least once. A crash after a destination has accepted an event
and before this process saves the cursor delivers that event again.
Downstream systems deduplicate on the event id. After
`auditExport.retryMaxPeriodMs` the destination is probed once more. When
that probe fails, the probed event and further events in the same run, up to
the batch, are counted permanently failed, and the destination waits the
first retry delay. An HTTP 400 rejects that one event and moves the cursor
past it; the batch drop starts on a later failure that is still a pause.

A token and a secret header are sealed when they are saved and are absent
from the page and from the API answer. Leaving the token box empty on an
update keeps the sealed value. A test sends a synthetic event to that
destination. The synthetic event is absent from the audit ring. The act of
testing is an audit row, `admin.audit-export.test`.

Webhook and Splunk HEC destinations use `https`. In development mode
`auditExport.allowHttp` may allow plain `http`, and that delivery is logged.
Product mode uses `https`. A loopback, link-local or private address,
including RFC 6598 `100.64.0.0/10`, is refused in product mode unless
`auditExport.allowPrivateDestinations` is on. Cloud metadata addresses stay
refused when that setting is on. A filesystem path is absolute, and when
`auditExport.fileRoots` is set, as it is by default in product mode, it lies
under one of those directories. The
settings take effect on the next run.

## Server configuration pages worth explaining

### Configuration dump — `/admin/config-dump`

Downloads every configuration parameter, global and per realm, as one JSON
file with every sensitive value masked. See
[Configuration dump](configuration-dump.md).

### Sign-in appearance — `/admin/sign-in-appearance`

Server configuration → Sign-in appearance sets how this realm's sign-in
pages look: the sign-in screen and every step after it, consent, GNAP's
interaction pages, the federation pages, `/logout`, the front door `/` and
the user portal. The admin console keeps its own look. Every value belongs
to the realm the console is in, so `/realm/acme/admin/sign-in-appearance`
changes acme's sign-in pages and no other realm's. A realm administrator
may change their own realm's appearance. What each setting does is on
[Sign-in appearance](sign-in-appearance.md).

The page has four tabs:

* **Colours.** Eight colour pickers, each with its hex value beside it:
  the accent (buttons, links and focus rings), the page, the card and the
  text, and the same four for a dark colour scheme. One Save sends all
  eight. Each palette is judged on its own. Text or links below WCAG 2.2
  AA contrast (4.5:1) against that palette's card are refused, and then
  nothing is saved. Below the form, each palette shows the contrast of the
  text, the links and the button text with its ratio, and the derived
  tones: the button text (black or white, whichever reads better on the
  accent), the quieter text, the borders and the rules. Nobody sets those.
* **Layout and logo.** The layout (*centered*, *split* or *banner*), the
  display name, the logo's alternative text and the logo's link, saved
  together. Under them is the stored logo with its type, size in pixels and
  bytes, digest, and who uploaded it and when. You can upload a PNG, a JPEG
  or a WebP, up to `branding.logoMaxBytes`. The file's bytes decide its
  type, not its name. The upload replaces the realm's logo. A logo needs
  alternative text, which you can type beside the file. *Remove logo*
  removes it, and the sign-in pages then show none.
* **Preview.** The eight colours, a layout and a colour scheme, filled in
  with the saved values. The scheme is empty (follow the browser), light or
  dark. *Open the preview in a new tab* shows a sample of this realm's
  sign-in card with the values in the form, before anything is saved.
  Nothing on the preview signs anybody in. It shows the saved logo and
  display name.
* **Settings.** The *Sign-in appearance* settings group, as on every page
  that owns a group. It also holds `branding.logoMaxBytes`, which applies to
  the whole service and can be changed only in the default realm, and the
  Reset that drops a realm's own value.

The same controls are `GET /admin-api/branding` (Admin Read, `admin:read`)
and `POST /admin-api/branding/save`, `/branding/logo` and
`/branding/remove-logo` (Admin Write, `admin:write`). See
[Management API](management-api.md#sign-in-appearance).

## Protocols pages worth explaining

### Token lifetimes — `/admin/token-lifetimes`

The page to reach for when the question is *why has my client stopped
working*. Three lifetimes and one allowance, all in seconds: an **access
token** and an **ID Token** last an hour by default, a **refresh token**
twenty-four hours, and the **clock skew** — 30 seconds — is how far out a clock
may be before this service stops believing a token it signed. The table of
settings is on [OAuth 2.0 and OpenID Connect](oauth-oidc.md#token-lifetimes--admintoken-lifetimes).

Set the access token to 60 and the next one dies in a minute; set the ID Token
to something different and watch which of the two your client notices — a client
quietly treating the ID Token as a session gives itself away.

* **A change reaches the next token and nothing already issued.** A lifetime
  is stamped into a token as `exp`; `/admin/tokens` is where an issued token is
  taken out of circulation.
* **Every lifetime is a whole number of thirty-second units.** Below half a
  minute a token can expire between the response being written and the client
  reading it.
* **The skew is capped at 300 seconds** — what Kerberos allows here. Wider, it
  is a lifetime extension rather than a tolerance.
* **The skew moves the console and the endpoints together.** It is applied
  wherever this service reads back a token it issued — introspection,
  UserInfo, the refresh grant, token exchange, the DPoP-bound token check — and
  to the state every console screen reports, so a token `/admin/tokens` calls
  expired is one introspection calls `active: false`. It is not
  `oauth2.clientAssertionSkewS`, which is about a *client's* RFC 7523 assertion.
* The refresh lifetime is measured from issuance. RFC 9700 mode's
  `oauth2.refreshIdleSeconds` is measured from the last redemption in a refresh
  chain, so a busy client keeps its grant under that one and is still walled by
  this one.

All four are ordinary settings, also on `/admin/oauth2`. `GET
/admin-api/token-lifetimes` and `POST /admin-api/token-lifetimes/set` differ
from `POST /admin-api/config/set-many` in one way: they **refuse** a key that is
not one of the four, so a misspelling fails loudly.
`POST /admin-api/token-lifetimes/defaults` restores the four without disturbing
any other setting.

**The rest of the per-client group is drawn under the lifetimes.** Three
settings share the lifetimes' group and are not lifetimes:
`oauth2.refreshTokenMaxChainS` (how long a chain of refresh tokens may last
from the first one), `oauth2.consentAlwaysForPublicClients` and
`oauth2.maxAuthAgeS`. They are an ordinary settings form on this page, saved
through `POST /admin-api/config/set-many` like every other page's, and
`GET /admin-api/token-lifetimes` answers them as `otherSettings`. They are not
taken by `POST /admin-api/token-lifetimes/set`.

### Claims — `/admin/claims`, `/admin/userinfo-claims`, `/admin/saml-attributes`

These three pages decide what every access token, ID Token, UserInfo response,
SAML 2.0 assertion and SAML 1.1 assertion carries — **five sets over one
store**. An access token and an ID Token go to different readers, and SAML 1.1
splits a claim URI into `AttributeNamespace` and `AttributeName` where SAML 2.0
has one `Name`. The token sets are *Custom claims* under OAuth2 / OIDC, the
UserInfo set is *UserInfo claims* beside it, and the assertion sets are *Custom
SAML attributes* under SAML. One audit row is written per change whichever page
or API operation made it, and a set posted to the wrong door is refused by name,
saying where it lives.

**The UserInfo page is the one with no "nothing already issued changes"
warning**: that response is built on every call, so a claim added there reaches
a client that signed in an hour ago. It is also the only set a *client* can add
to, with OpenID Connect Core section 5.5's claims request
([OAuth 2.0 and OpenID Connect](oauth-oidc.md#userinfo-and-the-claims-request)).

**Configured claims are additive.** They are added to what the protocol already
puts in the artifact and never replace one. The names this service sets itself
are **refused at configuration time** rather than silently dropped at issuance
— an `exp` settable from a form would produce tokens that fail to verify, and a
settable `scope` would change what UserInfo answers. The reserved list applies
to the two token sets and UserInfo (whose `sub` a client must check against the
ID Token's), not to the SAML sets, where an attribute called `exp` collides with
nothing; the additive rule still protects SAML, because a WS-Federation relying
party keys off the claim URIs this service writes.

**The realm's custom attributes can be ticked too** (#700). The ticked
catalogue on each of these pages, and on **Kerberos → PAC claims**, lists the
realm's custom attributes after the standard ones. Each is claimed under its
own name and typed by its syntax in a token: an `integer` is a number, a
`boolean` is `true` or `false`, and a `date` is `YYYY-MM-DD`. A multi-valued
one is an array, or one `<AttributeValue>` per value in an assertion. The
value always comes from the person's entry and is never invented. A client
can ask for one by name in an OpenID Connect claims request. A custom
attribute named like a standard claim (a custom `birthdate`) is not offered
(`STS-REG-0366`); a directory-attribute claim can carry it under another
name.

**A claim can carry any directory attribute** (#94). *Add a
directory-attribute claim* on each of these pages (`add-attribute-claim` on
the API) names a claim and the attribute of the person's entry it carries, for
example `cost_center` from `costCenter`. It works for any attribute, including
one a federation partner or an attribute source wrote, which the ticked
catalogue below it cannot reach.
* **Every value** carries them all (a JSON array, or one `<AttributeValue>`
  per value); otherwise it carries the first.
* **as** is the JSON type in a token: `string`, `number`, `boolean` or `json`.
  A value that isn't one is left out.
* **Only the directory.** No value is invented, even in development: a person
  whose entry lacks the attribute gets no such claim, and a lower layer of the
  same name still answers.
* **Refused:** a secret (`userPassword`), a binary value (`jpegPhoto`, a
  certificate) and anything this service keeps (`sts*`, `hoba*`, `app*`,
  `pwd*`).
* A directory write that changes the attribute sends CAEP
  `token-claims-change` to the holders of live tokens. `remove` takes the claim
  off by name.

Three things on each claim page help with these:
* **A pick-list.** The attribute field offers what this realm's attribute
  sources and federation mappings write, each labelled with who writes it. You
  can still type any other name.
* **A preview.** Each attribute claim shows what it would carry for the
  previewed person, or says their entry has no such attribute.
* **A release warning.** A claim is marked *withheld from* any federation
  partner whose release list (`fedRelease`) doesn't name it. When partners have
  release lists, a note under the form says a new claim reaches them only once
  it is added to those lists.

`GET /admin-api/claims` (and its two siblings) returns the same data:
`attributeChoices`, and per set `attributeClaimPreview` and `withheldFrom`.

**Values may contain `${username}`-style placeholders**, so a claim can carry
the signed-in user's identity. **An unknown placeholder is left exactly as
written**, so a `${dept}` names itself rather than becoming `""`. A JWT claim
value is typed when it unambiguously looks like JSON (an object, an array,
`true`/`false`/`null`, a number) and is a string otherwise — so a value that is
genuinely the four characters `true` must be written `"true"`. SAML values are
never typed, and an assertion expands a shorter list of placeholders —
`${subject}`, `${audience}`, `${now}` and `${iso}` — because it is built from a
subject and an audience; a `${username}` there arrives as written.

**Each set has a second half: LDAP attribute types with a checkbox.** A ticked
attribute becomes a claim whose value is read from the person's own entry under
`ou=users`, so an `ldapmodify` of `uid=alice,ou=users` changes the next access
token and the next assertion, and an LDAP client, an OIDC client and a SAML
relying party see the same person. **Update** installs exactly the ticked
boxes, and **Select all** and **Delete all** are the extremes — all forms, each
sent as one request.

The catalogue is the same list of attribute types the Credential claims and
Verifier request tabs at `/admin/vc` choose from, so there is one spelling of each. The
*selections* are independent: an access token carrying `employee_number` while
the ID Token carries only `email` is a normal arrangement. **Nothing is
selected on a fresh start**, so upgrading never adds a claim to every token.

**Three rules decide a claim's value.** The protocol's own claim wins: an ID
Token always carries `name`, `given_name`, `family_name`, `preferred_username`
and `email` from the sign-in, so ticking `cn`, `givenName`, `sn`, `uid` or `mail`
*on that set* changes nothing — while the same five reach an access token from
the directory. Then a typed claim beats a directory attribute of the same name.
Then the attribute, read from the entry, or, in development mode only,
invented from the username where the entry has none — deterministically.
Product mode invents nothing: no value, no claim. A nested claim stays nested in a JWT
(`address.locality` is a member of `address`, per OIDC Core 5.1.1) and becomes
the attribute's literal name in an assertion.

**An assertion never carries two attributes of the same name.** Configured
attributes are filtered against the ones the builder already wrote — by name
for SAML 2.0, and by namespace and name for SAML 1.1.

Every change to a claim set writes an audit row naming the set and what was
added and removed — never a value — in addition to the row the call log writes
for the same POST.

### Verifiable Credentials — `/admin/vc`

The former separate OpenID4VCI, OpenID4VP and Verifier request leaves are tabs
on this one Protocols page:

* **Metadata** lists the issuer and verifier endpoints. The explanatory
  OpenID4VCI and OpenID4VP guidance is in disclosures that are collapsed by
  default.
* **OpenID4VCI** holds issuance settings.
* **Credential claims** selects claims on issued credentials.
* **OpenID4VP** holds verifier and wallet sign-in settings.
* **Verifier request** configures what this realm's OpenID4VP Verifier asks
  wallets to present.

What has been issued, and each credential's status, is
[Monitoring → Verifiable Credentials](#verifiable-credentials--adminvcmonitor),
which was this page's Credential status tab until #752.

### Credential claims tab — `/admin/vc#vc-tab-claims`

`/admin/vc` decides what every *future* verifiable credential carries, and its
list is of **LDAP attribute types rather than claim names**, because this
service has a directory: `mail` on `uid=alice,ou=users` is what a wallet is
handed as `email`, so an LDAP client and a wallet see one person. Ten rows are
selected on a fresh start — given name, family name, email, birthdate,
nationality, and the five components of `address`. Three rows are not
RFC 4519/4524/2798: there is no standard attribute type for a birthdate or a
nationality, so the SCHAC schema's names are used, and the page shows each row's
defining document. [OpenID4VCI](oid4vci.md#what-a-credential-says) covers the
issuer side.

**The issuer metadata is built from the same list the credential is**, so
`credential_configurations_supported` cannot advertise different claims from
the ones that arrive. **`ldp_vc` carries a subset**: it is signed over
canonicalized JSON-LD, and a term the vendored context does not define makes
canonicalization throw. Each catalogue row names its JSON-LD term or says it
has none, the builder filters through the context actually loaded, and the page
and `/admin/sts-metadata` name the selected attributes that format leaves out.
The context is vendored because editing it would invalidate every credential
already issued against it.

**A claim's value has three sources, in order.** The **access token** first,
where it carries a claim of that name — a credential contradicting the token
that authorised it would be indefensible. Then **the directory entry**, where an
`ldapmodify` lands. Then, **in development mode only**, a generated persona,
for a person with no entry, an entry without the attribute, or no directory;
there a claim is never left out because a source was missing. In product mode
a claim neither the token nor the entry supplies is absent.

**Generated values are fake on purpose and deterministic on purpose.** Invented
streets say `Placeholder`, mailboxes are in the RFC 2606 example domains, and
telephone numbers are in the `555-01xx` fiction range, so no value can collide
with a real one. They are seeded from the **normalised** username, so one
username is one whole invented person for the life of the process and across
restarts, whichever spelling (`alice`, `urn:sts:user:alice`,
`alice@EXAMPLE.COM`) arrived. Auto-created entries also get an invented name
rather than the login name three times over; the DN and `uid` keep the login
name, and `displayName` keeps a `(mock)` marker.

**Saving a selection writes to the directory, in development mode.** Every
person under `ou=users` gains the selected attributes they are missing,
invented from their username, so the directory and the credentials keep
describing the same people. Product mode invents and writes nothing.

* It **never overwrites** an attribute already on an entry, so the seeded people
  keep their own values and an operator's `ldapmodify` is not undone.
* It writes **one value**, not an appended one.
* It walks **entries under `ou=users`**, not everything with a person
  `objectClass` — a schemaless directory can hold one anywhere.

The same fill runs when an entry is created, when a returning person
authenticates, and once at startup.

**A credential claim grants nothing and nothing reads one back.** It reaches a
credential and stops there.

### Verifier request tab — `/admin/vc#vc-tab-verifier-request`

The other end of the Credential claims tab, and deliberately a separate
setting. `/admin/vc`
decides what an issued credential *carries*; this decides what the Verifier
**asks for**, as the `dcql_query` of the next OID4VP request, and what the presentation is checked against. Keeping them
apart makes the interesting state reachable: a Verifier asking for a claim the
issuer does not mint exercises a wallet's "I cannot satisfy this request" path.
The page also chooses which of the three **credential formats** an unqualified
request asks for, since a presentation cannot convert between them.
[OpenID4VP](oid4vp.md#what-the-verifier-asks-for) covers the Verifier.

**Its table is of claims, grouped by what the credential can disclose.** An
SD-JWT VC makes one Disclosure per *top-level* claim, so `address` is one unit
however many LDAP attributes feed it. Every row still names its attribute types
and their defining document, and an *Issued now* column reports what the issuer
is configured to mint.

* A claim **not in the catalogue** can be asked for from a text box — the way
  to reach "the wallet cannot satisfy this request".
* Asking for **nothing** is a setting: DCQL reads an absent `claims` member as
  the whole credential, and the page says it is now asking for everything.
* **The DCQL path differs by format**: `["given_name"]` for `dc+sd-jwt`,
  `["credentialSubject","given_name"]` for `jwt_vc_json`, and for `ldp_vc` the
  term the vendored JSON-LD context defines (`birthDate`, and four flat terms
  for `address`). A claim the context has no term for is dropped from an
  `ldp_vc` query and named on the page.
* **What a request asks for is frozen onto it**, so the verdict at
  `GET /admin-api/verifications?state=` records that exchange rather than the console's
  current state.
* **Start a verification** (#587) builds the next request — a format, by value or by reference, a
  Client Identifier Prefix, a response type and mode, and same-device or
  cross-device, each left on the Verifier's default unless chosen — and the
  notice names its `state`, the wallet URL to send the holder to and the
  `openid4vp://` URI a QR code would carry. It is
  `POST /admin-api/verifications/start`, which also takes a `redirect_uri`:
  the starter's own page the wallet is sent to once it has answered (in
  product mode, one of the calling client's registered redirect URIs). With
  none, the wallet is sent nowhere. The development
  [companion](docker-compose.md#the-companion-development-only) starts its
  verifications this way.
* **Open verifications** lists the requests still waiting or decided in this
  realm, newest first: what each asked for, when it expires, and whether the
  wallet's answer was accepted or refused, with the disclosed claims' names
  and any failed checks — never a value. One whole verdict is
  `GET /admin-api/verifications?state=`: the checks, the claims that
  verified and the names disclosed, with the presentation named by
  `presentationDigest` (its SHA-256, base64url). The presentation itself is
  not kept, so it cannot be read back. A wallet sign-in is not listed.

**This page admits nobody.** A presentation to the Verifier starts no session
and issues no token. Signing in with a wallet is `/authn/wallet`, which asks for
a credential this realm issued with a request of its own and is not configured
here ([OpenID4VP](oid4vp.md#signing-in-with-a-wallet)).

### The hardware-token mechanisms and OpenPGP — `/admin/hardware-tokens-settings`, `/admin/piv`, `/admin/yubiotp`, `/admin/oath-tokens`, `/admin/ssh-user-ca`, `/admin/openpgp-settings`

Six Protocols pages since #2049, each a **Metadata** tab — what the
mechanism is, its specifications and the realm's endpoints that use it — and
a **Settings** tab with a settings group of its own: *Hardware tokens*
(`hardwareTokens.hardwareClaims`), *PIV* (every `piv.*`), *YubiKey OTP*
(every `yubiotp.*`), *OATH tokens* (`hotp.*` and `pskc.allowPlaintextImport`),
*SSH user certificates* (every `pki.ssh*`) and *OpenPGP* (every
`openpgp.*`). The settings kept their keys, environment variables and
defaults; only the page that draws them moved (they were under Devices, TOTP
MFA and PKI, and the OpenPGP group was homed on a Directory page that drew no
form). The registers stay where they were: **Directory → Hardware tokens**
(`/admin/hardware-tokens`) keeps its tokens, OATH inventory, PIV enrolment,
escrow and SSH tabs, and **Directory → OpenPGP keys** (`/admin/openpgp`) one
person's key. Each page is mirrored by `GET /admin-api/<page>`
(`/hardware-tokens-settings`, `/piv`, `/yubiotp`, `/oath-tokens`,
`/ssh-user-ca`, `/openpgp-settings`).

**PIV also draws the *Certificate sign-in* group** (#2080) — the profiles,
`certSignIn.requireRevocation`, the handoff and the TLS-terminating proxy —
which Server configuration → Listeners draws too, on a tab of its own. Six
settings that hold a structure as text are drawn as forms wherever their
group is: `certSignIn.profiles` one card per profile, its issuers picked from
the client truststore with each CA's SubjectPublicKeyInfo SHA-256 shown;
`listeners.custom` and `listeners.realm` one card per listener;
`listeners.applications` a row per application; `piv.externalIssuers` and
`piv.attestationAnchors` a list of certificates by subject and SHA-256. Each
form writes the same value into the box under *As JSON*, and Save posts it as
before. What a certificate says is read by the console's own
`POST /admin-api/console/certificates/inspect`, which writes nothing.

### XACML — `/admin/xacml`

Protocols → XACML is one destination with tabs for Metadata (the realm's
XACML endpoints), Settings, Policies, Policy editor, Remote PEPs and Try a
decision. The policies, editor, PEP and decision views remain distinct tabs;
their controls return to the tab they came from. **XACML decisions** remains a
separate Monitoring page at `/admin/xacml/monitor`. **Remote PEPs**
(`/admin/xacml/pep/monitor`) is the next Monitoring page: each remote PEP's
listener, thread-pool, per-path and memory figures, as that PEP reports them.

### Authorization servers — `/admin/authorization-servers`

Decides what each discovery document *publishes*. One process serves as many
authorization servers as are configured, each selected by the path component
both discovery shapes carry, with its own endpoints, capabilities and issuer.
Any member is settable, including one this service has never heard of, so
every view computes the **drift** between what a profile publishes and what the
service actually does. See
[OAuth 2.0 and OpenID Connect](oauth-oidc.md#multiple-authorization-servers--adminauthorization-servers).

## What the console does not do

The console's own index draws a longer list, *What it deliberately does not
do*, in development mode only: almost all of it is about what development
mode does not check. A realm in product mode does not show it.

* **It marks a SAML assertion, a Kerberos ticket or an X509-SVID revoked
  only in this service's own record.** The tokens page's button says that
  mark is all it changes. Nothing consults the mark when the artifact is
  presented, so it goes on working until it expires. Signing the principal
  out is a different act: this KDC then refuses a TGS-REQ whose ticket
  authenticated before the sign-out, and this service's own sign-in refuses an older
  service ticket; no other service does. A verifiable credential is not on this
  list: its status list is how one is revoked. See
  [OpenID4VCI](oid4vci.md#status-lists).
* **This console does not draw front-channel logout.** It does end sign-on
  sessions (`/admin/logout`, and `/admin/sessions` for the service-wide
  view), through the same function every sign-out uses. The iframes load in
  the signed-out person's own browser, on `/logout`'s signed-out document.
  Back-channel Logout Tokens need no browser and are sent whichever door
  ended the session. A person's own global sign-out leaves verifiable
  credentials, and the DIDs they are bound to, valid unless those rows were
  ticked; an administrator's global sign-out here still disowns them. See
  [Signing out](signing-out.md).
* **It adds no claims to refresh tokens.** A refresh token is presented back to
  this server and nothing else, so a claim in one reaches no relying party.

## What the console keeps

The registries behind these pages are **bounded in memory**: the most recent
5,000 tokens and 5,000 other artifacts, 500 call paths, and 2,000 identities
keeping their 50 most recent authentications each (capped per person,
because a test loop signing one name in a thousand times is normal). What was
dropped is counted and shown. **In product mode on a postgres store the
identity register is read from the store**: each process writes its share of
a person's record after every sign-in, and a person's page, their count on
the user portal and whether they are known are read back from the store —
every process's share and every restart's, summed — so the 2,000 bounds only
what a process keeps in memory, and nothing is lost when a record leaves it.
The whole-register figures on this page (how many identities, how many
sign-ins in all) are then what the process holds, and the page says so. The
revoked-jti set is **not** capped and is kept apart from the token records,
so a token whose record has aged out stays revoked. The
audit log is capped by `audit.maxEvents` and the delegation acts by
`delegation.maxRecords`.

In development mode, and with any store but postgres, all of it is **in memory
and dies with the process**, like the signing key. In product mode on postgres
it is minted state and is kept in the store ([Persistence](persistence.md)).

## The embedded protocol debugger

The [Identity Protocol Debugger](https://idptools.com) — the project this
service was extracted from — can be served by this process, in this container,
as a feature of it. **Server configuration → Protocol debugger**
(`/admin/debugger`) and `GET /admin-api/debugger` report the listener, the api
process and its allow-list. **Using it** — signing in, turning it on, leaving
it out of a production build — is the
[Protocol debugger](debugger/access.md) chapter, with the debugger's own user
guides.

**How it is served.** The debugger project builds its browser client and its
api for embedding (`embedded/build.sh` or `embedded/Dockerfile` in that
project), and this service serves the result:

* **On a listener of its own**, `debugger.port` (8444), in the main port's
  scheme and with its certificate. It is a different **origin** from `/admin`
  on purpose: the debugger's pages carry inline scripts and render tokens and
  assertions from any identity provider, and on the console's origin a flaw in
  either would be a script able to drive the console.
* **Its api as a child process** on a unix socket, forwarded at `/api` with the
  prefix stripped, this service's cookies removed, and its own Express,
  dependencies and environment. Nothing of the debugger is loaded into this
  process.
* **Behind this service's own authorization server.** The debugger and its api
  are ONE OpenID Connect relying party, like `/admin` and `/portal` — the
  seeded client `sts-debugger-ui`
  ([Applications](applications.md#the-applications-that-are-this-service)). It
  is a confidential client: the sign-in is the authorization code flow
  redeemed by this service, the tokens stay here, and the browser holds only
  the debugger's session cookie.
* **The `Authorization` header is the debugger's, not the gate's.** The gate
  reads the session cookie and nothing else, and passes `Authorization` and
  `DPoP` through to the api untouched — the debugger sends them as the very
  requests it is testing (a UserInfo call's Bearer token, introspection's Basic
  client credentials, SCIM's and GNAP's own). It accepts no access token.
  Until #1717 it did, and read those headers as its own credential.

**Only console administrators get in.** The gate asks, on every request,
whether the session's person is a member of the Admin Read, Admin Write or
Security Administrator group of the default realm — so a role revoked from somebody already signed in stops
working at their next request. Anybody else who signs in is shown a page saying
the debugger is for administrators, with a way to sign out.

* **In development, a role held only because the console is open to everybody
  does not count** — the debugger stays shut until somebody really is in a role
  group. Grant somebody a role on `/admin/rbac` first.
* **In product mode**, until the bootstrap administrator has claimed the
  console with its password, it is refused too (`STS-DBG-0033`); sign in to
  `/admin` with the password first.

**There is no setting that opens it.** `debugger.enabled` decides whether it is
served — `auto` is on in development mode and off in product mode. In product
mode the api is handed an allow-list and may dial only this service's own
addresses plus `debugger.allowedDestinations` — raw Kerberos, LDAP, TLS and gRPC
relays included — because a relay that dials what its caller names should not
reach an identity provider's private network.

**Running it from a checkout of both projects:**

```bash
(cd ../id-proto-debugger && embedded/build.sh --out ../iya-sts/debugger/embedded)
```

then build and run this service's image (it runs from an image, see
[Getting started](getting-started.md)), publish 8444, open
`https://localhost:8444/` and sign in as a console administrator.

**In a container it is there already.** The image is built with a tagged
release of the debugger, `ghcr.io/rcbj/id-proto-debugger-embedded:0.9.5` — publish 8444. To build
against a debugger of your own instead:

```bash
docker build -f embedded/Dockerfile -t rcbj/id-proto-debugger-embedded:dev .   # in the debugger project
DEBUGGER_IMAGE=rcbj/id-proto-debugger-embedded:dev docker compose build sts   # here
```

and `DEBUGGER_IMAGE=debugger-none` builds an image without one, where
`/admin/debugger` says the debugger is not installed.

**What it does not change:** the debugger's own standalone deployment — its
client and api containers and the hosted site — is untouched; everything about
authentication lives on this side.

## Configuration

The live source for every setting is its console page and
`GET /admin-api/config`. The console's own `admin.*` settings — the role
groups, `admin.openWhenEmpty`, the bootstrap administrator — are on
[Management API](management-api.md#configuration), beside `adminApi.*`, and are
edited on `/admin/rbac`.

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `audit.maxEvents` | `AUDIT_MAX_EVENTS` | `5000` | yes | How many audit events are held; the dropped are counted and shown. |
| `audit.protocolCalls` | `AUDIT_PROTOCOL_CALLS` | `true` | yes | Whether ordinary protocol endpoint calls get an audit row. |
| `audit.authenticationHistoryDays` | `AUDIT_AUTHENTICATION_HISTORY_DAYS` | `30` | yes | How many days of assessed sign-ins the portal's Recent sign-ins page lists. The console's user Authentication attempts tab lists the whole audit log and does not use this. |
| `delegation.maxRecords` | `DELEGATION_MAX_RECORDS` | `2000` | yes | How many delegation acts `/admin/delegation` keeps, refusals included. Set on `/admin/delegation-settings`. |
| `oauth2.delegatedPermissionsEnforced` | `STS_OAUTH2_DELEGATED_PERMISSIONS_ENFORCED` | `false` | yes | In development mode, refuse a permission the client was not granted. Product mode always refuses. |
| `debugger.enabled` | `STS_DEBUGGER_ENABLED` | `auto` | no | `auto`, `on` or `off`; `auto` serves the debugger in development mode only. |
| `debugger.port` | `STS_DEBUGGER_PORT` | `8444` | no | The debugger's listener. |
| `debugger.allowedDestinations` | `STS_DEBUGGER_ALLOWED_DESTINATIONS` | empty | no | In product mode, the destinations beyond this service's own that the debugger's api may dial. |

The claim, groups and token-lifetime settings are on
[OAuth 2.0 and OpenID Connect](oauth-oidc.md#configuration) and
[LDAP](ldap.md#configuration).

## Related

* [Management API](management-api.md): every console control, for a machine
* [Applications](applications.md): the application registry
* [Trust realms](trust-realms.md): per-realm administrators
* [Sessions](sessions.md) and [Signing out](signing-out.md)
* [What is not checked](what-is-not-checked.md#the-admin-console-at-admin)
* [LDAP](ldap.md): the directory the roles, users and groups live in
* [Endpoints](endpoints.md) and `/admin/sts-metadata`
* [Transaction replay protection](transactions.md): one-time identifiers
  the console sends only when an operation redeems one

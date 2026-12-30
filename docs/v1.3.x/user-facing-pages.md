---
title: User-facing pages
---

# User-facing pages

These are all the things this service shows a person in a browser, an inbox or
an authenticator prompt. Everything else it serves is for programs: token,
metadata and discovery endpoints, the management API, SCIM, Kerberos and LDAP.

Paths are given for the default realm. In a [trust realm](trust-realms.md),
put `/realm/<id>` in front.

The **Language** column says whether the page can be drawn in another
language ([Languages and regions](languages.md)):

- **Yes**: translated, with the language chooser on the page.
- **Yes, no chooser**: translated, but the page cannot carry a chooser. A
  page that submits itself has nothing to redraw.
- **English**: deliberately not translated. A refusal on these pages is in
  the page's language (#2006); the admin console's refusals are still
  English, and so are the portal's except the one for too many changes
  ([Languages and regions](languages.md)). The page that ends a browser flow follows the chosen
  language ([Languages and regions](languages.md)).

## Signing in

The authentication service. Every protocol sends a person here, whichever one
started the sign-in.

| Page | Path | What a person does there | Language |
|---|---|---|---|
| Sign-in screen | `/authn/login` | Types a username and password, or picks a passkey, an emailed code or link, a federation partner, Kerberos, a wallet or a smart card or certificate | Yes |
| Certificate sign-in handoff | `/authn/certificate/continue` | Nothing to type: the browser asks for a smart card or certificate and its PIN, then returns to the sign-in screen. Off by default (`certSignIn.handoff`); see [Configuring TLS](configure-tls.md#a-listener-of-its-own-for-the-card-the-handoff) | No (a refusal is English plain text) |
| Choose an identity provider | `/authn/select-idp` | Picks one of the federation partners an application allows | Yes |
| Forced password change | `/authn/password-change` | Sets a new password before the sign-in continues | Yes |
| Second-factor set-up | `/authn/mfa-setup` | Enrols an authenticator app or a passkey that the realm requires | Yes |
| Passkey step | `/authn/webauthn` | Uses or registers a passkey (WebAuthn) | Yes |
| One-time code step | `/authn/totp` | Types the code from an authenticator app | Yes |
| Recovery code step | `/authn/backup-code` | Types one recovery code instead of the usual second factor | Yes |
| Password as the second factor | `/authn/password-factor` | Types a password after a wallet, or an emailed code or link, as the first factor | Yes |
| New terms | `/authn/terms` | After signing in, accepts a new version of the terms or the privacy notice, or declines and is not signed in ([Self-registration](self-registration.md#when-the-terms-change)) | Yes |
| Post-login activity | `/authn/post-login` | After signing in, does what the realm asks — registers a post-quantum passkey, moves mail encryption to a post-quantum key, or enrols new PIV certificates — or skips it while allowed ([Post-login activities](post-login-activities.md)) | Yes |
| Emailed code | `/authn/email-code` | Types the code that was mailed | Yes |
| Emailed sign-in link | `/authn/email-link`, `/authn/email-link/open` | Waits for the link, then opens it | Yes |
| Wallet sign-in | `/authn/wallet`, `/authn/wallet/wait` | Presents a credential from a wallet, on this device or by QR code | Yes |
| Kerberos sign-in | `/authn/spnego` | Nothing to type: the browser presents a ticket. A page is seen only when there is no ticket, or once signed in. | Yes |
| Moving to the home cell | (inside a sign-in) | Is sent on to the region that holds the account | Yes, no chooser |
| Language chooser | `/authn/language` | Every page above posts here when another language is chosen | n/a (it only redirects) |

**Since #571 the sign-in screen, the identity-provider chooser and the
forced password change are static pages**: the browser draws them, in its
own language, from [`/authn-api`](authn-api.md) and sends what was typed
there, so they need JavaScript; with scripts blocked the page says so. A
passkey with no username, and the browser fingerprint where a realm turns
it on, run in the same script. **Since #572 and #573 the pages after them —
the second-factor set-up, the passkey, one-time code, recovery code and
password steps, and the emailed code and link pages — are the same kind of
page**, drawn from `/authn-api/mfa/{id}`: the passkey ceremony and the
set-up step's QR code run in the browser, and the link's waiting page checks
every few seconds. The mailed link still opens `/authn/email-link/open`, and
opening it spends nothing until Continue is pressed.

**On a smartphone** (a screen 640 CSS pixels wide or narrower; the width
decides, never the browser's name) these pages and the other card pages —
consent, the identity-provider chooser, signing out — take the whole width
of the screen, start at its top, and give every button a finger's height.
Nothing is hidden or moved off the page; a wide table, such as on the
Kerberos pages, scrolls sideways inside its card. A wider screen is drawn
exactly as before.

## Consent, hand-offs and signing out

| Page | Path | What a person does there | Language |
|---|---|---|---|
| Consent screen | `/oauth2/consent` | Allows or refuses what an application asks for | Yes |
| Returning to the application (`form_post`) | from `/oauth2/authorize` | Nothing, unless JavaScript is off; then presses Continue | Yes, no chooser |
| SAML 2.0, SAML 1.1 and WS-Federation hand-offs | `/saml2/sso/…`, `/saml2/slo/…`, `/saml11/sso/…`, `/wsfed` | The same: a page that posts the response to the application | Yes, no chooser |
| Federation hand-offs | `/federation/login/…`, `/federation/acs/…`, `/federation/slo/…` | Is posted to or from a partner identity provider | Yes, no chooser |
| Link an account | `/federation/link/…` | Joins a partner's account to one here at first sign-in. The person sees the sign-in screen, fixed to that account. | Yes |
| Application sign-out (RP-initiated logout) | `/oauth2/logout` | Confirms signing out of an application, then sees "Signed out" | Yes |
| Sign out of everything | `/logout` | Sees every live session and signs out of them; drawn in the browser, so it needs JavaScript. Where the sign-out has applications to tell, the person lands on `/logout/signed-out` | Yes |
| Device sign-in (RFC 8628) | `/portal/device` | Types the code shown on a TV or console | Yes |
| GNAP | `/gnap/code`, `/gnap/approve/…` | Types a user code; approves or refuses a grant | Yes |
| The OP iframe | `/oauth2/check_session` | Nothing visible: a relying party's session check | n/a |

**Since #576 the consent screen is a static page too**, drawn from
[`/authn-api/consent/{id}`](authn-api.md#the-consent-screen) in the browser's
own language, with Allow and Deny sent there; it needs JavaScript, and with
scripts blocked it says so. The authorization endpoint, its redirects and
how the answer reaches the application are unchanged.

## The front door and the realm chooser

| Page | Path | What a person does there | Language |
|---|---|---|---|
| Front door | `/` | Finds the console, the portal, reports and the documentation | Yes |
| Choose your realm | at `/admin` and `/portal` | Chooses which realm to sign in through, from a list of every realm; the browser remembers the choice | Yes |

**Since #579 the front door is a static page**, the first of the public
pages to become one: the browser draws it, in its own language, from
`GET /home-api/front` — a JSON view of the version, the mode and the six
links — so it needs JavaScript; with scripts blocked it says so and links
the documentation. In a realm with `branding.hideProduct` on, `/` is a
blank white page instead ([The footer on every page](#the-footer-on-every-page)).

## The user portal

A person's own account, at `/portal`. **Since #568 it is a static
application**, like the admin console: the page signs in in the browser as
the public client `sts-user-portal`, holds a DPoP-bound token in memory, and
draws every page from the [account API](account-api.md), `/account-api`.
Every form is sent there too. The paths below still name the pages, so a
link mailed to a person and the browser's history work as before. The
portal needs JavaScript; with scripts blocked it says so and shows nothing.

**Every page is translated**, with the language chooser in the header beside
Refresh and Sign out, and on the pages drawn for nobody (activation, a
password reset, address verification). The Overview has a **Language and
region** card: it sets the person's own `preferredLanguage`, or removes it
to follow the browser. A refusal for too many changes in a short time is
drawn in the page's language; every other refusal's text stays English for
now.

**On a smartphone** (a screen 640 CSS pixels wide or narrower; the width
decides, never the browser's name) the column of pages folds behind a
**Menu** button under the header, so the page itself is what the screen
shows first. The button stays at the top of the screen as the page scrolls;
it opens the same sections and pages the column holds, and choosing a page
closes it. Refresh, Sign out, Switch user and the language chooser stay in
the header. A table wider than the screen, such as Recent sign-ins, scrolls
sideways inside its card. A wider screen is drawn exactly as before.

The Overview's **Profile photo** card shows the person's photo and lets them
choose a new one: a JPEG or PNG file of at most 5 MB whose shorter side is at
least 250 pixels. The browser crops it to a centered square and scales it to at
most 720 pixels, and shows the result as a preview before anything is sent, so
**Save photo** keeps what the person looked at. **Remove photo** removes it.
The photo is drawn beside the person's name on the portal and in the user menus
of the [admin console](admin-console.md) and the [reports application](reporting.md).

A photo copied from a [federation partner](federation.md#what-a-federated-sign-in-writes)
says so on the card. A photo of the person's own replaces it. Removing it stays
removed: the next sign-in through that partner does not bring it back. Metadata
in the file, such as where a phone took the picture, is not kept.

**The photo's address needs no credential**, because an application that
receives the `picture` claim fetches it with none. The address is random, says
nothing about whose photo it is, and changes with the photo. It stops answering
when the photo is removed or the account is disabled or deleted. Anybody given
the address can see the photo.

The Overview's **More about you** card lists the realm's
[custom attributes](policies.md#the-attribute-policy) that the administrator has
chosen to show on the portal, with the person's own values. Each one the
administrator has also made editable has a form: one box per value, and for
an attribute with several values an empty box to add one. Clearing a box
removes that value. The values are checked against the attribute's syntax,
and in product mode a value the realm's attribute policy requires cannot be
removed. Both choices are off for a new custom attribute, so the card is not
drawn until an administrator turns one on.

The Overview draws a telephone number, a home address, a date or place of
birth and any custom attribute the realm marked masked as dots with a
**Show** button, which shows the person their own value at once; nothing is
recorded. Masking keeps the value off the screen; the page already holds it.
See
[Masked in the user interface](data-classification.md#masked-in-the-user-interface).

Its **Times you have signed
in** is the service's own count of this person's accepted sign-ins, the same
figure the admin console's user page shows; in product mode it is read from
the store, so it survives a restart of the service and is not bounded by what
one process keeps in memory.

**Sign out** in the header ends the sign-on session, and with it the
portal's tokens. A person signed in to the admin console is signed in to the
portal through single sign-on, with no screen.

**Changing how you sign in needs a recent sign-in** in product mode: one within
`account.recentAuthMinutes`, 15 minutes by default. That covers the second
factors, recovery codes, passkeys, app passwords, certificates, signing keys,
a hardware token's acts (reporting it lost, enrolling a PIV certificate,
recovering an escrowed key), SSH user certificates, self-issued IDs, a
published DID, the email address and a wallet credential offer. An older sign-in sends you to sign in again, and the portal returns to
the page. After a password or a second factor, passkey or recovery codes
change, the portal says that your other sessions can be ended at `/logout`.

**The navigation column works as the admin console's.** Each section is
collapsed until you open it, by clicking (or pressing Enter or Space on) its
heading, and opening one closes whichever was open. Loading a page opens the
section that holds it; after that the section you opened, or closed, stays
that way as you move between portal pages in that tab. The section holding
the page you are on is marked by a rule down its left even while it is
collapsed.

### Hiding a portal page

An administrator can hide any page in that column, and any top section
except Your account, at Server configuration → **Portal pages**
(`/admin/portal-pages`). The console groups the pages the way this column
does, and every section starts collapsed. Off leaves the page, or every
page in the section, out of the column, and opening its address draws none
of it, even when you already hold the credential that page is for. On does
not bring back a page whose protocol is turned off. Your account stays in
the column whenever its own pages are on. Activation, a password reset,
address verification, the language chooser and Sign out stay. Hiding a page
or a section does not turn its protocol off.

**Hiding a page is presentation, not access control.** The page's
operations on the [Account API](openapi/account-api.md) still answer a
signed-in person's token. What refuses an operation there is the page's
own offer switch, such as `oid4vci.enabled`, `oauth2.claimsAggregation`,
`delegation.enabled` or an enrolment switch, and none of those stops a
credential or a link a person already holds from working.

On Overview, two switches that are **off by default** let you change
directory attributes from that page. **Update core LDAP attributes** covers
the attributes your account is required to hold, except the username, the
common name, the surname and the directory entry's name: your name is
changed by an administrator or by provisioning, never here. **Update extended LDAP
attributes** covers the other attributes that page shows about you, such as
your telephone numbers and postal address. A password, a binary value and
your email address stay on their own pages.

Neither switch ever offers an attribute that something decides on, because
whoever can write it could claim it about themselves: `employeeType`,
`departmentNumber`, `ou`, `o`, `businessCategory`, `employeeNumber`,
`title`, `manager`, `secretary`, `seeAlso`, `x500UniqueIdentifier`, your
language (it has its own card), and your birth names, place and date of
birth, nationality and other names. Nor does it offer an attribute that
any access policy stored in the realm names, or one behind a claim an
identity-assurance verification covers for you. A custom attribute is
editable only where its definition says so. A change replaces the
attribute's values in one write, and only if they are still what the page
showed you: if they changed meanwhile, nothing is written and the page asks
you to look again. A program calling `POST /account-api/directory-attribute`
gets that check when it sends back the row's `seen`; one that leaves `seen`
out has its values written as in 1.1, the last write winning.

**Switch user**, with [several accounts in one browser](multiple-accounts.md)
on in the realm (the default), is a menu in the header beside Sign out: it lists
the other accounts signed in to this browser — choosing one draws this tab
as that person with nothing typed — and **Sign in with another account**,
which adds an account. The account the tab leaves stays signed in, so you
can switch back to it from the same menu. With the setting off the menu is
not drawn.

| Page | Path |
|---|---|
| Your account | `/portal` |
| Email address and verification | `/portal/email`, `/portal/verify-email` |
| Sign-in names | `/portal/pseudonyms`, `/portal/verify-pseudonym`. [What one is](people.md#sign-in-names) |
| Claim languages | `/portal/claim-languages`. [Claims languages](oauth-oidc.md#claims-languages) |
| Self-service: your profile, how you sign in, linked providers, sessions, your data and deletion, each part shown while its switch is on. [Self-registration](self-registration.md#the-hosted-self-service-page) | `/portal/self-service` |
| Forgotten password | `/portal/forgot-password`, `/portal/reset-password` |
| Account activation | `/portal/activate` |
| Change your password | `/portal/password` |
| Your applications | `/portal/applications` |
| Your security activity | `/portal/signals` |
| Passkeys | `/portal/keys` |
| Tokens and keys: a tab each for hardware tokens, OATH tokens, YubiKey OTP, PIV, SSH user certificates, and OpenPGP and S/MIME ([Hardware tokens](hardware-tokens.md#where-each-kind-lives)). An old `/portal/tokens` address opens the hardware tokens tab, and `/portal/openpgp` opens the OpenPGP and S/MIME tab | `/portal/tokens-and-keys` |
| Authenticator app and recovery codes | `/portal/mfa` |
| Certificates | `/portal/certificates` |
| Who may act for you | `/portal/delegate` |
| Connected claim sources | `/portal/claim-sources` |
| Sign-in requests (CIBA) | `/portal/ciba` |
| Access requests waiting for you as an approver, and approvals you gave that you can revoke (AuthZEN, #1180, #1203) | `/portal/access-requests` |
| Agents, a page of tabs: the lists below (#3028) | `/portal/agents` |
| Agent approvals: tasks waiting for you (#3028) | `/portal/agent-approvals` |
| Agent notifications (#3028) | `/portal/agent-notifications` |
| What agents may do for you: delegate to an agent, suspend, resume and revoke (#3028) | `/portal/agent-delegations`, `/portal/agent-delegations/delegation` |
| Agent hosts you own or operate (#3028) | `/portal/agent-hosts`, `/portal/agent-hosts/host` |
| Agents you are asked to sponsor, and those you are the deputy of (#3028) | `/portal/agent-sponsorships`, `/portal/agent-sponsorships/record` |
| Workload evidence for an agent, from a mailed link (#3028) | `/portal/agent-evidence` |
| Your devices | `/portal/devices` |
| Your self-issued IDs | `/portal/self-issued` |
| Add a credential to your wallet, and the ones issued to you | `/portal/wallet` |
| App passwords | `/portal/app-passwords` |
| Kerberos | `/portal/kerberos` |
| Recent sign-ins | `/portal/sign-ins` |
| Consents | `/portal/consents` |
| GNAP grants | `/portal/gnap` |
| Your signing key | `/portal/signing-key` |
| Sign in a device | `/portal/device` |
| Resources I own: roles, groups, service accounts, applications | `/portal/owned/roles`, `/portal/owned/groups`, `/portal/owned/service-accounts`, `/portal/owned/applications` |
| Sharing: what you share through User-Managed Access, and what others share with you ([User-Managed Access](uma.md#sharing-on-the-portal)) | `/portal/shared`, `/portal/shared-with-me` |

### Agents

**Agents** is one page in **Resources I own**, with a tab for each list below.
Every tab has an address of its own, and the links in a mail open the right
one. `/portal/agents` opens the first tab you have.

- A tab with something waiting for you shows how many.
- **Hosts** is there when you own or operate an agent host, and
  **Sponsorships** when somebody asked you to sponsor an agent, when you are
  the deputy of one, or when you sign the accountability record.
  **Supervision** is there for an Agent Supervisor.
- What you have typed on one tab is still there after a look at another. It is
  kept in the open window only, and never a password.
- An administrator can hide the page or one of its tabs, under **Portal pages**
  ([Configuration](configuration.md#portal-pages)).

An approval here is not a CIBA sign-in request, and it is not an AuthZEN access
request. Those have pages of their own in **How I sign in**.

#### Agent approvals

`/portal/agent-approvals` lists the actions agents have asked the signed-in
person to approve, twenty at a time: the operation, the resource, every detail
as the agent sent it, the agent, whom it acts for, the delegation, the
session, the scopes, where the token would be used, the risk and when the
request expires. A payment also shows its payee, amount and currency. **Approve** and **Deny**
answer it. An approval may ask the person to sign in again, with a passkey
where the delegation requires one. One that is approved and not used yet can
be withdrawn. See [Approving one transaction](agents.md#approving-one-transaction).

Where the [`agent-approval` policy](agent-approvals.md#the-policy)
allows it, an approval has **Let this repeat**, with how long, how many runs
and which details may differ. What still repeats is listed below the tasks,
each with **Revoke**. See
[A recurring activity](agent-approvals.md#a-recurring-activity).

If the page cannot read the list, it says so. It never shows an empty list
instead.

#### Agent notifications

`/portal/agent-notifications` lists what that person has been told about
agents, the newest first, twenty at a time: a [restriction hold](agents.md#restriction-holds) placed or restored. A realm's
administrators see there what they were told too.

#### Agent delegations

`/portal/agent-delegations` lists what you have let agents do for you,
twenty at a time, and has the form that lets another one. You pick the agent
by its name, check what it may do and choose for how long. Nothing has to be
typed: the choices are what the administrators of the realm have
[set up](agent-delegation.md#what-the-portal-offers), and each says whether the
agent does it without asking you.

An agent that is not in the list is found by the id its owner gave you, folded
below the list. On an agent's page, *Technical details* takes exact scopes,
audiences, operations and resources, for a value that nobody set up. What is
known is added there from a list. A delegation that lists no operations is
refused.
You can delegate only what you may do yourself, and what you lose the agent loses
([Agents](agents.md)). A person has at most 100 delegations active or
suspended at once.

A row opens `/portal/agent-delegations/delegation`, with the limits, the
history, and any delegation the agent has made from it. You can suspend it,
resume what you suspended, or revoke it. Revoking ends everything the agent
passed on as well, and cannot be undone. Somebody else's delegation is
answered as one that does not exist.

#### Agent sponsorships

`/portal/agent-sponsorships` lists the agents somebody has asked you to
[sponsor](agent-governance.md#when-a-sponsor-leaves), each with **Accept** and
**Decline**, and the agents you are the deputy of, with whether their owner
can act now. Accepting makes you the sponsor and resumes nothing.

For the person a realm names as accountable, the page links to
`/portal/agent-sponsorships/record`, the
[accountability record](agent-governance.md#the-accountability-record), which
they read and sign there.

#### Agent supervision

`/portal/agent-supervision` is shown to
[Agent Supervisors](agent-governance.md#the-agent-supervisor) and to nobody
else: the realm's, and those an agent host
[names of its own](agent-governance.md#a-hosts-own-agent-supervisors). A
host's own supervisors see the agents of that host, and the realm's do not
see the agents whose only hosts name their own. It counts the agents in
quarantine, the holds, the overdue reviews and the suspended agents, and
lists one of them at a time, twenty to a page, with who did it, when and why.
An agent is also found by its id, or by the username of its owner, deputy,
operator or sponsor.

A row opens `/portal/agent-supervision/agent`: the agent, its delegations and
the agent hosts it runs on. When the agent was resumed and some of its
credentials or delegations are still suspended, the page says which, and who
can bring them back. It has a button for each act the access-control
policy allows at that moment, and a field for the reason. The person a hold is
for is found by typing part of their username. A review answers for
the agent and for each delegation. An agent with more than 200 delegations is
reviewed by an administrator.

#### Agent hosts

`/portal/agent-hosts` lists the agent hosts you own or operate,
twenty at a time.

#### One agent host

A name on that list opens `/portal/agent-hosts/host`, with the host's
id in the query. An owner can change the operators, the other roles
and the owners, except the last owner. To add somebody, type three letters or
more of their username and choose them from the people found; a Remove button
stands beside each name. The lists as the directory stores them are under
*Technical details*. An operator changes nothing here. Creating, deleting and renaming a host
are not done here. A security-administrator policy is not changed
here.

#### The workload-evidence page

`/portal/agent-evidence` is the page a workload-evidence link opens. It is
not in the column. Sign in as the person the message was sent to. The page
names the agent and its SPIFFE credentials. Choose one, write what runs
behind it, and say for how many days the evidence counts, up to 365. The
service records a digest of the text and not the text, so keep a copy if you
need the words again. The link works once, for fifteen minutes
([Agents](agents.md#the-workload-evidence-link)).

**Resources I own** is a section of the portal's column with four pages. Each
lists the roles, groups, service accounts or applications whose owners name
the person, or a group the person is in, and says which, twenty to a page with
a pager under the list. An administrator sets owners on the console's Owners
tabs.

**An owner can change what they own.** Each name opens that object's page,
where an owner can:

| Kind | What an owner can change |
|---|---|
| Role | its display name and description; its members (people, groups, applications); its owners |
| Group | its members (add); its owners |
| Service account | where its rotated password is pushed; rotate the password now; its owners |
| Application | its name, home page, CORS origins, redirect and logout addresses, SAML endpoints; a new client secret (shown once); its owners |

An owner can add and remove other owners, but not the last one; an
administrator can. Nobody can create, delete or rename an object here.

The page reads and writes through the [management API](management-api.md#owners)
with a second access token the portal gets from the same sign-in. The
access-control policy decides every read and change, so the page refuses
whatever the policy refuses and says why. A person who owns nothing is not
issued that token.

**Some objects are closed to their owners**, and their row says so. These are
the service's own roles, the console's administrator groups, the service's own
applications, anything that holds or grants one of the service's own
permissions, and anything an administrator has marked. An administrator
changes those.

## The admin console

The console at `/admin` is one application with many pages under Directory,
Protocols, Server configuration and Monitoring. **Every page is translated**:
the navigation, page titles, labels, forms and the explanatory prose each page
writes. Its language chooser sits in the page header, beside the account
menu, and saves the administrator's own `preferredLanguage`
(`POST /admin-api/console/language`). The API explorer at
`/admin/api-explorer` is part of it.

A refusal on a page that continues, and an API error, stay English. The page
that ends a browser flow follows the chosen language. The text the server
writes into a page's data is translated for the language the console chose:
a setting's description, a policy's rule sentences, a page's notes, scheduler
jobs, caches and the protocol metadata. The console sends that language on
every request. A few of those sentences stay English;
[Languages and regions](languages.md#text-the-server-writes) says which, and
that an API caller which sends no `Accept-Language` still reads English.

## Mail

| Message | Sent when | Language |
|---|---|---|
| Password reset link | A person asks on `/portal/forgot-password` | Yes |
| Address verification | An address is added or changed | Yes |
| Activation and other administrator links | An administrator sends one | Yes |
| Emailed sign-in code or link | The sign-in uses one | Yes |
| Security notices | A credential, address or session changes | Yes |
| Notifications | A report finishes, an access request waits for the person, or a started post-login activity sends its reminder | Yes |

A message is written in the recipient's language: the built-in wording ships
in every catalog language, and a realm's own wording on `/admin/mail` wins
over it in that language. The facts filled in (who, what kind, when) are
translated too. A reason somebody typed is sent as written. See
[Mail](mail.md#messages).

## In the browser's own dialogs

| What | Where it comes from | Language |
|---|---|---|
| The passkey prompt | The browser and the operating system. This service supplies only the names it shows: the realm's relying-party name and the person's display name. | The browser's own |
| The Digital Credentials API wallet chooser | The browser | The browser's own |

## The demonstration issuer and verifier (development only)

The service draws no sample issuer or verifier page. A sample credential
issuer ("Example University") and a sample verifier ("The Bar Door"), for trying
a wallet against this service, are the development
[companion](docker-compose.md#the-companion-development-only), a separate
container in front of the service. Until #594 the service drew them itself at
`/issuer`, `/issuer/offer`, `/oid4vp/verifier`, `/oid4vp/start` and
`/oid4vp/done`; those paths are gone in every mode.

The companion uses only the service's own doors:

* **Its issuer page** reads the issuer metadata and makes a same-device
  Credential Offer itself (the authorization code grant). A person's
  pre-authorized offer into their own wallet is the portal's
  (`/portal/wallet`, #589).
* **Its verifier page** starts a verification at
  `POST /admin-api/verifications/start`, naming its own completion page as
  the `redirect_uri`, and reads the verdict at
  `GET /admin-api/verifications?state=` (#587).

What a wallet sees is the protocol's and lives in the service: the offer
served by reference (`/oid4vci/credential-offer/{id}`), the request object
(`/oid4vp/request/{id}`), the response endpoint (`/oid4vp/response`), the
Verifier's certificate, the issuer metadata, the credential, nonce, deferred
and notification endpoints, the token endpoint's pre-authorized grant and the
status lists.

## The protocol families' description pages

Six protocol families answer a page at the root of their own path that
says what the family is here: its endpoints, its settings as they are in
force, and what it checks and does not. No specification defines any of
these six paths — each is this service's own documentation, written for a
person — so they are converted (issue #584). The endpoints beneath them are
the protocols' and are not. Issue #584 inventoried them on 2026-10-12,
before turning them into static pages:

| Page | Path | What a person sees | Handler, before #584 | Gate | Answers by request |
|---|---|---|---|---|---|
| SAML 2.0 | `/saml2` | The identity provider's entityID and base; the six endpoints (SSO, artifact resolution, SLO, IdP-initiated SSO, the attribute authority, metadata); how per-service-provider metadata is minted, with two examples; the generic endpoints as absolute URLs | `saml/saml2_sso.ts`, `GET /saml2` (`sendPage()`) | none | HTML only; no JSON form |
| SAML 1.1 | `/saml11` | The two browser profiles and the responder; the three endpoints; four ways SAML 1.1 differs from 2.0; a link to the metadata | `saml/saml11_sso.ts`, `GET /saml11` (`describeProfilePage()`) | none | HTML only; no JSON form |
| XACML 3.0 | `/xacml` | Whether XACML is on; the repository's policy counts and root; every endpoint with the role it requires; how a caller gets in (the client certificate, the two groups, or enforcement off); remote enforcement points and the sync token; the Policy Information Point over HTTP; what is not here yet | `xacml/xacml.ts`, `GET /xacml` (`description()` and an inline page) | a verified client certificate holding XACML_USER (`xacmlAccess()`, before the query is read); 403 otherwise, or 200 to anybody with `xacml.enforceAccess` off | `?format=json` → the description as JSON; `?format=` other than `json`, `xml`, `html` → 400 `STS-XACML-0016`; anything else HTML |
| Shared Signals | `/ssf` | The issuer and whether SSF is on; that SSF is the pipe, not the vocabulary; the metadata URL; every endpoint; the event types and whether each is offered; the signing algorithm; the RFC 9493 subject formats and complex-subject members; the authentication schemes; in development mode, the streams that exist now; what it does not do; the things that can be made to fail | `ssf/ssf.ts`, `GET /ssf` (`description()` and `pageShell()`) | none | `?format=json` (any case) → the description as JSON; anything else HTML |
| SCIM 2.0 | `/scim` | The base URL and whether SCIM is on; that the endpoints require a credential and what is checked of it, per mode; what `active: false` does; the directory it provisions into and its counts; why the `id` is the DN; every authentication scheme and the access-control policy; the endpoints; what it does not do; the things that can be made to fail; the User mapping | `scim/scim.ts`, `GET /scim` (`description()` and `pageShell()`) | none (not `/scim/v2`) | `?format=json` (any case) → the description as JSON; anything else HTML |
| SPIFFE | `/spiffe` | The trust domain; whether SPIFFE is on and the issuing authority is ready; what is attested and what is not; whether the SPIRE Server API authenticates; the bundle endpoint; the authorities and the trust anchors; the Workload API, SPIRE Server API and Broker API listeners and methods; who may call the SPIRE Server API and SPIRE's per-method table; what is not checked and what is refused; the registry; links elsewhere | `spiffe/spiffe_server.ts`, `GET /spiffe` (`description()` and `page()`) | none | `?format=json` (exactly) → the description as JSON; anything else HTML |

Before #584 every one answered 200, `Cache-Control: no-store`, `text/html`,
drawn by the server under the service's `script-src 'none'`, in English only.

**What is not a page here, and is unchanged by #584**, because a
specification defines it: every SAML 2.0 and SAML 1.1 endpoint — the bare
`GET /saml2/sso`, `GET /saml2/ars`, `GET /saml11/sso` and
`GET /saml11/responder` descriptions included, and the bare `GET /wsfed` —
`/xacml/pdp`, `/xacml/policies`, `/xacml/pep/*`, `POST /xacml/pip`,
`/.well-known/ssf-configuration` and the stream endpoints, `/scim/v2/*`, and
the SPIFFE bundle endpoints.

**Since #584 the six pages are static pages**, drawn in the browser's own
language from the view the page carries, so they need JavaScript; with
scripts blocked they say so. The facts a page shows — the endpoint
descriptions, the lists of what is and is not checked — are each family's
description document and stay in English. Every one answers its
description as JSON to `?format=json` or to an `Accept` that prefers
`application/json`; for SAML 2.0 and SAML 1.1 that form is new. `/xacml`
keeps its gate, over the page, its script and its JSON alike.

## The footer on every page

Every page above that the service draws for a person — the front door, the
sign-in screens and their steps, consent, the sign-out, the user portal, the
admin console, the reports application, GNAP's interaction pages, the
federation pages, the description pages and the error pages — ends with the
same footer:

- **Documentation**, **Contact** and **About**: this site, the project's
  issues and the project's repository, each opening in a new tab.
- The **LinkedIn** and **GitHub** icons.
- The copyright line, and the service's version (`M.N.O.<build>`). Hover the
  version to see the build: whether it is a release, when it was built, and
  the commit.

The footer is drawn in the page's language and needs no script. A narrow
screen stacks the links. The documents that belong to a specification rather
than to this service carry no footer: the self-submitting forms of the
WS-Federation, `form_post` and SAML POST bindings, the OpenID Connect session
iframe at `/oauth2/check_session`, the fragment page a federation relationship
uses, and the Kerberos exchange at `/authn/spnego`. Neither does the embedded
protocol debugger, which is a separate application.

**A realm can hide the product.** With `branding.hideProduct` on, the
realm's pages carry no footer at all — no links, icons, copyright or
version — and its front page at `/` is a blank white page answered with
`200`, so they do not say which identity provider is behind them. The front
page's own script, stylesheet, view (`/home-api/front`) and logo
(`/logo.png`) are then not there. It is off by default in every mode; see
[Sign-in appearance](sign-in-appearance.md#the-settings).

The page that ends a browser flow ("This request could not be completed", and
the other refusals drawn that way) is for the person, in the chosen language
(#1326). A protocol value on it is shown as it was sent.

## Pages that are not for end users

They are listed so the list above is complete. None is planned for
translation:

- **The embedded protocol debugger**, on its own listener (`debugger.port`). It
  is a separate application from the parent project.
- **Demonstration pages**: the sample credential issuer ("Example University")
  and the sample verifier ("The Bar Door") are the development companion's,
  not the service's — see *The demonstration issuer and verifier* above.
- **Operator and diagnostic views**: the XACML,
  SPIFFE, SCIM, Shared Signals and SAML description pages are translated
  since #584 — see *The protocol families' description pages* above.

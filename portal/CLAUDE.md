# CLAUDE.md — `portal/`

## A STATIC APPLICATION SINCE #568 (2026-10-12) — READ THIS FIRST — rule 3ck

**The portal is drawn in the browser now**, on the admin console's pattern
(#446). `/portal` and every path under it answer one document
(`portal.ts`), which loads `/portal/portal.js` — the runtime and every page's
renderer — and `/portal/portal.css`. The runtime signs in as the PUBLIC client
`sts-user-portal` (PKCE, `account:read owner:read` since #2168 — the first
write asks `account:manage` or `owner:write` by a second authorization,
`common/CLAUDE.md` 3cl, and an owner's edit controls are drawn on
`owner:read`, OWNER_WRITE being held on OWNER_READ's condition — every token DPoP-bound to a key the
browser cannot export, held in memory), draws every page from an
`/account-api` operation and sends every form to the operation that mirrors
it. `account-api/CLAUDE.md` argues the API, its gate and its answer
conventions. rcbj's four decisions on #568: the console's pattern (reversing
#444's D9 for the portal), `/account-api`, the pages for nobody drawn the same
way, and the console-session adoption dropped.

| Files | What they are |
|---|---|
| `portal.ts` | The server half that is left: the shell (drawn and sent through `common/shell_document.ts` since #570, its bytes unchanged), its script and stylesheet, the realm chooser before a sign-in, `/portal/signals/receive`, and the directory slot (`personEntry()`). |
| `account_*.ts` (seven), `portal_*.ts` (fourteen) | Each page family's `/account-api` operations — the page's view and its forms — with the reasoning below. The seven `account_*` modules are the pages that were in `portal.ts`. |
| `web_*.ts` | The browser half: `web_portal_runtime.ts` (sign-in, routing, forms, how an answer is drawn; since #570 `PortalRuntime extends SpaClient extends WebPage`, `common/web_spa_client.ts` and `common/web_page.ts`, whose `publicJson()`, `formFields()`, `realmLinks()`, `targetFragment()` and `saveBase64()` it inherits — `common/CLAUDE.md`, 3cl), `web_portal_shell.ts` (the frame), `web_portal_kit.ts` (`NAV`, the stylesheet, the icons), `web_portal_webauthn.ts` (the ceremonies), `web_portal_pages.ts` (every page's row) and one renderer module per family. |

**WHAT THE SECTIONS BELOW SAY THAT IS NO LONGER SO**, read with this table
rather than rewritten one by one, because most of each section is about what
a page DOES, which did not change:

| The section says | Since #568 |
|---|---|
| a page is drawn by a method of `Portal` and answered by a route here | it is drawn by its `web_*.ts` renderer from its operation's answer |
| `requireSignIn()`, the portal's relying-party session, `sts_portal`, `oidcRp.renewal('portal')` | gone: the token is the session, and `/account-api`'s gate asks what `requireSignIn()` asked — the access policy included |
| a CSRF token on every form (A07) | gone with the cookie it guarded: a request is a DPoP-bound token and a proof by a key no other page holds |
| a write answers 303 with `?done=` | it answers `{ ok, message }` in the person's language; a secret shown once is a `view` drawn in place |
| every page here but a few is `script-src 'none'`, and a page that "has no script" or "runs no script" | every `/portal/*` path is the one shell under `script-src 'self'` and `connect-src 'self'`, and every page runs `/portal/portal.js`; what "no script" still means is that the page needs nothing in the browser beyond drawing its answer and sending its forms |
| `/authn/webauthn.js` on `/portal/keys`, `/portal/activate`, `/portal/devices`; `/portal/copy.js` on `/portal/mfa` | the runtime runs the ceremonies and reveals the Copy buttons (`web_portal_webauthn.ts`); the four scripted-page rows are one in the root `CLAUDE.md`. **Since #2220** a ceremony asks `WebWebAuthn.missing()` first and, in a browser without WebAuthn, says `browser.noPasskeys` inside `#wa-data`, hides `#wa-go` and sends nothing (the finish would draw over it, #961's lesson); Copy goes through `common/web_clipboard.ts`, falling back to `execCommand('copy')` and saying a failure on the button; a step that must leave the page keeps its choices (`common/web_page_state.ts`); and `start()` asks for session storage beside WebCrypto |
| the `Location`-header bug and `oidc_rp.js`'s choke point | the runtime builds its own authorization request under the realm's prefix |
| `NAV` in `portal.ts` | `NAV` in `web_portal_kit.ts`, read by the frame and by `paths()` |
| the console-session adoption (2026-09-30) | DROPPED: single sign-on through `/oauth2/authorize` covers it |

**THE RULE THAT MATTERS MORE THAN THE REST IS UNCHANGED AND IS HELD AT THE
API**: no operation takes a username, an id or a DN naming whose account it
acts on — the person is the token's subject.

### A link to the documentation (#895)

Every portal page links to the public documentation
(`https://rcbj.github.io/iya-sts/`), chosen by `common/web_doc_links.ts`. A
new portal page owes its row there in the same change that adds the page.
`tests/doc_links.js` fails without it. A signed-in page draws it at the top
of `.main`, above a flash (`PortalShell.frame()`). A page drawn for nobody
— activation, a password reset, forgot-password, verify-email — draws the
same link in `drawView()` before `PortalShell.bare()`. A problem page and
"not a page" do not: `bare()` stays path-agnostic.


### A realm's sign-in appearance (#717, 2026-11-04)

rcbj's D4 on #717 puts the portal among the surfaces that take a realm's
appearance (`common/branding.ts`; `common/CLAUDE.md` has the design). The
portal does not link the card's stylesheet, so it takes it in three places
of its own:

* **The shell says `branded: true`** (`Portal.shellDocument()`), so
  `ShellDocument` links the realm's `/web/theme.css` after `/portal/portal.css`
  and puts the brand facts on `<html>` — and, for a realm that set nothing,
  neither: the shell is the bytes it was (`tests/web_foundation.js` A).
* **The stylesheet reads the custom properties** (`PortalKit.themed()` over
  the rules as written, `STYLE_AS_WRITTEN`): every colour a realm may set
  becomes `var(--sts-…, <the literal it replaced>)`, so with no theme linked
  the portal draws what it did. Its accent's fallback is the PORTAL'S blue
  (`#2c5cc5`), not the card's indigo, because that is what it always drew.
  **A realm's `theme.css` carries only the properties it changed**
  (`common/branding.ts`, `DEFAULT_PROPERTIES`), so a realm that only
  uploaded a logo, or changed only its page colour, keeps the portal's own
  blue; a realm that set an accent draws it here as on the sign-in screen. The semantic colours (an error's red, a
  success's green) and the mid greys stay literal. The two buttons that are
  NOT in the accent (`button.danger`, `.secondary`) write their white
  `#ffffff`, which `themed()` skips, so a light accent's black button text
  never lands on dark red. The tints (a hover, a tag, a just-generated row,
  a code's ground) were written for a white card; under a realm's theme
  they are mixed from its colours (`BRAND_CSS`, `color-mix()`, at
  `:where()` specificity), and a browser without `color-mix()` keeps the
  literal.
* **The runtime draws the header**: `PortalRuntime.put()` — the one place
  every page, framed or bare, is put in the document — draws
  `WebSurface.brandHeader()` from `WebSurface.brandOf(<html>)` above the
  page and ends the title with the realm's display name instead of
  `Iya-STS`. One copy of the header's markup and escaping: the portal
  imports the public runtime for its two static methods rather than drawing
  its own.

**THE LAYOUT: `centered` is the header above the page; `banner` AND `split`
are both a band in the accent colour across the top.** The portal is not a
card: it is a column of navigation beside a column of cards, and the split
panel beside that would be a third column, which leaves a phone nothing. So
the portal draws the split layout as the band. The form-preserving promise
holds trivially: nothing in a page changes, only what is above it.

`tests/branding_surfaces.js` holds all of it: the shell with and without an
appearance, the stylesheet's properties and the two white buttons, and the
runtime's header and title.

## THE FIRST PAGE IN THIS SERVICE THAT BELONGS TO THE PERSON LOOKING AT IT (2026-09-06)

Every browser-facing surface here until now was for somebody else. The sign-in
screen is a step in another protocol's flow. The consent screen asks one
question and leaves. `/admin` is for an operator and is gated on three roles.
**Nothing let a person see what this identity provider knows about THEM, or
change how they authenticate.**

**IT WAS ONE PAGE OF FOUR CARDS UNTIL 2026-09-06 AND IS FOUR PAGES BEHIND A
NAVIGATION COLUMN NOW.** Four cards is a page; six is a scroll, and the control
somebody came for is below the fold of a page about something else.

| Route | Who | What |
|---|---|---|
| `/portal/activate` | **unauthenticated** | spending a single-use activation link to set up a credential |
| `/portal/reset-password` | **unauthenticated** | spending a password reset link an administrator issued (2026-09-13) |
| `/portal` | authenticated | **Overview** — who they are, this session, a summary of how they sign in, and the wider sign-out |
| `/portal/applications` | authenticated | **Applications** — where this identity provider will sign them in |
| `/portal/password` | authenticated | **Password** — the form, and the POST that answers it |
| `/portal/keys` | authenticated | **Security keys** — the list, and a Remove per key |
| `/portal/mfa` | authenticated | **Authenticator app** — the QR code, the typed secret, and the code that confirms it |
| `/portal/signals` | authenticated | **Security activity** — what this identity provider has said about the person over CAEP and RISC (2026-09-10) |
| `/portal/sign-ins` | authenticated | **Recent sign-ins** — the person's own risk assessments of `audit.authenticationHistoryDays` (thirty by default), each naming the application the sign-in was for, with "this was me" / "this wasn't me" (#62 P6, #955, `portal_sign_ins.ts`; `risk/CLAUDE.md` argues what each answer moves) |
| `/portal/consents` | authenticated | **Consents** — what the person agreed each application may ask for, and a Withdraw per scope and per application that revokes what was issued under it (#172, `portal_consents.ts`); and, under **Administrative consents**, the global consents that answered for them at sign-in, with no button (#537) |
| `/portal/gnap` | authenticated | **GNAP grants** — the GNAP grants the person is the resource owner of, each with its rights, tokens and why it ended, and a Revoke (#432 phase 7, `portal_gnap.ts`) |
| `/portal/signing-key` | authenticated | **Signing keys** — RFC 7523 and RFC 7522 key pairs and TLS client certificates (2026-09-12) |
| `/portal/certificates` | authenticated | **Certificates** — ACME / SCEP enrollment credentials and the certificates issued (2026-09-13) |
| `/portal/callback` | — | the OIDC redirect URI |
| `/portal/signals/receive` | **unauthenticated** | this portal's Shared Signals push endpoint — see the A01 section |
| `/portal/remove-key`, `/portal/signout` | authenticated | the two other POSTs |

**FIVE PAGES SINCE 2026-09-10**, and the fifth is the first here that HANDS
SOMEBODY A CREDENTIAL rather than taking one. **EIGHT SINCE 2026-09-13** —
`NAV` below is the list.

**`NAV` IS THE PAGE LIST AND THERE IS NO SECOND COPY.** `navBar()` draws the
column from it, `headingFor()` titles the page from it, and `paths()` reports it
to `sts_metadata.ts` — so a page added there appears in the column, in the
browser tab and in the endpoint list, and one removed leaves none of the three
behind. `tests/protocol/sts_portal_sessions.js` asserts, for the first four
(Overview, Applications, Password, Security keys), that its own entry is marked
`aria-current="page"`.

**THE COLUMN IS FILTERED AT DRAW TIME (#2446, #2452).** `GET /account-api/me`
answers `offers`, and `navBar()` drops a page whose `pages` member is false,
then a section with nothing left. `NAV` itself stays the whole list:
`sectionKeyOf()` and `paths()` still read it, so a bookmarked page the column
omits still knows its section. Absent `offers`, the column is the whole list.
A tab of Tokens and keys and an enrolment form follow `offers.tabs` and
`offers.cards` the same way. `portal/portal_offers.ts` is where a switch, and
a credential the person already holds, become those booleans. An
administrator's `portalPages.*` false hides that page even when the person
holds the credential; true does not bring back a page the protocol switch
has turned off. `portalPages.section.<owned|sharing|signIn>` false hides
every page in that section the same way. Your account has no section
switch. Overview's offer key is `overview`. A direct visit of a hidden page
keeps the shell and draws none of the page. Hiding the page or the section
does not turn the protocol off. `portalPages.overview.updateCore` and
`updateExtended` are OFF by default since #2484; on, Overview lets the
person edit the directory attributes that page shows, required ones and
the rest, through `POST /account-api/directory-attribute`.

**WHAT OVERVIEW NEVER OFFERS, SWITCHES ON OR NOT (#2484).** #2452 shipped
both switches on and `editKind()` locking only `uid`, `dn`, `cn`, mail, a
secret and a binary value, so every person in every upgraded realm could
rewrite `employeeType` — the seeded XACML policy's role attribute — and
the rest of what decisions are made of; the PIP (`xacml/xacml_pip.ts`)
answers ANY attribute on the subject's entry. `account_overview.ts` now
locks three sources, and its header argues each: `AUTHORITY_ATTRIBUTES`
(the organisation, employment, relationship, identifier and civil-status
attributes, and `preferredLanguage`, which has its own card); every
`AttributeId` a policy stored in the realm names, mapped by the PIP's own
`directoryAttributeFor()` (`policyAttributes()`); and the attributes behind
the claims an identity-assurance record covers for THIS person
(`verifiedAttributes()`). A custom attribute is editable only where its
definition says `portalEditable`; the switches no longer reach one. A source
that throws locks every attribute for that request (`STS-PORTAL-0642`).
**Do not widen this by turning the lock into a denylist of today's
policies alone**: a policy saved tomorrow names an attribute the person
may already have rewritten, which is why the fixed list stays.
**A person's protected fields are locked too** (#2971): `uid`, `cn` and
`sn`, read from `ProtectedFields.namesOfObject('person')`, because the
directory refuses their change to anybody without ADMIN_WRITE, and rcbj
decided on #2978 (2026-12-19) that a name is changed by an administrator or
by provisioning, never by the person.

**THE WRITE IS ONE COMPARED REPLACE (#2484)**: each editable row carries
`seen` (`person_editor.valuesToken()` of the values drawn), the form sends
it back, and `personEditor.replaceValues()` locates, compares, checks and
writes the attribute in one synchronous turn — a stale token is 409,
`STS-LDAP-0303`, and nothing is written. **`seen` is OPTIONAL in the
model** (back-compat with 1.1, where the operation had no such member): a
body without it is written last-write-wins with no comparison, logged at
debug. Do not make it required; the `openapi-breaking` check refuses that
as a break. The portal always sends it. Two request workers can still both
pass in the same instant (each holds its own copy of the entry until
replication), which is every directory write's property here;
`tests/portal_overview_attributes.js` G holds one process to one winner per
round.

**THE COLUMN BEHAVES AS THE CONSOLE'S SIDEBAR SINCE #1229** (rcbj: "update
the menu in the User Portal (/portal) to behave the same way as the Admin
Console. Ideally, code is reused"). Each `NAV` section is a `<details>` of one
named group (`PortalShell.NAV_GROUP`, `data-section` its `key`), collapsed
until the reader opens it, one open at a time; the runtime's `openSection` is
`null` until the first page is drawn, which opens the section holding it
(`PortalShell.sectionKeyOf()`, by `navPathFor()`, so a page under a listed
one counts as that page's), and after that is what the reader opened or `''`
when they closed it — held in the runtime, never in storage. The section
holding the page is marked `current` (it was `open` until #1229, a class that
now means something else), open or not. The markup, the toggle rule and the
heading's CSS are `common/web_nav_sections.ts`'s, the console's code moved
there rather than copied; `admin-ui/CLAUDE.md` (#750) argues the behaviour,
and `tests/portal_nav_sections.js` holds the portal's half of it. The column
still does not scroll on its own (`web_portal_kit.ts`'s stylesheet note), so
there is no `revealActiveNav()` here.

**A `GET` AND A `POST` SHARE `/portal/password`.** The form has to live
somewhere now that it is not on the overview, and a form and the handler that
answers it on two addresses is a distinction nobody could state a reason for.
`sts_metadata.ts` is keyed by path and merges the methods, so this costs one
entry rather than two.

**THE GETs ASK THE ACCESS GATE FOR `read` AND THE POSTs FOR `manage-own`.**
Drawing a page is reading. That distinction is the reason the portal has an
action of its own at all — see `common/access_gate.ts`'s `ACTION` — and a
deployment that later lets a helpdesk role READ an account without changing it
needs the two to have been kept apart from the beginning.

## SENSITIVE VALUES ON THE OVERVIEW ARE MASKED, AND SHOW RECORDS NOTHING (ASVS 5.0.0 14.2.6)

The runtime reads `masking` off `GET /account-api/me` into
`common/web_mask.ts`, and `web_overview.ts` draws the directory block and
the *More about you* card through `WebMask.cell()`: a telephone number, a
home address, a date or place of birth, or a custom attribute marked
masked is dots and a Show button, which shows the person their own value at
once. Nothing is recorded: it is their own data (`common/CLAUDE.md`,
`sensitive_values.ts`). An editable masked box is behind Show too and is
posted unchanged while hidden.

## THE REALM'S CUSTOM ATTRIBUTES ON THE OVERVIEW (#700, 2026-11-04)

rcbj's ticket: the portal's account page shows a realm's custom attributes,
"with a per-attribute flag for whether the person sees each one and whether
they may edit it themselves (off by default)". The flags are the definition's
(`common/CLAUDE.md` 3co: `portalVisible`, `portalEditable`, editable implying
visible).

* **`GET /account-api/overview`'s `customAttributes`**:
  `[{ name, label, description, syntax, multi, values, editable }]`, one per
  definition with `portalVisible`, empty where the person has no entry. Drawn
  from the REGISTER and never by iterating the entry, the inetOrgPerson
  table's rule. `web_overview.ts`'s *More about you* card, not drawn when the
  list is empty.
* **`POST /account-api/attributes`** (mirrors `POST /portal/attributes`),
  `{ attribute, values }`: the values the attribute is to hold AFTERWARDS,
  so none clears it. The person is the token's subject; no username is
  taken. Refused for an undefined attribute (STS-PORTAL-0626), a hidden one
  (0627, 403) and a read-only one (0628, 403); values checked by the person
  editor's `checkCreateValues()` (0629 for a value or a count it refuses).
* **Written through the person editor**, `setLanguage()`'s way, one edit at
  a time with `via: 'the user portal'`, so its audit row, syntax check and
  the attribute policy's `editRefusal()` hold. **Adds before removes** for a
  multi-valued attribute, so replacing a required value is never an empty
  moment; emptying one outright is asked of `editRefusal()` before anything
  is written (STS-LDAP-0164, nothing changed). A single-valued one is one
  `set`. A refusal part-way records the editor's own code.
* **The form**: one box per held value, plus one empty box for a
  multi-valued attribute; a cleared box is no value. `tests/account_api.js`
  2c/2d hold that the form has its operation and sends only its fields;
  `tests/portal_custom_attributes.js` holds the rest.

## `/portal/applications`: THE ISSUANCE POLICY, ASKED ON SOMEBODY'S BEHALF (2026-09-06)

Every other page here is about the person. This one is about what the account
is FOR, and it is the first page in this service to put the application
registry and the issuance policy together and answer a question a person rather
than an operator would ask: *where will this identity provider actually sign me
in?*

### It asks `common/issuance_gate.js`, and that is the whole design

The same call the nine issuance sites make — the token endpoint, both SAML
profiles, WS-Federation, WS-Trust, the KDC. **The alternative was a second
implementation of the rule and it is the one thing this page must not be.**
Reading `appRequiredRole` off each entry and comparing it with
`roles.rolesOf()` would work today, would be shorter, and would be the first
thing to disagree with the enforcement the moment somebody edited the issuance
policy on `/admin/xacml/policies` — a page telling a person they may sign in to
something the token endpoint then refuses.

A process with no XACML family has no decider, `check()` answers allowed, and
the page lists everything with a sign-in family. That is the gate's own "a
smaller service rather than a broken one", read from the outside.

**It asks once per application PER DISTINCT ISSUANCE KIND**, not once per
application and not once per family. Per kind because `kind` becomes the XACML
`action-id`, and a policy that says something different about an ID Token from
what it says about a SAML assertion is a policy somebody may write. Not per
family because SAML 2.0 and SAML 1.1 both end in `issue-saml-assertion`, so
asking twice is asking one question twice and paying for it.

### It lists what the policy permits and names nothing it does not

The refused entries are COUNTED. That is the convention every enterprise
account portal follows and it is right here for a reason of this service's own:
the registry holds the applications of everybody who uses this identity
provider, and a page naming them all to any signed-in person would be an
application directory rather than an account page. What somebody is told is how
many there are and who decides — true, useful, and names nobody.

**It is not a security boundary and is not offered as one.** `/admin-api`
hands the whole registry to anybody holding an `admin:read` token — a
credential this service will mint for anybody who has the seeded client's
secret, which is a configuration value and not a person. This is a page choosing not to answer a question it was not asked, which
is a different thing from a page that could not.

### Five families count as a sign-in, and the ones left out are counted too

OAuth 2.0, OpenID Connect, SAML 2.0, SAML 1.1 and WS-Federation. **WS-Trust and
Kerberos are deliberately not among them**: both are real issuances the gate
decides, and neither is a person signing IN to an application in a browser,
which is the question this page asks. Shared Signals receivers, SCIM clients,
LDAP binders, SPIFFE workloads, OID4VP verifiers and mutual-TLS clients are not
sign-in destinations at all. Everything left out is counted at the foot of the
page rather than dropped silently.

DECLARED and OBSERVED families both count. An entry an operator created and
ticked SAML 2.0 on has never been seen; one signing people in for a month may
never have been declared anything. Either is an answer to "could I sign in to
this".

### It is a DRY RUN, and the gate has to be told

`preview: true` on the request, honoured in `xacml/xacml_role_pep.ts`. Nothing
is being issued — somebody is looking at a page — so the refusals must not be
written to the audit log as `xacml.issuance.refused` and must not be counted on
`/admin/xacml/monitor` as decisions this service made. Drawing this page for a
person with two permitted applications out of forty would otherwise write
thirty-eight refusal rows into a 5,000-event ring on every load, and read on
the monitor as a service refusing issuance constantly.

**That flag fixed something older than this page.** The console's own dry run at
`/admin/roles` had been writing those rows and moving those counters since it
was written, for issuances nobody had asked for. `issuance_gate.js` needed no
change at all: it passes the request through untouched.

### Each row LINKS to the application, and the link is declared rather than derived

Since 2026-09-10. The page listed the applications a person may sign in to and
gave them no way to reach any of them: a name and a client_id are not somewhere
you can go, and "where is Acme Expenses" is the first question a reader of this
list has.

The link is `appHomePageUrl` off the application's own entry — a registry
attribute added for this, written by hand, by the console, by `/admin-api`, or
by `register()` out of RFC 7591's `client_uri`. `common/applications.js`'s row
for it carries the argument; the half that matters here is that **it is stated
and is never computed from the redirect URIs already on the entry.** That was
the first implementation: take the ORIGIN of the first http(s) redirect URI.
It was rejected because a redirect URI is a CALLBACK — a browser sent to one
carrying none of the parameters it exists to receive gets an error from the
application rather than its front door — and because the origin above it is a
GUESS that is wrong for every application served under a path. **A page whose
links are right often enough that nobody checks them is worse than a page with
no links.**

**AN ENTRY WITH NO HOME PAGE IS DRAWN GREYED OUT AND STILL LISTED.** That is
the ordinary shape of an entry a protocol endpoint created — nothing in a
token request says where the application lives — so it is not an error and it
is not this person's to fix. The name stays the name and simply is not a way
in; the `title` says who can make it one, because a grey name with no
explanation reads as something broken. `linkedName()` is the whole of it.

**http OR https AND NOTHING ELSE**, checked where the value is written AND
again where it is read. Both are needed: the console form and
`POST /admin-api/applications/set` go through `updateApplication()`, and an
`ldapmodify` on TCP 389 goes through neither. The schemes are an ALLOWLIST
rather than a list of ones to avoid — this registry accepts an entry from a
dynamic client registration, so a scheme of somebody's choosing must not be
able to reach an attribute a signed-in person's page renders as an `href`.

### The name is not a launch button; the Sign in links beside it are (#426)

The name goes to the application's own front door and hands it nothing, which
is where a sign-in starts and is exactly what a person would type themselves.
**This heading said "still not a launch button, and that is a refusal rather
than a gap" until #426**, on the ground that this service implemented
identity-provider-initiated sign-on in none of the browser profiles. That was
already out of date — `/saml2/unsolicited` arrived with #189 and the OpenID
Connect Core section 4 link with #120 — and #426 made it a feature: a row
carries one **Sign in** link per protocol it can be started in
(`launches`, from `account_overview.ts`'s `launchableOf()`), each
`/launch/{app}?protocol=…`, the same URL the console shows on the
application's protocol sub-tab. A protocol is offered only where the issuance
policy's dry run permits its family, the application's identity-provider-
initiated switch is on (off by default), and there is somewhere registered to
send it. The OpenID Connect link went straight to the client's
`initiate_login_uri` before #426; it goes through the door now, which records
the launch and obeys the client's switch. `launch/CLAUDE.md` argues the door.

### It is paginated, and the cap is a setting since 2026-09-12

Twenty rows a page. The scan stops at `portal.applicationScanLimit` entries —
1,000 by default — and says when it bit, with the number in force: each entry
costs a policy evaluation per distinct kind, on the one thread that answers
every socket this service holds, which is the stall `common/CLAUDE.md`'s
worker-pool section is about. **This heading said "a guard rather than a setting"** on the
argument that a configuration row would be a knob nobody turns until the day
the page is already slow. The half about the page being slow still holds; what
it left out is the deployment whose registry is past a thousand on purpose,
which could not see its own applications at all short of editing the source.

**THERE IS NO `/admin-api` MIRROR, WHICH IS A DEPARTURE FROM THE STANDING
CONVENTION AND IS ARGUED RATHER THAN OVERLOOKED.** A console page gets a
management API resource in the same change; this is not a console page. The
answer is per-person, and `/admin-api` authenticates a CLIENT rather than a
person — so mirroring it would mean an endpoint that takes a username in a
parameter and answers about whoever is named, which is the exact A01 shape the
rule at the top of this file forbids. **The gate that arrived on 2026-09-09
does not change this and it is worth saying why**: what that gate establishes
is that the CALLER may administer this service, and the question this page
answers is about the SUBJECT — an identity nothing on the request may
nominate. A token is not a person. The feature is still
driven by a test, which is what the convention is for:
`tests/protocol/sts_portal_sessions.js` signs a real browser in and reads the
page.

### What the test asserts, and why the decisive one is a TRANSITION

A page that listed every application would pass "the permitted one is listed"
perfectly. So the assertion that means anything is that GRANTING A ROLE CHANGES
THE LIST: an application narrowed to a role is absent, the role is granted
through `/admin-api/roles/add-member`, and it appears. `xacml/CLAUDE.md` records
the sixteenth defect being exactly a guard that was never true and invisible to
every assertion about a value.

Mutation-tested by turning `roles.enforceIssuance` off, which makes the gate
allow everything: the narrowed application appears and the assertion fires.

The second one is about what is NOT recorded — the monitor's counters and the
audit log are read either side of one page load and must not move.

## `/portal/mfa`: THE FIRST PAGE HERE THAT HANDS SOMEBODY A CREDENTIAL (2026-09-10)

RFC 6238. Every other page in this portal takes a credential or reports on one;
this one MINTS a shared secret and shows it. The design follows from that.

### Two steps, and the first writes nothing

Pressing *Set up* mints a secret and holds it in memory (`totp.enrolmentTtlMinutes`,
per realm, like every other pending record in this service);
`common/credentials.ts` writes the attribute only when a code proves the app
really has it.

**An unconfirmed secret on somebody's entry would be a second factor they
cannot produce.** That is not a hypothetical: open this page, be interrupted,
come back tomorrow — a one-step enrolment has just locked somebody out of their
own account with a form they abandoned. It is the same shape of lockout
`removeKey()` refuses to create, caught before it exists rather than after.

### The QR code is an image this server drew, and the typed secret is not a fallback nobody sees

Until #568 (2026-10-12) `script-src 'none'` covered every page here except
`/portal/keys` (see below, 2026-09-10) and a few states of others the root
`CLAUDE.md`'s table listed, so a QR library running in the browser was never
available on this one — `common/totp.ts` renders an SVG and it arrives as
a `data:` URI, which `img-src 'self' data:` already allowed for the two OID4VC
offer pages.

The transcribable secret is drawn BESIDE it, in groups of four, with the
algorithm, digits and period written out, because scanning is impossible in
three ordinary situations: **the phone IS the browser showing this page**, the
desktop authenticator has no camera, and a `localhost` QR code photographed
from a screen still points at a host the phone cannot reach. The last is the
common case for a mock, which is why this is a first-class half of the page and
not a `<details>` underneath.

### The secret is on a page, which is exactly as dangerous as it sounds

Four things bound it, and they are the four to keep if this is ever reworked:

* `no-store`, like every page here;
* it is only ever drawn for the SIGNED-IN person — the rule at the top of this
  file, and it matters more on this endpoint than on any other, because a
  `username` read from the body would not be an information leak but a
  TAKEOVER: anybody signed in could enrol their own app as somebody else's
  second factor and then hold a factor for an account they do not own;
* **it stops being shown the moment it is confirmed** — the enrolled page
  reports that an app is set up and never the secret behind it, so a browser
  left open here does not become a standing copy of somebody's second factor;
* an unconfirmed secret expires.

### Enrolling again REPLACES, and the button says so

One secret per person, which is a fact about the protocol rather than a policy:
a six-digit code names no credential, so two secrets would mean trying both —
doubling what a guess can hit, and leaving RFC 6238 section 5.2's accept-once
rule with no answer to *which counter was spent*. Somebody who scans a second
code and leaves the first app configured has an authenticator that silently
stopped working, so the warning is on the button rather than in a note below it.

### `start` is a redirect and not a render

A rendered response to a POST is one the browser offers to re-submit, and
re-submitting `start` would mint a SECOND secret and invalidate the code the
person has just scanned. A wrong code, by contrast, REDRAWS THE SAME SECRET:
mistyping six digits is the ordinary case and re-scanning for a typo is the
reason nobody would finish this.

### It is the one page here that is `async`

Because drawing a QR code is. Worth a sentence rather than being left to be
noticed: `common/CLAUDE.md`'s worker-pool section lists exactly four
asynchronous call paths in this service and this is not one of them — the work
is a few hundred microseconds of squares, so it is awaited here rather than
handed to the pool.

### `manage-own` for all three actions, `start` included

Minting a secret and holding it is a change to how this person will sign in,
even though nothing reaches the directory until `confirm`. A deployment that
later lets a helpdesk role READ an account without changing it must not have the
enrolment door on the read side of that line.

## `/portal/keys`: ENROLLING A PASSKEY, AND A BACKUP FOR IT (2026-09-10; *Passkeys* since #470)

### A passkey carries no role (#1135, 2026-10-29)

**Until #1135 every key was enrolled in a ROLE** — `primary` (instead of a
password, passwordless) or `mfa` (a second step after it) — and both of this
directory's enrolment doors asked which: `/portal/keys` drew *How will you use
it?* with two radios, `/portal/activate` drew three (*no passkey*, *instead of
a password*, *as a second step*), and every key row said which it was, on the
row and again in *Details*. rcbj's decision on #1135: the question goes,
because a person who has never heard of a second factor cannot answer it, and
what they want is to register a passkey. **The REALM decides how a key is
used**, at the sign-in and for every key alike
(`webauthnPolicy.useAllowed()`, `authn/CLAUDE.md`); the person is asked
nothing about it. What this directory does about it:

* **`/portal/keys` asks nothing but the two calls to action** (and the lane,
  #643, where the realm offers two). The rows carry no role, *Details* has no
  *Used* row, and *Learn more* says the service decides. The view's
  `enrol.roles` became `enrol.allowed` — `webauthnPolicy.enrolmentAllowed()`,
  which `beginKeyEnrolment()` asks again at the door — and with it false the
  page says the realm accepts a passkey for no use. The note under the keys
  says whether a password alone signs the person in (`mfaRequired`), a fact
  about the account rather than about any key, and nothing for a person with
  no password.
* **`/portal/activate` asks "set a password", "register a passkey", or
  both**: one checkbox (`passkey`) where three radios were. With no password
  the passkey is the way in, passwordless — **where the realm lets a key be a
  first factor** (`useAllowed('primary')`); where it does not, the setup view
  says so (`passkeyAlone: false`, *a password is needed*) and a key-only POST
  is refused under `STS-PORTAL-0007`, the "no way in" code, with the realm's
  own reason. (Until #1135 that code's second branch refused a key enrolled
  as `mfa` with no password, because the person had SAID it was not a way
  in.) What the passkey will be on the key step and on *account ready* is
  stated from the facts (`secondStep`: a password set and a key allowed as a
  second step), never from a choice.
* **The old fields are still ACCEPTED and IGNORED**: `role` on
  `POST /account-api/keys`, and `key_role` on `POST /account-api/activation`,
  whose `primary` and `mfa` both mean "register a passkey" and `none` means
  not. Accepting them keeps a body written before #1135 from being refused.
  The protocol jobs are maintained here since #430. No answer carries `role`
  or `keyRole` any more; the
  activation views carry `passkey` and `secondStep`.
* **The audit rows are role-free**: *created a passkey*, *registered a passkey
  while activating*, and no `role` in any `detail`. The device link's
  ceremony row records `role: ''`, the row's `role` meaning the USE an
  assertion answered since #1135, and a link answers no sign-in step.

**THIS PAGE COULD NOT ENROL A KEY UNTIL THIS DAY**, and it said so in a
paragraph of its own:

> *A key is enrolled DURING A SIGN-IN — tick the security-key box at the
> sign-in screen, and the first use enrols — or when an activation link is
> spent. There is no enrol button here, because a WebAuthn ceremony belongs to
> a sign-in and this page is not one.*

**THE PREMISE IS FALSE.** A WebAuthn ceremony belongs to whoever is asking, and
a signed-in person registering a credential is the ORDINARY WebAuthn flow — it
is how every real relying party does it. What belongs to a sign-in is an
ASSERTION.

### What it cost was the backup

The sign-in screen's checkbox is enrol-on-first-use and is reserved for people
who hold NO second factor yet — correctly, because enrolling there for somebody
who already holds one is the bypass `authn/CLAUDE.md` argues. So there was
**exactly one key per person and no door to add another**: the multi-valued
attribute in `credentials.js`, the credential id WebAuthn puts on every
assertion and the `webauthn.maxKeysPerPerson` setting were all describing a
state nothing could create. A lost key meant an operator clearing it, which is a
support queue rather than a security control — and the other half of that
sentence is that the person holding one key had no way to prepare for it.

### Two steps, and `excludeCredentials` is the part that makes a backup a backup

`credentials.beginKeyEnrolment()` mints a challenge and holds it;
`confirmKeyEnrolment()` verifies what the browser produced and only then writes.
The KIND and the LANE are chosen at the start and carried, never read off the
answer — the POST at the far end is the browser's RESULT and says nothing about
what was asked for, which is the rule the sign-in ceremony already follows.
(A ROLE was carried the same way until #1135, when a key stopped having one.)

**The keys the person already holds go out with the options.** A conforming
authenticator that recognises one refuses rather than creating a second
credential, which stops the commonest way to get this wrong: pressing Add and
touching the key already plugged in. That produces a second row for one device —
a backup that is lost with the original, which is the exact failure the feature
is against. **This service checks again at the write**, because the list is a
request to the browser like every other ceremony option.

### The attestation is verified, and each key says what it proved (#105)

`confirmKeyEnrolment()` hands the verified ceremony to
`authn/webauthn_attestation.ts` before the credential id is claimed, so a
statement the realm's `webauthn.attestationPolicy` refuses is a refused
enrolment (400, the sentence on the page, the pending enrolment kept for another
try) and nothing is written. What an accepted statement proved is on the key
row — `attestation` — and this page draws it in the person's words
(`attestationText()`): the model the FIDO metadata names and "verified and
trusted", "verified" with no trusted root, "no attestation sent", or "not
verified" where the policy verified nothing. `authn/CLAUDE.md`, *The
attestation statement*, has the rest.

### The recovery codes' Copy button is a script, and the box beside it is the fallback (#224, 2026-10-06)

rcbj: "Right now, the user must select and copy the displayed text. The
resulting formatting is messed up." A fresh set is drawn as a grid, and a
selection across a CSS grid copies as whatever the browser makes of it. So
the card says the codes twice: the grid, to read, and a READ-ONLY BOX holding
them one per line, which a selection copies exactly as drawn. The **Copy all
codes** button writes that box to the clipboard, which no markup can, so the
one response that shows a fresh set (`sendCodesPage()`, the POST of
`generate-codes`) carries `script-src 'self'` for `/portal/copy.js` and nothing
else; every other state of `/portal/mfa` runs no script. With script blocked
the button stays hidden and the box is the whole mechanism. The script reads
only the box beside its button and sends nothing. rcbj asked for the same in
the admin console and then withdrew it: the console never shows a person's
codes (`admin-ui/web_users.ts`, the recovery codes block).

### It is the SEVENTH scripted page in this service and the first in this portal

It arrived 2026-09-10, in a directory whose own file said every page of it was
`script-src 'none'`. (History since #568, 2026-10-12: every portal page now
runs `/portal/portal.js` under `script-src 'self'`, and the ceremony is
`web_portal_webauthn.ts`'s; the argument below is why the page needed a
script at all.)

`app.js` sets `script-src 'none'` as the service-wide default and the rule is
that a page gets an exception only when it CANNOT work without one — several candidates have been
refused on it (the root `CLAUDE.md` lists them), `/authn/totp` among them, which sits next door to a scripted page
and still had to argue its own case.

**A WebAuthn ceremony is a browser API call.** There is no markup that invokes
`navigator.credentials.create()`, no form that produces an attestation object,
and no server-side substitute: the private key is generated inside the
authenticator and never leaves it. That is the same argument `/authn/webauthn`
was granted its exception on, made again rather than cited.

**It is the SAME SCRIPT and not a second one.** `/authn/webauthn.js` reads its
parameters off a `wa-data` element, so this page emits that element and points
at that URL — one implementation of the ceremony in the browser, and a second
copy would be a second place for the base64url handling to go wrong, which has
happened once in that file's history already. **That is not a precedent for
skipping the argument** — the argument above is why the page may have a script
at all; sharing the resource is only how. It is the one entry in the root
`CLAUDE.md`'s table of scripted pages that names a script already there.

**The relaxation goes through `app.contentSecurityPolicy()`** and never a
hand-written header, which is the root `CLAUDE.md`'s rule and the reason it
exists: that builder re-adds `frame-ancestors` and `base-uri` whatever the
caller asks for, and a header written here could lose the framing clause with
the page still working and the script still running. `sendKeysPage()` is used
for every response of both handlers, because a policy that changed between two
states of one page is a policy nobody can reason about.

**The real button is there and is labelled for a person.** With the script
blocked it posts a `finish` with no credential, and the handler answers *your
browser did not run the ceremony* — naming the one step that needs it and saying
the rest of the portal runs no script at all.

### The passkey page (#470, 2026-10-06)

rcbj asked for the passkey screens to follow the FIDO Alliance's passkey
management guidelines (passkeycentral.org, *combining all passkey types*).
What that changed, and why each piece is the way it is:

* **One heading, *Passkeys*, over two groups, in a person's words.** The
  groups are *passkeys on your devices* and *passkeys on security keys* —
  never "synced" and "device-bound". `credentials.keyGroup()` decides which:
  - **the backup eligibility flag first.** A synced passkey reached over
    hybrid is reported `cross-platform`, and it belongs with the devices.
  - **then the attachment.** Windows Hello is device-bound and still a
    device.
  - **then, for a key that recorded neither, its transports.**

  BE, BS and the transports were checked by `webauthn.js` and dropped until
  this change. `addKey()` keeps them now, and `noteKeyUsed()` keeps BS
  current, because BS can change after enrolment.
* **Each row shows:**
  - a server-drawn SVG icon. It is markup, not an image, so `img-src` is
    untouched;
  - the name, from `keyName()`: the label, else the default;
  - the provider;
  - Created and Last used. `lastUsedAt` was recorded and never drawn;
  - Rename and Remove;
  - a *Details* `<details>` with the algorithm, attestation, AAGUID,
    backup state and transports (and, until #1135, the key's role). This is a debugging service, so nothing
    technical was dropped, only folded.

  Rename is a `<details>` holding a form, so it needs no script.
* **The provider.**
  - **When a FIDO MDS BLOB is loaded, MDS alone names it** (rcbj, on the
    ticket): the description for the key's AAGUID.
  - Otherwise `authn/passkey_providers.ts`, a short hand-written table of
    credential managers, names it. The community list carries no licence,
    so it was not copied.
  - Which source answered is decided once, at enrolment (`keyProviderFor()`,
    asynchronous), and kept as `provider` and `providerSource`, because a
    page is drawn synchronously.
  - A name proves nothing, and nothing that decides reads it.
* **The two calls to action** are two submit buttons of one form, so the
  button pressed is the `kind`, with no script.
  - *Create a passkey* asks for a discoverable credential and HINTS
    `client-device`, then `hybrid`, with no attachment. That is how the
    2026-09-26 lesson (Linux Firefox refused a hard `platform`) survives.
  - *Use a security key* asks for `cross-platform` and hints `security-key`.
* **The name comes after the ceremony, not before.**
  - The box before it is gone.
  - A key defaults to its provider's name, else "Passkey" or "Security key".
  - ~~The success redirect carries `named=<credentialId>`, and the page opens
    that key's rename form at the top.~~ **Gone on 2026-10-28 (rcbj)**: the
    box at the top ("give your passkey a nickname", the rename form drawn
    open) said what the row's own Rename says and read as a second step.
    The finish lands on the plain page, the new key sits on its row under
    its default name, and it is renamed there like any other. `named` left
    the query, the view and `REFRESH_KEPT` with it; the two protocol jobs
    rename through the row's fold.
* **`POST /portal/rename-key`** follows `remove-key`'s A01 rule: the id comes
  from the body and is looked up among the session's own keys.
  `credentials.renameKey()` is the one writer, also used by
  `POST /admin-api/users/rename-key`. An empty name restores the default.
  It is audited, and sends no CAEP event, because a name is not a
  credential change.
* **The Signal API** (WebAuthn Level 3 section 5.1.10) runs in the same
  shared script, which reads a `wa-signal` element: all accepted credential
  ids, plus the display name, under the person's USER HANDLE (#474) — 64
  random bytes on their entry, unique to one entry in one realm. Until
  #474 the handle was the username, so the same username in two realms
  was one account to a credential manager and the element was drawn only
  where no other realm was defined. Now `signalBlock()` draws it for
  anybody holding a minted handle, and for nobody else: a person whose
  keys all predate #474 shares the old name handle across realms still.
  Every ceremony on this page creates the credential under the handle
  (`data-userid`, from the pending enrolment). The element is never drawn while a
  ceremony is armed, so the page loads one script tag. Every response of
  both handlers and of `remove-key` and `rename-key` goes through
  `sendKeysPage()`, so the script is allowed wherever the element is drawn.
* **Two lanes (#643, `webauthn.pqcAlongsideClassical`)**: while the realm
  offers both, the enrolment form carries a classical / post-quantum radio
  (`KeysPages.laneChoice()`, shared with the activation's setup form) and
  `POST /account-api/keys` `begin` takes `lane`, carried on the pending
  enrolment; the armed ceremony is that lane's handle, name
  (`<username>+ml-dsa` for the post-quantum lane), algorithms and exclude
  list. Each row's Details say its lane. **The Signal API is sent once per
  lane** — the view's `signals`, drawn as `#wa-signal` and `#wa-signal-pqc`,
  each with that lane's handle, name and ids only: one signal under the
  classical handle naming every key would tell the credential manager the
  post-quantum passkeys are unknown in that account. The post-quantum name
  says its algorithm (`<username>+ml-dsa-65`) once every post-quantum key
  uses one. `authn/CLAUDE.md` (*Two lanes*) argues the rest.
* **A post-quantum passkey required (#718)**: each row carries
  `postQuantumRefused`, from `passkeyPolicy.postQuantumRefusal()` asked of
  the key's algorithm under the person's selected profile — the same
  question the sign-in asks, so the page and the refusal cannot disagree —
  and the page draws `#passkey-post-quantum-refused` with
  `portal.keys.postQuantumRefused` (every base catalog; a warning, not a
  refusal, so it is translated as `syncedRefused` is). Under
  `registration-and-sign-in` the armed ceremony offers only ML-DSA and,
  with both lanes on, `lanes` is `["pqc"]`, so the page asks nothing and
  `begin`'s `classical` default becomes the post-quantum lane
  (`webauthnPolicy.enrolmentLane()`). `authn/CLAUDE.md` (*A post-quantum
  passkey required*) argues the rest.
* **The ceremony starts when the call to action is pressed (rcbj,
  2026-10-28).** Pressing *Create a passkey* or *Use a security key* used
  to draw a second form holding the same choice again — a *Create passkey*
  / *Register security key* button that ran the ceremony, and *My browser
  did not ask — tell me why* beside it. The press IS the request, so the
  armed page now carries `data-autostart` on `#wa-data` and
  `web_portal_webauthn.ts` runs `navigator.credentials.create()` as soon
  as it is drawn; the second button and the "did not ask" button are gone
  from this page, Cancel and the hidden ML-DSA guidance stay. A prompt the
  browser refuses or the person dismisses is posted as the finish's error,
  which abandons the enrolment and draws the two calls to action again
  with the browser's own words, as a refused ceremony always did. The
  activation's key step and the device link keep `#wa-go` and run on its
  click: each is one step of a longer form, where the press that armed the
  ceremony was not the person asking for the prompt. The device job
  (`sts_portal_device_webauthn.js`) waits for the nickname form a finished
  ceremony draws rather than clicking a button.
* **The classical retry (#944)**: the armed ceremony carries `fallback`
  (`asksPostQuantum`, `classical`, `retrying`), `#wa-data` carries it as
  `data-fallback`, and `KeysPages.fallback()` draws the guidance HIDDEN
  (`#wa-fallback`), shown by `web_portal_webauthn.ts` through
  `common/web_webauthn.ts`'s `offerFallback()` only after a registration
  that asked for ML-DSA fails. The failure is posted as the finish's
  `credential` — `{ error, capabilities }`, `capabilities` null where the
  platform reported none — and the answer is not drawn (#961). The account
  API leaves the enrolment and answers no `view` when that object has its
  own `capabilities` property and the fallback offers the classical begin;
  without the property, or when the fallback does not offer the retry, the
  enrolment is abandoned and the page redrawn (2026-09-26). The retry's
  form (`action` `begin`, the same kind and lane, `algorithms`
  `classical`) replaces the enrolment when it is pressed. `begin` asks
  `classicalRetryRefusal()` again (`STS-AUTHN-0420`, reason `algorithms`),
  and the pending record's `classicalOnly` holds the finish to the retry's
  list. (The portal's passkey Upgrade went with #1100: a classical passkey
  is upgraded at a sign-in, by the post-login activity.) The activation's
  and the
  device link's ceremonies draw no guidance, so a failure there is posted
  as before and abandoned. `authn/CLAUDE.md` (*The classical retry*) argues
  it.

`tests/passkey_management.js` holds the credential layer, and
`tests/protocol/sts_portal_backup_keys.js` holds the page over HTTP: the two
buttons, the groups, rename and Last used.

### It is held to the same two address rules as the sign-in screen (2026-09-12)

`authn.rpIdProblem()` refuses a ceremony whose configured `webauthn.rpId` does
not fit the host in product mode, and `authn.expectedOriginFor()` decides the
origin from `webauthn.allowedOrigins` where it is set. The `finish` action asks
both rather than `authn.originOf(base)`, so a key enrolled here and a key used
at `/authn/webauthn` are held to one answer. `authn/CLAUDE.md` argues them.

### `/portal/activate` runs the same ceremony (2026-10-01)

**Until this day the activation page's `key_role` radio enrolled nothing.**
Choosing *a security key instead of a password* spent the link, said "your
account is ready" and sent the person to the sign-in screen to enrol on first
use — which product mode refuses (`STS-AUTHN-0206`), so the only way through
was to go back and set a password. Reported by rcbj as exactly that.

The key is registered on the activation page now, between the password and the
authenticator app, as a `key` step: `beginKeyEnrolment()` with the `kind` the
first page chose (and, until #1135, the role) (`kindChoice()` is drawn there too), the ceremony
drawn by `activationKeyForm()`, `confirmKeyEnrolment()` on the POST. **What
authorises it is the activation link**, re-checked and claimed on that POST like
every other; the link is spent only when the activation FINISHES, so a key that
will not register leaves a usable link. Every failure draws a fresh ceremony
(`STS-PORTAL-0102`). A key that cannot be started is REFUSED where it was the
only way in (`STS-PORTAL-0101`) and skipped with a warning beside a password
(`STS-PORTAL-0100`), the authenticator app's rule. **It is a scripted page while
the step is drawn**, for this page's argument, through `sendKeysPage()`, with
the same resource and a real button under it — its own row in the root table.

## THE ACTIVATION FLOW LEARNED IT TOO, AND THE LINK IS STILL SPENT LAST

An authenticator is a CHECKBOX on `/portal/activate` and not a fourth radio
button, and that is the whole of what it says about itself: the radio group was
*what signs you in* and exactly one of its values could be true. A one-time code
is not one of those answers — it is a second factor beside whichever of them was
chosen — so it is an independent box, and the *at least one way in* rule
underneath is untouched. (Since #1135 the passkey is a checkbox too, because
registering one no longer says what it is for; see *A passkey carries no
role*.)

Ticking it costs a second POST, because a secret has to be shown and a code
typed back. **The link is not spent in between**, which is this directory's
existing rule reaching a case it did not have: somebody who ticks the box, sets
a password and then cannot find their phone still holds a usable link, and
opening it again with the box unticked completes the account. The over-HTTP job
asserts that by RE-OPENING the link rather than by reading a flag, because what
somebody in that state actually does is open the link a second time.

**`finishActivation()` is one function because there are several ways in now** —
a plain setup, a security key registered on a second POST, an authenticator
confirmed on a later one, and either that could not be started — and each has to spend the link, write the audit row
and draw the same page. Three copies of that is two chances for one of them to
leave a spent-looking link that still works.

**A refusal does not lose the activation.** If the enrolment cannot be started
at all — the mechanism is off, or product mode will not enrol for somebody with
no entry — the setup FINISHES with what was configured and says what did not
happen. Refusing the whole activation over an optional second factor would
strand somebody who has just set a perfectly good password.

## It is a separate application from the admin console

Not the shell, not the navigation, not the gate — and that is deliberate. The
console's `respond()` draws a sidebar of forty administrative pages and its gate
asks "does this person hold Admin Read", neither of which is anything somebody
managing their own account should meet.

**What they share is `authn.js`'s session STORE**, because there is one answer
in this service to "who is this browser" and a second would be the thing that
eventually disagrees.

**SINCE 2026-09-06 THEY DO NOT SHARE A SESSION, WHICH IS A SHARPER VERSION OF
THE SAME SENTENCE RATHER THAN A REVERSAL.** Both surfaces are relying parties
now, each with its own session and its own cookie, and both rows live in that
one store — told apart by `rpSurface`, the way an API session is told apart by
`credentialKey`. So signing in to the portal does not sign anybody in to the
console, which is what makes them two applications rather than one wearing two
paths; and there is still exactly one register of who is signed in, which is
what rule 3m asks for.

## THE RULE THAT MATTERS MORE THAN THE REST PUT TOGETHER

**No route here takes a username, an id or a DN from a query string or a body.**
Every page reads `sessionOf(req).user.username` and nothing else, so there is no
parameter for anybody to change.

That is OWASP A01 — broken access control, the top of the list — and the shape
it takes is nearly always the same: a handler that reads an identity from the
REQUEST instead of from the SESSION. The portal is exactly the kind of page that
grows one, because every route on it is about a person and the person's name is
right there in the URL of the page that linked to it.

`/portal/activate` is the single exception and it is not one: it takes a username
BECAUSE nobody is signed in, and what authorises it is the token, which is a
credential.

**`/portal/signals/receive` IS UNAUTHENTICATED TOO SINCE 2026-09-10 AND IS NOT
AN EXCEPTION EITHER, FOR A DIFFERENT REASON: IT TAKES NO IDENTITY AT ALL.** It
is this portal's Shared Signals receive endpoint, and what arrives is a signed
Security Event Token addressed to this portal, carrying the bearer token on
this portal's own stream — minted per start and given to nothing but this
service's own transmitter. Nothing in that request names a person whose page
anybody is about to be shown, so the rule above has nothing to bite on.
**It is also deliberately NOT rate limited**, which every credential endpoint
here is: a push is a machine delivering an event that has already happened, and
a limiter would silently drop somebody's account-disabled notice under load.

**`/portal/remove-key` is the case worth understanding**, because it takes an id
from the body and is still safe: `credentials.removeKey()` looks that id up
among **the caller's own keys**, so one belonging to somebody else matches
nothing. `tests/portal_access.js` asserts exactly that, in both directions — one
person cannot remove another's key, and can remove their own, so the refusal is
about whose key it is rather than the operation being broken for everybody.

**AND `/portal/signals` IS THE HARDEST CASE THIS RULE HAS MET (2026-09-10),
BECAUSE THE STORE BEHIND IT IS ABOUT EVERYBODY.** Every other page here reads
the signed-in person's own entry, which makes the rule easy to keep by
accident. This one reads a Shared Signals inbox: ONE stream delivers every CAEP
and RISC event in the realm to this portal, because a receiver is told about
the people it serves and there is exactly one of it. So the narrowing happens
on the way OUT — `listFor(..., { person })` — and the person is still composed
from the session and from nothing else, which is the rule holding rather than
bending.

**THE FILTER FAILS CLOSED, AND THAT IS THE PART TO KEEP.** An identifier
`isAbout()` cannot resolve to an account — a phone number, an opaque id this
service did not compose — is NOT a match. Showing one person another person's
account lockout is a disclosure; failing to show somebody one of their own is
an incomplete page. Those are not the same size of mistake, so the doubtful
case resolves to no, and the foot of the page says so out loud rather than
quietly hiding things. `tests/ssf_receivers.js` asserts the NEGATIVE in every
subject shape this service can compose — including RISC section 3.1's
`subject_type` spelling, which a filter reading only `format` would silently
hide every RISC signal behind.

**AND THERE IS NO CONTROL ON IT**, which is the same rule read from the other
end: a person may not clear the record of what was said about their own
account, so the Clear button is the console's and this page has none.

## The activation link is a credential and is treated as one

A user object arrives from `/admin-api` or SCIM with no way to authenticate.
Something has to let the person set one up, and that something **can complete an
account setup on its own** — no password needed, no second factor, nothing else
to guess. A leaked activation URL is an account takeover.

So: 32 bytes of `randomBytes`; **hashed at rest** with the same scrypt a password
uses (this directory has pages that print every attribute of every entry);
single use; time limited by `security.activationTtlMinutes`; rate limited at both
the GET and the POST; **shown once**, like the bootstrap password and a client
secret.

**IT IS SPENT WHEN THE SETUP FINISHES, NOT WHEN THE LINK IS OPENED.** A link
consumed on a GET would be burned by a browser prefetching it, by a corporate
mail scanner following it, or by the person reloading the page — and each of
those strands somebody with an account they cannot set up.

**IT DOES NOT SIGN ANYBODY IN.** Spending it lets somebody CREATE a credential
and nothing else; the last step of setup is to go and use it at the ordinary
sign-in screen. That is the difference between a setup link and a magic link,
and it is deliberate: a link that both proved identity and granted a session
would be a standing bypass of every mechanism the person is in the middle of
configuring.

**EVERY WAY IT CAN FAIL ANSWERS THE SAME SENTENCE.** Wrong token, expired token,
never issued and no such person are four different facts, and telling them apart
would let anybody with the page discover which usernames have an activation
outstanding.

## The combination that is refused, and why it is refused twice

A security key marked `mfa` is a SECOND factor — it is not a way to sign in by
itself. Choosing it with no password would finish setup with an account **nobody
can use, including its owner**.

That is refused in two places on purpose: at `/portal/activate`, where the
combination would be created, and in `credentials.removeKey()`, where it would
be arrived at later by removing the password. Same rule, both ends.

## Transaction replay protection (#2447)

`sendOnce()` asks `/account-api/transactions` for an identifier only when
the index loaded for this sign-in marks that call, and then sends
`Iya-Transaction-ID` on the call. The identifier is bound to the sign-on
session that received it and to the one operation it was created for. A
token from another sign-on session cannot redeem it, and neither can
another operation. Until that index is loaded, and for
every operation whose `transaction` is null, the call is unchanged. A
switch discards the map with the form table. Since #2491 the sensitive
account writes are marked (`account-api/CLAUDE.md`), so those forms ask
for an identifier, and a lost answer is asked about through its status
handle. `common/web_transactions.ts` reads the refusal's
`error` and does not translate the sentence.

## THE PORTAL IS AN OAUTH CLIENT OF THIS SERVICE — A PUBLIC ONE SINCE #568

It was a CONFIDENTIAL OpenID Connect relying party from 2026-09-06 to #568:
`sts-user-portal`, `private_key_jwt`, a back-channel code redemption by this
process and a session of its own in `sts_portal`. **It is a PUBLIC client
now**, signing in in the browser (`web_portal_runtime.ts`): the authorization
code flow with PKCE at the authorization server of the realm the portal was
opened in, `resource` that realm's `/account-api` (and its `/admin-api`,
for an owner's pages, since #607), back at
`/portal/callback` — a page the runtime draws, whose callback address the
shell registers on the client entry as the console's does
(`oidcRp.ensureSurfaceCallback()`: learnt in development, refused in product
unless registered). Every token is DPoP-bound (`sender_constraints.js`'s
DPOP_BOUND_PUBLIC_CLIENTS) and the client is exempt from FAPI's
confidential-client rule (`fapi.js`), the console's two arrangements.
Under a FAPI profile it also sends an OpenID `nonce` derived from its PKCE
verifier and refuses an ID Token without it, and under
`oauth2.fapiRequireMtls` it is let through DPoP-bound rather than refused for
having no client certificate (2026-10-12) — `oauth-oidc/CLAUDE.md`, 3cb,
*under a FAPI profile they sign in at all*.

What still holds from the relying-party years:

* **SINGLE SIGN-ON HAPPENS THROUGH THE PROTOCOL, NOT A SHARED COOKIE.** A person
  who signed in anywhere in this realm is answered by `/oauth2/authorize` with
  a code and types nothing — which is also how a console administrator reaches
  their portal now that the adoption is gone.
* **A PERSON WHO SIGNED IN ELSEWHERE IS NOT SILENTLY IN THEIR ACCOUNT PAGE**:
  the portal still has to run a flow, and its token is its own.
* **THE TOKEN DIES WITH THE SIGN-ON SESSION IT WAS ISSUED ON**
  (`STS-ACCOUNT-0008`), which is what the relying-party session's cascade did.

## THE CONSOLE-SESSION ADOPTION (2026-09-30) WAS DROPPED ON #568

It made a portal session from a live console session, because the console's
session outlived its sign-on session by renewing its own tokens and the
portal's code flow then met no sign-on session. Neither side holds a server
session any more: both are public clients whose tokens die with the sign-on
session they came from, so a console administrator following the account
menu's link meets a live sign-on session at `/oauth2/authorize` and is signed
in with no screen. rcbj's decision 4 on #568. `tests/portal_adopts_console.js`
went with it. **The link names the console's current username as
`login_hint`** (`admin-ui/web_shell.ts`). `route()` prefers that query over
`sts-portal-account`, passes it to `beginSignIn()` and strips it from the
address before the request. An empty value means no hint. A bookmark of
`/portal` that still holds a stale `sts-portal-account` is unchanged: that
name is still sent, and a name with no live session is still the sign-in
screen.

## Two sign-outs, and they are two different acts (2026-09-06)

**THE BUTTON IN THE CORNER OF EVERY PAGE** is a form posting to
`/portal/signout`, which the runtime answers (`PortalRuntime.signOut()`): it
forgets the tokens and sends the browser to `/logout`, which ends the sign-on
session — and with it every token issued on it, the portal's included, and
the console's. It has to reach the sign-on session for the reason it always
had: ending only the portal's own state would let the next visit sign straight
back in with nothing typed.

**THE BUTTON AT THE FOOT OF THE OVERVIEW IS STILL `POST /logout`**, the wider
act: every session and credential this identity holds in every protocol. Both
are drawn, each says which it is. That form is not the portal's, so the
runtime leaves it to the browser.

## Several accounts in one browser: one per tab, and the account menu (#561, 2026-10-19)

**The console's arrangement, and its reasoning is in `admin-ui/CLAUDE.md`
8c-iv**; what is the portal's own is here. With `authn.multipleAccounts` off
none of it is stored, sent or drawn: the header, the sign-in's record, the
authorization request and the sign-out's address are the bytes they were.

* **THE TAB'S ACCOUNT** is `{ sub, username }` in sessionStorage
  (`sts-portal-account`), written when `/account-api/me` is read and removed
  when the list says off, and sent as `login_hint` on every sign-in the
  runtime starts — a step-up's among them, so a step-up is of this tab's
  account — unless the page's own `login_hint` query names one, which
  `route()` prefers and then strips. `authorizeUrl()` copies a sign-in's
  extra parameters into the request as before, except the runtime's own
  (`expect`, `another`,
  `login_hint`: `OWN_EXTRAS`), which never leave the tab.
* **THE ACCOUNT MENU** (`PortalShell.accountMenu()`) is a `<details>` AFTER
  Sign out — `tests/portal_refresh.js` 6 holds Refresh and Sign out side by
  side — with a button per other signed-in account and *Sign in with
  another account*. Sign out goes to `/logout?login_hint=<username>`.
  **Since #751 its summary reads *Switch user*** and its panel is drawn with
  no other account signed in too (saying so, `portal.accounts.none`), ending
  on the line that the account the tab leaves stays signed in
  (`portal.accounts.kept`) — the console's group, for the console's reasons
  (`admin-ui/CLAUDE.md` 8c-iv). Off, still not drawn — and off is no
  longer the default: `authn.multipleAccounts` is on by default since
  2026-10-20 (rcbj, #751; `authn/CLAUDE.md`).
  `tests/protocol/sts_multi_account_tabs.js` 2a switches a real tab to bob
  and back to alice from it, nothing typed.
* **A SWITCH** asks over a form typed in, aborts what is in flight —
  `sendOnce()`, `ownerJson()` (the owner token's requests, #607) and the
  token requests — and discards `me`, the page for nobody's locale
  (`nobody`), the form table, the transaction map, the view, the flash,
  the owner token and its scopes, and the client's tokens and key; an
  answer for another subject than the one switched to is refused. **A switch whose sign-in
  cannot be started** (a pushed request the network refused) draws
  *Switching accounts failed* and keeps the tab's account, as the
  console's does (#731, `admin-ui/CLAUDE.md` 8c-iv,
  `tests/multi_account_concurrency_tabs.js` 2).
* **`/portal?accounts=another` IS HOW EVERY OTHER PAGE SIGNS IN AS ANOTHER
  ACCOUNT** (delivery step 6, `common/CLAUDE.md` 3cl). `/authn/login` is
  not a destination — it needs a pending sign-in — so the public pages'
  control links here, and `route()` turns the marker into the portal's own
  authorization request with `prompt=login` and no hint, after reading the
  list: with the setting off the marker is dropped from the address and
  the page is today's. The address is the portal's ADVERTISED one, which
  `GET /authn-api/accounts` answers as `anotherAccount`, because a page on
  another listener (#472) cannot work it out.
* **THE DEVICE PAGE SAYS WHICH ACCOUNT APPROVES** (`/portal/device`,
  `web_device.ts`'s `approvingAs()`). An approval is this tab's account's —
  the access token's subject, on the sign-on session it was issued on — and
  nothing else in the request is per account, so nothing acted as the wrong
  account; but RFC 8628 section 5.4's defence is showing the person what
  they authorize, and with two accounts signed in "you" is no longer
  obvious. So, with more than one live account in the browser's list, the
  request names the account it will be approved as (`device-as`,
  `portalDevice.request.as`); the page also shows every requested RFC 8707
  resource before approval. A
  `verification_uri_complete` opened in a new tab has no account of its own
  and signs in as any tab does: the picker where nothing chooses.
* **THE LIST IS FETCHED ONLY WHERE THE SHELL SAYS SO** (`data-sts-accounts`,
  `common/CLAUDE.md` 3cl `web_accounts.ts`).

## An act a sign-in interrupted is said to be unsent (2026-12-24, #3028)

An act answered `stepUp` sends the page's own window to sign in, and nothing
sends the act again. The page came back in silence, so an approval looked
given while it still waited; CIBA and GNAP approvals always did this. Every
act that leaves goes through `leaveInAct()` now, and the page says ONCE that
nothing was sent (`browser.notSentAct`, `#not-sent`). The mechanism is the
console's, `common/web_page_state.ts`; the portal adds no second one.

* **Only an act under way counts** (`pressedAct`, set by `submit()`). A
  step-up a link asked for, and a GET that met the end of the session after
  the act was done, lost nothing and say nothing.
* **The record belongs to the sign-in the page left for**: `beginSignIn()`
  drops it unless told `kept`, so a sign-in given up is not mentioned by the
  next one. Another person, realm or page is told nothing.
* **The button is named only while the page shows those words.**
* **A choice is put back only on the request it was made on, on both ways
  out** (a `stepUp`, and permission asked for with no window). The forms of
  requests that wait differ in their hidden ids alone, so `WebPageState`
  compares the form and not its place (`common/CLAUDE.md`); one that cannot be
  told to be the same stays as drawn, and the sentence says to check the page.

`tests/portal_not_sent.js`; in a browser, `sts_agent_e2e_approval.js`, and
`sts_agent_e2e_recurring.js` with `window.open` taken away.

## A Refresh button beside Sign out (2026-10-09, #538)

Every signed-in page draws **Refresh** to the left of Sign out
(`PortalShell.refreshForm()`): a GET form to the page's own path carrying only
the parameters a page reads to draw itself — `page`, `per`, `<list>Page`,
`stepup`, `gnapstepup`, `enrolled`, `named` (`PortalShell.REFRESH_KEPT`). The
runtime answers it by asking the page's operation again. **Nothing else is
carried**, for #538's reason: a parameter a link put on the URL
(`?user=<somebody>`) must never be drawn back into a signed-in page. A message
a write left is held in the runtime and drawn once, never on the URL, so there
is no `done` to carry or to drop.

## The smartphone layout: the column behind a Menu button (#2466, 2026-12-07)

rcbj: optimise the portal for a phone, lose nothing, choose by screen size,
and leave the desktop's look alone; the menu block was always at the top.
**The width decides, in the stylesheet, and nothing else** — `PHONE` in
`web_portal_kit.ts`, `(max-width:40rem)`, the same question
`WebCardCss.PHONE` asks for the card surfaces. No user agent is read and the
runtime never asks `matchMedia`.

* **The frame draws `PortalShell.menuToggle()`** at the top of `.side`, before
  the column's card (`NAV_CARD_ID`), closed, with `aria-controls` and
  `aria-expanded`. Outside the query `.navtoggle{display:none}` is the ONLY
  rule that names it — `tests/portal_phone_layout.js` 4 holds that — so a
  desktop draws the frame as it did; the bytes of the frame changed by the
  button and the card's id, which nothing else reads.
* **A BUTTON AND NOT A `<details>`**: a `<details>` cannot be held open by a
  media query, so a desktop could meet a closed one. The runtime's `onClick()`
  hands the click to `PortalShell.toggleMenu()`, which flips `navopen` on
  `.side`; a page drawn anew is drawn closed, which is what closes it after a
  link is followed.
* **On a phone** `.side` is sticky at the top on the page's colour, the card
  is hidden until `navopen`, then shown in place with the sections stacked
  (overriding `WebNavSections.narrowCss()`'s row, which still serves widths
  between 40rem and 52rem) and links a finger's height. The cards lose
  padding, the header's buttons shrink, the account menu's panel hangs from
  the row so it opens inside the screen, and `.main .card` scrolls sideways
  — Recent sign-ins is seven columns and two buttons a row, and dropping a
  column would lose a control.
* **The realm's banner and split header** keep their bleed to the screen's
  edge with the phone's smaller body padding (`:root[...]`, to outrank
  `BRAND_CSS`).

## `beginAuthentication()` and not a bare redirect

**THAT RULE IS NOW ONE LAYER DOWN AND STILL DECIDES THE SHAPE.** `oidc_rp.js`
sends the browser to `/oauth2/authorize`, and it is the AUTHORIZATION ENDPOINT
that calls `beginAuthentication()` — so the reason below is why the flow works
at all rather than why this file redirects where it does.

`requireSignIn()` used to send an unauthenticated visitor through
`authn.beginAuthentication()`, exactly as `saml2_sso.ts` and `consent_screen.js`
do. This was a plain `303` to `/authn/login` at first **and it does not work**:
that endpoint draws a form for a PENDING AUTHENTICATION RECORD, and a POST
naming no record is answered `This sign-in form has expired`. The portal is not a
protocol, but it needs a session the same way one does.

`returnTo` is a path on this service, which that function requires and refuses
anything else — so the portal cannot be turned into an open redirect.

### AND THE ACCOUNT-READY PAGE BROKE THAT RULE ON THE SAME DAY IT WAS WRITTEN

Reported by rcbj: follow an activation link, set a password, press **Sign in**,
and get

> `invalid_request` — There is no sign-in waiting under that id, or it has
> expired. Start the request again from the application that sent you here.

The section above is the whole explanation, and the file it is written in is the
file that got it wrong: `POST /portal/activate` ended by linking to
`authn.LOGIN_PATH`. **Nothing was broken except one `href`** — the password was
set, the link was spent, the audit row was written — which is why it survived
being written directly under an argument saying it could not work, and why the
guard for it had to be an over-HTTP job (`tests/protocol/sts_portal_sessions.js`)
rather than anything in process.

**It links to `/portal` now, and the destination is the argument.** That page
has no session either, so `requireSignIn()` mints the pending record and the
browser arrives at the same screen with something behind it. Two properties:

* **The record is minted when the link is PRESSED.** Calling
  `beginAuthentication()` while rendering the account-ready page would work and
  would then expire — somebody who reads a page before clicking would meet the
  very error this replaces.
* **They land on their own account page**, which is the only destination this
  service can name: an activation link belongs to no application and there is no
  flow in progress to resume.

**BOTH BRANCHES NOW GO TO THE SAME ADDRESS**, and what differs is prose. The
`key_role !== 'none'` branch (a passkey asked for, since #1135) already went to `/portal` — for the enrolment
reason — so the bug was only ever in the *no key* branch, which is the ordinary
one. That asymmetry is worth noticing: the rarer path was right and the common
path was wrong, so the flow most people take was the one that failed.

**AND THE SAME MISTAKE WAS IN TWO OTHER FILES**, found by looking for it rather
than by being told: the federation index's *The sign-in screen* link
(`federation/federation_sp.ts`) and the admin console's 401 for a form posted
with an expired session (`admin-ui/admin.ts`, whose link was ALSO swallowed into
a `<details>` summary and so was not clickable at all). The rule read off all
three: **`/authn/login` is never a destination — link to a page that STARTS a
sign-in, and let it mint the record.**

## The OWASP controls, and where each lives

| | Control | Where |
|---|---|---|
| A01 | identity from the token, never the request | `account-api/account_api.ts`, this directory, and the test files at three layers — see below |
| A02 | scrypt for passwords, activation token hashed | `common/credentials.ts`, `common/crypto.js` |
| A03 | every value through `esc()`; no SQL built from input anywhere | this directory |
| A04 | rate limiting on activation, sign-in and password change | `common/websecurity.ts` |
| A05 | the CSP `app.js` sets on every response | `common/app.js` |
| A07 | a DPoP-bound token on every request (CSRF tokens until #568), the previous session ended on sign-in, no message distinguishing "no such person" from "wrong credential" | `account-api/account_api.ts`, `authn/authn.ts` |
| A09 | every act audited | `common/audit.js` |

**Changing a password requires the current one even though the person is signed
in.** A browser left open on a shared machine must not be an account takeover
with no credential needed. In development mode `verify()` accepts anything, so
it is a formality there — which is correct: development checks no password
anywhere, and a portal that was the one exception would be a surprise rather
than a control.


## A01 IS ASSERTED AT THREE LAYERS AND NEEDS ALL THREE (2026-09-06)

The rule this directory is built on — *no route takes a username, an id or a DN
from a query string or a body* — is checked by three files, and none of them
implies another. Naming only one of them, which the table above did until this
date, invites somebody to think the claim is covered when the layer they are
about to change is not.

| File | Layer | What it could not see |
|---|---|---|
| `tests/portal_access.js` | the CREDENTIAL layer: `credentials.removeKey()` looks an id up among the caller's OWN keys | a route that never reaches that function |
| `tests/access_policy.js` | the POLICY layer: the XACML `access-control` document denies a subject who is not the owner | a handler that hands the PDP the wrong subject |
| `tests/protocol/sts_portal_sessions.js` | the ROUTE, over HTTP, with two real signed-in browsers | nothing above it — this is the one that sends a request |

**THE THIRD ONE EXISTS BECAUSE THE FIRST TWO NEVER SEND A REQUEST**, and that is
not a theoretical gap. It was mutation-tested by making `/portal/password` read
`username` from the body — the exact bug this directory's rule exists to prevent
— and the response still rendered the CALLER'S OWN account while the write went
to the person they had named. Every page-level assertion passed. What caught it
was reading `GET /admin-api/audit` back and checking the ACTOR on the
`portal.password.changed` row.

**So the rule for a new portal route is: a rendered page proves the page, and
only the audit row proves the write.** If a handler changes something, assert
who it was attributed to and not merely what came back.

**`/portal/mfa` HAS ONE OF ITS OWN TOO** (`tests/protocol/sts_portal_totp.js`,
section 3), and on this page the rule protects something sharper than a leak:
enrolling for somebody else would leave the attacker HOLDING that account's
second factor. The decisive assertion is not that the page came back with the
caller's own name on it — it is that the OWNER'S STORED ENROLMENT INSTANT DID
NOT CHANGE, read back through `/admin-api/mfa`. A handler that read a username
from the body renders the caller's own page perfectly and writes to somebody
else, which is the defect that shape of assertion exists to catch.

**AND A NEW PAGE IS A NEW PLACE THE RULE HAS TO BE CHECKED**, which is why
`/portal/applications` got an A01 assertion of its own rather than inheriting
section 3's. That section drives `/portal`; a page added later is a page whose
handler nobody has yet looked at. The check is the same shape — the other
person's name in every parameter this page could plausibly have read, and the
page must be drawn for the session's own person and must not name theirs.

---

## `/portal/signals`: THIS PORTAL IS A SHARED SIGNALS RECEIVER (2026-09-10)

A person's own security activity: what this identity provider has SAID about
their sessions and their account, to this portal, over OpenID CAEP and RISC.
`ssf/ssf_receivers.ts` holds the design, `ssf/CLAUDE.md` argues it, and the A01
half is above. Three things belong here.

**IT IS UNDER *Your account* AND NOT UNDER *How I sign in*.** That section
holds the CREDENTIALS on this person's entry, one page each, and every page in
it is a control — a password form, a key list, an authenticator enrolment. This
is not a control and not about a credential: it is a RECORD, and a reader
arrives at it asking what happened rather than asking to change something.

**IT IS A RECORD AND SAYS SO, INCLUDING THAT THE ACCOUNT'S OWNER CANNOT EMPTY
IT.** A list of what was said about an account would be worth nothing if the
person it is about could clear it, so there is no Clear here — the console has
one, for its own inbox. The page says that in as many words rather than simply
lacking the button, because a missing control reads as an oversight.

**IT NEEDED NO SCRIPT AND HAD NONE, SO THE CLAIM THIS FILE THEN MADE ABOUT
`script-src 'none'` WAS UNCHANGED BY IT.** `/portal/keys` was still the only
exception in this directory (until #568, 2026-10-12, made every portal page
the static shell under `script-src 'self'`). A list of events with a `<details>` per payload is
markup; the argument that page was granted its exception on — a WebAuthn
ceremony is a browser API call and there is no server-side substitute — does
not apply here and was not reached for.

**WHAT IT DELIBERATELY DOES NOT DO IS EXPLAIN THE PROTOCOL.** The wording is a
person's rather than an operator's: where `status().why` would tell an
administrator that `ssf.pushDelivery` is off, this page says the portal is not
currently being told about everything and points at the console — because
somebody reading their own account page cannot change any of those settings and
naming them would be an error message addressed to the wrong reader.

## THE RECOVERY CODES ON `/portal/mfa`, AND THE ONE PLACE IN THIS SERVICE A SET IS EVER SHOWN (2026-09-10)

A card on the authenticator page rather than a page of its own. The console's
filing rule reads the same way here — where a page goes is decided by the
QUESTION it answers — and this answers *how do I get in when my second factor is
not to hand*, which is a sentence about the second factor.

### There is no button that issues a set, and that is the shape of the feature

**THIS SECTION REVERSED ON 2026-09-11.** It read: *a set is created by
`common/credentials.ts` at the moment a second factor is enrolled, once, and
there is no door here or anywhere else that creates one on request — a recovery
mechanism a person has to remember to ask for produces exactly the population it
exists to protect, one person at a time.* That argument is still true and the
cost of dropping it is paid rather than denied; `common/CLAUDE.md` carries it.

A set is GENERATED HERE, by the person, when they ask to see one. Three states
and the middle one is the whole design:

1. **no set** — a prompt, loud where they already hold a second factor, because
   that is the population the automatic issue used to protect and asking is all
   that is left of it;
2. **shown and not yet confirmed** — the codes, and one button. **Nothing is
   stored**, and the page says so in those words: what is on the screen is not
   a credential and works nowhere until *I have saved these codes* is pressed.
   Somebody who writes them down and closes the tab has changed nothing;
3. **confirmed** — counts, and a Replace control that says what replacing costs
   before it is pressed.

### They are shown ONCE, on a POST, and nothing can show them again

**They are not recoverable any more** — hashed with scrypt, the same form
`userPassword` is stored in — so this page cannot show a stored set and neither
can anything else. The *Show my recovery codes* control is gone with the
read-back it named.

What is unchanged is that the one moment they ARE shown is a POST. A GET that
rendered them would put a live credential in a browser history entry, on the back button,
and on the screen of anybody who reloads a page somebody left open; `no-store`
bounds the caches and bounds none of that.

So the list appears exactly ONCE, on the response to the POST that generated
it. There is no second occasion, which is the whole difference hashing made.

## THE OVERVIEW SHOWS THE PERSON'S DIRECTORY ENTRY (2026-09-11)

The *You* section answers *what does this identity provider know about you*,
and until this it answered out of the SESSION: a username, a subject, and
whichever of `email` and `name` the sign-in happened to carry. It draws all
fifty standard inetOrgPerson attributes now, grouped by the three object
classes every person here is filed under, with the LDAP name and the RFC under
every value.

### It draws a FIXED LIST and never the entry, which is the whole design

`common/inetorgperson.ts` is the list and this page is a reader of it.
Iterating the stored attributes instead would have been shorter and is the one
thing this section must not do: **an entry in this directory carries whatever
anybody put on it**, and this service writes four `sts`-prefixed CREDENTIALS
onto that same object. A page that printed the entry would print a TOTP shared
secret the day somebody enrolled an authenticator. That file's header carries
the argument; `tests/protocol/sts_portal_directory_attributes.js` is where it
is held, and every other assertion in that job passes against the wrong
implementation.

### The identity is the session's, and this is the newest place that could have gone wrong

`entryFor()` takes the SESSION rather than a name — there is no call shape in
which a caller supplies a string — because it is the one function in this
application that reads a directory entry, and a `username` reaching it from a
request would be every attribute of anybody's account, to anybody signed in.
The A01 rule at the top of this file has a new reader and the job drives the
attempt.

### The directory arrives through a SLOT, and it is the first this application has offered

`portal.setDirectory()`, filled by `ldap/ldap_server.js` at its require time.
Rule 3e's test answers yes both ways round: this module is at 8a and that one
at 21, so a require from here would register every `/ldap` route and the eight
`/admin/ldap/*` console pages ahead of the authorization server and the
console, and a require the other way would move every `/portal` route behind
the management API.

It carries ONE function and is validated whole. **A process without it is a
smaller portal rather than a broken one**: the section falls back to the two
facts the session carries and says on the page that it is doing so — and those
two are drawn THERE rather than in the table above, which is the half of the
fallback that is easy to get wrong. `email` and `name` used to be rows in that
table; they moved into this block as `mail` and `cn`, so a process with no
directory would otherwise have shown LESS than it did before the feature that
was meant to show more.

### The empty ones are drawn too, behind a `<details>`

Fifty attributes where a typical person holds six would be a wall of nothing,
and showing only what is set would answer *what does this provider know about
me* without ever saying what it COULD know — which on a service that exists to
be explored is the more useful half. So the set ones are drawn plainly and the
rest are one fold per class.

**`<details>` is MARKUP and not script**, which is why it is available at all:
every page of this portal but `/portal/keys` was `script-src 'none'` until #568
(2026-10-12), and the console made exactly this argument for its own collapsible prose. There is no collapse-all and there
will not be one.

### Nothing here can be edited

These attributes are written by an operator, by SCIM, or over LDAP. This portal
changes how somebody AUTHENTICATES and not what the directory records about
them, and the page says so rather than leaving a reader to wonder where the
form is. **Most of them cannot be written through `/admin/users/new` either** —
that form checks against `oid4vc/vc_claims.ts`'s catalogue, which is
twenty-seven claim-bearing attributes rather than this schema's fifty — so
`departmentNumber` and `roomNumber` reach an entry over SCIM or LDAP or not at
all.

## `/portal/signing-key`: THE SECOND PAGE HERE THAT HANDS SOMEBODY A CREDENTIAL (2026-09-12)

A person issues themselves an **RFC 7523 signing key pair** — the same act
`/admin/pki` performs for an operator, through the same two functions
(`pki.issueSigningKeyPair()` and `personAssertions.write()`), writing the same
`stsAssertion*` attributes onto the same entry. What is new is who presses the
button.

**AND SINCE 2026-09-13 AN RFC 7522 ONE BESIDE IT.** The page draws a card per
profile from `SIGNING_KEY_PROFILES`, each with its own Generate and its own
Take off posting a hidden `purpose` (`jwt` or `saml`; absent means `jwt`, which
is what the form posted before, and anything else is refused at the form's
shape). The SAML key pair lands on `stsSamlAssertion*` — the set
`/admin/users?user=` manages — and the two never cross: neither key signs for
the other profile, and taking one off leaves the other working. The one-time
card says what to do with the key it holds — claims and a `kid` for a JWT, an
`<Issuer>`, `<Subject>`, audience and certificate thumbprint for a SAML
assertion. **Three things are shared rather than doubled**: the rate limit
(a key generation costs the same CPU either way), `pki.personSelfService`, and
the error codes, none of which named a profile. The nav label is *Signing
keys*. `tests/protocol/sts_portal_signing_key.js` section 8 is the proof, and
its SAN check exists because a JWT leaf written onto the SAML attributes
verifies exactly like a SAML one — the certificate's subjectAltName is the only
place the difference shows; five mutants, all caught, that one only after the
check was added.

**WHAT A GENERATE ANSWERS IS DRAWN IN THE CARD WHOSE BUTTON MADE IT, AND THE
FILES IN THE CERTIFICATE'S ROW (#671, 2026-11-03).** It was a card of its own
at the top of the page, three cards above the TLS client certificate's
Generate: rcbj pressed Generate, saw the bottom of the page drawn again with
nothing new on it, and reported that nothing was downloaded. Now all three
cards answer the SAME TWO FILES (`view.fresh.files.key`, the private key as
unencrypted PKCS#8 PEM, and `.chain`, the leaf and its issuers), drawn as
download links in the certificate's row — a signing key's *Certificate* row,
the TLS certificate's row in the list — tinted (`tr.fresh-row`), with what to
do with them in a `.fresh` block under the table. The runtime scrolls that
row's table to the top of the window (`showFresh()`). **No private key is
printed on the page any more**, and **the TLS card asks for no file password
and answers no `.p12`** (rcbj's decision, the same day): a browser cannot
import what the portal hands out, and that was accepted for three cards that
work alike. The console's issue still answers a password-protected `.p12`
(`tlsClient.bundle()`); the portal's is `tlsClient.pemFiles()`.

**IT IS THE SAME ACT AND NOT A SECOND IMPLEMENTATION**, which is the whole
reason this page requires `common/pki.js` and `common/person_assertions.js`
rather than calling `/admin-api`. One write path onto a person's entry, whoever
asked: a second one here would be a second answer to *what is on that entry
after an issue*, and the two would agree right up until one of them grew an
attribute.

### What makes it allowable at all

This portal hands out a credential on `/portal/mfa` already, and the bar is the
same one: **it hands a signed-in person a credential for the account they are
signed in to.** The key's entire authority is *this is me* —
`assertion_grant.js` refuses an assertion signed with it that names anybody else
as `sub`, on the registered key and on a certificate presented in `x5c` alike,
and `common/CLAUDE.md`'s rule 3ab argues that refusal at length.

**Without that refusal this page could not exist.** A self-service button that
minted a key able to assert about ANYBODY would hand every person who can sign
in a token as every other person — which is why the rule is enforced in the
grant rather than on the page: a check the page performed would be a check the
`/admin-api` door did not.

### The private key is offered once, and `generate` therefore RENDERS

Every other write here answers 303 with a message on the query string. This one
cannot, for the reason `generate-codes` on `/portal/mfa` cannot: **a redirect
has nowhere to put a credential**, and a query string writes it into a browser
history entry, this service's own access log and every proxy log between here
and the person.

**AND THERE IS NO SECOND CHANCE AT IT.** The key is sealed on the entry and
nothing in this service opens it again — not this page, not `/admin/pki`, not
`/admin-api`. The page says so at the moment it offers it, and *generate again*
is the only answer to having lost it. That is the same position the recovery
codes reached from the other direction, and `tests/protocol/sts_portal_signing_key.js`
asserts it by fetching the page a second time and looking for a PEM block, or a
key download, that must not be there. **Since #671 it is a download, not a
printed block** (above).

### What it deliberately does not ask

No lifetime field, no algorithm field and **no name field**. The first two are
the deployment's answers (`pki.leafLifetimeDays`, and the Issuing CA's own
algorithm) and a person choosing an RSA modulus on their account page is a
question nobody wants asked. The third is this directory's rule: a `username`
in that body would let anybody signed in write a key pair onto somebody else's
entry, which is a takeover rather than a leak. The job above posts somebody
else's name in three plausible parameters and then checks that person's entry
through `/admin-api`.

### Two things this page does that no other page here does

**IT IS RATE LIMITED ON A COST RATHER THAN ON A GUESS.** Every other limiter in
this service counts attempts at something secret — a password, a code, an
activation token. This one counts key generations, because an RSA key pair is
hundreds of milliseconds of CPU in a process that answers six socket families
on one thread. The limit is passed explicitly rather than taken from the shared
default, because what is being protected is the SERVICE and not the account.

**IT WAS THE LITERAL FIVE FOR BOTH BUCKETS UNTIL 2026-09-12**, which made the
ADDRESS bucket five key generations a window for everybody behind one NAT or
proxy. It is `pki.personSelfServicePerIdentity` and
`pki.personSelfServicePerAddress` now, both five by default, passed to
`websecurity.attempt()` as `{ identity, address }` — which that function learnt
to accept beside a bare number, a member left out falling back to the shared
setting for its bucket. `tests/scan_and_rate_limits.js` pins it.

**AND IT HAS AN OFF SWITCH, WHICH `/portal/password` AND `/portal/keys` DO
NOT.** `pki.personSelfService`, on by default, checked at the DOOR as well as
on the page — `authn.js`'s rule about the anonymous button, read again: the page
is markup and the handler is the door, so a form posted by hand while the
setting is off must issue nothing. **Turning it off takes nobody's key away**,
which is the TOTP row's contract (it was `totp.enabled`) word for word: a key
already on an entry goes
on verifying, and what stops is new ones *from the portal* — an operator issuing
from `/admin/pki` is unaffected, which is the point of having the switch.

### Where it is filed, and the argument that was refused

Under **How I sign in**, whose own description is *the credentials on your own
entry, one page each*. The argument for *Your account* — that this key never
signs anybody IN, since there is no browser session at the end of it — was
considered and refused: it is an argument about the section's TITLE rather than
about what the section holds, and moving the heading's meaning to fit one page
would misfile the other three.

### SEVERAL KEY PAIRS PER CARD, REVOKED ROW BY ROW (#1290, 2026-11-03)

rcbj asked for the two signing-key cards to work like the TLS card. Each now
LISTS every key pair the person holds (`view.profiles[].held.keys`, newest
first, each with its `handle`, label, state and certificate), with a *Revoke*
form on each valid row (`action: 'revoke'`, `handle`, `reason`
`cessationOfOperation` or `keyCompromise`) and a *Generate* that ADDS one under
an optional label. **Take off and its `remove` act are gone**: revoking puts
the certificate on the CRL, which take-off never did. At
`pki.personSigningKeyMax` valid key pairs (`profiles[].atCap`) the Generate form
is replaced by a folded note, and the act is refused before a key is generated
(`STS-PKI-0223`). The new key pair's row carries the two downloads
(`view.fresh.handle` names it), as the TLS card's new row does.
`common/CLAUDE.md` 3ab, continued, argues the storage.

### THE KEY-ALGORITHM CHOICE IS NAMED, NEVER AN ID (#2713, 2026-12-12)

#2694 gave both key-pair cards a key-algorithm select, and it drew the bare
ids. Each profile now carries `keyAlgChoices` — `{ id, name, family }`, the
name the registry's label (what the console's leaf form draws) and the family
`pki.signingKeyFamily()`'s TOKEN — and `defaultKeyAlg`,
`pki.defaultSigningKeyAlg()`, the one copy of what `issueSigningKeyPair()`
issues for an empty `key_alg`. The page words the family from its catalog
(`signingKey.keyFamily.<token>`, the static-surface rule: the API stays
language-free) and names the default on the first choice
(`signingKey.keyCaNamed`). **A new family token owes a word in every full
portal catalog**; `tests/portal_key_algorithm_labels.js` fails otherwise, and
also holds the classification against its own reading of the ids. ML-KEM is
left out of the offer, since it signs nothing; the console's application
forms keep it, for an encryption certificate. **The `generate` act holds
`key_alg` to the same list** and refuses anything else 400 `STS-PORTAL-0643`
before the lock, the cap and the rate limit, so nothing is generated; the
check is here and not in `issueSigningKeyPair()`, which the console issues
encryption certificates through.

## A TLS CLIENT CERTIFICATE, THE THIRD CARD ON `/portal/signing-key` (2026-09-13)

Asked for by rcbj beside the RFC 7523 and RFC 7522 key pairs: a person generates
a TLS client certificate that maps to their identity. Since #671 (2026-11-03)
the portal hands out PEM files only, which a browser cannot import; the
console's issue still answers a `.p12`. `common/tls_client_certificates.js` issues, packages and revokes;
`common/CLAUDE.md` 3ag argues the gate that makes trusting the
service Root safe, and `tls/CLAUDE.md` what a presented certificate is worth.
What is this page's:

* **THE DOWNLOAD IS THE RESPONSE TO THE POST.** `generate-tls-client` answers
  two `data:` links carrying `download`, the unencrypted `-key.pem` and the
  `-chain.pem`, drawn in the new certificate's row (#671) — the console keytab
  page's arrangement, which was the only way a file left a page with
  `script-src 'none'`; the static portal (#568) kept it. Nothing keeps the
  private key; the page says so, and a `curl` line under the list says how to
  present the files.
* **NO FILE PASSWORD AND NO `.p12` SINCE #671** (rcbj, 2026-11-03). The
  password was typed twice and a mismatch was 400 `STS-PORTAL-0040`, now
  retired with the field: a body still carrying `p12_password` is refused at
  the form's shape.
* **IT SHARES THE PAGE'S SAFEGUARDS RATHER THAN GROWING ITS OWN**:
  `pki.personSelfService`, the two self-service rate limits (an RSA key
  generation costs the same CPU whatever it certifies), the CSRF token. The one
  number of its own is the cap, `pki.personTlsClientCertificateMax`, counting
  valid certificates only.
* **A LIST WITH A REVOKE PER VALID ROW**, and the serial in that form is looked
  up among the signed-in person's own certificates, so another person naming it
  gets 400 `STS-PKI-0171` — `/portal/remove-key`'s arrangement. Revoking is real
  revocation (the CRL, OCSP, and every door that reads a certificate refusing
  it), with two reasons a person
  can honestly give: `cessationOfOperation` and `keyCompromise`.
* **NOTHING IS PACKAGED, SO NOTHING CAN FAIL BETWEEN THE ISSUE AND THE
  ANSWER** (#671). A packaging failure used to revoke the certificate at once
  (`STS-PORTAL-0042`, now retired): the key and the chain are answered as the
  issue handed them over (`tlsClient.pemFiles()`).
* **WHERE IT WORKS IS ONE ADDRESS SINCE 2026-09-16**, and the card says so:
  `GET /tls/sign-in` on the host the page was reached at. It named two — the
  8443 and 9443 listeners, built from `tls.port` and `tls.mutualPort`, because
  this module is required long before `tls/tls_server.js` and could not ask for
  the bound ports without moving routes — and both listeners and both settings
  were deleted. `tlsListenerUrls()` now builds the address from the page's
  `base` (`helpers.baseUrlOf(req)`), so it needs no setting and no require and
  honours `global.publicBaseUrl` and the realm prefix. **The same commit
  deleted the signing-key half of this page with it** — `SIGNING_KEY_PROFILES`,
  `signingKeyProfile()`, `heldProfile()`, `freshInstructions()`,
  `profileCard()` — and took a `req` its callers never passed, so every
  `GET /portal/signing-key` answered 500 and the card said `localhost`; both
  were restored on 2026-09-16, and `sts_portal_signing_key` is what caught it.
  **The card also stopped promising a port that REQUIRES a certificate**: the
  main port asks every connection for one and requires none, so it is the
  browser that decides to send it.

**NO `/admin-api` MIRROR**, for this page's standing reason: the answer is
per-person. An operator revokes one on `/admin/pki`'s revocation pane, where it
is listed like every other leaf of the `tls-client` authority.
`tests/protocol/sts_portal_signing_key.js` section 9 is the over-HTTP half; the
handshake was `tests/tls_client_certificates.js` in process, because no launcher
published 9443 to a job — **a certificate now arrives on the port every job
already uses**, which is the deletion's one gift to this page.

## THE SIGN-IN CAN BE REFUSED FOR A SECOND REASON, AND THE 503 SAYS WHICH (2026-09-12)

`oidcRp.beginSignIn()` used to fail for one reason — `sts-user-portal` gone or
without a secret — and the page said *which is what has happened*. In product
mode it can also refuse because this portal is being reached at an address that
entry does not carry as a redirect URI, which `common/oidc_rp.ts` now refuses
rather than writing the address onto the entry (an invented `Host` header would
otherwise plant a callback on this service's own client). The reason is in
`started.why` either way; `started.reason` says which kind it is, and the note
under it names the kind of fix — an administrator registering the address, or
restoring the entry.

**A PASSWORD SET HERE IS HELD TO THE REALM'S PASSWORD POLICY IN PRODUCT
MODE** — its length, symbol, uppercase and digit rules and its history — on
`/portal/password` and on `/portal/activate` alike, because both go through
`credentials.setPassword()`, which is the one place the rule is asked. It was
`security.passwordMinLength` for a few hours on 2026-09-12; `common/CLAUDE.md`
3ac argues the profile. Both pages already drew `set.errors[0]`; what they
gained is `passwordRulesNote()`, which prints the rules ABOVE the button from
`credentials.passwordRules()` — the function the refusal is built beside — so
the sentence read before typing and the rule applied afterwards cannot differ.
In development mode the note says nothing is checked rather than listing rules
nobody applies. **An activation link still sets up somebody provisioned with no
credential**: `/admin-api/users/create` generates a password by default since the
same day, so a caller that means to send a link creates with
`credential: "activation"` or `"none"`.

## `/portal/certificates`: A PERSON'S OWN ENROLLMENT CREDENTIALS AND CERTIFICATES (2026-09-13)

ACME and SCEP authenticate with a credential bound to ONE directory entry — an
External Account Binding key and a single-use challenge password
(`common/cert_enrollment.ts`, rule 3ag). An administrator makes one for anybody
on `/admin/acme` and `/admin/scep`; this page is where a person makes one for
THEMSELVES, lists the certificates ACME, EST and SCEP issued them, and revokes
one. EST needs nothing made first — the person's username and password are its
credential — so its card only lists the labelled addresses.

* **THE IDENTITY IS THE SESSION'S.** Every credential is created for
  `{ kind: 'person', id: session.user.username }`; the form has no name field.
  A delete is checked against THIS person's credentials before anything is
  deleted, and a revocation passes `{ entry }` to the core — so a kid, a
  challenge id or a serial belonging to somebody else is answered exactly as one
  that does not exist (`STS-PORTAL-0048`, `-0049`), and the page is not an
  oracle for what other people hold.
* **A SECRET RENDERS AND NEVER REDIRECTS**, `/portal/signing-key`'s rule: the
  HMAC key and the challenge password are on the 200 that made them, with
  `no-store`, once.
* **IT SHARES THE SELF-SERVICE LIMITS** (`pki.personSelfServicePerIdentity` and
  `…PerAddress`) under its own bucket name, `portal-enrollment`; a protocol
  turned off in the realm is refused at the door as well as hidden on the page
  (`STS-PORTAL-0050`).
* **IT IS A FILE BESIDE `portal.ts` REGISTERED THROUGH `register(context)`**:
  the shell, the sign-in, the CSRF field and the escaping are private to
  `portal.ts`, which hands them over at the foot of its own routes. That keeps
  the route order the column's and the new file to what is new.

**THE TLS CLIENT CERTIFICATES THIS PORTAL ISSUES DIRECTLY are
`/portal/signing-key`'s third card and are NOT listed here** — they come from
the `tls-client` authority, these from `acme`, `est` and `scep` — and this page
links to that one.

## `/portal/app-passwords`: THE PASSWORDS A PERSON GIVES THE CLIENTS THAT CANNOT DO A SECOND FACTOR (2026-09-22, #101)

`portal_app_passwords.ts`, registered after `/portal/certificates` through the
same `register(context)` and for its reason. In product the five password-only
doors refuse a second-factor person's own password (`authn/CLAUDE.md`), and
this is where they make what those clients send instead.

* **Behind a full sign-in**: the portal's own, so the session already met
  whatever the account asks for. `manage-own` for both POST actions, CSRF on
  both, the make rate limited (`portal-app-password`, the shared window).
* **The identity is the session's.** A revoke names an id; one that is not
  this person's is a 404 (`STS-PORTAL-0078`), never an oracle.
* **The password is shown on the 200 and never on a redirect**, `no-store`,
  `/portal/certificates`' rule; a revoke is a 303 with `done=`.
* **No script, a real submit button**, and **one checkbox per door with its own
  name** (`door_ldap`, ...): the portal's form parser keeps the last of a
  repeated name, so five boxes called `door` would scope a password to one.
* The page says which doors refuse this person's password
  (`credentials.passwordOnlyDoors()`), lists each app password with its last
  use, and each make and revoke is a CAEP `credential-change` with
  `initiating_entity` `user`. `/portal/mfa` links here while the doors refuse
  them. The console's twin is on the person's `/admin/users` page, and
  `/admin-api/users/{create,revoke}-app-password` and `GET
  /admin-api/users/app-passwords` are the API (rule 7).

## `/portal/kerberos`: A KEYTAB FROM THE PERSON'S OWN PASSWORD (2026-09-22, #59)

`portal_kerberos.ts`, registered after `/portal/app-passwords` through the same
`register(context)` and for its reason. It draws the person's Kerberos principal
in this realm and the public half of their keys, and makes them an MIT keytab.
`kerberos/CLAUDE.md` (*A PERSON'S KEYTAB*) argues the design; four things are
this page's:

* **The form asks for the CURRENT PASSWORD, and that is the design, not a
  formality.** The keytab is DERIVED from it — a stored key is never read back
  out — and asking is also the re-authentication a password-equivalent export
  needs. It is `credentials.verifyAsync()` with `secondFactor: 'session-held'`
  (`/portal/password`'s declaration: this session already met the second
  factor), counted against the SAME `password-change` budget, so the page is no
  second set of guesses for whoever finds the browser open. A wrong password is
  `STS-PORTAL-0080` and a register refusal `STS-PORTAL-0081`, both audited.
* **Nothing on the account changes**: same password, same kvno. The console's
  twin is a password RESET and says so; this page is not one.
* **The keytab is shown on the 200 and never on a redirect**, `no-store`, as a
  `data:` link with a `download` attribute beside the base64 — the console's
  keytab page's arrangement, and no script.
* **The register is required LAZILY** (`defaultDeps()`'s `personKeys`): the
  portal is built at 8a in the require order, and requiring
  `kerberos/krb5_person_keys` there would load the principal database and the
  keytab writer ahead of the Kerberos modules for a page nobody has asked for.

In development the keytab holds the development KDC's key
(`krb5.userPassword`), the password is not checked (nothing is), and the page
says both.

## `/portal/consents`: WITHDRAWING WHAT YOU AGREED TO (2026-09-23, #172)

`portal_consents.ts`, registered after `/portal/sign-ins` through the same
`register(context)` and for its reason. Until #172 a person could not read back
what they had agreed on the consent screen, and only an administrator could
withdraw it. `common/CLAUDE.md` (3t, *Withdrawn means withdrawn*) argues what a
withdrawal does; four things are this page's:

* **The same functions as `/admin/consent`**: `consent.revoke()` for one scope,
  `consent.revokeApplication()` for everything one application holds — so the
  tokens are revoked, the instant recorded and a later refresh refused exactly
  as when an administrator does it. The page says so above the buttons.
* **The identity is the session's.** The form names an application and a
  scope, which name one of the signed-in person's OWN consents; one that is not
  on their entry is refused 400 (`STS-PORTAL-0085`), the `/portal/keys`
  credential id's arrangement. `manage-own`, CSRF on the POST, and the
  withdrawal audited as `consent.revoke` with the person as actor.
* **A scope under GLOBAL consent is listed apart, under Administrative
  consents, with no button (#537).** The override is the operator's
  configuration of the application, so it is not the person's to withdraw.
  Until #537 nothing about the person was written, so the page could only say
  so in a sentence. Now the authorization endpoint records each scope a global
  consent answered for the person (`oauthConsentApplied`,
  `consent.noteApplied()`, the first time only). The section draws the records
  that still stand (`consent.appliedConsentsOf()`): the application still
  carries the global consent, and the person has not also agreed to the scope
  themselves. It is not paged, because global consent is configured on a
  handful of applications. A sign-in made before #537 recorded nothing.
* **No script, real forms**, paged by application (twenty per page). The
  console's and the API's counterpart of *Withdraw everything for this
  application* is `revoke-application-consent` (rule 7).
* **A scope's description rides on the view (#1329).** `groupsOf()` attaches
  `descriptions`, the `{ tag, text }` rows the consent screen carries, so
  the browser can show a sentence beside the scope without loading the
  consent catalogs. The server copied the six built-in OpenID Connect
  sentences onto the row.

## `/portal/gnap`: THE ACCESS YOU GAVE THROUGH GNAP (2026-10-03, #432 phase 7)

`portal_gnap.ts`, registered after `/portal/consents` through the same
`register(context)`. Until it, only the client (RFC 9635 section 5.4) and an
administrator could see or end a GNAP grant. Four things are this page's:

* **A page of its own, not a section of Consents** — weighed and argued in its
  header: a grant is a state machine with object-shaped rights, tokens, a
  lifetime and a reason it ended, and its one control ends the whole grant;
  the consent register holds GNAP's remembered approvals only as digests. Two
  meanings of "withdraw" under one heading is what this navigation exists to
  avoid. Under *Your account*, beside Consents, for Consents' reason.
* **The same view as the console and the API**: `gnap/gnap_console.ts`'s
  `personGrantsView()`, which the GNAP grants tab of `/admin/users` and
  `gnapGrants` on `/admin-api/users?user=` also draw, so a person and an
  administrator cannot see different things. Revoking is
  `gnap_grants.ts`'s `revokeGrantBy()` through `revokeOwnGrant()` — the one
  path the client's DELETE takes — so tokens, finalization and CAEP are the
  same whoever ends it. The page says so above the cards.
* **The identity is the session's.** The form names a GRANT, and
  `revokeOwnGrant()` refuses one whose resource owner is not the signed-in
  person, or one with nothing live left (`STS-PORTAL-0163`, 400) — the
  `/portal/keys` credential id's arrangement. `manage-own`, CSRF on the POST,
  and `gnap.grant.revoke` audited with the person as actor:
  `tests/protocol/sts_gnap_core.js` section 15 asserts the ACTOR, this
  directory's rule that only the audit row proves the write.
* **Under cells (#98) it lists this cell's grants**, which is normally all of
  them (a grant moves to its resource owner's home before approval), and says
  so in a note when the service has several cells — never a partial list
  presented as the whole. No script, twenty grants a page, no token value
  ever drawn.

## `/portal/delegate`: WHO MAY ACT FOR YOU (2026-09-23, #108)

RFC 8693 section 4.4's `may_act` "makes a statement that one party is
authorized to become the actor and act on behalf of another party", and the
owner's decision on #108 is that the statement is the PERSON's: `stsMayAct` on
their own entry, the DN of one person or application in the realm. Every access
token issued about them then carries `may_act` naming that party
(`../common/delegation_policy.ts`, `mayActClaimFor()`), and a token exchange of
one by anybody else is refused in every mode. `portal_delegate.ts` draws it the
way `portal_app_passwords.ts` draws its page — a file beside `portal.ts`,
`register(context)`, a real submit button and no script — in *Your account*.

**The form names the DELEGATE, never whose delegate it is**: the identity is the
session's, this directory's rule. `credentials.setMayAct()` refuses a DN naming
nobody and the person themselves (`STS-AUTHN-0227`); the page answers 400 with
`STS-PORTAL-0086` and the store's sentence. An administrator's
`stsNotDelegated` on the account is SAID on the page, because it makes whatever
the person names moot. An administrator sets the same attribute from the
person's `/admin/users` page and `POST /admin-api/users/set-may-act`.

**A SEARCH FINDS A PERSON BY PART OF THEIR USERNAME (2026-10-20, rcbj).**
Above the DN form, which stays because an application is named by its DN,
a box asks `GET /account-api/delegate/candidates?q=` and lists at most ten
people, each with a button that POSTs their DN to the same operation the DN
form uses. That keeps `setMayAct()`'s checks the only checks. The rules:

* **The match is a contains on the `uid`**, which is the entry's RDN value.
  No other attribute is matched. A result is the uid, the `cn` (for display)
  and the DN, and nothing else. rcbj first said cn and corrected it to uid:
  the RDN value is the one name the store holds in the clear, so it can be
  indexed while every attribute stays sealed.
* **Only native people of this realm**: never an entry `stsProvisionedBy`
  marks, never the person themselves, a disabled account, a service
  account, a group or an application. `ldap/CLAUDE.md` (*Who created an
  entry*) argues the stamp. A native person who LINKED a partner is still
  native. `stsNotDelegated` on a CANDIDATE is not a reason to leave them
  out: it says nobody may act for THEM, and the page already says when the
  caller's own account carries it.
* **The page asks after three seconds without a keystroke**, and only for
  three characters or more (rcbj: "to avoid unnecessary searching"). Enter
  asks at once, and the operation refuses a short text (`STS-PORTAL-0620`).
  Every keystroke makes an answer still in flight stale, so it is never
  drawn over a newer one (`web_delegate.ts`'s `DelegateSearch`). The timer
  is the browser's own; the no-periodic-timers rule is about the server.
* **The search form is the page's own**: it is wired by `DelegatePages.wire()`
  from the runtime's `wire()`, and its submit is stopped at the form, so the
  portal's form handling never sends it to a portal path.

## `/portal/self-issued`: THE WALLET KEYS THAT SIGN YOU IN (2026-09-23, #129)

The SIOPv2 subjects enrolled on the person's own entry, each with a Remove,
and — while `oid4vp.signInSelfIssued` is on — **Enrol a wallet**, a link to
`/authn/wallet?siop=1&enrol=1`. **It enrols only a key the person PROVES**:
the wallet answers a SIOPv2 request started from the sign-on session this
browser already holds, and `oid4vc/vc_signin.ts` enrols the verified subject
for that session's person and sends them back here with `?enrolled=1`.
Nothing is typed, because a DID pasted into a box could be somebody else's —
the one person it would then let in. The removal form names the SUBJECT,
never whose it is (`STS-PORTAL-0087` when it is not theirs).
**The link names the tab's own account as `login_hint`** (2026-10-20, rcbj
on 8081): with `authn.multipleAccounts` on and two people signed in in one
browser, a request naming neither is answered nobody, so the enrolment was
refused (`STS-VC-0093`) for everyone who had used Switch user. The hint
only chooses among the sessions the browser already holds; one naming
nobody here is still refused (`oid4vc/vc_signin.ts`, `startable()`).
`portal_self_issued.ts` draws it the way `portal_delegate.ts` does. An
administrator enrols by value from `/admin/users` and `/admin-api`
(`oid4vc/CLAUDE.md`, 3ba).

**Since #693 (2026-10-20) each row says HOW it was enrolled** — *Proved with
your wallet* (`proof: wallet`) or *Added by an administrator* (`admin`, by
value, unproven) — because a subject released to a relying party must be one
the person proved, and the person is the one who can tell. **Proving a
subject that is already theirs proves it again** rather than being refused:
that is how an administrator's entry becomes a proved one, and how a did:web
whose document now names another key is re-pinned — the one re-pin flow,
chosen because it costs nothing new: the same link, the same transaction,
the same `siop.enrol()`. The enrolment writes `portal.siop.enrol` (the
removal's shape, `STS-VC-0094` on a refusal) from `oid4vc/vc_signin.ts`,
where the enrolment happens. The pin itself is `oid4vc/CLAUDE.md`'s (3ba).

**Since #693's phase 2 a proved DID can be marked PREFERRED** here (*Make
preferred*, *Clear*: `action: prefer | unprefer` on the same POST, naming the
subject, never the person — `STS-PORTAL-0615`, audited
`portal.siop.prefer`). Only a row the person proved, and only a DID, offers
it; the page says whether this realm releases the mark as the `did` claim
(`didClaim` on the view). What it is and what releases it:
`oid4vc/CLAUDE.md` and `oauth-oidc/CLAUDE.md` (*The `did` claim*).

**EACH ROW IS ONE LINE, AND SAYS WHERE THE KEY CAME FROM** (2026-10-20,
rcbj on 8081). The subject shows its START AND ITS END — 13 characters, `…`,
the last 7 (`SelfIssuedPages.middle()`), because every thumbprint begins
`urn:ietf:params:oauth:` and an end ellipsis drew rows nobody could tell
apart — and its `title` is the whole value; `td .oneline`'s CSS ellipsis
(`web_portal_kit.ts`, overriding `td code`'s break-anywhere) is only the
guard on a phone. The **Location** column is the
enrolment value's `location` (`oid4vc/CLAUDE.md`, 3ba), drawn the same way:
one short line — a web wallet's host and port, an app's reported name, or
*Browser (DC API)* / *Administrator* / *Not recorded* — and the full story
in the `title`: the wallet's whole address, "Name reported by the wallet
app: …", or a sentence. A wallet's name is its own say-so, so the page
labels it as reported and escapes it like any other value. A row from
before the column says *Not recorded*; proving it again records it. The
table sits in `.scrollx`, so a phone too narrow for even the cut-down cells
scrolls it inside the card. `tests/self_issued_location.js` holds all of
it; the console's `/admin/users` block draws the same column
(`admin-ui/web_users.ts`, `siopLocationCell()`).

**A DID'S DOCUMENT IS ONE CLICK AWAY** (2026-10-20, rcbj: "a simple
hyperlink with a mouseover that shows the full URL", opening "a new tab that
displays the DID"; then "did:web + resolved view"). Under a DID subject, one
short line: *DID document*, `target="_blank" rel="noopener noreferrer"`, its
`title` the whole address. A did:web links to its PUBLISHED document, at the
address the view names (`didDocumentUrl`, `siop.didWebUrl()` on the server,
so the browser carries no method mapping). A did:jwk or did:key links to
**`/portal/self-issued/did?subject=`**, this column's first SUB-PAGE: drawn
from `GET /account-api/self-issued/did`, it shows the document RESOLVED FROM
THE IDENTIFIER (`oid4vc/vc_did_resolver.ts`, required lazily) as JSON in a
`<pre>` that wraps inside its card, and fetches nothing. A thumbprint is no
DID and has no link. **The operation answers only for a subject enrolled for
the token's person** — anything else is `STS-PORTAL-0618`, before anything
about it is said — and an enrolled did:web or thumbprint is `STS-PORTAL-0619`,
so it is not a resolver for anybody's input. With no subject it answers
`{ subject: '', document: null }` and the page points back at the list (so a
page drawn with an empty query, `tests/account_api.js` 2b, still draws).
**A sub-page is headed and marked in the column as its parent**
(`PortalShell.navPathFor()`: the deepest listed path it is under, never the
overview's), and `subject` is kept by Refresh and the language chooser
(`REFRESH_KEPT`). The new tab has no `sessionStorage` (`noopener`), so it
signs in from the browser's session as any fresh portal tab does and lands
back on the sub-page with its query; where the browser holds several
accounts, that sign-in names none and may ask which. `tests/self_issued_location.js` (sections 6-8).

**NO ENTRY IS A REFUSAL, NOT AN EMPTY LIST** (2026-10-20, rcbj after an
investigation of empty portal lists on 8081). `siop.list()` answers null where
the directory holds no entry for the token's person, and the view read that as
`[]` — "none enrolled", indistinguishable from a person who enrolled nothing.
`GET /account-api/self-issued` now refuses it (`STS-PORTAL-0616`, 404, audited
`portal.siop.view`) and the page draws its heading and no list under the
runtime's message; an entry with nothing enrolled is still the empty list.
`tests/portal_list_refusals.js` holds both.

**OFF SAYS HOW TO TURN IT ON** (#655). With `oid4vp.signInSelfIssued` off
the view carries `turnOn`: the setting, its environment variable, and
whether the person holds **Admin Write in the realm the request is in**
(`admin_rbac.rolesOf()`, required lazily — the roster is the console's, at
18). Write, because changing a setting is a write; that realm's roster,
because it is that realm's setting, and a realm administrator may write it
(`admin_scope.ts` keeps only per-process rows from them). An administrator
gets the setting named and a link to `/admin/vc#vc-tab-oid4vp`, the tab
`SETTING_HOMES` puts the OID4VP group on — not `/admin/config`, which is the
index and has no form for it. Anybody else is told to ask an administrator,
and gets no link to a console that would refuse them. The roster is asked
only when the sign-in is off, and one that throws reads as "may not".
`tests/self_issued_off_note.js`.

### A DID THIS REALM PUBLISHES FOR THE PERSON (#1291, 2026-11-03)

The same page carries *DIDs this realm publishes for you* where
`did.personPublishing` is on (or the person still holds one): the custody,
the cap, *Publish a DID*, and each DID's document link, custody, versions and
state, with *Add key*, *Rotate key* and *Deactivate*. `oid4vc/person_did.ts`
and `oid4vc/CLAUDE.md` (*A PERSON'S PUBLISHED did:web*) are the design; what
is the portal's:

* **A WALLET ACT IS A LINK, NOT A FORM** — Publish in `wallet` custody, and
  both proofs of a change (`authorize-add.<rid>` / `authorize-rotate.<rid>`,
  then *Prove the new key*, `key.<rid>`) — to
  `/authn/wallet?siop=1&enrol=1&did_act=…&login_hint=…`, for *Enrol a
  wallet*'s reason: it is a sign-in round trip. It comes back with
  `?did=published|authorized|changed&rid=…`, which the GET's `did` query
  turns into the notice.
* **THE REALM'S OWN ACTS ARE `POST /account-api/self-issued/dids`**
  (mirrors `POST /portal/self-issued/dids`): `publish` in `realm` or
  `download` custody, `add-key` / `rotate-key` of a `realm`-custody DID, and
  `deactivate` of any. The identity is the token's; the body names only the
  DID's `rid`. Refusals carry the library's code (`STS-VC-0167` to `0176`).
* **A DOWNLOADED KEY IS ANSWERED ONCE**, as `view.fresh` (`kind: 'did-key'`,
  a `data:` file), drawn in a `.fresh` pane by `freshPane()`, #671's
  pattern; no GET ever carries it again.
* **REMOVING A PUBLISHED DID FROM THE SUBJECT LIST DEACTIVATES IT** (the
  POST's `remove` routes to `didAct('deactivate')`): its address is kept, so
  a removal that left the document published would say something false.

## `/portal/wallet`: A CREDENTIAL ABOUT YOURSELF, INTO YOUR OWN WALLET (2026-10-12, #589)

The third page here that HANDS SOMEBODY A CREDENTIAL, and the first whose
credential leaves this service to be held somewhere else: a pre-authorized
OpenID4VCI Credential Offer (Appendix H.2, or H.3 deferred) of one of the
realm's credential configurations, for the person's OWN wallet. It was the
product behaviour of the demo issuer's `/issuer/offer` until rcbj decided on
2026-10-12 that it is a real self-service feature; `oid4vc/CLAUDE.md` has
that history and `makeOffer()`, which the demo issuer called too until it left
for the development companion on #594 (which links a person here for a
pre-authorized offer).

* **Two operations** (`portal_wallet.ts`): `GET
  /account-api/credentials/offerable` (the page's view: the configurations,
  named as the issuer's metadata names them, the two modes, the offer's
  lifetime) and `POST /account-api/credentials/offers` (`configuration`,
  `mode`). The paths are the API's names for the resource rather than the
  page's, because a native application holding `account:manage` asks for an
  offer with no page in sight; `mirrors` ties them to `GET` and `POST
  /portal/wallet` as rule 7's twin asks.
* **THE SUBJECT IS THE TOKEN'S**: the offer names `caller.username` and the
  token's `sub`, and a body naming anybody is ignored — the A01 rule above.
* **AND THE TOKEN'S `sub` AND PERSON MUST NAME EACH OTHER** (2026-10-20,
  rcbj). The history is read by `caller.sub` (`vc_issued.ts`'s subject
  index) and the page is `caller.username`'s; where they disagree the
  history was somebody else's, or — with no index entry — an empty list that
  read as "nothing issued". The history, an offer and a Remove each refuse it
  (`STS-PORTAL-0617`, 403, audited as the operation's own action or
  `portal.vc.view`) before anything is read or written by that subject.
  **EITHER DIRECTION TIES THEM**: `subjectForName(username)` is the subject
  (it folds a name the way the directory files it — a certificate subject, a
  namespaced federated uid), or `nameForSubject(sub)` is the username (which
  also reads the legacy `urn:sts:user:` form). Every token this service
  issues the portal passes: `sub` is the session user's and `username` that
  user's name, in the realm the token is audienced to, one token per
  multi-account tab; and a process with no directory compares nothing and
  refuses nothing. The page, refused, draws no form and no history. Agreeing
  with nothing indexed is still the empty history.
  `tests/portal_list_refusals.js` holds the refusals; the wallet's own jobs
  hold that a person signed in to the portal is never refused.
* **IT IS MADE ON THE SIGN-ON SESSION THE TOKEN WAS ISSUED ON**
  (`caller.signOn`), which CAEP reports as `session-presented` naming
  OpenID4VCI. Where the token registry no longer says
  which session that was — it is capped — or the session continued without
  signing in, the offer is REFUSED (`STS-PORTAL-0590`) rather than made on
  nothing; signing in again cures it. `STS-PORTAL-0310` is the same answer
  for a device link, for the same reason.
* **THE OFFER IS SHOWN ONCE, IN PLACE**: the POST answers the offer and the
  page's `view` with it, and the runtime draws it without a URL — the
  pre-authorized code and the Transaction Code beside it must not reach the
  address bar or the history. A reload shows the form again, and a new offer
  is a new code.
* **THE QR CODE IS DRAWN IN THE BROWSER** (`common/web_qr.ts`, here until #572 moved it beside the sign-in surface, which draws one too), from the offer BY
  REFERENCE, which is short enough to scan; the open-in-wallet link carries
  the offer by value as the `openid-credential-offer://` URI a native wallet
  registers for (`haip-vci://` where `oid4vci.walletInvocation` says so,
  `vc_offers.ts`'s `offerScheme()`), and the configured web wallet
  (`oid4vci.walletUrl`) gets a second link — **none by default since
  2026-10-12**, when that setting stopped defaulting to the embedded
  debugger's `http://localhost:3000`. Under the links the page says what to
  do when nothing opens (`wallet-no-app`). A third-party wallet redeems the
  pre-authorized code naming no client, which the authorization server's
  metadata says it may (`pre-authorized_grant_anonymous_access_supported`,
  OpenID4VCI 1.0 section 12.3); before that member a wallet defaulted to
  sending a client_id of its own, which product refuses unregistered. `/portal/mfa`'s QR code is an image the server drew, because
  its secret is the server's to show; here the answer is a URI and the
  picture is only a way of showing it, so the renderer makes it. `web_qr.ts`
  requires nothing, emits inline SVG (the portal's `img-src` admits no
  `data:` image) and is held module for module to the `qrcode` package the
  server uses, for every level and mask (`tests/portal_wallet.js`, A).
* **THE ELEMENT IDS ARE THE DEMO ISSUER'S** — `offer_qr`, `tx_code`,
  `offer_uri`, `open_in_wallet` — so a reader of either screen finds the
  same things.
* **Filed under the credentials section**, beside *Self-issued IDs*, for the
  signing keys' reason: what it hands over is a credential about the person,
  on their own sign-in.
* `tests/portal_wallet.js` holds the operations, the refusals and the page's
  round trip through the bundle; three protocol jobs make their offers here
  (`oid4vc/CLAUDE.md`).
* **THE CREDENTIALS ISSUED TO THE PERSON, AND REMOVE** (#661, rcbj 2026-10-16).
  The view's `issued` was `vc_issued.ts`'s `historyForSubject(caller.sub)`
  (one entry per issuance since #670, below): every credential still on one
  of the person's rows, newest first, with
  its state and the last event their wallet sent to the Notification
  Endpoint. The issuer mints the Credential Response's `notification_id`
  BEFORE it records the credential so the two are linked; the wallet's
  report is shown and disowns nothing. A row goes when its last credential
  expires, so this is what the register holds, not everything ever issued.
  **Remove** is `POST /account-api/credentials/remove` (`id`), mirrored by
  `POST /portal/remove-wallet-credential` because `POST /portal/wallet` is
  the offer. rcbj chose REVOKE AND KEEP IN THE HISTORY over hiding a row
  (2026-10-16): `removeForSubject()` sets that one credential's status-list
  entry INVALID, revokes its issued-register row and stamps it removed,
  which `disownedReason()` refuses at sign-in — the one credential, not an
  `ldp_vc` row's siblings, which `disown()` would take. **No protocol lets
  an issuer delete a wallet's copy** (OpenID4VP is a verifier asking;
  OpenID4VCI's notification runs wallet to issuer), so the page says the
  person must delete it in the wallet (`wallet-remove-note`). The id is a
  digest of the row and the credential, looked up among the CALLER's rows
  only: another person's is refused as unknown (`STS-PORTAL-0591`).
  The history is PAGED twenty at a time, as `/portal/sign-ins` and
  `/portal/claim-sources` are (`page`, `paging`, `kit.pageNav()`), and both
  forms carry the page they were on so the view an act answers is that
  page. `tests/portal_wallet_history.js` holds it.
* **ONE ROW PER ISSUANCE, ITS BATCH COPIES UNDER IT** (#670, rcbj
  2026-10-17). The issuer advertises `batch_credential_issuance.batch_size`
  (`oid4vci.batchSize`, 4), so a wallet sends four proofs and takes four
  credentials from one Credential Response, each bound to a different key
  of its own with its own status-list entry — and the list showed four rows
  for one "Add to your wallet". **They were never one register row** (the
  brief for #670 expected they would be; the code says otherwise): a JOSE
  row is keyed by its credential
  and an `ldp_vc` row by its holder key. What the copies share is the
  response's `notification_id`, so `vc_issued.ts`'s `issuancesForSubject()`
  groups by it (`oid4vc/CLAUDE.md`). The view's `issued` is one entry per
  issuance — configuration, format, issued, its state (the copies' where
  they agree, else `mixed` with `counts`, drawn "3 of 4: Valid"), Remove —
  and its `copies` are drawn in a `<details>` fold under the row: "Copy 2
  of 4", the wallet key (the first twelve characters of the RFC 7638
  thumbprint, with the whole thumbprint and, for `ldp_vc`, the holder's
  `did:jwk` as the tooltip — twelve characters of a `did:jwk` are
  `did:jwk:eyJ` for every key, which is why the visible part is always the
  thumbprint, as on the console's sign-out page), the status-list index,
  and a Remove of its own where the issuance has more than one. While
  `batchSize` is over one the pane says batching is on, how many copies,
  and that it is so verifiers cannot link presentations by the key
  (`wallet-batch-note`); at one it says nothing about batching. **A page
  counts issuances.** **REMOVE IS STILL ONE OPERATION**:
  `POST /account-api/credentials/remove`'s `id` is an issuance's (every copy
  still good) or a copy's (that copy alone). The two are digests of
  different strings and cannot collide; both are the same act on the same
  resource, with the same refusal (`STS-PORTAL-0591`, on an id not on one of
  the CALLER's rows), the same audit action (`portal.vc.remove`, its detail
  saying `scope`, `removed` and `copies`) and the one portal path, so a
  `scope` member could only restate the id and would add a mismatch to
  refuse. The answer says `scope` and `removed`; one CAEP signal per act.
  **The console has no list of a person's issued credentials to keep in
  step**: its sign-out page (`logout/logout.ts`'s `wallet-credential`) lists
  register ROWS, one per wallet key, because a global sign-out disowns a
  row, and already shows each one's key the same twelve characters long.
  `tests/portal_wallet_batch.js` holds it.
* **THE SIGNING ALGORITHM, CHOSEN PER OFFER** (rcbj, 2026-10-16). One
  `<select name="signingAlg">` under the configuration and mode radios: every
  configuration's `signingAlgs` (the configured default first, post-quantum
  drafts named as drafts in `ALG_NOTES`), each option's `data-for` naming
  its configurations and `data-default-for` those it is the default of. The
  runtime's `wireDependentSelects()` (`data-depends-on="configuration"`)
  shows only the checked configuration's and selects its default; the first
  configuration's are drawn so already, for a browser without the script. A
  value not in the configuration's list is refused (`STS-PORTAL-0592`); the
  default is not recorded as a choice, so a change of the setting before
  the wallet redeems still applies. `oid4vc/CLAUDE.md` has where it goes.

## `/portal/tokens-and-keys`: A TAB PER KIND, OVER THE EXISTING CARDS (#2053, 2026-11-23)

rcbj: "The user portal needs to provide a page where a user can register
each of these application artifacts." Under *How I sign in*: Hardware
tokens, OATH tokens, YubiKey OTP, PIV, SSH user certificates, and OpenPGP
and S/MIME — the names and order of a person's Credentials sub-tabs on the
console (#2052). `web_tokens_and_keys.ts` draws each tab with the card of
the page that already had it (`web_tokens.ts`'s `heldCard()`,
`claimCard()`, `enrolCard()`, `certificatesCard()`, `escrowCard()`;
`web_mfa.ts`'s `hotpCard()`, `yubiCard()`; `web_openpgp.ts`'s body), so
there is one copy of each. **#2308 took Security keys (`/portal/tokens`)
and OpenPGP and mail encryption (`/portal/openpgp`) out of the column**,
because each was that copy a second time. Their cards and account-api
operations stay; a bookmark of either address is sent to the matching tab
(`#tk-hardware-tokens`, `#tk-openpgp`); the forms still post to those
paths. `/portal/mfa` is unchanged.

**Two runtime parts made it possible, both general.** A page may
`compose` other GET operations into its view (each member that view, or a
refusal its tab draws), and name in `members` where a form posts → the
member its answer replaces (`''` for the page's own): a card's form still
posts to its own page and so to its own `/account-api` operation, and
`answered()` puts the answer back into this page, which keeps its address
and its tab. A post that answers no view (SSH's) keeps its answer as
`<member>Answer` while the page is asked again, which is how an issued
certificate is shown once. And a form may name fields the operation
takes as a list or an integer (`data-array`, `data-integer`;
`PortalRuntime.typedFields()`), since the account API refuses a string
there. The tabs are fragments the stylesheet shows (`.ptabs`, `:target`).

The page is drawn from `GET /account-api/tokens-and-keys` (the tokens
view; its own operation because a page is drawn from the one GET that
mirrors it) and composes `GET /account-api/mfa`, `/account-api/openpgp`
and `/account-api/ssh/certificates`. **SSH is the one new card**: the
list with Revoke and an issue form over the existing SSH operations,
which take `account:manage` beside `ssh:certificate`; their POSTs mirror
`/portal/ssh` and `/portal/ssh/revoke`, which are form targets and no
page. `tests/portal_tokens_and_keys.js` holds it.

**#2302 folds the PIV how-to and opens each certificate.** The intro, the
`ykman` commands and the note that their option values are lower case on
some systems are one `<details class="piv-howto">`, shut by default. The
slot column takes only its width and the serial the rest
(`table.pivcerts`). Each certificate's subject is a link
(`data-piv-cert`) that asks `GET /account-api/tokens/certificate?serial=`
for a PIV certificate on the caller's own entry and draws the console's
details dialog (`web_piv_certificate.ts`,
`CertificateViews.ownDetailsView()`). The runtime's `apiJson` answers
`{ status, json }`; the dialog reads the view inside it. A certificate in
the chain is text: it is not on the person's entry, so the door would
answer it 404. `STS-ACCOUNT-0026` is a serial they do not hold,
`STS-ACCOUNT-0025` a certificate that cannot be described.

The SSH and OpenPGP tabs use that chooser for every box a person fills.
An OpenSSH public key file becomes one authorized-key line in the
browser, because the issuer takes a line and refuses PEM; an OpenPGP
public key and a clearsign go back into the box as the file wrote them,
checksum included; an ML-KEM public key is a subject public key. A
certificate the service already holds is a download: the SSH certificate
just issued (`ssh-user-cert.pub`, and `ssh-user-cert-pqc.pub` when a
post-quantum sibling was issued) and the S/MIME certificate
(`smime.pem`). The SSH list opens a dialog from the row
(`web_ssh_certificate.ts`); that list does not carry the OpenSSH line.
The S/MIME subject asks `GET /account-api/openpgp/certificate` for the
same details view. `STS-ACCOUNT-0027` is an entry with no S/MIME
certificate that can receive now, and `STS-ACCOUNT-0025` one that cannot
be described. The `gpg` and `openssl` recipes fold into
`<details class="piv-howto">`, shut by default. The challenge and the
ciphertext stay on the page.

## `/portal/tokens`: A PERSON'S SECURITY KEYS AND SMART CARDS (#1955 P1, 2026-11-20)

**#2308 took this page out of the column.** The cards are the Hardware
tokens tab, the claim on the OATH tab, and the PIV tab of
`/portal/tokens-and-keys`. The address opens the Hardware tokens tab.
What follows is the account API, which the forms still post to.

Under *How I sign in*, beside Passkeys, until then: the physical tokens
the register
(`common/hardware_tokens.ts`) records the person as holding, drawn by
`web_tokens.ts` from `GET /account-api/tokens` (`account_tokens.ts`), and
one act, **I lost this key** (`POST /account-api/tokens`, `action: lost`,
`recentAuth`). The token key is the one identifier from the body; the act
runs with `onlyHolder` set to the token's subject, so another person's
token matches nothing (A01) and a credential somebody else registered on
the same key is left for an administrator. A person whose lost key was
their only way in is told to use an activation link or recovery codes,
because the removal passes the last-way-in guard. The words are
`portalTokens`'s.

**SINCE #1955 P4 THE PAGE ALSO CLAIMS AN IMPORTED ONE-TIME CODE TOKEN**:
`action: claim` on the same operation, with the serial printed on the token
and a code it shows now (`common/oath_tokens.ts`'s `claim()`). The username
is the token's subject's, the serial and the code the only things from the
body; it spends the `mfa-code` budget (STS-OATH-0050 when that is out), a
wrong serial and a wrong code are one refusal (STS-OATH-0043), and the code
is spent. CAEP credential-change `create` is sent.

**`/portal/mfa` HAS AN HOTP CARD BESIDE THE APP'S (#1955 P4)**: `hotp-start`,
`hotp-confirm`, `hotp-resync` (two consecutive codes, `code` and `code2`)
and `hotp-remove` on `changeMfa`, `account_mfa.ts`'s `hotpAct()`. The view's
`hotp` card carries the pending enrolment's QR code (an `otpauth://hotp`
URI with its counter, drawn as TOTP's is) and the `ykman otp hotp` command
that programs a YubiKey's second OTP slot. Confirm and resync spend the
`mfa-code` budget; remove ends the sessions its codes signed in (#722,
`{ kind: 'hotp' }`). CAEP's credential type is this service's
`urn:iya:sts:credential-type:hotp-token`: a token is not an `app`.

**#1955 P2 adds the PIV enrolment form and the escrowed keys** to the same
page and the same door (`actOnTokens`, `recentAuth`): `enrol-piv` issues the
CALLER a PIV slot certificate from a request and its YubiKey PIV attestation
(`common/piv_enrolment.ts`; the target is the token's subject, never the
body's), `recover-key` hands the caller their own escrowed 9d key, and
`attach-key` notes which of their tokens it was loaded on. What an act made
is on the answer's view once (`issued`, `recovered`, as the certificates
page's `fresh`). A refusal is held to the statuses whose answers carry a
`view` (400, 404, 409, 503): a profile the core refused (its 403) is a 400
here, because the account API's 403 is the gate's.

## `/portal/devices`: A PERSON'S OWN DEVICES (2026-09-23, #130; #164 phase 2, 2026-09-26)

The entries in `ou=devices` the person owns, the applications that used
each, whether its Native SSO secret is live, its keys and whether each is
attested, and how it was registered; a Remove each (`STS-PORTAL-0088` when
the device is not theirs). It asks `authn` about sessions directly, because
the portal is loaded before the authorization server whose `sessionIsLive()`
says the same. `portal_devices.ts`, drawn the way `portal_self_issued.ts`
is; `common/device_enrolment.ts` holds everything that is not a page.

**SINCE #164 PHASE 2 THE PERSON REGISTERS A DEVICE HERE BY PROVING A KEY**
(decision 6b), two ways:

* **A JWK proof.** *Get a challenge* issues one bound to the portal session
  (`devices.challenges`, per realm, persisted, one per session and purpose,
  answered once across the cluster, `devices.challengeTtlSeconds`). The
  device signs a `device-key-proof+jwt` JWS over `{ nonce, aud, iat }`
  (`aud` is this page's absolute address), or answers with an Apple App
  Attest object whose clientDataHash is the challenge's SHA-256, and the
  person pastes it. An `x5c` in the JWS is an Android Key Attestation.
  **No script**: a browser cannot sign with a device's key, so the page is a
  form carrying what the device made. A device APP drives the same act
  through `POST /portal/devices/challenge` and `POST /portal/devices/proof`
  (`application/json` only, the portal session's cookie; the challenge is
  the anti-forgery token — a forgery can neither read it nor sign over it —
  which `device_enrolment.ts` argues).
* **Linking a WebAuthn platform credential** the person enrolled on
  `/portal/keys`, proven by a FRESH assertion over a challenge from here,
  spent through `credentials.spendAssertion()` (the challenge claim and the
  signature counter a sign-in advances). A roaming (`cross-platform`) key is
  refused: it identifies no device. It is attested when its REGISTRATION
  attestation (#105) verified and was trusted.

**THE PAGES SAY WHICH KEYS CAN BE LINKED (2026-09-26).** A person holding only
a YubiKey found the link card with no form and nothing naming the key it had
passed over, and `/portal/keys` labels every key "security key" and did not say
which were roaming. Both pages now ask `credentials.keyKind()` — one answer for
the Kind column on `/portal/keys`, the note under it, the link card's list of
keys not offered (named with the model a trusted attestation gave) and
`beginLink()`'s refusal.

**SUPERSEDED BY #470 (2026-10-06)**: the three-way radio described next became
two calls to action — *Create a passkey* and *Use a security key* — and its
lesson is kept by sending *Create a passkey* with NO attachment, only hints
(see *The passkey page*, above). The paragraph is kept for why.

**AND `/portal/keys` ASKS WHERE THE KEY LIVES (2026-09-26).** The page asked for
"a security key" and let the browser choose, and with `webauthn.residentKey` (the
passkey policy's since #527) at `discouraged` Chrome and Edge offered a USB key or a phone and never the
device's own authenticator — so nothing a person enrolled could be linked. The
form now offers *Built into this device* (a platform authenticator and a
discoverable credential, `preferred` unless the setting says `required`) and *A
security key I carry* (cross-platform), carried on the pending enrolment as
`kind` and handed to `webauthnPolicy.creationOptions(rpId, kind)`. Only the
kinds `webauthn.authenticatorAttachment` allows are drawn
(`authenticatorKinds()`); a setting naming one wins over the choice. The kind is
a REQUEST to the browser like every other ceremony option and nothing checks
what came back — the recorded attachment is what Devices reads. **The default
is a third answer, *Let my browser choose*** (`kind=any`, the request as it
was), and **a ceremony the browser could not run abandons the pending
enrolment** and draws the form again with the browser's error: the first
version defaulted to *Built into this device* and kept the enrolment armed, so
Linux Firefox — which has nothing built in — could register no key at all and
never get back to the choice. `tests/protocol/sts_portal_backup_keys.js`
section 1a holds both.

**THE LINK STEP IS A SCRIPTED PAGE, AND ITS OWN ROW IN THE ROOT TABLE.** A
fresh assertion is `navigator.credentials.get()` and no markup makes it, which
is `/portal/keys`' argument and `/authn/webauthn`'s, made again here from
scratch because the rule says "the page next door" is not one. It runs
`/authn/webauthn.js` — the SAME resource, in `get` mode — and the relaxed
policy (`app.contentSecurityPolicy()`, so `frame-ancestors` stays) is sent
ONLY on the page that draws an armed ceremony; every other state of the page
runs no script. The button under it is real: with the script blocked it posts
a `link-finish` with no assertion, answered by a sentence.

**Product refuses a key with no attestation that chained to a trusted root**
(`mode.acceptsUnattestedDeviceKeys()`, `STS-DEVICE-0024`); development
registers it self-asserted. Refusals are `STS-DEVICE-0016`–`0028`; the page
and the JSON doors never take an identity from the request.

**The scripted link step is driven in a real browser** by
`tests/protocol/sts_portal_device_webauthn.js` (#258): Chrome's virtual
authenticators, the roaming key refused, the page with its script blocked,
the armed policy, the link, and a later sign-in recognising the device.
**In product it can only assert the refusal**: Chrome re-mints the virtual
authenticator's self-signed attestation certificate at every registration,
so no anchor makes its key attested, and product links nothing less — so
the device and its recognition are asserted in development (`memory` mode).
`tests/device_enrolment.js` still holds `finishLink()` in process.

## `/portal/ciba`: SIGN-IN REQUESTS (2026-09-23, #131)

CIBA's authentication device, by rcbj's decision: the backchannel
authentication requests waiting for the person — the client, the scopes and
the `binding_message` the client also shows, so the person can tell the
request is the one they started — with Approve and Deny, and the person's
CIBA user code, set (4 to 64 characters, hashed as a password is) or
cleared. A form names a REQUEST, never a person, and one not waiting for the
person looking is refused (`STS-PORTAL-0089`–`0091`). **An approval is as
strong as the request asks**: a request whose `acr_values` the session does
not meet is not approved; the page offers the portal's own sign-in again
with those `acr_values` and `prompt=login` (`oidc_rp.ts`'s `acrValues`
option), returning to `?stepup=<id>`, and Approve takes after that.
`portal_ciba.ts`, registered through `register(context)` as
`portal_devices.ts` is. `oauth-oidc/CLAUDE.md` (3bc) carries the protocol.
**An approval is single sign-on** (#239, #240, 2026-09-26). The approval
records the sign-on session it was made on (`facts.sessionId`), and the
tokens are issued on that session, so its end revokes their refresh token. It
is also CAEP's `session-presented`, via `OpenID Connect CIBA`. A denial
honours nothing and sends nothing.

**AND GNAP GRANTS WAITING FOR THEIR OWNER (#432 phase 6, 2026-10-03).** A
GNAP request naming this person while somebody else was at the approval page,
or offering no interaction (RFC 9635 sections 1.4 and 2.4, with
`gnap.ownerApproval` on), is listed in an *Access requests* section below the
CIBA requests. The page was chosen over a second approvals page because it IS
the page where a person answers what a client asked while they were
elsewhere; what is reused is its mechanism — the session is the identity, a
form names a request (`gnap-approve` / `gnap-deny` with the request's own id,
never a person), one answer, the step-up through the portal's sign-in with
the acr values the rights need (`?gnapstepup=<id>`) — and NOT CIBA's store:
the request is a GNAP grant held and continued by `gnap/`, and
`gnap/gnap_approval.ts` lists and answers it, reached LAZILY (the portal is
built at 8a, GNAP at 23d). Each right has the approval page's checkbox; the
repeated `right` field is read off the raw body (`helpers.bodyValues()`), as
the approval page reads it. A request not waiting for this person is
`STS-PORTAL-0243`, an approval short of the rights' acr `STS-PORTAL-0244`.
The person asking (whoever was at the page) is named on the card: an owner
judging a request for their access needs to know who wants it.

**AND THE OWNER CHECK AND THE LIMITS, AS ON THE APPROVAL PAGE (#432 phase
5).** Each right's limits are drawn under it with the approval page's own
controls (`common/limits_form.ts`, a static utility imported directly
because it loads nothing of GNAP's engine), and the form's schema reads the
post with them stripped off; `gnap_approval.answer()` is handed the request
and a reader of the raw body, asks `grants.approverRefusal()` after the
step-up (`STS-GNAP-0862`: a person named on a request is not thereby the
owner of what it names) and reads the lowered limits back (`0866` raised,
`0867` failing the type's schema), all before the answer is claimed.

## `/portal/access-request`: A PERSON'S OWN AUTHZEN ACCESS REQUESTS (#1204)

**The hosted form of an AuthZEN requestable denial (`form_url`) and a
request's ticket (`links.ticket`)**, two `/account-api` operations
(`portal_access_request.ts`) drawn by `web_access_request.ts`, behind
`authzen.accessRequestForm`. A page of its own beside
`/portal/access-requests`, never a section of it: that page is where a
person decides somebody ELSE's request as an approver, and this one is
where they make and follow their OWN. The query names a denial
(`evaluation_id`) or a request (`request`), never a person; the library
answers only the denial's or the request's subject, and the same 0147
whether or not the thing exists. Nothing on it names who approves.
`authzen/CLAUDE.md` has the library's half.

## `/portal/claim-sources`: CONNECTED CLAIM SOURCES (#147, 2026-09-24)

The setup phase of OpenID Connect Claims Aggregation, the person's own. Every
Claims Provider the realm registered is listed; **Link** sends the person to
it (an authorization code flow with PKCE), and it sends them back to
`/portal/claim-sources/callback`, where the tokens are redeemed and sealed on
their entry; **Unlink** removes them. `portal_claim_sources.ts`, registered
through `register(context)` as `portal_ciba.ts` is; `oauth-oidc/CLAUDE.md`
(3bh) carries the protocol.

**ITS REDIRECTS ARE ABSOLUTE, ON `baseUrlOf(req)`**, because a bare
`/portal/...` Location is answered by the DEFAULT realm: nothing adds the
realm prefix to a Location on the way out. The job found it — the callback
sent a person linked in one realm to the default realm's portal.
`portal_devices.ts`'s Remove is absolute too since #164 (2026-09-26). Every
other portal page's 303 is still a bare path (`portal_ciba.ts`, the MFA
pages), which is the same defect in a non-default realm and is left for its
own change.

**THE CALLBACK IS BOUND TO THE BROWSER BY A COOKIE OF ITS OWN, NOT BY THE
SIGN-ON COOKIE (2026-10-12).** #568 first bound it to the browser's
`sts_session`; but that cookie is one per origin at `Path=/` whatever realm
minted it (`authn/CLAUDE.md`, `consoleSession()`), so a provider that is
another trust realm on the same origin overwrote it at its own sign-in, and
every such link was refused `STS-PORTAL-0300` while the page said nothing —
`sts_claims_aggregation` found it, with the refusal's text lost on a static
shell. Link's answer now sets `sts_claim_link`, a random secret scoped to
the realm's callback path (HttpOnly, SameSite=Lax), the flow keeps its
SHA-256, and the callback wants that cookie (`0300`) and the sign-on session
the token was issued on still live and the person's, asked by its id
(`STS-PORTAL-0303`). The cookie is cleared on every callback. The page draws
the callback's `problem` and `done` from its operation's `problem` and
`notice`.

## EVERY PORTAL LIST THAT CAN GROW WITHOUT A BOUND IS PAGED (#313's sweep, 2026-10-12)

The console's rule (`admin-ui/CLAUDE.md`, *EVERY LIST THAT CAN GROW WITHOUT A
BOUND IS PAGED*) holds here too. Three lists broke it and page now, twenty a
page, each answer carrying the slice and a paging member beside it
(`page`, `pages`, `per`, `total` — the portal's shape since #172):

| Page | List | Moves on | Was |
|---|---|---|---|
| `/portal/claim-sources` | `providers`, the realm's Claims Providers (`ou=claimproviders` grows with what an operator registers) | `page`; `linked` counts the person's links over every page | the whole register |
| `/portal/sign-ins` | `rows`, the person's assessed sign-ins of the configured window (`audit.authenticationHistoryDays`, thirty by default), each with the application the sign-in named | `page`; paged IN THE STORE (`limit`/`offset`, `total` from the count), so a page reads twenty rows | the risk engine's default fifty, silently truncated |
| `/portal/email` | `sent`, the outbox's messages to the person | `sentPage`, beside `sentPaging` — named because the page holds other things than the list | the newest twenty, silently truncated |
| `/portal/tokens-and-keys` | `tokens`, the hardware tokens the person holds (a lost token stays, and nothing caps how many) | `tokensPage`, beside `tokensPaging`; the same parameter on `GET /account-api/tokens` | the whole holder index |
| `/portal/tokens-and-keys` | the SSH tab's `certificates`, the person's non-expired SSH user certificates (a revoked one stays until it expires; the lifetime settings have no count cap) | `sshPage`, beside `paging` | every certificate `certificatesOf` returns |

`PortalKit.pageNav()` (`web_portal_kit.ts`) draws the control for a list that
moves on a parameter of its own and carries the reader's other parameters,
less `notice`, `problem` and `done`, which belong to the moment they were
said. A tabbed page passes the tab's fragment, written after the query, so
moving a page leaves the tab open. The three older lists (consents, GNAP
grants, the overview's applications and signals) still draw their own
`?page=` controls.

**Left unpaged, each with its bound**: devices (`devices.maxPerPerson`),
app passwords (`appPasswords.maxPerPerson`), passkeys
(`webauthn.maxKeysPerPerson`), enrolled certificates
(`pki.enrollmentMaxCertificatesPerEntry`), TLS client certificates
(`pki.personTlsClientCertificateMax`), EAB keys and SCEP challenges (10 a
person), self-issued subjects (10), CIBA and GNAP requests waiting (each
expires with its request), administrative consents (`portal_consents.ts`
argues it), the PIV certificate table and the escrowed-key table (both are
the enrolment cap, `pki.enrollmentMaxCertificatesPerEntry`), and two menus
that are drawn whole so they can be chosen from: `/portal/wallet`'s
credential configurations, and the escrow attach menu on Tokens and keys
(`tokenChoices`, every token that is not lost).

## `/portal/reset-password`: THE SECOND UNAUTHENTICATED PAGE (2026-09-13)

**Send a reset link** on a person's `/admin/users` page stores a hash of a
32-byte token and an expiry on the entry (`stsPasswordResetToken`,
`stsPasswordResetExpires`, `security.passwordResetTtlMinutes`), REMOVES the
current password into the history, signs the person out everywhere, and hands
the administrator `…/portal/reset-password?user=<name>&token=<token>` once.
This page spends it. **Spending it SIGNS THE PERSON OUT EVERYWHERE** (#2123,
ASVS 5.0.0 7.4.3, rcbj 2026-11-24): `AccountReset.endEverySession()` asks
`logout.terminate()` for every session of the identity, as the administrator's
reset does. That matters for a link the person asked for at
`/portal/forgot-password`, which removes nothing when it is issued. A failure is
said (`STS-PORTAL-0638`) and does not undo the password. It is
`/portal/activate`'s shape and for its reasons, with
three differences:

* **GET checks the link before drawing the form** (rate limited on
  `password-reset`, `STS-PORTAL-0070`) and answers ONE sentence for every way a
  link is wrong — none issued, expired, mismatched, incomplete — with the real
  reason on the audit row (`portal.password-reset.refused`, `STS-PORTAL-0071`).
  Telling them apart to the requester would say which usernames have a link
  outstanding.
* **POST checks it again**, then refuses a mismatch and the reserved password
  (`STS-PORTAL-0072`) and whatever `credentials.setPassword()` refuses —
  the policy and the history (`STS-PORTAL-0073`) — with the form redrawn.
* **On success it spends the link, clears `pwdReset`, clears the rate-limit
  bucket, audits `portal.password-reset`, and sends a CAEP `credential-change`
  (password, create, initiated by the user)** through
  `ssf/account_signals.ts`. It signs nobody in: the page links to `/portal`,
  where the ordinary sign-in happens with the new password, for
  `/portal/activate`'s magic-link argument.
* **A RECOVERY FOR A PASSKEY HOLDER (#724, `common/CLAUDE.md` 3cq).** The
  POST asks the recovery question before it claims the link
  (`recoveryCheck()`): under `recoveryAssurance: operator-only` a link the
  person asked for themselves (`stsPasswordResetSource: self`) is refused
  403, `STS-AUTHN-0380`, with its own sentence, and stays unspent; an
  administrator's is not. A spent link then leaves a pending recovery
  (`credentials.noteRecovery()`). Where a hold is required and that write
  fails (#962, `STS-AUTHN-0382`), the link is not spent and the password is
  taken off again, so it cannot sign in with nothing pending; the link can
  be submitted again. `/portal/activate`'s finish does the same for
  somebody who held a passkey before the link was issued. The sign-in
  after either is held by `authn.ts` (`authn/CLAUDE.md`).

## SEVERAL NODES: A LINK IS CLAIMED BEFORE ANYTHING IS SET (2026-09-14, #46)

`POST /portal/activate` and `POST /portal/reset-password` claim their link in
the store (`credentials.spendActivation()` / `spendPasswordReset()`) after the
link has checked out and before a password is set, so one link POSTed to two
nodes at once sets one password. **`holdLinkClaim()` keeps the claim only for
the response that FINISHES** — `finishActivation()` and the reset's success
page mark it — and gives it back on every other answer: a mismatch, a refused
code, the authenticator step drawn before the link is spent (a 200 that does
not finish), a dropped connection. So a link behaves exactly as it did on one
node except that two requests cannot both finish it. A claimed link is the one
sentence every link failure is, audited under `STS-AUTHN-0183`.

## `portal_mail.ts`: `/portal/email`, `/portal/verify-email` and `/portal/forgot-password` (#63, 2026-09-22)

Three pages over the mail channel (`common/CLAUDE.md`, 3ay), in a file beside
`portal.ts` that is registered exactly as `portal_app_passwords.ts` is.

- **`/portal/email`** follows this portal's rule: it is signed in, and the
  identity is the session's. It shows the address on the person's own entry,
  whether it is verified, a button that mails a verification link to it, the
  one category of message that may be declined, and what was sent to them —
  never a body. It is under *Your account* for Security activity's reason: it
  is what this service SAYS, not a credential.
- **`/portal/verify-email` and `/portal/forgot-password` are the third and
  fourth pages nobody is signed in to**, beside `/portal/activate` and
  `/portal/reset-password`, and they take a username for those pages' reason:
  nobody is signed in, and what authorises them is the TOKEN, or nothing at
  all.
  - The verification GET draws a button and spends nothing, because a mail
    scanner follows every link.
  - The forgot-password page answers ONE sentence, before the work is done, so
    neither the words nor the timing say whether an account exists. It answers
    404 wherever `mail_uses.resetOffered()` says no.
  - It carries no CSRF token, because nobody is signed in to forge a request
    as. A cross-site POST can at most send a person a link they did not ask
    for. That is bounded by the rate limits and the mail ceiling, and it
    changes nothing until the link is used.
- **The reset form's sentence changed with it**: "no password you had before
  works once it is set" rather than "your old password no longer works",
  because a self-service link removes nothing until it is used.

## `portal_pseudonyms.ts`: `/portal/pseudonyms` and `/portal/verify-pseudonym` (#644)

`/portal/pseudonyms` is signed in. The person is the token's subject, and
the account API operations take no username. A name that is not an email is
a sign-in name at once. An email is not, until `/portal/verify-pseudonym`
spends the link mailed to that address. The GET of the link draws the
confirmation and spends nothing, because a mail scanner follows every link.
That page is not `/portal/verify-email`, which confirms the recovery
address. `account-api/CLAUDE.md` has the operations.

## RESOURCES I OWN (#604, 2026-10-12)

rcbj: a section of the column, *Resources I own*, with Roles, Groups, Service
accounts and Applications, "driven by the owner fields". `portal_owned.ts`
answers four GETs, `/account-api/owned/<kind>` (`KINDS`), each mirroring
`/portal/owned/<kind>`; `web_owned.ts` draws them; `NAV`'s `owned` section
lists them after *Your account*. A resource is the person's when one of its
owner values — a role's `owner`, a group's `owner`, a service account's
`stsServiceAccountOwner`, an application's `appOwner` — names the person's
entry or a group the directory says they are in (`groupsOfUser()`); each row
says which (`via`). The owners are set on the console's Owners tabs, and an
owner may add and remove other owners (#607). The person is the token's, as
everywhere here. Everything is reached lazily at request time.
`tests/portal_owned.js` holds it.

**rcbj, 2026-10-13: no list of the person's groups under the table** — each
row's `via` already names the group that makes it theirs — **and a pager on
every page**, one page or many (`pageNav(..., always)`).

### AND ONE OF THEM, ADMINISTERED (#607, 2026-10-13)

rcbj: a person updates what they own from here, through the MANAGEMENT API,
and the check that they own it is the access-control policy's owner rule —
not repeated in `/account-api` (`mgmt-api/CLAUDE.md` *OWNERS*,
`xacml/CLAUDE.md`, `common/CLAUDE.md` 3cn). So:

* **EACH ROW OPENS ITS PAGE**, `/portal/owned/<kind>?name=<id>` — the same
  path, so the column and the heading need nothing — unless the row is
  `closed` (`portal_owned.ts` asks `ownership.protectionOf()` for the rows on
  the page), which says so instead.
* **THE PAGE IS DRAWN FROM `/admin-api`**: a `PortalPage` may carry
  `admin(query)`, the management API path whose GET answers it for that
  query, and the runtime reads it with the OWNER TOKEN; the view is
  `{ owned: { status, answer, canWrite, query } }`. A refusal — the owner
  rule's sentence, or why there is no owner token — is drawn, in English.
* **ITS FORMS POST THERE**: `data-admin="/admin-api/<kind>/<action>"`, sent
  as JSON with the owner token (`submitOwned()`; `fields.<attribute>` and
  `lines.<attribute>` become an `update-fields` body's `fields`), and the page
  is drawn again with the answer's message, a regenerated client secret said
  once, or the errors. The controls are the template's default owner
  actions; a realm whose policy narrows them refuses, and the refusal is
  drawn. Without `owner:write` the page draws no form.
* **THE OWNER TOKEN** (`web_portal_runtime.ts`): the sign-in names TWO
  resources — this realm's `/account-api` and `/admin-api` (RFC 8707,
  `SpaClient.formOf()` repeating the parameter) — and asks for
  `owner:read owner:write` beside `account:manage`. The code is redeemed for
  the account API, and the management API's token is REFRESHED from the same
  grant with `/admin-api` as its resource when an owner's page asks; the
  refresh token keeps both resources (`oauth-oidc/CLAUDE.md`), and one
  rotation chain serves both. The authorization server issues the owner
  scopes only to a person who owns something, so `scope` on that answer is
  what `canWrite` reads. The shell names `/admin-api`'s listener where it is
  elsewhere (`data-sts-api`, and `connect-src`).

## CONNECTED ACCOUNTS (#565, 2026-10-19)

`/portal/connected-accounts` (`portal_connected_accounts.ts`,
`web_connected_accounts.ts`) is where a person connects a consumer or social
provider to their own account. It is two `/account-api` operations, on the
claim sources' pattern: Connect answers `location`, the provider's address.
**There is no callback of this page's own**: the provider answers at the
federation module's assertion consumer service, where every check of a
federated sign-in is made, and `federation_sp.ts`'s `finishConnect()` writes
the link and sends the browser back with `done` or `problem`. The browser
binding is the federation module's `sts_fed_link`, set on Connect's answer.

The account-takeover checks are this page's, before anything starts:
* a sign-on session (`STS-PORTAL-0610`) whose risk is LOW or unscored
  (`STS-PORTAL-0611`, a refusal, never a step-up);
* an authentication within `federation.connectRecentAuthMinutes`, or the
  answer is `stepUp` (`prompt=login`, `max_age`).

**Any authentication counts as recent, not only a password**, a departure
from the plan's "authenticated locally" (2026-10-19). A person whose account
a provider made has no password here, and proving that provider again proves
the account. The federation module and the directory are reached at request
time (8a-acct is before 10c and 21). `federation/CLAUDE.md` has the
federation half.

## A skipped device binding on the Overview (#743, 2026-10-25)

The Overview's "Bound to this browser" row already said yes or no
(#725). A sign-on whose fact is `skipped` says "binding skipped" and the
reason tokens the session stored (`overview.deviceBoundSkipped`,
`{reasons}`, in every base catalog). `fact` and `reasons` are
language-free on the account answer; the browser translates. `pending`,
`timedout` and `none` stay "No". The portal is this origin, so it does
not use a site-scoped or federated DBSC session.

## SHARING: `/portal/shared` AND `/portal/shared-with-me` (#1168 phase 3, #1192)

User-Managed Access 2.0's two pages, a section of their own (rcbj's
decision 7). **The first page writes a POLICY**: each share is one XACML rule
in the person's own document (`uma/uma_owner_policy.ts`; `uma/CLAUDE.md`
argues the fixed shape and why a card is drawn only for a rule that rebuilds
to the same XML). One `POST /account-api/shared` takes the form's `action`
(`share`, `unshare`, `alfa`), the consents page's arrangement. **A01 holds as
everywhere**: the owner is the token's subject, a resource named in the form
must be theirs and a share named for removal must be in their document
(`tests/portal_shared.js` D1). The section is always in the column; the page
says when UMA is off.

## THE OVERVIEW'S PROFILE PHOTO (#719, 2026-11-05)

`web_photo.ts` turns a chosen file into a centered square of at most 720 pixels
on a canvas, and that one result is both the preview and the hidden field Save
sends, so Save stays disabled until there is one. **Everything goes through
`data:` URLs** because the portal's `img-src` is `'self' data:`; a `blob:` URL
would need the policy widened, and nothing else wants it. The limits arrive on
the Overview's `photo.limits` and are the server's to enforce:
`common/CLAUDE.md` (3db).


## `/portal/openpgp`: A PERSON'S OpenPGP KEY AND MAIL ENCRYPTION (#1955 P6, 2026-11-20)

**#2308 took this page out of the column.** The cards are the OpenPGP and
S/MIME tab of `/portal/tokens-and-keys`, and the address opens that tab.
The account API below is unchanged, and the forms still post here.

Until then, under *How I sign in*, beside Security keys, drawn by
`web_openpgp.ts` from
`GET /account-api/openpgp` (`account_openpgp.ts`): the registered key, the
registration (ask for a challenge, sign it with `gpg --clearsign` — the card
signs on a YubiKey — paste key and signed text), the Web Key Directory
opt-in, the S/MIME certificate and the mail encryption choice. Seven acts on
`POST /account-api/openpgp` (`challenge`, `register`, `remove`, `publish`,
`withdraw`, `mail-encryption`, `smime`), all `recentAuth`: what mail to a
person is encrypted to decides who can read their reset links. The username
is always the token's subject. The logic is `common/openpgp_keys.ts`
(`common/CLAUDE.md`); the words are `portalOpenpgp`'s, every base catalog.

## `/portal/self-service`: THE HOSTED SELF-SERVICE PAGE (#1395 phase 3, 2026-12-19)

`portal_registration.ts` held `/account-api/self-service` from PR #2754,
an API only; phase 3 of #1395 asks for a hosted page as well, and this is
it. `GET /account-api/self-service` (`selfServiceView()`) is the page's
view and `web_self_service.ts` draws it. The page holds no rule: what is
offered is `RegistrationPolicy.allowed()` over the realm's switches, and
every refusal is the operation's.

* **The master switch off is a 200 that offers nothing**, not the 403 the
  acts answer, because the column already hides the page then
  (`PortalOffers`' `selfService`, `selfService.enabled` AND
  `portalPages.selfService`), and `tests/account_api.js` draws every page
  for a person who is signed in.
* **A section that is off reads nothing.** The view reads a store only for
  a section its switch offers; a section that cannot be read says
  `readable: false` and the rest is drawn.
* **One form per profile attribute**, so a save writes that attribute and
  no other (a whole-profile form would write every value back), and a
  value held several times is one line each. The runtime's
  `typedFields()` gained `data-lines`, `data-boolean` and
  `data-object="attributes"` for it; `tests/account_api.js` 2d reads a
  dotted name's head as the member.
* **The export is a POST twin** (`postSelfServiceExport`) answering
  `files`, because the runtime saves an act's files and a GET answer is a
  page's view. It changes nothing and records the GET's audit row.
* **A deletion request answers `signedOut: true`**: the account is
  disabled, and the next page would be refused.
* **The view asks for a recent sign-in**, as the GETs it draws from do.
* **Marketing goes both ways (rcbj, 2026-12-19)**: `acceptMarketing()` is the
  withdrawal's twin, offered (`canAccept`) to a person who has not agreed
  while `selfService.marketingConsent` is on (`RegistrationPolicy`'s
  `acceptMarketing`). Each is a versioned line appended under the person's
  `RegistrationLock`, and a change to what is already their choice writes
  nothing — two tabs agreeing at once write one line; a lock not taken is
  `STS-SREG-0047`. `marketingAccepted()` reads any `marketing <version>` but
  `0` as yes.
* **Every answer is in the person's language (rcbj, 2026-12-19)**:
  `say()` reads `portalSelfService.say.*` through `ctx.translatorFor()`,
  as the other providers do. Audit notes stay English. **An attribute
  value's refusal too** (rcbj's answer on #2969): `ldap/person_editor.ts`'s
  `checkCreateValues()` answers its English `error` AND a `reason` — the
  rule it applied (`several`, `tooLong`, `control`, `policy`,
  `format.<format>`) and its parameters — and the answer is
  `say.editor.<rule>`; the English goes on the audit row. A rule not in
  `EDITOR_REASONS` is answered `say.field`, so a new format in the editor
  owes a sentence in every base catalog (the test reads `FORMAT_HINTS`).
  The editor's English is unchanged for its other callers.

`tests/self_service_portal.js` holds all of it, the marketing lock and
the languages included; `tests/terms_reacceptance.js` holds the terms
step.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`PortalProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## `web_agent_tabs.ts` and `web_typed.ts`: Agents is one page (#3272, 2026-12-24)

**Resources I own → Agents** has a tab for each agent list, in place of five
entries under How I sign in (rcbj). A tab keeps its address and its operation;
`web_portal_pages.ts` wraps the row of every page at or under a tab's address,
so a new tab is a row of `TABS`, a name in `portalAgents.tabs`, its member in
`PortalShell.offerKeyOf()` and `offers.pages`, and its own page row.
`/portal/agents` has no row: the runtime replaces it with the first tab the
person has.

**`offers.tabs` hides a tab and never a page.** The server says it only where
it read the register, and the address still draws: a link to a request answered
since must not say that the page is off. `offers.pages` (an administrator's
switch) is the one that does. **`offers.waiting` is read with `/me`, once a
load**; a list that is drawn puts its own number in its place.

`web_typed.ts` keeps what was typed while the reader is on another tab, in
memory only. `common/web_page_state.ts` keeps choices alone because it uses the
browser's storage. `tests/portal_agent_tabs.js` holds all of it.

## `portal_agent_sponsorships.ts` and `portal_agent_accountability.ts` (#3028, section 23, 2026-12-23)

The first lists who asked the person to sponsor an agent, takes the answer,
and lists the agents they are the deputy of. **Somebody else's request is
answered as one that does not exist.** Accepting resumes nothing
(`common/agent_handover.ts`). The second is the realm's accountability record,
for the one person `agents.accountablePerson` names: the page has no line in
the column, and the first one links to it for that person only. **What is
signed is the digest the page drew**, sent back with the form, so a record that
changed in between is a 409. An old or a weak sign-in answers 403 with
`stepUp`, as an approval does.

## `portal_agent_approvals.ts`: answers from two sides (#3259, 2026-12-24)

`decided()` is the whole of an answer (the policy, the engine, the codes) and
knows no request and no response, because two callers use it: this cell's own
handler, and `common/cell_approvals.ts` for a person homed in another cell.
**A rule about who may answer goes there and never in `answer()`**, or a person
homed elsewhere escapes it. `answer()` picks the cell by the form's `region`,
and `said()` and `refused()` put the outcome in the person's words. `page()`
merges what other cells send, which is drawn there; `view.elsewhere` is what is
missing and why, and the page may not say "nothing waits" while it has an entry.

## `portal_agent_supervision.ts`: the Agent Supervisor's page (#3271, 2026-12-24)

What waits for somebody, one agent, and one act (`web_agent_supervision.ts`
draws it). **Who may is the policy's**, twice: `may` in an answer is a preview
that decides which buttons are drawn, and the act is decided again by the
register that does it (`agents.act()`) or here before a delegation or a hold is
touched. **Lists come from indexes** (`Agents.waiting()`,
`AgentHolds.list()`), so there is no search by a part of a name. **`seen` is
the mark of the state a row was drawn in**: an act on an agent or a delegation
runs alone in the whole service (`RegistrationLock.withLock`) and compares it
there, so the second of two supervisors is a 409 with who was first. The later
one waits for its turn (`inTurn()`), at most two seconds. A hold has
its own claim, and its two refusals are answered the same way. The act's row
in the audit log is `agent.supervision`, beside the register's own.

**An agent's state never stands alone where part of it is still suspended.** A
resume brings back no credential and no delegation, so a row and the page
carry `stillSuspended`, and each suspended delegation `resumedBy`. The hosts
come from `AgentQuestion.hostsOf()`, which counts a suspended credential so a
hold can be placed before it is activated; the decision (`hosts()` there)
counts an active one only.

**A host's own supervisors (#3523) scope every list, and each list stays
bounded without a walk.** `scopeOf()` reads, from the hosts' indexes, the
hosts the person supervises (at most `HOSTS_MAX`) and, for a realm
supervisor, the hosts that name their own (which are excluded). A host-only
supervisor's waiting list is `Agents.waitingOn()`, the exact
`waiting-runs:<word, client or platform ref>` slot, one page per ref; a
realm supervisor's is the realm index window as before, with each row of the
window dropped where `supervises()` says no, so **a page may hold fewer rows
than `per`, and the count is the index's total, an upper bound** (rcbj has
not been asked whether that leaks how many other hosts' agents wait). Holds
are `AgentHolds.list()` by host, with `exceptHosts`. The answer's `own`
leaves `supervisor` out: supervising an agent is not owning it.

## `portal_agent_delegations.ts`: a person's own delegations (#3028, 2026-12-23)

**None of the three agent pages decides who may.** `portal_agent_door.ts`
describes the token's person and asks the access-control policy; a page gives
it the relation and the state and answers what it is told. Somebody else's
object is answered as one that does not exist, by the policy's reason.

**The delegator and the sponsor are the token's person, never a field.**
Somebody else's delegation is answered as one that does not exist, to read and
to change. **A person resumes only what they suspended here**
(`AgentDelegations.suspendedThrough()`): a suspension by an administrator, or
by the agent's or the sponsor's own change, is not theirs to undo, and an
administrator who suspends a delegation the person already suspended takes it
over. The history a person reads says which changes were theirs and does not
name the administrator who made another. `DELEGATIONS_MAX` bounds what the
grant form reads on each request; `/admin-api` has no such bound.

**An application whose client another agent holds is that agent, and no
place, with one exception: the agent's own gateway** (`reachOf()`, rcbj
2026-12-30). A gateway is always an application and may also be an agent;
where the agent's application names it in `oauthAgentGateway`, its
application is offered as a place (its permissions, its audience) and its
agent is still listed among those the requests go through. That is what lets
the agent form use the same three applications as the application form.
The offer is a convenience, not a boundary: the folded typed form takes any
audience, and the register and the token endpoint decide. Do not widen it to
every agent-held client: a place is where the person's permissions are used,
and an intermediate agent is not one. `tests/agent_delegation_portal.js` 8.

## `portal_agent_evidence.ts`: the page a mailed link opens (#3028, 2026-12-23)

`/portal/agent-evidence` is where a person answers a workload-evidence link
(`common/agent_evidence_mail.ts` gathers the facts and asks).

* **It is a `person` page with a link's token**, the only one. The link says
  which request this is and the access token says who is answering, and
  whether they may is the access-control policy's (`agent-evidence`, `read`
  and `submit`, asked with the relation `addressee`). So the operation and the page each carry `linkToken: true`,
  and the runtime sends the fragment's token as `X-Link-Token` to such a page
  and to no other: an undeclared header is refused.
* **It is not in the column**, so it has no `portalPages` setting.
* **The GET spends nothing.** A refusal carries a `view`, which the page
  draws.
* **A token is never handed back by an API.** There was a `reveal` on
  `/admin-api` that minted a second one, which let whoever could call it skip
  the mailbox; it is gone, and so is a submit there.

`tests/agent_evidence_mail.js`, `tests/agent_evidence_routes.js`,
`tests/spa_write_scope_step.js` (10) and, with a real message,
`tests/protocol/sts_agent_workload.js`.

# logout/

The protocol-independent sign-out:

| File | What it is |
|---|---|
| `logout.ts` | `GET|POST /logout` — the model of what a live session IS across every family, the inventory, the termination, the shell, the JSON door, the page's two operations' logic, and the signed-out document (`/logout/signed-out`). |
| `web_signout_pages.ts` | The static sign-out's page table and renderers (#577): the inventory, a result with nothing to fan out, the two refusals. The bundle `logout/signout.bundle.js` (`StsSignout`). |
| `web_signout.ts` | The static sign-out's runtime (#577), served at `/logout/signout.js` (`signout-spa.js` on disk). |
| `web_logout.ts`, `web_sessions.ts` | The CONSOLE's `/admin/logout` and `/admin/sessions` (#446), drawn from `/admin-api`; `admin-ui/CLAUDE.md` carries them. |

It is a directory of its own rather than a file in `authn/` or in `common/`, and
each of those was considered:

* **Not `common/`.** That directory's entry test is *more than one family needs
  it*. This is the opposite shape — one module that needs EVERY family — and a
  `common/` file requiring `kerberos/` and `ldap/` would be the layering
  inversion `common/CLAUDE.md` says it exists to prevent. It is the same
  argument that keeps `delegationPolicy()` in `krb5_principals.js`.
* **Not `authn/`.** That directory owns the session and its two modules are the
  two halves of ONE ceremony, required 8th. This one is required SECOND TO LAST
  because it reads nine modules, and two files of one directory sitting at
  positions 8 and 23 in the require order is exactly the kind of thing this
  repository documents obsessively rather than the kind it should create.
  Signing in and signing out are also not one act: one is a protocol module's
  dependency and the other reaches across all of them.

---

## What it is for

Every family here that can sign somebody IN has a sign-out of its own, and each
signs them out of ITSELF:

```
/oauth2/logout          OpenID Connect RP-Initiated Logout
/wsfed?wa=wsignout1.0   WS-Federation 1.2 section 13.2.4
/saml2/slo              SAML 2.0 Single Logout
```

None of them is the question a person arrives with, which is *what am I still
signed into, and how do I stop being signed into it*. That question is
protocol-independent and so is this answer: ONE list of everything this service
is still holding for one identity, a checkbox against each, and — by default — a
button that ends the sessions, tokens, codes and connections. Verifiable
credentials, and the DIDs they are bound to, stay valid.

**It is the same shape `common/delegation.js` takes and for the same reason.**
Eight delegation mechanisms in three families collapse to one model because the
question is protocol-independent. So does this one.

---

## Rule 3m: it is a route module that holds NO state, and that is the rule to keep

Every row is read live from the module that OWNS that thing, and every
termination is a call into that same module:

| Family | Read from | Ended by |
|---|---|---|
| Browser sign-on session | `authn.js` | `authn.endSessionById()` |
| OIDC relying parties | `frontchannel_logout.js`, off the session | forgotten there, notified by iframe, and POSTed a Logout Token by `backchannel_logout.ts` |
| WS-Federation realms | `wsfed.cleanupTargetsFor()` | forgotten, cleanup image |
| SAML 2.0 service providers | `saml2_sso.logoutTargetsFor()` | forgotten, LogoutRequest link |
| Federation partners (#167) | the session's `fedPartnerSession` | the partner's own sign-out, a link or form from `federation_slo.partnerLogoutFor()` — from `/logout` in the person's browser only |
| OAuth grants (#432) | `grant_management.ts`'s register | `grantManagement.revoke()` — the client's DELETE, performed for the person |
| Tokens | `admin_stats.js` | `stats.revoke()` — the ONE revocation set |
| Authorization codes | `oauth2.outstandingCodesFor()` | `oauth2.dropCode()` |
| Pre-authorized codes | `vc_offers.preAuthorizedCodes` | deleted there |
| Directory connections | `ldap_server.boundConnections()` | `ldap_server.dropConnectionsFor()` — the only pair here that may be answering about another PROCESS's sockets; see the LDAP bullet below |
| Kerberos tickets | `krb5_principals.signedOutAt()` | `krb5_principals.signOut()` |
| Wallet credentials | `oid4vc/vc_issued.js`'s register | `vcIssued.disown()` — the one row here whose end this service ENFORCES, at `/authn/wallet` |
| GNAP grants (#432) | `gnap/gnap_revocation.ts` (`grantsHeldBy()`) | `gnapRevocation.endGrant()` — the client's section 5.4 revocation, performed for the person |
| Everything already issued | `admin_stats.js`'s artifacts | **nothing can** |

**A cache here would be a second answer to "is this still live", and the wrong
half of it would be the half on the page somebody is about to act on.** That is
the one-store rule the revocation set already keeps, applied to nine stores at
once.

## It is a plain require of everything and needs no slot — except one

Rule 3e's test: a slot is what you reach for when a require would close a cycle
or move a route. Neither applies to the nine requires at the top of `logout.ts`,
because `common/protocol_stack.ts` requires this module SECOND TO LAST — after
every one of them, before `sts_metadata.ts` — so each is a cache hit that
registers nothing, and nothing in this service requires this file back.

**The one exception is `admin.js`, and it fails the test BOTH ways round**,
which is why `setLogoutReader()` exists and is the console's sixth slot. This
module requires `ldap_server.js`; `ldap_server.js` requires `admin.js`; so
`admin.js -> logout.ts -> ldap_server.js -> admin.js` is a cycle, and it would
also drag every `/admin/ldap/*` route into the router ahead of the console's own. The
slot carries ONE object — `FAMILIES`, `inventoryFor`, `terminate` — validated
whole at install time, because a partial one would leave `/admin/logout` listing
what is live and unable to end any of it.

**Do not add a second slot for a family added later. Add a row to `FAMILIES`.**

---

## Six things that are load-bearing

**A FAMILY IS ONE ROW IN `FAMILIES` AND THAT IS THE EXTENSION POINT.** Each
carries `collect(ctx)`, optionally `terminate(row, ctx)`, `endOrder`, and the
prose three surfaces print. A new protocol that grows a session is one entry.

**THE READING ORDER AND THE ENDING ORDER ARE NOT THE SAME ORDER**, and that cost
a silent bug the first time this ran. `FAMILIES` is in the order a person should
READ — the session first, because everything else hangs off it or was issued by
it. Ending in that order destroys the session BEFORE the relying parties,
service providers and clients whose lists live on it, so the first global logout
ended the session and then found nobody to notify: every federated partner went
on believing the person was signed in, and the page said so in a way that looked
like there had simply been nobody to tell. `endOrder` is the fix — federated
lists first, credentials next, **sessions last** — and a family added without one
sorts to the end, which is safe for anything that does not depend on a session
and wrong for anything that does. **State it.**

**WHAT CANNOT BE ENDED IS LISTED ANYWAY, WITH THE REASON.** A SAML assertion in
a service provider's hands, a Kerberos service ticket in a cache, an X509-SVID
already minted: none can be recalled, by this service or by a real one, because
nothing consults the issuer when they are presented. **Filtering those off the
page would make a global logout look complete when it is not**, which is the
single most misleading thing this endpoint could do. They are rows with no
checkbox and a sentence — the same decision `/admin/sts-metadata` makes about
coverage notes.

**IN PRODUCT A SIGN-OUT REVOKES THE ACCESS TOKENS OF ITS SESSION (#1449, ASVS
5.0.0 7.4.1)**, in `Authn.dropSession()`: this service is what consults them, so
that much can be recalled. The rest of this paragraph stands.

**A SIGN-OUT NEVER ASKS THE PERSON TO SIGN IN AGAIN (#2457, rcbj,
2026-12-07).** Ending every other session, ending one other session, an
empty selection and a sign-in older than `account.recentAuthMinutes` all
proceed on the session already held, in every mode. Nothing may stand
between a person and leaving. The page draws no sign-in prompt for the
act, and neither door answers with one. `STS-LOGOUT-0015` is retired: it
recorded the refusal this decision removed. Viewing the live sessions
stays, and ending any or all of them stays. The account step stays: it
asks which account to sign out when several are signed in on one browser,
and that is not a sign-in. `account.recentAuthMinutes` stays for the
portal and the console, where a credential change still asks for a recent
sign-in. ASVS 5.0.0 7.5.2 asks that ending another session follow a fresh
authentication; that clause is not met on purpose. #1521 recorded the
earlier rule and stays closed. `tests/logout_api.js` section 9 holds both
doors.

**The page's refusals are catalog sentences since #2006**: the subject's
(`refusedNameMessage()`, `nobodyMessage()`) and the account step's are
`refusals.logout.*` `Sentence`s, which the page draws
in its language and the JSON door's `error_description` sends as English. A
result row's failure (`ok: false` from a family's `terminate()`, and the
loop's own *no answer*, *ending this failed* and *cannot be ended*) is a
`refusals.logout.row.*` sentence: `message` keeps its English everywhere —
`/admin/logout`, the JSON door, the sealed result — and the page's result
view carries the key beside it as `said`. A success row, and an inventory
row's `why`, are still the model's English.

**THIS SERVICE DOES NOT RECALL ANYTHING IT HAS ALREADY ISSUED** — a SAML
assertion, a Kerberos service ticket, an X509-SVID. **Still true, and QUALIFIED
since 2026-09-05: it now DISOWNS them.** A sign-out marks each revoked in this
service's own record, which is a different claim from recalling one and must
never be drawn as the same — the credential still verifies, still decrypts,
still chains, because nothing consults this service when it is presented and
nothing can be made to. What the mark buys is that a sign-out can say what it
disowned, that CAEP can carry it to a receiver that subscribed, and that SAML
Single Logout can carry it for an assertion from a browser profile.
`revocationReach` on every row of the issued list is the field that keeps the
two apart.

**THE DEFAULT IS GLOBAL.** A POST that selects nothing ends every session,
token, code and connection. It leaves verifiable credentials, and the DIDs
they are bound to, valid, and says so on the rows it did not end. Ticking
those rows still ends them. `/admin/logout`'s `end` action is the ONE place
that differs the other way — an empty selection there is refused — and an
administrator's global sign-out still disowns the credentials. The difference
is intent: an empty form on the console is a reader who ticked nothing, an
empty body at `/logout` is a caller asking for everything the page's button
ends.

**A CREDENTIAL NEVER APPEARS IN A ROW ID.** An authorization code and a
pre-authorized code are redeemable for tokens, so a row's handle is
`sha256(code)` truncated and the value stays in this module. `inventoryFor()`
strips `secret` before returning. A code in a form field is a code in a browser
history; a code in a JSON reply is a code in a log.

**IDS ARE RE-RESOLVED AT TERMINATION AND NEVER TRUSTED FROM THE FORM.** A page
can be posted an hour after it was drawn. Acting on the list it carried would end
something that has since been reissued under the same id.

---

## Three surfaces, one behaviour

| Surface | Who | Gate | Difference |
|---|---|---|---|
| `GET|POST /logout` | a person, about themselves | none; the page's act is bound to the `sts_session` cookie (#577) | defaults to the session cookie; **renders the notifications**, because they are iframes in that person's browser — in the server-drawn signed-out document since #577 |
| `GET|POST /admin/logout` | an operator, about somebody | Admin Read / Admin Write | always names a `user`; filters, pages, and has the two **NON-SPEC undos** |
| `GET|POST /admin-api/logout[/{action}]` | a test or a machine | an access token carrying `admin:read` / `admin:write` (`mgmt-api/CLAUDE.md`) | the same two functions; four actions |

The console and the API call `admin.js`'s `logoutView()` / `logoutAction()`,
which call this module — rule 7, which is what makes them one behaviour rather
than three.

**`/logout` needs no console role, and that is not an oversight.** Signing
yourself out must not require a role that signing in did not.

**`logout.anyUser` is on by default** and lets `?username=` name somebody else
— **in development mode**, where it grants nothing that was not already true: no
sign-in screen there checks a password, so anybody who can reach this port can
BECOME that person in one request and log themselves out. What it buys is a
headless test.

**IN PRODUCT MODE IT IS IGNORED, AND UNTIL 2026-09-12 IT WAS NOT.** The
paragraph above is a development-mode argument, and product mode verifies a
password at every door — so what was left was an ANONYMOUS request, holding no
cookie and no credential, that ended any named person's sessions, revoked their
refresh tokens and dropped their directory connections. `anyUserAllowed()` is
`mode.opensTestControls()` AND the setting now. Where naming somebody else is
closed, a name that IS the signed-in caller's own is still honoured, because
every form the inventory page draws posts the name it was drawn for; anything
else is a 403 naming the operator's door. **The choice was "only the signed-in
caller" rather than "an administrative credential on `/logout`"**, because that
credential already has a door — `/admin/logout` and `/admin-api/logout` — and a
second way to present it here would be a second answer to who may end somebody
else's sessions. `tests/session_clocks.js` section 5 pins it.

**Where naming somebody is open, a name spelt like a principal of this
Kerberos realm is that principal's person (#3215)**, so the page carries an
account whose own name is spelt that way by its subject (`carriedName()`), in
its forms and in the link to what is left. `common/CLAUDE.md` 3at has the rule.

---

## THE PAGE IS A STATIC SURFACE, AND THE RESULT THAT FANS OUT IS NOT (#577, 2026-10-12)

#569 converts every page this service defines for itself into a static
surface (`common/CLAUDE.md` 3cl); **the specifications' sign-outs —
`/oauth2/logout`, the front-channel iframes, back-channel, SAML and
WS-Federation single logout, `/federation/slo`, `check_session` — are not
touched** (#569's rule), and nothing they answer changed.

* **A browser's `GET /logout` answers the SHELL** (`shell()`,
  `ShellDocument`, `/logout/signout.js` and `/logout/signout.css`), after
  the same two decisions it always made first: no session and no name is a
  302 to sign in; a name that may not be used is the shell too, and the
  page draws the API's refusal. **Script is required**: the `<noscript>`
  says so and nothing else is drawn.
* **The page's view and act are `GET` and `POST /authn-api/logout`**
  (`authn/CLAUDE.md`), whose logic is `signOutView()` and `signOutAct()`
  here: the inventory as `inventoryFor()` lists it, and the act through
  `endFor()` — the one place a sign-out from either door calls
  `terminate()` and clears the cookie. Bound as every act on that API is:
  JSON, an Origin of this service, the `X-CSRF-Token` of the cookie's
  session. Under `/authn-api` rather than an API of its own because it is
  the same session, the same cookie and the same binding, and `/logout` is
  the authentication service's application.
* **THE INVENTORY IS TWO TABS (rcbj, 2026-10-12)**, through the console's
  `WebKit.tabbedPanels()` and tab rules in `LOGOUT_CSS`, with no script of
  their own. **Sign out** opens by default: the global sign-out, then every
  live SESSION in ONE list — the families in `SESSION_FAMILIES`: sign-on,
  relying-party and partner sessions, directory connections, Kerberos
  tickets (`sessionList()`: a checkbox where it can be
  ended, a dash with the reason as its tooltip where it cannot, what it is,
  its protocol family, since and until) and the ticked-items button.
  **Details** holds everything else: the TOKENS AND CREDENTIALS (tokens,
  grants, codes, wallet items, GNAP grants, what was issued), each family
  with its checkboxes and a ticked-items button of their own (rcbj, later
  the same day: the first tab lists sessions only), then the live count, each family's label,
  protocol and specification, what a sign-out does to it, its rows' details
  and refusal reasons (`familyDetails()`, read-only), the rows not listed,
  and who may be named here. The JSON is unchanged; the browser jobs press
  Global logout, which is on the first tab.
* **THE RESULT IS TWO KINDS OF PAGE, by rcbj's plan on #577.** Where the
  act leaves the browser something to do — `fanOutOf()`'s iframes, cleanup
  images, LogoutRequest links and back-channel table, or a partner's
  sign-out — the result is the SERVER-DRAWN document it always was
  (`resultPage()`, unchanged, its policy the fan-out's), at `POST
  /logout/signed-out`: the act answers a `form` the runtime POSTS AS A
  NAVIGATION, carrying the result. Where there is nothing to fan out the
  act answers the result's `view` and the page draws it in place.
* **BOTH KINDS OF RESULT ARE TWO TABS (rcbj, 2026-10-12)**, with the
  inventory's ids and rules. **Sign out** says only that the person is
  signed out (or that nothing was ended), then a button to the user portal
  (`/portal`, root-relative so the realm prefix is added); the signed-out
  document also keeps the partner sign-outs (#167) there, because each is a
  step the person has to take. **Details** holds the rest: the model's
  message, what was ended and what was not, the fan-out (its iframes and
  cleanup images load from a hidden panel all the same), and what is still
  live.
* **THE RESULT TRAVELS WITH THE BROWSER, MACed, and nothing here stores
  it** — rule 3m is that this module holds no state, and the document may
  be drawn by another node or request worker than the one that ended the
  sessions. `sealResult()` deflates it and MACs it under the `logout-result`
  cluster secret (`cluster/cluster_secrets.ts`) with the realm and a
  five-minute expiry; `openResult()` refuses anything else
  (`STS-LOGOUT-0008`), and the document refuses a post from another
  origin (`STS-LOGOUT-0009`) — taking `Origin: null` only with
  `Sec-Fetch-Site: same-origin`, because every page here is sent
  `Referrer-Policy: no-referrer`, under which the runtime's own navigation
  carries a null Origin (found over CDP). Not encrypted: it is what the document
  shows the person. Drawn again within its life it only fans out again to
  sessions that have already ended. The document mints no arrival cookie
  (`NOT_ARRIVAL_PATHS`).
* **The JSON door is unchanged**: `GET /logout` asking for JSON and `POST
  /logout` with a JSON body or `Accept: application/json` answer as they
  did, and a body refused is now JSON (`STS-LOGOUT-0003`) where it was a
  page. **A FORM POSTED TO `/logout` IS NO LONGER AN ACT**: it is sent to
  the page with a 303 (`STS-LOGOUT-0010`) and ends nothing. The portal's
  Sign out of everything opens the page (a GET form) since.
* **Nothing ticked ends nothing**, as the page says under the button: the
  runtime sends no act for the ticked-items button with no box ticked. An
  act with an empty selection is still a GLOBAL sign-out — the JSON door's
  documented default, above — so the page keeps its own promise itself.
* **The page's rules are `LOGOUT_CSS`**, inline in the signed-out document
  and served as `/logout/signout.css`, so the two cannot drift
  (`tests/logout_api.js` 6d holds them byte-equal).

**Tests**: `tests/logout_api.js`; the round trip's sign-out cases in
`tests/tools/web_surfaces.js`; `tests/tools/authn_screen.js`'s `signOut()` in
process and `tests/protocol/authn_signin.js`'s `signOut()` over HTTP, which
every job that signed out through the form now signs out through.

### A realm's sign-in appearance (#717, 2026-11-04)

`/logout` is in the card family rcbj's D4 names, but it does not link the
card's stylesheet, so it takes a realm's appearance (`common/branding.ts`)
itself:

* **The shell says `branded: true`**: `ShellDocument` links the realm's
  `/web/theme.css` after `/logout/signout.css` and puts the brand facts on
  `<html>`, and the runtime is a `WebSurface`, whose `put()` draws the brand
  header and the title from them. For a realm that set nothing, nothing.
* **`LOGOUT_CSS` reads the custom properties** — the text, the quieter
  text, the rules, a code's ground — each falling back to the literal it
  replaced. The `.ok`, `.warn` and `.err` boxes pin the `#111` they always
  inherited, since their pale grounds are not the realm's; the grey
  buttons and the tabs keep their own literal colours for the same reason.
  The account control's rules go through `WebCardCss.themed()`.
* **A realm's page gets a card.** This page never had one: its text sits on
  the page. The contrast rule holds the realm's text and links against the
  CARD colour, so under `html[data-sts-layout]` the page colour is behind
  and the body is a card in the card colour; the header is at the top of
  that card for `centered`, and a band in the accent colour across the
  card's top for `banner` and `split` (a panel beside a page of tables
  would leave them no room). Links take the accent at `:where()`
  specificity, so the button-like links and the tabs keep theirs.
* **The signed-out document that fans out is NOT branded.** It inlines the
  same `SIGNOUT_CSS` (6d still holds the two to the byte), but it links no
  theme and carries no layout attribute, so every rule above is inert
  there: it is the specifications' fan-out document, and #569's rule leaves
  a specification's document as it is.

`tests/branding_surfaces.js` holds the shell with and without an appearance
and the stylesheet's properties.

## SEVERAL ACCOUNTS IN ONE BROWSER (#561, 2026-10-19)

`authn/CLAUDE.md`, *Several signed-in accounts in one browser*, is the
design; this is the sign-out half (the plan's section 5, D5). **With
`authn.multipleAccounts` off nothing below exists**: no step, no `account`
in any view, the operations below 400 (`STS-LOGOUT-0013`), the cookie
cleared exactly where it was (`tests/multi_account_logout.js` 1).

* **THE ACCOUNT STEP COMES FIRST** where the browser holds more than one
  signed-in account and the request names none (`accountStep()`): `GET
  /logout` answers the shell rather than sending the browser to sign in —
  `sessionOf()` answers nobody for such a browser, which used to mean "sign
  in first" — and `GET /authn-api/logout` answers the step's view, `state:
  'accounts'`: each account by KEY, its names and whether it is the
  browser's default, never a sid. **`login_hint` PRESELECTS** one (the
  console and the portal pass the tab's own account) and chooses nothing,
  because a sign-out is the person's act. The JSON door answers 409
  `account_choice_required` with the accounts (`STS-LOGOUT-0011`).

  | Operation | What |
  |---|---|
  | `GET /authn-api/logout/accounts` | the step's view, whatever the number of accounts; `csrf` |
  | `POST /authn-api/logout/accounts` `{ account }` | a key: `next: inventory`, the address `/logout?account=<key>`; `all`: every account in this browser signed out, answered as the act is (the result's view, or the signed-out document's form); 409 a key no longer signed in here (`STS-LOGOUT-0012`) |

* **THE STEP AFTER IT IS TODAY'S INVENTORY** for that person, its forms
  carrying `account` (`view.account`), and `subjectOf()` hands it to
  `authn.hintAccountKey()` first: a key chooses only among THIS browser's
  accounts, whose cookie proves the browser holds them. A posted `username`
  is a SOFT hint there — the caller's own account among several.
* **EVERY ACCOUNT IN THIS BROWSER is each person's own global sign-out**,
  one after another — their sessions, tokens and codes wherever they are,
  credentials spared, as the inventory's first button does for one person —
  and one result (`mergedResult()`) drawn or fanned out. The plan said
  "every account in this browser" and left what each one loses open; the
  person's global sign-out is the one act this page already defines for a
  person, and the narrower reading (this browser's sign-on sessions only)
  would leave tokens and relying-party sessions behind with no page to end
  them from.
* **THE COOKIE**: `endFor()` calls `authn.afterAccountSignOut()` instead of
  clearing the cookie — it is cleared only where the browser's DEFAULT
  session ended, the next live account then becomes the default, and an
  account that signed out moves to the set's remembered accounts (the
  session's end does that, as for any ending). Signing alice out of a
  browser whose default is bob leaves bob's cookie alone.

* **A SIGN-OUT THE NETWORK DROPPED SAYS SO (#731).** The sign-out
  surface's act that cannot reach the service (`SignoutSurface.send()`,
  a rejected fetch) answers a refusal drawn over the page — *nothing was
  signed out* — where its rejection used to go unhandled and the page said
  nothing, leaving the person to assume it had worked. Nothing changed, so
  nothing is announced to the other tabs
  (`tests/multi_account_concurrency_tabs.js` 4).
* **THE PAGE READS THE AUTHENTICATION INDEX FOR A TRANSACTION (#2447).**
  It reads `transaction` off `GET /authn-api` on the same read that builds
  the form table. Since #2491 `signOut` and `chooseSignOutAccount` are
  marked, so the page asks the sign-in API's door for an identifier, bound
  by the server to the browser's sign-on session (the cookie, read after the
  CSRF binding); a second submit of one sign-out is a replay. The page
  itself passes no session id and invents no `jti`. A sign-out whose answer
  is lost can be asked about through its status handle.
* **TWO SIGN-OUTS AT ONCE** in two tabs of one browser both end, the third
  account is untouched and is then the browser's only account, whichever
  answer wrote the cookie last (`tests/multi_account_concurrency.js` 3).
* **`/admin/sessions` DRAWS THE SET (#731)**: a browser session in an
  account set shows the set's first eight characters under *Who*, linked
  to the list narrowed to it (`?q=<set id>`), so the sessions of one
  browser can be told apart; and the account sets' counters are a tab of
  their own, *Several accounts in one browser*, drawn while the setting is
  on or anything was counted (`web_sessions.ts`, `accountSetLine()` and
  `accountChoicesSection()`; the row's `accountSet` is `liveSessions()`'s,
  `''` on every other row). The API half is `mgmt-api/CLAUDE.md`.

The words are the `logout.accounts.*` keys, in every shipped catalog. **The
page's stylesheet carries the account control's rules** (`SIGNOUT_CSS`, which
is `LOGOUT_CSS` and `WebCardCss.ACCOUNTS_CSS` after it): every other card
surface styles the control from `WebCardCss.CARD_CSS`, which this page does
not load, so the control `WebSurface` draws beside the chooser was unstyled
here. The rules are scoped to the control's classes and style nothing with the
setting off; the server-drawn document inlines the same text, so the two
cannot drift. The
protocols' own sign-outs choose their session in their directories:
RP-Initiated Logout (`oauth-oidc/CLAUDE.md`), SAML 2.0 front-channel Single
Logout (`saml/CLAUDE.md`), WS-Federation's two messages
(`ws-federation/CLAUDE.md`); federation SLO, front- and back-channel logout
are per session already and did not change.

## What a logout reaches, protocol by protocol — and what it does not

Two of these mechanisms did not exist before this feature and are argued where
they live rather than here:

* **Kerberos** — `krb5_principals.js`'s `signedOutAt`, checked in
  `krb5_kdc.js`'s `handleTgsReq()`. A TGS-REQ whose ticket `authtime` predates
  the instant is refused **KDC_ERR_TGT_REVOKED (20)**. It is on `authtime` and
  not on the issue time because a RENEWED ticket preserves authtime, and
  checking anything else would let a renewal launder a signed-out ticket. **It
  does not reach a service ticket already in a cache at another service** —
  accepting one never contacts the KDC; this service's own acceptor reads the
  same instant (`kerberos/CLAUDE.md`) — and an AS-REQ still succeeds, because signing out is not
  being locked out. **It does not clear the instant** (#111, 2026-09-23; it
  did, and re-admitted every older ticket): the new ticket is accepted and
  every ticket from before the sign-out stays refused until the stamp's
  horizon. `restore-kerberos` is development-only. See `kerberos/CLAUDE.md`.
* **LDAP** — `ldap_server.js`'s connection list. RFC 4511 section 4.2 makes the
  bind the authorization state of a CONNECTION, so the connection is the session
  and closing it is the only sign-out the protocol has. `destroy()` and not
  `end()`: a client mid-search can hold a half-closed socket open for as long as
  it likes. An UNSOLICITED NOTICE OF DISCONNECTION would be the polite form and
  node-ldapjs cannot send one — it is a submodule used unmodified. See
  `ldap/CLAUDE.md`. **AND IT IS THE ONE FAMILY IN THIS TABLE THAT NEEDS A
  PROCESS THIS ONE MAY NOT BE** (2026-09-09): every other row ends something
  held in a store, and a store is shared between the front process and every
  request worker by `persistence_replication.js`. A SOCKET is not. With
  `workers.dispatch` on, this driver runs in a worker that binds no port, so it
  could neither SEE a bound connection nor CLOSE one — and since it ends what
  `collect()` finds, it quietly ended nothing and reported that it had ended
  everything. The fix is two hooks in `ldap_server.js` and one response header,
  argued there; what matters here is the shape of the failure, because any
  future family whose thing is a FILE DESCRIPTOR rather than a row will fail the
  same way and will not be caught by anything this file does.
* **WS-Federation, a realm with several sign-out addresses** (2026-11-15, for
  1.1.0). A realm that declares several `wsfedSignOutUri` values (#747) is
  ONE sign-in on the session, drawn as one row per address: `<sid>|<realm>`
  for the first and `<sid>|<realm>|<n>` for each later one. Ending ANY of its
  rows sends a `wsignoutcleanup1.0` to EVERY address and forgets the realm
  once, and a sibling row ended afterwards reports it already forgotten. The
  rows are not separate sign-ins, so ending one address and keeping another
  would mean nothing. Until this, a later row read its realm as `<realm>|1`.
  It matched nothing, sent nothing and reported success, and only the first
  address was ever sent a cleanup, because the realm was gone by the time a
  later row looked. `tests/logout_api.js` 6k holds both halves.

And two that are whole specifications: **OpenID Connect Front-Channel Logout
1.0**, in `oauth-oidc/frontchannel_logout.ts`, and **OpenID Connect
Back-Channel Logout 1.0** (2026-09-17, #36), in
`oauth-oidc/backchannel_logout.ts`. See `oauth-oidc/CLAUDE.md` (3n, 3aq).

### The back-channel half is not a FAMILY's fan-out, and that is deliberate

Front-channel notifications are collected into `ctx.notifications` by the
`oidc-rp` family and drawn by this module's result page, because an iframe is
something only a page can make happen. A Logout Token needs no page, so it is
NOT sent from here for a session that ends: `authn.dropSession()` sends it,
because every door that ends a session goes through that function —
`/oauth2/logout`, `wsignout1.0` and SAML Single Logout as much as this module.
What this module does is two smaller things:

* **The `oidc-rp` row sends one itself ONLY WHERE THE SESSION STAYS.**
  Forgetting one relying party leaves the session alive, so `dropSession()`
  will never send for it; the row plans and dispatches a delivery for that one
  client before it is forgotten, and the session end that may follow no longer
  lists it — so no client is told twice. **IN A GLOBAL LOGOUT IT SENDS
  NOTHING, SINCE 2026-09-17.** It used to: the row runs ahead of the session
  (`endOrder` 10 against 90), so a global logout's Logout Tokens went out from
  the process handling the request, OUTSIDE the `authn.session-end` claim —
  the one send in the service that was not coordinated, and the one a second
  node ending the same session could duplicate. `contextFor()` now carries
  `endingSessions` (filled by `terminate()` before any family runs: every
  session in a global logout, the ticked ones in a selective one), and a
  relying party on a session that is ending is LEFT ON IT and told by the
  session's end, under the claim. Its result row says so. A relying party
  forgotten on a session that stays is still sent for here — once, because the
  delivery's row id is derived from the session and the client and each attempt
  is claimed (`oauth-oidc/CLAUDE.md`, 3aq).
* **`terminate()` lists what the act queued** — `result.backchannel`, read
  with `backchannel.deliveriesFor(sessions, mark)` for every session the act
  started from, and the result page draws it. The state is the one it has AT
  THAT MOMENT: `pending` for nearly every row, because they are sent after the
  answer, and `/admin/logout` lists the deliveries of the whole SERVICE — the
  rows are in the shared store now — filtered, searched and paged, with a
  Retry on each dead letter. The message counts them.

**SPIFFE is deliberately absent from `FAMILIES` and that is an answer rather
than a gap.** A SPIFFE identity is a WORKLOAD, attested per call and holding no
session; an SVID already minted cannot be recalled any more than an assertion
can. The registry CAN end an identity's ability to obtain another one, and that
is a ban rather than a logout — a different claim, made at `/admin/spiffe`.

**The bar door's OID4VP presentation transactions are absent for a different
reason**: they carry no user. The Verifier does not know who will present until
a presentation arrives, so a transaction cannot appear in a per-person inventory
without inventing a link that is not there.

**AND A WALLET CREDENTIAL IS PRESENT TOO, as `wallet-credential` (#38's
follow-ups), which is the one family here whose termination this service can
actually ENFORCE.** Everything in `issued` below is beyond recall because
nothing consults this service when it is presented — and a wallet credential
is the exception in one direction only: it is beyond recall EVERYWHERE ELSE,
and at `/authn/wallet` this service is the party being presented to. So ending
one is not only a statement:

* it stamps the row in `oid4vc/vc_issued.ts`, and every credential issued to
  that wallet key for this person UP TO THAT INSTANT stops signing anybody in
  here — one issued afterwards, on a fresh token, signs in again, which is
  what lets somebody who signed out everywhere enrol a wallet again;
* it sets each one's status-list bit INVALID, so a verifier ELSEWHERE learns
  it as well — the first thing on this page that reaches beyond this service
  without a channel of its own (`oid4vc/CLAUDE.md`, *The status lists*).

`endOrder` 26, with the other credentials and before the session; a row is a
handle and never a credential, and the label says which format and how many.

**AN ORDINARY SIGN-OUT DOES NOT REACH IT, AND NEITHER DOES THE PERSON'S OWN
GLOBAL LOGOUT.** `/oauth2/logout`, SAML Single Logout, `wsignout1.0` and the
console's and the portal's Sign out end ONE session through
`authn.dropSession()`, which never touches this register. A person who signs
out of an application signs back in with the wallet they are holding. The
Global logout button on `/logout`, and a POST there with nothing selected —
the page says the two are the same act, and both go through `endFor()` —
passes `spareCredentials` and leaves the `wallet-credential` rows and the
`Credential (` rows of `issued` alone. Both have to be spared: `disown()`
sets the status-list bit INVALID, and revoking the issued-register artifact
is what `statusOf()` and `disownedReason()` also read as INVALID. The DID is
not a family of its own. The holder's `did:jwk` lives on the credential, so
leaving both rows is what leaves it usable. The rows are reported under
"Not ended", with the reason, because omitting them would make the act look
complete. Ticking a row still ends it. An administrator's global sign-out
(`/admin/logout`, `/admin-api/logout`), an account disable, a risk lockout
and a cell's `revoke-subject` call `terminate()` with an empty selection and
without the flag, and still disown.

**A WALLET SIGN-IN'S TRANSACTION IS PRESENT, as `wallet-signin` (2026-09-17,
#38), and the sentence above is why it had to be argued rather than assumed.**
Before the wallet answers it names nobody, exactly like the bar door's. Once the
wallet's presentation is accepted it names a PERSON (`signInOutcome()`), and it
goes on naming them until the browser that started the sign-in comes back for
the session — one poll, `oid4vp.signInPollS`. A sign-out in that window that did
not see it would be followed by a session beginning after it. So the family
lists the answered-and-uncollected ones (`vc_verifier.signInsAwaitingCollection()`),
and ending one WITHDRAWS it (`withdrawSignIn()`): the browser is told a sign-out
ended it (`STS-VC-0070`) and nobody is signed in. `endOrder` 25, with the other
credentials — it depends on no session. Once collected, the sign-in IS a
session, and the `session` family is what ends it; nothing about that row
changed, because the wallet door goes through `startSession()` like every other
door, and CAEP's `session-established` and `session-revoked` follow from that.

---

## A FEDERATION PARTNER IS ONE ROW, AND ENDING A SESSION IS ONE MORE DOOR (#167)

**`federation-partner` is the one family that is the party a session was
signed in THROUGH** rather than a party it signed somebody in to. `endOrder`
13, beside the federated lists and before the session whose
`fedPartnerSession` it reads. Telling a partner is a browser going there, so
the row is terminable only when `terminate()` is told there is a browser —
`browser: true` and the request's `base`, which only `POST /logout` passes; on
`/admin/logout`, `/admin/sessions` and the API it is listed with the reason and
is part of the honest short-fall. What it builds lands in
`result.partnerLogouts`, drawn by `federation_slo.renderPartnerLogouts()`.

**A PARTNER ENDING A SESSION IS A NEW TRIGGER, AND IT COMES THROUGH HERE.**
`endPartnerSession(session, { by, issuer, channel })` is a selective
`terminate()` of exactly that session and the `oidc-rp`, `wsfed-rp` and
`saml2-sp` rows riding on it — never the `federation-partner` row (it would
bounce the partner's own sign-out back at it) and never the person's other
sessions (rcbj's decision 4 on #167). `federation/federation_slo.ts` requires
this module LAZILY for it, because this module is second to last and requires
`ldap_server.js`. **`fanOutOf(results)` is the result page's fan-out** — the
front-channel iframes, the back-channel deliveries, the cleanup images, the
LogoutRequest links and the two CSP relaxations they need — split out of
`resultPage()` so the page a partner's sign-out answers with fans out exactly
as this one does; `resultPage()` calls it too.

**`endBoundSession(session, { by, initiatingEntity, channel })` is the same
selection for a second trigger (#725)**: a device-bound session whose
refresh was signed by another key or replayed a spent challenge, ended with
initiating entity `policy`. Both doors are `endOneSession()`; why it ends
that one session is `authn/CLAUDE.md`'s (*The session bound to a key the
browser holds*).

## GNAP AND OAUTH GRANTS ARE FAMILIES, AND ONE OF THEM ENDS WITH ITS SESSION (#432, 2026-10-03)

**This module never named GNAP**, so a global sign-out — and everything that
goes through `terminate()`: an account disable, an administrator's sign-out,
risk's lockout, a cell's `revoke-subject` — left every GNAP grant and token a
person had approved live. Two families now, each read and ended by the module
that owns it (rule 3m):

* **`gnap`** (`endOrder` 27): the live grants the person approved, each ended
  by `gnap_revocation.ts`'s `endGrant()` — tokens revoked, the grant
  finalized, CAEP `session-revoked` about the grant with the door's
  initiating entity. `gnap/CLAUDE.md` argues the rest.
* **`oauth-grant`** (`endOrder` 19, just ahead of the tokens): the Grant
  Management register (#142). A grant outlives the tokens in it — a client
  can name its `grant_id` in the next authorization request — so a sign-out
  that revoked the tokens and left the grant left what a client renews from.
  Filed by the grant's `sub` under `holderKeyOf()`, like every other row.

**`endsWithSession` IS A FAMILY FLAG, AND `gnap` IS THE ONE THAT SETS IT.** A
row of such a family whose `sessionId` is a session this act ends is ended
with it, ticked or not — so a Revoke of one session on `/admin/sessions`, or a
partner's sign-out (#167, `endPartnerSession()`), takes the grants approved on
that session. That is #432's "a grant tied to an ended session ends with it",
held to THIS module's doors: an ordinary sign-out (`authn.dropSession()`) and
an expiry never reach here, so a person signing out of one application keeps
the grants they gave others — the `wallet-credential` family's rule, for its
reason. A family added later sets the flag only when its rows hang off a
session in that sense.

**`revokeGrantsOf(key, opts)` IS A PERSON'S GRANTS AND TOKENS AND NOTHING
ELSE** — what a federation partner's `signal-revoke-grants` calls
(`ssf/CLAUDE.md`): a SELECTIVE `terminate()` of `oauth-grant`, `token`,
`code` and `gnap`, narrowed by `sessionIds` to what was issued on those
sessions. **AN EMPTY SELECTION IS A GLOBAL SIGN-OUT TO `terminate()`**, so it
answers without calling it when the person holds none of them; a signal about
somebody holding nothing must not sign them out of everything.

**`liveSessions()` HAS A FOURTH KIND OF ROW**, a `GNAP grant` (family `gnap`):
a grant is a delegated session (`gnap/gnap_signals.ts`), CAEP already reports
its end as `session-revoked`, and its Revoke is `terminate()` with a selection
of one. Its rule is `SESSION_EXPIRY_RULES.gnap`: no expiry of its own.

## `liveSessions()` — the same question asked across everybody (2026-09-04)

`inventoryFor()` answers *what is alice still signed into*. `liveSessions()`
answers the other half — *who is signed in at all* — and it is what
`/admin/sessions` and `GET /admin-api/sessions` draw.

**It is HERE and not in `admin-ui/admin.ts` because this module is the one model
of what a live session is.** That is this directory's whole reason to exist, and
a console page that walked `authn.sessions`, `ldap_server.boundConnections()`
and the ticket register itself would be a SECOND answer to *is this still live* —
the thing rule 3m forbids. It matters more on that page than on `/admin/logout`
because of the button: a Revoke drawn from one reading and performed by another
acts on something other than the row it sits beside. The button therefore calls
`terminate(key, [id])`, the same function a global logout goes through, with a
selection of one — same audit row, same settings honoured, same refusals.

**THREE OF THE TWELVE FAMILIES HAVE A SESSION AND THE OTHER NINE DO NOT** (four
since #432 — a GNAP grant, above — of fourteen), and the
distinction is the page's whole subject rather than a simplification. A session
is state THIS SERVICE holds that makes somebody currently authenticated; a
token, an assertion, a code and an SVID are things it has HANDED OUT, they
outlive every session here, and they are `/admin/tokens`. The three:

| Family | Why it is a session | How its expiry is worked out |
|---|---|---|
| `session` | the cookie from `/authn/login`, which every browser family here shares | ABSOLUTE, fixed when it was created — `authn.sessionLifetimeS` — and **not extended by use**; `authn.sessionIdleTimeoutS` adds an idle timeout, off by default |
| `krb5` | a TGT IS the Kerberos session; a service ticket is one use of it (`recordTicket()` says so in as many words) | the `endtime` the KDC sealed INTO the ticket, which nothing here can move |
| `ldap` | RFC 4511 section 4.2 makes a Bind the authorization state of a CONNECTION | **none** — it lasts until the next Bind, an Unbind, or the socket closing |

`SESSION_EXPIRY_RULES` carries those three sentences and they travel on the row
and in the API reply, because `expiresAt: 0` means *no expiry* and not *the
epoch*, and a column of bare timestamps would be read as one rule with three
values.

**A KERBEROS ROW'S `id` IS THE PRINCIPAL'S AND NOT THE TICKET'S**, so several
rows can share one. That is Kerberos rather than an approximation: this KDC can
stamp a sign-out instant on a principal and nothing finer exists, so ending
"this TGT" refuses every TGT that principal authenticated before now and still
reaches no service ticket already in a cache but at this service's own door. Every row's `why` says which of
the three acts its button performs, on rows that CAN be ended as well as on
rows that cannot — the Kerberos one is the case where the button does MORE than
the row it is on, and a control that quietly did that would be worse than no
control.

An anonymous LDAP bind has no identity key and is left off: it is not somebody's
session. `/admin/ldap/service` counts every connection.

## The `via` a termination passes is the caller's own words (2026-09-04)

`contextFor()` carries `by` and the SESSION family spends it as the `via` it
hands `endSessionById()`. It was a constant — `the protocol-independent logout`
— for every door, and that string is what `authn.js`'s `dropSession()` tests for
`admin` or `console` to decide CAEP's `initiating_entity`. So the branch meaning
*an administrator revoked this* was unreachable: `/admin/logout`,
`/admin/sessions` and the management API all emitted an event saying the person
had signed themselves out.

It is worth knowing beyond the one bug, because it makes `by` **load-bearing
rather than decorative**: a door that names itself vaguely now produces a vague
event. `/admin-api/sessions` passes *the management API at /admin-api/sessions*
for exactly that reason — *the management API* alone contains neither word and
reported `user`.

## A ROW SAYS WHETHER ANYBODY AUTHENTICATED FOR IT (2026-09-05)

`liveSessions()` rows carry `authenticated`, and only a BROWSER row can answer
anything but `true`.

That is not a simplification of the other two, it is what they are. A Kerberos
TGT exists because an AS-REQ decrypted under a real long-term key; an LDAP row
exists because a Bind returned success. Both are a credential having been
accepted — in development mode this service refuses no bind, which is a low
bar, but it is still a credential presented and accepted, and an ANONYMOUS bind
never reaches this list at all because it has no key and is left off a few
lines earlier. So both
state `true` rather than leaving the field off: a missing field on two kinds of
three would read as "unknown" on a page that is about exactly this distinction.

The browser row reads `session.authenticated !== false`, which is
`authn.js`'s field. `!== false` because a session made before that field
existed is one somebody signed into.

**AN ARRIVAL IS NOT THAT ROW (#888).** `chosen === false` is left out of
`liveSessions()` before `authenticated` is ever set on it: a browser that
reached a front door and has not signed in is not somebody who continued
without signing in, and it is not on the Unauthenticated tab as a row or a
count. The tab says so. Listing the rows would be the cookie-less flood this
function already refuses, and a count would scan `sts_sessions` with no index
on `NOT chosen`.

**What consumes it is a SECTION on `/admin/sessions` rather than a column**,
and `admin-ui/CLAUDE.md` argues why. The reason it is computed here rather than
there is this directory's whole reason to exist: this module is the one model
of what a live session IS, and a console that worked the answer out for itself
would be a second one.

## `liveSessions()` HAS A SECOND KIND OF ROW OUT OF ONE STORE (2026-09-06)

The management API, SCIM and the SPIRE Server API sign in through
`authn.startSession()` like everything else — `common/CLAUDE.md` argues why a
register of their own would have been a second answer to *is this live*, which
is rule 3m read exactly. So this module gained no family and no reader: they
arrive in the browser-session branch because they are in the browser session's
map.

**WHAT DID CHANGE IS THAT ONE STORE NO LONGER MEANS ONE KIND OF ROW.**
`session.credentialKey` is the single predicate — set only by a caller that
presents a credential on every request — and it decides three things:

* **`kind`** is the surface's own (`SCIM session`, `SPIRE Server API session`),
  because a SCIM client drawn as a *Browser sign-on session* would be this
  module saying something untrue about the one thing it exists to report.
* **`expiryRule` is `SESSION_EXPIRY_RULES.api`, THE FOURTH RULE AND THE ONLY ONE
  EXTENDED BY USE.** It could not borrow the browser's, which says in as many
  words that a session is absolute and not extended: these exist only while a
  client is actually calling, so an idle one genuinely is finished, where a
  browser holds a cookie that outlives its own use. That is the same reason
  those three sentences were written apart in the first place.
* **`detail` reports CALLS rather than relying parties.** Nothing signs into an
  API session; it is a record that a credential keeps being accepted, so the
  count and the last call are what a reader wants and the `carries` list would
  always be empty.

**THE ROW'S RULE SAYS ENDING IT REVOKES NOTHING**, and that sentence is
load-bearing rather than a caveat. The token, password or certificate behind it
is accepted without consulting any register, so `terminate()` ends the RECORD
and the next call authenticates again and brings the row back. It is the same
distinction this file already draws about a Kerberos service ticket, one surface
along — and it is why the Revoke button needed the sentence before it is
pressed rather than after.

## THE EXPIRY RULES ARE BUILT FROM THE SETTINGS, AND WHAT HAS ENDED IS `authn.js`'s ANSWER (2026-09-12)

`SESSION_EXPIRY_RULES.session` said "this service has no idle timeout" and
`.api` said "an hour after the last call" as literals — true of the defaults and
false the moment an operator set `authn.sessionLifetimeS` or
`authn.sessionIdleTimeoutS`, on the one page whose whole subject is how each
session ends. Both are GETTERS now, so every reader (`admin.js`, the management
API, a JSON serialisation) sees ordinary properties whose words follow the
configuration; the Kerberos and LDAP rules are facts about those protocols and
stay strings.

**`liveSessions()` asks `authn.sessionEnded()`** rather than comparing
`expires` itself, so a session that has gone idle is off `/admin/sessions`
exactly when `authn.js` would refuse it. A comparison of its own here would be a
second answer to *has this ended*, which is the thing this module exists not to
have.

## ANOTHER NODE'S DIRECTORY CONNECTION IS INSTRUCTED, NOT ENDED (2026-09-14, #46 section 4)

In active-active mode `ldapServer.boundConnections()` lists other nodes'
connections too (`ldap/CLAUDE.md`, *And across NODES*), so the `ldap` family's
rows and `/admin/sessions` name the node, and ending one is an instruction that
node carries out when it applies the change log — after this module has
answered. Two things say so rather than a success that has not happened yet:
a terminated entry carries **`pending: true`** (only when true, so a single
node's answer is unchanged) with a sentence saying the close is asynchronous,
and a GLOBAL logout with `logout.ldapDisconnect` on sends the instruction even
when nothing was listed and adds **`acrossCluster`** to the result and a
sentence to `message`. `pending` and `acrossCluster` are additive; nothing that
read the old shape loses a member.

## ONE PERSON'S SESSIONS ARE READ FROM THE INDEX WHILE THE SESSION WINDOW IS ON (#820, 2026-10-22)

On 8081 (product, postgres, about 470,000 signed-in people) the inventory of
ONE person — `GET /admin-api/logout?user=`, and every sign-out through
`terminate()` — walked every sealed session body: about 470,000 synchronous
reads on a request worker (`common/sync_query.ts`), and through
read-your-write every other worker waited behind it.

* **`sessionsByKey()` reads each key's sessions from the index** while
  `authn.sessionWindowOn()`: `sessionsOfOne()` per key, which is
  `authn.sessionsHeldUnder(username, subject)` — two indexed columns — kept
  by `holderKeyOf()`, the walk's own rule, so the answer is the walk's. A key
  that is an unresolved `urn:uuid:` is its own subject. A key the index
  cannot read THROWS, as the walk's unread page does: never "nobody", which
  would let a global sign-out answer that nothing was live.
* **With the window off it is the walk it was**: every session is in this
  process's Map, so a walk is cheap and one walk serves a whole batch.
* **THE GAP, accepted (rcbj, 2026-10-22)**: a session filed under NEITHER
  the person's username NOR their entry's `urn:uuid:` subject — a
  realm-qualified name with no subject that still resolves, which only a
  build before every session carried the entry's subject could have made —
  is not seen by the index, so it is neither listed nor ended. Such sessions
  are legacy, no installation holds any, and nothing migrates them.
* **`walletRowsByKey()` reads the register's subject index**
  (`vcIssued.rowsForSubject(subject)`) per key, kept by `holderKeyOf()`,
  where it walked every row with a directory read each. A key with no
  subject holds none.

What still walks: `liveSessions()` (the console's session list, which has
its own index path since #850), and `oauth-grant`'s family, which reads
`grantManagement.list()` whole. `tests/console_signout_scale.js`.

## WHAT A PERSON HOLDS IS WHAT A SIGN-OUT CAN END, AND A SET OF PEOPLE IS READ ONCE (#351, 2026-09-29)

**`heldIds()` lists only terminable rows.** It listed every row, and the
`krb5` family always has one — "no such principal in this KDC" or "this trust
realm has no KDC", `terminable: false` — because the PAGE must say Kerberos
was looked at. So every person held one thing; every deleted person was
scheduled a selective sign-out that ended "0 of 1 live item(s)" and was
audited refused (`STS-LOGOUT-0007`). A row nothing can end is not something a
later `terminate(key, ids)` could end either, so it is not held. The page
(`inventoryFor()`) is unchanged: it still draws the row with its reason.

**`heldIdsFor(keys)` and `terminateEach(list)` are the batch forms**, and the
single forms are a batch of one. Three families read a store that grows with
the service rather than with the person — the sessions (`sessionsForKey()`),
the token and artifact register (`token`, `issued`, through
`admin_stats.holdingsOf()`, which replaced two `userDetail()` folds of the
whole register per read) and the wallet credentials — and `withIndex()` reads
each ONCE for every key, grouped by the same `holderKeyOf()` the per-key read
compared with. The index lives only for the synchronous call that built it; a
key it was not built for falls through to the unindexed read. Each
`terminate()` in a `terminateEach()` is exactly the single one — its own audit
row, back-channel deliveries and CAEP — and `quiet` moves its info line to
debug for a caller that logs one line for the set (`account_state.ts`).

## A REMOVED CREDENTIAL ENDS THE SESSIONS IT SIGNED IN, AND NO OTHER (#722, 2026-10-19)

**Removing a passkey ended nothing until then**: the portal's remove and the
console's `clear-key` sent CAEP `credential-change` and wrote an audit row,
and every session the key had signed in kept working until it expired — so a
person who found an unfamiliar passkey on their account and removed it left
whoever enrolled it signed in. A password reset already signed the person out
everywhere (`admin_actions.ts`'s `signOutEverywhere()`); a removal is the
narrower act.

**`endFactorSessions(username, factor, opts)` is the one function**, and it
is a selective `terminate()` — the same act `/logout` and `/admin/logout`
perform, with the same audit row (`logout.selective`), the same refusals and
every projection following from `endSessionById()`: the derived sessions, the
refresh revocation, front- and back-channel logout and CAEP
`session-revoked`, once for the cluster under the `authn.session-end` claim.

* **WHICH SESSIONS**: every session of the person one of whose authentication
  events `authn.sessionNamesFactor()` says the factor completed
  (`authn/CLAUDE.md`). Every other survives — the one the person is removing
  the key FROM included, unless that key signed it in.
* **WHAT ELSE**: the selection also names the `token` and `code` rows whose
  `sessionId` is one of those sessions, so the access tokens and the
  `offline_access` refresh tokens a stranger's session was issued go too — a
  session's end alone revokes only its online refresh tokens. GNAP grants
  follow by `endsWithSession`. No OpenID Provider Command is sent: that is a
  global sign-out's.
* **WHERE**: the sessions are read from `authn.sessions`, the persisted and
  replicated store, so a session another process or node signed in is found
  and ended here.
* **THE DOORS**: the portal's three removals (`portal/account_keys.ts`'s
  remove, `portal/account_mfa.ts`'s `remove` and `email-factor-off`) through
  `account-api/account_api.ts`'s `ctx.endFactorSessions()`, initiating entity
  `user`; the console's and the API's `clear-key`, `clear-totp`,
  `clear-backup-codes` and `clear-email-factor` through the console's
  `setLogoutReader()` slot, which carries the function, initiating entity
  `admin`. Each answer carries `sessionsEnded` and a sentence saying so (the
  portal's in the person's language, `portal.done.sessionsEnded*`), and each
  door's audit row counts it. The portal's recovery codes have no removal —
  replacing a set is the person's own new set, not a removal — so only the
  console clears them.
* **A FAILURE NEVER UNDOES THE REMOVAL**, which has already been written and
  signalled: a session still live afterwards is `STS-AUTHN-0370`, a throw
  `STS-AUTHN-0371` (both logged and audited), a portal that cannot reach this
  module `STS-PORTAL-0600`, a console with no reader installed
  `STS-ADMIN-0870`.

**Tests**: `tests/credential_removal_sessions.js` — two keys through real
ceremonies and the code grant, one removed at each door, its session's cookie
and refresh token refused and the other key's still good; the app, the
recovery codes and the emailed factor with the sessions each did and did not
complete.

## THE PARTIES OF A SESSION THIS ACT ENDS ARE KEPT FIRST (#2234, 2026-11-25)

An application's Shared Signals stream carries events about a person only
while they have an active session on it, read off this model's relying-party
lists (`ssf/CLAUDE.md`, *An application's stream is about the people signed
in to it*), and the event that ENDS a session must still reach those parties.
`terminate()` therefore hands every session it is about to end to
`ssf/application_sessions.ts`'s `noteEnded()` right after `endingSessions` is
decided and before any family runs: the `wsfed-rp` and `saml2-sp` rows take
their realm and service provider off the session even when the session ends
in the same act (the `oidc-rp` row leaves the client on it), so by the time
`dropSession()` announces the end those parties were gone. A lazy require of
a library; no Shared Signals, nothing kept.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`LogoutProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

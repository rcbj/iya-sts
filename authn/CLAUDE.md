# authn/

The authentication service and the WebAuthn relying party. **This is not part of
any protocol**, which is the point of it having a directory of its own rather
than living under `oauth-oidc/` where the screen used to be rendered.

| File | What it is |
|---|---|
| `authn.ts` | The sign-in screen's views and acts, the session store, and the pending-authentication record. |
| `authn_api.ts` | **`/authn-api` (#571)**: the sign-in screen's API — the operation table, the CSRF binding, the body schemas and the OpenAPI document. The logic is `authn.ts`'s. See *The sign-in screen is a static surface*, below. |
| `web_authn.ts`, `web_authn_pages.ts`, `web_authn_login.ts`, `web_authn_select.ts`, `web_authn_password.ts` | **The sign-in surface in the browser (#571)**: the runtime (`authn-spa.js`, served at `/authn/signin.js`) and the renderers of `/authn/login`, `/authn/select-idp` and `/authn/password-change`. `web_` modules (`common/CLAUDE.md` 3cl). **The screen's explanations fold (rcbj, 2026-10-12)**: the federation, Kerberos and wallet blurbs and the notes at its foot go through the console's `WebKit.note()` (`admin-ui/web_kit.ts`), so a paragraph longer than a line is a `<details>` whose summary is its first sentence; the rules are `common/web_card_css.ts`'s `FOLD_CSS`. |
| `web_authn_mfa.ts`, `web_authn_email.ts` | **The steps after the screen in the browser (#572, #573)**: the renderers of `/authn/totp`, `/authn/webauthn`, `/authn/backup-code`, `/authn/password-factor`, `/authn/mfa-setup`, and of the emailed factor's three pages. See *The steps after the screen*, below. |
| `account_sets.ts` | **A browser's account set (#561)**: the per-realm stores of which sign-on sessions one browser holds and which accounts signed out there, the `sts_accounts` cookie, and the selection tickets. A library (rule 3). See *Several signed-in accounts in one browser*, below. |
| `web_authn_accounts.ts` | **The account picker in the browser (#561)**: the renderer of `/authn/accounts`. A `web_` module. |
| `email_factor.ts` | The emailed code and sign-in link (#64): their views and acts since #573. See *The emailed code and the emailed sign-in link*, below. |
| `registration.ts` | **Self-registration (#1395)**: the anonymous routes for discovery, native step 1 (`/authn-api/register/start`) and step 2 (`/authn-api/register/native`), a social start, mail verification and status. It does not start a session. **Native registration is EMAIL FIRST** (rcbj, PR #2754's sixth round): step 1 names an address and answers the same 202 for every one (a free address is mailed a link, a held one's holders the `registration-attempted` notice); step 2 spends the link and makes the person with the address verified, and only there is a name judged — and said to be taken. **Step 1 and the resend answer FIRST and work after** (`afterAnswer()`, round seven: a held address and a pending registration were told apart by time). **The work starts on the response's `finish`, from a context made at load** (round eight): run in the request's async context it was the request's unit of work, and on a store that answers after its commit the answer waited for it — 80 ms against 1.5 ms at the client. **Every step 1 takes a slot** (`mint('')`) before the answer, held address or free, so the caps cannot tell them apart. **No mail provider, no native registration**: `RegistrationPolicy.nativeMailRule()` refuses turning it on (STS-SREG-0033) and both steps refuse while mail is missing (STS-SREG-0034); social registration does not ask. **There is no JSON social finish** (the security review of PR #2754): a social registration finishes only in `finishFromProvider()`, from the federation callback's verified, browser-bound result. A create claims its name, address and link (`registration.create`, `user:`/`mail:`/`link:`) and the directory's own create claim on the name (the one an administrator's create takes), catches up, then checks. **Before the checks, step 2 AWAITS the fold backfill's done mark** (`foldMarkSeen()`, #3024): `personFoldTaken()` answers a miss "not known" until the process has seen the mark, and a request worker whose store was not open when the job was installed never had, so its first step 2 was refused STS-SREG-0041 on a long-indexed store. **Discovery and status refuse an undeclared query name or header** through `AuthnApi.shapeRefusedFor()` (#3024), the model's declaration as for every `/authn-api` operation. `docs/v1.3.x/self-registration.md` is the behaviour. |
| `registration_signups.ts` | **The pending sign-ups of email-first native registration (#1395)**: a per-realm, cell-tier `realms.map` (`registration.signups`) keyed by the link token's DIGEST, holding the address, the realm, a keyed MAC of the client's address, the expiry, the failed-submit count and the outbox id of its mail, never the token. At most `selfService.maxSignupsPerHour` step-1 attempts per realm (the backstop) and `selfService.maxSignupsPerHourPerClient` per client in any sixty minutes — a ROLLING window (rcbj on PR #2754, 2026-12-17; it was the live records, each held for its link's day), each limit N claimed permits of an hour (`registration.signup-window`), so two nodes at the edge cannot both pass and no fixed boundary admits N more — refused (not evicted) past either; three live per address, the oldest dropped only once a newer one's mail is QUEUED, so a mail the ceilings refuse never kills a link already mailed (round seven). A link spent, dropped or expired takes its mail's outbox body with it (`Mail.withdrawBody()`). **The after-answer timing trace is ACCEPTED** (rcbj on PR #2754, 2026-12-17): step 1 and the resend answer before the address is looked at, and `tests/registration_review.js` R8-1 holds the answer times at the client (medians and an AUC between 0.3 and 0.7); the work done after the answer can still be faintly seen by a later request on the same process, and that is not chased further. A link is held per submit under the `registration.signup-attempt` claim and marked spent under `registration.signup-spent`, so it creates one person across the cluster; a refused submit gives it back. Expiry is checked at every read and cleaned by the scheduler (the minted-expiry purge, the cache registry's ejection). A library. |
| `device_bound_sessions.ts` | **Device Bound Session Credentials (#725)**: the registration header, `POST /authn/dbsc/register` and `/authn/dbsc/refresh`, and the bound-cookie check `sessionOf()` asks. See *The session bound to a key the browser holds*, below. |
| `webauthn.js` | The relying party's half of WebAuthn Level 3. |
| `webauthn_policy.ts` | The ceremony's options, the four policy settings that refuse, and the attestation policy's settings (#105), kept out of `webauthn.js` so that file stays loadable on its own. |
| `webauthn_ceremonies.ts` | **Every WebAuthn ceremony's audit row, and the algorithm mismatch (#943)**: one `webauthn.ceremony` row per registration and assertion at every door that runs one (the device link since #1108), with the application and a server-measured duration (#1108), and a `webauthn.algorithm-mismatch` row. A library (rule 3). See *Every ceremony leaves a row*, below. |
| `webauthn_attestation.ts` | **A registration's attestation statement, verified (#105)**: WebAuthn Level 3 section 7.1 steps 21-25 and all eight section 8 formats, the trust anchors (the realm's and the FIDO Metadata Service's), MDS status reports, revocation, and the record a key carries. A library (rule 3). See *The attestation statement*, below. |

**A THIRD ENDPOINT LIVES IN `/authn/*` AND IS NOT IN THIS DIRECTORY.**
`/authn/spnego` — sign in with a Kerberos ticket — is
`kerberos/spnego_authn.ts`, and the split is a dependency rather than a filing
mistake. This module is #8 in the require order because `oauth2.js` reads the
session it owns; every Kerberos module is #15 and below so that the KDC's routes
are not dragged to the front of the router. A require from here to there would do
exactly that AND close a cycle, since that module needs `startSession()`.

**AND A FOURTH AND FIFTH (2026-09-17, #38 and its follow-ups):
`/authn/wallet` and `/authn/wallet/wait`** — sign in with a wallet — are
`oid4vc/vc_signin.ts`'s, for the same kind of reason: what they drive is the
OpenID4VP Verifier, which is required at 11–14, and this module requires
nothing of that family. **Since #574 both are routes of the sign-in surface**:
each answers `signInShell()` (exported for it, with `locationOf()`), both are
`ARRIVAL_PATHS`, the acts are the `/authn-api/wallet` operations
`authn_api.ts` binds and hands to `vc_signin.ts` (requiring it when an
operation arrives, never at load), and `/authn/wallet/dc-api` and
`/authn/wallet.js` are gone — their constants with them. A wallet's poll
answered with a second factor is answered by `beginSecondFactorAfterWallet()`
and `enrolAfterProof()` as the screen's acts are, `stepAnswer()` naming the
step's page (a WebAuthn step minted there carries `atSignIn`, so `GET
/authn/webauthn` draws the ceremony this function drew in place until then).
This module declares both paths (`WALLET_PATH`, `WALLET_WAIT_PATH`), draws
the button
(`walletOptionHtml()`, gone when `oid4vp.signIn` is off — **no longer withheld
under `forceMfa`**), and that door uses `pendingFor()` and
`completeAuthentication()` exactly as the Kerberos door does. See *The wallet door* below; the design is argued in
`oid4vc/CLAUDE.md`, *Signing in with a wallet* — and, for how a wallet APP is reached and what request it is sent (the `openid4vp://` link, `x509_hash`, `direct_post.jwt`, 2026-10-12), *A wallet APP, and a request it can act on*.

**It needed no inverted hook either**, which is worth saying because rule 3e's
inventory of slots is long and another is the obvious move. The only two things
this module needs to know are the PATH — declared here, as `SPNEGO_PATH`, in a
space this module already owns — and whether the door is open, which is
`krb5.spnegoAuthentication` and is read from `config.js` by both files. Rule
3e's test is whether a require would close a cycle or move a route; here nothing
has to point anywhere.

**Three exports exist for it and — since #38, with `WALLET_PATH` and
`WALLET_WAIT_PATH` beside them — for the wallet door, and for nothing else**:
`SPNEGO_PATH`,
`pendingFor()` (read-only, and it sweeps an expired record on the way past
exactly as it does for the screen) and `completeAuthentication()`. The last is
one function rather than an exported `pending` and an exported
`returnToCaller()` because the two acts are one act — a record left behind is
one somebody can spend twice, and a redirect written at a second call site is a
second place for RFC 9700 section 4.12's 303-not-307 to be got wrong. It takes
no error parameter, deliberately: a Kerberos sign-in that fails draws a page
with the password screen linked from it, because the person can still sign in,
and telling the calling protocol `access_denied` would end a flow that has not
failed.

**`webauthn.js` is here and not in a directory of its own** even though WebAuthn
is a protocol family of its own, because it is the other half of ONE act
of authentication: it shares the pending record, the choice between its two roles
is made at the password screen, and it owns no session of its own. Splitting them
would put the two halves of one ceremony in two places and leave the pending
record crossing a directory boundary for no gain.

**It OWNS THE SESSION.** `ws-federation/wsfed.ts`, `saml/saml2_sso.ts` and
`admin-ui/admin.ts` take it from here through the exported `startSession` /
`sessionOf` / `endSession`, and `oauth-oidc/oauth2.ts` reads the session and
never writes one. Do not give any other module a session store to "decouple" it:
two stores would each look correct alone and never see each other, and the
symptom is a sign-on that silently is not single.

## THE SIGN-IN SCREEN IS A STATIC SURFACE OVER `/authn-api` (#571, 2026-10-12)

**What changed is the page and the door; nothing a sign-in decides.** #569
converts every human-facing page to a static application on #570's
foundation (`common/CLAUDE.md` 3cl), and the sign-in screen is the largest:

* **`/authn/login`, `/authn/select-idp` and `/authn/password-change` answer
  the SHELL** (`signInShell()`, `ShellDocument`), which mints the
  `sts_session` arrival cookie for a browser without one (they are on
  `ARRIVAL_PATHS`) and loads `/authn/signin.js`. An unknown id is refused at
  the shell as it always was (400, `invalid_request`), and the chooser's GET
  still sends a browser with fewer than two partners to the screen with a
  303. **Script is required** (rcbj on #569): the `<noscript>` says so and no
  form is drawn.
* **The form POSTs are DELETED.** Their bodies are `screenAct()` and
  `passwordChangeAct()`, moved whole and called by `authn_api.ts`. The page
  builders became VIEWS — `screenView()`, `selectIdpView()`,
  `passwordChangeView()` — every decision the markup was drawn under, as
  facts and no words; `web_authn_login.ts` and its siblings draw them in the
  `authn` catalogs' words with the element ids the screen always had.
* **THE ANSWER IS THE NEXT STEP** (`authn.ts`, *What the sign-in screen's
  acts answer*): `redirect` (to `record.returnTo`, still checked as a path
  on this service; the `sts_session` cookie set on that answer), `mfa`
  (`step` and the address of the page that draws it, by its own GET),
  `password-change`, `home-cell` (#98's restart: the start's method, address
  and fields, sent by the runtime exactly as the re-post page sent them), or
  `refused` with the English sentence, its catalog message beside it
  (`messages`, #2006: the page draws it in its own language), and no
  error code. One copy of the
  logic answers both kinds of door: `answersJson(res)` (`res.locals.authnApi`,
  set by the API) is asked at the one line where a page was sent, and a door
  that is still a FORM (the wallet's, until #574) gets a 303 instead — its
  refusal goes on the record as `screenError` and is shown by the view.
* **`GET /authn/webauthn` draws an ENROLMENT ceremony for a step the screen
  minted for it** (`step.atSignIn`), which only the POST's answer used to
  draw; never for a step minted for another factor.
* **An emailed factor** is armed by the act (`armSecondFactor()`, or
  `beginFirstFactor()` for a first factor) and drawn by its page's GET; a
  message that could not be sent is said there once (`emailNotice`).

* **`/authn/spnego`'s person-facing bodies are the same surface's (#575)**:
  the first 401, the 403 when off and the signed-in 200 answer the shell
  with the page's state in `data-sts-state`, drawn by an EMBEDDED page row
  that fetches no view; the RFC 4559 exchange, its statuses and its headers
  (the CSP aside) are unchanged. `kerberos/CLAUDE.md` argues it.

### `/authn-api`

| Operation | What |
|---|---|
| `GET /authn-api` | the index: each operation and the page or control it `mirrors` (`action` naming the screen's button) |
| `GET /authn-api/openapi.json` | generated from the table and the zod bodies (`account_api_spec.ts`'s converter) |
| `GET /authn-api/pending` | the shell with no pending id, only when `global.mtlsBaseUrl` is set (#1342). `navigationToken` and `signInAction` are present only when `certSignIn.handoff` is also on. It does not take the screen's `mirrors` value: `GET /authn/login` stays the named sign-in's door |
| `GET /authn-api/pending/{id}` | the screen's view, `csrf`, `uiLocales`, a locked person's `preferredLanguage` |
| `GET /authn-api/pending/{id}/partners` | the chooser's view, the list resolved again; `go` to the screen with fewer than two |
| `POST …/password`, `…/cancel`, `…/anonymous`, `…/email`, `…/passkey/options`, `…/passkey` | the screen's acts, each a closed (`.strict()`) body; `…/passkey/options` (which mints a challenge and names nobody) is counted per address on a `passkey-options` budget of its own since 2026-10-12, 429 with `Retry-After` past it (`STS-AUTHN-0332`, `tests/authn_api.js` 5i-ii) |
| `POST …/certificate` | "Continue as <name> with your certificate" (#1051): the TLS client certificate on the connection as a first factor, where the view's `certificate` offers it — *The certificate on the connection*, below |
| `GET`/`POST /authn-api/password-change/{id}` | the forced change's view and act |
| `GET /authn-api/pending/{id}/accounts`, `POST …/accounts/select`, `…/another`, `…/forget`, `GET /authn-api/accounts` | the account picker's view and acts, and a browser's account list (#561): *Several signed-in accounts in one browser*, below |

**WHAT A REQUEST MAY NAME (#1483, `/admin-api`'s #1476 rule)**: the route
wrapper asks `RequestHeaders.checkRequest()` over the operation's own
parameters (`AuthnApi.parametersOf()`, which reads each operation's `query`
zod) before any handler and before an act's binding: an undeclared query name
(`STS-AUTHN-0553`), a wrong-typed or nested value (`0554`) and a custom header
(`0555`), English, naming the name and never the value, no code in the answer.
A POST declares `X-CSRF-Token`; every operation declares `X-Requested-With`,
which an Android WebView adds to a sign-in opened in one, so a WebView sign-in
is not refused for a header the page did not choose. A runtime names exactly
what it sends (`stepOperation()`, the wallet's and the sign-out's lists), so a
sign-in in a browser meets none of these. `models/api/authn.tsp` holds the
examples (#1475's rules; every act names an id nothing holds).
`tests/api_request_names.js` holds it.

**UNAUTHENTICATED, KEYED BY THE PENDING ID** — a bearer capability, as
`authn_id` was. It is never logged here, and `common/audit.js`'s
`redactedPath()` takes it out of an HTTP row's target and the call log
(`/authn-api/pending/(redacted)/password`).

**EVERY ACT IS BOUND** (rcbj's decision 2 on #571), checked before the id
is looked up: `Content-Type: application/json` (`STS-AUTHN-0325`, 415), an
`Origin` in `cors.ownOrigins()` (`STS-AUTHN-0326`, 403), and
`X-CSRF-Token` equal to `websecurity.tokenFor()` of the `sts_session`
cookie's session id (`STS-AUTHN-0327`, 403) — **a request with no session is
refused**, unlike `checkCsrf()`'s no-session pass, because every act follows
a shell that minted one. A handler that throws answers 500
(`STS-AUTHN-0328`). Rate limits, risk scoring, lockout, the issuance policy,
the restart at home and the audit rows are `screenAct()`'s, exactly the
form's (`STS-AUTHN-0008` is now a 429).

**Placement (#98)**: `/authn-api` is a `handler` row naming `authn.ts`,
whose `screenAct()` finds the home cell from the login name; `/authn/signin.js`
is `local`. `hosted_applications.js` puts `/authn-api` in the `authn`
application.

### The browser

`web_authn.ts` (`AuthnSurface extends WebSurface`): acts as JSON with the
view's `csrf`; the button an act is read off the index (`mirrors` and
`action`) and a control no operation is the door of is refused; the passkey
with no username — `passkey/options`, then `navigator.credentials.get()`
with user verification required, the autofill armed with conditional
mediation where the browser has it and NOT armed again after a refused
passkey, a credential nobody holds signalled (section 5.1.10) — over
`common/web_webauthn.ts`, the byte helpers the portal's ceremonies share;
the fingerprint by loading `/authn/fingerprint.js` beside the bundle (a
library is not a `web_` module and cannot be bundled into one), whose glue
leaves the visitorId on `window.stsDeviceFingerprint` too.
`/authn/webauthn.js` was served for `/authn/webauthn` until #572 converted
that page; nothing draws a page that loads it now, and it is gone.

**The autofill ends when a form of the screen is submitted (#3028,
2026-12-24).** Both act on the one pending sign-in, and the first to arrive
spends it. The autofill stayed armed under a password being checked, so a
passkey answered then was sent for a sign-in that was gone (STS-AUTHN-0003),
and the refusal was drawn over the password's next step or lost. `submit()`
now aborts it, a refusal of one already sent is not drawn, and a refused
password draws the screen again, which arms it again. A passkey that came
FIRST is still followed. `tests/webauthn_one_pending.js` 6 to 8.

**A page with nowhere to go** gets a way off (`AuthnSurface.put()`). The
problem page — a sign-in this service no longer has, or any other refusal
that drew no view — shows the language chooser and the sentence (in the
page's language where its answer named a catalog message, #2006)
and nothing else, and the same is true of any screen whose body draws
neither a link nor a button (the chooser redraws the page, so it is not
one). That page tells the person to close the browser tab or window and
start over, and links the realm's root page (`stuck.close`, `stuck.home`).
A screen that already has a link or a button is left as it is: Start over,
Allow, and Sign in are ways on.

**Tests**: `tests/authn_way_out.js` (the way off, and the pages that keep
their own); `tests/authn_api.js` (the shell, the index, the view, every
binding refusal, every act and its next step, the redacted audit row, the
form POSTs gone); `tests/web_surfaces.js`'s round trip over seven cases in
`tests/tools/web_surfaces.js`; in process, `tests/tools/authn_screen.js` is
the walk every in-process test signs in through, and over HTTP every job
signs in through `tests/protocol/authn_signin.js`.

## THE CERTIFICATE ON THE CONNECTION (#1051, 2026-10-27)

**rcbj's decision on #520**: every browser protocol — SAML 2.0 and 1.1 SSO,
WS-Federation, the OIDC authorization endpoint, GNAP's interaction — reaches
this screen, so a TLS client certificate is offered HERE, once, and no
protocol endpoint changed. Where the connection presented a certificate the
identity gate accepts for the realm of the pending sign-in, the view carries
`certificate: { name, mfaNote }` and the screen draws "Continue as <name>
with your certificate" (`kc-certificate`, a button of the form, so it
carries Remember this browser); `POST /authn-api/pending/{id}/certificate`
completes the pending sign-in on it.

* **THE CERTIFICATE'S QUESTIONS ARE `tls/tls_server.js`'s**, in the functions
  `GET /tls/sign-in` runs (`tls/CLAUDE.md`, *The sign-in screen asks the same
  questions*): revocation, the identity gate, an application's certificate
  refused, the name it signs in — and, the one difference, the realm is the
  pending sign-in's, so another realm's authority is refused. Since #1061 a
  certificate from an outside authority is the person whose entry stores it
  in `userCertificate` and nobody else (`common/CLAUDE.md` 3ag): stored on
  no entry it is refused `STS-AUTHN-0468`, on several `0469`, and the offer
  is not drawn; its CN is never the name on the button. Reached
  through `deps.certificateDoor()`, which answers that module only where it
  is already loaded: a require from here (#8) would drag a JavaScript route
  module's `/tls*` views forward and close a cycle.
* **THE EVENT IS `GET /tls/sign-in`'s**: `amr ["swk"]`, `acr "1"`,
  credential kind `certificate` with the certificate's thumbprint, and the
  #127 identity verification once the person is through. One factor.
* **THE REST IS A FIRST FACTOR'S, the emailed one's shape**
  (`certificateSignIn()`): a person homed in another cell restarted there
  (where the screen offers the certificate again); the risk assessed; a
  second factor asked for where one is needed —
  `beginSecondFactorAfterWallet()` with `first: 'certificate'`, so a
  password, an app, a key or an email can follow it — and otherwise the
  session, `refusedSession()` and back to the caller. The authentication
  policy's `certificatePrimary` is asked at the door and again at
  `startSession()` (`authnPolicyRefusal()` already mapped kind
  `certificate`).
* **NOT OFFERED, AND REFUSED THE SAME WAY (`certificateNotHere()`,
  STS-AUTHN-0467)**: the policy does not take a certificate as a first
  factor; a linking sign-in (#109, it rests on the password); an application
  that names its mechanisms (#457 — a certificate is not among the ones an
  application can name, `common/authn_mechanisms.ts`, so a session it made
  would be re-prompted); a security key or passkey demanded, or the passkey
  policy's username-less requirement (#608). Under `forceMfa` it IS offered,
  with the note that a second factor follows.
* **THE VIEW IS NOT THE ENFORCEMENT**: every check is made again at the act,
  on the act's own connection. A refusal draws the screen again with the
  sentence and keeps the pending sign-in: no certificate (0463), revoked
  (0464), not a person here or another realm's (0465), an application's
  (0466), not taken here (0467).

* **A SMART CARD OR ANOTHER CERTIFICATE (#2031)**: the offer is drawn while
  the policy takes either (`certificatePrimary` or `smartCardPrimary`); the
  act asks the row for the kind `screenCertificateHolder()` found
  (`holder.smartCard`) and refuses the other with STS-AUTHN-0593 and the
  not-offered sentence, and the session's credential carries `smartCard`
  and `cardAuth`. `authnPolicyRefusal()` asks `smartCard` for such a
  credential (0590), `pkinitSmartCard` for a Kerberos session whose amr has
  `sc` (0591), and `requireAttestedHardware` last (0592). Product mode asks
  for a phishing-resistant hardware factor on a browser sign-in even when
  that stored value is `no` (`requiresAttestedHardwareOfEveryone()`,
  STS-AUTHN-0594), unless `authn.allowOptionalAttestedHardware` is on.
  Federation, the built-in administrator, an exempt service account and a
  program session are not asked. A WebAuthn ceremony satisfies the product
  rule. The stored `always` test is unchanged.

**Tests**: `tests/authn_certificate_signin.js`, over a real handshake;
`tests/authn_policy_smart_card.js` for the rows;
`tests/attested_hardware_product.js` for the product overlay.
**Not yet tested**: a second factor after the certificate, and the cell
restart; both are the paths the emailed first factor already exercises.

## THE STEPS AFTER THE SCREEN (#572, #573, 2026-10-12)

**The second-factor pages and the emailed factor's are pages of the same
surface**, on the screen's pattern: each path answers the shell, the browser
draws it from `GET /authn-api/mfa/{id}?page=` and sends its acts to `POST
/authn-api/mfa/{id}/…`, and the form POSTs are deleted. Nothing a step
decides moved: every act is its form POST's body, moved whole into a method
(`mfaTotpAct()`, `mfaBackupCodeAct()`, `mfaPasswordAct()`,
`mfaWebauthnOptions()`, `mfaWebauthnAct()`, `mfaSetupAct()`;
`email_factor.ts`'s `sendAct()`, `codeAct()`, `openAct()`), and the page
builders became facts (`mfaView()`, `webauthnFacts()`, `mfaSetupFacts()`,
`EmailFactor.view()`).

| Page | `page=` | Acts (`/authn-api/mfa/{id}/…`) |
|---|---|---|
| `/authn/totp` | `totp` | `totp` |
| `/authn/backup-code` | `backup-code` | `backup-code` |
| `/authn/password-factor` | `password` | `password` |
| `/authn/webauthn` | `webauthn` (`&key=`, #534) | `webauthn/options`, `webauthn` |
| `/authn/mfa-setup` | `setup` | `setup/totp`, `setup/confirm`, `setup/webauthn`, `skip` (Ignore, #246) |
| `/authn/email-code`, `/authn/email-link` | `email-code`, `email-link` | `email/send`, `email/code` |
| `/authn/email-link/open` | `email-link-open` | `email-link/open` |

Every page in that table also carries **Start over** (`start-over`, below).

* **START OVER (rcbj, 2026-10-12: "each MFA screen during login should
  have a back button to start the login over in a graceful manner")**. Every
  step's page — the five above, the emailed factor's ask, code, waiting and
  link pages, and the forced password change — draws a Start over button
  (`WebAuthnMfa.startOver()`, a form of its own); the runtime sends it,
  whichever page it is on and before the page's own acts, to
  `POST /authn-api/mfa/{id}/start-over` or, for the password change,
  `POST /authn-api/password-change/{id}/start-over`. `restartFrom()` is the
  whole of it: the step is deleted from its store with everything it held
  (an emailed code's hash, a link's token, an enrolment's secret in
  progress, the first factor's `amr` and risk assessment), no session is
  started and no factor counted, and the pending sign-in the step was minted
  from (`step.authn`, taken out of `pending` when the step began) is put
  back under its SAME id with a fresh `authn.pendingTtlS` and nothing of the
  attempt on it (`screenError`, `passkeyChallenge`, `rememberBrowser`
  cleared). The answer is `next: redirect` to `/authn/login?authn=<id>`, the
  address a session refused at a step's end already goes to, so the
  relying party's request completes after the person signs in again. An
  `authn.sign-in.started-over` audit row records it; a step that has already
  ended is refused (STS-AUTHN-0331, or the password change's own
  STS-AUTHN-0144). A step with no record cannot be minted, but if one were,
  it is ended and the browser sent to the realm's front door, since
  `/authn/login` is not a destination without a pending record. **The
  wallet's pages as a second factor are not given one**: they are the
  wallet surface's, and their own "another way" link returns to the step's
  page, which has it. `tests/authn_mfa_api.js` section 11 holds it (a
  mutant that does not put the record back fails 11c, 11d, 11g and 11j).

* **WHAT A PAGE MAY BE DRAWN FOR IS `stepProblem()`**, which both the
  shell's GET (the 400 the page always answered) and the view ask: an
  expired step, a code page for somebody with no app, a passkey page for
  somebody holding no key (of the step's role until #1135) unless the step
  was minted for
  its enrolment ceremony (`atSignIn` — the screen's, and since #572 the
  set-up step's "Set up a passkey"), a recovery-code page with no unspent
  code, a password page after a password. **The emailed factor's pages
  answer the shell whatever their query**, and the view draws what is
  wrong as the end page `endPage()` drew (state `end`: its title and
  sentence in English, and as catalog messages, `titleRefusal` and
  `refusal`, which the page draws in its own language, #2006).
* **THE ID IS A BEARER CAPABILITY**, as `?mfa=` always was: every act is
  bound as the screen's are (JSON, an Origin of this service, the
  `X-CSRF-Token` of the `sts_session` cookie), the id is never logged, and
  `common/audit.js` redacts `/authn-api/mfa/(redacted)/…`. The step pages
  are on `ARRIVAL_PATHS`, so a browser reaching one without the cookie
  (a mailed link opened later) is given one.
* **WHERE A REFUSAL IS DRAWN (decided for #572)**: a refusal of the step's
  own credential — a wrong code, a ceremony that did not verify, a rate
  limit (429), a message that could not be sent — is the step's OWN page
  again, with the sentence over a fresh view, and the step is kept, as the
  page redrawn with a sentence did. **A session refused at the END of a
  step** (`refusedSession()`: disabled meanwhile, the issuance policy) is
  drawn on the SIGN-IN SCREEN: the step is spent and the pending sign-in put
  back, so `screenRefused()` — told by `res.locals.authnStep` — puts the
  sentence on the record (`screenError`) and answers `next: refused` with
  the screen's `location`. Until #572 it was a 303 to the screen; #571's
  interim answer, the same place by another road. An emailed factor's
  refusal that ENDS the sign-in (too many wrong codes, already used,
  another browser) answers `end: { title }`, and the page draws the end
  page.
* **THE PASSKEY STEP'S MODE IS THE STEP'S.** The form posted `mode`, which
  the page had computed from the keys the person held; `mfaWebauthnAct()`
  computes it the same way (`webauthnFacts()`), and the enrolment ceremony
  is refused to a step not minted for it — the gate the GET always had,
  now at the act as well. The ceremony's options are armed by
  `webauthn/options` (refused, STS-AUTHN-0329, while a person has still to
  choose one of several passkeys); the runtime runs it over
  `common/web_webauthn.ts`. **No "my browser did not ask" button** (#470):
  script is required (rcbj on #569), so the button that stood in for a
  blocked script is gone; a result with no ceremony in it is still refused
  in its sentence (STS-AUTHN-0022).
* **THE SET-UP STEP'S QR CODE IS DRAWN IN THE BROWSER** from the `otpauth:`
  URI in the view (`common/web_qr.ts`, moved from `portal/`); no picture
  crosses the API. The typed secret is in the view as the page showed it.
* **THE MAILED LINK STILL POINTS AT `/authn/email-link/open?mfa=…&t=…`**,
  whose GET spends nothing (a mail scanner fetches every link): the view
  checks the `sts_email_binding` cookie and draws Continue, which sends `t`
  to `email-link/open`. The waiting page's `<meta>` refresh is a poll in
  the runtime (`poll()`, every `seconds`), which draws the page again only
  when the step is gone (`elsewhere`) or ended.
* **A send stays on the page**: `email/send` answers `next: stay` with
  `notice: resent`, and the page draws its "a new code is on its way".
* **The ways round a factor** (the other mechanism, the wallet at
  `/authn/wallet?mfa=`, the password, the emailed factor, a recovery code)
  are facts of the view (`links`), drawn as the pages drew them; a link to a
  page of this surface is followed in place, the wallet's is a navigation.
* **A next step is followed in place**: an act's `location` on this surface
  is drawn by the runtime without reloading the shell (`goTo()`), so the
  screen, its step and the set-up step's secret are one page's history.

**Tests**: `tests/authn_mfa_api.js` (the shells, the index, the views, the
binding, each act and its next step, the rate limit, a session refused at
the end, the redacted audit row); the round trip's step cases in
`tests/tools/web_surfaces.js`; `tests/tools/authn_screen.js`'s `openStep()`,
`stepAct()`, `passkeyStep()` and `ignoreOffer()` in process, and
`tests/protocol/authn_signin.js`'s `step()`, `stepAct()`, `passkeyStep()`
and `ignoreOffer()` over HTTP; the conformance suite's person presses an
offered set-up step's Ignore (`conformance_browser.js`).

## AND THE SIGN-OUT'S TWO OPERATIONS (#577, 2026-10-12)

**`/logout` is a static surface whose API is this one**, because signing
out is the other end of what it does — the same session, the same
`sts_session` cookie, the same binding — and `/logout` is this application
in `hosted_applications.js`. The logic is `logout/logout.ts`'s
(`signOutView()`, `signOutAct()`), required when an operation arrives:
that module is second to last and reads `ldap_server.js`, a JavaScript
route module. `logout/CLAUDE.md` argues the page.

| Operation | What |
|---|---|
| `GET /authn-api/logout` | the inventory of the person the cookie names (or `?username=`, where naming is open), `csrf`, their `preferredLanguage`; 403 a name that may not be used, 401 nobody |
| `POST /authn-api/logout` | the act (`scope`, `select`, `username`, closed), bound as every act here: the result's `view`, or the signed-out document's `form` where the browser has something to fan out |

Access `session`; placement `affinity` (`/authn-api/logout`, as `/logout`).
A body refused is `STS-LOGOUT-0003`. **`/logout` is on `ARRIVAL_PATHS`** so a
browser holding no cookie that names somebody (a development test control)
is given one to bind the act to; **`/logout/signed-out` is on
`NOT_ARRIVAL_PATHS`**, since the browser it signed out is not arriving.

## THE CONSENT SCREEN IS A PAGE OF THIS SURFACE (#576, 2026-10-12)

**`/oauth2/consent` is drawn by this surface's runtime**, the one page of it
outside `/authn`: the address the authorization endpoint has always sent a
person to, so the runtime owns that path beside its base
(`AuthnSurface.surfacePath()`), draws it from `GET /authn-api/consent/{id}`
(`web_consent_screen.ts`, beside its server module in `oauth-oidc/`, in the
`consent` catalogs alone), and sends Allow or Deny — with the limits a
person lowered, as the form's fields — to `POST /authn-api/consent/{id}`,
whose answer is a `redirect` the runtime follows. The view and the act are
`oauth-oidc/consent_screen.ts`'s (`consentView()`, `consentAct()`,
`askedOf()`); `authn_api.ts` is the door — the id's shape, the binding, and
the body (`action` closed once the `lim_t0r<n>_<member>` controls are taken
off, each control by its name and shape) — and requires `consent_screen`
when an operation arrives, never at load (it is built at 8b, after this
API at 8-api).

| Operation | `mirrors` | What |
|---|---|---|
| `GET /authn-api/consent/{id}` | `GET /oauth2/consent` | the view, `csrf`, the request's `uiLocales`, the person's `preferredLanguage` |
| `POST /authn-api/consent/{id}` | `POST /oauth2/consent` | Allow or Deny; `next: redirect` to the authorization request |

**ITS SCRIPT IS SERVED AT ITS OWN ADDRESS, `/oauth2/consent.js`** — the
same built file as `/authn/signin.js` (`authn.signInBundle()`) — and
**`/authn-api/consent` belongs to the OAuth 2.0 / OpenID Connect application**
(`common/hosted_applications.js`, longest prefix first), so the page, its
script and its API are on the listener the authorization endpoint redirected
to, whichever listener `/authn` is mapped to (#472): this service sends no
credentialed CORS answer, so a page cannot call an API on another origin
with its cookie. The shell names the sign-in service's base
(`data-sts-authn`) only for the language chooser. The consent shell does NOT
load `/authn/signin.js`, and that is why the protocol jobs that recognise
the sign-in screen by its script still tell the two apart.

**THE ID IS A BEARER CAPABILITY**, as `?consent=` always was:
`common/audit.js` redacts `/authn-api/consent/(redacted)` and the `consent`
query value; and both operations answer only the browser whose session is
the person asked — the shell's check, made again at each.

## WHO IS ASKING: THE CLIENT'S NAME, LOGO AND DOCUMENTS (#1300, 2026-11-04)

**Every view that knows the OAuth client carries `clientDisplay`** —
`screenView()`, `mfaView()`, the emailed factor's `view()` and the consent
screen's `consentView()`, each from `Authn.clientDisplay()` over
`applications.clientDisplayOf()` — and **the surface's FRAME draws it**
(`web_authn_pages.ts`'s `frame()`, `web_client_display.ts`), first in the
card, so a page added later that puts `clientDisplay` in its view shows it
with nothing else to write. The labels are `client.policy` and `client.tos`
in BOTH the `authn` and the `consent` catalogs, because the consent screen
loads only its own. Null — and nothing drawn — for a sign-in with no
application, one that is not an OAuth client, and a client with none of
`logo_uri`, `policy_uri` and `tos_uri`.

**The logo's origin is in that page's `img-src` and nowhere else**:
`signInShell()` is asked for one pending sign-in's application, so it can
name the one origin (`ShellDocument`'s `images`). The argument, and why it is
not `img-src https:`, is in `oauth-oidc/CLAUDE.md` (*What the screens show
about a client*).

## THE REALM'S OWN LOOK: COLOURS, LAYOUT, LOGO (#717, 2026-11-04)

The sign-in screen and its steps take the realm's sign-in appearance with
NO change here: the shell links `/web/card.css`, so `ShellDocument` adds
the realm's `/web/theme.css` and its brand facts on `<html>`, and the
runtime draws the brand header before the card (`common/CLAUDE.md`, *A
realm's sign-in appearance*). **The views gained nothing** — the facts
travel on the shell, not on `screenView()` — and **the form is untouched in
every layout**: `username`, `password`, `kc-login`, `kc-cancel` and the
other ids, and their order, are exactly where they were. The realm's logo is
the service's brand, ABOVE the card; the relying party's (#1300, above) stays
inside it, under the realm's. A realm that set nothing is drawn byte for
byte as before.

## WHY A SECOND SIGN-IN (#1302, 2026-11-04)

**A pending sign-in carries `reauthentication`** — `prompt_login`,
`max_age` or '' — which the authorization endpoint passes to
`beginAuthentication()` when it sends a person who ALREADY HAS a session to
sign in again because of `prompt=login` or a session older than `max_age`
(`oauth-oidc/CLAUDE.md`). The record keeps only those two values, the
`screenView()` carries it, and `web_authn_login.ts`'s `reauthentication()`
draws one `.warn` line under the heading: `authn.login.reauthPromptLogin`,
"The application asked you to sign in again (prompt=login).", or
`authn.login.reauthMaxAge`, "The application asked you to sign in again
because your last sign-in is older than it allows (max_age)." A first
sign-in, and every other reason a sign-in is asked for, draw nothing — the
screen is otherwise the same, and nothing about who is sent here changed. It
exists because the OpenID Foundation's reviewer is asked to SEE the person
asked to sign in a second time, and an identical screen did not show it.
`tests/rp_initiated_logout.js` f.

## WHAT AN AUTHENTICATED IDENTITY IS HERE (2026-09-14)

**It is this module's session: an internal, protocol-independent record, and
NOT any protocol's token.** Every identity service has a canonical form
underneath its protocols. ADFS makes a Windows logon behind every sign-in, and
every identity after that has to fit Kerberos's names and lifetimes. The
alternative considered here was an OpenID Connect ID Token, and it was refused
for a reason that is structural rather than a matter of taste: **an ID Token is
a statement TO one relying party** (`aud`, `azp`, `nonce`), and a session is
addressed to nobody. Making one the anchor would mean inventing an audience of
"this service" and carrying OAuth's naming and lifetime rules into every SAML,
WS-Federation and WS-Trust sign-in. Keycloak's user session, Shibboleth's
authentication result and PingFederate's session are internal records for the
same reason.

**The vocabulary is borrowed and the container is not.** Every field below
uses the name a specification already gave it (`sub`, `sid`, `auth_time`, RFC
8176 `amr`, `acr`), so a projection into any protocol is a mapping and never an
invention.

**A presented username that is a live `stsPseudonym` is that filing person's
session (#644).** The issued subject stays the entry's `urn:uuid`. The issued
username is the filing name. `identityOf()` asks no directory about a name. The
probe is `recordAuthentication()`, at request time, and only when the
directory module is already loaded.

### Three things, kept apart

| Concept | What it is | Fields |
|---|---|---|
| **Subject** | who | `sub` = `urn:uuid:<entryUUID>`: the directory entry's RFC 4530 identifier, assigned when the entry is created and never changed, **renames included** |
| **Authentication event** | one act of proving it | `at` (`auth_time`), `amr`, `acr`, `via` (the door), the authority (this service, a federation partner, a Kerberos realm), a fingerprint of the evidence |
| **Session** | what browsers, sign-out and CAEP reason about | a stable `sid`; a cookie HANDLE that rotates; the subject; **a list of events**; its clocks; the sessions derived from it; the parties it was answered to |

**An authenticated identity is a session holding at least one event with
`authenticated: true`.** The anonymous principal from *Continue without signing
in* has a session and is not an authenticated identity.

### Two words, used strictly

* **RE-AUTHENTICATION** is any fresh proof by the SAME person on a LIVE
  session, whatever it does to assurance. Four things ask for one: RFC 9470
  `acr_values`, an elapsed `max_age`, `prompt=login` and SAML `ForceAuthn`.
  All four reach the sign-in screen and `startSession({ request })`, which is
  why they share one mechanism and shared one defect.
* **STEP-UP** is the one kind that RAISES `acr`: RFC 9470, where a resource
  server's `insufficient_user_authentication` sends the client back for a
  stronger method (`oauth-oidc/step_up.ts`). The levels are ordered `0` < `1`
  < `mfa`. An elapsed `max_age` usually leaves `acr` where it was and moves
  only `auth_time`. `prompt=login` and `ForceAuthn` can LOWER it, which is a
  **step-down**.

A rule below that says *re-authentication* applies to all four. Only the CAEP
rule is about the level actually changing.

### The rules that hold it together

* **Evidence arrives, identity does not.** A federated assertion, a SPNEGO
  ticket, a client certificate, a WS-Trust token or a wallet's presentation is
  recorded ON an event as what proved it. None of them is the identity — a
  presentation least of all: `/authn/wallet` signs in the entry this realm
  RECORDED the credential as issued for, never the subject the credential
  names (`oid4vc/CLAUDE.md`).
* **Artifacts leave as PROJECTIONS.** An ID Token, a SAML `AuthnStatement` and a
  WS-Federation token are rendered from the session and carry its `sid` (or
  `SessionIndex`). None of them is kept as the session's truth.
* **Kerberos runs one way.** A ticket can BECOME a session (`/authn/spnego`); a
  session never mints a ticket. That rule is what keeps ADFS's problem out.
* **The session's current `amr`, `acr` and `auth_time` are the MOST RECENT
  event's** (rcbj's choice). So a step-down lowers `acr`, which is OIDC's
  literal reading of those claims.
* **A re-authentication ADDS an event; a different person REPLACES the
  session** — with `authn.multipleAccounts` off. On (#561), a different
  person ADDS a session to the browser's account set and the first one
  carries on (*Several signed-in accounts in one browser*, below). A re-authentication is not a sign-out, whichever of the four asked
  for it. The sessions derived from this one, the parties it answered and the
  refresh tokens it issued all carry on.
* **The cookie handle rotates on every re-authentication, and `sid` never
  does.** Rotation is OWASP's rule for a change of privilege, and it is applied
  to every re-authentication rather than only to a step-up: a rule that first
  had to work out whether privilege rose is a rule with a way to be wrong. A
  stable `sid` is what front-channel logout, token records and
  `/admin/sessions` need. When one value did both jobs, one of those rules had
  to lose.
* **A step-up or a step-down is a CAEP `assurance-level-change`**, with its
  direction, emitted only when `acr` actually moved. A re-authentication that
  leaves `acr` where it was emits nothing. There is never a `session-revoked`
  or a `session-established` for one, because nothing ended and nothing began.

### Why this was written down: the defect that made it necessary

An in-process probe on 2026-09-14 had one person sign in with a password, get a
portal session and a refresh token, and answer one OIDC client and one SAML
service provider. The same person in the same browser then stepped up from
`acr` `1` (`["pwd"]`) to `mfa` (`["pwd","otp"]`). `startSession()` treated that
re-authentication exactly like somebody else signing in:

| | What happened |
|---|---|
| the session | deleted, and a new one made with a new id |
| the portal session derived from it | ended by the cascade |
| `oidcClients`, `saml2ServiceProviders` | gone, so sign-out could no longer reach parties that were still signed in |
| CAEP | two `session-revoked` events, then `session-established` |
| refresh tokens issued on it | **revoked in RFC 9700 and OAuth 2.1 mode**: one client asking for `mfa` took another client's refresh token away |

The probe was a step-up, but the table is true of all four kinds of
re-authentication, because nothing on that path asks which kind it is.

**The code was right for a change of person and wrong for the same person**,
because the record could hold one authentication and nothing else. What it
needed was a list of events, not another branch.

### Status

**Built (2026-09-14)**, and `tests/session_reauthentication.js` is the
contract:

* **the list of events.** `authenticationEvent()` builds one, and a session
  keeps at most `MAX_SESSION_EVENTS` (20): the first, then the most recent,
  with `eventsDropped` counting what went. `sessionStartedAt()` is when a
  session BEGAN, now that `authTime` is its latest authentication; the
  `/logout` inventory and `/admin/sessions` rows read it.
* **the registered device behind an event (#164 phase 2, 2026-09-26).**
  Every event carries `registeredDevice`: `common/device_recognition.ts`'s
  fact (`{ id, via, keyId, status, attestation, compliance, … }`) for the
  device a linked WebAuthn credential or the connection's client
  certificate names, or null. It is NOT `context.device`, which is the
  browser fingerprint (#62 P6). `registeredDeviceOf(session)` answers the
  latest event's. It decides nothing — compliance, risk, policy, CAEP and
  token claims (#164 phases 3–6) read it — and a recogniser that throws
  records null (`STS-DEVICE-0029`) rather than failing a sign-in.
* **which WebAuthn ceremony, and whether the key's attestation is trusted
  (#723).** A WebAuthn event's `context.credential` carries `ceremony`
  (`assertion`, or `registration` for a key enrolled in that act) and
  `attestationTrusted` (the stored statement's `trusted`) beside
  `backupEligible`. Both finishers write them, and so does the usernameless
  door. `common/phishing_resistance.ts` reads them for EAP's `phr` and
  `phrh` (`common/CLAUDE.md` 3cp). `phishingEvidenceOf()` copies them onto
  the event the issuance policy is asked about before the session exists.
* **appending on re-authentication.** `startSession()` recognises the same
  `sub` on a live, chosen, authenticated sign-on session behind the cookie and
  hands off to `reauthenticateSession()`, whose header lists what it does and,
  at more length, what it does not. The issuance gate is still asked, because
  a re-authentication may be for a different application.
* **the cookie handle split from `sid`.** A cookie is `<sid>.<handle>`;
  `mintSessionHandle()` stores only a SHA-256 of the handle, and
  `cookieSession()` is the one reader. It is used for the sign-on cookie AND
  for the three relying-party cookies (`sts_admin`, `sts_portal`,
  `sts_debugger`), whose bare ids are printed on `/admin/sessions`. A bare id
  is refused, and a session persisted before the change costs one sign-in.
  **Rotation also closed a fixation hole**: an arrival session keeps its sid
  through the sign-in that upgrades it, and it used to keep its cookie too.
  `common/request_pool.js` binds worker affinity to the sid part.
* **`assurance-level-change`**, from `ssf/caep.ts` on a `reauthenticated`
  notice whose `acr` moved, on the private `urn:sts:acr` scale with
  `change_direction` from `oauth-oidc/step_up.ts`'s ordering. It is in
  `caep.autoEmitTypes`' default; a deployment that pinned the old list emits
  nothing for it.

**Built the same day, after the per-realm roster work landed**:

* **`entryUUID` on every entry and `sub = urn:uuid:<entryUUID>` in both modes**, resolved
  both ways by the subject resolver `ldap/ldap_server.js` fills into `helpers.js`.
  `ldap/CLAUDE.md` carries the directory's rules — assigned in `putEntry()`, kept through
  an overwrite and a rename, new on a re-create, deterministic for seeded entries,
  backfilled deterministically, unwritable by a client in either mode. **One exception
  (rcbj, 2026-09-14, #46):** an entry a development-mode sign-in auto-creates is
  deterministic too wherever two processes can race to create it (a cluster mode or a
  dispatched pool), so a re-created name keeps its subject there — `ldap/ldap_server.js`
  `putEntry()` argues it.
* **No signed-in session without an entry.** `startSession()` records the authentication
  BEFORE the session is built — that is what makes the directory create the entry — and
  refuses a signed-in session whose person has none (`STS-AUTHN-0180`). A keyed API caller,
  an unauthenticated session and a process with no directory are exempt, each for a
  reason written above the check. `sameIdentity()` tells two people apart by subject where
  both have one and by name otherwise, so two empty subjects are never one person.
* **The token grants follow the same rule** (`oauth-oidc/CLAUDE.md`).
* **SCIM's resource `id` is the `entryUUID`** (`scim/CLAUDE.md`). **Everyone moved** (rcbj's
  choice): every `sub` a relying party had stored changed once, and the four owned jobs
  that built the old form now read `subject` off `GET /admin-api/users`.
* **Federation's switches**: `fedAutocreateUsers` off means the entry must already
  exist (a new relationship is written on in development and off in product), and
  `fedUpdateUserAttributes` decides whether a returning person's attributes are
  overwritten. `fedProvisionGroups` is off unless the relationship stores it
  (`federation/CLAUDE.md`).
* **`deleteOldRdn` is honoured** on a rename, so the old name stops resolving.

`tests/stable_subject.js` and `tests/federation_provisioning.js` are the contract.

**Closed the same day, from the list of what was still open:**

* **A keyed API session's touch is written through the store.** `found.calls` and
  `lastSeenAt` changed on the object and the store journals a `set()`, so in `dispatch`
  mode every other worker read a count frozen at the first call.
* **`/admin/sessions` shows when a session BEGAN beside its latest authentication**
  (`signOnSessionRows()`'s `startedAt`, `authTime` and `authentications`; the users page's
  session block the same). "Signed in" was `authTime`, which a re-authentication moves.
* **A relying-party session reads the person's sign-in through its parent.**
  `signOnFactsFor()` answers the sign-on session's `acr`, `amr`, start, latest
  authentication and count while it is live, and the session's own copy otherwise; the
  portal's "You" card uses it, so a step-up shows at once. The console and portal
  sessions' own `authTime`/`acr`/`amr` are unchanged — they are what the ID Token said,
  and `oidc_rp.js`'s renewal compares against that `authTime`.
* **Two workers creating one person** keep both UUIDs (`ldap/CLAUDE.md`), and
  `sameIdentity()` treats a session under the alias as the same person.
* **A rename keeps every name-keyed record together** — the identity register, the tokens
  and sessions filed under a person, the RISC register (`ssf/risc.ts`), GNAP's opaque
  identifier and user reference (`gnap/gnap_subject.ts`), and a person's TLS client and
  enrolled certificates, whose issuing records now keep the holder's subject
  (`common/tls_client_certificates.js`'s `currentHolderOf()`: a rename follows the entry,
  a deleted-and-re-created name is refused `HOLDER_GONE`). A WS-Trust JWT for somebody
  with no entry is refused (`STS-WSTRUST-0017`) rather than issued with a bare-name `sub`.
  `tests/certificate_holder_rename.js` pins the certificates.

---

**`startSession()` TOOK A SIXTH ARGUMENT FOR FEDERATION, AND IT REPLACED A
DOUBLE-COUNT RATHER THAN ADDING A FEATURE.** This function has always recorded
the authentication ITSELF — that is what makes a WS-Federation sign-in appear on
`/admin/users` without `wsfed.ts` knowing the console exists. `../federation/`
broke that assumption in two places at once: `methodPhraseFor()` answers "sign-in
screen (password)" for an `amr` it does not recognise, which is exactly wrong for
somebody who never saw this screen at all, and the attributes a foreign identity
provider asserted have to ride the identity funnel to the directory with no other
way in. The obvious alternative — the caller calling
`stats.recordAuthentication()` and then this — was written first and produced TWO
authentication records for one sign-in, so `/admin/users` counted every federated
arrival twice and the audit log carried a duplicate of each. **A caller passing
nothing behaves exactly as every existing caller did**, which is the property to
keep if this is ever reworked.

**IT REQUIRES `../federation/federation.js`, AND THAT DIRECTION IS THE
ARRANGEMENT RATHER THAN AN ACCIDENT.** The sign-in screen offers a button per
usable federation partner (`federation.loginButtons`), because a person standing
at this screen is in the middle of SOMETHING — an authorization request, a
`wsignin1.0`, an `AuthnRequest`, the console — and `record.returnTo` is that
something, whole. Handing it to the federated flow is what lets a foreign
identity provider satisfy any protocol this service speaks.

The require goes to the REGISTER and never to `federation_sp.ts`: that module
requires THIS file — it has no sign-in screen of its own and calls
`startSession()` directly — so a require back would close a cycle. The register
in the middle is what both halves can safely reach, and it registers no route, so
nothing about requiring it can move one. The call is wrapped: **the sign-in
screen is the last thing in this service that may fail to draw**, so a register
that throws costs the buttons and never the password field underneath them.

**FOUR DOORS END A SESSION AND `dropSession()` IS THE ONLY PLACE ONE STOPS
EXISTING.** `/oauth2/logout`, WS-Federation's `wsignout1.0`, SAML 2.0's
`/saml2/slo` and the protocol-independent `/logout` are four protocols' words
for one act. Two functions sit over that one body and the split is what the
callers need rather than a refactor:

* `endSession(req, res)` reads the cookie and clears it — the browser's own
  sign-out.
* `endSessionById(id, via)` names a session the caller has no cookie for, which
  is every session `/logout` and `/admin/logout` end that is not their own.
  `clearSessionCookie(res)` is exported beside it so that a caller ending its
  OWN session through the list can still drop the cookie.

**What `dropSession()` does BESIDES the delete is the whole reason it exists**:
the RFC 9700 section 2.2.2 refresh revocation, and the single `session.end`
audit row. A `sessions.delete()` anywhere else would be a sign-out that revoked
nothing and logged nothing, and from the outside it would look identical. That
is also why both functions RETURN the session as it was: the federated lists a
sign-out has to fan out to — `wsfedRealms`, `saml2ServiceProviders`,
`oidcClients` — live on the object being discarded.

`sessionsOf(username)` and `sessionById(id)` are the readers `/logout` needs to
draw a row for a session that is not the caller's. Neither expires anything:
`sessionOf()` stays the one that reads the cookie and sweeps what it finds
expired, because an observer that quietly ended sessions while reporting on them
would be changing the thing it describes — the same rule `audit.js`'s actor
resolver follows.

**A SESSION IS A PERSON'S, AND `user.username` IS WHAT THEY ARE CALLED NOW**
(2026-12-29). Every protocol decides and asserts by the name on the session,
and a name can be given to somebody else. `namedAsNow()` puts the name its
`urn:uuid:` subject has now on it, with what `userFor()` makes of a name, and
stores it where it changed: in `honouredSession()` and in `sessionById()`, so
no reader has to ask. Unread, `honouredSession()` honours nothing and keeps
the session, except for a sign-out; `sessionById()` answers the session as it
is, because "not read" may not look like "over", so a caller that sends the
name out asks `nameForSubjectOrThrow()` itself (`xacml_pep_proxy.ts`).
`tests/renamed_person_sessions.js`.

## SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561, 2026-10-19)

**`authn.multipleAccounts`, ON BY DEFAULT in both modes SINCE 2026-10-20**
— rcbj's decision on #751, "default it to on"; it was off by default until
then (the plan's D2) — runtime and so per realm, read where it is used.
**It is a behaviour change for every realm that never set it**: the account
picker now appears whenever a browser holds more than one signed-in account
and a request names none, and signing in as somebody else ADDS an account
instead of ending the first session. No product-mode rule asks for it off
(`common/mode.js` names it nowhere), so the default is the same in both
modes. Tests that need the old behaviour set it off EXPLICITLY, and
`tests/multi_account_sessions.js` asserts the new default. **Off, nothing
below exists**: no `sts_accounts` cookie, no picker, `sessionOf()` reads the cookie
alone, and a different person signing in ends the browser's session through
`dropSession('a new sign-in in the same browser')` as it always did —
`tests/multi_account_sessions.js` part 1 holds that. The plan is the comment
on #561 headed *Implementation plan*, its D1–D12 taken as recommended; what
this section records is what was built and where the code made the plan
change. Delivery steps 1 and 2 (the set, resolution, the picker) are here;
steps 3 and 4 — the protocols' hints, the doors' tickets and the sign-outs —
are in the directory of each protocol (`saml/`, `ws-federation/`, `gnap/`,
`federation/`, `oauth-oidc/` 3ax and RP-Initiated Logout, `logout/`), and
what they asked of this module is in the contract table below. The
console's and the portal's runtimes are a later step.

### The account set: the server's, per browser (D1, D7)

`authn/account_sets.ts` (`AccountSets`, a static library) holds two
per-realm stores:

| Store | What |
|---|---|
| `authn.accountSets` | one row per browser: `sessions` (sid → `{ sub, username, displayName, addedAt }`), `remembered` (key → `{ sub, username, displayName, signedOutAt }`), `lastActiveSid`, and the merge's memory (`endedSids`, `forgotten`). Tombstoned and merged (`AccountSets.merge()`: sessions a union less what either copy ended, remembered a union less what either forgot). Cell-tier (`persistence/tiers.js`). |
| `authn.accountTickets` | the selection tickets, `retain: 'age'`, two minutes |

* **THE COOKIE IS `sts_accounts=<setId>.<handle>`**, HttpOnly, SameSite=Lax,
  Secure under HTTPS, `authn.cookieDomain` as the sign-on cookie carries it;
  **`sts_accounts_<realm>` outside the default realm**, so one realm's sign-in
  does not overwrite another's set the way the one `sts_session` slot is
  shared (*`consoleSession()`*, below). The row keeps the handle's SHA-256.
* **THE HANDLE ROTATES WHEN A SESSION IS ADDED OR RE-AUTHENTICATED, AND ON
  EVERY SELECTION AT THE PICKER** (the last since batch 10, rcbj's decision
  1 on #561: a selection changes who the browser acts as, so a copied
  `sts_accounts` value goes stale at the next choice the person makes; the
  cookie keeps the attributes above). **Not on every change** — the plan
  said every change, and the code says why not: a session that expires on
  the sweep, is evicted at `authn.maxSessions` or is ended by an
  administrator changes its set on a request (or a job) with no response to
  that browser, and a rotation there would lose the browser its set. A
  hint's silent choice and a ticket's spend do not rotate either: they ride
  every protocol request, and two tabs' requests in flight would race the
  way two sign-ins do (*At once, and under failure*, below).
* **THE SET LISTS SIDS AND DECIDES NOTHING.** Whether a listed session is
  live is the session store's answer every time (`accountSessionLive()`:
  held, eligible, neither clock run out), and the one chosen is then held to
  everything `sessionOf()` holds a session to (`honouredSession()`, which is
  `sessionOf()`'s old body, split out so the cookie's session and the set's
  choice meet the same rules). Each session keeps its own lifetime, idle
  timeout, `maxSessions` eviction, disabled-account check, step-up state and
  sign-out, unchanged.
* **ELIGIBLE** is a browser's own authenticated sign-in: not an arrival
  nobody chose, not the anonymous principal, not a hosted surface's
  relying-party row, not a keyed API caller (`accountEligible()`).
* **A SESSION'S SET IS STAMPED ON IT** (`session.accountSetId`), so its end
  finds the set by key: `dropSession()` and `expireSession()` — a sign-out,
  an administrator, an expiry, an eviction — call `accountSessionEnded()`,
  which moves the account to `remembered`. No scan.
* **D12: A BROWSER WITH A SESSION AND NO SET GETS ONE AROUND IT** at the
  first request that needs the set (`ensureAccountSet()`, from
  `sessionOf()` and the picker), its cookie appended to `req.res`; a
  response already sent makes nothing. Turning the setting on therefore ends
  nothing and asks nobody to sign in. Turning it off ends nothing either:
  the cookie's session carries on alone, the others run out or are signed
  out at `/logout`.

### `startSession()` with the setting on

In `startSessionHere()`, only for a browser's own authenticated sign-in
(`multiAccount`: a request, no `key`, a cookie, `authenticated` not false):

* **THE SAME PERSON LIVE IN THE SET IS A RE-AUTHENTICATION OF THAT SESSION**
  (one live session per subject per browser), whichever session the cookie
  happens to name — `accountSessionFor()` replaces `current` before
  `reauthenticating` is computed, so everything that function's header says
  about a re-authentication holds.
* **A DIFFERENT PERSON ADDS A SESSION**: the `dropSession()` of the session
  the browser was on is skipped (`!multiAccount`), and only then.
* **THE FULL-SET RULE (D11)**: a sign-in that would be the
  `authn.maxBrowserAccounts`-th live account is refused before anything is
  made (`STS-AUTHN-0340`, a `session.refuse` row, `refusedWhy` for the
  screen); a remembered account is dropped to make room, oldest sign-out
  first (`AccountSets.addSession()`).
* **ENROLMENT IS AFTER THE SESSION COOKIE** (`enrolInAccountSet()`): the
  browser's previous default joins first where it is live and not there yet
  (D12 again), dead sessions move to remembered, the handle rotates and the
  set's cookie is APPENDED — `setCookieHeader()` writes the session cookie
  by REPLACING every Set-Cookie on the response, so the order is the whole
  of it. `res.locals.stsAccountSession` and `stsAccountSet` then name what
  the flow resumes as. An `account.add` row and the `added` counter.

### Which session a request acts as: `sessionOf()`, its signature kept

`resolveAccount(req, create)`, in the plan's order:

1. **A SELECTION TICKET** spent on this request. The middleware
   `registerRoutes()` installs FIRST (`spendAccountTicket()`) takes
   `sts_account=` off `req.url`, `req.originalUrl` and `req.query` before any
   route reads them — so no relying party sees it, and a SAML redirect
   binding's signed query is the one its sender signed — and spends it. It
   counts only for THIS browser's set, for THIS path (the realm prefix is
   already off `req.url`, as `returnTo` never had it) and a session still
   live there; anything else is ignored (`STS-AUTHN-0346`) — **except a
   ticket of this browser, for this path, whose session ENDED between the
   choice and this request (#731)**: that one chooses NOBODY
   (`hint-unmatched`, the account's name — kept on the ticket when it was
   minted — as the hint), or the same account's session where it signed in
   again meanwhile. Ignored, it let the request fall through to *the only
   live session*, so a flow resumed as alice went on as bob. The chosen sid
   is left on `req.stsAccountSelection` for every later `sessionOf()` of the
   request, which is called several times per request — so the ticket is
   spent once, at the door, and the choice lasts exactly one request.
2. **A PROTOCOL HINT** (`hintAccount()`), matched by sid, then subject, then
   login name or e-mail (or the subject that name resolves to). **A hint
   naming nobody live here answers NOBODY** (`hint-unmatched`), never another
   account.
3. **THE ONLY LIVE SESSION**: today's single sign-on.
4. **NOBODY** (`ambiguous`).

A browser with no set, or no live session in its set, FALLS BACK to the
cookie, exactly as the setting off. That is what keeps the anonymous
"Continue without signing in" session working: it is never in a set.

**`auditActorOf()` resolves the same way** with nothing made or swept, and
`auditActorSessionOf()` names the stable sid for `detail.sessionId`
(`common/audit.js`'s `setActorSessionResolver()`), whatever
`authn.multipleAccounts` says. With the setting on, the named account
wins; otherwise the session cookie's sid is used. A missing cookie, a
handle that does not verify, or a store read that failed is ''. The
cookie handle is never the value.

### The ticket is spent once, on every node

`AccountSets.spendTicket()` deletes the row and then claims the ticket
(`cluster_claims`, scope `authn.account-ticket`), because the delete reaches
another node a moment later. A ticket another node spent is a spent ticket.
One the store cannot say is unspent chooses nobody, as a ticket of another
browser's set does. So `spendAccountTicket()` answers a promise where the
request carried a ticket, and null, with nothing to wait for, where it did
not.

### The ticket is minted where a flow resumes

* **`returnToCaller()`** — the one funnel every finished sign-in leaves
  through — adds a ticket for the session `enrolInAccountSet()` named on
  `res.locals` (`ticketedReturn()`). Without it a browser holding two
  accounts that signs a third in would be sent back to a request that names
  none of them, and to the picker again.
* **The picker's select** (`resumeAs()`).
* **The consent screen** (`oauth-oidc/consent_screen.ts`), whose Allow or
  Deny resumes the authorization request through `accountTicketFor()` for
  the person it asked; its own check hints that person first.
* **Every other door that resumes a flow** (delivery step 3, checked one by
  one): federation's ACS resumes the flow itself and mints
  `accountTicketFor(req, returnTo, { sid })` (`federation/CLAUDE.md`); the
  Kerberos door and the wallet door leave through `completeAuthentication()`,
  which IS `returnToCaller()`, on the same response the session was started
  on, so they were ticketed already. The certificate sign-in
  (`GET /tls/sign-in`) resumes nothing — it answers JSON naming who was
  signed in, and its caller names that account on its next request; its
  "already signed in" check asks about the CERTIFICATE'S account, not the
  browser's (`tls/CLAUDE.md`, *Several accounts in one browser*) — and
  WS-Trust's session is a side effect of a SOAP exchange with no browser
  flow to resume; neither needed a ticket.

### What later steps call — the contracts

| Export | Contract |
|---|---|
| `hintAccount(req, { loginHint, sub, sid, soft })` | Before `sessionOf()`. A hint naming a live account in the set chooses it; one naming none makes `sessionOf()` answer null and `accountChoiceNeeded()` `hint-unmatched` — unless it is **`soft`** (step 3), when it is then no hint at all and the request resolves as if it carried none: GNAP's `user`, whose naming somebody other than the person at the browser has a meaning of its own, a sid a page recorded for its own later calls, and RP-Initiated Logout's `id_token_hint` sid. `username` is read as `loginHint`; empty members ignored; a no-op with the setting off. Callers: the OIDC authorization endpoint, SAML 2.0's `<Subject>`, GNAP, consent, sign-out. |
| `hintAccountKey(req, key)` | The same, from an account's KEY (a subject, or `name:<username>`), as the pages that ask which account carry it. |
| `accountSessionsOf(req)` | The live session rows of the browser's set, in the order they joined it, no side effects; [] off. Session Management's browser states, SAML Single Logout by NameID, WS-Federation's sign-outs. |
| `signedInAccounts(req)` | Those accounts as `{ key, sub, username, displayName, current, sid }` — `sid` for the server's own use (a confirmation value), never drawn. |
| `endSession(req, res, sid)` | With the setting on, `sid` names a session of THIS browser's set to end instead of the cookie's (the set's cookie proves possession; a sid of anybody else's is ignored); then `afterAccountSignOut()`. Off, `sid` is ignored and the function is what it was. |
| `afterAccountSignOut(req, res)` | After one or more accounts signed out: the cookie cleared only where the browser's DEFAULT session ended, the most recently added live account then made the default (a fresh handle APPENDED after the clear, its OP browser state kept), and Session Management's state list written again. `logout/logout.ts`'s `endFor()` calls it in place of clearing the cookie. |
| `accountChoiceNeeded(req)` | `null`, or `{ reason: 'ambiguous' \| 'hint-unmatched', accounts, hint }`. Null with the setting off. `prompt=none`/`IsPassive` callers answer from it. |
| `beginAuthentication({ …, accountChoice, request })` | `accountChoice` `'always'` (select_account: the picker whenever the browser holds any account), `'never'` (a fresh sign-in, prompt=login / ForceAuthn), absent (the picker when ambiguous). `request` defaults to `audit.currentRequest()`. With one account resolved and no hint, its name is filled in. |
| `accountTicketFor(req, target, hint)` | `target` with `sts_account=` added for the live account `hint` names in this browser's set; unchanged otherwise or with the setting off. For any door that resumes a flow outside `returnToCaller()`. |
| `noteAccountAmbiguous(req, via, answer)` | The `account.ambiguous` row and counter, for a protocol that refuses rather than showing the picker (`account_selection_required`, `NoPassive`). |
| `browserAccounts(req)` | `{ enabled, accounts, max }`; each account `{ key, sub, username, displayName, state: 'signed-in' \| 'signed-out', signedInAt, authTime, signedOutAt, current }` — never a sid or a token. `GET /authn-api/accounts` answers it with `csrf`, and with the setting on `anotherAccount` — the portal's advertised address with `?accounts=another`, where every public page's *Sign in with another account* starts (`helpers.urlOf()`, because a page on another listener cannot work it out). The console's and the portal's account menus and the public pages' control read it (`admin-ui/CLAUDE.md` 8c-iv, `portal/CLAUDE.md`, `common/CLAUDE.md` 3cl `web_accounts.ts`). |
| `auditActorSessionOf(req)` | The stable sid the request acted as, whatever the setting says; '' when the request names no session. |
| `ACCOUNTS_PATH`, `accountSetCookieName()`, `ACCOUNT_TICKET_PARAM`, `multipleAccounts()` | `/authn/accounts`; `sts_accounts[_<realm>]` for the ambient realm; `sts_account`; the setting. |

An account's **key** is its subject (`AccountSets.keyOf()`), or
`name:<username>` where it has none; the picker's acts take keys, never sids.

### The account picker, `/authn/accounts` (FR-3, FR-4)

A page of the sign-in surface (`web_authn_pages.ts`'s row,
`web_authn_accounts.ts`'s renderer, the `authn.accounts.*` catalog keys in
every shipped language), on `ARRIVAL_PATHS`; `hosted_applications.js`'s
`/authn` prefix and `cell_placement.ts`'s `/authn` (affinity) and
`/authn-api` rows already cover it.

| Operation | What |
|---|---|
| `GET /authn-api/pending/{id}/accounts` | the view: the set's accounts (pruned first), `another.open`, `max`, the protocol's rows; `csrf` |
| `POST …/accounts/select` `{ account }` | continue as a signed-in account: checked again (`honouredSession()`), a `forceMfa` record with a one-factor session goes to the sign-in as that account, otherwise the account becomes the browser's default (`makeDefaultSession()` mints it a fresh handle — the browser lost the old one when another sign-in wrote the cookie), **the set's handle rotates** (appended after the session cookie) and the flow resumes with a ticket; a signed-out account goes to the sign-in with its name filled in; anything else 409 `STS-AUTHN-0345`; a set cookie that opens nothing — another tab's selection retired it — 409 `STS-AUTHN-0348`, the picker drawn again, never a second set made around the session cookie |
| `POST …/accounts/another` | the sign-in the picker stood in front of (`record.afterAccounts`), the hint cleared; 409 `STS-AUTHN-0340` when every place is live |
| `POST …/accounts/forget` `{ account }` | a remembered account only (409 `STS-AUTHN-0347` for a live one); `next: stay` |
| `GET /authn-api/accounts` | access `session`: `browserAccounts()`, plus `anotherAccount` with the setting on. A GET is not bound (no CSRF token): the cookie alone, from the page's own origin |

Bound as every act here (JSON, Origin, CSRF); a body refused is
`STS-AUTHN-0342`; a realm with the setting off answers 400 `STS-AUTHN-0343`.

**A SET THAT COULD NOT BE READ IS A 503 AT THE PICKER** (batch 10, rcbj's
decision 3 on #561), with `Retry-After: 5` and `no-store`, as #350 answers a
failed session read (`refuseUnread()`): `refuseAccountsUnread()`, asked by
the view and by every act. `STS-AUTHN-0344` where the set's own row threw,
`STS-AUTHN-0338` where a session it lists could not be read; recorded,
never sent. A failed read is not absence, so the request whose set cannot
be read acts as NOBODY (`resolveAccount()`'s `unread`, never the cookie's
account in its place), no D12 set is made around the cookie, and
`beginAuthentication()` sends it to the picker (`pick = 'unread'`, with no
`account.ambiguous` row) rather than to the sign-in screen, which would add
a second session for an account the browser may already hold. Nothing is
written; the cookies stay.

* **`beginAuthentication()` IS A WRAPPER NOW**: the old body is
  `beginAuthenticationHere()`, and the wrapper sends the browser to the
  picker where there is a choice, with the record the old body made
  (`accountChoice`, `afterAccounts`). Where the old body would have LEFT at
  once — a federation partner chosen by configuration — a record is minted
  for the picker alone, `accountsOnly`, which `pendingFor()` refuses as it
  refuses `restartOnly`: it must never be drawn as a sign-in screen the
  application does not allow. `pendingForAccounts()` reads both kinds.
* **SELECTING NEVER GOES PAST A DEMAND.** `max_age` and RFC 9470's `acr` are
  asked again by the protocol on the request the ticket resumes, of the
  chosen session, as of any session; a demand for two factors the session
  does not meet is answered at the picker by signing in again as it.
* **A SIGNED-OUT ACCOUNT IS SIGNED IN TO AGAIN WITH ITS NAME FILLED IN, NOT
  LOCKED** — the plan said `lockedUsername`, and the code says why not:
  `lockedUsername` (#109) refuses a passkey and the anonymous session,
  because federation's linking rests on the password; a hint is the
  person's convenience, not a proof. The same for a hint naming nobody
  live: the screen fills the name in (`record.hint`) and the person may type
  another.

### The clean-up job, the audit rows, the counters

* **MAKING AN ACCOUNT THE DEFAULT KEEPS ITS OP BROWSER STATE**
  (`makeDefaultSession()`, `appendDefaultSession()`): it is not a sign-in,
  and a fresh state would tell every relying party of that account
  `changed` under OpenID Connect Session Management (`oauth-oidc/CLAUDE.md`
  3ax).
* **`authn.account-set-expiry`**, a cluster job per realm
  (`cluster/CLAUDE.md`'s table): every set pruned and an empty one deleted.
  It walks the realm's sets, as the session expiry walks sessions; nothing
  on a request path does. **A pass is spread over the hour** (#784): a run a
  minute, `sweepAccountSetsBudgeted()`, at most a second of held time, from
  where the last run stopped. **And it reads no session synchronously**
  (#780, reopened by rcbj 2026-11-13: "a run holds no worker"): a batch of
  64 sets' sessions is read on the store's read pool
  (`accountSessionsKeptAsync()` over `SessionWindow.readAsync()`, which
  admits nothing, so the walk does not push live sessions out of the
  window), and the batch is then decided on in memory. A failed read is
  kept (#350); a session added to a set while its batch was out is kept for
  the next pass; a read-ahead that fails decides nothing and the next run
  starts that batch again (`STS-AUTHN-0558`); a run due while one is still
  reading is skipped; a run lasts at most 20 s by the clock.
  `tests/account_set_sweep_slices.js` A1–A4 and W1–W3.
* **Audit rows**, each with the set, the sid and `sub`: `account.add` (with
  `adopted: true` for D12), `account.select`, `account.switch` (the default
  changed), `account.forget`, `account.ambiguous` (the picker shown, or
  `account_selection_required`).
* **`admin_stats`**: `recordAccountChoice()` — `selected`, `ambiguous`,
  `selectFailed`, `added`, `forgotten`, `expired`, `switched` — and
  `accountChoiceCounts()` adding every process's rows — answered by
  `GET /admin-api/sessions` as `accountChoices` and drawn as a tab of
  `/admin/sessions` since #731 (`mgmt-api/CLAUDE.md`).
* **Codes**: `STS-AUTHN-0340` to `0348` and `STS-OAUTH-0960` — 0340 to 0347
  and 0960 written as 0337 to 0344 and 0959, renumbered on merge because
  #350 and #714 held those; 0348 added in batch 10.
* **With the bounded session window on (#350)** the realm map is a cache,
  so a set reads its members as `sessionById()` does
  (`accountSessionRead()`): through the window, never `sessions.get()`. A
  read that FAILED is not absence: the prune, the expiry job and the
  full-set count keep the member (`accountSessionKept()`), and
  `resolveAccount()` answers nobody (`reason: 'unread'`) rather than
  choosing among the members it could read. `dropSession()` moves the
  account to remembered only after the session is deleted, because a
  children read that fails returns with the session still live. An
  evicted session (#350's subject cap) and a removed credential's
  sessions (#728's `endFactorSessions()`) reach the set through
  `expireSession()` and `dropSession()`. `tests/session_window.js`,
  `accountSetCase()`.

### At once, and under failure (#561's TR-2, #731)

`tests/multi_account_concurrency.js` drives two tabs of one browser acting
together — each request built from the cookie jar before either answer is
taken — and what it measured is part of the design:

* **TWO SELECTIONS AT ONCE** are two flows' choices, and since every
  selection rotates the handle (decision 1) the second one, sent before the
  first answer arrived, carries the handle the first retired: it is
  refused (`STS-AUTHN-0348`) and chosen again from the picker drawn afresh,
  and each flow then resumes as the account its own tab chose. Making a
  set around the session cookie for it instead (D12) split the browser in
  two, and the first flow's ticket then named a set the browser no longer
  presented.
* **A TICKET FOR THIS PATH FROM A SET THE REQUEST DOES NOT CARRY CHOOSES
  NOBODY** (batch 10) — with no name filled in, since it may be another
  browser's. Ignored, it fell through to *the only live session* of the set
  the browser did present: another account. A request carrying no set at
  all, or a set with no live session, is answered nobody for such a ticket
  too, never the cookie's account.
* **TWO SIGN-INS AT ONCE CAN COST THE BROWSER ONE PLACE IN ITS SET, AND
  THAT IS THE PRICE OF ROTATING THE HANDLE.** The first answer rotates the
  set's handle; the second request left with the old one, so its set does
  not open and the sign-in makes a set of its own around the browser's
  default session. Whichever answer the browser takes last is its set; the
  other sign-in's session is live and unreachable from this browser until
  it is signed in again, which puts it in the set. **Nothing is answered
  as the wrong account**: a request naming the account the race left out
  acts as nobody, and the old cookie opens nothing. Accepting the previous
  handle for a moment would close the gap and reopen session fixation —
  the stale request is byte for byte what a planted cookie is — so it is
  not done. The window is two sign-ins' final requests in flight together.
* **A SESSION REVOKED UNDER A FLOW THAT CHOSE IT** — the ticket above.
* **TWO NODES' COPIES OF ONE SET** are merged by the store's `mergeRow`
  (`AccountSets.merge()`), in either flush order to one answer.
* **ONE ROW THE CLEAN-UP JOB CANNOT PRUNE** costs that row
  (`STS-AUTHN-0344`); a set gone from under a session does not stop the
  session ending.

### With device-bound sessions (#725), both on

Each account's session meets its OWN binding gate: the account set's choice
goes through `honouredSession()` with the cookie's (the `ignoreBinding`
argument carried into it), so a bound session chosen by ticket, hint or as
the only live one is honoured only beside its own bound cookie, and without
it the request is nobody — never the other account. What composing them
took (`device_bound_sessions.ts`):

* **A BOUND COOKIE PER BINDING.** A binding made while
  `authn.multipleAccounts` is on names its cookie
  `sts_session_bound_<DBSC session id>` and records the name on the binding
  (`dbsc.cookie`); one name for two bound accounts would have each refresh
  overwrite the other's cookie. Made with the setting off it is
  `sts_session_bound`, as before.
* **THE ENDPOINTS FIND THE ACCOUNT BY THE BROWSER'S PROOF**, since no
  ticket or hint names one there and `sessionOf()` answers nobody with two
  signed in: `bindingSessionOf(req, pick)` asks `pick` of each live session
  of the set — registration's challenge MAC is over one session id,
  refresh's `Sec-Secure-Session-Id` is one binding's — and holds the one
  picked to `honouredSession()` (the binding gate aside); the others are
  not touched, so one account's refresh is no use of another. None picked
  with accounts signed in: registration 400 `STS-AUTHN-0397`, refresh 401
  `STS-AUTHN-0401`, ending nothing.
* **A BINDING ENDED FOR A WRONG KEY OR A REPLAY ENDS THAT ACCOUNT ALONE**:
  `logout.endBoundSession()` ends the session, which `dropSession()` moves
  to its set's remembered accounts; its own bound cookie is cleared, and
  `sts_session` only where it names that session (`sessionCookieNames()`),
  never another account's.
* **THE SAME PERSON SIGNING IN WHERE THE KEY IS NOT PROVED** replaces the
  bound session in the set, as with the setting off it replaces the
  browser's session: one live session per person per browser.
* `mergeSessionRows()` keeps `accountSetId` from the copy that has it.

Nothing changes with either setting off. `tests/device_bound_sessions.js`
cases 9–12.

**Tests**: `tests/multi_account_sessions.js` (the contract of steps 1 and 2,
the setting-off parity among it; the rotation on selection; section 11, the
unread set's 503); `tests/multi_account_concurrency.js` (the above);
`tests/session_window.js`'s `accountSetCase()` (an unread member's 503); the
picker's two drawings in `tests/tools/web_surfaces.js`.

## THE WALLET DOOR (2026-09-17, #38)

The sixth way to establish a session, after the password screen, the two
WebAuthn uses, a federated assertion, a Kerberos ticket and a client
certificate: a verified OpenID4VP presentation of a holder-bound SD-JWT VC this
realm issued. What this module owns of it is small and is the part that has to
agree with the rest of the screen:

* **The button is offered to every application**, as the Kerberos one is,
  because whether somebody holds a credential this realm issued is a fact about
  their wallet and not about the relying party. **One setting** where Kerberos
  has two: a wallet sign-in has no use outside a browser waiting to be signed
  in, so a switch that hid the button and left the door open would describe a
  state nobody can use.
* ~~**It is withheld under `forceMfa`, and says so**~~ — **REVERSED in the
  follow-ups**, and what replaced it is below. A presentation still proves
  possession of ONE key; what changed is that one factor may now be followed
  by another, so the button says what will happen (`id="wallet-mfa-note"`)
  instead of disappearing. `STS-VC-0054` is retired.
* **A WALLET IS A FACTOR, AT EITHER END** (#38's follow-ups). Three functions
  here, and `oid4vc/CLAUDE.md` carries the argument:
  * `beginSecondFactorAfterWallet()` — asked by the wallet door once a
    presentation has named somebody, and it answers whether a second factor
    is needed (`forceMfa`, the authentication policy, the person's own
    `stsMfaRequired`, or a second factor they hold) and draws it: their
    authenticator app, their security key, or their PASSWORD at
    `/authn/password-factor` — a new screen with one field, no script, rate
    limited on the sign-in bucket, for the many people who hold neither of the
    other two. A presentation whose key attestation already claimed two
    factors needs none.
  * `finishWithWallet()` — a wallet finishing a PASSWORD sign-in's
    second-factor step (`/authn/wallet?mfa=<step>`, linked from every one of
    those screens as `id="wallet-second-factor"`). It refuses a credential
    issued to anybody but the person the step names (`STS-VC-0084`), and
    refuses a wallet twice: one key proved twice is one factor.
  * `firstAmrOf(step)` — the first factor's own `amr`, carried on the step, so
    a session says `["pop","otp"]` where a wallet came first and `["pwd","pop"]`
    where a password did. Every second-factor door builds its list from it,
    which is what stops a session claiming a password nobody typed.
* **`amr` AND `acr` FOLLOW THE EVIDENCE, AND A KEY ATTESTATION IS EVIDENCE.**
  A bare presentation is `amr ["pop"]`, `acr "1"`. Where the ISSUER verified a
  key attestation (OpenID4VCI Appendix D) at ISO 18045 Moderate or better,
  `hwk` is added; where the USER AUTHENTICATION guarding that key is attested
  too, `mfa` is added and `acr` is `"mfa"` — two factors in one act, and the
  only case here where a wallet answers `forceMfa` on its own.
* **`methodPhraseFor()` has a `pop` branch**, asked first, for the reason the
  `otp` branch exists: the fall-through says *password*.
* **A different person's session is replaced, the same person's is
  re-authenticated** — `startSession()` decides, and the wallet door passes
  `request` so it can.

The binding to the browser that started it, the one-time `response_code`, the
lifetime, the single use and the relay that cannot be prevented are argued in
`oid4vc/CLAUDE.md` and `vc_signin.ts`'s header; `tests/oid4vp_sign_in.js` is the
contract.

## `consoleSession()` — the one reader that crosses a realm boundary, and the ADMIN CONSOLE is its only caller

The session store is `realms.map()`, so `sessionOf()` answers out of the ambient
realm's partition and a session minted in `acme` does not satisfy the default
realm's `/oauth2/authorize`. That is right, it is what `realmSupport()` promises,
and it does not change.

**What changed is that the console asks a different question, and it had to,
because of a fact about the COOKIE rather than a change of mind about realms.**
`startSession()` writes `sts_session` at `Path=/` — one name, one path, for
every protocol here, deliberately and for a reason that predates realms by
months. So a browser holds exactly ONE session id for this whole origin whatever
realm minted it, and the console's realm switcher (a link to the same page in
another realm) was not merely landing on the sign-in screen: signing in there
OVERWROTE the only cookie slot the browser has, so switching back landed there
too. **One sign-in per click, forever, with nothing expired and nothing
misconfigured** — the two realms were taking turns holding one cookie.

The function that fixed that was `sessionAnywhere(req)`: it asked the ambient
realm first, through `sessionOf()` so the common case was byte-for-byte what it
had been, and then every other realm's partition by name. **It is
`consoleSession(req)` now and it asks ONE realm** — the default — and the
paragraph below says why the change was forced rather than tidied. It still
returns `{ session, realm, foreign }`, and it still sweeps an expired session
out of the realm that holds it exactly as `sessionOf()` does.

**THE FUNCTION IS `consoleSession()` AND IT ANSWERS "THE DEFAULT REALM'S", NOT
"ANY REALM'S" — and the paragraph below this one used to say the opposite.** The
old argument was explicit about its own premise: *the authorization behind it was
never per realm, because Admin Read and Admin Write are groups in the ONE shared
directory, so `rbac.rolesOf()` returns the same answer in every realm.* **That
premise became false on 2026-08-25**, when the embedded directory became a
subtree per realm. Each realm has its own `ou=groups` now, so a session minted in
`acme` still opening the console would mean anybody who can create a realm can
grant themselves both roles inside it and walk back out into the default one —
the realm feature would have become a privilege escalation.
`ldap/ldap_server.js` pins `admin_rbac.js`'s whole directory to the default realm
for that reason, and this function is the other half of the same decision.
(**Since 2026-09-14 (#32) a realm HAS a roster of its own, confined to that realm
by `admin-ui/admin_scope.ts`, and the gate asks the roster of the realm the
session was signed in through** — `admin-ui/CLAUDE.md` 8d. This function still
reads the session out of the default realm's partition; which roster decides
moved, and the escalation above is closed by the confinement.) **The
two have to agree**: a gate that accepted an `acme` session while the roster
could only name default-realm people would let somebody in and then insist they
were nobody.

**Two things make this the boundary already drawn rather than a hole in it, and
both have to stay true if anything here is reworked:**
* **It grants nothing else.** Its only caller is `consoleSignOn()` in
  `admin-ui/admin.ts`, which REPORTS the sign-on session behind the console's
  own relying-party session; since 2026-09-06 the gate (`gateStateFor()`, now
  in `admin-core/admin_views.ts`) reads the relying-party session instead.
  No token is issued on the session it finds and no assertion names it. Every
  protocol module still calls `sessionOf()` and still sees its own realm's
  partition only.
* **Ending it still ends it.** What comes back is the one object in whichever
  realm's map holds it, so `/logout`, `/admin/logout` and an expiry sweep in the
  owning realm all shut the console with it. There is nothing separate here to
  end.

**Do not give a second caller this function by analogy.** The test it passed is
the one in the first bullet — that the decision it feeds is already realm-shared
— and there is exactly one such decision in this service. A protocol endpoint
reaching for it would be single sign-on across realms, which is the thing a realm
exists to refuse.

The console SAYS which realm holds the session when it is not the one being read,
on the banner and beside the switcher. Showing it silently is how somebody comes
to believe the realms share the rest of it as well, and the next thing they
conclude is that `/oauth2/authorize` would have taken the same cookie.

---


**`authn.ts` is the authentication service, and it is not part of any protocol.**
The sign-in screen used to be rendered inside `GET /oauth2/authorize`: no session
meant a 200 with the login form in the body, at the authorization endpoint's own
URL. It is now its own endpoint and its own module, and the protocol endpoints
send people to it:

```
GET /oauth2/authorize (no session)
    -> 302 /authn/login?authn=<id>          the request is stashed with a
                                            return URL built from its own query
    -> the screen; POST /authn/login        the session cookie is established
    -> 302 back to /oauth2/authorize?<the original query, minus prompt>
    -> the session is there this time, so the response goes out per spec
```

Four things about that are load-bearing:

* **The service knows nothing about OAuth.** It never reads `client_id` or
  `redirect_uri`. What the screen shows about the request it interrupted arrives
  as `details` rows the CALLER wrote, because only the caller knows what its own
  parameters mean — the `issuer_state` note, for one, which says whether the
  request came from a Credential Offer this issuer actually made.
* **A refusal comes back rather than being answered there.** Cancel returns to
  the caller with `authn_error=access_denied`, and the caller turns that into
  its own protocol's refusal. `redirectBack()` in `oauth2.js` knows about
  `response_mode`, and in `form_post` the answer is not a redirect at all but a
  self-submitting form — protocol knowledge stays in the protocol module. The
  authorization endpoint checks for that parameter BEFORE it checks the session,
  or a refusal would be answered by sending the person straight back to the
  screen they just declined.
* **`returnTo` is checked to be a path on this service.** It is built by the
  caller and never read off the query string, and it is checked anyway: an
  authentication service that will redirect a browser to an arbitrary URL after
  signing somebody in is a credential phishing tool with a login screen in front
  of it.
* **It owns the SESSION**, and `wsfed.ts` and `admin.js` take it from here.
  `oauth2.js`'s old note said the session lived there "because this module owns
  the login flow the session comes out of" — which is exactly the sentence that
  moved it, now that the login flow has. `oauth2.js` reads the session and never
  writes one. The WebAuthn second factor moved with it for the same reason: it
  is the other half of one act of authentication, and it shares the pending
  record.
* **WEBAUTHN IS TWO ROLES ON ONE SCREEN and the ceremony cannot tell them
  apart.** `use_webauthn` is the second factor after a password (session
  `amr ["pwd","hwk"]`, `acr "mfa"`); `webauthn_only` is the PRIMARY credential
  with no password read at all (`amr ["hwk"]`, `acr "1"` — ONE factor,
  whatever `webauthn.userVerification` says: `required` by default since
  2026-10-09, and RFC 8176 has no value for the authenticator having verified
  the person that this service could honestly claim). Four things there are load-bearing. The choice is made at the
  password screen and CARRIED on the pending record, because the ceremony's own
  POST is the browser's result and nothing in it says what somebody chose a
  screen ago. `webauthn_only` WINS where a hand-made POST sets both, since the
  boxes cannot be made exclusive on a screen that runs no script. A caller that
  demanded a second factor (`forceMfa`, from `acr_values`) is refused the
  passwordless path SERVER-SIDE — `disabled` is a property of a browser and not
  of a request. And `methodPhraseFor()` exists because there are three outcomes
  now: the two-way conditional it replaced asked whether `hwk` was present and
  called a passwordless sign-in a password one. Anything downstream that reads
  `hwk` to mean "two factors" is wrong for the same reason — `wsfed.ts`'s
  `authnMethodsFor()` was, and now tests for `hwk` AND `pwd`.

---

## THIS MODULE KEEPS NO CREDENTIAL STORE, AND FOR FOUR DAYS IT KEPT THE WRONG ONE (2026-09-10)

`webauthnCredentials` was a `realms.map({ persist: 'authn.webauthnCredentials' })`
holding ONE key per person. It survived a restart and it was still the wrong
store, because **`common/credentials.ts` already held the security keys** — on
the person's own directory entry, multi-valued, each carrying the ROLE it was
enrolled in. That is the store `mechanismsFor()` reads, and `mechanismsFor()` is
what `/portal/keys`, `/admin/users`, `removeKey()`'s last-way-in refusal and
this module's OWN `mfaRequired` check all consult.

**`credentials.addKey()` had no caller anywhere in the service.** So the second
store was not merely a duplicate; it was the only one being written, and the one
everything READ was empty. What that cost:

| | |
|---|---|
| `mechanismsFor().mfaKeys` | `0` for everybody, for ever |
| `mfaRequired` from a key | never true |
| the second sign-in | **a password alone**, box unticked, no second factor asked for |
| `GET /authn/webauthn` | its own gate refused everybody |
| `/portal/keys` | listed and removed keys that could not exist |
| `/portal/activate`'s key choice | spent the link, said "your account is ready", enrolled nothing |

**THE BYPASS IS THE THIRD ROW AND IT IS WHY THIS IS A SECURITY FIX RATHER THAN
A TIDY-UP.** Enrolling a key was an opt-in that lasted one sign-in. Anybody who
knew the password signed in without it — and the account looked, on `/portal/keys`,
exactly like an account with a second factor on it.

### What it is now

Three changes and one deleted map:

* **`webauthnPage()` draws from `credentials.keysOf()`** — every key the
  person holds since #1135 (until then filtered to the role the pending step
  was about) — so `mode` is an ASSERTION for anybody who holds a key and
  `allowCredentials` is a LIST — a person may hold several and the
  specification has expected that since Level 1.
* **The registration branch calls `credentials.addKey()`** (with no role since
  #1135; until then the role came off `step.passwordless`), after seeding the
  entry — the order is load-bearing now,
  because that function writes an ATTRIBUTE and answers "there is nobody called
  that in this realm's directory" when there is no entry. **A refused write is
  a refused ceremony**: the old code could not fail (a map takes anything), and
  reporting success on a credential that was not recorded would sign somebody
  in with a key that will not work next time. It is also where the
  `webauthn.*` policy finally bites.
* **The assertion branch picks the key by `keyForAssertion(username, use,
  id)`**, on the USE the step asks (`webauthnPolicy.useAllowed()`) AND the
  credential id the browser named. `allowCredentials` is a hint to the
  browser; that function is the enforcement. The counter goes back through
  `credentials.noteKeyUsed()`, which is the one place it is recorded.

### `keyForAssertion()` is a function because it is a rule, and because of a mutant

**A PASSKEY HAS NO ROLE SINCE #1135 (rcbjBlueMars, 2026-10-29), and the rule
this function enforces changed with it.** Until then a key was enrolled
`primary` or `mfa`, and a `primary` key could not answer a SECOND-FACTOR step:
it signed somebody in on its own, so accepting one there would have let a
person satisfy *a password AND a second factor* with a credential this service
already considered sufficient by itself. The decision reversed that reasoning
on purpose — the person registering a passkey was asked which role at every
enrolment, a question a non-technical person cannot answer — and **when a
passkey is used is the AUTHENTICATION POLICY's decision, in layers; the key
has no role and no say.** The realm's policy says what the realm supports: its
`passkey` (first-factor) and `securityKey` (second-factor) rows, with
`webauthn.primaryAllowed` / `webauthn.mfaAllowed`, asked by
`webauthnPolicy.useAllowed()`. An application overrides it through the
named authentication policy it names (`appAuthnPolicy`, #1148; its own
`appAuthnMechanism` / `appMfaMechanism` until then), or one of the person's
groups names (`stsAuthnPolicy`, #1237) at a lower precedence once the person
is known — `mfaAllowedFor()` and the session's start ask with the person,
the routing before it without (`common/CLAUDE.md` 3bd): the policy's first
factors (`webauthn` among them, enforced by the issuance policy's
authn-mechanism rule) and second factors (`securityKey` among them, applied
where the second step is chosen: `mfaAllowedFor()` /
`narrowSecondFactor()`). So a held passkey makes a second
step only where the realm, and the application if it overrides, accepts a
passkey as a second factor. Every key a person holds is offered at either
step, and `keyForAssertion()` asks `webauthnPolicy.useAllowed(use)` — read at
the assertion because an operator may have changed it since the ceremony was
armed — before it matches the credential id. A key used in place of a password and
then after one in the same sign-in is still a single factor once: the step
after a passwordless sign-in is not a second-factor step. What the ceremony
log records as `role` is now the USE of an assertion, and `''` for a
registration (`webauthn_ceremonies.ts`).

It is EXPORTED, for one test and no caller. The state that makes it worth
asserting is one person holding TWO keys — the only shape that tells *check the
one the browser named* from *check the first one you find* — and **no door in
this service could build it** when this was written, because the sign-in screen's checkbox is the only
enrolment there is and it is reserved for people who hold no second factor yet.
`tests/webauthn_policy.js` builds it through the credential layer. That mutant
survived the over-HTTP job, which is the third time this repository has recorded
*a surviving mutant is telling you about the fixture*.

### What was missing, and it was a door rather than a store

**When this was written there was no way to enrol a SECOND key, and
`/portal/keys` and `/portal/activate` could not enrol a first one**, because a
WebAuthn ceremony needs script and every portal page was `script-src 'none'`.
**`/portal/keys` became the seventh scripted page later the same day** (reusing
`/authn/webauthn.js`), so a person can now enrol keys there, up to
`webauthn.maxKeysPerPerson`. (Since #568, 2026-10-12, the whole portal is a
static application under `script-src 'self'`, and its runtime runs the
ceremony on `/portal/keys`, `/portal/activate` and `/portal/devices`.) What is still open on the activation flow's *a
security key instead of a password* is recorded in `portal/CLAUDE.md`.

## `setSessionObserver()` — the one INVERTED HOOK this module offers

Added 2026-09-03 for the CAEP profile. `ssf/caep.ts` needs to know when a
session starts, is presented and ends, because that is what a CAEP event is
*about* — and it cannot be required from here: this module is **8** in the
require order (`common/protocol_stack.ts`) and `ssf/ssf.ts` is **23b**, so a
require the other way would have registered every `/ssf` route here, ahead of
`oauth2.js`, ahead of the admin console, ahead of ldap, scim and spiffe. That
was rule 1 until #50's R1 — `ssf.ts` now registers nothing when required, and
`common/protocol_stack.ts` registers it at 23b — but the require would still
run that module's load-time code (its slot fills, and the JavaScript
`ldap_server` it reaches, whose routes WOULD still move) at 8, and it would
close a cycle besides. So this module holds a function and `ssf/ssf.ts` fills
it at its own require time, exactly as `admin.setSignalsReporter()` works one
layer up.

**It is advisory, and `notifySession()` swallows everything the observer
throws.** The reason is the one `audit.js` gives about its actor resolver: the
observer is a nicety and the sign-in it decorates is real work. A Shared
Signals transmitter that cannot build an event must not be able to turn a
working sign-in into a 500 — and that is reachable, because building one signs
a JWS and pushing one dials out to somebody else's endpoint.

**It is also fire-and-forget.** Nothing waits for it. A sign-out that blocked
on a receiver's TCP timeout would be a sign-out that hangs, and the person
signing out has nothing to do with whether a receiver is up.

### The call sites, and the flag that keeps `presented` honest

| Where | Kind |
|---|---|
| `startSession()`, last, after the cookie and the audit row | `established` |
| `oauth-oidc/oauth2.ts`'s authorization endpoint, through `notePresented()` | `presented` |
| `dropSession()`, after the delete and before the audit row | `revoked` |

Two more have been added since the table was written: `reauthenticateSession()`
sends `reauthenticated` (2026-09-14, the CAEP `assurance-level-change` source —
see *WHAT AN AUTHENTICATED IDENTITY IS HERE*), and `startSession()` sends
`presented` when a keyed API caller's credential touches its existing session.
**`notePresented()` has more callers than the authorization endpoint**: the
SAML 2.0, SAML 1.1, WS-Federation and GNAP answers from a session, and since
#240 (2026-09-26) three doors that honour a session for a client it was not
made for — a CIBA approval on `/portal/ciba`, the Native SSO exchange and a
pre-authorized OpenID4VCI offer made for the signed-in person.
`tests/caep_presented_every_protocol.js` holds the list, and
`ssf/CLAUDE.md`'s table of acts names them.

**`notifySession()` says nothing about an arrival session (#242,
2026-09-26)** — the `chosen: false` tracking row a cookie-less visitor gets at
a front door. It is never `established`, so its expiry, the sweep and a realm's
every-session end must not be the first thing a receiver hears of it; the
filter is in `notifySession()` because every notice passes there, for
`sessionOf()`'s reason about funnels. **And `revoked` carries the
`initiatingEntity` its caller STATED** — `dropSession(id, via, cookie, req,
entity)`, never read out of `via` (`ssf/CLAUDE.md`, *`initiating_entity` IS NOT
ALWAYS `admin` OR `user`*).

`revoked` fires **after** the session is out of the store and **before** the
audit row, which is the only order that works: the observer needs the session
as it *was* in order to name the subject, and emitting while the session was
still in the store would be a transmitter telling a receiver to stop trusting
something this service still honoured.

**`notePresented()` drops the FIRST presentation of a brand-new session**, and
without that the feature would be noise. Every sign-in here ends with the
browser coming back to the authorization endpoint, which *is* a presentation —
so the simplest possible flow would report `established` and `presented` a few
milliseconds apart, every time, and the event that is supposed to mean *single
sign-on happened* would mean nothing. `startSession()` sets
`firstPresentationIsTheSignIn` on the session and `notePresented()` spends it,
which is exact rather than a time window.

It is **not** called from `sessionOf()`, which looks like the obvious place and
is not: that function is called several times per request, so an event there
would be several events for one act.

## It checks no password in development mode (product verifies it)

A password the verifier refuses, a sign-in the rate limit stops, and a
password the authentication policy will not take as a first factor are
written by `noteRefusedAuthentication()` as `authentication.refused` (#954).
A TOTP code, a recovery code and a passkey assertion that did not verify,
once the owner is known, are written the same way. The row carries the
reason token and the error code. The password stays off the row.
`session.refuse`, written when a session is refused after a credential was
accepted, is a different act and is not written again here.
`common/CLAUDE.md` (3c) argues the line; the application's tab reads it.

**A SECOND FACTOR REFUSED AFTER A FIRST ONE WAS ACCEPTED IS TOLD TO THE
PERSON** (ASVS 5.0.0 6.3.5, rcbj 2026-11-30: "notify on a failed second
factor"). `noteSecondFactorRefused(step, method)` is called where each door
refuses the factor itself: `finishTotp()` (a one-time code, HOTP and YubiKey
OTP included), `finishBackupCode()`, `finishWebauthn()` for an ASSERTION
(a failed registration proves nothing about who holds the first factor),
`mfaPasswordAct()`, `finishWithWallet()`'s other-person refusal, and
`email_factor.ts`'s `countWrong()`. Never for a rate limit or an expired
step, and never for a first factor: a passwordless step, an emailed FIRST
factor (`primary`) and a decoy are left out by the function itself, and so
is EVERY refusal in development (`mode.verifiesCredentials()` false): no
first factor was checked there, so anybody typing a name could otherwise
mail its owner that somebody may know their password. The advice names the
password only where the step's first factor was one (`firstAmrOf()` holds
`pwd`; a wallet, a certificate or a federated first step gets the neutral
sentence). It requires `common/mail_uses.ts` lazily, as `offersPasswordReset()` does, and
never throws (`STS-MAIL-0031` where the use does). **The bound is the mail
outbox's**: at most one message per person in
`mail.secondFactorAlertWindowS` (an hour, per realm), whatever the factor
and whichever node, so a person who knows the password cannot fill its
owner's mailbox; and it is sent only where `mail.signInAlerts`, security
notices and a transport are, so with mail off (product's default) nothing
changes. The refusal the requester gets is the one it got before.
`tests/second_factor_alert_mail.js`.

**`startSession()` writes the authentication's row, and a door that already
wrote it says `recorded: true`** (rcbj, 2026-11-16). A WS-Trust UsernameToken
is recorded by `WsTrust.authenticate()` as WS-Trust and its method, and its
exchange then starts a session; without the flag the person's tab carried the
same sign-in twice, the second as `WS-Trust issue / sign-in screen
(password)`. A door that does not record it itself passes its `protocol` and
`method` in `extra` instead, which override the defaults (the `via` sentence
and `methodPhraseFor()`'s "sign-in screen (password)"): `GET /tls/sign-in`
passes `TLS` and its certificate.

## TWO KINDS OF BROWSER SESSION, ONE STORE (2026-09-06)

`/admin` and `/portal` are OpenID Connect relying parties of this service's own
authorization server now, so this module holds two kinds of browser row:

| | Created by | Cookie | Read by |
|---|---|---|---|
| SIGN-ON | `startSession()`, at the screen or any other credential | `sts_session` | `/oauth2/authorize`, `/wsfed`, both SAML profiles — every protocol family |
| RELYING PARTY | `startRelyingPartySession()`, from a verified ID Token | `sts_admin`, `sts_portal` | the surface that minted it, and nothing else |

**They are one store because rule 3m says so** — `logout.ts` reads this map,
`/admin/sessions` draws it, CAEP observes it, and a second register would be a
second answer to "is somebody signed in" with the wrong half being whichever
surface a reader happened to open. It is the same arrangement the KEYED API
sessions already have: told apart by a FIELD (`rpSurface`) rather than by a
store of their own.

Four things about a relying-party session:

* **IT IS NOT AN AUTHENTICATION AND NOTHING RECORDS ONE.** The person
  authenticated at the authorization endpoint and `startSession()` counted it
  there. A second `recordAuthentication()` would double every console sign-in
  on `/admin/users` — the defect `federation_sp.ts` shipped once and the reason
  `startSession()` has a sixth argument.
* **IT NAMES THE SIGN-ON SESSION IT CAME FROM AND DIES WITH IT.** The cascade
  is in `dropSession()`, the one place a session ends, so every door that ends
  one ends the sessions derived from it. `relyingPartySessionOf()` also checks
  the parent on every read, because a cascade reaches only the store it walks
  and "the person signed out" is exactly the case that matters.
* **IT IS NOT EXTENDED BY USE — BUT SINCE 2026-09-12 ONE HOLDING A REFRESH
  TOKEN IS RENEWED, AND THAT IS A DIFFERENT THING.** This line read *expires
  when its parent would*, and that is what sent an operator back through the
  sign-in screen an hour after signing in: the console session died with its
  sign-on session although it held a refresh token good for a day. Now
  `startRelyingPartySession()` keeps the tokens on the session (`rpTokens`) and,
  where there is a refresh token, sets `expires` to the end of the RENEWAL
  WINDOW — the refresh token's lifetime from the sign-in — rather than to the
  parent's. `common/oidc_rp.ts`'s `renewIfDue()` redeems the refresh token when
  the ID Token and access token run out and `renewRelyingPartySession()` writes
  the new ones onto THE SAME RECORD: same id, same cookie, same `authTime`, no
  `session.start`, no authentication, no CAEP event — one `session.renew` audit
  row. A renewal never extends the window. A session with no refresh token is
  exactly what this line used to describe.
* **A PARENT THAT RAN OUT IS NOT A PARENT THAT SIGNED OUT**, and
  `relyingPartySessionOf()` tells them apart by the clock rather than by a flag:
  `derivedFromExpires` is when the parent would have expired, so a renewable
  session whose parent is gone AFTER that instant carries on, and one whose
  parent vanished BEFORE it — a cascade that did not reach — is ended as an
  orphan exactly as before. A sign-out still ends it through the cascade, which
  runs while the parent exists. `tests/oidc_rp_renewal.js` holds both halves.
* **ENDING ONE DOES NOT END THE PARENT.** That is the direction a real relying
  party has: sign out of the application and the identity provider still knows
  you, so the next visit is silent. `/logout` is what ends everything for an
  identity — **and it is why each surface's own Sign out button ends BOTH**
  (2026-09-06): `POST /admin/signout` and `POST /portal/signout` end the
  relying-party session and then call `endSessionById()` on the parent, because
  a button that ended only the first would be a sign-out whose next click signs
  the person straight back in through the code flow with nothing typed. Those
  two handlers are the only callers that end a parent on purpose;
  `admin-ui/CLAUDE.md` and `portal/CLAUDE.md` argue them.

**A CONSOLE SESSION'S PARENT IS IN A DIFFERENT PARTITION FROM THE SESSION
ITSELF (2026-09-11).** The console's code flow runs in the AMBIENT realm while
its own session lives in the DEFAULT realm, so everything in `authn.ts` that
learnt that is here: `derivedFromRealm` is the field, `relyingPartySessionOf()`
looks the parent up where it lives, and `dropSession()`'s cascade walks the
default partition as well as the parent's own — without which a sign-out ends
the sign-on session and leaves the console session it issued working, which is
the defect that cascade exists to prevent. `tests/cross_surface_sso.js` pins all
of it in process and `common/oidc_rp.ts`'s surface table argues the split.

## `clearSessionCookie()` TAKES A NAME AND APPENDS (2026-09-06)

Two changes to four lines, and the first was a live bug found by writing the
Sign out buttons rather than by reading anything:

* **IT IGNORED THE COOKIE NAME IT WAS ALREADY BEING PASSED.**
  `oidc_rp.js`'s `endSessionFor()` has called
  `authn.clearSessionCookie(res, surface.cookie)` since the day it was written,
  and this function took one argument — so a hosted surface signing somebody
  out cleared the SIGN-ON cookie and left its own in place. The symptom was
  mild and misleading, which is why it survived: `relyingPartySessionOf()`
  refuses a cookie naming a session that is gone, so the surface looked signed
  out while the browser went on presenting a dead id and the provider's cookie
  disappeared instead of the application's.
* **IT APPENDS RATHER THAN SETS.** A sign-out on a hosted surface clears TWO
  cookies on one response — the surface's own and the sign-on session's — and
  `res.set('Set-Cookie', …)` REPLACES the header, so the second clear threw the
  first away. `setCookieHeader()` is deliberately left as a SET: a set is one
  cookie per response, and making it append would put a rotated session id on
  the wire beside the one it replaced with the browser free to keep either.

`consoleSession()` still exists and still has one caller — the console REPORTS
the sign-on session behind its own; it is no longer what lets anybody in.

* **It checks no password, in development mode** (product mode verifies it —
  see below). The username typed at `/authn/login` becomes the
  identity in every token and every assertion — for every protocol, since
  2026-08-26, when WS-Federation gave up the screen of its own that used to post
  to `/wsfed/login` and started arriving here through `beginAuthentication()`
  like the other three browser SSO profiles.

One password IS rejected, here and in three other places:

* **One password is rejected** — the literal string `invalid` on the password grant,
  on WS-Trust and at the WS-Federation sign-in screen — so a negative test has
  something to fail on in every protocol here.

**No end user's password is checked, in any protocol, IN DEVELOPMENT MODE** —
product mode verifies every presented password against `userPassword`, and
since 2026-09-12 that list includes the OAuth 2.0 password grant, SSF Basic and
WS-Trust, which had been checking only the reserved string `invalid` in both
modes — **with THREE exceptions in development, and they are the same argument
three times**. A Kerberos ticket presented at `/authn/spnego` is verified
against a real long-term key (2026-08-26), and **an RFC 6238 one-time code
presented at `/authn/totp` is verified against the shared secret and the clock
(2026-09-10)**, in BOTH modes. Neither is a lapse: a permissive Kerberos
acceptor is a broken acceptor and a permissive TOTP verifier is a broken
verifier — there is nothing left of either specification once the comparison
goes, and no artifact for a client author to test against. **And a single-use
RECOVERY CODE presented at `/authn/backup-code` is compared against the set on
that person's entry and SPENT (2026-09-10)**, for the third reading of the same
argument: there is nothing left of a one-time credential once the comparison
goes. What stays permissive is everything AROUND them: the KDC's account policy,
and the password in front of the code.

## `beginAuthentication()` does not always answer with this module's screen

Since 2026-08-26 it takes an `application` — the identifier the caller's own
protocol presented, a `client_id` from `oauth2.js`, an entityID from
`saml2_sso.ts`, a relying party id from `saml11_sso.ts` — and what comes back
is now one of FOUR things:

| What the entry names | What comes back |
|---|---|
| ONE usable relationship, auto-redirect on | `/federation/login/{id}` — the partner, directly |
| SEVERAL usable, auto-redirect on | `/authn/select-idp?authn={id}` — the CHOOSER |
| the mechanism `spnego` | `/authn/spnego?authn={id}` — the KERBEROS DOOR |
| anything else | `/authn/login?authn={id}` — this module's screen |

**The caller cannot tell them apart and must not.** What a protocol module
asked for is "get this person authenticated and bring them back to `returnTo`",
and which identity provider does the authenticating — or whether the person was
asked which — is not its business. That is the property the partner buttons at
the foot of the screen have had all along. What changed is first that nobody
has to press one, and then that where there IS a choice it is between THIS
APPLICATION'S partners rather than every relationship in the register.
`federationFor()` is the whole of it, and its header carries the four checks
and why each is made at the READ rather than at the write.

**No pending record is SPENT on the first path**, and that is not an
optimisation: the browser goes to a foreign identity provider and comes back to
`/federation/acs/{id}`, which finishes the sign-in through `startSession()`
without this screen ever being drawn. A record minted there would be one nothing
could ever spend. The CHOOSER is the opposite case — it draws a page, so it
needs the record, and it reads the same one the screen would have, out of the
same store and with the same ten-minute expiry.

**THE KERBEROS DOOR IS ALSO THE OPPOSITE CASE, and for a different reason worth
knowing rather than looking like an inconsistency.** `/authn/spnego` never
LEAVES this origin: the 401 and the token are one URL fetched twice, the record
is what carries `returnTo` across those two fetches, and it is also what the
fallback link on every page of that door points back into. That is why the door
takes an `?authn=` and no `returnTo` of its own — there is no open-redirect
surface on it at all.

### The Kerberos branch, and what it loses to `forceMfa`

`mechanismFor()` can now resolve to `spnego`, from either source, and
`beginAuthentication()` then redirects to `/authn/spnego?authn={id}` instead of
drawing anything. **It loses to `forceMfa` and says so at INFO**, exactly as
`forcePasswordless` does and for the identical reason: a ticket claims whatever
its own flags claim — `amr ["pwd"]` for `pre-authent`, `["hwk"]` for
`hw-authent`, both for both, nothing for neither — so it cannot be PROMISED to
answer a caller that demanded two factors.

What that costs is not nothing and is worth stating: somebody at a domain-joined
machine holding a perfectly good hardware-backed ticket is sent to a password
box. The alternative is to send them to the door and find out — and the door
cannot refuse at that point, because by the time the flags are readable the
ticket has been accepted and the only options left are to mint a session
claiming one factor or to throw away a successful authentication. Refusing to
PROMISE is the honest half of that, and the button on the screen is withheld
under `forceMfa` for the same reason.

### `appAuthnMechanism` — the generalisation of `appFederationRelationship`

**SINCE #1148 (2026-10-29) THE LIST IS A NAMED AUTHENTICATION POLICY'S.** The
entry no longer holds it: `appAuthnPolicy` names a policy of the realm
(`common/CLAUDE.md`, `authn_policy.ts`), and `declaredMechanismsFor()` reads
that policy's first-factor list through `mechanismsFor()`. Everything below
about the list — routing, the screen, the enforcement, the read-time checks —
holds for the named policy's list unchanged; `default` or empty is the old
empty list, and a name no policy holds allows nothing (`STS-AUTHN-0536`).

**A LIST OF WHAT IS ALLOWED, AND ENFORCED, SINCE #457 (2026-10-06).** What
follows was written when it was one value that only routed. Now
`declaredMechanismsFor()` returns the list as written and the part of it this
service can offer; one usable mechanism routes as the one value did, several
draw the screen with only those (`record.allowedMechanisms`, read by
`loginPage()`: no password form unless `password`/`password-mfa`, no emailed
first factor and no anonymous button while a list is set, the partners, the
Kerberos door and the wallet only where allowed). The ENFORCEMENT is the
issuance policy's (`xacml/CLAUDE.md`): `startSessionHere()` puts the
authentication it is about to record to the gate, and refuses a mechanism the
application does not allow with `STS-AUTHN-0298` through
`refuseOnMechanism()`, which `refusedSession()` draws the screen again for. **A
door that passed `gated: true` asked the policy before its second factor**, so
the session's start asks the mechanism question again, roles waived — only for
an application that restricts, because asking re-runs the policy's other rules
(the console's alarm). The protocols re-prompt through `beginAuthentication()`
on the policy's answer; see each protocol's file.

An application entry may now DECLARE how its people authenticate, from the same
closed vocabulary `fedAuthnMechanism` uses (`federation.MECHANISM_IDS`). One
table for both, because they answer the same question from two sides, and two
tables would have drifted the first time either grew a value.

It exists because `spnego` had no way of being asked for: the pair beside it can
say "send my people to a federated identity provider" and cannot say "my people
hold Kerberos tickets", which is the commonest integrated-authentication
deployment there is.

`declaredMechanismFor()` reads it, and three properties are load-bearing:

* **An empty value is not `password`** — it is "this entry says nothing". Every
  entry in the field holds an empty one, so reading it as an explicit "use the
  screen" would have switched off every `appFederationRelationship` in existence
  in one commit.
* **`federation` falls through to the list**, because it IS what naming a
  relationship already implied, said out loud. Declaring it while naming nothing
  usable is REPORTED rather than falling quietly back to a password box.
* **The checks are made at the READ**, for `federationFor()`'s reason exactly:
  it is a string on a directory entry that `ldapmodify`, the console and the
  management API can all reach, and the setting that decides whether `spnego`
  will work is settable at runtime. A check made at the write would be a check
  about the past — and `spnego` declared while `krb5.spnegoAuthentication` is
  off is exactly the state that would otherwise put somebody in front of a 403
  halfway through a sign-in.

### `appMfaMechanism` — which second factors, narrowed per application (#475)

`appAuthnMechanism`'s companion (rcbj, 2026-10-07): the second factors an
application allows — since #1148 the second-factor list of the named
authentication policy it names (`appAuthnPolicy`), as above — read by
`mfaAllowedFor()` and carried on every minted
step as `mfaAllowed`. rcbj's four rules: **narrow only** (the realm's policy
is asked first and a held factor is still asked for, as always), **options
only** (it never makes a second factor needed), **a re-prompt as #457**, and
**none held, enrol one — after a proof**.

* **`narrowSecondFactor()`** runs where the password screen and the wallet
  door choose the factor. A factor not allowed gives way to another the
  person holds (`allowedHeldFactor()`: a key, then an app, then an emailed
  factor the realm can send); at the wallet door, then to the password. A
  person who holds NONE is asked for nothing here, and the requirement step
  enrols an allowed one (`enrolmentOfferedFor()`). A DEMANDED factor
  (`forceKey`, a step-up on risk) with nothing allowed to answer it is
  refused, `STS-AUTHN-0307`: a step-up never enrols (#62 P3).
* **Held, but none allowed: `thenEnrol`.** The step asks for the factor the
  person holds, and every second-factor finisher — TOTP, recovery code,
  WebAuthn, emailed, password after wallet, wallet after password — hands
  over to `enrolAfterProof()` instead of starting a session. Its set-up step
  is marked `proved`, which is the ONE thing that lets `/authn/mfa-setup`
  past its "the person must still hold nothing" refusal (`STS-AUTHN-0175`):
  enrolling for somebody who holds a factor before they have given it is the
  bypass that refusal exists for. The proof's `amr` rides on as `firstAmr`.
  Nothing enrollable allowed is `STS-AUTHN-0306`. A remembered browser
  (#265) never skips a proof.
* **`narrowStep()`** drops the links a minted step would draw for a factor
  not allowed (the other mechanism, the recovery code, the emailed factor,
  the password after a wallet); the wallet link is decided when drawn
  (`stepAllowsWallet()`). A step that is a proof draws them all: any held
  factor proves who the person is.
* **The enforcement is the issuance policy's**, as #457's: the gate sends the
  second factors the event or session gave (`common/mfa_mechanisms.ts`), and
  a Deny comes back as `mechanism` with `secondFactor: true`, so
  `refuseOnMechanism()` refuses with `STS-AUTHN-0305` instead of 0298 and
  every protocol re-prompts as it does for a mechanism. A gated door is asked
  at the session's start for an application that restricts either list.

### `/authn/select-idp`: the chooser, and why it is not the screen with its form hidden

An entry may name SEVERAL relationships — `appFederationRelationship` is
multi-valued since 2026-08-26 — and they need not share a protocol: a SAML 2.0
partner and an OpenID Connect one are the ordinary pair. When more than one of
them is usable there is a question to put to the person, and
`federationFor()` deliberately returns NO single `relationship` in that case,
so the redirect branch above cannot fire and pick the first partner for
somebody.

**It is a page of its own.** The alternative was this module's own screen with
its form suppressed, and that was refused: that page carries `username`,
`password`, `kc-login` and `kc-cancel`, it POSTs to a handler that signs
somebody in on a typed name, and every one of those element ids is what four
tests and a person's muscle memory look for. Hiding the form leaves a page that
is a sign-in screen in everything but what it shows — and the first time
somebody re-added a field to it, the chooser would grow a password box nobody
asked for.

**`appFederationAutoRedirect` still decides whether a SCREEN is drawn.** It
means what it always meant — "without the sign-in screen" — and with several
partners that is this page, which is the screen's job done without the screen.
FALSE with several named is therefore the screen itself, with one button per
partner under the password box, exactly as FALSE has always behaved with the
partners plural. What the setting never means is "pick one for them": there is
no value of a boolean that can say which identity provider somebody's employer
is.

**The unusable values are PRINTED there, one banner each.** A list of three
whose middle value names a disabled relationship draws two buttons, and two
buttons is exactly what a correct list of two draws — so the difference has to
be said in words, and each is a different entry for an operator to go and fix.

**The list is resolved AGAIN when the page is drawn**, not taken from the
redirect that produced it, and the record's copy is replaced with the answer.
The record lives ten minutes and the register has four doors; a relationship
disabled in between would otherwise be a button leading to a refusal at a
foreign service. If fewer than two partners are left, the screen is drawn
instead — and because the record was updated, the screen agrees with what the
chooser just found.

**There is no "none of these" escape**, deliberately. This page is reached
because an application was configured to authenticate its people elsewhere, and
an escape hatch to the password box would be that configuration meaning
nothing. Every relationship being unusable is the one case where this page is
not drawn at all: `federationFor()` reports no usable partner and the screen
appears with the problems on it.

**It is the ONE branch that draws no page that has to say so in the LOG.** With
the auto-redirect on and exactly one usable value, an entry naming three
partners of which two are disabled works perfectly and shows nobody anything —
so `beginAuthentication()` logs the other values' problems at INFO. There is no
banner to put them on and the flow succeeding is exactly why nobody would go
looking.

**`returnTo` is checked twice, here and again in `federation_sp.ts`**, which
that module's decision 4 already argued for its own reasons. Two checks on one
value is deliberate: this one catches a caller's bug and that one catches
somebody handing the federated entry point a `returnTo` of their own.

### The screen's partner list, and the one setting it deliberately ignores

`federatedOptionsHtml()` has two halves now. An application that NAMES
relationships gets THOSE partners and only those — offering the rest of the
register beside them would put the discovery step back one line below the
configuration that narrowed it — and that half **ignores
`federation.loginButtons`**, which the generic list still respects.

**All of them, not the first.** The attribute holds a list, and this screen is
what a person meets when the auto-redirect is OFF — which is precisely the
configuration that says "let them choose". One button for a list of two would
make that setting mean the opposite of what it says.

The asymmetry is the point rather than an oversight. That setting exists so
that a service with no federation configured has a sign-in screen byte for byte
the one it always had, and an application whose entry names a partner *is*
federation configured. The auto-redirect above cannot consult a screen setting
either — it never draws a screen — so honouring it here would make one
configuration behave two ways depending on an unrelated boolean.

`federatedButtons()` renders both lists, because two copies of an anchor
carrying a `returnTo` is two chances to drop the `returnTo` from one of them,
which produces a federated sign-in that succeeds and lands the person on a page
nobody asked for.

## `mechanismFor()` — the TWO places a sign-in can be redirected from, and the one order

`federationFor()` above is no longer the only thing consulted, and the honest
way to describe the change is that this module now has to arbitrate. Since
2026-08-26 an identity-provider-side federation relationship may carry
`fedAuthnMechanism` — `password`, `password-mfa`, `webauthn`, `spnego` or
`federation` —
which says what this service does when THAT PARTNER asks it to authenticate
somebody. See `federation/CLAUDE.md`, where the attribute is argued.

The two answer different questions, which is why both exist:

* a **relationship** answers "a partner has sent somebody here; what do I do?"
* an **application entry** answers "where do this application's people sign
  in?" — in TWO attributes since 2026-08-26, `appAuthnMechanism` (the explicit
  statement; since #1148 the first-factor list of the policy `appAuthnPolicy`
  names) read before `appFederationRelationship` (the implicit one)

`mechanismFor()` is the ONLY function that reads both, and it reads them in one
order: **the relationship first** (it is the more specific statement — an entry
under `ou=applications` may be a federation partner AND an ordinary OAuth
client, registered by two different people), then the application entry's
named policy's mechanisms (`appAuthnPolicy`; `appAuthnMechanism` until
#1148), then its `appFederationRelationship`, and the screen last. Nothing
else in this service may consult either directly, because two orders is no
order.

**An empty mechanism is not `password`.** `authenticationFor()` returns `null`
for a relationship that declares none — which is every relationship created
before the attribute existed — and this function then behaves exactly as it did
when `federationFor()` was the whole of it. That is the entire compatibility
argument, and it is why the empty case returns null rather than a default.

### `forcePasswordless`, and why nothing a caller passes can set it

`forceMfa` is a demand the CALLING PROTOCOL made — a `RequestedAuthnContext`, a
`wauth` — and it arrives in `opts`. `forcePasswordless` is a mechanism an
OPERATOR configured, and it arrives from the register; there is deliberately no
`opts.forcePasswordless`, because a caller asking for a passwordless sign-in is
a caller choosing somebody else's authenticator for them, which is a deployment
decision and not a request parameter.

**When both would be on, `forceMfa` wins and says so at INFO.** Passwordless
WebAuthn is `amr ["hwk"]` and ONE factor, however phishing-resistant it is, and
one factor does not answer a request for two. They cannot both be on from the
register — one enum value, one mechanism — so the collision is always
protocol-versus-configuration, which is exactly the case where the protocol's
demand is the one that must not be quietly downgraded.

### The hidden input is not the enforcement

`loginPage()` renders a hidden `webauthn_only` when the mechanism demands one,
and `use_webauthn`/`webauthn_only` are drawn `checked disabled` so a person can
see what has been decided for them. **None of that is a control.** A disabled
checkbox posts nothing and a hidden one is deleted by anybody with the
developer tools open, and the POST that arrives then looks exactly like an
ordinary password sign-in — so `handleLogin()` reads `record.forcePasswordless`
as well and the record wins. A configured mechanism a client can opt out of is
not a mechanism.

### `record.mechanismProblem`, beside `record.federation`

Both sources report an unusable relationship as a `problem` string, and the
screen prints it rather than falling silently back to the password box. **Every
one of them, deduplicated.** The attribute holds a list, so an entry naming
three partners of which two are disabled has two things wrong with it — showing
one would have somebody fix it, reload, and meet the next. They overlap by
construction, though: when the application entry is what decided the sign-in,
`mechanismFor()` copies that entry's FIRST problem onto the record, so a plain
concatenation prints it twice and reads as two faults. They
fail DIFFERENTLY, though, and that is why the problem is carried on the record
and not only inside `federation`: an application entry naming an unusable
relationship still produces a `federation` object to hang it on, while a
BROKERING relationship whose onward partner is disabled produces no such object
at all — there is nothing usable to describe. Reading it from one place is what
stops the second case being the silent fallback the first was made loud to
prevent.

### `usableServiceProvider()` is federation.js's, and used to be written out here

The four checks `federationFor()` makes on a relationship id — it exists in
this realm, it is service-provider-side, it is enabled, it is fully configured
— are now one function in `federation/federation.js`, because
`fedAuthnRelationship` gave them a second caller. **`usableServiceProviders()`
beside it is the same four over a LIST**, and it is a function rather than a
`map().filter()` here for one reason: it KEEPS the unusable rows with the
sentence written about each. Filtering them out at the call site is what makes
a list of three with one disabled indistinguishable from a correct list of two. A relationship id on an
application entry and one on another relationship are the same string,
checkable the same four ways, and two implementations of "would this actually
work" would answer differently the first time one of them learned a fifth.

---

## THE SECOND SECOND FACTOR, AND THE DAY `mfaRequired` STARTED MEANING SOMETHING (2026-09-10)

RFC 6238 one-time codes. `/authn/totp` is the screen, `common/totp.ts` is the
mechanism and `common/credentials.ts` holds the enrolment; this file's part is
the two things a sign-in has to decide — **whether a second factor is demanded,
and which one**.

### The bug that was not a bug until something read the flag

`credentials.mechanismsFor()` has reported `mfaRequired` since the portal was
written. `/portal/keys` drew it as *a password alone will not sign you in*.
**Nothing at this door read it.** A person who had enrolled a security key in
the `mfa` role (keys had roles until #1135) signed in with a password and an unticked checkbox, exactly like
somebody who had enrolled nothing — so the sentence on that page was a
description of an intention rather than of the service.

That was invisible for the same reason the `ALL_AUTHENTICATED_USERS` defect was:
the only way to reach the second-factor path was to TICK THE BOX, and every test
that exercised it ticked the box. Nothing ever asserted the negative — that
somebody who had enrolled one could not get in without it — because until there
was a mechanism that could be enrolled without a browser ceremony, writing that
test meant driving WebAuthn.

**The order in `handleLogin()` is now: the passwordless path, then WHAT THIS
PERSON HOLDS, then the checkbox.**

| The person | What they ticked | What is asked for |
|---|---|---|
| holds nothing | nothing | nothing — one factor, as before |
| holds nothing | `use_webauthn` | the ceremony, which ENROLS on first use |
| holds a key | anything but `webauthn_only` | the key |
| holds an authenticator app | anything | **the code** |
| holds both | anything | the key, with a link to the code |
| holds a key | `webauthn_only` | the passwordless ceremony, unchanged |

**Since #1135 the rows say "a key", not "an `mfa` key" and "a `primary`
key"**: a key has no role, so every key a person holds answers the step after
a password and the passwordless ceremony alike, each as far as the
authentication policy lets it — the realm's (`useAllowed()`) and the
application's where it overrides (the named policy `appAuthnPolicy` names;
`keyForAssertion()`, above). A held key makes a second step only where both
accept a passkey as a second factor.

### The checkbox cannot override an enrolment, and here that is a bypass

`record.forcePasswordless`'s argument, read a second time: *a configured
mechanism a client can opt out of is not a mechanism*. It matters more here
than there, and the reason is the enrolment-on-first-use behaviour of the
security-key screen. If the box still won, somebody who knew a TOTP user's
password could tick it, register a brand new authenticator of their own, and be
signed in having never met the second factor the account is configured for.
That is not a weaker second factor; it is none.

**What it costs is worth stating rather than discovering.** Somebody who
already holds a second factor **cannot enrol a SECURITY KEY at this screen any
more** — the box is what enrolment goes through, and it is now reserved for
people who hold no second factor yet. The other two doors are unaffected: an
activation link enrols a key, and `/portal/mfa` enrols an authenticator app.
That person's own row under `/admin/users` is where an operator clears a factor
so that somebody can enrol a different one — it was `/admin/mfa` for a few hours
on 2026-09-10, and `admin-ui/CLAUDE.md` records where the two halves of that page
went.

### One pending register for both mechanisms

`pendingMfa` carries a `factor` and an `alternate` now and there is no second
map beside it — rule 3m, read as it is everywhere else here: a second store
would be a second answer to *is there a sign-in waiting for a second factor*,
and the wrong half would be whichever screen a reader happened to open.

`alternate` is resolved when the step is MINTED and not when a page is drawn,
which is what stops the *use a code instead* link offering a mechanism the
person has not got. Both screens now have a GET as well as a POST for exactly
that link, and **each of them checks that the person really holds the factor it
is about to draw** — a link is markup, and a hand-made GET of
`/authn/webauthn?mfa=…` must not reach the ENROLMENT ceremony for somebody
whose account is configured for an authenticator app. That is the bypass above,
arriving through a different door.

### The code step takes either kind of one-time code (#1955 P4)

The step id is still `totp` and the screen still asks for "a one-time
code", but it is offered to anybody holding an authenticator app OR an
HOTP token (`mechanismsFor().oneTimeCode`), the field takes the longer of
the two lengths, and `credentials.verifyTotpAsync()` decides which answered.
`finishTotp()` records the KIND on the event (`credential.kind` `totp` or
`hotp`, which an application's named second-factor list holds separately,
`common/mfa_mechanisms.ts`), and adds `hwk` beside `otp` only where the
verdict says the code came from an imported token still active in the
hardware token register (design X3). Never `phr`.

### The code is checked for real, and this screen is the second SPNEGO

`common/totp.ts`'s header carries the argument at length and it is the one
`kerberos/CLAUDE.md` already makes: Kerberos cannot be permissive because the
password there IS the key, and RFC 6238 cannot be permissive because the code
IS the comparison. A verifier that accepted any six digits would leave no
artifact to inspect, no failure to demonstrate and nothing for a client author
to test their authenticator integration against.

**And unlike a password it costs a tester nothing**, which is the half that
made it easy to decide: the permissiveness elsewhere exists so somebody can
type any name and get a token about it, and here the person has ALREADY been
let in under whatever name they typed. The code is checked against a secret
this service generated and showed them ninety seconds ago.

### What the session claims, and the fourth branch of `methodPhraseFor()`

`amr ["pwd","otp"]` and `acr "mfa"`. `otp` is RFC 8176's registered value and
its registry entry names RFC 4226 and RFC 6238 by number, so there was nothing
to invent — and `acr "mfa"` is honest here in a way it is not for a passwordless
WebAuthn sign-in: two factors really were presented.

`methodPhraseFor()` grew a branch rather than letting `otp` fall through,
because the fall-through answers *sign-in screen (password)* — which for
somebody who typed a password AND a code is a report that quietly loses the
second factor. That is the identical defect the passwordless ceremony had
before this function replaced the two-way conditional it started as.

### The refusal SAYS which, where the sign-in screen says nothing

The password screen hides whether a sign-in failed for a wrong password or for
a person who holds no credential, because either answer is account enumeration.
**Nothing is enumerable at this door.** The person has already presented a first
factor, so the only new fact on offer is about their own account — and *that
code has already been used* against *that code is not right* is the difference
between waiting thirty seconds and concluding your authenticator is broken.

### Rate limited, and this is the endpoint where it matters most

Six digits is a million values, the window forgives a step either side, and the
comparison is real in both modes — so an unthrottled door here is about one
chance in 333,000 per attempt at somebody's second factor. It uses
`websecurity.attempt('mfa-code', …)`, both buckets, the same pair the password
screen uses. **A refused code redraws the page and KEEPS the step**: mistyping
six digits is the ordinary case, and throwing away a password step that
succeeded would make the commonest mistake the most expensive one. The step's
own five-minute expiry is what bounds the window; the limiter bounds the
attempts inside it.

### There is no enrolment on this screen, which is the whole difference from `/authn/webauthn`

That page registers a key on first use and a session comes out of it. **This one
only ever verifies.** Enrolling an authenticator means being SHOWN a shared
secret, so it has to happen somewhere the person is already authenticated
(`/portal/mfa`) or somewhere a credential authorises it (`/portal/activate`). A
sign-in screen that handed out a shared secret to whoever typed a password would
be a second factor anybody could set up for themselves.

### It had NO SCRIPT, and had to argue that beside a page that does

**Since #572 the argument is moot rather than reversed**: every step is a
page of the sign-in surface, which is a script (*The steps after the
screen*, above). Until then: the one-time code screen at `/authn/totp` sat
directly beside a page that DOES
relax the policy and still had to argue its own case. A WebAuthn ceremony is a
browser API call and cannot happen without script; a person reading six digits
off a phone and typing them into an input needs none, and the QR code that
enrols the app is an SVG this server rendered. Copying `sendWebauthnPage()`
because it was next door would have added another scripted page to the root
`CLAUDE.md`'s inventory for a page with no script on it.

---

## A SESSION THAT RAN OUT USED TO SAY NOTHING (2026-09-04)

Every sign-out door in this service goes through `dropSession()` —
`/oauth2/logout`, WS-Federation's `wsignout1.0`, SAML 2.0 Single Logout,
`/logout`, `/admin/logout` and now `/admin/sessions` — so all of them write the
`session.end` audit row and emit CAEP's `session-revoked`.

**AN EXPIRY DID NEITHER.** It was a bare `sessions.delete(id)` in the two
lookups, so a session that ran out vanished with no audit row and no event: the
receiver that had been told the session was ESTABLISHED was told nothing when it
ended, which is the failure CAEP exists to prevent arriving through the most
ordinary cause there is.

**AND IT WAS WORSE THAN LATE, IT WAS CONDITIONAL.** Both deletions were lazy —
they happen when the session is next LOOKED UP. Somebody who closes the browser
is never looked up again, so nothing ever fired at all, while the same session
sat in the map hours after it had expired, live to anything counting sessions.
That is why this needed a SWEEP and not merely a shared function.

Three things about it are decisions:

* **`expireSession()` is the one place a session ends by running out**, called
  by both lazy lookups and by the sweep. `via` says which noticed it, because
  "it expired and somebody came back" and "it expired and the sweep found it"
  are the same act at different moments and the log should not have to guess.
* **The sweep is a SCHEDULER JOB since 2026-09-22** (below), so nothing is
  armed by a session any more: it was a `setInterval` armed by the first
  session a process created, `unref()`'d, and it ran in every process that had
  created one.
* **It sweeps every realm and runs INSIDE each one.** The store is
  `realms.map()`, so a bare `forEach` walks the ambient realm's partition and a
  timer has no ambient realm: without `realms.run()` it would sweep the default
  realm's sessions every time and leave every other realm's to accumulate.
  Running in the realm is also what makes the event right rather than merely
  present, since the observer builds a subject from the realm's own issuer.

**THE SWEEP IS A SCHEDULER JOB — rcbj, 2026-09-21; BUILT 2026-09-22** (root
`CLAUDE.md`, *Anything periodic is a scheduler job*; #49's P1, beside the CRL
refresh; `cluster/CLAUDE.md`, *The scheduler*). What moved and what did not:

* **What moved:** the periodic half. `authn.session-expiry` is a *cluster* job
  registered at the foot of `authn.ts`, every `authn.sessionSweepS` seconds (30,
  and 0 switches it off — read directly, never with `|| n`). It runs on the
  scheduler's leader, walks every realm inside `realms.run()`, and ends what
  has expired through `expireSession()` — so the `session.end` audit row, CAEP's
  `session-revoked` (initiated by the `policy`) and the back-channel Logout
  Tokens (`oauth2.backchannelLogoutOnExpiry`) still come from that one path.
  The job adds no path of its own to any of them. `tests/scheduler_jobs.js`
  holds it to ending each session once.
* **What stayed:** the two lazy lookups and their synchronous local delete. A
  process that finds a session expired stops honouring it at once, whenever the
  job last ran — that is correctness, not housekeeping. The `authn.session-end`
  claim stays too, because a lazy lookup, a sign-out and the job can still
  meet on one session. So does its fail-OPEN reporting (a notice that must not
  be lost).
* **A claim that REJECTS is asked again (#242, 2026-09-26).** It used to be
  logged and the end report lost. `sessionEndOnce()` asks up to three times,
  250 ms and then 500 ms apart (a retry inside one operation, not a timer the
  scheduler rule covers), treats a claim that throws before it has a promise
  the same way, and after the third reports the end anyway with
  `STS-AUTHN-0192` — the fail-open reason above. A report that throws once the
  claim is won is logged (`STS-AUTHN-0291`) and never retried, because a
  second try could tell a receiver twice. `pendingEndReports()` counts the
  ends waiting on a claim, for a realm's removal to wait on (#232).
  `tests/cluster_signout_signals.js` 3e–3g.
* **The first-session arming decision became:** the scheduler starts only from
  `server.js`, after the state is restored, so the processes that decision
  protected — in-process Kerberos jobs, `npm test`, `generate_defaults.js` —
  still never run it.
* **Confirmed while building it:** a job on ONE node is enough because every
  configuration with more than one process shares the session store —
  clustering requires `persistence.minted`, a request pool shares `sts_minted`
  under the ephemeral key-encryption key `request_pool.js` generates, and
  dispatch without coordination is refused. A configuration where a process
  holds sessions nobody else can see would make it a *per-process* job there.

**A REALM HOLDS AT MOST `authn.maxSessions` SESSIONS (#345, 2026-09-29;
#350, 2026-10-18; 100,000 by default).** Until #345 only the expiry job
bounded the store. At the cap a new row is now refused. A flood no longer
ends somebody else's session.

* **Checked at INSERT**, in `makeRoomForSession()`, by the doors that add a
  key: `startArrivalSession()`, `startRelyingPartySession()`,
  `adoptRelyingPartySession()` and `startSessionHere()`. An upgraded arrival
  keeps its id and is not an insert, and neither is a restore or a
  change-log apply. The scheduler rule allows the check: a bound cannot
  wait for a timer.
* **At `authn.maxSessions` the new row is refused** (`STS-AUTHN-0337`).
  Nothing is stored and no cookie is set. A chosen sign-in is audited as
  `session.refuse` and the screen is drawn again; an arrival continues
  with no cookie. The log line is at most once a minute per process, with
  a count. The code is not in the body. No class is admitted over the cap.
  **THE ACCEPTED TRADE-OFF (rcbj's decision on #350):** a flood that fills
  the realm — many subjects, or cookie-less arrivals, which need no
  credential and are not ended for capacity — refuses NEW sign-ins until
  rows leave by lifetime, sign-out or revoke. Nobody already signed in is
  signed out by it, and a browser already holding an arrival upgrades it
  in place, which is not an insert.
* **A subject already at `authn.maxSessionsPerSubject` (32) loses their own
  oldest countable row**, one per insert, through `expireSession()` with
  `why` = `capacity` — `STS-AUTHN-0292`, CAEP `session-revoked` initiated
  by `policy`. Countable is `chosen === true` (and an old relying-party row
  that omitted `chosen`). Arrivals stay `chosen: false` and do not count;
  they share one username, so the cap is `subjectId`, frozen at creation
  (the `urn:uuid` sub, otherwise the username). The oldest row is
  `lastSeenAt`, then `startedAt`. The sign-on a relying-party row was just
  derived from is skipped. Another subject's console row is not a victim;
  this subject's own oldest, console included, is. An upgrade of an arrival
  ends one other own row and is not refused.
* **Only the process doing the insert checks**, against its own view of the
  replicated store. A worker restoring sessions, or applying another's
  writes from the change log, never evicts. Two concurrent inserters may
  overshoot by one each. The client address is not an admission key.
* **Far from the cap the window does not count the realm on every insert
  (#754, 2026-10-20).** `session.count` is a scan of the realm's index
  rows, so asking it per sign-in made a sign-in O(sessions): 0.6 ms at
  4,500, about 130 ms at a million, on the bridge. `countForAdmission()`
  answers the store's count at most 10 s old plus this process's admissions
  since, while that is more than a margin — the larger of 1,000 and 1% of
  the cap — below it; within the margin every insert asks, as before. Ends
  are not subtracted, so the cached answer only overstates. What it can
  miss is other processes' admissions in one 10 s window past the margin,
  the same overshoot the unlocked check already allows. With no cap
  (`authn.maxSessions` below 1) nothing is counted.
  `tests/sustained_load_costs.js` section B.
* **A hosted surface's received signal visits its own sessions (#767,
  2026-10-20).** `endRelyingPartySessions()` runs for every signal the
  console and the portal receive — every password write sends both a CAEP
  `credential-change` — and after the `session.surface` index it walked
  every session the process held to find the surface's not yet in the
  index: about 15% of the two request workers on 8081 under a password
  load. The store files a session under `rp:<rpSurface>` (`realms.map()`'s
  `indexBy`, `common/CLAUDE.md` 3b), which is set when the session is made
  and never changed, and `heldSurfaceSessions()` visits those; the match
  test is unchanged. **Asynchronous since #2614 (2026-12-24)**: the index and
  each session are read off the event loop, a session is matched again in the
  turn that drops it, and one that could not be read makes the call REJECT
  (`ended`, `unread`), having ended the rest.
  `tests/surface_session_signals.js`.
* **Lowering a cap does not mass-end.** The next insert ends at most one
  own row, and only when that subject is over their own cap. The
  `authn.session-expiry` job then ends at most that realm's
  `authn.sessionShedPerSweep` such rows, oldest first, one subject at a
  time. The budget is read while that realm is ambient and is spent only
  on that realm; the rows are part of the job's `{ ended }` count. Each
  run asks one of the 64 base64url first characters of `subject_key`
  (`session.overCapRows`, index `sts_sessions_subject_band`, #876), so a
  lowered cap reaches every subject in 64 intervals and the aggregate does
  not count the whole realm. The band is the wall clock divided by
  `authn.sessionSweepS`, which needs no cursor when the job moves to
  another worker. A subject at or under their cap is not ended because the
  realm is over `authn.maxSessions`. Rows otherwise leave by lifetime,
  sign-out or revoke.
* **A refused sign-in leaves the browser's current session.** Admission is
  decided before that session is ended. A realm exactly at the cap still
  admits a different person in the same browser, because the current row
  counts as leaving; a realm that would still be over the cap after that
  one row left refuses, and the current session stays.
* **`backsConsole` is set on the parent** when an admitted child has
  `rpSurface === 'admin'`, and `mergeSessionRows()` ORs it so a stale copy
  cannot clear it.

`tests/session_cap.js` holds it.

`authn.sessionWindow` defaults to `auto`. It turns the window on only when
minted persistence is enabled, the service is one cell, and the minted key
is a digest. Otherwise it keeps the full map and logs `STS-AUTHN-0339` once
at start. Explicit `on` in that state is refused at start with the same
code (logged, never sent). `off` keeps the full map. While the window is
on, a walk that needs every session reads `sts_sessions` and unseals the
matches. `sessionsOf` filters `username_key` and, on a miss, pages the
index. It does not filter `subject_key` and it does not call `holderKeyOf`,
so a `urn:uuid:` subject is still found by the username. The keyed scan
finds `credential_key`. A walk that sees only the cache, and treats the
rest as gone, is the bug this exists to prevent. A failed index read is
unread (`null`), not an empty list and not the rows still in the cache,
and a sign-out does not end the parent while its children could not be
read (`STS-AUTHN-0338`, recorded, never sent). A child whose own read
fails is the same: that child stays, the sign-on is not revoked or
deleted, and it gets no `session.end`. The window, the cache
size and the read timeout are properties of the process. The window is
fixed at start: turning it off while running is refused, because a start
that skipped the session bodies would then answer committed sessions as
absent. `tests/session_window.js` holds it.

**A SESSION ENDED HERE IS NOT READ BACK FROM ITS OLD ROW.** Its row is in the
store until the operation that ended it commits, and the lists of sessions
(`sessionsForRelationship()`, `sessionsHeldUnder()`) are read from the store's
index: one read later in the same operation found the session and
`loadByDigest()` held it again, so the process that had ended it alone went on
answering for it. Both doors that admit a stored row ask
`persistence_minted.js`'s `endedHere()` first, as `applyLocally()` does for
another process's row. `tests/session_window.js`, `endedHereCase()`.

**ANOTHER NODE'S ROW IS MERGED INTO A COPY HELD WITH A WRITE PENDING
(2026-11-14).** `considerApply()` keeps this process's copy of a session
whose own write has not committed, and until then it ignored the other
node's row. In the `cluster` mode node A upgraded an arrival to a sign-in
while node B held the arrival with a touch still in flight. B kept the
arrival, the account selection ticket A handed out named a session B read
as not live (`STS-AUTHN-0346`), and `sts_siop_did_web` was sent to sign in
again. The flush's merged answer reached the same branch before
`onCommitted()` unpinned the slot, so the stale copy outlived the commit
too. The kept copy now takes `mergeSessionRows()` of the two, in place: it
is what the flush will write. `tests/session_window.js`,
`upgradedElsewhereCase()`.

**AND WITH THE WINDOW OFF THE SAME MERGE HAPPENS IN THE APPLIER
(2026-11-17).** The window's merges are on its own path, and a service of
several cells runs with the window off (`active()` needs one cell): there
`applyLocally()` handed another process's row to the store's `restore()`,
which put it over the held session whole, and the account set's row the
same way. `authn.sessions` and `authn.accountSets` declare `mergeOnApply`
(`common/realms.js`), so the arriving row is merged into the held copy
with `mergeSessionRows()` / `AccountSets.merge()`. `sts_jar_admin_client`'s
STS-AUTHN-0346 in the cells mode (three GitHub runs in a row) went through
it: a flush asked from a DEVELOPMENT realm in that product cell emptied the
journal, and an older flight's merged arrival was then applied over the
sign-in. `persistence/CLAUDE.md` has both halves;
`tests/session_window.js`, `windowOffMergeCase()`.

**AND THAT MERGE KEEPS A CLIENT'S `iss` AND `sub` (run 27, 2026-11-14).**
`mergeSessionRows()` rebuilt an `oidcClients` entry both copies held from
`first`, `last` and `count`, dropping the issuer and subject
`noteClient()` records. The merge above made that an ordinary sign-in's
path in the single-node mode: `sts_frontchannel_logout`'s iframe carried
the sign-out's issuer instead of the named authorization server's, and
`sts_backchannel_logout`'s Logout Token was dead-lettered
`STS-OAUTH-0542`. The later answer's (`last`) values win, an empty one
never wipes a recorded one. `tests/session_window.js`,
`dirtyClientCase()`; `tests/cluster_lww_stores.js` section E.

**A CONSOLE PAGE MAY NOT BE "A WALK THAT NEEDS EVERY SESSION" (2026-10-22,
#820).** On 8081, Monitoring → Sessions opened all ~470,000 sealed bodies,
one synchronous read each, on a request worker, and held it for two minutes.
Through read-your-write every other worker waited behind it, and sign-ins and
refreshes stopped.
- **Monitoring → Sessions** pages with `liveSessionPageAsync()`, on the
  driver's read pool, and opens only the page's bodies. The view reaches
  it through `Logout.liveSessionsPageAsync()`. The newest-first page is
  the query `sts_sessions_started` matches (#882):
  - `session.liveTotals` and `session.livePage` count and page the live
    rows, newest first;
  - a search is an exact username, subject or session id, matched by digest;
  - the protocol filter narrows the page.
- **Monitoring → Metrics** draws the counts and the newest 100.
- **A person's page** reads only that person's sessions
  (`sessionsHeldUnder()`).
- **The Users page**, when the index count fails, draws "—" and does not
  walk.
- With the window off, nothing changes.

`tests/console_sessions_index.js`. A sign-out's inventory (`logout.ts`'s
`sessionsByKey()`) still walks every session, deliberately; see that file.

**THE EVENT SAYS `policy` AND NOT `user`.** `caep.ts`'s rule for a `revoked` act
was `admin` when an administrator did it and `user` otherwise, and an expiry is
neither — a lifetime this service configured ran out, which is what CAEP section
2 means by a policy evaluation. Without that this event would have gone out
claiming the person signed themselves out, which is not vague but false. The
notice carries `initiatingEntity` and `expired`, and `reason_user` becomes
"Your session expired" rather than "You have been signed out".

## The session records the protocol it was started through

`startSession()` puts `via` on the session as well as handing it to
`recordAuthentication()` and to the observer. It was in neither place the
session lives, so *what is this session* could only be answered fully by the
CAEP register — which `ssf/ssf.ts` fills, and a process without it lost the
answer entirely. `/admin/sessions` reads it off the store that owns the session.

It is the protocol the sign-in came THROUGH and not the only one the session
serves: every browser family here reads this same session, so a row saying
`SAML 2.0` may well be carrying OIDC relying parties too. That is what the
*Carries* column on that page is for, and why the two are drawn separately.

## AN UNAUTHENTICATED SESSION, AND THE THIRD BUTTON THAT STARTS ONE (2026-09-05)

Every session this module held used to be one somebody had signed into. That
was not a policy, it was the only thing the code could produce — and it made
two of the six built-in roles in `common/roles.js` names a policy could match
and nothing could ever hold. `ALL_UNAUTHENTICATED_USERS` in particular was
unreachable at every one of the nine issuance sites.

`authn.unauthenticatedSessions` — **OFF by default** — puts a third button on
the sign-in screen, `Continue without signing in`, and pressing it starts a
real session that records `authenticated: false`.

### It is NOT Cancel, and that is the distinction to keep

Cancel was already there and is untouched: it answers `access_denied` to the
calling protocol and creates nothing. Both buttons are somebody declining to
type a password; only one of them is declining the APPLICATION.

| Button | The flow | The session |
|---|---|---|
| Sign In | continues | authenticated |
| Continue without signing in | **continues** | **unauthenticated** |
| Cancel | ends, `access_denied` | none |

A person who wants out presses Cancel. A person who wants in without saying who
they are presses the middle one, and the flow goes on — tokens may well be
issued, and what the session carries is the fact that nobody authenticated.

### The setting is checked at the DOOR and not only on the page

The page is markup; the endpoint is the door. A form posted by hand with
`action=anonymous` while the setting is off must not mint a session that the
console then lists and that an application's required role is then decided
against. `tests/protocol/sts_roles_builtin.js` posts exactly that form as its
sixth mutant.

### The username in the form is IGNORED, and the principal is stable

Whatever is typed above the button is not read. A session that took the typed
name and called itself unauthenticated would claim two things at once — that
this is somebody in particular, and that nobody proved it — and every
downstream reader would have to decide which half to believe.

`ANONYMOUS_USERNAME` is `anonymous`, exported because the console and the tests
must mean the same string by it. **It is STABLE rather than one per session**,
which is the decision most likely to be undone. A fresh identity each time
would keep the sessions apart on `/admin/sessions` — and it would also seed a
directory entry per session, put a new row on `/admin/users` every time
somebody pressed the button, and leave `anonymous` a name that could never be
granted a configured role, because it would be different by the time anybody
typed it. One entry, many sessions, is the choice made for everybody else.

It goes through `recordAuthentication()` like any other sign-in, which is what
gives it that entry — but with `method: 'declined'` and a note saying so, so
the funnel counts "an identity was established at a door" without claiming a
credential was checked. `amr` is empty and `acr` is `'0'`: RFC 8176 read
literally, since there are no methods to name.

## THE SIGN-IN GATE ASKED THE WRONG QUESTION, AND IT MADE ONE ROLE UNUSABLE

Found on 2026-09-05 by the first test ever written against the built-in roles.

The role gate at this module's own SESSION door was asked with
`authenticated: false`, and the comment above it argued the case: the session
does not exist yet, so saying `true` would be "flattering the request".

**It was wrong, and the cost was the role.** Look at where that gate runs — the
reserved password has already been refused twelve lines above it, so everything
this mock does by way of checking a credential has happened, and the request IS
the act of authenticating somebody. What has not happened is the SESSION, and
*the session does not exist yet* is a different sentence from *nobody has
authenticated*. The old code collapsed them.

So an application whose `appRequiredRole` was `ALL_AUTHENTICATED_USERS`
**refused every sign-in at this screen** — the one role most likely to be
configured could never be satisfied by anybody, and the refusal named the
person and the role and looked entirely deliberate.

**Why it survived:** `tests/protocol/sts_roles.js` narrows an application to a
CONFIGURED role, and the register answers those the same either way. Only a
built-in role can see the difference. That is the general lesson rather than a
detail about this bug — a computed role and a configured one exercise different
halves of the gate, and a suite holding only the second cannot see the first.

**A refusal here is still the page again with the reason on it**, which is
unchanged and deliberate: `record.returnTo` is a path on this service belonging
to the protocol module that started the sign-in, and bouncing somebody back
into an authorization endpoint that would refuse them a second time is a loop.
That makes this door refuse differently from every other one, which is why
`sts_roles_builtin.js` has a `refusedAtTheScreen()` of its own and asserts both
doors — the screen, and the authorization endpoint for a session carried here
from elsewhere.

## `ISSUANCE.SESSION` IS ASKED AT THE FUNNEL NOW, NOT AT ONE DOOR (2026-09-06)

A session IS an issuance — `ISSUANCE.SESSION` has been in
`common/issuance_gate.js`'s list since it was written — and it was asked at
exactly ONE door: this module's own sign-in screen. **Five other paths minted a
session and never asked**: a federated assertion (`federation_sp.ts`), a SPNEGO
ticket (`spnego_authn.js`), a client certificate (`tls_server.js`), a WS-Trust
UsernameToken (`wstrust.ts`), and this file's OWN WebAuthn funnel.

So an application narrowed to a role refused a password sign-in and admitted the
same person through any of the five. Federation is where that cost most, for the
reason `federation/CLAUDE.md` gives about its bugs being security bugs: the
person authenticated somewhere else entirely and everything this service knows
about them came out of somebody else's document.

**IT MOVED INTO `startSession()`**, which is the one place a session is created
— the same argument `signJwt()` makes about being the single counter. Five call
sites is four that remember and a sixth added later that does not.

Four things about it are load-bearing.

* **IT REFUSES BY RETURNING NULL AND NEVER BY THROWING.** Two callers —
  `tls_server.js` and `wstrust.ts` — wrap this in a `try` that treats a failure
  as bookkeeping which must not break an exchange already completed. That is
  correct for a defect in this function and exactly wrong for a refusal, which
  would be swallowed and the session started anyway. A null is a value they have
  to look at. `tests/api_sessions.js` mutation-tests both halves.
* **`gated: true` IS THE OPT-OUT AND ONLY THIS FILE'S SCREEN PASSES IT.** That
  door asks BEFORE drawing anything, so a refusal is a screen with a reason on
  it rather than a failure half-way through a sign-in; asking twice would be one
  refusal reported in two shapes. The default is therefore SAFE — a sign-in path
  added tomorrow is gated without its author knowing this exists.
* **A SIGN-IN THAT NAMES NO APPLICATION IS STILL ALLOWED**, which is not a
  weakness added here: `issuance_gate.check()` has always allowed when nothing
  named an application, because there is then no requirement to check. It is
  what keeps every existing caller unaffected, and it is why each door passes
  the application it knows about — `record.application` here, `fedApplication`
  in federation, the SPNEGO record's.
* **THE REFUSAL IS AUDITED AS `session.refuse`**, beside `session.start`. A
  sign-in that was refused by policy and one that never happened look identical
  in every other record this service keeps.

**WS-TRUST IS THE ONE CALLER THAT DOES NOT FAIL THE EXCHANGE ON A REFUSAL**, and
that is argued where it is: the RSTR was already permitted in its own right
through `ISSUANCE.WSTRUST_TOKEN`, and the browser session a UsernameToken
exchange also starts is a side effect rather than the product. Refusing the
token there would refuse a credential the policy had just allowed.

---

## THE BROWSER FINGERPRINT (2026-09-22, #62 P6; the screen's bundle loads it since #571)

**Only while `risk.fingerprinting` is on in the realm — off by default**
(rcbj's decision). The argument the root CLAUDE.md asks for, made from
scratch: **a browser fingerprint cannot be computed without a script** — it
is the canvas, audio and font behaviour of the browser, which no form field
reports — and **the screen does not need it to work**. The script
(`/authn/fingerprint.js`: FingerprintJS v5, MIT, its usage ping turned off,
then eight lines of glue) only fills a hidden `device_fp` field; with the
script blocked the field is empty, the real submit button signs the person
in exactly as before, and an empty field decides nothing. `sendLoginPage()`
relaxes `script-src` to `'self'` through `app.contentSecurityPolicy()` and
only while the setting is on; the script answers 404 (STS-AUTHN-0225) while
it is off, so nothing serves a script no page asks for.

**The value is never kept**: `eventContext()` reads it from the posted form
and keeps `device`, a keyed digest (`credentialFingerprint('device:' …)`),
beside the User-Agent's. The risk engine scores a digest this person never
signed in from as `new-device` (×2).

**Turning it on is the operator's decision**, after the privacy impact
assessment `docs/v1.3.x/risk-scoring.md` sets out: a browser fingerprint is personal
data about the device, collected without the person doing anything.

## EVERY SIGN-IN SCREEN ANSWERS A REFUSED SESSION, AND THE REFUSAL SAYS WHY (2026-09-22, #62 P0)

`startSession()` refuses by returning null (the section above), and **three
callers on this module's own screens did not look**: the password door, the
anonymous *Continue without signing in*, and `/authn/password-factor`. The
password door then called `returnToCaller()`, whose request ran again with no
session and sent the browser straight back to the sign-in screen with nothing
said. The four second-factor paths looked, but answered only a DISABLED account
(`refusedAsDisabled()`); a policy refusal or a missing directory entry fell
through to the same loop. Risk scoring (#62) will refuse sessions at this same
funnel, so every refusal has to be answered first.

* **THE REFUSAL SAYS WHY ON THE CALLER'S OWN `detail`.** Each refusal writes
  `refusedWith` (its error code) and, for the issuance policy, `refusedWhy`
  onto the object the caller passed. The return value stays a null for the
  reason above: two callers wrap this in a `try`, and a richer return type
  would have changed what every caller tests.
* **`refusedSession()` IS THE SCREENS' ONE READER**, replacing
  `refusedAsDisabled()`: the sign-in screen again, with the policy's sentence
  where the policy refused (the password door already shows it before a
  password is typed) and otherwise only *Authentication failed* — the
  enumeration answer, which a disabled account and a missing entry both fall
  under. Every one of the seven callers on this module's screens goes through
  it.
* **THE PENDING SIGN-IN IS PUT BACK.** Every door deletes its pending record
  before asking for the session, so the screen redrawn after a refusal named a
  record the next POST could not find — a second failure, saying nothing about
  the first. `refusedSession()` restores it while it has time left, so the
  person can sign in as somebody else, or again once an administrator has
  acted.

`tests/authn_session_refusals.js` A and B hold it, measured with the refusal
easiest to cause from outside: no directory entry with `ldap.autocreateUsers`
off.

## AN AUTHENTICATION EVENT SAYS WHERE IT CAME FROM (2026-09-22, #62 P0)

An event (*What an authenticated identity is here*) said HOW somebody proved who
they were and nothing about from where; the address was kept only on
`admin_stats.js`'s list, capped at fifty. Risk scoring compares one sign-in
against the last, so each event now carries `context`:

| Field | What | Never |
|---|---|---|
| `address` | `audit.currentAddress()`, the source `/admin/users` and the audit log already answer from | a second answer to where a sign-in came from |
| `uaFingerprint` | `stsCrypto.userAgentFingerprint()` of the `User-Agent` — CAEP's `fp_ua` | the header itself |
| `ja4` | the connection's JA4 TLS fingerprint, `tls/client_hello.ts` | anything on plain HTTP, where there is no ClientHello |
| `credential` | `{ kind, fingerprint, aaguid, backupEligible, backupState }` from `detail.credential` | the credential id: `stsCrypto.credentialFingerprint()` of it |

**The request is the caller's `detail.request`, or the audit log's ambient
one** (`audit.currentRequest()`), so a door that hands `startSession()` a
detail without its request is still described. Every door names its
credential's `kind` — `password`, `webauthn`, `totp`, `backup-code`,
`wallet`, `certificate`, `kerberos`, `federation`; the WebAuthn door adds the
key that answered, its AAGUID and the authenticator data's BE and BS flags
(a device-bound key and a synced passkey are different evidence). A row
persisted before 2026-09-22 has events with no `context`, and a
re-authentication of such a row gives its synthesised first event an empty
one.
`tests/authn_session_refusals.js` C holds it.

## A MACHINE ENDPOINT REGISTERED UNDER A FRONT DOOR MINTED AN ARRIVAL SESSION PER REQUEST (2026-09-10)

`ARRIVAL_PATHS` is a list of FRONT DOORS, matched by PREFIX, and its own comment
already names the failure it exists to prevent: *"giving a cookie to a callback
or a metadata fetch would mint a session for a machine that will never send it
back — one row per metadata poll, for ever."* That is why the list is entry
points rather than families.

**A PREFIX MATCH CANNOT PREVENT IT FOR A MACHINE ENDPOINT REGISTERED UNDER A
FRONT DOOR, AND ON 2026-09-10 TWO OF THOSE ARRIVED.** This service's own admin
console and user portal became Shared Signals receivers, each hosting a receive
endpoint at `/admin/signals/receive` and `/portal/signals/receive`. Both are
under a prefix on that list. What arrives at them is `ssf/ssf_http.ts` POSTing a
Security Event Token over the loopback interface — a server-to-server request
that carries no cookie, will never send one back, and is answered 202 with an
empty body.

So every delivered event minted an arrival session. **A service telling its own
console about every sign-in minted a second session for every session**, and
the CAEP profile guarantees there is an event per sign-in, per presentation and
per sign-out. They expire on `AUTHN_TTL_MS` and so it is not a leak that grows
without bound — which is the reason it would have gone unnoticed: what it
produces is `/admin/sessions` and `/admin/metrics` carrying rows for a browser
that never existed, in a service whose whole job is to let somebody read those
pages and believe them.

`NOT_ARRIVAL_PATHS` is the fix and it is an exclusion HERE rather than two paths
moved out of `/admin` and `/portal`. The path is what says WHICH RECEIVER a SET
was delivered to, and a receiver's endpoint living somewhere other than the
receiver would be the tidier version of a worse design — `ssf/CLAUDE.md` argues
why a receiver hosts its own endpoint.

**THE TEST FOR A THIRD ENTRY** is the one question: *is this path reached by a
BROWSER that will hold a cookie?* If yes it belongs on neither list and the
prefix already handles it. If no, and it sits under a front door, it belongs
here. Anything else — a metadata document, a callback, a well-known — is
already outside both prefixes and needs nothing.

**IT WAS FOUND BY RUNNING THE SERVICE AND COUNTING**, not by reading either
file. Both comments were correct and neither could see the other.

## `/authn/backup-code`: THE THIRD SECOND-FACTOR SCREEN, AND THE ONLY ONE A SIGN-IN NEVER ASKS FOR (2026-09-10)

A person whose second factor is not to hand — the phone is lost or flat, the
security key is in a drawer at home — types one of the recovery codes they were
issued, and it signs them in once and is spent.

### It is never the factor, and that is a property of the model rather than of this screen

`credentials.mechanismsFor().secondFactor` answers `webauthn` or `totp` and
never this, and `mfaRequired` is deliberately not true of somebody who holds
only a set. So the ONLY way here is a link out of one of the other two screens,
carrying a step id they already hold: `pendingMfa`'s `backup` flag is resolved
when the step is MINTED, exactly as `alternate` is, so a link is never drawn for
somebody with no unspent code.

**`backup` is a separate field from `alternate` even though they are drawn
beside each other**, and the distinction is worth keeping: `alternate` names the
OTHER MECHANISM THIS PERSON IS CONFIGURED FOR and the two screens swap between
them, while a recovery code is configured for nobody and stands in for whichever
of the two they cannot produce. One field carrying both would make *what is this
person's second factor* a question with a wrong answer.

**The link is drawn LAST on both screens**, after the ordinary alternative. The
codes are a finite, single-use resource issued once, and a link offered above
*use a code from your authenticator app instead* would spend them on a phone
that was merely in the next room.

### The GET decides nothing and refuses a set that is spent

Like `GET /authn/totp`: it draws the page for a step that already exists. What
it adds is a check that an UNSPENT code exists at all, because a link is markup
and this is a door — a screen asking for a credential that cannot exist reads as
a service that has lost it, and a hand-made GET must not produce one.

### The spend is a REFUSAL when it will not write, which is the opposite of the code screen next door

`POST /authn/totp` treats a failed counter write as a warning: the
authentication succeeded and the worst case is a replay inside ninety seconds.
Here a failed spend refuses the sign-in, because a recovery code that cannot be
marked spent is a permanent credential. `common/credentials.ts` carries the
argument and `verifyBackupCode()` is where it is enforced, so this endpoint has
no branch of its own for it.

### It had NO SCRIPT, and the argument was made again rather than cited

(Moot since #572, as `/authn/totp`'s.) A person reads a string off a piece of paper and types it into an input. So it
is served under the service-wide `script-src 'none'` and `sendBackupCodePage()`
sets no policy of its own — which is `/authn/totp`'s position, argued the same
day, and the root `CLAUDE.md`'s rule is that a new scripted page needs its case
made from scratch and *the same as the page next door* is not one. Copying
`sendWebauthnPage()` because it is in the same file would have added an eighth
entry to that inventory for a page with no script on it.

### `amr` is `otp` and that is a choice among the registered values

RFC 8176 registers nothing for a recovery code. Inventing one would put a string
in `amr` that no relying party can look up — the exact fake this profile refuses
everywhere else — and `otp`'s registry entry describes *one-time password*,
which a single-use recovery code is by the plainest reading. `acr` is `mfa`
because two factors really were presented: a password and something from a list
only this person holds. **A recovery code is a WEAKER second factor than the one
it stands in for and there is no vocabulary here in which to say so** —
downgrading to `1` would claim ONE factor when two were checked — so the audit
row and `/admin/sessions` are where which mechanism it was is recorded.

## A FEDERATION PARTNER'S SESSION RIDES ON THE SESSION, AND CAN ONLY SHORTEN IT (#167)

`startSession()` and `reauthenticateSession()` hand `detail.fedPartnerSession`
and `detail.sessionNotOnOrAfter` to `bindPartnerSession()`: the first is kept
on the session as it came (the relationship, the partner's NameID and
SessionIndex or `sub` and `sid`), so a partner's sign-out can find the one
session it names on any node; the second — the partner's SAML
`SessionNotOnOrAfter`, as epoch ms — becomes `expires` where it is earlier,
with `expiresBoundBy` saying so. It is the absolute expiry `sessionEnded()`
already reads, so the sweep and both lazy lookups honour it with no path of
their own. A later federated sign-in on the session replaces the partner
session; a local re-authentication leaves it, because the partner's session did
not end. Both fields are kept off the authentication's statistics row. See
`../federation/CLAUDE.md`, *A PARTNER'S SIGN-OUT*.

## THE SESSION CLOCKS ARE SETTINGS, AND ONE FUNCTION SAYS WHETHER A SESSION HAS ENDED (2026-09-12)

`SESSION_TTL_MS` (an hour), `AUTHN_TTL_MS` (ten minutes) and `MFA_TTL_MS` (five)
were literals, and there was no idle timeout anywhere — the first thing a
deployment's security review asks for and the one thing nobody could set. They
are `authn.sessionLifetimeS`, `authn.pendingTtlS` and `authn.mfaStepTtlS` now,
with `authn.sessionIdleTimeoutS` beside them, and every default is the literal
it replaced. **The idle timeout's default is ZERO and zero means none**, which
is why it is read by a function of its own rather than `secondsSetting()`, whose
fallback would turn a deliberate zero into an hour.

Four things are load-bearing:

* **THE LIFETIME IS STAMPED AT CREATION; THE IDLE TIMEOUT IS CHECKED AT READ.**
  A lifetime is a property a session was issued with, so a change reaches the
  next one. An idle timeout is a policy about how long this service goes on
  honouring a session nobody is using, so `sessionEnded()` — THE ONE PLACE the
  question is answered — asks it every time a session is looked up
  (`sessionOf()`, `relyingPartySessionOf()`, `consoleSession()`, the
  keyed-session lookup) and on every sweep, and `logout/logout.ts` asks the same
  function.
* **AN IDLE SESSION IS ENDED, NOT MERELY REFUSED.** It goes through
  `expireSession()` like an absolute expiry, so it writes the `session.end` row
  and the CAEP `session-revoked` every other ending writes, with a reason that
  says which limit ran out.
* **A READ IS NOT A WRITE UNLESS AN IDLE TIMEOUT IS IN FORCE.** `lastSeenAt` is
  touched by `noteSessionUsed()` only then, and at most once a second, because
  `sessionOf()` is called several times per request and the store's journal
  sees `set()`. With no idle timeout — the default — nothing a session carries
  changes on a read, which is what this service always did.
* **USE OF THE CONSOLE OR THE PORTAL IS USE OF THE SIGN-ON SESSION BEHIND IT.**
  Somebody working in the console presents only the console's cookie, so without
  `relyingPartySessionOf()` touching the parent too, the sweep would idle the
  sign-on session out underneath them and the cascade would end the console
  session they are using. An ARRIVAL session is exempt: it has an inactivity
  window of its own on the screen's clock.

`common/oidc_rp.ts`'s flow lifetime reads `authn.pendingTtlS` as well — the two
were "deliberately the same" as two literals, which is how two numbers come
apart. `tests/session_clocks.js` pins all of it, mutation-tested against ten.

## `/authn/webauthn` SAYS PASSKEY, AND HAS ITS REAL BUTTON (#470, 2026-10-06)

**The wording.** "Passkey" now covers a credential on the device, in a
password manager, on a phone or on a security key, in the words of the
passkey guidelines `portal/CLAUDE.md` (*The passkey page*) follows. The page,
the sign-in screen's two boxes ("Use a passkey as a second step", "Sign in
with a passkey instead of a password"), `/authn/mfa-setup` and the refusals
all say so. The settings and error codes keep their names.

**The real button** — gone with #572, which made the page a page of the
sign-in surface, where script is required. The root CLAUDE.md said every
scripted page except the
OP iframe and the console carries a REAL submit button, and this page — the
first scripted page — did not. Its `wa-form` held only hidden inputs, so with
the script blocked nothing happened. The form now carries *My browser did
not ask — tell me why*. The step posted with no credential is answered,
under STS-AUTHN-0022, that the browser ran no ceremony, and the step and
its challenge survive.

**The folded lines.** The RP ID, challenge, options and amr/acr lines are
for somebody debugging, so they fold into a *Technical details*
`<details>`. The ways out (the authenticator app, the wallet, a recovery
code) stay in view.

**The default name.** A key registered here is no longer labelled
"security key" or "this device" (`labelForKey()` is gone). It takes its
provider's or its group's name (`credentials.defaultKeyName()`), the
provider decided the way `/portal/keys` decides it, and BE, BS and the
transports are kept as there.

## A PASSKEY AND NO USERNAME, AND THE USER HANDLE (#474, 2026-10-06)

**The user handle was the username's bytes**, at every door that created a
credential and in the Signal API's `userId`. WebAuthn Level 3 section 5.4.3
says it must carry no personal data and should be 64 random bytes, and it is
the one thing a discoverable credential identifies the account by. It is now
`stsWebauthnUserHandle` on the person's entry, minted once
(`credentials.userHandleOf(name, { mint: true })`), never rewritten, and each
key row records the handle it was created under (`userHandle`). A ceremony for
a name with no entry yet (development's first use) uses a fresh handle that
`addKey()` adopts onto the entry.

**Section 7.2 step 6 is checked at every assertion** — the passkey step after
a typed username, the device link, and the usernameless sign-in — by
`credentials.userHandleRefusal()`: a returned handle must be the KEY's. A key
from before #474 has no handle on its row and was created under the name; it
still answers where the username is typed (its handle must then be the
name's bytes), and never where it is not (`STS-AUTHN-0304`, rcbj's decision:
no migration — the person registers it again).

**Required, for one kind of application** (#608, rcbj 2026-10-13): the
passkey policy's `requireUsernameless` takes the username field and Sign In
off the screen (`screenView()`'s `usernameless`) and refuses a POST naming a
person (`STS-AUTHN-0333`, in `screenAct()` after the passkey branch). One
method decides, `usernamelessRequired()`, and it asks four things: the
record is passwordless by the APPLICATION's own declaration of `webauthn`
alone (a relationship's `webauthn`, or a demand for two factors that
overrode it, is not this case); a usernameless passkey is offered at all
(`passkeyOffered()`); the profile that selects the APPLICATION — chosen by
the application alone and read by name, never the ambient selection — has
the row on; and the application is not a hosted surface
(`applications.HOSTED_SURFACE_CLIENT_IDS`) under the `default` profile. That
last is rcbj's: a realm-wide switch must not change how an administrator
gets into the console, the debugger or the portal; a named profile that
selects one of them does.

**A disabled box is drawn greyed** (#608): `web_authn_login.ts` gives its
label `off` beside `chk`, and `/web/card.css` greys it. A box checked AND
disabled by a demand is in force, not unavailable, and is not greyed.

**The usernameless sign-in** (the passkey policy's `allowUsernameless`, ON
by default since 2026-10-10, off before — `webauthn.usernameless` until #527; `common/CLAUDE.md` 3ch) is
`passkeySignIn()`, reached from `POST /authn/login` with `action=passkey`
before a username is read:

* **The challenge is on the PENDING RECORD**, minted by `POST
  /authn-api/pending/{id}/passkey/options` since #571 (`passkeyOptions()`;
  it was minted when the screen was drawn), which the page asks as it loads
  because conditional mediation starts the ceremony then; the act takes it
  whatever happens, and the next options mint another. Single-use across the cluster through
  `spendAssertion()`, like every assertion.
* **Who it is comes from the handle** (`credentials.ownerOfUserHandle()`, an
  index in `ldap_server.js` that is checked on a hit and rebuilt on a miss
  after a write), then the credential id among that person's PRIMARY keys,
  then step 6, then the signature with **user verification required**
  whatever `webauthn.userVerification` says. The session is `amr
  ["hwk","user"]`, `acr "mfa"` — the key and the PIN or biometric that
  unlocked it (rcbj's decision). `authnPolicyRefusal()` asks the
  authentication policy about it as a `passkey` FIRST factor, as it asks
  about `["hwk"]`.
* **Everything else is `startSession()`'s, ungated** — the issuance policy,
  risk (assessed once the owner is known), the device, the application's
  mechanisms, a disabled account — which is what the passkey step after a
  typed username already relies on.
* **It enrols nothing**, and refuses a linking sign-in, a realm whose
  authentication policy refuses a passkey first factor and an application
  whose mechanisms leave out `webauthn` (`STS-AUTHN-0301`).
* **Refusals before the account is known say one sentence** (`STS-AUTHN-0302`
  for a handle nobody holds). A credential nobody holds is reported back for
  `signalUnknownCredential` ONLY with one trust realm and one cell: every
  realm answers on the same RP ID, and a credential this realm cannot place
  may be another realm's, or a person homed in another cell — and the
  signal would hide it from their credential manager for good.
* **The screen's own bundle runs it since #571** (*The sign-in screen is a
  static surface*, above): `POST /authn-api/pending/{id}/passkey/options`
  arms the challenge, `…/passkey` takes the assertion. Until then
  `/authn/webauthn.js` ran it, with a real submit button for a browser
  without script.
* **Across cells** the handle never leaves home (`cell_sessions.ts`'s
  credential pattern covers `webauthn`), so a usernameless sign-in answers
  only people homed in the cell that drew the screen; anybody else types
  their username, which restarts them at home.

`tests/passkey_discoverable.js` holds it with a real ceremony.

## TWO LANES: A CLASSICAL PASSKEY AND A POST-QUANTUM ONE SIDE BY SIDE (#643, 2026-10-19)

**`webauthn.pqcAlongsideClassical`** (per realm, off by default) lets one
person hold an ES256 passkey and an ML-DSA passkey at once, on one
authenticator where it can make both. Off, every ceremony is the bytes it
was. Three things stopped it, and each lane answers all three:

* **One user handle.** Under CTAP 2.x a new discoverable credential for the
  same RP ID and handle REPLACES the one the authenticator held, and a
  credential manager does the same — the second registration silently
  removed the first from the device while its row stayed here. The
  post-quantum lane has its own handle, `stsWebauthnPqcUserHandle`, minted on
  first use and kept, and written only BESIDE the classical one
  (`ldap_server.js` refuses otherwise) so the owner index walks one asked
  name and the database's asked-names index did not change.
* **One exclude list.** Each lane excludes only its own keys
  (`credentials.keyLane()`; a row with no `lane` — every key before #643, and
  every classical key since — is classical).
* **One algorithm list, ML-DSA first.** `webauthnPolicy.algorithmsOffered(lane)`:
  the classical lane is the list less ML-DSA (ES256 and RS256 where that
  leaves none), the post-quantum lane ML-DSA alone (`pqcOnly`'s narrowing).
  `checkKeyEnrolment()` and `mfaWebauthnAct()` pass the LANE's list as
  `expectedAlgorithms`, so a credential in the wrong lane is section 7.1's
  `STS-AUTHN-0228`.

**The lane is chosen at the start and carried** — the pending enrolment's
`lane` on `/portal/keys` and at activation, `step.lane` on the sign-in step
(`POST /authn-api/mfa/{id}/webauthn/options` takes `lane`; the page draws the
radios only where `lanes()` has two) — never read back off the browser's
answer, the role's rule. `webauthnPolicy.laneRefusal()` is asked at the door
and again in `addKey()`: an unknown lane `STS-AUTHN-0350`, the post-quantum
lane where the realm does not offer it `STS-AUTHN-0351` (so a switch turned
off refuses a new one, while a post-quantum key already held goes on
signing in), no ML-DSA the verifier can check `STS-AUTHN-0352` (unreachable
with today's verifier). The switch beside `webauthn.pqcOnly` is refused at
every write (`laneWriteRule()`, `STS-AUTHN-0353`); where both reach the
process another way, `pqcOnly` wins and there is one lane.
`webauthn.maxKeysPerPerson` is one total across both lanes.

**The post-quantum lane is named by its algorithm** (rcbj on #643): created
as `<username>+ml-dsa` / `<display> (ML-DSA)` (`credentials.laneUser()`),
because which ML-DSA the authenticator picks is not known yet; signalled as
`<username>+ml-dsa-65` / `<display> (ML-DSA-65)` once every post-quantum key
the person holds uses that one algorithm, and the generic name otherwise
(`credentials.laneSignalUser()`). **It is never a sign-in name**: nothing
strips the suffix, and `screenAct()` refuses a typed name ending
`+ml-dsa`, `+ml-dsa-<n>` or `+pqc` (`credentials.isLaneName()`,
`STS-AUTHN-0354`) in every mode, so nobody signs in — in development, is
created — under the name a password manager shows.

**Sign-in needs nothing new**: `allowCredentials` names every key, either
handle names the same person (`credentials.userHandleHolder()` answers the
lane too), and step 6 compares with the handle on the KEY's row, so a
post-quantum key returning the classical handle is `STS-AUTHN-0303`. The
session event and the `session.start` row record the key's lane beside its
algorithm (`credentialLane`).

**Tests**: `tests/passkey_dual_lane.js` (in process, real ES256 and ML-DSA
ceremonies), and `tests/protocol/sts_passkey_dual_lane.js` over
`/account-api` and the sign-in screen.

## A POST-QUANTUM PASSKEY REQUIRED (#718, 2026-10-19)

The passkey policy's `postQuantumRequired` (`off`, `sign-in`,
`registration-and-sign-in`; `common/CLAUDE.md` 3ch) is decided by the
issuance policy like every passkey row (`xacml/CLAUDE.md`). What this
module does with it:

* **The fact is the ALGORITHM, never the lane.** `passkeySignInRefusal()`
  hands over the key ROW's algorithm and lane through
  `credentials.keyAlgorithm()` (which also reads a row that recorded no
  algorithm), the ceremony's where no row was found; `question()` alone
  decides whether it is post-quantum. With #643's switch off an ML-DSA key
  is made in the one lane and its row records no lane — it signs in.
* **Both uses** (a key had a role until #1135; it is the step's use now),
  at the one line every passkey door reaches
  (`startSessionHere()`): the passwordless step, the step after a password
  and the usernameless sign-in. `refusedSession()` draws 0356's sentence
  on the screen, as it does 0313's and 0315's.
* **The passkey step's `allowCredentials` names only the person's
  post-quantum keys** while the selected profile requires one at sign-in
  (rcbj's decision 3), each key judged by `postQuantumRefusal()`, the
  policy's own reading. **A person holding keys and none of them
  post-quantum is told before any ceremony**: `webauthnFacts()`
  carries the refusal as `problem` (the page's error box) and
  `postQuantumRefused`, and `mfaWebauthnOptions()` refuses to arm it
  (STS-AUTHN-0356, a `session.refuse` row). The step's MODE is decided on
  what they hold, so such a person is never offered an enrolment instead.
  An assertion posted anyway is refused at the session's start.
* **The usernameless sign-in cannot be narrowed** — its `allowCredentials`
  is empty by definition — so it is refused after the ceremony, at the same
  line.
* **The refusal changes the key's standing**, so the first time per key and
  reason `notePasskeyStanding()` marks the row
  (`credentials.noteKeyPolicyRefused()`, a `policyRefused` map beside #530's
  `attestationRefused`) and sends one CAEP `credential-change` by `policy`.
* **Enrolment under `registration-and-sign-in`** offers only ML-DSA
  (`webauthnPolicy.algorithmsOffered()`, all three where the list names
  none, for `pqcOnly`'s reason), and with both lanes on `lanes()` is
  `["pqc"]` and `enrolmentLane()` turns a classical choice or none into the
  post-quantum lane — at `beginKeyEnrolment()` and on the sign-in step —
  so no classical-lane credential replaces the person's classical passkey
  on the device for nothing. A classical credential answering anyway is
  section 7.1's STS-AUTHN-0228 (not offered); `addKey()`, the one writer,
  refuses one written by value with STS-AUTHN-0355.
* **The device link** (`common/device_enrolment.ts`) is an assertion with a
  key and does not reach `startSessionHere()`, so it asks the same
  question itself — the `algorithm` group only, at the begin and at the
  finish (0356). It has never asked the BE or PIN rules, and still does
  not.

**Tests**: `tests/passkey_post_quantum_required.js` (in process, real ES256
and ML-DSA ceremonies), `tests/passkey_xacml.js` section E, and
`tests/protocol/sts_passkey_post_quantum_required.js` over `/admin-api`,
`/account-api` and the sign-in screen.

## `phrh` NARROWS THE PASSKEY STEP'S `allowCredentials` (#739, 2026-10-25)

`step_up.phishingClassFor()` is `phrh` only when every producible
`acr_values` entry is `phrh`, or a required detail acr is `phrh`. `phr phrh`
is either, and a synced key still answers `phr`, so nothing is narrowed.
`beginAuthentication({ phishingClass: 'phrh' })` stores it on the pending
record. `webauthnFacts()` then builds `allow` from keys
`phishing_resistance.storedKeyEarnsHardware()` accepts (trusted attestation,
BE recorded clear). A person who holds keys and none of
them qualify is told on the page (`hardwareRefused`, no ceremony button) and
`mfaWebauthnOptions()` refuses to arm the ceremony (STS-AUTHN-0459, a
`session.refuse` row). An assertion that names some other key of theirs is
the same code in `finishWebauthn()`: `allowCredentials` is a hint. The
usernameless sign-in is not this step — its list is empty — and stays
refused after the ceremony (STS-OAUTH-0971).

**Tests**: `tests/eap_acr_values.js` C1b and C8.

## THE CLASSICAL RETRY OF A REGISTRATION (#944, 2026-10-23)

The offered list is ML-DSA first and a platform may fail the whole
registration when an authenticator cannot do the first algorithm, rather
than take the next. The passkey step and `/portal/keys` now offer a retry
with the classical algorithms only. What holds it together:

* **THE DOOR DECIDES, NOT THE PAGE.** `webauthnPolicy.classicalRetryRefusal(at)`
  refuses it (`STS-AUTHN-0420`) under `webauthn.pqcOnly` and under a profile
  requiring a post-quantum passkey at registration, and — `at: 'sign-in'`,
  the passkey step only — under one requiring it at sign-in, whose new key
  would be refused at the session's start the moment it was written. Asked
  by `mfaWebauthnOptions()` (`algorithms: classical` on
  `…/webauthn/options`) and by `credentials.beginKeyEnrolment()`
  (`classicalOnly`). `algorithmsOffered(lane, classicalOnly)` IGNORES the
  flag where the registration-level refusal applies, so a ceremony armed
  before a setting changed asks for and is held to the realm's own list.
* **CARRIED, NEVER READ BACK**: `step.classicalOnly` and the pending
  enrolment's `classicalOnly`, which the finish passes to `algorithmIds()`
  for section 7.1's offered-algorithm check — an ML-DSA credential answering
  the retry is `STS-AUTHN-0228`. An ordinary options request after a retry
  puts the step back on the realm's list. With both lanes on the retry is
  the classical lane (`classicalRetryLane()`), under its handle.
* **THE FACTS ARE LANGUAGE-FREE** (`fallback`: `asksPostQuantum`,
  `classical`, `retrying`) on the step's view, its ceremony and the portal's
  pending enrolment; the renderers draw the guidance hidden in the page's
  language and `common/web_webauthn.ts`'s `offerFallback()` shows the part
  the error is for — `NotSupportedError` plainly, `NotAllowedError` and
  `UnknownError` (also a cancel, a timeout, anything) worded as "if" — and
  posts nothing, so the step stays armed. Any other failure is posted as it
  was (`STS-AUTHN-0022`).
* **`getClientCapabilities()` HAS NO ALGORITHM MEMBER**, so it cannot choose
  the algorithms beforehand. It is feature-detected after a failure, shows
  the hybrid line only where `hybridTransport` is reported, and goes with
  the failure to `WebWebAuthn.reportCeremonyFailure()` — a NO-OP that #943
  wires to its ceremony log; this ticket builds no endpoint.

**Tests**: `tests/passkey_post_quantum_fallback.js` sections A-C and E.

## CLIENTS THAT CANNOT MAKE AN ML-DSA PASSKEY (#1112, 2026-10-28)

The passkey policy's `clientRules` and the learned register
(`common/CLAUDE.md` 3ch, `common/passkey_clients.ts`) name clients whose
registrations are offered the list less ML-DSA. What the doors do:

* **AN AUTOMATIC CLASSICAL RETRY.** `passkeyClients.offerFor()` is asked
  where a registration is armed, after the person's profile is selected:
  `mfaWebauthnOptions()` (`at: 'sign-in'`) and
  `credentials.beginKeyEnrolment()` (`/portal/keys`, an activation link).
  Narrowed, the step's or the pending enrolment's `classicalOnly` is set as
  #944's retry sets it, so the offer, section 7.1's offered-algorithm check
  and the lane follow with nothing new; `clientRule` (`{ narrowed, record
  }`) rides beside it. A request that IS the retry is not asked. Not a
  post-login step or an upgrade (their point is ML-DSA), and not an
  administrator's enrolment, which offers its own list.
* **NOT A RETRY ON THE PAGE**: the facts' `fallback.retrying` is false for a
  narrowing, so no retry's words are drawn and nothing is offered after a
  failure.
* **THE ROW SAYS IT.** `webauthn_ceremonies.record()` takes `narrowed`, the
  decision's `record`, and folds it into `offered` after a `|` (the row is
  at `audit.js`'s twelve fields). `noteStepCeremony()` and
  `confirmKeyEnrolment()` now record the offer AS ARMED (`step.offered`,
  the pending record's `offered`), so a retry's or a rule's narrower list is
  the one on the row, where both recorded the lane's list before.
* **THE COUNT** is made in `record()` (`passkeyClients.observe()`), so every
  registration door feeds it — the upgrade and the post-login migration
  included — without a line at any of them.

**Tests**: `tests/passkey_client_rules.js` (in process, a fake User-Agent
per client).

## LIST AND REFUSE WHERE A POST-QUANTUM PASSKEY IS REQUIRED (#946, 2026-10-23)

`passkeyPolicy.postQuantumAllowCredentials()` — the profile's row, or the
realm's `webauthn.postQuantumAllowCredentials` where the row is `realm` —
chooses how `webauthnFacts()` builds `allowCredentials` while #718's
requirement applies at sign-in. `narrow` (default) is #718's filter;
`list-and-refuse` names every key the person holds, and a classical assertion
reaches `startSessionHere()` and is refused there by the existing
`post-quantum` rule (`STS-AUTHN-0356`) — before any session, event or
`session.start` row; the counter is spent, as for every verified assertion.
**A person holding no post-quantum key is still refused before the
ceremony in both**: no pick of theirs could succeed.

**The panel.** `refusedSession()` passes `postQuantumRequired` to
`screenRefused()` for 0356, which marks the pending record (cleared by the
next refusal, the next screen act and Start over); `screenView()` answers
`postQuantumRequired` as `postQuantumHelp()`'s `{ register }` and
the step's facts carry `postQuantumHelp` beside `postQuantumRefused`.
`WebAuthnLogin.postQuantumPanel()` draws it on the screen and the step page,
translated, under the sentence (translated too since #2006). `register`
is `/portal/keys` where
passkeys may be registered here. (#939's upgrade link went with the
portal's Upgrade button, #1100: the post-login activity upgrades a classical
passkey at a sign-in.) The usernameless
sign-in, never narrowable, gets the same panel.

**Tests**: `tests/passkey_post_quantum_fallback.js` section D.

## THE WEBAUTHN ADDRESS RULES (2026-09-12)

Two changes to what a ceremony is held to, both about the address a request
arrived at:

* **`webauthn.allowedOrigins`.** `expectedOriginFor()` answers
  `originOf(base)` when it is empty — what this module always did, and what
  `global.publicBaseUrl` already pins — and, when it is set, looks the
  clientDataJSON's claimed origin up in the list. A claim is only ever returned
  when an operator already listed it, and the verifier still checks the signed
  bytes against it; a claim off the list is answered with the list's first
  entry so the verifier refuses it in its own words.
* **`rpIdProblem()`.** `rpIdOf()`'s fallback — a configured `webauthn.rpId` that
  does not fit the host is replaced by the host, and the log says why — is a
  development convenience. The host is read off the request, so in product mode
  it is a ceremony scoped to whatever Host arrived. `rpIdProblem()` asks
  `mode.acceptsUnregisteredAddresses()` and the ceremony's POST refuses on it;
  the GET draws the sentence on the page. `rpIdOf()` itself keeps answering,
  because a page that says what it would have sent is worth more than one that
  throws.

**`/portal/keys` asks both functions**, so the two ceremonies cannot accept
different origins. `tests/webauthn_addresses.js` pins it.

## THE ATTESTATION STATEMENT (#105, 2026-09-23)

Until #105 `webauthn.js` never read `attStmt`: the statement was "parsed,
reported and believed" and the AAGUID on a key was the authenticator's say-so.
`webauthn_attestation.ts` now verifies it, and the design decisions are in its
header; what a maintainer of THIS directory needs is where it sits:

* **`webauthn.js` still verifies nothing about the statement.** It returns
  `attStmt` (as plain data), the raw authenticator data, the client data hash,
  the COSE key and its algorithm, and adds three section 7.1 checks by name —
  `credential algorithm was offered` (only when the caller passes
  `expectedAlgorithms`), `credential ID is at most 1023 bytes` and `backup state
  only where backup eligible` — mapped to `STS-AUTHN-0228`–`0230` in
  `webauthn_policy.ts`'s table. The six new COSE algorithms (PS256/384/512,
  ML-DSA-44/65/87 from RFC 9964) go through `crypto.verifyCoseSignature()`, as
  every algorithm has since #1280 removed the standalone copy's node-crypto
  path. **The stored
  JWK now carries `alg`**, so an assertion is checked with the credential's own
  hash and padding; a key stored before has none and is read by key type — which
  fixed ES384 and ES512 keys, checked with SHA-256 until then.
* **A LEGACY U2F APPID (#1955 P7).** `verifyAssertion()` takes
  `expectedAppId` and `appidUsed`, and holds the rpIdHash to SHA-256 of the
  AppID (check `rpIdHash is SHA-256 of the AppID (the appid extension)`, the
  same `STS-AUTHN-0031`) ONLY when both are given and `appidUsed` is true —
  the client's `appid` extension output, carried by `WebWebAuthn.asserted()`'s
  `clientExtensionResults`. A caller passes `expectedAppId` only for a key
  imported under that AppID and still permitted; so a key registered here is
  held to the RP ID whatever the client claims. The passkey step
  (`webauthnFacts()`) offers such a key at a
  second-factor step only, with `appid` in the options and `userVerification`
  `preferred` where the realm asks `required`; the verification of that one
  key does not require UV, every other key's does, and an imported key at a
  passwordless step, or under an AppID no longer permitted, is refused
  (`STS-AUTHN-0565`). The step, the upgrade proof and every other assertion
  door take both halves from `webauthn_policy.ts`'s `assertionOptions()` and
  `assertionExpectations()`; `common/CLAUDE.md` lists the doors. The usernameless sign-in never meets one: a U2F key
  holds no user handle. `common/CLAUDE.md` has the import and the setting.
* **EVERY ALGORITHM, REQUESTED BY DEFAULT (2026-10-01, rcbj).** The verifier
  also checks RFC 9864's fully specified ESP256/384/512 (-9/-51/-52) and
  Ed25519/Ed448 (-19/-53), whose curve is checked against the key, and RFC
  8812's ES256K (-47) — nineteen in all. `webauthn.algorithms` now defaults to all nineteen, ML-DSA
  first (-48, -49, -50), where it was `ES256,RS256`; an authenticator takes
  the first it supports. `tests/webauthn_attestation.js` section B
  registers and asserts every one.
* **TWO PER-REALM FLAGS ON THE ALGORITHMS (2026-10-01, rcbj).**
  `webauthn.insecureAlgorithms` (off) requests SHA-1's RS1 (-65535) LAST
  and accepts it — in `crypto.verifyCoseSignature()` it is marked
  `insecure` and refused unless the caller passes `allowInsecure`, which
  the two assertion doors, the attestation statements and the offer take
  from `webauthnPolicy.insecureAlgorithmsAllowed()`; an RS1 key's
  assertion with the flag off fails the named check `algorithm is allowed`
  (`STS-AUTHN-0294`). It is `onlyWhile: 'usesBrokenAlgorithms'`, so product
  cannot set it and ignores it. `webauthn.pqcOnly` (off) narrows the
  request to ML-DSA (all three where the list names none, and it beats the
  insecure flag); registration then refuses anything else, and enrolled
  classical keys go on signing in.
* **CHOSEN ON THE CONSOLE BY CHECKBOX AND NUMBER (2026-10-01, rcbj).**
  `webauthn.algorithms` is marked `ordered` (with `csvValueNotes`) in
  `common/config.js`, so `/admin/webauthn` draws it as a table — a
  checkbox to request each algorithm and a number for its preference — and
  `admin.ts`'s `foldOrderedChoices()` turns the posted fields back into the
  one list before `set-many` checks it; ticking nothing is refused
  (`STS-ADMIN-0840`). No script. `/admin-api/config` takes the list as it
  always did. `tests/ordered_choice_setting.js` holds it.
* **THE ALGORITHM IS RECORDED AND SHOWN (2026-10-01, rcbj).** A key's
  record carries `algorithm` and `coseAlg` from the ceremony;
  `credentials.keyAlgorithm()` reads them, or the stored JWK's `alg`, or
  the key type for a key older than both. `/portal/keys` and a person's
  `/admin/users` page show it (marked post-quantum or insecure), and
  `GET /admin-api/users?user=` returns it per key. The enrolment audit rows
  (`portal.key.enrolled`, `portal.activate.key.enrolled`) carry
  `algorithm`, and `session.start` carries `credentialAlgorithm` for a
  sign-in a passkey verified, passwordless or second factor; the
  authentication event's context carries `algorithm` and `coseAlg`.
* **Both ceremony doors ask it, AFTER the ceremony's checks and BEFORE the
  credential id is claimed**: the sign-in screen (`authn.ts`, in the async
  registration tail) and `credentials.checkKeyEnrolment()` (`/portal/keys`). A
  refusal is a refused ceremony with its code; nothing is written.
* **The policy is `webauthn_policy.attestationSettings()`**: `by-mode` resolves
  through `mode.acceptsUnverifiedAttestation()` (development `off`, product
  `verify-if-present`), and `off` carries the `onlyWhile` marker. A demand for a
  trusted statement (require-trusted, an AAGUID list, a level, FIPS) makes
  `creationOptions()` ask for `direct`.
* **The FIDO metadata is #62 P5's dataset, not a second client**:
  `risk_datasets.lookupAuthenticatorBy()` finds a model by AAGUID or attestation
  key identifier, and its metadata statement's `attestationRootCertificates`
  are the model's anchors (the postgres lookup returns the statement since
  #105). The console's MDS block reads `mdsSnapshot()` because a status block is
  drawn synchronously.
* **The record** (`attestation` on the key: policy, format, type, verified,
  trusted, anchor, aaguid, model, certificationLevel, mdsStatus, mdsVersion,
  checkedAt) is drawn on `/portal/keys`, the `/admin/users` key rows and `GET
  /admin-api/users`. A key without one is "claimed".

`tests/webauthn_attestation.js` (with `tests/webauthn_attestation_kit.js`, a
software authenticator in all eight formats) and
`tests/protocol/sts_webauthn_attestation.js` are the tests.

## ENTERPRISE ATTESTATION, BY RP ID (#1114, 2026-10-28)

Section 5.4.7: a client passes `enterprise` through only for an RP ID its
own policy allows, and an authenticator releases a uniquely identifying
attestation only for an RP ID provisioned into it. So this service asks for
it only where a realm says to:

* **`webauthn.attestationEnterpriseRpIds`** (csv, per realm) is read only
  while `webauthn.attestation` is `enterprise`.
  `webauthn_policy.attestationConveyance(rpId)` — over the static
  `conveyanceFor(settings, listed)` — answers `{ configured, requested,
  downgraded }`: `enterprise` at a listed RP ID (case aside), `direct`
  elsewhere with `downgraded`; any other conveyance as before (a demand for
  trust still asks `direct`). `creationOptions()` sends `requested`, and the
  sign-in step's technical fold (`authn.ts`'s two facts builders) shows it.
* **Refused at the write both ways round** (`enterpriseWriteRule()`,
  `STS-AUTHN-0500`): `enterprise` with the list empty, and the list emptied
  under `enterprise`. A section's Save posts both fields at once and
  `set-many` checks each against the values in force, so the rule reads its
  companion through the fourth argument `config.addWriteRule()` now hands a
  rule, `beside(key)`, which answers the value POSTED BESIDE IT while
  `config.withWriteBatch()` holds the post — `admin_actions.ts`'s
  `set-many` wraps both its check loop and its write loop (`setOverride()`
  re-checks each write). A value from the environment or a file is read as
  it is: every ceremony asks `direct` and says so.
* **What the ceremony asked is recomputed at the finish**, not stored with
  the pending ceremony: every door redraws its options from the settings at
  each draw, and the doors keep pending records of different shapes.
  `webauthn_attestation.ts`'s `conveyanceOf()` finds the listed RP ID whose
  SHA-256 is the authenticator data's `rpIdHash` (already held to the
  ceremony's RP ID by `verifyRegistration()`) and asks `conveyanceFor()`
  — the same answer the browser was sent unless a setting changed while the
  ceremony was in flight. The record carries `conveyance` and
  `enterpriseDowngraded`.
* **The device serial (#532) is read only when `conveyance` is
  `enterprise`.** A serial in a statement nobody asked for that way binds
  nobody; with the passkey policy's `enterpriseSerialAttribute` set, such a
  key names no serial and is refused (`STS-AUTHN-0321`).
* **The ceremony row** (`webauthn_ceremonies.ts`): folded into the
  attestation part of the row's `authenticator` detail rather than a field
  of its own (`audit.js` keeps the first twelve and drops the rest) —
  `attestationText()` leads with `enterprise not listed, asked direct`
  where the record says `enterpriseDowngraded`. **That cap had been
  dropping `attestation` itself on every row** since `capabilities` became
  the thirteenth field. #1114 first moved the capabilities onto `client`
  after a `|`; #1108 folded the row differently at the same time, and the
  two were reconciled into #1108's shape (*Every ceremony leaves a row*,
  below): `client` plain, `capabilities` its own field, and `unfold()`
  reading a row written either way. Only a door that
  passes the record has it, which every door does for a registration that
  completed; a registration refused before its attestation was assessed (a
  browser that gave up, a failed section 7.1 check) has no record, and its
  row does not say what was asked.

`tests/webauthn_enterprise_attestation.js` holds it.

## WHAT AN ATTESTATION IS SIGNED WITH (#941, 2026-10-23)

The attestation record a key carries gains `algorithms`: the statement's
own signature algorithm by its COSE name, every x5c certificate's leaf
first, the anchor a trusted path reached, a compound statement's members,
and `postQuantum` — true only with at least one certificate and every
signature post-quantum. `webauthn_attestation.ts`'s header argues the
fields; what this directory needs is where they come from and go:

* **Read off the statement as it arrived** (`algorithmsOf()`), in
  `assess()` before any branch, so even the policy `off` records them —
  as the authenticator's claim, beside `verified: false`. The anchor is
  added once `trustOf()` reached one (it now answers `anchorDer`).
  A certificate is named by `pki.attestationSignatureAlgorithm()`, which
  says what its ISSUER signed it with.
* **One reader**: `recordedAlgorithms()` (and
  `credentials.attestationAlgorithms()` over it) — what the console's key
  row, `GET /admin-api/users` and the passkey policy's
  `attestation-algorithm` facts read. A key from before #941 answers
  `recorded: false`.
* **Enforced by the passkey policy's `attestationAlgorithms`**
  (`common/CLAUDE.md` 3ch): at registration in `credentials.addKey()`
  (`STS-AUTHN-0411`), at sign-in by `signInVerdict()` only while
  `enforceAttestationAtSignIn` holds sign-ins to the rules
  (`STS-AUTHN-0412`, marked and signalled once as 0316 is, in
  `attestationAtSignIn()`). Set, the row demands trust
  (`webauthn_policy.attestationSettings()`), so `demandedBy()` names it.

`tests/passkey_attestation_algorithm.js` holds it over an ML-DSA chain
made at run time with the service's own post-quantum certificate encoder,
and (section G, #1114) holds the credential's algorithm and the
attestation's apart: an ML-DSA-65 credential under a classical leaf, and an
ES256 credential under an ML-DSA chain. **No real post-quantum
authenticator's attestation has been tested**;
`tests/webauthn_captured_replay.js` replays one once a capture is dropped
into `tests/fixtures/webauthn-captured/` (`tests/CLAUDE.md`, *Captured
WebAuthn registrations*).

## EVERY CEREMONY LEAVES A ROW (#943, 2026-10-23)

`webauthn_ceremonies.ts` writes `webauthn.ceremony` (its header lists the
twelve detail fields, which are what a realm-wide report reads) at:

* **the passkey step** — `noteStepCeremony()`, at the browser's refusal,
  the RP ID, enrolment switched off, a check that threw, and
  `finishWebauthn()`. The parsed credential rides on `body.posted`;
  `body` is typed `any` for it.
* **the usernameless sign-in** — `passkeySignIn()` keeps what it learns
  (credential, owner, key, algorithm) in `passkeyCeremonies`, a WeakMap by
  response, and `passkeyRefused()` — the one refusal funnel — writes the
  row; the completed one is written just before `startSession()`.
* **`/portal/keys` and an activation link** — `credentials.confirmKeyEnrolment()`,
  reading the pending enrolment's lane BEFORE the check drops it
  (`opts.door` names `activation`).
* **the device link** (#1108) — `device_enrolment.finishLink()` wraps the
  check (`checkLink()`) and writes the row, door `device-link`, reading the
  challenge row's `issuedAt` and named credential BEFORE the check spends
  the challenge.

**THE APPLICATION AND THE DURATION (#1108), AND THE FOLD THAT MADE ROOM.**
Each door hands `record()` the application in play (the pending sign-in's
`application`; '' at `/portal/keys`, an activation link, a device link and
an administrator's enrolment) and the instant its pending ceremony's
options were issued, and `durationMs` is measured from that, on the
server: the step's `optionsAt` (stamped by `mfaWebauthnOptions()`), the
screen's `passkeyChallengeAt` (`passkeyChallengeFor()`), a pending
enrolment's `issuedAt`, an upgrade's `issuedAt` then `upgrade.provenAt`,
a device challenge's `issuedAt`. **The row was already thirteen fields**
(`capabilities` beside `attestation`), so `audit.js`'s cap of twelve had
been dropping `attestation`. Two more fit without losing anything:
`attachment`, `transports` and `attestation` are folded into
`authenticator` (`a|t|attestation`, none of which can hold a `|`), and
`postQuantum`, a function of `algorithm`, is no longer stored.
`webauthn_ceremonies.unfold()` reads both shapes back, and `/report`'s
ceremony source (#1107) reads through it.

**The browser's error name comes through the ceremony's own endpoint**: both
scripts already posted `{ error: e.name, message }` as the credential, so
no report endpoint was added. Only an allow-listed DOMException name is
kept, never the message. **The rows are `summarised`** — the request's
HTTP call row writes the one log line a refusal earns — so no line per
attempt. **The mismatch** is asked in `startSessionHere()` after the
passkey policy let the key through (`noteAlgorithmMismatch()`): a
classical key from a person who holds an ML-DSA one, where post-quantum
was not required. `tests/webauthn_ceremony_log.js` holds it.

## `/authn/password-change`: A FORCED PASSWORD CHANGE AT THE SIGN-IN SCREEN (2026-09-13)

**`pwdReset: TRUE` on a person's entry means the password must be changed
before it can be used.** The attribute comes from
draft-behera-ldap-password-policy, and the bootstrap administrator is its first
writer (`admin-ui/CLAUDE.md`, 8a). `common/credentials.ts` reads and writes it
through two functions on the directory's credentials slot:
`passwordResetRequired()` and `setPasswordResetRequired()`.

**Only the sign-in screen can clear it.** The rules:

* **The screen verifies with `allowPasswordReset: true`.** If the password was
  right and `pwdReset` is set, it mints a step in `pendingPasswordChange`, a
  per-realm persisted store. It then draws the change form instead of starting
  a session. The step id rides as `change_id` and `?change=`. A missing,
  expired or spent id is `STS-AUTHN-0144`.
* **Every other door that verifies a password refuses the account**: the
  password grant, LDAP bind, WS-Trust, SCIM Basic and the rest.
  `resetRefusal()` returns `STS-AUTHN-0142` with reason
  `password-reset-required`. It acts only on a `verified` answer, which is
  product mode's. **In development nothing is verified, so no door refuses**,
  and the forced change happens at the sign-in screen only.
* **The new password goes through `setPassword()`**, so the password policy and
  its history apply. A refusal redraws the form and names the rule it broke
  (`STS-AUTHN-0146`, like a mismatch or an empty field). `invalid` is refused
  in every mode: it is the one password development mode treats as wrong, so
  choosing it would lock the account out.
* **On success**: `pwdReset` is cleared (`STS-AUTHN-0143` warns if that write
  fails, and the sign-in still goes on), then the `authn.password.changed`
  audit row is written. After that, `finishPasswordSignIn()` runs the same tail
  the password step would have run, **second factor included**. That tail was
  moved out of the login POST handler so that the two could not drift apart.
* **A passwordless sign-in is not asked.** It never presented the password that
  must be changed.

The route is described in `sts_metadata.ts`. `tests/admin_bootstrap.js`
section 7 drives the flow over HTTP in a child process. It checks that the form
is drawn in place of a session, and that a mismatch and the reserved password
are refused. It checks that a good change sets a session cookie, redirects on
to the authorization endpoint and clears the flag, and that the step is spent.
In product mode it checks that a wrong password never reaches the step and that
the policy refuses a weak new password. Section 6 checks the refusal at a door
that cannot ask. **Nothing asserts the audit row or a second factor after the
change.**

## A SECOND FACTOR MAY BE REQUIRED, AND `/authn/mfa-setup` ENROLS ONE (2026-09-13)

`credentials.mfaRequirementFor(username)` answers `{ required, byUser, byRealm }`
— `stsMfaRequired` on the entry, set by **Require MFA** on the person's console
page, or the realm's authentication policy (`requireSecondFactor`). `finishPasswordSignIn()` asks it
after computing `factor`:

* **A passwordless sign-in under the requirement is refused** on the login page
  (`STS-AUTHN-0171`): a key on its own is one factor, `amr ["hwk"]`, and the
  requirement is two.
* **A requirement with no factor held mints a `pendingMfa` step with factor
  `enrol`** and answers its page (`mfaSetupFacts()` since #572) — buttons for an authenticator app and a
  security key, whichever `enrolmentOffered()` finds (`totp.offered()`;
  `webauthnPolicy.offered()` with the `mfa` use allowed, `useAllowed('mfa')`
  since #1135). Offered neither, the
  sign-in is refused naming the settings (`STS-AUTHN-0172`) rather than a
  required factor silently not being asked for.
* **`/authn/mfa-setup`** takes the step id (its acts are `/authn-api`'s since
  #572). `setup/webauthn` hands the step to the passkey page as an ordinary
  `mfa` enrolment; `setup/totp` begins an enrolment, moves the step to
  `enrol-totp`, whose view carries the `otpauth:` URI the browser draws as a
  QR code, and the typed secret; `setup/confirm` confirms the code (rate limited on the `mfa-code` bucket) and
  only then calls `startSession(['pwd','otp'], 'mfa')` and returns to the
  caller. A wrong code keeps the step. Anybody who already holds a factor is
  refused there (`STS-AUTHN-0175`), which is what keeps this door the same
  exception the security-key box's enrol-on-first-use is: **a person holding no
  second factor may add one at sign-in, because there is none an attacker with
  the password could be bypassing.**

**THIS SCREEN IS THE ONLY DOOR THAT CAN ASK FOR IT**, and since #101 the
five that cannot are no longer a gap: they REFUSE the password (the section
below). What it still does not reach is a federated assertion and a TLS client
certificate. **The Kerberos AS exchange is the one other door that CAN ask for a
second factor** (#173, the section below). A session that already
exists is not ended. **The enrolment emits
no CAEP event**, because the signals the request asked for are the ADMIN doors'
(`admin-core/admin_actions.ts`); the portal's own enrolment pages do not emit
either. `tests/admin_credential_controls.js` section 7 drives it over HTTP.

**THE SCREEN'S PASSWORD CHECK RUNS ON LIBUV'S THREAD POOL (#756,
2026-10-20).** `screenAct()` and the password-factor step
(`mfaPasswordAct()`) await `credentials.verifyAsync()` — `verify()`'s answer,
with the scrypt comparison off the request worker's event loop, where it
held the worker about 70 ms a sign-in (a fifth of a worker under a sign-in
load). Both already awaited the rate limit just before, so the await adds no
interleaving. `tests/password_scrypt_off_loop.js` section A.

## THE PASSWORD-ONLY DOORS REFUSE A SECOND-FACTOR PERSON'S PASSWORD, AND APP PASSWORDS ARE WHAT THEY TAKE (2026-09-22, #101)

**This file owns the rule; `common/credentials.ts` implements it** —
`secondFactorRefusal()` beside `resetRefusal()` in `verify()` and
`verifyAsync()` — and each door carries one line pointing here.

* **THE FIVE DOORS**: an LDAP simple bind, a WS-Security UsernameToken, SCIM
  and SSF HTTP Basic, EST Basic. None of their specifications (RFC 4513 section
  5.1.3, the UsernameToken Profile, RFC 7617, RFC 7030 section 3.2.3) defines a
  second factor, so the rule is the ACCOUNT's: NIST SP 800-63B section 4.2 —
  an account bound to two factors is AAL2, and a verifier that accepts one of
  them alone brings it to AAL1. In product (`mode.
  acceptsPasswordAloneFromSecondFactorAccounts()` false) a PERSON who holds an
  authenticator app or an `mfa` key, or of whom one is required
  (`mfaRequirementFor()`), is refused their RIGHT password there
  (`STS-AUTHN-0213`). The entry's KIND decides — `isPerson()` on the
  directory slot, by placement — so an application's secret is untouched.
* **REFUSE BY DEFAULT.** A caller is exempt only by declaring
  `secondFactor: 'asked-next'` (this screen, and the wallet's password-factor
  screen, where the password IS the second factor) or `'session-held'` (the
  portal's password change). A door added tomorrow that says nothing is
  covered. Each of the five passes `door:` beside its `via:`.
* **THE ANSWER IS A WRONG PASSWORD'S, BYTE FOR BYTE**, and it counts against
  every rate limit a wrong password counts against — otherwise it is a
  password oracle. The code rides the verdict to the audit row and the log.
  `tests/protocol/sts_second_factor_doors.js` compares the two answers as
  strings at all five doors.
* **APP PASSWORDS** (`common/app_passwords.ts`, the records in
  `credentials.ts`): generated, shown once, scrypt-hashed on the entry
  (`stsAppPassword`, withheld from every LDAP read), named, scoped to one or
  more of the five doors, looked up by a public four-character id so a
  presented value costs ONE scrypt. Accepted only at a door it names
  (`reason: 'app-password'`, one factor, and the door says so on its
  authentication row); **never at this screen**, whose call passes no `door`
  — `STS-AUTHN-0214` wherever it is out of scope. Refused on a disabled
  account (that check comes first); untouched by a password reset (it is not
  derived from the password); last use written at most once a minute. Made on
  `/portal/app-passwords` behind a full sign-in, or by an administrator on
  `/admin/users` and `POST /admin-api/users/create-app-password`; revoked on
  the same pages; each make and revoke a CAEP `credential-change`.
* **`authn.passwordAloneDoors`** is the documented weaker option: a listed door
  accepts the password alone, at one factor, and the log says so each time.
* **No `password || OTP` concatenation** (rcbj, #101): ambiguous to parse, it
  spends a TOTP step per connection a pooled client cannot manage, and no
  specification describes it. **The Kerberos AS-REQ is not one of the five** —
  the KDC derives keys from the password and never calls `verify()` — and it
  has its own answer, below.

## THE KERBEROS AS EXCHANGE: A SIXTH PASSWORD DOOR, AND THE ONE THAT CAN ASK (2026-09-22, #173)

**The same account rule, a different answer, because Kerberos standardised a
second factor.** `common/credentials.ts`'s `secondFactorDemand()` — the question
`secondFactorRefusal()` asks, answered on its own — decides who is a two-factor
account at the KDC too (`kerberos/krb5_person_keys.ts` asks it through the
principal database's key source), so the two cannot disagree. In product
(`mode.issuesTicketsOnPasswordAlone()` false) an AS-REQ proving the password
alone is refused `KDC_ERR_POLICY` (`STS-KRB-0135`) — and, unlike the five
doors' answer, that is NOT a wrong password's: the refusal comes only AFTER the
password verified, so somebody without it gets `KDC_ERR_PREAUTH_FAILED` and
learns nothing, and somebody with it learns what this screen tells them by
asking for the code next. The e-text says how to get a ticket instead:

* **RFC 6113 FAST** armored by the client host's own TGT, carrying **RFC 6560
  OTP pre-authentication**: the password as the PIN and the authenticator code,
  both checked in one exchange (`kerberos/krb5_fast.ts`). **THE CODE IS SPENT
  WHERE THIS SCREEN SPENDS IT** — `verifyTotpAsync()` and the `authn.totp-step`
  counter — so one code cannot be used at `/authn/totp` and at the KDC, in
  either order (`tests/kerberos_fast_otp.js`, and over the wire the portal's
  confirmation code refused at the KDC).
* **An app password is not accepted by the KDC**: it never derives a Kerberos
  key, so as a PIN or a PA-ENC-TIMESTAMP it is a wrong password.
* **The ticket carries the RFC 8129 indicator `otp`**, and `/authn/spnego`
  (`kerberos/spnego_authn.ts`) turns it into `amr ["pwd","otp"]`, `acr "mfa"` —
  the claims this screen makes after `/authn/totp`. The SPNEGO button is still
  withheld from a request that demanded two factors: whether a ticket carries
  the indicator is not known until it is presented.
* **A security key over Kerberos is PKINIT (#179)**, not built: a person whose
  only second factor is a key cannot get a ticket in product.

## SEVERAL NODES: A SIGN-OUT HOLDS, AND TWO COPIES OF A SESSION MERGE (2026-09-14, #46 section 3)

`sessions` is declared `realms.map({ persist: 'authn.sessions', tombstone: true,
mergeRow: mergeSessionRows })`, and `persistence/CLAUDE.md` (*Several nodes
writing one row*) carries the mechanism. What is this file's is the rule
`mergeSessionRows()` applies to two copies of one live session, because every
one of the failures it answers was a node writing its copy back:

* **the copy further along is the base** — a chosen session over an arrival
  (`chosen: false`), then the later `authTime`, then the later handle rotation,
  then the later hosted-surface renewal — so a stale arrival copy touched by
  `touchArrivalSession()` cannot undo a sign-in another node made;
* **`lastSeenAt` is the later of the two**, and `expires` too only when both are
  the same sign-in: an arrival's ten-minute slide must not land on the session
  it became;
* **the relying-party lists are unions** — `oidcClients` (earliest `first`,
  latest `last`, larger `count`), `wsfedRealms`, `saml2ServiceProviders`,
  `saml11RelyingParties`, and `relyingParties` and `events` by value — because a
  client missing from the list never gets its front-channel logout iframe.

An ended session leaves a tombstone, so `noteSessionUsed()` or
`touchArrivalSession()` on a node a moment behind cannot bring it back; the
copy is dropped there instead (`STS-STORE-0054`). What this does NOT do is make
two nodes that each END one session emit one event — that is Shared Signals'
row (`ssf.delivery`), and the next section.

**A merge only helps a list that reached the store, and until 2026-09-14 none
of the four did on its own.** Each protocol records the party ON the session
object — `saml2_sso.ts`, `saml11_sso.ts`, `wsfed.ts`, and
`frontchannel_logout.js`'s `noteClient()` — and `sessions` journals a `set()`,
never an edit to an object it holds, so the list was written only if something
re-set the row later (with no idle timeout, nothing did). Identity-provider
initiated SAML logout on the node that had not issued the response offered no
LogoutRequest (`sts_saml_encryption`, the suite's `cluster` mode). Each now
calls **`noteSessionChanged(session)`** right after its edit: it re-sets the
row by id, **merges** with `mergeSessionRows()` when replication has replaced
the stored object meanwhile, and **refuses to write a session that is no longer
there**, so it cannot resurrect one ended in between. **With the session
window on, a read that FAILED is neither (#695, from #350; rcbj's
decision)**: until #695 it re-set the caller's whole session, which the
store's tombstone kept from reviving a stored session but which put an
ended one back in the realm map until eviction. Now it merges only
`backsConsole`, and only onto a row this process already holds in the realm
map; with none held it sets nothing (said at debug). The cost: a parent held
nowhere, read while the store fails, does not record `backsConsole`, a flag
no decision reads. `tests/session_window.js`, `noteChangedCase()`.
`notePresented()` spends
`firstPresentationIsTheSignIn` through it too. **So does a REMOVAL**: the
sign-out's `oidc-rp` row always called it after forgetting a client, and the
`wsfed-rp` and `saml2-sp` rows (`logout/logout.ts`) did not until 2026-11-15
(found by #444's D12), so a realm or service provider forgotten on one node
stayed on the stored row — on every other node, and after a restart.
`tests/logout_api.js` 6j. An in-place edit of a session anywhere else owes
the same call; `tests/cluster_node_state_sharing.js` holds
the four call sites to it.

## SEVERAL NODES: A SESSION'S END IS REPORTED ONCE (2026-09-14, #46 section 6)

Every process ran the sweep over its own copy until 2026-09-22 (it is one
scheduler job now), and `sessionOf()` expires a
session wherever it is next presented, so two processes — a container's
workers, or two containers — found the same expired session and each wrote
`session.end` and emitted CAEP `session-revoked`. A sweep led by one elected
node would have fixed the timer and not the lazy lookup, and not a container's
own workers; **a claim fixes all three**. `sessionEndOnce(id, emit, onLost)`:

* **The delete stays synchronous and local.** A process that noticed the end
  stops honouring the session at once, whatever the store says.
* **The report goes out once.** `reportExpiry()` (from `expireSession()`) and
  `reportSignOut()` (from `dropSession()`) run only for the process that wins
  `authn.session-end` on the realm and session id (one hour). An explicit
  sign-out takes the same claim, so a sign-out racing the sweep on another node
  reports one end; the loser writes its sign-out as `refused`
  (`STS-AUTHN-0191`, `reportSignOutAlreadyEnded()`) with no event. A sign-out
  that found no session claims nothing and is recorded as it always was.
* **No shared claim store means one process, and `emit` runs inline** — the
  audit row is written before the function returns, exactly as before.
* **A store that cannot be asked REPORTS ANYWAY** (`STS-AUTHN-0192`) — the
  opposite of `cluster_claims.js`'s fail-closed rule, on purpose: that rule is
  for a value that must not be accepted twice, and this is a notice that must
  not be lost. A duplicate `session-revoked` is an idempotent repeat at a
  receiver; a missing one leaves it trusting an ended session.

On a shared store the report is therefore a claim's round trip after the
delete, not before the function returns. `tests/cluster_signout_signals.js`
section 3 holds it: two ends of one session with a shared stub store report
once (with the losing row coded), the same without one report twice (the
control), and an unreachable store still reports.

**THE BACK-CHANNEL LOGOUT TOKENS RIDE THE SAME CLAIM (2026-09-17, #36).**
`dropSession()` asks `oauth-oidc/backchannel_logout.ts` to PLAN a delivery for
every OIDC relying party on the session that registered a
`backchannel_logout_uri` — synchronously, before the claim, so the door's
answer can list them as `pending` — and the `emit` that `sessionEndOnce()`
lets out DISPATCHES them. It is the reason a Logout Token reaches a relying
party from every door, `wsignout1.0` and SAML Single Logout included: this
function is the one they share. The require is LAZY, like
`frontchannel_logout.ts`'s require of this module, and is caught — a delivery
that cannot be planned never stops a sign-out.

**AND `expireSession()` PLANS THEM TOO, SINCE THE FOLLOW-UP THE SAME DAY.** It
read *an expiry sends no Logout Token, by decision* until then; the decision
was reversed (`oauth-oidc/CLAUDE.md`, 3aq) and is now
`oauth2.backchannelLogoutOnExpiry`, on by default. The plan and the dispatch
sit either side of the same claim, so an expiry noticed on two nodes sends
once. **Front-channel logout still cannot follow an expiry** — it is an iframe
and there is no browser on a sign-out page — which is the asymmetry that made
the two triggers different in the first place.

**WHAT A LOST OR REJECTED CLAIM DOES TO THE PLANNED ROWS IS NOTHING, AND THAT
IS THE POINT OF THE FOLLOW-UP.** A delivery is a row in a persisted, replicated
store whose id is derived from the session and the client, so the loser of the
claim planned the SAME rows the winner did and has nothing to hand off — the
old `abandon()`/`elsewhere` state is gone. A row nobody dispatched (the claim
was rejected, or only the loser's copy of the session named that client) is
picked up by the next sweep in any process, and each ATTEMPT is claimed
separately, so "sent once" holds even where `authn.session-end` could not be
asked.

## `forceKey`: A SIGN-IN THAT DEMANDS A SECURITY KEY (2026-09-17, #36 follow-up)

`forceMfa` has been on the pending record since RFC 9470: a caller that was
told two factors are required takes the opt-out away. It could not say WHICH
second factor, and that made one demand unanswerable — a WS-Federation
`wauth` asking for a HardwareToken forced `forceMfa`, under which the
passwordless box is DISABLED, so the only way through the screen was a key as a
second factor and a one-time code walked through it only to be refused on the
way back.

**`forceKey` is the second flag, and `oauth-oidc/step_up.ts` names the
combinations** (`screenDemand()`, `screenDemandFor()`) rather than a second
mechanism being invented per protocol:

| | what the screen offers |
|---|---|
| `forceMfa` | a password and ANY second factor — unchanged |
| `forceKey` | a security key ALONE (passwordless) or AFTER a password, and nothing else |
| both | a password AND a key — what the RFC 8176 aliases `hwk`, `phr` and `phrh` ask for at the authorization endpoint |

Under `forceKey` the screen ticks and disables the second-factor box, leaves
the passwordless box ENABLED and says why; the Kerberos and wallet buttons are
withheld with their own sentence (a ticket claims what its flags claim and a
presentation proves one key, neither of which is a security key); the
second-factor step is the KEY whatever the person is configured for; and
`/authn/totp` and `/authn/backup-code` REFUSE the step (`STS-AUTHN-0204`) —
the links to them are not drawn, and a link that is not drawn is still a URL.

**THE ONE REFUSAL WORTH ARGUING is a person who holds a second factor and no
key.** They are told to add one at `/portal/keys` rather than handed the
enrolling ceremony: the security-key page enrols on first use, so anybody who
knew that person's password could otherwise register a brand new authenticator
and be signed in — which is the bypass `finishPasswordSignIn()` already argues
about the checkbox, met again one demand along. Somebody who holds NO second
factor still enrols one here, as they always did.

## IN PRODUCT THE SIGN-IN SCREEN ENROLS NO PRIMARY KEY (2026-09-21)

(Since #1135 a key has no role, so read "primary key" below as "a key, at
the passwordless path": what is refused is the enrolment there, for a person
who holds no key at all.)

**The passwordless path was an account takeover in product mode.** The box
reads no password, and `webauthnPage()` answers somebody holding no `primary`
key with the ENROL ceremony. The only product-mode check on that path was
`knownUser()` at the registration, which asks whether the name EXISTS — the
guard against creating a person, not against claiming one. So anybody who knew
a username could register their own authenticator as that person's primary
credential, be signed in, and keep the key. Development's "the first person to
claim a name gets it" had been carried into product unchanged.

`mode.enrolsKeysOnFirstUse()` is the switch. In product the sign-in handler
refuses a passwordless sign-in for somebody holding no primary key BEFORE a step
is minted (`STS-AUTHN-0206`), with the same sentence whether or not the name
exists, so the refusal enumerates nobody; and the registration branch refuses a
passwordless enrolment as well, for a step minted on the other side of a mode
change. A primary key is added where the person has already proved who they
are: `/portal/keys` behind a session, an activation link, or an operator. The
SECOND-factor enrolment at this screen is untouched — it comes after a password
product verified, and only for somebody holding no second factor, which the
section above argues. The screen's own sentence about what it checks now reads
the mode too. `tests/passkey_first_use_product.js` holds both modes with a real
ceremony — and its first run found that `finishWebauthn()` read
`verdict.failed.join()` off a policy refusal that carries only a `why`, so this
refusal AND the older one beside it (`STS-AUTHN-0024`, product enrolling for
somebody who does not exist) had always answered 500. It falls back to the
`why` now.

### The refusal no longer says so: the decoy step (ASVS 5.0.0 6.3.8, 2026-11-30)

**rcbj approved the design.** The refusal before any ceremony told a
stranger which names hold a passkey, since a holder got the assertion. The
takeover protection is unchanged — nothing is enrolled there in product —
but what the browser sees is now an ASSERTION for every name:

* **`beginDecoyPasskeyStep()`** mints, for a name holding no passkey (or
  nobody's), a passwordless step like a holder's, `decoy: true`, after the
  same directory reads (their answers dropped); `STS-AUTHN-0206` is logged.
  The holder's risk assessment and issuance policy are not asked for it.
  **WHAT THE STEP STILL TELLS APART**, and it is the ANSWER, not only the
  time: a holder refused before the ceremony (disabled, a second factor
  required, no post-quantum or `phrh` key); a holder's sign-in that risk
  refuses or steps up, the issuance policy refuses (a role), or a demand
  for a security key reroutes, where a decoy goes to the ceremony; and,
  with `aggregateDevices` off, a holder of two or more passkeys is shown a
  choice naming them where a decoy lists one id.
* **`decoyPasskeys()`** gives the step's `allowCredentials`: one, or two in
  one name of four (always one where `aggregateDevices` is off, since two
  would be a choice by name), each 16, 20, 32 or 64 bytes, from
  `keystore.keyedDigest('passkey-decoy', realm \n name \n …)` — the
  never-rotated blind-index key, so the list is stable for the name — or,
  with no digest key, an HMAC through `common/crypto.js` under a key the
  process drew. `webauthnFacts()` draws them and never refuses a decoy on
  post-quantum or `phrh` grounds.
* **`mfaWebauthnAct()` refuses whatever comes back**: a declined ceremony
  as a holder's is refused (`webauthnError`, code `0206` instead of
  `0022`), an assertion with `genericPasskeyRefusal()`, code `0206`.
* **A holder's assertion that does not verify gets that same sentence**
  (`passkeyFailureIsGeneric()`: the named passwordless step in product) —
  a credential that is not theirs, a refused user handle, a failed
  signature; the real check goes to the log, the ceremony row and the code.
  A failure after a verified signature (counter, attestation rules) still
  names itself: a decoy cannot reach it.
* **A passwordless assertion's options name only the name typed** (no
  display name off the entry) and exclude nothing, so a holder's options
  and a decoy's have the same members.
* **The screen** leads with the usernameless *Sign in with a passkey*, a
  form of its own above the main one (Enter in the username field is still
  Sign In), and draws `authn.login.noPasskeyUsePassword` under the
  passwordless box in product.

**AND A ONE-TIME CODE NEVER FOLLOWS A PASSWORDLESS STEP.** The step used
to carry `alternate`, `email` and `backup` like a second-factor step, so a
holder who also held an app was offered *use a code instead* — whose
finisher builds `amr` on a `pwd` nobody typed, a sign-in on the code alone —
and the links told a stranger what else the person held. `alternate` and
`email` are not minted for a passwordless step in any mode, and
`stepProblem()` and `codeStepOf()` refuse the `totp` page and act for one
(`STS-AUTHN-0638`).

**NOTHING ELSE ANSWERS A PASSWORDLESS STEP DIFFERENTLY (the merger's review
of #2331).** A step in product that would draw a registration — a holder
whose keys cannot answer it, a legacy U2F key alone — is offered decoy ids
(`webauthnFacts()`), and a registration posted against any passwordless
step in product is refused before a verifier runs (`mfaWebauthnAct()`,
`0206`). A wallet never answers one, a holder's or a decoy's
(`finishWithWallet()`, `STS-AUTHN-0640`, before anything else is asked):
it would be the only factor, claimed as a second. `hidesPasskeyHolders()`
in `common/mode.js` is the question the one-sentence refusal asks.

**A RECOVERY CODE MAY, FOR A PERSON WITH NO PASSWORD (rcbj on #2331).**
`backup` is `passwordlessRecoveryOffered()` on every passwordless step —
the realm's answer only, set after `narrowStep()` (whose per-person
narrowing a decoy could not copy) and on the decoy alike — and the
`backup-code` page is drawn for every such step with no counts.
`mfaBackupCodeAct()` refuses a decoy step (`0206`), a person who holds a
password (`STS-AUTHN-0639`: they give the code after it) and a person the
passkey policy refuses the recovery-code door, before any code is compared
(`recoveryCodeCost()` pays a set's scrypt comparisons anyway), each with
`genericPasskeyRefusal()`; a wrong code is refused the same way at a
passwordless step. **The same work whatever is typed**: a refusal before
any comparison, a malformed code and a person with no set each pay a set's
scrypt comparisons (`recoveryCodeCost()`, a code of the right shape against
a hash nobody holds). **Its own budget**: attempts there are counted under
`recoveryBucketOf()`, a name of their own, so a stranger minting steps for a
name cannot lock that person's codes after their password; the person's own
browser goes past a full identity bucket there as at the sign-in screen
(#1448). A right one from a person with no password is spent and
`finishBackupCode()` starts the session on it ALONE: `amr ["otp"]`,
`acr "1"` — no `pwd`, no `mfa`. It is still a recovery door, so #724's
question decides the session: under `not-weaker` it is the passkey
enrolment step. `tests/passkey_first_use_product.js` holds all of it
(section 8 the recovery code).

## AFTER AN ACCOUNT RECOVERY, A PASSKEY FIRST (#724, 2026-10-19)

**A SECURITY KEY REPORTED LOST IS A RECOVERY OWED (#1955 P1).** The lost-key
act (`common/hardware_tokens.ts`) notes a `lost-key` recovery
(`passkey_policy.ts`'s RECOVERY_DOORS, not self-service) for a person whose
every passkey was on the token, BEFORE it removes them; `holdsPasskey()`
counts such a person as covered while it is pending, and
`setRecoveryPending()` keeps `lost-key` when a later door writes its own.
So the next session a passkey did not answer is held as any recovery's is —
under `not-weaker`, the set-up step below — and a passkey signing them in
clears it. Under `any` nothing is written.

**THE CREDENTIAL'S HARDWARE TOKEN IS ON THE EVENT (#1955 P1)**:
`eventContext()` records `context.credential.hardwareToken` (key, vendor,
model, evidence source, smart card) from the register at the sign-in — a
passkey by its credential id, a certificate by the serial the two
certificate doors now pass — and `common/authn_mechanisms.ts` reads it as
the `attested-hardware` mechanism. A list naming `attested-hardware` draws a
screen with a passkey and, where the realm takes one, the certificate door,
and no password field; nothing is forced.

The design is `common/CLAUDE.md` 3cq; what this module does with it:

* **`startSessionHere()` asks the recovery question** right after the passkey
  rules, for every door but a keyed or unauthenticated one, and only where a
  recovery is pending on the entry or the credential is itself a recovery
  door (`backup-code`, `email-code`, `email-link`). A refusal is a
  `session.refuse` row carrying `STS-AUTHN-0380` or `0381`, and
  `detail.recoveryLimited` for the second.
* **`refusedSession()` turns `recoveryLimited` into the set-up step**
  (`recoveryEnrolment()`) at the sign-in screen's doors, which pass the
  pending record: `factor: 'enrol'`, `proved`, `recovery`, `mfaAllowed:
  ['securityKey']`. `mfaSetupFacts()` says `recovery`, and the page draws
  `authn.mfaSetup.subRecovery` (every base catalog). `webauthnFacts()` draws a
  REGISTRATION for a recovery step whatever keys the person holds, and
  `finishWebauthn()` starts no session for one: `returnToCaller()`, so the
  application asks for a sign-in and the new passkey answers it.
* **That passkey's session clears the recovery** (`recoveryCompleted()`, at
  both of `startSessionHere()`'s successful exits).
* **`narrowStep()` closes the self-service links** (recovery code, emailed
  factor) where the policy refuses them to this person.

## A DISABLED ACCOUNT IS REFUSED AT `startSession()` AND AT EVERY SESSION IT ALREADY HAS (2026-09-17)

`common/account_state.ts` owns the state (`common/CLAUDE.md`, 3at); this module
owns the two places it decides a SESSION.

* **`startSession()` refuses one, FIRST** — before the browser's previous
  session is ended, before the issuance gate (which the sign-in screen skips
  with `gated: true`) and before the "a credential presented again" branch,
  which would otherwise TOUCH a SCIM or SPIFFE caller's row rather than refuse
  it. It answers `null`, as the gate's refusal does, and writes a
  `session.refuse` row coded `STS-AUTHN-0201`. **Every door that makes a
  session reaches this line**: the sign-in screen, its three second-factor
  steps and the enrolment step, federation, SPNEGO, `GET /tls/sign-in`, the
  OID4VP wallet door, WS-Trust, and the keyed API callers. An UNAUTHENTICATED
  session names nobody's account and is not asked.
* **`sessionOf()` ends a session whose account was disabled** since it was
  made, through `dropSession()` — so it gets the audit row, CAEP and the
  back-channel Logout Tokens a sign-out gets. Disabling ends every session at
  once; this is the second half, for a session that act could not reach (a lock
  written by an `ldapmodify` on a node whose copy of the session it did not
  hold).
* **`sessionOf()` ends a session whose person was DELETED** (#241,
  2026-09-26), through `dropSession()`, for a session a delete could not reach
  at once — above all one made on another node. It asks the SUBJECT
  (`sessionAccountGone()`: a `urn:uuid:` that names no entry), not the name, so
  a person made again under the same name does not keep the deleted one's
  session. A session with no such subject (keyed callers, the anonymous
  principal, a process with no directory) is never "gone".
* **The screens answer "Authentication failed"**, the same sentence a wrong
  password gets, for the account-enumeration reason `credentials.verify()`'s
  callers give — and `finishPasswordSignIn()` asks BEFORE any ceremony, so a
  disabled person is not walked through a WebAuthn enrolment whose result would
  be refused.

## SEVERAL NODES: THE THREE SECOND-FACTOR DOORS SPEND IN THE STORE (2026-09-14, #46)

`POST /authn/totp` and the assertion branch of `POST /authn/webauthn` are
ASYNCHRONOUS now, like `/authn/backup-code` already was, because each spends
its credential in the store before the sign-in stands: a TOTP step through
`credentials.verifyTotpAsync()` (a counter that only goes up), a security-key
assertion through `credentials.spendAssertion()` (its challenge claimed, its
signature counter advanced), and a recovery code inside
`verifyBackupCodeAsync()` (claimed, and the entry made to converge on the
claims). The tails are `finishTotp()` and `finishWebauthn()`, and every refusal
reaches the page it always did, with the check that failed named. The argument
for each is `common/CLAUDE.md`'s *Several nodes* section; what is this file's is
that **a refusal after a verification that passed is still a refusal of the
step, not an error page**, and that a catch sits on each promise because
Express 4 does not look at what a handler returns (`STS-AUTHN-0182`).

## A SIGN-IN AS ONE NAMED PERSON: FEDERATION'S LINKING STEP (#109, 2026-09-22)

`beginAuthentication({ lockedUsername })` mints a pending record whose NAME is
fixed: `federation_sp.ts`'s `link-at-first-sign-in` sends a person here when a
partner named an existing account its subject is not linked to yet, and the
account holder must prove they are that person before the link is made
(`../federation/CLAUDE.md`, *WHICH PEOPLE A PARTNER MAY ASSERT*). Four things
follow, and each is the record deciding rather than the markup:

* **the POST reads the name off the record**, and a typed name is not read at
  all — the screen draws it `readonly` for the person, which is a suggestion to
  a browser and nothing more;
* **no passwordless key** (`STS-AUTHN-0212`) and **no anonymous session**: the
  linking rests on the password, and a key a person could enrol at this very
  screen in development is no proof of anything;
* **a second factor is asked exactly as for anybody** — held, required by the
  account or the realm, enrolled where required and held by none — because
  `finishPasswordSignIn()` is not told this is a linking sign-in; that is the
  point;
* **none of the other doors** (the partner buttons, SPNEGO, the wallet) is drawn.

What comes back is an ordinary local session and a 303 to the pending record's
`returnTo`, `/federation/link/{handle}`, which reads the session's LATEST
authentication event — its `via` is the record's `protocol`, `Federation link` —
to know the sign-in it is shown was made through this screen, as that person,
just now. Development checks no password here any more than anywhere (the
reserved `invalid` is refused); product verifies it.


## THE EMAILED CODE AND THE EMAILED SIGN-IN LINK (#64, 2026-09-23)

`authn/email_factor.ts` answers and checks both, as a FIRST factor (the
sign-in screen's "Email me a sign-in code" / "…link" buttons, the screen's
`email` act since #571) and as a
SECOND (a `pendingMfa` step whose `factor` is `email-code` or `email-link`,
or whose `email` offers one as a way round the factor asked for). This module
declares the three paths and owns the step store; that one registers the three
pages' shells just after this module (their views and acts are `/authn-api`'s
since #573) and reaches the steps only through
`mintMfaStep()`, `saveMfaStep()`, `dropMfaStep()`, `finishEmailSecondFactor()`
and `finishEmailFirstFactor()` — the wallet door's arrangement.

**OFF BY DEFAULT** — the authentication policy's four email rows
(`common/CLAUDE.md` 3bd) — because NIST SP 800-63B-4 section 3.1.3.1 says
email SHALL NOT be used for out-of-band authentication. Where they are on:

- **Only a VERIFIED address is mailed**, and a person holds the emailed SECOND
  factor only by opting in (`common/CLAUDE.md` 3be).
- **As a first factor the page never says whether the account exists**: an
  unknown name, a disabled account or an unverified address gets a DECOY step
  no code can finish, the same page, and no mail.
- **The secret is a scrypt hash on the step**, valid for at most ten minutes,
  spent once for the cluster (a claim on the step and the send), replaced by a
  resend no sooner than `emailResendS`, at most three sends a step; the step
  ENDS after `emailCodeAttempts` wrong ones; `mfa-code`'s rate limits apply.
- **A link finishes only in the browser that started the sign-in** (rcbj's
  D3): the step holds the SHA-256 of a cookie set when the link was sent, and
  the landing page is refused without it. Approving from another device is the
  login-CSRF shape and is not offered. **The landing GET spends nothing**; a
  Continue button sends the token (`/authn-api`, #573). The waiting page asks
  again every few seconds (a `<meta>` refresh until #573, the runtime's poll
  since) and, once the step is spent, says the sign-in went on in the other
  tab.
- **Pages of the sign-in surface since #573** (*The steps after the screen*,
  above): until then there was no script on any of the six pages.
- **`amr ["otp"]`**, the first factor's `amr` plus `otp` and `acr "mfa"` as a
  second (D1, D2); the event's credential kind is `email-code` or
  `email-link`, which the issuance policy is told and `risk_engine` reads: an
  emailed factor meets no risk step-up. `beginSecondFactorAfterWallet()`
  (named for its first caller) runs after an emailed first factor with
  `opts.first: 'email'`, so the email is never the second factor after itself,
  and the password fallback is offered only where the policy accepts a password
  as a second factor.

`startSession()` asks the authentication policy of every door: a mechanism it
does not accept in the role it answered in gets no session (STS-AUTHN-0268,
-0269), held second factors excepted by the contract `totp.enabled` kept.

## WHICH FACTOR COMPLETED A SESSION: `sessionNamesFactor()` (#722, 2026-10-19)

When a credential is removed, `logout/logout.ts`'s `endFactorSessions()` ends
the sessions it signed in (`logout/CLAUDE.md`), and asks THIS module which
those are, because the authentication event is this module's record. A
session is named when ANY of its events — the sign-in or a
re-authentication, never only the latest — has a `context.credential` that
matches:

| Removed | An event names it when |
|---|---|
| a passkey or security key (`webauthn`, with its credential id) | `kind` `webauthn` and `fingerprint` the id's (`credentialFingerprint()`; the id itself is never kept), as the first factor or as a step |
| the authenticator app (`totp`) | `kind` `totp` |
| the recovery codes (`backup-code`) | `kind` `backup-code` |
| the emailed second factor (`email`) | `kind` `email-code` or `email-link` AND an `amr` of more than one method: clearing the second factor leaves a session an emailed link began as the FIRST factor (`amr` `["otp"]`) alone |

`MAX_SESSION_EVENTS` keeps the first event and the latest, so the event that
BEGAN a session is never dropped; only a middle one can be, and reaching a
middle event means holding the session already.

## A REMEMBERED BROWSER, AND THE SECOND FACTOR IT MAY SKIP (#265, 2026-09-26)

The sign-in screen draws a "Remember this browser" checkbox while
`devices.browserDevices` is on. `afterBrowserSignIn()` then does one of four
things once a session has started:
* registers the browser;
* reissues its token one generation on;
* clears a copied cookie;
* clears the cookie of a compromised device.

**The box is drawn ticked once chosen, for the browser session (#3610,
rcbj).** The act says how the box was left (`rememberChoice`: `on`, `off`, or
'' where the screen drew none, which changes nothing), and
`keepChoice()` writes or clears the `sts_remember` session cookie here, after
the session cookie. The view's `rememberChosen` reads this sign-in's last
attempt first, then the cookie. It ticks a box and decides nothing.

It skips the anonymous user and an unauthenticated session. **It is not a
refusal path**: a failure is logged (`STS-DEVICE-0045`), and the sign-in
stands.

**The skip is the last thing `finishPasswordSignIn()` decides.** The second
factor is waived only when all of these hold:
* the factor is the one configured (not forced by `forceMfa` or `forceKey`,
  not a risk step-up);
* the person is not an administrator the authentication policy requires one
  of;
* `browser_devices.skipsSecondFactor()` agrees. That covers:
  * the realm's `rememberedBrowserSkipsSecondFactor`;
  * a readable, current token in the same browser and owned by the person;
  * a client that is not the console, the portal or the debugger;
  * a person holding no console role;
  * risk below MEDIUM;
  * a second factor last given on that browser within `rememberedBrowserDays`.

A skipped sign-in is ONE factor (`amr ["pwd"]`, acr "1") and is audited as
`authn.second-factor.skipped`. The cookie is appended AFTER the session
cookie, because `res.set()` replaces the header.

## THE SESSION BOUND TO A KEY THE BROWSER HOLDS (#725, 2026-10-19; rule 3cr)

`sts_session` is a bearer cookie, and #544 named what that costs: a copied
cookie is the person until the session ends, and the passkey ceremony that
made it is never asked again. `device_bound_sessions.ts` is the relying-party
side of the W3C WebAppSec **Device Bound Session Credentials** draft (Editor's
Draft, 8 September 2026), per realm, **off by default**
(`authn.deviceBoundSessions`). The draft's names are used as it writes them,
and where they differ from #725's wording the draft won; the ticket says
where.

| Step | What happens |
|---|---|
| sign-in | the answer that sets `sts_session` carries `Secure-Session-Registration: (ES256 RS256);path="…/authn/dbsc/register";challenge="…"` — from `startSessionHere()` and `reauthenticateSession()`, only for a chosen, authenticated browser session not yet bound (`deviceBound.offer()`) |
| registration | the browser posts a `dbsc+jwt` proof of its new key over that challenge (`Secure-Session-Response`, the `jwk` in the header); the key goes on the session as `dbsc: { id, alg, jwk, jkt, boundAt, refreshes, refreshedAt }` (and `cookie` with several accounts on), and the answer is the JSON session instructions, the `sts_session_bound` cookie (`sts_session_bound_<id>` with several accounts on — *With device-bound sessions*, above) and a first `Secure-Session-Challenge` |
| use | `sessionOf()` honours a bound session only beside a current bound cookie minted for its binding (`deviceBound.honours()`); `sessionOf(req, true)` skips that, and only the two endpoints pass it |
| refresh | `Sec-Secure-Session-Id`, no proof → **403** with `Secure-Session-Challenge`; a proof of the bound key over a current challenge → a new bound cookie |
| the cookie elsewhere | a refresh signed by another key (or another alg), or replaying a spent challenge, ENDS the session through `logout.endBoundSession()` |

Five things are load-bearing:

* **NOTHING ABOUT A CHALLENGE OR A COOKIE IS STORED.** Both are HMACs under
  the cluster secret `dbsc` over the realm, the session, the DBSC session id
  (the cookie adds the key's thumbprint) and an expiry, so any node accepts
  what another minted the moment it is minted. A bound cookie written to the
  session row instead would be refused by every node replication had not
  reached — a person signed out every ten minutes in cluster mode. The only
  writes are the binding (once) and the refresh count, through
  `noteSessionChanged()`; `mergeSessionRows()` keeps a copy that has a
  binding over one that has none, and the larger count of two copies of one.
* **A CHALLENGE IS SPENT ONCE FOR THE CLUSTER**, `cluster_claims` scope
  `authn.dbsc-challenge`, AFTER the signature verifies (so a wrong key is
  detected whatever it signed) and fail-closed: a store that cannot be asked
  is a 503, which the draft says a browser backs off from without ending its
  session.
* **NO REFUSAL IS A 403.** Section 8.8 reads a 403 as "sign the cached
  challenge and try again", and every other 4xx as "end the DBSC session". A
  refusal on 403 would be a loop; a stale or foreign challenge at refresh is
  therefore the 403 exchange, and a refusal is 400, 401 or 409.
* **WITHOUT ITS BOUND COOKIE A BOUND SESSION IS NOT SIGNED IN — AND NOT
  ENDED.** The browser that holds the key renews the cookie before it sends
  the request (section 10.1), so a request without one is a copied
  `sts_session` or a skipped refresh, and neither is the person's doing. The
  same check gates RE-AUTHENTICATION: `startSessionHere()` appends an event
  to a bound session only for a request that carries its bound cookie, and
  from anywhere else the sign-in is a session of its own.
* **AN UNKNOWN DBSC SESSION ID ENDS ONLY THE BROWSER'S** (`STS-AUTHN-0401`, a
  401). A browser can hold a registration left from a session somebody else's
  sign-in replaced, and it refreshes it with the NEW session's cookie; ending
  the cookie's session for that would sign the newer person out. Only a
  wrong key and a replay end a session.

**Off, nothing is offered and a bound session is an ordinary one again**,
because the refresh endpoint that keeps its cookie alive answers 404 with it.
A browser that does not speak DBSC ignores the header and is unaffected
whatever the setting says. The console's `/admin/sessions` row and the
portal's Overview say whether a session is bound (`deviceBindingOf()`,
`signOnFactsFor().deviceBound`).

**What is not built**, and why: federated sessions (`provider_key` and the
well-known document) and site-scoped sessions, which this service — one
origin per listener — has no use for yet; reading `Secure-Session-Skipped`;
and #725's *a policy row can require binding for an application*.
Registration is asynchronous after the sign-in's answer, so the first
issuance after a sign-in races it, and "required" needs a deferral or
re-prompt design of its own (a decision asked of rcbj on #725).

`tests/device_bound_sessions.js` holds it over HTTP in a child process: no
offer while off, an ES256 registration, the session honoured with its bound
cookie and not without (and not ended), the 403 challenge and a signed
refresh renewing the cookie, a replay and another key each ending the
session, an unknown id leaving it alone, and a browser that never registers
unchanged. **No test drives a real browser's DBSC** (none in the suite's
images ships it enabled), and RS256 proofs are covered only by the shared
verifier.

## Device-bound sessions, four follow-ups (2026-10-25, #743 #742 #741 #740)

The section above is the #725 record. It says federated sessions, site
scope, `Secure-Session-Skipped` and a policy row that can require binding
were not built. #743, #742 and #740 build the last three. #741 does not.

**#743.** A browser that declines or fails registration sends
`Secure-Session-Skipped`, an RFC 9651 list of sf-tokens. The draft names
`unreachable`, `server_error` and `quota_exceeded`; any well-formed token
is recorded, with each one's `session_identifier` (`skippedReasons`,
`skippedIds` on `session.dbsc`). An empty list and an absent header do
nothing. A non-token member, a `session_identifier` that is not an
sf-string, or a value that does not parse, is `STS-AUTHN-0460` on the log
and the audit row, and the session is not marked skipped. A well-formed
skip is not a failure and burns no code. A session that already has a key
is not unbound. `noteSkipped()` runs on the session read, ahead of the
bound-cookie check.

The fact a policy reads is one token, computed from the session rather
than from the setting: `bound` (a key, even after a later skip),
`skipped` (the reason tokens sit beside the fact, not in it), `pending`
(registration was offered and has not completed, been skipped or timed
out), `timedout` (the offer is older than
`authn.deviceBoundIssuanceWaitS`; decided at the read, never stored, no
timer), or `none` (DBSC was not in play for this session). Precedence is
that order. The wait is strict: at the boundary the fact is still
`pending`. The console's user page and the portal's Overview say "binding
skipped" with the reason tokens. The APIs stay language-free; the browser
translates. `pending`, `timedout` and `none` stay the "No" those pages
already drew for a session that is not bound.

**#742.** `authn.deviceBoundIncludeSite`, default `false`, read with
`=== true`. Off, `scope.include_site` is false and the cookie domain is
`cookieDomainAttribute()`, which is what #725 does. On, the instructions
set `include_site` and the cookie's Domain is the registrable domain of
the host that registered: `webauthn.rpId` when that is the host or a
dotted suffix of it, otherwise the last two labels. There is no
public-suffix list, so a name under `co.uk` needs `webauthn.rpId`. An
address, localhost or a single label may still carry `include_site` and
is not given a Domain it did not already have. Sibling hosts under that
domain are excluded by a scope rule (`exclude`, path `/`): the debugger's
public host (`debugger.publicBaseUrl`) and a custom listener's host,
`publicBaseUrl` and extra hostnames, other than the host that registered.
The main listener is this origin and is not excluded. A debugger on the
same host and another port cannot be excluded: cookies are not
port-scoped (RFC 6265), and a scope rule's domain and path cannot name a
port. Realm path prefixes are the same origin and need no site scope. No
`.well-known/device-bound-sessions` document is served. No new timer.

**#741 is not implemented.** The Editor's Draft of 8 September 2026,
read on 2026-10-25, does not give a stable grammar for reusing one
session's key at an RP on another origin. The assessment, with the
sentences that decided it, is in `federation/CLAUDE.md`. The portal and
the console are this origin and do not need a federated session.

**#740.** `deviceBoundRequired` on a passkey profile, default false,
optional on a save. Saving it on while `authn.deviceBoundSessions` is
off is refused (`STS-AUTHN-0461`, recorded, never sent). Saving it off,
or leaving it out, succeeds while the switch is off. An issuance to an
application the profile covers, while the feature is on, waits while the
fact is `pending`: the gate answers `allowed: false` and `deferred: true`,
with no error code, and that hold is not counted as a refusal. `skipped`
and `timedout` are refused (`STS-AUTHN-0462`, recorded, never sent; the
client still sees the issuance denial it already would). `bound` allows.
`none` — registration was never offered — is not refused by this row,
and the feature off does not refuse even when a profile still says
required. The wait is `authn.deviceBoundIssuanceWaitS`, default 60
seconds, minimum 0, read at the issuance. Zero means the wait has already
elapsed. The fact inside `common/issuance_gate.js` is computed there.
That file does not require this module (it kept the parent's Kerberos COPY
closure small until #1280), so the two readings have to stay the same.

## A SESSION HELD FOR A POST-LOGIN ACTIVITY (#1096, 2026-10-28; rule 3ct)

`startSessionHere()` asks `postLogin.dueFor()` LAST of its refusals, so a
held sign-in is one that would otherwise have started. **The session is held,
not started and interrupted**: a live session could be taken straight back to
the application, and a required activity (rcbj: "block the sign-in") would be
one click from skipped.

* **Only the screen's own doors hold** — the eleven `said` objects marked
  `postLoginHold: true`, every door that calls `refusedSession()` with a
  pending record. `refusedSession()` turns `extra.postLogin` into the step
  (`postLoginStep()`, `factor: 'post-login'`, the door's amr/acr/credential
  kept as `held`) on `/authn/post-login`; `finishPostLogin()` starts the held
  session once Register's ceremony verifies or Skip is taken — or holds it
  again for the next activity due (below). A door that cannot draw the step (federation, wallet, SPNEGO,
  certificate, anything outside this file) is NOT interrupted for a
  skippable activity and is REFUSED for a required one (STS-AUTHN-0473).
* **SEVERAL ACTIVITIES ARE ASKED IN TURN (#2009 P1, 2026-11-23).**
  `startSessionHere()` asks `postLogin.nextDue()`, not `dueFor()`:
  never an activity already asked at this sign-in, and at most ONE that may
  be skipped, every required one still asked (rcbj's decision D2 on #2009).
  `finishPostLogin()` starts the held session with `postLoginHold`,
  `postLoginAsked` (this activity added) and `postLoginSkippableAsked`
  rather than `postLoginDone`, so it is held again for the next activity due
  and `refusedSession()` draws that step as it drew this one; with nothing
  more due it starts and returns to the caller. The asked list lives only in
  the server's pending step, so nothing a browser sends can skip one.
  `postLoginDone` is still honoured where a caller sets it.
* **THE ROLES ARE SETTLED BEFORE A POST-LOGIN STEP (`rolesSettled`, #2009 —
  a behaviour change).** The role step (#1072) is asked first, so the
  session `finishPostLogin()` starts carries `rolesSettled` and the role
  question is not asked again. Until #2009 it was, because that session was
  started without `postLoginHold`: a sign-in naming no application ran
  `role_eligibility.requiredFor()` a second time and could be refused
  STS-XACML-0329 after the person had done the activity, and an offer that
  appeared during the step was asked then. Not `rolesDone`, which also
  REPLACES the session's role choice for the application. `roleHeldOf()`
  and `finishRoles()` carry `postLoginAsked` too, so a session the role step
  holds never re-asks an activity. `tests/post_login.js` N drives the chain
  and the offer that appears.
* **A post-login step is answered to no other step's act**
  (`mfaStepFor(id, accepts)`): a code, a recovery code or a wallet posted to
  its id would start the held session without the activity.
* **An upgrade (#1100) is the passkey page twice**: `postLoginAct()` begins
  #939's upgrade and marks the step `upgradeId`; `webauthnFacts()` hands off
  to `upgradeStepFacts()` (the proof's `get`, then the registration's
  `create`, from the pending upgrade) and `mfaWebauthnAct()` to
  `postLoginUpgradeAct()`, which re-begins a dropped upgrade so the page can
  try again. `stepProblem('webauthn')` refuses a step whose upgrade is gone.
* **The step and its view carry no role since #1135** (`step.postLogin.role`
  and `view.postLogin.role` are gone): the activity asks for a post-quantum
  passkey, not one in a role, and the key it makes answers either step as
  the realm allows. The page (`web_authn_mfa.ts`'s `postLogin()`) says why in
  one of four sentences, by reason alone — `authn.postLogin.subNone`,
  `subClassical`, `subUpgrade`, `subAttestation` — where until then each had
  a `…Primary` and a `…Mfa` form.
* **A ceremony the device did not complete (#1105)** sends the person back
  to `/authn/post-login` with `postLogin.failed` (the error NAME) and writes
  `authn.post-login.unsupported` — except where #1103's classical retry is
  the page's next offer.
* **The registration is ML-DSA only with no classical retry** (#939's
  `upgradeAlgorithms()`), in the post-quantum lane where both are on and the
  one lane otherwise; and it is exempt from product mode's "no primary key at
  the sign-in screen" (STS-AUTHN-0206), because the step exists only after a
  complete authentication.
* **The pending step carries `askedBy`** (#1126: `policy`, or the started
  activity that asked), so Skip and done stamp the progress row with the
  source that asked, as the ask did; the asked, skipped and held audit rows
  carry it too. Who may be due is `common/CLAUDE.md` 3ct's — a running
  started activity asks its population even where the policy is off.
* **No protocol test yet**: `tests/post_login.js` drives it over HTTP in
  process; `tests/post_login_started.js` holds #1126's selection.

**An app password at a password-only door needs no second factor, deliberately (rcbj, 2026-11-09).** Those doors cannot ask for one. `mode.requiresSecondFactorOfEveryone()` (#1490) refuses a person's own password there and leaves the app password working; do not extend the requirement to it.

## THE TERMS STEP (#1395, rcbj 2026-12-19)

A person whose recorded acceptance names an older terms or privacy-notice
version than the one required now is asked to accept the new one, on the
role step's pattern (`startSessionHere()`), after the roles and before a
post-login activity. `terms_reacceptance.ts` decides who is due and writes
the lines; this file holds the step.

* **Off by default**: `selfService.reacceptance`, under `selfService.enabled`,
  and each version only while its own requirement is on. A person with NO
  recorded acceptance of a kind is not asked: re-acceptance, not a first
  ask of everybody.
* **Held at the screen's doors only** (`postLoginHold`), `extra.termsAcceptance`
  → `refusedSession()` → `termsStep()` (`factor: 'terms'`, `/authn/terms`).
  **A door that cannot draw it is not refused** (STS-SREG-0046, logged):
  a person who only ever federates would otherwise be shut out for as long
  as the versions differ. That is the opposite of a required post-login
  activity and of a required role, deliberately.
* **The step holds the versions it showed**, and `termsAct()` records them
  through `TermsReacceptance.record()` under the person's
  `RegistrationLock`, re-reading the configuration and the lines: a version
  raised while the page was open writes nothing and redraws the step
  (STS-SREG-0044); one accepted meanwhile in another tab is not written
  twice; a lock not taken or a store refusal keeps the step (409,
  STS-SREG-0045). Decline spends the step, puts the pending sign-in back
  and draws the screen's refusal (STS-SREG-0043).
* **`termsSettled`** rides `finishTerms()`'s session and a post-login
  step's `held`, so the session the step starts is not held for it again;
  `finishTerms()` also carries `rolesSettled` and the role step's choice.
* **`mfaStepFor()` answers a terms step only to `terms` and `any`**, for
  the role step's reason.

`tests/terms_reacceptance.js` drives it over HTTP in a child process.

## THE ROLE STEP (#1072, 2026-11-20; rule 3dg)

A dynamic selectable role is chosen HERE, after every factor and before a
post-login activity, on the post-login hold's pattern (`startSessionHere()`):

* **The screen's box** "Choose roles for this sign-in" is drawn where
  `roleBoxOffered()`: the application's `roles.dynamicSelection` (with
  `appDynamicRoleSelection` overriding it) is on and the realm defines a
  dynamic role. It says nothing about the person. Ticked, it rides as
  `choose_roles` beside `remember_browser` and lands on the pending record
  (`record.chooseRoles`).
* **Held** when `roleOfferFor()` finds a role the person is eligible for and
  the door is the screen's (`postLoginHold`); `refusedSession()` then draws
  the step (`/authn/roles`, factor `roles`) where the box was ticked or a
  `required` role is offered (rcbj's decision 3), and otherwise starts the
  session at once with no role (`finishRoles(…, [])`). A door that cannot
  draw it is refused for a required role (STS-XACML-0329) and otherwise
  starts with none — a door that names no application (the certificate's)
  about the realm-wide required roles (`requiredFor()`).
* **Single sign-on into an application that would require a role**, on a
  session that chose nothing for it, is not answered from the session:
  `roleChoiceOwed()` is the browser protocols' force-login (STS-XACML-0333).
* **The step holds the OFFER** — the server's own list — and `rolesAct()`
  checks the ticked names against it and the policies again
  (`role_selection.ts`'s `validateChoice()`: 0325–0328). `mfaStepFor()`
  answers a role step only to its own act, as a post-login step: a code
  posted to its id would start the held session without the choice.
* **The choice is on the session** — `selectedRoles`, `{ role, application,
  at }` — stamped by `startSessionHere()`'s record, carried through a
  post-login step's `held`, and on a re-authentication REPLACED for that
  application only (`reauthenticateSession()`), which is what the portal's
  "Sign in again" relies on. Nothing is written to the directory.

## Transaction replay protection (#2447)

`authn_transactions.ts` is create, status and revoke for the authn
document. **Since #2491 the sensitive acts are marked too** — every
sign-in and second-factor answer, the passkey step, the app enrolment, the
role choice, the emailed code, the password change, the consent answer, and
sign-out (`signOut`, `chooseSignOutAccount`); `tests/transaction_protection.js`
holds the exact list. `GET /authn-api` adds `transaction` on every
operation row. The binding rules are `common/CLAUDE.md`. The
operation ids are `postAuthnTransactions`,
`postAuthnTransactionsStatus`, `postAuthnTransactionsRevoke`,
`postAuthnTransactionsProbe` and
`postAuthnTransactionsProbeNavigation`. The row stores the operation id
and not the document.

`/authn-api` has no bearer gate. These five operations are cookie and
CSRF, the same `bound()` every act uses, and they declare no scope.
For the five doors `enforce()` runs inside `transactions()`, after
`bound()` and, where the operation has a body, after `bodyOf()`. A bad
CSRF does not redeem. **A marked act redeems in the route wrapper**
(`redeemIfMarked()`, #2491), not in its handler: when the call carries
an identifier, `bound()` and `bodyOf()` run first so neither a foreign
page nor a malformed body consumes it; without one the registry is asked
straight away (`warn` lets it run and audits, `on` refuses) and the
handler's own refusals follow in their usual order. An operation the model
does not mark (`marked()`) runs synchronously, exactly as before. A missing transactions module answers 503 on these five doors
only, not on sign-in. The code is `STS-TXN-0001` on create and
`STS-TXN-0014` otherwise. The body is
`{ ok: false, errors, error, error_description }` through `answerJson`.
`AuthnApi.refuse()` is not used for a registry decision: it forces
`error: invalid_request`. A schema refusal still uses `refuse()`, which
is the existing shape.

**The caller is the browser's sign-on session (#2491).**
`AuthnTransactions.cookieCaller()` reads `authn.cookieSession()` and
returns the session's subject (`urn:iya:sts:arrival` for a browser not
signed in yet) and its `sid`; the library takes a caller's `sid` as the
session column directly, skipping the `jti` lookup, and counts the create
budget per `sid`, so two browsers of one person never share a row or a
budget. Until #2491 `callerOf()` returned an empty subject and every
create here was 403 `STS-TXN-0004`. It is read only after `bound()`, so a
page of another origin never reaches the cookie. GNAP's interaction door
uses the same function. Nothing here reads `Authorization`.

`parametersOf()` adds `Iya-Transaction-ID` after the CSRF header and
before the every-operation headers, and only when `transactions.json`
marks that operation. Create, status and revoke are unmarked, so they
do not get the header. The probes declare `X-CSRF-Token` in the model.
The decorator adds the transaction header.

`send()` in `web_authn.ts` loads the index once, through `publicJson`
rather than `send()`, and asks for an identifier and sends the header for
every call that index marks. The helper matches a path template when
the index still has `{id}` and the call has already replaced it.

`role_selection.ts` is the other half: `selectedFor()`, the reader
`roles.js`'s selection slot calls at every issuance, re-asking each chosen
role's policy (`roles.selection.dropped` where it no longer permits) and
answering nothing for an ended, expired or somebody else's session — which
is also what an `offline_access` refresh token outliving its session gets.
`tests/role_selection.js` holds both halves.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`AuthnProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## Writing a session back after a sign-out (#1590, 2026-12-16)

**A function that sets a session has read it in the same turn.** One that
took a session from its caller, awaited, and set it would put back a session
signed out meanwhile at another node, in this process, until the save met the
tombstone. Every `sessions.set()` in `authn.ts` was read for it: step-up and
the federated sign-in await BEFORE `startSession()`, which looks the session
up again and does not await; `backdateAuthentication()` runs on the line
after it; and a touch held by the session window goes with its slot when the
session ends. A caller that does hold one across an await writes through
`noteSessionChanged()`, which asks whether the session is still there.

## An application's name is a reserved username (2026-12-23)

`namesAnApplication()` in `registration.ts` treats one as taken: a person of
that name is read as the application's service account (#221) at the doors that
take a name and a password. An administrator may still create one.

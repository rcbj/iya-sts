# mgmt-api/

**The Management API and Admin Console API OpenAPI documents are written in
`models/api/management.tsp` and `console.tsp` since #1390**, and `response_models*.ts`
and the schemas in `admin_api_spec.ts` are gone. A route row keeps the path, the
handler, what it mirrors and its parameters; `AdminApiSpec.named()` gives it the
summary and the request-body schema from the model when the table is built. To change
an operation or a schema, edit the `.tsp`.

**A row's handler is typed by its operation in the model (#1579).** The table
and every table it spreads are `IyaApi.AdminRow[]`; a new row of actions goes
through `ApiRows.actions()` (`common/api_rows.ts`), so its handler is typed by
its actions' operations, and a handler names no parameter type of its own,
which would opt it out. `models/CLAUDE.md` (*The API types type the handlers*)
argues it and `tests/model_api_handlers.js` holds it.

The management API at `/admin-api`, its generated OpenAPI document, and the
browser-side explorer.

| File | What it is |
|---|---|
| `admin_api.ts` | The table of operations. Every one that CHANGES something calls an action in `../admin-core/admin_actions.ts`; every one that READS calls a view in `../admin-core/admin_views.ts`, bar the four console-structure functions still on `../admin-ui/admin.ts` (table below). **It said "every one calls a function in `../admin-ui/admin.ts`" until 2026-09-12**, which was true for as long as this file existed — see *THE DECISIONS MOVED OUT OF THE CONSOLE* below. |
| `admin_api_spec.ts` | The OpenAPI document, GENERATED from that table. |
| `admin_api_docs.ts` | The explorer's stylesheet, its script (read off disk) and the body `admin-ui/api_explorer.ts` draws inside the console. It registers no route; it served `/admin-api/docs` until 2026-09-09. |
| `admin_api_explorer.js` | **BROWSER code.** Not a node module — read off disk by `admin_api_docs.ts` and served verbatim. Its own header says so at length. |

`admin_api_docs.ts` reads its sibling with `path.join(__dirname,
'admin_api_explorer.js')`, which is why the two moved together and why nothing
about that line had to change.

7. **`admin_api.ts` must stay after `admin.js`, and the rule it carries is about
   the FUTURE rather than about load order.** The plain dependency first: it
   requires that module for the four console-structure functions listed under
   *THE DECISIONS MOVED OUT OF THE CONSOLE* below, so it must come after it.
   Nothing else about its position matters — it registers no wildcard and
   collides with no path.

   **`/admin/delegation` is the second page here with no form on it and it is
   the case that shows what the rule actually asks for.** It arrived with `GET
   /admin-api/delegation` and nothing else, and that is rule 7 HOLDING rather
   than being waived: everything that page shows is an observation (an act
   happened or it did not) or somebody else's configuration (the Kerberos
   principal database, which nothing in this service can set). There is no
   control, so there is no operation to mirror. The audit log was the first such
   page and its own paragraph below argues the same thing from the other
   direction — that a clear button would be a control nobody should have.

   The rule that does matter is **a control added to `/admin` gets an operation
   on `/admin-api` in the same commit** — `/admin/users` grew its first form
   (create a person in the directory) and `POST /admin-api/users/:action` with
   its one `create` action arrived with it. `set-pseudonyms` (#644) is one of
   those actions: add or remove one sign-in name, and the console's Contact
   sub-tab is its form — a CONTROL, which is why a page with no
   form on it needs only its GET. Not eventually, and not when somebody
   asks: an API that covers eight of nine controls is worse than one that covers
   none, because the ninth is found by a caller who has already written the code
   that assumed it. A page with no form on it still needs its GET —
   `/admin-api/audit` is the one, and it is the audit page having nothing to
   change rather than an operation nobody got round to. `/admin/users` USED to
   be a second such page and no longer is.

   Two things make that cheap rather than a matter of discipline, and one thing
   cannot be made cheap at all:

   * **The API decides nothing.** Every POST calls the SAME action function the
     console's form posts to — `tokenAction`, `usersAction`, `claimsAction`,
     `vcAction`, `vpConfigAction` — with `action` taken from the URL instead of from a hidden
     input, and every GET calls the same JSON view the page's `?format=json`
     answers. Those views became functions (`metricsJson`, `tokensView`,
     `claimsJson`, `samlAttributesJson`, `vcJson`, `vpConfigJson` and the
     rest — in `admin.js` first, in `admin-core/admin_views.ts` since
     2026-09-12, and the actions in `admin-core/admin_actions.ts`) for exactly
     this reason: they used to be built
     inline in the route handlers, which was fine while there was one caller. So
     adding an action to a console switch is most of adding it here, and what
     remains is one row of `admin_api.ts`'s table.

     **TWO RESOURCES CAN SHARE ONE ACTION FUNCTION, and the claim sets are the
     case.** `/admin-api/claims/:action` and `/admin-api/saml-attributes/:action`
     both call `claimsAction`, differing only in the third argument — the set ids
     that door carries, `stats.JWT_CLAIM_SET_IDS` or `stats.SAML_CLAIM_SET_IDS`,
     which is exactly what the console controls pass.
     The SAML resource feeds the Custom SAML attributes tab on `/admin/saml2`;
     the resource paths stay distinct so each control's operations remain clear.
     It costs fourteen operations for seven behaviours, so the seven are built
     once by `claimSetActions(family)` and the family varies the set enum, the noun and
     the reserved-names rule: fourteen hand-written descriptions would be seven
     pairs, and the half of each pair nobody edited is the half a caller
     believes. The parity check sees the same seven action names from both
     resources, which is the property that makes them one behaviour rather than
     two.
     The parity check that reads the refusal sentence off each resource sees the
     same seven action names from both, which is the property that makes them
     one behaviour rather than two.
   * **The OpenAPI document is GENERATED from that table** (`admin_api_spec.ts`),
     so an operation cannot exist and be undocumented, nor be documented and not
     exist. Do not write a spec file beside the code — that is the thing that is
     wrong within a month.
   * **What no code here can check is a new console control with no row.**
     Nothing in this service can see a form appear on a page. So the parity is
     asserted from outside, by this repository's own `tests/protocol/admin_api.js`, and it
     reads the facts off the SERVICE rather than off a list in the test: the
     console's page list comes back in `GET /admin-api/status`, and each action
     handler, asked for an action that does not exist, replies naming the ones
     that do. Add an action to a switch and that sentence grows; the test then
     fails until the API has an operation for it.

   One consequence for the console side USED to be that `usersView()` and
   `groupsView()` built the HTML as well as the JSON and `/admin-api` threw the
   markup away. Since 2026-09-12 this API calls `adminViews.usersJson()` and
   `adminViews.groupsJson()`, which build no markup; `admin-core/admin_views.ts`
   (the header of `usersJson()`) records how the page and the resource were
   kept from disagreeing when the two came apart.



## THE DECISIONS MOVED OUT OF THE CONSOLE ON 2026-09-12, AND THIS FILE SAID THEY WERE THERE

Every operation here that CHANGES something used to call a function on
`admin-ui/admin.ts`. They call `admin-core/admin_actions.ts` now, and this file
requires both modules for two different reasons.

**What was wrong with the old arrangement was not the enforcement, it was the
direction.** Rule 7 says a console control and an API operation must not be
able to disagree, and calling the console's own function is the strongest
possible way to guarantee that — they were one call. The price was that the
surface a machine drives sat downstream of the surface a person reads, and the
console was the declared home of logic that was never the console's.

**The move was possible because the functions were already right.** Not one of
the thirty-one touched `req`, `res` or markup: each took a parsed body and an
actor and returned `{ ok, errors, … }`. `admin-core/CLAUDE.md` argues the
split, including why `respondToAction()` and `listField()` stayed behind.

**THE READ HALF FOLLOWED THE SAME DAY**, into `admin-core/admin_views.ts`:
thirty-eight functions that answer a question and build no markup. Forty-four
call sites here were repointed at it.

**THE INTERLEAVED VIEWS FOLLOWED, ONE FAMILY AT A TIME**, and this file now
calls exactly FOUR functions on the console module:

| | |
|---|---|
| `consoleJson()` | which pages this console has |
| `configJson()` | every setting, and which page edits each group |
| `protocolSettingsJsonFor()` | the settings one protocol page owns |
| `listField()` | the repeated-checkbox parse, which reads `req` |

The first three are the console describing ITSELF — a layer beneath it could
not know which pages exist — and the fourth is transport. **Purity was not the
test; ownership was**: all four are perfectly pure and all four belong here.

**RULE 7 IS STRONGER AFTER THE SPLIT THAN BEFORE IT, WHICH IS NOT THE OBVIOUS
OUTCOME.** Before, a page and its operation could not disagree because one
function happened to build both halves, and nothing stopped a later edit
computing the json from something else. Now the page renders the model the
resource answers from: `xListPage()` calls `adminViews.xListJson(req)` and
hands back `view.json` unchanged. The agreement is structural rather than
incidental.

**A REGRESSION HERE WOULD BE SILENT**, which is why it is pinned: adding one
`admin.somethingAction()` call back would restore the old direction for that
one operation, and nothing whatsoever would fail.
`tests/admin_actions_layer.js` is the guard.


### EIGHT MORE GETs WITH NO POST BESIDE THEM (2026-08-27), and they are the same sentence eight times

On 2026-08-27 every one of `config.js`'s setting groups moved onto the console
page for the protocol it configures, and eight pages were created for the
families that had settings and no page: `/admin/oauth2`, `/admin/vc`
(OpenID4VCI and OpenID4VP settings), `/admin/kerberos`, `/admin/ldap`,
`/admin/wstrust`, `/admin/wsfed` and `/admin/tls`. Rule 7 asks for an
operation per page, so each gained a GET here — and **no POST**, for exactly
the reason the row below gives.

**Every form on those pages posts `set-many` to `/admin/config`**, which `POST
/admin-api/config/set-many` already mirrors. A POST per page would be eight more
operations over one function, and a caller handed nine ways to set
`krb5.clockSkew` would have to work out which one the service believes. So the
parity is satisfied by an operation that already existed, plus the GET every
page gets. **Twelve pages that already existed gained a settings block on the
same day and needed nothing here at all**, for the same reason — `/admin/scim`,
`/admin/spiffe`, `/admin/saml2`, `/admin/rbac`, `/admin/groups`,
`/admin/audit`, `/admin/delegation` and the rest already had their GETs.

**The eight rows are GENERATED from a table** (`PROTOCOL_SETTINGS_OPERATIONS` in
`admin_api.ts`, thirteen rows since TOTP, WebAuthn, recovery codes, persistence
and the cluster joined it) for the reason `claimSetActions(family)` is: the operations
differ only in prose, and eight hand-written rows would be seven copies plus the
one somebody edited. `admin_api_spec.ts` reads the array and cannot tell the
difference. They share one response schema, `PageSettings`, which is also what
the `settings` member of `/admin-api/saml2`, `/admin-api/saml11`,
`/admin-api/scim` and the rest now carries — one shape a caller learns once.

**THAT SHAPE GAINED `context` AND `sharedWith` (#446, 2026-10-05)**, which
is everything the console's Settings block said that was not in it: the two
appconfig file names the `appconfig` and `defaults` sources mean
(`context.configFile`, null when none was named, and `context.defaultsFile`
— `GET /admin-api/config`'s members of the same names), whether a value set
here survives a restart (`context.persistsAppconfig`,
`context.persistenceMode` — and since 2026-10-07 `context.persistsRealms`,
`context.inRealm` and `context.realmId`, because a value set inside a
non-default realm lands on the realm's row and `persistsRealms` decides it
there, the rule `AdminActions.overrideDurability()` words a reply by), and, by
group, the other console pages that draw the same group. The block is drawn
from this member alone now
(`admin-ui/web_settings.ts`); `admin-ui/CLAUDE.md`, *The settings block*.

**Two operation names preserve distinct settings APIs**:
`/admin-api/oid4vci-settings` and `/admin-api/oid4vp-settings`, while
`/admin-api/credential-claims` and `/admin-api/verifier-request` retain the
content operations' separate meanings. All four now feed tabs of the single
`/admin/vc` destination.

**`GET /admin-api/config` did not narrow when the page did.** It still answers
the whole table — a caller asking this API for the configuration should not have
to fetch twenty-one resources and assemble one — and it gained `homes`, which
says which console page draws each group, and `homeProblems`, which is empty
unless a group exists that no page draws. `admin-ui/CLAUDE.md` argues the whole
move; this file's half of it is the paragraph above.


### `GET /admin-api/config-dump`: one masked export of the parameters

Every parameter, global and per realm, for the console page, `utilities/config-dump.js`
and any other caller. **The masking is in `admin-core/config_dump.ts`, on the
server, once**, so no door can show what another hides. A name that says it
holds a secret is masked unless its suffix says it only points at one, which
errs towards hiding for a parameter added later. Directory objects are not in
it, by rcbj's scope.

**`GET /config`, `GET /realms`, `GET /mode`, every page's settings block and the
`/config` acts' answers mask the same values (#1478).** A section's Save posts every field, so a posted
value equal to the row's mask means "leave it" (`isEchoOfMask()`).
`config.describe()` stays exact. A job needing a development fixture password
reads `tests/protocol/service_facts.js`' table.


### `/admin-api/users/new` is the same shape, and the users resource is the first to mirror TWO console paths

`/admin/users/new` arrived on 2026-09-06 and cost the same two things the
applications create page did: a GET that publishes what a create may say, and no
POST beside it.

**The GET earns its place for the same reason and a sharper one.** What it
answers is the CLOSED ATTRIBUTE CATALOGUE `createUser()` validates `attributes`
against — every attribute a person in this directory may be given, each naming
the claim it reaches in an issued credential and the document its name comes
from — plus the `ou=users` container the entry would land in and the four
`credential` options. The sharper reason is that **an attribute name that is not
on that list is REFUSED and the whole create fails**, rather than the value
being dropped: a caller that reads this first cannot be told afterwards that
half of what it sent was ignored, and a caller that does not gets a refusal
naming the attribute. `uid` and `userPassword` are deliberately absent — the
first IS the username, and a password goes through `credential` so that
`credentials.js` hashes it.

**THE `mirrors` FIELD ON THE USERS ACTION RESOURCE NAMES TWO CONSOLE PATHS, AND
THAT IS NOT DECORATION.** `POST /admin-api/users/{action}` mirrors `POST
/admin/users` AND `POST /admin/users/new`, because both reach one action switch
— `/admin/users/new` posts to ITSELF rather than to the list, so that a
generated password and an activation link can be answered in a page body
instead of a 303's query string. `tests/protocol/sts_admin_console.js` builds
its list of "console paths that take a POST" by parsing this field, so a page
left out of it reads as a control that reaches nothing. `/admin-api/xacml/{action}`
names its former page paths and its three tab-specific controls; this is the
second resource to need more than one console path.

**IT ALSO CLOSED AN OPERATION THIS SERVICE HAD BEEN DOCUMENTING AND NOT
SERVING.** `common/credentials.ts` names `POST /admin-api/users/set-password`
twice — in the sentence a refused sign-in gets, and in the banner the
product-mode bootstrap prints telling an operator to change the generated
password — and no such operation existed. Somebody following either instruction
got a 404 naming an endpoint of this service's own. It is an arm of
`usersAction()` now, so the console and this API reach one function, and it is
the third action on that resource.

**AND TWO MORE ON THAT RESOURCE SINCE 2026-09-17 (#36 follow-up):** `disable`
and `enable`, the console's Disable and Enable buttons on a person's page.
`disableUserAccount` is the one operation in this API that ends things as a
side effect — every session, token, code, directory connection and Kerberos
ticket the person holds, exactly as `POST /admin-api/logout/global` would —
and its description says so, because a caller reading only the summary would
take it for a flag. The reply carries `ended`, which is what the global logout
answered. **`POST /admin-api/logout/retry-backchannel` is the fifth action on
the sign-out resource**: it names a DELIVERY rather than a person (the list it
is read from is every delivery in the realm), so it is answered before the
`user` check the other four make, and `GET /admin-api/logout` grew
`deliveryState`, `deliveryq` and `backchannelDeliveriesPage` to find one.

**`delete` SINCE 2026-11-16 (rcbj: "Add a user delete endpoint to the admin
api")**, `deleteUser`, and the person page's Delete tab is its console
control (rule 7). It is not a second delete: `adminActions.deletePersonAction()`
hands the entry to the directory's `deletePerson()`, SCIM's function, on the
`removePersonEntry()` path an LDAP delete takes, so every cleanup those doors
do (groups, roles, owner lists, the photo, the account observers, and
`account_state.ts` ending what the person held) is this door's too. Two
refusals are this door's own, because SCIM and LDAP have no console to
protect: the caller's own entry (`STS-ADMIN-0943`, the token's person in the
realm that issued the token, `callerPersonOf().realm`) and the last present
member of a realm's Admin Write or Security Administrator roster
(`STS-ADMIN-0944`). A Security Administrator's entry needs that role
(`holder`, `common/security_operations.ts`), and the act is in
`REAUTHENTICATED_ACTIONS`. `tests/admin_users_delete.js` holds it.

### `/admin-api/applications/new` is a GET WITH NO POST BESIDE IT, and that is rule 7 read exactly

`/admin/applications/new` arrived on 2026-08-25 — a console page whose one
control is a create with a checkbox column of protocol families. It gained
`GET /admin-api/applications/new` and NOTHING ELSE, and the reason is the
sentence rule 7 actually contains rather than the shape it usually takes.

**The rule is about CONTROLS.** That page's form posts `action=create` to
`/admin/applications`, which is the handler `POST
/admin-api/applications/create` already mirrors — the same function, reached
from a second door. A `POST /admin-api/applications/new` would be two operations
over one function, which is the thing this parity exists to PREVENT: a caller
handed two creates has to work out which one the service believes, and the
answer would be "both, they are the same one". So the parity here is satisfied
by an operation that already existed, plus the GET every page gets.

**The GET earns its place beyond the parity, which is worth saying because a
page-mirroring GET usually does not.** What it answers is the two CLOSED
VOCABULARIES `createApplication()` validates against — the eight kinds and the
fourteen protocol families, each with what it means — the container DN a new
entry would land in, and, since the create form grew its fields,
`declarations`: one row per ATTRIBUTE a family names as its identifier or as
where its responses go back to, with the families each serves and whether it
holds a list. That is the property `editableAttributes()` gives the
console's two selects (a form cannot offer what the action would refuse),
reached over HTTP: a caller that reads this cannot construct a create the
service will refuse. Compare the alternative, which is the enum written out in
this file's document and in the console's markup and kept in step by hand.

**`createApplication`'s `fields` MEMBER IS WHERE THAT LIST IS SPENT.** A create
takes the per-protocol identifiers and the redirect URIs as an object keyed by
attribute name — the console's form posts one flat `field.<attribute>` per box
and `applicationFieldsFrom()` in `admin-core/admin_actions.ts` folds both
spellings into the same
object, which is `listField()`'s arrangement for the checkbox column one field
up. A derived attribute is REFUSED by name rather than written, and so is a
single-valued one given several values.

**THE `set` AND `add` DESCRIPTIONS NAME THEIR ATTRIBUTES FROM
`editableAttributes()` NOW, AND THEY WERE TYPED OUT BEFORE.** That is a small
change with the same lesson as everything else here: making six identifier
attributes multi-valued moved six names from one sentence to the other, and
neither sentence noticed. A hand-written list of what an operation accepts is a
second definition of the `editable` rows, and it goes stale in the document a
caller trusts most — the same reason the enum above is read off the service
rather than written here.

**The container it names is THIS REALM'S**, because the embedded directory is
per realm. `/realm/acme/admin-api/applications/new` answers with acme's
`ou=applications`, and an application created there is invisible to every other
realm — including to an `ldapsearch`, which reaches it only under that realm's
base DN. That is the ordinary rule for this API (see *This whole API is
realm-scoped* below) and it is stated on this operation because "where would it
land" is the question the operation exists to answer.

**One trap it shares with the claim sets.** The declared families arrive as
`protocol` repeated or as one `protocols` array, read through `namesOf()` — not
off `body`. `helpers.parseBody()` cannot see a repeated field, so a form-encoded
body copied from the console's checkbox column would otherwise create the
application with one family out of five and answer 200.

### SAML SP metadata upload names the family when the application has both

`POST /admin-api/saml2/upload-metadata` accepts a pasted `document` or a
console-shaped `file` object and an optional `family` (`saml2` or `saml11`).
The application's SAML family sub-sub-tabs send that value explicitly: without
it, the shared consumer keeps its legacy selection, which defaults a
dual-protocol application to SAML 2.0. The consumer refuses a family the
application did not declare and validates the document before its one save.
The API and console therefore share the same family-specific import behavior
without a second metadata parser.

### `/admin-api/ssf` IS THE FIRST OPERATION HERE WHOSE HANDLER AWAITS, AND THE FIRST WITH A CONTROL DELIBERATELY MISSING

Added 2026-08-31. A GET and a POST with four actions — set a status, transmit an
event, delete a stream, clear what has been received — each calling the same
function the console's own form posts to, with `action` taken from the URL. The
ordinary shape.

**THE POST AWAITS, AND IT WAS THE FIRST IN THIS FILE THAT DID** (PKI, XACML,
CAEP, RISC and the database and secret-store reports have since). Transmitting
a Security Event Token signs a JWS — possibly ML-DSA or SLH-DSA on the worker
pool — and then POSTs it to somebody else's endpoint. `sendJson()` is called
from the `then`, and a rejection is answered as a 500 naming the message rather
than becoming an unhandled rejection: `ssf/ssf.ts`'s action function resolves a
refusal rather than throwing one, so a rejection there is a bug in this
repository and not something a request can cause.

**AND THERE IS NO `create` ACTION, WHICH IS RULE 7 READ EXACTLY RATHER THAN A
GAP.** A stream carries a **delivery endpoint this service will DIAL**, and the
one place that URL may come from is a receiver that authenticated at
`POST /ssf/stream` and asked. An operation here that could mint one would be a
second door onto the outbound request `ssf/ssf_http.ts` spends its header
bounding — **and it would be the door with the WEAKER credential**, since this
API takes a token that anybody holding the client secret can mint and the
console takes a person's own sign-in. (It read "and it would be the UNGATED
door" until 2026-09-09, when this API stopped being ungated; the argument is
unchanged and only its sharpest word is gone.) The console has no create form
for the same reason, so there is no control to mirror and the parity holds; `ssf/CLAUDE.md` argues the outbound
request itself.

### `/admin-api/federation` is where rule 7 pays MOST, and the honest sentence is sharper here

`/admin/federation` arrived with `GET /admin-api/federation` and `POST
/admin-api/federation/:action` with all seven of its actions, in the same change.
Rule 7 as written is satisfied by that. What is worth arguing is why this
resource matters more than the parity rule alone would suggest, and what it costs.

**It is the only way the feature can be exercised automatically.** A federated
sign-in cannot be driven without a configured relationship, and a relationship
cannot be configured through a gated console by a test with no cookie jar. This
API takes a credential a test can mint rather than a browser session, so `POST
/admin-api/federation/create` is to federation what
`POST /admin-api/rbac/grant` is to the roles: not merely a mirror, but the door
that works when the other one cannot be reached.

**And the consequence is the sharpest form of the one this file already
states.** Anybody who can reach this port can configure a federation partner —
which means configuring a signing certificate this service will then BELIEVE, and
therefore minting themselves a session as anybody. That is not a new hole: the
same caller can already grant themselves every admin role here and get a token
for any username from `/oauth2/token`. But it is the most direct expression of
it, and the operation's own description says so rather than leaving it to be
worked out.

**`fedClientSecret` is never returned by this API** — `(set — not returned)` or
empty. That is deliberately NOT claimed as a security boundary, because an
`ldapsearch` of `ou=federations` shows it, exactly as the settings print every
development Kerberos password (and `GET /krb5/principals` did, until #595). What it avoids is this API being a SECOND way to
read a credential that belongs to somebody else's service out of this process.

### The narrow door: `/admin-api/token-lifetimes`

Two operations that set six settings `POST /config/set-many` can already set,
and they are worth reading as a worked example of what rule 7 does and does not
ask for.

**Rule 7 as written is satisfied by their existing at all**:
`/admin/token-lifetimes` grew a form, so the form's two actions got two
operations, in the same change. What is worth arguing is that this is not a
second STORE and therefore not the mistake rule 5 exists for — the handler calls
`adminActions.tokenLifetimesAction`, which writes through `config.setOverride()`, the
same function against the same override map `POST /config/set` uses. Two doors
onto one thing, the way `/admin/rbac`, `POST /admin-api/rbac/grant`, an
`ldapmodify` and a SCIM PATCH are four doors onto one membership.

**What the narrow door buys a CALLER is a refusal the wide one cannot give.**
`set-many` IGNORES a key it does not know, and that is right for what it is —
a form posts fields the resource never declared, so an unknown name is ordinary
there. It is wrong for a caller that means to set a lifetime: a misspelt
`oauth2.accessTokenTtlsS` succeeds, changes nothing, and reports success. This
operation refuses anything outside its six BY NAME. **The general door must not
be narrowed to match** — that would break every form posting a section, which is
the case it exists for.

The test for a third resource of this shape is therefore not "is this setting
important" but **"does a caller of the general operation get a wrong answer
here"**. If the answer is no, the setting belongs on `/config` and nowhere else,
which is the argument `/admin/scim` and `groups.claim` both already make for
having no operation of their own.

**`/admin-api/saml-assertions` IS THAT THIRD RESOURCE, added 2026-08-27**, and
it was put to the test above rather than admitted by analogy. It sets the
assertion settings — the two lifetimes, the signing and NameID choices, the
artifact lifetimes, the SAML 2.0 encryption rows and `saml.clockSkewS` — and a
caller of `set-many` does get a wrong answer here: `saml2.assertionLifetimeMins`
succeeds, changes nothing and reports success, and the caller finds out from an
assertion that expired when it should not have. So it refuses anything outside
its own list by name, exactly as the token lifetimes door does.

**BOTH NARROW DOORS' REQUEST SCHEMAS ARE GENERATED FROM THAT LIST NOW, AND THAT
IS A FIX RATHER THAN A TIDY-UP.** They were typed out here beside a list held in
`admin.js`, and both had drifted — this document named FOUR token-lifetime
settings against six, and THREE assertion settings against sixteen, and the
paragraph above said "three" with them. On a resource whose whole claim is that
it refuses anything outside its own list BY NAME, that is the worst place for a
second copy to go stale: a caller reading the document is refused for following
it, and a caller reading the refusal finds settings the document never mentioned.
`admin-core/admin_actions.ts` exports `tokenLifetimeKeys()` and
`samlAssertionKeys()` — the same
arrays the refusals are built from — and `narrowDoorProperties()` here turns
either into `properties`, taking each type from `config.js`'s own row. A row
added to either table adds the property. **A fourth narrow door must do the
same**: the test above is still "does a caller of the general operation get a
wrong answer here", and the list is still not something to write down twice.

**Its GET earns its place beyond the parity**, which is the same thing to check
here as everywhere: it reports `saml2WindowS` and `saml11WindowS`, the whole
width of the window an assertion actually states. That is the lifetime plus
TWICE the skew, and **no setting in `/config` states it** — a caller assembling
it from the rows has to know that the skew is applied at both ends, which is
precisely the thing somebody gets wrong. A resource that only echoed three rows
back would not have earned anything.

---

## The explorer moved to the console on 2026-09-09

**`/admin-api/docs` IS GONE AND THE PAGE IS `/admin/api-explorer`.** It moved
for one reason: the section above. This API began requiring an OAuth 2.0 access
token, and a browser navigating to a URL carries none — so the one page in this
service whose entire purpose is to be opened in a browser became the one page a
browser could not open, and the console linked to it and got a 401.

It is behind the console's session and its roles now, and the calls it makes
carry a token minted for the reader with exactly the scopes those roles grant.
`admin-ui/CLAUDE.md` argues the page; `admin-ui/api_explorer.ts` builds it, at
19a, after this module — it needs the route table below to build its document.

**TWO FILES DID NOT MOVE AND ARE STILL HERE**: `admin_api_docs.ts` and
`admin_api_explorer.js`. The stylesheet, the browser script and the
realm-prefix argument belong to THIS API's document rather than to the
console's shell, and the console requires them. The first grew a
`consoleBody()` beside its `page()`; `page()` is kept and exported and nothing
registers a route for it, because the style, the script and the prefix argument
are the same in both shapes and a second copy of any of them is what that file
exists to prevent.

**RULE 7 IS SATISFIED BY `GET /admin-api/api-explorer`**, which reports where
the document is, how many operations it describes and what the caller's console
roles would grant — and does NOT repeat the document, because
`GET /admin-api/openapi.json` is the document.

**AND THE LEDGER'S ONLY EXEMPTION WENT WITH IT.**
`tests/protocol/sts_admin_api_operations.js` kept a `NOT_DRIVEN_HERE` table
whose two rows were these two routes, the only operations on this API a JSON
walk could not drive. Every operation this API documents now answers JSON and
every one of them is driven; the table is kept, empty, because the next
operation that cannot be driven needs somewhere to say why.

The section below is the argument for the script itself, which was unchanged by
the move and made the page the only scripted one in either surface — until #446
(2026-10-05) made the whole console a static application under `script-src
'self'`, and #568 (2026-10-12) the portal; the console's runtime now loads the
explorer's script when that page is drawn (the root `CLAUDE.md`, *Pages with a
script*).

## The explorer's script relaxes `script-src 'none'`, as each scripted page does

`app.js` sets `script-src 'none'` for the whole service, and the reason is in its
own comment: it is what makes the family of reflected-content problems moot rather
than merely unlikely. The API explorer needs a script, so it was one of the seven
pages the root `CLAUDE.md` then listed that relax that header (since #446 it is
a page of the static console, whose shell carries the relaxation) — on two
routes, in
exactly two clauses (`script-src 'self'`
and an added `connect-src 'self'`), with `default-src 'none'` and everything else
untouched.

**The script is a separate resource for that reason and no other.** `'self'` is
enough for a file; an inline block would have needed `'unsafe-inline'`, which is
the clause that would make the relaxation matter. Do not inline it, and do not add
a second scripted page without asking whether it needs to be one.

It is also **this repository's own explorer rather than Swagger UI**, and that was
weighed rather than skipped: `swagger-ui-dist` is 11.7 MB unpacked with an
install-time telemetry dependency, in a service whose package.json is deliberately
short and whose image is built in containers that may have no network beyond the
registry. What it would have bought is a familiar look for an API with — as this
API was when that was weighed — no authentication, no OAuth flows and no
polymorphic bodies. `admin_api_explorer.js` is ~450 lines, has no dependency, and does the same three things — read the
document, fill a form, show the response — plus the equivalent `curl` line, which
is what an operator of a mock actually copies.

---

## `/admin-api` WANTS AN ACCESS TOKEN, AND THE CONSOLE WANTS A SESSION

**THIS SECTION'S HEADING READ "`/admin-api` IS NOT GATED AND THE CONSOLE NOW
IS" UNTIL 2026-09-09, AND EVERYTHING UNDER IT WAS TRUE FOR AS LONG AS THIS FILE
EXISTED.** It is kept below rather than deleted, because the three reasons it
gives are still the argument for the OFF SWITCH — they are the reasons
`adminApi.authRequired=false` has to keep existing, and what changed is only
which way the default points.

**THE ROOT `CLAUDE.md` SAID THE OPPOSITE FOR AS LONG AS IT EXISTED, TOO.** It
read "`/admin-api` is NOT gated and that is deliberate — it is what a test
drives, and it is the way back in when nobody holds a role. Which means anybody
who can reach this port can grant themselves both roles through it." Every
clause of that was true and the last one is what the change was for. It is the
EIGHTH row on the root `CLAUDE.md`'s table of gated surfaces, and it is not a
turnstile.

**WHAT IT IS NOW.** Every call into `/admin-api` presents an OAuth 2.0 access
token this service issued, audienced to this API, carrying `admin:read` for a
read and `admin:write` for anything that changes state. One middleware on the
base path, so every operation is covered by construction rather than by one
remembered check per operation. The scopes become the built-in `ADMIN_READ` and
`ADMIN_WRITE` roles and the XACML `access-control` document asks for the one
the action needs — so what this surface demands is stated where every other
access decision in this service is stated, and `admin_api.ts` decides the
QUESTION rather than the outcome.

### Who may be issued those scopes (#302 and #303, 2026-09-27) — rule 3bq

**WHO MAY BE ISSUED THOSE SCOPES IS ASKED AT ISSUANCE AND ON EVERY CALL,
SINCE 2026-09-27 (#302 and #303, parts A and B of #88).** Until then the only
question was the CLIENT's — does it declare them (#110) — so a client
registered with `admin:write` on the code flow handed Admin Write to anybody
who signed in through it, and any client an administrator declared the scope
on was Admin Write on `client_credentials`: the scope was the authorization.
Now **ADMIN_READ and ADMIN_WRITE are configured roles that AUTHORIZE the two
scopes** (`common/roles.js`, seeded in every realm), and
`common/role_permissions.ts` issues a scope only to a subject holding the role:

* **A PERSON holds them through the console roster** — Admin Read or Admin
  Write in the realm issuing the token — so the open console is honoured
  (the API is its machine door, rule 7) and the bootstrap administrator
  before its claim is not (#103).
* **AN APPLICATION holds them by being a member** — `sts-api-client` is
  seeded in both, in every realm (`sts-management-api` until #1139, below); any other client needs `add-member` on
  `/admin/roles`. Declaring the scope is still required (the gate re-checks
  it, #110) and is no longer enough.

Asked at the authorization endpoint and in `oauth2.ts`'s `tokenSet()`, the
backstop every grant mints through: narrowed and audited (`STS-ADMIN-0821`),
`invalid_scope` only when nothing else was asked for (`STS-ADMIN-0822`). **AND
ON EVERY CALL — held ∩ carried (rcbj's decision 4 on #303):** the gate hands
the access-control policy the roles the token's subject — person or client —
holds NOW in the realm that issued the token, less any whose permission the
token does not carry. A role revoked after a token was minted stops working at
once (403, `STS-API-0125`), and an `admin:read` token is not Admin Write
because its subject also holds that. The XACML document is unchanged.

### The audience, and why the credential is not the console's

**THE AUDIENCE DEFAULTS TO THIS API'S BASE URL SINCE 2026-09-13, AND THE GATE
ACCEPTS TWO AT THAT DEFAULT.** `adminApi.audience` was `''`, meaning
*`/admin-api` under the host the request arrived on* — correct, and a blank box
on `/admin/rbac`. It is a DERIVED row now: `config.managementApiBaseUrl()`,
which is `global.publicBaseUrl` + `/admin-api` where that is set and otherwise
the main port's own scheme, bound host (`localhost` for a wildcard) and port. A
default cannot see a request, so taking it as the ONLY audience would refuse
every token minted under another name for one process — `sts:8081` on the
compose network, the host port a launcher publishes. So while the row is at its
default, or set empty, `wantedAudiences()` accepts that URL AND the
request-relative one; any other value pins exactly itself, as it always did.
Where `global.publicBaseUrl` is set the two are the same string.

**IT IS A DIFFERENT CREDENTIAL FROM THE CONSOLE'S AND MUST STAY ONE.** A
console session is not an API credential; a token is not a console session.
Two surfaces, two credentials, and express still does not confuse them by
accident — `app.use('/admin', ...)` matches on segment boundaries, so
`/admin-api` never matched the console's gate and never should.

**THE THREE REASONS BELOW SURVIVE, TWO OF THEM INTACT.** A test still drives
this API — a token is minted before any job runs and handed to every one of
them, which is `tests/tools/admin-api-token.js` and its preloaded shim, so no
job holds a secret. **Who mints it depends on who started the service**: a
launcher for a container it brought up, and `tests/tools/run-report.js` itself
for the throwaway it starts — a distinction this file called "both launchers"
until the coverage run that had neither. `tests/CLAUDE.md` argues it. It is still the way back in — through
`adminApi.authRequired`, which restores the open API exactly — in development
mode only since #446 (below). What is no longer
true by default is the third: anybody who can reach this port can no longer
grant themselves both roles here.

**THE API IS AN APPLICATION OBJECT, AND ITS CALLER IS ANOTHER ONE (#1139,
2026-10-29).** `sts-management-api` is this API's own entry now — an
`oauth2-resource-server` holding the audience (base + `/admin-api`, and in the
default realm `adminApi.audience` too), never a client: its client_id is
refused at every endpoint a client presents itself at, in every mode
(`STS-OAUTH-0985`). Until #1139 that identifier WAS the bootstrap client, and
everything this file says of "the seeded client" before that date is said of
`sts-api-client` today. The gate's audience check is unchanged — it reads
`wantedAudiences()`, not the entry — and refusing a token whose audience no
object holds is #1140, planned. `common/CLAUDE.md` (`applications.js`, the
internal applications) carries the four resource objects and the guard.

**AND IT ACQUIRED A BOOTSTRAP HOLE THAT HAS TO BE CLOSED BY CONFIGURATION.**
The seeded `sts-api-client`'s secret (`sts-management-api`'s until #1139) is
minted at every start and is
readable only THROUGH the API it unlocks, so a service that has restarted is a
service nobody can get a token for. `adminApi.clientSecret` pins it, every path
that starts a service for the suite sets it per run — **before that service
starts, which is the whole of the ordering**, since the seeded client reads it
while it is being seeded — and a deployment that does not set it has an
administrative surface it cannot reach.

---

### The three reasons it was open, kept verbatim

They are why the off switch exists.

* **A test drives this API.** The parent project's `tests/protocol/admin_api.js` walks
  every operation over HTTP with no browser and no cookie jar. A credential here
  would be the only one a test had to hold a secret for, in a service whose
  premise is that it authenticates nobody.
* **It is the way back in.** When the console is closed and nobody who holds a
  role can sign in (the roster emptied after the bootstrap administrator's first
  sign-in, `admin.openWhenEmpty` off with no role granted, or — since
  2026-09-22, #103 — a product-mode realm with no bootstrap administrator and
  nobody on its roster, which product never opens and logs at startup as
  `STS-ADMIN-0798`), NO browser can
  reach the console — the screen that grants the first role is
  behind the gate that role opens. `POST /admin-api/rbac/grant` is the only door
  out of that state, and a door that needed a role would not be one.
* **The consequence, stated rather than buried: anybody who can reach this port
  can grant themselves every role here and then use the console.** The gate
  exists so a client can be driven through 302, 401, 403 and a role model — not
  to make this service safe to expose. No password is checked anywhere here and
  `/oauth2/token` will still mint a token for any username asked of it.

If that ever needs to change it is a SEPARATE setting and a separate argument
(`admin.apiAuthRequired` was considered and not built), never a quiet extension
of `admin.authRequired` to this path: a suite that started failing because a
console setting reached an API it never named would be the worst way to find out.

**THAT PARAGRAPH WAS FOLLOWED EXACTLY AND IS WORTH READING AS A PREDICTION THAT
HELD.** The change did come, and it came as a separate setting with a separate
argument — `adminApi.authRequired`, in its own group, with two settings beside
it — and NOT as an extension of `admin.authRequired`. The two gates are still
independent, which is the property that paragraph was protecting: turning this
API's gate off leaves the console gated. The other half of the sentence has
lapsed for a reason of its own — `admin.authRequired` was itself removed on
2026-09-06, so the console's gate can no longer be turned off at all. The name considered here was
`admin.apiAuthRequired` and the one built is `adminApi.*`, which is the same
decision spelt so that the group has somewhere to live.

**Rule 7 held for this feature and is worth noting because it is the case where
it pays most.** `/admin/rbac` arrived with `GET /admin-api/rbac` and `POST
/admin-api/rbac/:action` in the same change, and here the API half is not merely
parity — it is the only door onto the roster that works when the console cannot
be reached at all.

---

## THE GATE READS `DPoP` TOO, AND HAD BEEN HONOURING ONE CONSTRAINT OUT OF TWO (#34, 2026-09-15)

Three changes to the one middleware, and the first two are fixes rather than
policy.

**`presentedTokenOf()` replaced `bearerOf()`, and reads both schemes.** The gate
tested `/^bearer\s+/i` and nothing else, so a DPoP-bound token presented the way
RFC 9449 says to present it — `Authorization: DPoP <token>` — counted as no
token at all and got *this API requires an access token*, which is the least
useful thing it could say to a client doing the stricter thing. The scheme comes
back beside the value because the refusal below needs to tell "a bound token
sent as Bearer" from "a token that did not verify". `bearerOf()` is kept as a
one-line wrapper over it, though nothing in this directory calls it now.

**`cnf.jkt` is checked now, in every mode.** The certificate binding
(`cnf["x5t#S256"]`, `STS-API-0110`) was added here on 2026-09-13 and the DPoP
one beside it was never written, so a token whose whole point is that holding it
is not enough was accepted here as a bearer token. **This gate verifies its own
token instead of going through `dpop.presentedAccessToken()`, which is where
every other resource server in this service refuses that** — so it has to ask
for itself, and the same hole existed one door along at the debugger
(`debugger/CLAUDE.md`). A bound token sent as Bearer is `STS-API-0120`; a proof
that fails is the proof's own code, or `STS-API-0121` where it reported none,
with `use_dpop_nonce` and a fresh `DPoP-Nonce` where that is what it needed.
**It is not one of the settings below**: it runs whatever they say, because it
is about honouring a constraint the TOKEN already carries.

**And `oauth2.accessTokenRequireDpop` and `oauth2.accessTokenRequireMtls` are
honoured here**, through the same `senderConstraints.accessTokenRefusal()` every
other surface asks — one function, so an operator who turns one on cannot find
that one door out of nine kept its own opinion. The refusal carries its own code
(one of `STS-OAUTH-0527..0531`) and the `WWW-Authenticate` names `DPoP` or
`Bearer` according to which setting is on, with the scope this method wants.
Both are off by default and neither compliance mode implies one;
`oauth-oidc/CLAUDE.md` rule 3ao argues the five.

**`oauth2.accessTokenRequireDpop` IS ASKED IN THE REALM THAT ISSUED THE TOKEN
(#28, rcbj, 2026-11-15), not the realm whose `/admin-api` was called.** Asked
in the ambient realm, a realm turning it on refused the SERVICE-WIDE API
client's bearer token at that realm's `/admin-api` (`STS-OAUTH-0528`) — the
default realm's `sts-api-client`, which operators and automation use at every
realm's door. Now a realm's switch holds the tokens its own clients hold, and
the service-wide client keeps the default realm's rule: the gate reads the
setting under `tokenRealm` and passes it as `dpopRequired`, and the
`WWW-Authenticate` scheme follows the same answer.
`oauth2.accessTokenRequireMtls` is unchanged, still the ambient realm's.

**`/admin/api-explorer` STOPS WORKING while `oauth2.accessTokenRequireDpop` is
on**, and that is stated rather than worked around: the explorer's script sends
a plain `Bearer` header and has no key to prove. An operator wanting both runs
the API with `curl` and a proof, or leaves the setting off in the realm the
console is reached in. Making the explorer mint and prove a DPoP key in the
browser would be a second implementation of RFC 9449 in a page that exists to
show what an operation returns.

## A CLIENT THAT DECLARES A CERTIFICATE IS ANSWERED ONLY ON A BOUND TOKEN (#1050, 2026-10-27)

rcbj's decision on #520 for this door: **certificate-bound tokens only, no
bare certificate as a credential.** A certificate presented with no token
still authenticates nothing here, and that is deliberate: the gate's
questions — which realm, which scopes, which roles held now, which session —
are all answered off a token, and a second credential beside it would be a
second gate that drifted from the first.

What was added is one refusal, after the `x5t#S256` check (`STS-API-0110`),
which holds a token that IS bound: a token that is NOT bound, issued to a
client whose entry declares `tls_client_auth` or `self_signed_tls_client_auth`
among its methods, or `tls_client_certificate_bound_access_tokens`, is 401
`invalid_token`, `STS-API-0137`, in every mode. The declaration is
`mtls.certificateDeclaration()`, read NOW in the realm that issued the token
(as `clientBound` is below it), so a token minted before the rule — or before
the client declared — stops working at once. Its scopes, roles and owner
rules still decide what a bound token may do; this decides only whether the
token is a credential here at all.

The issuing half is `oauth-oidc/CLAUDE.md` 3an (`STS-OAUTH-0489`, `0490`),
which also lists which paths were already closed and which were open — the
only real one being a client declaring a certificate method beside a secret,
since 2026-10-01. Rule 7: the application's Credentials section says it
(`credentials.mtls.adminApiBound` on `GET /admin-api/applications?application=`,
a sentence under *Certificate-bound access tokens* on the console page).
`/admin/api-explorer` is unaffected: it mints for `sts-admin-console`, which
declares no certificate.

## `/admin-api/logout` — four operations, and one that differs from its console form

The sign-out resource mirrors `/admin/logout` and calls the same two functions
the console does (`adminViews.logoutJson()` and `adminActions.logoutAction()`),
which call `logout/logout.ts`. Rule 7 as usual: the API decides
nothing the console does not.

**One thing about it is worth stating because it is the only place three doors
onto one behaviour deliberately DISAGREE.** `POST /logout` with an empty body is
a **global** logout — that is the documented default and the point of the
endpoint. `POST /admin-api/logout/end` with an empty `select` is **refused**. The
absence is the same and the intent is opposite: an empty selection arriving at
`end` is a caller that built a list and got nothing, where an empty body at
`/logout` is a caller asking for everything. `global` is the operation that means
everything, and it is named.

**Two of the four are NON-SPEC and say so in their own summaries** —
`restore-token` and `restore-kerberos`. RFC 7009 defines no un-revoke and a real
KDC has no clear-the-instant; both exist for the reason
`POST /admin-api/tokens/restore` does, which is that restarting this service to
get back to a working credential turns a two-second test into a two-minute one.
**`restore-kerberos` is development-only since #111 (2026-09-23)**: product mode
refuses it (`STS-ADMIN-0804`, `mode.opensTestControls()`) on this door and the
console's alike, in `admin_actions.ts`'s `logoutAction()` which both reach.

**What this API cannot do is in the reply rather than absent from it.** A
front-channel logout notification is an iframe in the signed-out person's own
browser and a WS-Federation cleanup is an image in it; neither is something this
process performs. They come back in `notifications` and `cleanups` so a caller
can load them itself, and `/logout` is the page where a browser does it without
being asked.

## This whole API is realm-scoped, and only five operations are about realms

`/admin-api/config` is the default realm's configuration.
`/realm/acme/admin-api/config` is `acme`'s, and a `set` posted there sets it on
`acme` alone. That is not a special case anybody wrote here — it falls out of the
same path-prefix middleware in `app.js` that makes `/oauth2/token` realm-scoped,
so **every operation already works per realm** and none of them was edited.

The five under `/admin-api/realms` manage the REGISTRY, which is process-wide:
there is one list of realms, so `GET /admin-api/realms` answers the same list
whichever prefix it is called under. What differs is `current`, which names the
realm the CALL arrived in — and `remove` refuses to remove that one, because the
caller would be left talking to a prefix that had stopped existing.

Rule 7 is unchanged and was the reason those five exist: `/admin/realms` is a
console page with five actions, so it has five operations, driven through the
SAME `adminActions.realmsAction()` the form posts to.

**AND THAT SHARED FUNCTION IS WHERE `createRealm` LOST ITS `overrides` FOR
MONTHS.** The operation documents the field, gives it an example
(`{"saml.organizationName": "Acme"}` since #523 retired the entityID setting it
used to show) and says it wins over the seeded
names; `realms.create()` validates and merges it properly. In between,
`realmsAction()` built its argument out of `id`, `name` and `description` and
dropped the fourth property, so a create carrying overrides answered 200 and
produced a realm configured differently from the one that was asked for. Fixed
2026-08-25.

**Rule 7 is what made it invisible, and it is worth knowing which half of that
rule does not hold.** Parity says every console action has an operation and both
go through one function, which is what stops the two DOORS drifting — and it
worked: neither door was more permissive than the other. What it cannot catch is
a field the API accepts and the console's form does not HAVE, because there is
then no second implementation to disagree with. `tests/protocol/admin_api.js`
checks every documented schema property against a live reply, which is the check
that would have caught this had it covered request bodies as well: a documented
request property that changes nothing is the same class of defect as a
documented response property that is never sent.

**The explorer (`/admin-api/docs` then, `/admin/api-explorer` since 2026-09-09)
is the one page in this service that needed a change**, and the reason is worth
keeping. `app.js` rewrites root-relative links in HTML to
carry the realm prefix; the explorer builds its request URLs in JavaScript from
the OpenAPI document's `path` members, and a script is not markup. So the prefix
is handed to it as `data-realm-prefix` on the root element and it prepends it.
Without that, pressing "Try it" inside a realm would call the DEFAULT realm's
API — the page would look right, the call would succeed, and it would have
changed the wrong service.

## `GET /admin-api/crypto` MIRRORS A PAGE THIS FILE CANNOT REQUIRE

Added 2026-08-30 beside the crypto report at `/admin/crypto-metadata`. The
operation calls `adminViews.cryptoView(req)` and computes nothing of its own, which
is rule 7 read strictly: the page and the operation must not be able to disagree
about what this service's cryptography is, and the way to make that impossible
is for there to be one function.

**The reason it goes through the console rather than through a require is the
route order.** `admin-ui/crypto_metadata.ts` is required at 20a — after
`tls/tls_server`, whose certificate it reports — and this module is required at
19. A require in the obvious direction would drag `tls_server`'s routes — a
JavaScript module still registers when required (the root file's rule 1) —
ahead of every route in this file and ahead of ldap, scim and spiffe; before
#50's R1 it would have dragged that page's own route as well. So that module fills `admin.setCryptoReporter()` at its own require
time and this one reads it, exactly as `/admin-api/logout` reaches
`logout/logout.ts` through the logout-reader slot (`adminViews.logoutJson()`). Rule 3e's test in the root
`CLAUDE.md` answers yes in both directions.

**It answers 503 and not 404 when the reporter was never installed**, and the
two are different facts: a route that exists and cannot answer is a wiring
mistake somebody can fix, and a route that does not exist is not. The message
names the module rather than saying "unavailable".

**Nothing in the reply is a secret** — key types, key identifiers, curve names,
certificate fingerprints and validity dates, all of them already readable from
`/oauth2/jwks`, `/tls/server-certificate` and the SPIFFE bundle endpoint — and
that is a rule for anything added to it later rather than an observation about
what is in it now.

---

## `/admin-api/permissions` — A RESOURCE OF ITS OWN FOR THE CONFIGURED HALF OF ONE PAGE

Added 2026-09-01, six operations: a `GET` and five actions
(`set-permission-base`, `define-permission`, `remove-permission`,
`grant-permission`, `revoke-permission`), all of them `mirrors`-ing
`/admin/delegation`. A seventh joined them on 2026-09-02 —
`GET /admin-api/permissions/groups`, the register partitioned — and it is
argued below rather than here.

**IT IS A RESOURCE OF ITS OWN RATHER THAN MORE ACTIONS ON `/delegation`**, and
the reason is the same one the console gives for putting two headings on one
page: the acts and the permissions are two registers, and an API answering both
under one path would make a caller tell them apart by the shape of a row.

**AND `GET /admin-api/delegation` DOES NOT CARRY IT, which this paragraph said
it did until 2026-09-01.** The claim was that the API reply carried the register
in an `allowed` member *because the page it mirrors carries both*. Only the
second half was ever true: `GET /admin/delegation?format=json` adds `allowed` in
the console route, and the API handler answers `delegationView(query).json`,
which is the ACTS view — the one shared with `/admin/delegation/map` — and has
never had an `allowed` member in it. The behaviour is right and the sentence was
wrong, so the sentence went rather than the behaviour: folding the configured
register into `delegationView()` would make every caller of the acts view pay
for a walk of `ou=applications` it did not ask for, which is the reason that
function does not build it, and this resource is where the register is reachable
under its own name.

**IT IS THE FIRST TIME ONE CONSOLE PAGE HAS BEEN MIRRORED BY TWO RESOURCES**,
and rule 7 is satisfied by that rather than strained by it: the rule asks that
every page and every ACTION have an operation, not that the mapping be one to
one. `/admin/delegation` was already mirrored read-only by `GET
/admin-api/delegation`; what it grew is five controls, and those five needed
somewhere to be.

**And since 2026-09-01 the FORMS are on two console pages while the ACTIONS are
still one handler.** `grant-permission` is drawn on the client application's own
page under `/admin/applications`, where the client half of a grant is the entry
being looked at rather than an option in a list; `revoke-permission` is drawn on
both, as a row button either way. That changes nothing here, and the reason it
changes nothing is the rule: every one of those forms still POSTs to
`/admin/delegation`, `PERMISSION_ACTIONS` is still all five, and the parity
check still reads that one handler's refusal sentence. **Moving a form is not
moving an action** — making it one would have wanted a
`POST /admin-api/applications/grant-permission` beside the
`/permissions/grant-permission` that already exists, which is two operations for
one write. `admin-ui/CLAUDE.md` argues the move itself.

**`GET /admin-api/permissions/groups` JOINED IT ON 2026-09-02, AND A MEMBER ON
THE `GET` ABOVE WOULD HAVE BEEN THE SHORTER CHANGE AND THE WRONG ONE.** It
answers the register PARTITIONED — a group is a set of applications that can be
reached from one another by following grants with the direction ignored, which
`common/CLAUDE.md`'s rule 3s argues — and it mirrors `GET /admin/delegation`
like the register beside it, because the two console pages it belongs to
(`/admin/delegation/allowed` and `/admin/delegation/cluster`) are drill-downs of
that tab and rule 7's parity check reads a `NAV` path. Three things decided it:

* **`graph` on the reply above is the boundary rather than the precedent.**
  That member is one document about the whole register and its size is the
  register's. A list of groups that carried its grants would repeat the whole
  register once per group; one that did not would leave a caller no way to ask
  for a single group's rows at all.
* **It needs PAGING**, and a member of somebody else's reply has nowhere to put
  a page number. The console's own list of groups is paged, and the standing
  rule here is that a new console page gets an API resource in the same change
  and both get pagination.
* **ONE OPERATION ANSWERS BOTH SHAPES**, `?application=` deciding which, because
  they are the same question at two scales and the console draws them with one
  function. Two operations would have been two places to disagree about what a
  group is. `adminViews.permissionGroupsView()` is that function, and this handler
  and `/admin/delegation/cluster?format=json` both go through it.

An application the register has never heard of answers **200 with `group:
null`** rather than 404: having no permissions configured is the ordinary state
of most entries in `ou=applications`, which is a fact about the register and not
a missing resource. It is the same three-state honesty the `dangling` flag on a
grant carries.

**THE FIVE ACTION NAMES STUTTER UNDER THIS PATH AND THAT IS DELIBERATE.**
`/admin-api/permissions/define-permission` reads badly and `/permissions/define`
would read well — but the names are the ones in the console's hidden `action`
inputs, where the page is `/admin/delegation` and `define` alone would say
nothing about what is being defined. And `remove` and `revoke` are two different
things here: one stops a resource exposing a permission, the other takes a grant
away from a client. One vocabulary for both doors is worth more than a shorter
URL, and the parity check reads the console's own list either way.


## The directory operations, and the slot they go through (2026-09-01, and three more on 2026-09-05)

`GET /admin-api/ldap/directory`, `/ldap/applications`, `/ldap/federations`,
`/ldap/spiffe` and `/ldap/service` mirror the five console pages that moved into
`/admin/ldap/` that day, and `/ldap/roles`, `/ldap/policies` and `/ldap/peps`
mirror the three added on 2026-09-05 — when `ou=roles`, `ou=policies` and
`ou=peps` each got the page its own module's schema comment had been claiming
for weeks. They exist because of rule 7 and for no other reason —
a page of that console gets an operation here in the same change — and the
parity check in `tests/protocol/admin_api.js` is what would have noticed if they
had not.

**They reach their views through `adminViews.directoryPageJson()`, over
`admin.js`'s NINTH SLOT filled by `ldap/ldap_server.js`.** This module is
required at #19 and that one at #21, so a plain require would drag every route
registered there ahead of this API's own; and `admin.js` cannot require it
either, because that module requires `admin.js` back. The slot carries all eight
views and is validated whole — so a name added to `DIRECTORY_PAGE_NAMES`
without its view is a refused install rather than one operation answering as
though no directory were loaded. Each operation calls exactly the function that
DRAWS the page, so an operation and its page cannot come to disagree about what
is in the directory.

**`GET /admin-api/ldap` and `GET /admin-api/ldap/service` are not the same
question and neither is redundant.** The first is the six `ldap.*` SETTINGS —
what the sockets are configured to be. The second is what actually happened when
the process tried to bind them. On a host whose own slapd already holds 389 the
two disagree, and nothing else in this service can report that: the metadata
page is built by walking the express router and a raw TCP listener is not on it.

**THE GATE IS THE POINT OF THEM.** Those pages print `oauthClientSecret` and
`fedClientSecret` in the clear, which is why moving them behind the console's
gate was right; this API takes an access token rather than a browser session,
which is what keeps a test able to read the directory without signing a browser
in. Both halves of that sentence are the argument at the top of this file, not
an exception to it. **It said "deliberately not gated" until 2026-09-09** — the
sentence survived the gate by pointing at a property that was never the point:
what a test cannot do is drive a browser, and minting a token is not driving a
browser.

**Their response schemas are deliberately shallow**, and `admin_api_spec.ts`
says why beside them: what they return is DIRECTORY ENTRIES, and this directory
is schemaless on purpose, so an `attributes` member written out property by
property would be a document making a promise the store does not keep. The names
are published in the one place that can keep them right — each reply carries the
container's own `schema`, read out of the module that owns it.

**THE THREE ADDED IN 2026-09-05 ARE READ-ONLY AND SAY SO**, each pointing at
the resource that writes: `/admin-api/roles` for the role register,
`/admin-api/xacml` for the repository and for PEPs. That is the same split
`/ldap/applications` and `/ldap/spiffe` already have, and it is what keeps one
door per fact.

Two of them carry a sentence their writing twin does not, which is the whole
reason they are worth their rows rather than being a shape of the existing
operations. `/ldap/roles` says that the container is HALF the register — the
requirement is `appRequiredRole` on an APPLICATION entry, so a caller wanting
both halves resolved wants `GET /admin-api/roles`. And `/ldap/policies` says
that **a write over LDAP skips the typechecker**: every write through
`/admin-api/xacml` is statically validated so a policy that does not typecheck
is refused at write time, and an `ldapmodify` reaches the entry directly.

## `/admin-api/groups/{action}` — THE HOLE RULE 7 CANNOT SEE (2026-09-06)

`POST /admin-api/groups/create` and `POST /admin-api/groups/add-member` are new,
and what makes them worth a section rather than two rows is HOW LONG THEY WERE
MISSING and WHY nothing here reported it.

`/admin-api/groups` was a read. `/admin/groups` was a read. So this API could
put a PERSON in the directory — `POST /admin-api/users/create`, driven five
thousand times by a load job — and had no way at all to put them in a GROUP;
the only two doors onto a group in this directory were an `ldapadd` on the raw
socket and `POST /scim/v2/Groups`. The console, meanwhile, could report a
dangling member, a claimed membership and the three groups that decide who may use
it, and could create none of them.

**RULE 7 IS SATISFIED EXACTLY WHEN BOTH SIDES ARE MISSING.** It is a parity
check — every control on that console has an operation here, every operation
here names a control there — so it reports DRIFT and is silent about ABSENCE.
That is not a flaw in the rule; it is the boundary of what a parity check can
be. What found this was `tests/protocol/sts_directory_bulk_load_api.js`: a job
named "through the management API" that could not be written, because two of its
three sections would have had to reach for SCIM.

**The pattern is `/groups/:action` and the switch is in `adminActions.groupsAction()`**,
exactly as `/users/:action`'s is in `usersAction()` — two doors onto one action
must not be two readings of what was sent. That function reaches
`ldap_server.js`'s `createGroup()` and `addGroupMember()` through **`admin.js`'s
TWELFTH SLOT**, `setGroupWriter()`, for the route-order reason every slot here
has.

Four things about their behaviour are decided in that module and are worth
knowing before calling either:

* **A member that names nothing is REFUSED** (`STS-LDAP-0212`, since
  2026-11-10, #1612). The directory keeps group membership to entries that
  exist in both directions — a delete takes the DN out of every group, and a
  write may not add one that names nothing — and `GET /admin/ldap/service`
  says `referentialIntegrity: true` (#1671). It was WRITTEN, not refused,
  until then; `/admin/groups` still reports a dangling member an older store
  holds.
* **An empty group is allowed and RFC 4519 says it should not be.** `member` is
  MUST on `groupOfNames`. SCIM already creates one, and an API stricter than
  SCIM about the same store would be two doors disagreeing about what this
  directory holds.
* **`add-member` is IDEMPOTENT** — `ok: true` with `changed: false` for
  somebody already listed, so a script that adds on every run does not fail on
  its second one. Membership is asked across `member`, `uniqueMember` and
  `memberUid` together, which is how `/admin/groups` and the groups claim ask
  it.
* **The door writes nothing onto the PERSON itself.** Since #1622 the
  group's write puts the group's DN in the person's `memberOf`, for every door
  alike (`ldap/CLAUDE.md`, *The back-links*).

**REMOVING a member and DELETING a group are deliberately not here.** Both doors
exist — an `ldapmodify` or a SCIM `PATCH` for a membership, an `ldapdelete` or a
SCIM `DELETE` for a group, and `POST /admin-api/rbac` for the console roles
— and adding operations nobody asked for would be four more things for the two
doors onto them to disagree about. What did not exist anywhere but SCIM and the
socket was CREATION, and that is what was added.

**They needed no exemption in `sts_admin_api_operations.js`'s ledger.** That
walk is driven off the document — every GET, and every POST that carries an
example — so an operation with an example is driven the day it lands. Both
carry one.

## `/admin-api/xacml/monitor` is the one XACML operation about TRAFFIC

Added 2026-09-06 with the console page it mirrors. The other six describe the
repository — what policies exist, what one says, what the PDP would decide about
a subject you name; this answers what is actually HAPPENING, and it is what a
caller reaches for when authorization is misbehaving rather than when it is
being set up.

**NO POST BESIDE IT, and that is rule 7 read exactly rather than by shape**: the
page it mirrors has no control at all. A reset was refused rather than
forgotten — a console that could zero its own monitoring would make every number
on it a number somebody might have zeroed, and the audit log, which is the
durable record of a refusal, cannot be reset either.

Two things about the reply are worth knowing before reading it, and both are
distinctions a single figure would have lost:

* **`allowed` is not `permit`.** XACML has four decisions and a PEP has two
  outcomes, and what maps between them is the PEP's bias — a deny-biased PEP
  refuses a NotApplicable that a permit-biased one allows. An obligation the PEP
  cannot discharge also turns a Permit into a refusal (section 7.2).
* **`decisions.here` and `decisions.remote` are two different kinds of
  evidence.** The first was counted by this process as it happened; the second
  is what registered PEPs REPORT on their heartbeats, in their own memory, and
  goes DOWN when one restarts. `combined` adds them and the description says it
  is arithmetic rather than a measurement.

On the `pdp` row `allowed` and `refused` are **null rather than 0** — this
service produced that decision for somebody else's enforcement point and never
saw what was done with it, and a zero would be a claim about an enforcement it
was not present for. `unenforced` in the totals is what makes the four figures
reconcile; `xacml/CLAUDE.md` argues why a total that does not add up is worse
than a missing one.

## `/admin-api/consent`: a resource of its own, and why the action names stutter

The THIRD register in this family — `/admin-api/delegation` is what HAPPENED,
`/admin-api/permissions` is what is ALLOWED between two applications, and this is
what a PERSON said yes to. A resource of its own for the reason that one is a
resource of its own rather than more actions on `/delegation`: a caller that had
to tell an act from an intent from a consent by the shape of a row would be told
nothing by any of them.

`GET` carries both halves. `globals` is the OVERRIDE —
`oauthGlobalConsent` on an application's entry, which skips the prompt for
everybody and writes nothing about anybody — and `users` is the RECORD, one row
per (person, application, scope). `globals[].resource` says which application
exposes the permission where the scope resolves to one and `globals[].granted`
whether that client also HOLDS it, which are independent questions and the one
place both are visible at once. `users[].unreadable` is a value an `ldapmodify`
put on an entry that is not in the shape this service writes: it consents nothing
and is reported rather than dropped, exactly as a dangling grant is.
`storable: false` means no directory is installed behind the register, so an
answer is honoured once and forgotten.

**`windowed: true` (2026-10-22, #820)** means the directory is a window onto
the store and `users` is ONE PAGE OF PEOPLE: `usersPaging` counts people
(`noun: 'people'`), `matched` is the holders the store counted, and `counts`
of consents are the page's (`countsOf: 'page'`). `q` is then exact — a whole
username, client_id or scope — and `search` says how many holders were looked
at and whether that was all of them. The handler is asynchronous
(`adminViews.consentPageViewAsync()`), which the console's page reads too;
`windowed: false` is the whole register, as before.

**THE FOUR ACTION NAMES STUTTER UNDER THIS PATH**
(`/consent/grant-global-consent`) and that is deliberate exactly as
`/permissions/define-permission`'s is. They are the names in the console's hidden
`action` inputs, where the page is `/admin/consent` and `grant` alone would not
say whether it meant the override or somebody's answer — and those two are the
pair a caller most needs kept apart, because removing the wrong one asks the
wrong people again. One vocabulary for both doors is worth more than a shorter
URL, and rule 7's parity check reads the console's own list.

## `/admin-api/sessions` IS NOT A SHAPE OF `/admin-api/logout` (2026-09-04)

Both read `logout/logout.ts`, and they answer two different questions:

* `GET /admin-api/logout?user=` is *what is alice still signed into* — keyed on
  one identity, reaching all eleven families (ten until #38 added
  `wallet-signin`), including the ones whose rows are things this service
  HANDED OUT and cannot recall.
* `GET /admin-api/sessions` is *who is signed in at all* — across everybody, in
  the three families that have a session. **A `user` parameter on the first
  could not have answered it, because the answer has no user in it.**

It exists because `/admin/sessions` does, which is rule 7, and it was written in
the same change as the page. `POST /admin-api/sessions/revoke` is
`terminate(key, [id])` — the SAME function `POST /admin-api/logout/selective`
calls — so two operations sit over one termination, which is what the parity
asks for when the console grows a button rather than a second implementation.
The row carries both fields the write needs (`key` and `id`), so a caller never
has to construct one.

Three things a caller has to be told and the description does tell:
`expiresAt: 0` means NO EXPIRY and not the epoch; `expiryRule` says which of
three arithmetics produced the number; and on a Kerberos row the revoke does
MORE than the row names, because that protocol has no per-ticket revocation.

**`POST /admin-api/sessions/end-all` (#1520, ASVS 5.0.0 7.4.5) WALKS
NOTHING.** It writes one instant, `authn.sessionsEndedBefore`, as a realm
override, and `Authn.sessionEnded()` reads a session started before it as
expired: the cost is one setting whatever the population, which a walk of a
realm of millions could not promise (the constant-cost rule). Each session then
ends as an expired one does, and the act itself writes one `session.end` row
naming every sign-on session. **THE TOKENS OF THOSE SESSIONS END TOO, BY THE
SAME INSTANT (ASVS 5.0.0 7.4.1)**: `admin_stats.isRevoked()` asks
`Authn.endedWithEverySession()`, whose rule is one sign-out's
(`endsWithSession()`), at one keyed read for each token presented from then
on. The act then walks the
register (`revokeWhereAsync()`) for the status list alone, which another cell
and a resource server read, and answers ok if that fails (STS-ADMIN-1163).
That walk is in the request, as Revoke all's is; cut off, it is finished by
Revoke all. **The act reaches the
realm it is made in, and made in the DEFAULT realm it reaches every realm**
(rcbj, 2026-12-30: that realm's administrators administer the service). Every
reader takes the later of the realm's instant and the service's
(`config.laterOfRealmAndProcess()`), or a realm that had ended its own would
keep the older one; `AdminActions.endEverySession()` walks and audits each
realm. A code, device code, CIBA request or credential offer granted before it is
refused at redemption (`Authn.grantEndedWithEverySession()`). A GNAP grant is
refused at use, `GnapRevocation.sessionProblem()`.

**`GET /admin-api/tokens` grew a `session` parameter beside it**, which is the
join between the two resources: every browser-session row carries the
`sessionId` a token issued under it records.

**SEVERAL ACCOUNTS IN ONE BROWSER (#561, drawn since #731)**: every row
carries `accountSet`, the browser's account set a browser session is in
(`''` on every other row, and on every row with `authn.multipleAccounts`
off), and `?q=` with it lists that browser's sessions — the page links each
row's short id there. The set's id is not a secret; the cookie's handle is,
and no answer carries it. Beside the rows, `accountChoices` is `{ enabled,
counts }`: `admin_stats.accountChoiceCounts()`, the seven counters every
process keeps, which the page draws as its *Several accounts in one
browser* tab. Both are answered by `AdminViews.sessionsView()`, the one
function behind the page and the operation, so rule 7 holds by
construction (`tests/multi_account_concurrency.js` 7).

## `/admin-api/caep/sessions`, AND THE GAP THE PARITY CHECK FOUND

`/admin/caep-sessions` is a page of the console and had no operation naming it:
the CAEP GET beside it mirrors `/admin/caep`, and **one operation cannot mirror
two pages**. Nothing noticed until `tests/protocol/admin_api.js` was run against
a tree where that page had a drill-down worth mirroring — the gap pre-dated the
change that exposed it, which is the argument for the check rather than against
it.

ONE OPERATION ANSWERS BOTH SHAPES, `?session=` deciding which, for the reason
`/admin-api/permissions/groups` gives: the register and one session's history are
the same question at two scales, drawn by one function, so two operations would
be two places to disagree.

**The console's three CAEP forms all POST to `/admin/caep` now**, wherever they
are drawn — the applications page's arrangement with `/admin/delegation`, and
for its reason: moving a form is not moving an action, and a route per page
would have wanted an operation per page over one function.

## `/admin-api/roles`: the register, the preview, and the one read that is not a page

Three shapes under one tag, added 2026-09-05 with the role register itself.

`GET /admin-api/roles` is the register whole — the six built-in roles, every
configured role with its three membership lists, and every application that has
been NARROWED. That last list is the reason this operation exists rather than
being `/admin-api/ldap/roles` with a filter: **the two halves of a role live in
two containers**, membership on the role entry and the requirement
(`appRequiredRole`) on the application entry, and this is the only surface that
resolves them together. `requiring[].unknown` is what that resolution buys — a
role an application demands that NOTHING defines, which refuses everybody,
silently and correctly, and looks exactly like the application being broken.

`POST /admin-api/roles/:action` is the five writes: `create-role`,
`delete-role`, `add-member`, `remove-member` and `describe-role`. Creating and
populating are separate on purpose, because a role is worth creating before
anybody holds it — an application can be narrowed to it first and the register
will then say so.

`GET /admin-api/roles/preview` is the one worth reading the code for. **It is
the SAME call the nine issuance sites make** — `common/issuance_gate.check()`,
through `xacml/xacml_role_pep.ts`, against the policy `xacml.issuancePolicy`
names — so a preview that agreed with the enforcement only by coincidence is
impossible. That is the only reason it is worth having, and it is why the
answer arrives through `admin.js`'s ELEVENTH SLOT rather than through anything
this module could compute.

**It is not `POST /xacml/pdp`**, which asks the same engine a different
question: an arbitrary request against the repository ROOT, which is the policy
about somebody else's boundary. Two questions, two documents.

### `answered: false` is not leniency, it is the page's own shape

`preview` needs an `application` and a `subject` and declares NEITHER required.
A GET of `/admin/roles` with no parameters draws the form and no answer, so the
operation answers 200 with `answered: false` and says what was missing — this is
a READ, and a read with no question in it has nothing to refuse.

**There is deliberately no `decision` member on that reply.** The hazard is
gone by construction rather than by care: `issuance_gate.check()` ALLOWS a call
that names no application, so an operation that fell through to the gate would
hand back a Permit meaning "you did not ask". `answered` is the first thing to
read, and `available: false` is the separate fact that the XACML family is not
loaded in this process at all.

### `gated` and `enforced` are two different offs

`GET /admin-api/roles` reports both because they are reached differently and a
caller diagnosing "why is nothing being refused" needs to know which one it is.
`gated: false` means the XACML family is not loaded, so `issuance_gate.js` has
no decider and every issuance is allowed whatever the register says.
`enforced: false` means `roles.enforceIssuance` is off — the same outcome by a
different route, and the way back if a policy edit locks something out.

## THE OFF SWITCH IS DEVELOPMENT'S ALONE, AND THE SESSION FALLBACK IS GONE (#446, 2026-10-05)

**This section was *THE POLICY SITS ABOVE THE ROLES, AND ONLY WHERE THIS API IS
GATED AT ALL* (2026-09-06)**, and described what product mode did with
`adminApi.authRequired` off: `mode.gatesManagementApi()`, then the console's
session and its roles through `adminViews.gateStateFor()`, then
`common/access_gate.ts` above them (#411 gave that branch its test). All of it
is removed. rcbj's decision on #446:

* **`adminApi.authRequired=false` is honoured in development mode only.** The
  row carries the `onlyWhile` marker on `mode.opensManagementApi()`, so product
  refuses the write (`STS-CORE-0103`) and reads a stored `false` as `true`,
  logged once (`STS-CORE-0106`). `AdminApi.tokenRequired()` is the one reading,
  and the gate, the index's `protected`, the OpenAPI document and the startup
  banner all ask it — a report reading the stored value would say "open" about
  an API that is refusing.
* **Why**: the admin console is becoming a static application that calls this
  API with the signed-in person's own token (#446). This API's gate is then the
  console's only gate, so a setting that opened it would open the console too,
  and there is no console session left to fall back on.
* **A console session is not a credential here, in either mode.** The
  sentence under *IT IS A DIFFERENT CREDENTIAL FROM THE CONSOLE'S* is now true
  without an exception.
* **The recovery path in product is `adminApi.clientSecret`**, pinned before
  the start, so the seeded `sts-api-client` can always mint a token.
  The bootstrap paragraph above already says a deployment that does not set it
  has an administrative surface it cannot reach; with the fallback gone that is
  the whole of the way back in.
* **`STS-API-0006`, `0007` and `0008` are retired**, kept in the table.

**The policy layer still runs wherever the token is required**, in both modes,
with the subject taken from the verified token. With the switch off in
development there is no credential, so no subject, and the policy is not
asked: a policy whose built-in document refuses an unauthenticated subject
would close the recovery path, and a policy layer must not be the thing that
removes it.

`tests/admin_api_auth_required_mode.js` holds it (it was
`admin_api_session_gate.js`).

## THE AUDIT ACTOR IS THE TOKEN'S SUBJECT (#446, 2026-10-05)

Until #446 every row this API wrote named nobody. The comment at three call
sites said why: *this API authenticates a CLIENT rather than a person, so an
empty actor is the honest answer*. That was true while the only tokens it saw
were `client_credentials` ones. The console is becoming a client of this API
that presents the signed-in PERSON's token, so the subject the gate verifies
is who did it.

* **The gate writes `res.locals.apiCaller`** once the policy has allowed the
  call: `{ kind, name, clientId, realm }`, from the same
  `rolePermissions.effectiveRoles()` answer the roles were decided on. A
  person's name, or the client's id on `client_credentials`.
* **`callerNameOf(res)`** is what a handler passes as `actor`. It never reads
  the request.
* **Every action is HANDED the caller, never through its body** (rcbj on
  #1579, 2026-11-11). Each handler passes `callerNameOf(res)` as `actor` in
  the action's context argument — `{ via: 'api', actor, … }`, the shape
  `usersAction`, `applicationsAction`, `rolesAction`, `policiesAction`,
  `rbacAction` and `mfaAction` already took — and so do `logoutAction`,
  `permissionsAction`, `groupsAction`, `saml2Action` and `consentAction`
  since #1579; the spread tables' acts (`scim_clients_api.ts`,
  `secret_destinations_api.ts`, `passkey_report_api.ts`,
  `post_login_activities_api.ts`, `branding_api.ts`) read
  `res.locals.apiCaller` the same way, and `uma_api.ts` and `authzen_api.ts`
  `req.adminApiCaller`. **Until #1579 the carrier was the body:**
  `nameActor(req, res)` wrote the subject into a JSON body's `actor` member
  after the schema had passed (#446), and the actions read `body.actor` — the
  one member an action read that the model does not declare, typed
  `IyaApi.NamedActor`. rcbj decided on #1579 that an action reads no body
  member the model does not declare; `nameActor()`, `NamedActor` and every
  `body.actor` read were deleted, and `tests/admin_api_action_actor.js` holds
  one act of each family that took it from the body to a row naming the
  caller. A caller's own `actor` is still refused by the closed schema (400,
  `STS-API-0009`), like any member the model does not declare. One thing the
  move changed: the context is the gate's answer whatever the body's media
  type, so an act whose body is not JSON names the caller too, where the
  body's carrier left it nobody; and with no token (development's open API)
  an open schema's `actor` is no longer read, so nobody is named.
* **THE NAME IS FOR THE ROW (#539).** Whatever needs the caller as a PERSON (a
  role, a group, an ownership, a registration, their entry) passes the caller
  itself and asks `common/caller_identity.ts`. `tests/admin_other_realm.js`'s
  guard lists the uses that are neither. The row says the realm of an actor of
  another one in `detail.actorRealm`, which `audit.js` adds.
* **`common/audit.js`'s HTTP row reads `res.locals.apiCaller` first**, before
  the sign-on cookie's resolver: the credential that let the call in is the
  token.
* **With no token there is nobody to name.** That is development's open API
  only (above), and its rows name nobody, as they always did.

`tests/admin_api_actor.js` holds it.

## EVERY PAGING ANSWER SAYS WHAT MOVES IT (#446, 2026-10-05)

`adminViews.pagingJson()` answered `page`, `pages`, `perPage`, `firstRow`,
`lastRow` and `total`. It answers `param` and `noun` as well: the query
parameter that moves that list (`page`, or `jobsPage` for a list named
`jobs`) and what its rows are counted in. The console's renderer was handed
its own paging object and read them there; a page drawn from the API's answer
alone could not draw the paging control. Additive: nothing was renamed, and
`tests/pki_revocation_paging.js`, which pinned the exact answer, pins the two
new members too.

## A PAGE WITH NO FORM GETS AN OPERATION TOO, NOW (#446, 2026-10-05)

Rule 7 asks for an operation per CONTROL, so the drill-downs that only draw
something had none: the delegation pictures, the federation picture, the
credential lineage. That was the rule read exactly, and it stops being
enough when the console is a static client of this API: such a page shows
things only this process knows.

**`GET /admin-api/delegation/map` is the first, and the pattern for the
rest.** It answers `AdminViews.delegationMapModel()`, in `admin-core/` as
`tests/admin_actions_layer.js` requires of anything this API asks (it was
written on the console first, and that test refused it): the page's own JSON
(the graph, the filter, the counts) plus the three things the browser cannot
work out —

* `looks`, what each node IS (label, shape, identifier, console link), which
  `delegationLooks()` asks the directory and the application registry — moved
  to `admin-core/admin_views.ts` with `delegationNodeLook()`, the console's
  methods of those names now delegates;
* `svg`, the drawing, laid out by dagre on the server, with its links;
* `summary`, the counts the filter's choices show.

**SINCE #444's PHASE 2b (2026-11-14) THE CONSOLE LAYS THE PICTURES OUT
ITSELF** from the graph and `looks`, with the very code `svg` is drawn with
(`admin-ui/web_delegation_map.ts`, `web_federation_diagram.ts`,
`web_geo_map.ts`), so the answers ADDED what that code reads and the server
had kept to itself — `drawing.verifiesCredentials` on every picture, the
federation map's node names and `looks`, Geolocation's `drawing.map` — and
removed nothing. `svg`, `picture.svg` and `format=svg` stay (#1768). The
console lays the page out from the data. When the request names a language,
those SVG members are redrawn from the translated answer
(`admin-ui/picture_svg.ts`), so they are that picture; with no language they
are the English the model laid out. `admin-ui/CLAUDE.md`, *The pictures are
laid out in the browser*, has the rest.

`format=svg` answers the document alone with no links, as the page's own
`?format=svg` does. The five filter parameters are declared once
(`delegationFilter`) for it and for `GET /admin-api/delegation`.

**THE PAGE'S ROUTE IS NOT YET BUILT ON THE MODEL.** The model makes the same
four calls the route makes; the route is left alone until its page is
converted, when both become this one function.

**STILL WITHOUT AN OPERATION**, each needing the same treatment:
`/admin/delegation/chain`, `/application`, `/user`, `/allowed` and the picture
on `/cluster`; `/admin/federation/map`; `/admin/tokens/credential`. Two the
first inventory listed need none: the key-history rows already carry each
certificate's PEM, and the PKI pane's export is `POST /admin-api/pki/export`.

`tests/admin_api_delegation_map.js` holds it.

## A TOKEN DIES WITH THE SIGN-ON SESSION IT WAS ISSUED ON (#446, 2026-10-05)

The server-rendered console held a relying-party session that named the
sign-on session it came from and ended with it, so a sign-out or an expiry
closed the console at once. A console that is a client of this API holds a
token instead, and a token is good until it expires unless somebody asks. The
gate asks, straight after the revoked-or-disabled check, all of it in
`common/token_standing.ts` (401 `invalid_token`, `STS-API-0126`; 503
`STS-API-0154` where the token register could not be read).

* **NO TOKEN CARRIES A SESSION IDENTIFIER**, and none was added. The token
  registry was told which session an issuance ran on (`signJwt()`'s third
  argument) and is asked by `jti` (`stats.sessionIdOfJtiOrThrow()`); the session is
  asked of `authn/` through `oauth2.sessionIsLive()`. Both in the realm that
  issued the token, which is where the code flow ran.
* **IT IS FOR EVERY CLIENT, NOT THE CONSOLE'S ALONE.** An administrative token
  a person was issued through a sign-in should not outlive that sign-in,
  whichever application asked for it.
* **A TOKEN ISSUED ON NO SESSION IS NOT REFUSED**: `client_credentials`, and
  the API explorer's until the cutover. There is nothing to end.
* **NOR IS ONE THE REGISTRY NO LONGER HOLDS.** The registry is capped and
  drops the oldest, and a token it forgot answers no session and is honoured
  until it expires. Refusing it would turn a cache's eviction into a
  sign-out. The access token's own lifetime is the bound on that window.
* **`oauth2` IS REQUIRED BY THIS MODULE FOR THAT ONE QUESTION.** It is built
  at 9 and this at 19, so it is a cache hit that moves nothing.

`tests/admin_api_session_bound.js` holds it: the same token before and after
its session ends, a second session of the same person that goes on working,
and a token issued on no session.

**THE GATE READS THOSE ROWS OFF THE EVENT LOOP (#880, 2026-11-11).** The
checks above stay synchronous. Before them, `AdminApi.warmGateRows()` asks
the token row (`stats.warmTokens()`), then the session id that row holds
(`authn.warmSessionAsync()`), then the person (`ldap.warmSubjectsAsync()`,
which puts the window slot and notes the UUID — `entriesByUuidsAsync()`
does neither). The roster still reads the bootstrap administrator by
username (`existingUserEntry()`), and the owner check lists service
accounts (`serviceAccountNames()`). Those are warmed in the token's realm
too: `warmUserNamesAsync()` puts the `uid=` key, absence included, and
remembers the `byName` answer until a write under `ou=users`, and
`serviceAccountNamesAsync()` fills the list the synchronous call keeps.
An absence at `uid=<name>` is not treated as nobody.

**THE REMEMBERED ANSWER IS READ BY THE GATE'S CHECKS AND NOTHING ELSE
(#880's review, 2026-11-13).** The first version wrote an answer down on
every `existingUserEntry()` lookup in a windowed process, so every name
presented at any sign-in, before authentication, became an entry of an
unbounded Map, and a remembered "nobody" was trusted by the creates too
(`ldap/CLAUDE.md`, *THE CONSOLE GATE'S REMEMBERED USERNAMES*). So the
continuation `admit()` no longer calls `next()`: it marks `admitted`, and
`runAdmit()` runs it inside `ldap.withRememberedUserNames()` and calls
`next()` after that returns. A handler the gate admits, which may create a
person, therefore never reads a remembered answer. The one read after
`next()` that does is the bootstrap administrator's flags
(`admin_rbac.ts`'s `bootstrapState()`, asked by `GET /admin-api/me` and the
roster), which creates nothing. A warm that fails
holds nothing and the same checks run; the decision is not cached, and a
failed warm is not a refusal of its own. Applications stay resident, so
`applications.load()` is not this cost. The group index's `classesUnder`
read is once per `groupsVersion` and is not part of this change.
`tests/admin_api_gate_warm.js` holds it, against a window and an on-demand
reader that count synchronous reads: the first request and the next one
do none for the token, the person, the bootstrap name or the service
accounts. The session in that child lives in the memory map, so the test
records that `warmSessionAsync()` was asked and does not arm the session
bridge. 8081 was not re-measured.

## `GET /admin-api/me` — WHAT THE GATE DECIDED FOR THE CALLER (#446, 2026-10-05)

The console is becoming a static application whose only knowledge of its
reader is the access token it presents. What the server-rendered console
learned from `adminViews.gateStateFor(req)` — who is signed in, which
authority they are, what they hold, which pages `admin-ui/admin_scope.ts`
hides from them, whether the roster is still open — this operation tells it.

* **IT REPORTS THE GATE'S DECISION AND MAKES NONE.** The caller, scopes and
  roles are the ones the gate left on `res.locals.apiCaller` for this very
  request. `read` is "ADMIN_READ is among the roles the gate handed the access
  policy" and `write` the same for ADMIN_WRITE, which are held ∩ carried
  (#303). A second reading of the roster here could disagree with the gate
  that has just let the request in.
* **`holds` IS THE OTHER HALF (#2168).** The console signs in with `admin:read
  admin:console`, so `write` and `security` are false on its first token for
  everybody; `holds` is held ∩ DECLARED — the roles the subject holds now
  whose permission the client may still be issued, whatever this token
  carries (`heldAdminRoles()`) — and the console draws forms from it and the
  frame's banner (`consoleGateOf()`) says what the reader may do. It decides
  nothing: the gate asks held ∩ carried of every call. Beside it the gate
  names a missing scope on its two refusals a missing scope ends in —
  `WWW-Authenticate: <scheme> error="insufficient_scope", scope="…"` on
  STS-API-0005 (the operation's scope, `admin:write` too for a console form
  helper, `owner:write` beside it for an owner's write) and STS-API-0138
  (`admin:security`), status, code and body unchanged, and only where the
  token LACKS the scope (`challengeMissingScope()`), so a subject who lost
  the role is not sent round a second authorization that cannot help.
* **THE ROSTER IS ASKED FOR WHAT ONLY IT KNOWS**: whether the console is open
  to anybody, and the bootstrap administrator's state (`console`). Asked for a
  person only, in the token's realm; one that cannot be read reports itself
  unavailable rather than failing the call.
* **`authority` IS THE TOKEN'S REALM**: `service` for a default-realm token,
  `realm` for a realm's own, as the gate's two keys decide (#32). `pages` is
  the console's page list less what `adminScope.pageVisible()` hides from that
  authority, so a realm administrator is not shown a service page.
* **WITH NO TOKEN THERE IS NO CALLER** — development's open API — and both
  `read` and `write` are true, which is what that state means.
* **IT MIRRORS NO CONSOLE PAGE**, and its `mirrors` says so in words, as the
  MDM feed's does: it is the banner and the navigation filter every page
  draws.

`tests/admin_api_me.js` holds it.

## `/admin-api/mfa`: A REPORT AND A RESET, AND DELIBERATELY NO ENROL (2026-09-10)

**THE CONSOLE PAGE THIS MIRRORED IS GONE AND THIS RESOURCE IS NOT.**
`/admin/mfa` arrived on 2026-09-10 and lasted hours: it edited the `totp.*`
settings AND drew a roster of who held a second factor, and one page cannot be
filed by both halves. The settings are `/admin/totp` and `/admin/webauthn` under
Protocols; the roster is columns on `/admin/users`, and the per-person detail
and both Clear buttons are on that person's own row.

Rule 7 says a console control owes an operation. **It says nothing about an
operation whose page moved**, and deleting a working one to tidy a table would
be a regression dressed as consistency — the same argument `GET
/admin-api/users/new` is kept on, one section up. So this stays, `mirrors`
points at the page that absorbed it, and `adminViews.mfaRosterJson()` answers
OUT OF THAT VIEW rather than scanning the credential store a second time: two scans would be
two answers to how many people hold a second factor, agreeing until the day they
did not.

**BOTH ACTIONS ANSWER ON TWO PATHS NOW** — here and as
`POST /admin-api/users/{clear-totp,clear-key}`, one switch reached two ways,
because the console control moved and a caller's script did not. Their request
schemas take BOTH spellings of the person (`username` and `user`) for the same
reason: a caller that followed the other path's example must not be refused with
a message about a member of the request rather than about the person.

**THE MISSING OPERATION IS THE INTERESTING ONE.** There is no `enrol`, and it is
a refusal rather than an omission: enrolling an authenticator means being SHOWN
a shared secret, so an operation here would be an administrative door that mints
a working second factor for any account — after which whoever called it holds
that account's second factor. Enrolment happens where the person is
(`/portal/mfa`) or where a credential authorises it (`/portal/activate`).

**`clear-totp` ANSWERS 400 FOR AN ENROLMENT NOBODY HOLDS**, where
`rbac/grant` answers 200 with `changed: false` for a role somebody already has.
The difference is worth stating because it looks like an inconsistency: a grant
has an idempotent reading a script wants — *make sure they hold this* — and a
clear does not. The caller asked to clear a specific thing and it was not there.

**`clear-key` GOES THROUGH `credentials.removeKey()`**, which is what carries
the refusal that matters: it will not remove the last way in. An operator must
not be able to do what the owner is stopped from doing.

**IN PRODUCT A CLEAR NEEDS A STATEMENT AND A RECENT SIGN-IN, AND THEY ARE TWO
DIFFERENT CHECKS.** The statement (`evidence`, #1504, #1558, ASVS 5.0.0 6.4.4)
is asked in `admin-core/admin_actions.ts`'s `evidenceRefusal()` by every
factor-clearing act — `clear-totp`, `clear-key`, `clear-backup-codes`,
`clear-email-factor`, `disable-mfa`, `disable-primary-keys` — because the
console and this API both reach it there, and it goes on the audit row:
clearing a lost factor is how an account is taken over, so the row says how
the person was identified. The recency (#1538, ASVS 5.0.0 7.5.1) is this
module's: `REAUTHENTICATED_ACTIONS` in `admin_api.ts`, answered 401
`insufficient_user_authentication` with `max_age` as RFC 9470 says
(`STS-API-0145`), so the console re-signs in in its popup and resends. It is
asked only of a token with a person behind it; a `client_credentials` caller
has nobody to ask. **The same six acts are on that list since #1577**:
`disable-mfa` and `disable-primary-keys` had the statement and not the
recency, so the two widest removals were the two a stale sign-in could make.
The console needs nothing per action — `web_runtime.ts` reads the challenge
off any 401.

**SINCE #2161 (ASVS 5.0.0 7.5.3, rcbj 2026-11-24) THE RECENCY IS ALSO ASKED BY
FAMILY, AT THE CHOKE POINT.** `REAUTHENTICATED_ACTIONS` stays a list of action
names that the two handlers check. The other sensitive acts are declared by
family: `RECENT_SIGN_IN_TAGS` (Admin roles, Roles, Trust realms, PKI,
Configuration), `RECENT_SIGN_IN_ROUTES` (`/keys`, `/encryption`,
`/tls/trust`, `/secret-destinations`, whose `Service` or `Directory` tag also
covers acts that are not sensitive), and `RECENT_SIGN_IN_ACTIONS` (the krbtgt
rotations and `reset-person-keytab` on `/kerberos/principals`). Every request
the gate classifies as a Security Administrator's change (#645, kept on
`res.locals.securityChange`) is asked as well. `registerRoutes()` asks
`AdminApi.recentSignInFamilyOf()` for every POST, after the body check and
before the handler, so **a new action or route in one of those families is
covered without an edit**. Only a `writesNothing` act is left out. **The
settings are not split into security settings and the rest.** That would be
a list a new security setting could be left off, so every `config/*` write
is asked, `global.mode` among them. The window is the same setting, and
`tests/admin_api_recent_sign_in.js` holds the table and one operation per
family, stale and fresh. `tests/protocol/console_signin.js`'s `api()` signs
in again with `prompt=login` on the 401, as the console's popup does, so a
console job that runs longer than the window keeps working.

**#2247 (ASVS 5.0.0 7.5.3, the Level 3 re-sweep, 2026-11-25) WIDENED THE
FAMILIES TO EVERY ACT THAT DECIDES WHO CAN SIGN IN, WHAT THEY ARE ISSUED OR
WHERE IT GOES.** #2161 had missed the XACML/ALFA policies, the federation
relationships and the applications; a sweep of every other tag added the
rest. The verdict on each tag, route and action, and the ones deliberately
NOT asked (the revocations and sign-outs, CAEP/RISC, GNAP's two acts, the
verifier, provider commands, the scheduler and the other housekeeping), is
the comment above `RECENT_SIGN_IN_TAGS`, which is the one copy. The rule for
choosing: **a tag is taken whole** where nearly every act on it is sensitive
and the rest share an action with ones that are — an application's
description is changed by the same `set` as its redirect URIs, so splitting
`set` by attribute would be the list a new attribute is left off; the cost
is at most one re-sign-in per window, since the window counts from the
sign-in. **A route** where the tag is shared (`/attribute-sources`,
`/hardware-tokens`, `/openpgp` under `Directory`; `/kerberos/trusts`,
`/kerberos/claims`; `/claim-providers`; `/ssf`; `/listeners`;
`/audit-export`). **Actions** where the route's other acts are ordinary or
only take away: `/users` (activation link, `stop-requiring-mfa`,
`add-certificate`, the service-account acts, `set-may-act` and its
neighbours, `answer-ciba-request`), the RESTORES on `/tokens` and `/logout`,
and `/mail`'s `save-template`. The two-person replay is untouched: it calls
the handler directly and `decideHeld()` asks the APPROVER's sign-in first.

## THE WRITE BUDGET (#2247, ASVS 5.0.0 2.4.2)

**Every POST that writes is counted by the token's realm and subject**, in
`AdminApi.overWriteBudget()`, after the body check and the recent sign-in
and before a hold (a held act counts once; its replay is not counted), with
`/account-api`'s mechanism, `websecurity.subjectActShared()` (#2167). A
person's token counts against `adminApi.writesPerSubject` (1200 in product,
0 in development) in `adminApi.writeWindowS` (600 s): two writes a second
for ten minutes, about four times what the busiest console session sends,
since the console makes one POST per act. **A program — a
`client_credentials` token, keyed by client, or a service account's
(`stsServiceAccount`), keyed by subject — is not counted by it** and only
against `adminApi.programWritesPerSubject`, 0 (no limit) in every mode:
provisioning bursts are legitimate and their size is the operator's to know.
All three rows are `perProcess`, so a realm administrator cannot lift the
budget their own token is counted in. A form helper (`writesNothing`) is not
counted. Over it: **429, `Retry-After`, `STS-API-0148`**, `{ ok: false,
errors }` — English, as every refusal here is; the console draws no
`messages`, so none are sent, and the `default` response model
(`RefusalFailure`) already holds the answer, so no model changed. The wrapper
stays synchronous while no budget applies. `docker-compose-run-tests.yml`
sets `ADMIN_API_WRITES_PER_SUBJECT=0`, as it does #2167's.
`tests/admin_api_write_budget.js` holds it.

**A PERSON IS ALSO HELD TO A BURST BOUND (ASVS 5.0.0 2.4.2's human
timing)**: `adminApi.burstWritesPerSubject` (40 in product, 0 in
development) in `adminApi.burstWindowS` (10 s), both `perProcess`, counted
beside the window by `subjectActShared()`'s `burst` argument (its comment
argues two fixed windows over a token bucket). Same refusal and code; asked
only while the window budget is on. **A program is never passed a burst**:
rcbj's "the 'admin writes are unlimited by default' stays" — a program's
writes are uncounted while `adminApi.programWritesPerSubject` is 0, and
never burst-bound when it is set (`admin_api_write_budget.js` 3d-3f).


## `GET /admin-api/tls-connection` — MONITORING → TLS CONNECTION (#597, 2026-10-12)

Rule 7's twin of `/admin/tls-connection`, which replaced the development
pages `/tls` and `/tls/forwarded` (rcbj's decision 3 on #591): what this
service saw of THE REQUEST THAT CALLED IT — its TLS connection, the client
certificate on it, and its forwarding headers with what was believed. Admin
Read, in both modes; it changes nothing. The view is `tls/tls_server.js`'s
`connectionView()`, required LAZILY in the handler (that module is at 20,
after this one, and its routes are registered at its require). Pinned to the
front process with the page (`common/request_pool.js`'s `NEVER_DISPATCHED`),
because a worker's socket is the unix socket from the front process. Not a
service operation: a realm administrator may call it. `tls/CLAUDE.md` argues
the rest; `tests/tls_connection_page.js` and
`tests/protocol/sts_tls_connection.js` hold it.

**AND THIS IS NOW THE TRUSTSTORE'S ONLY RUNTIME DOOR BESIDE THE CONSOLE'S**
(#597): the open `POST /tls/trust` and `/tls/trust/clear` were deleted, and
`tests/tools/pep-credential.js` has no fallback.

## `POST /admin-api/node-health/collect-garbage` — NODE HEALTH'S ONE CONTROL (#611, 2026-10-13)

Rule 7's twin of Monitoring → Node Health's Collect buttons, which post to
it (`mirrors: 'POST /admin/node-health'`): a full V8 garbage collection in
the answering node's front process (`target: 'front'`), one of its worker
threads (a `threadId`), or all of them (`all`, the default), answered with
each isolate's heap before and after and its pause. The handler calls
`nodeHealthAdmin.collectGarbage()` and nothing else, passes
`callerNameOf(res)` as the audit row's actor, and turns its `status` and
`errorCode` into the reply's status and `mark()`. Nothing else it needed was
new:

* **IT REACHES THE FRONT PROCESS** because its path is under
  `/admin-api/node-health`, which `request_pool.js`'s `NEVER_DISPATCHED`
  already names (a segment-boundary prefix).
* **ADMIN WRITE**, because it is a POST; **A SERVICE OPERATION**, because its
  `mirrors` is a page in `admin_scope.ts`'s `SERVICE_PAGES`, so a realm's own
  token is refused (`STS-API-0112`) by `realmTokenRefusal()` as every other
  service operation is.
* **ITS EXAMPLE IS RUN** by `sts_admin_api_operations`, which replays every
  example: `{ target: 'all' }` collects every isolate of the node it reaches,
  a pause of milliseconds on a test stack.

`admin-ui/CLAUDE.md` (*A full garbage collection, on demand*) argues the
rest; `tests/node_health_page.js` section 10 and
`tests/protocol/sts_node_health.js` section 6 hold it.

## `/admin-api/tls/trust` — THE TRUSTSTORE'S GATED RUNTIME DOOR (2026-09-12)

`GET /admin-api/tls/trust` (paged with `page` / `per`) and `POST
/admin-api/tls/trust/{add,remove}`, mirroring `/admin/tls/trust` through
`adminViews.truststoreJson()` and `adminActions.truststoreAction()`, which reach
`tls/tls_server.js` through the console's thirteenth slot. **This file's own
middleware is the whole of the credential**: `admin:read` lists and
`admin:write` changes, by method, so nothing in the two rows re-checks it — and
that is exactly what `tls/tls_server.js` said the runtime door had to be built
behind rather than copied.

Four things a caller has to be told, and the descriptions tell them:

* **IT IS THE PROCESS'S TRUSTSTORE**, so every realm prefix reads and writes the
  same array; and with request workers both operations are answered by the front
  process (`NEVER_DISPATCHED`), because a worker's copy of the array configures
  no listener.
* **A RUNTIME ANCHOR IS PERSISTED** (2026-09-12; this bullet read *nothing is
  persisted* until then) — in `ou=trustAnchors` in the default realm's
  directory, so it survives a restart wherever the directory does and reaches
  every other process against the same store. `persisted` in each reply says
  whether it was written down. A removed `file` anchor still comes back.
* **NO BULK CLEAR, AND `add` IS ALL OR NOTHING** on a block OpenSSL cannot
  read. `remove` takes ONE fingerprint and a bodyless POST removes nothing —
  which matters because `tests/protocol/sts_metadata.js` posts to every route
  with no body.
* **NO PRIVATE KEY IS IN ANY REPLY** — the truststore holds certificates only.

**`sts_admin_api_operations.js` HOLDS BOTH ACTIONS OUT OF ITS EXAMPLE REPLAY**
(`REPLAY_HELD_BACK`), for the reason `spiffe/rotate` is held back: the replay
runs in a throwaway realm and this array has no realm, so an example that were
ever a real certificate would be left in every later job's handshakes. Its
`theTruststoreRoundTrips()` drives them instead, at the root, with a CA it mints,
and asserts a read-only token is refused the write.


## `/admin-api/kerberos/trusts` — THE KERBEROS TRUSTS (#430 Phase 4, 2026-10-20)

`GET /admin-api/kerberos/trusts` (`per`, `trustsPage` answered by
`trustsPaging`, and `trust` for one record whole) and `POST
/admin-api/kerberos/trusts/{add,update,enable,disable,rotate-key,remove,pair}`,
mirroring the Trusts tab of `/admin/kerberos` through
`adminViews.kerberosTrustsJson()` and `adminActions.kerberosTrustsAction()`,
which require `kerberos/krb5_trusts.ts` lazily (it is built by the
composition root at 14c). Rule 7: seven controls, seven actions. Three things
a caller is told:

* **ONE REPLY CARRIES KEY MATERIAL, ONCE**: a key this service generated, in
  `shown`, `no-store`. A trust password is never returned, and no read
  carries a key (`tests/protocol/sts_kerberos_trusts_api.js` searches every
  one).
* **`remove` WANTS `confirm` REPEATING THE PARTNER REALM**, the console's typed
  confirmation as a field, because it takes the keys with it.
* **`pair`, AND `rotate-key` WITH `mirror`, ARE A SERVICE ADMINISTRATOR'S**:
  each writes the partner trust realm's record, which a realm token may not
  (`admin-ui/admin_scope.ts`, `STS-API-0112`).

The application view (`GET /admin-api/applications?application=`) carries
`page.krb5Across` for a Kerberos service, the console's *Across trusts*
panel; `kerberos/CLAUDE.md` argues all of it.

## `/admin-api/kerberos/principals` — THE STORED KERBEROS KEYS (2026-09-12)

`GET /admin-api/kerberos/principals` (paged with `per`, `peoplePage` and
`servicesPage`) and `POST /admin-api/kerberos/principals/{create-service,
rotate-service,delete-service,clear-person-keys}`, mirroring
`/admin/kerberos/principals` through `adminViews.kerberosPrincipalsJson()` and
`adminActions.kerberosPrincipalsAction()`, which require
`kerberos/krb5_person_keys.ts` in the ordinary direction — it registers no route,
so neither a cycle nor a route move is possible and no slot was added (and no
forwarded collaborator, so `tests/admin_actions_layer.js` did not change).

Four things a caller is told, and the descriptions tell them:

* **CREATE, ROTATE AND `reset-person-keytab` ARE THE ONLY REPLIES CARRYING KEY
  MATERIAL**, as an MIT keytab in base64 under `keytab`, handed over once and
  `no-store`: nothing can read a stored key back afterwards, the GET included. A
  lost service keytab is a rotation, not a read; a person's is another reset
  (or their own on `/portal/kerberos`).
* **NEITHER LIST CARRIES A KEY** — people and services are enctypes, kvno, salt
  and when, which is the public half (`stsKrb5KeyInfo`, `krb5ServiceKeyInfo`).
* **IT IS THE REALM THE CALL IS IN (2026-09-15)**, and every reply says which as
  `trustRealm`. It read *IT IS THE DEFAULT TRUST REALM'S, under every prefix* while
  the KDC was the process's; each trust realm whose `krb5.enabled` is on now has a
  Kerberos realm and a principal database of its own, and a realm with none answers
  with empty lists and says so.
* **`clear-person-keys` for somebody with no keys is `ok` with `cleared: false`**
  rather than a refusal, because the state asked for is the state that holds.
* **SIX ACTIONS SINCE LATER THE SAME DAY**: `drop-previous-service-keys` (`spn`)
  and `drop-previous-person-keys` (`username`) end the window in which a ticket
  under a PREVIOUS key version is still accepted. A rotate's reply grew
  `keytabKvnos` and `retained`, and every row of the GET grew `retained` (kvno,
  enctypes, expiry — never a key), with `retention` at the top saying the bounds
  in force. A drop with nothing kept answers `dropped: 0`; one for a principal
  holding no stored key is refused. `kerberos/CLAUDE.md` argues the design.
* **SEVEN SINCE 2026-09-22 (#59)**: `reset-person-keytab` (`username`, and
  `password` or `random: true`) SETS the person's password and answers the
  keytab derived from it — the console's "Reset password and download keytab"
  on their `/admin/users` page. It is the one ASYNCHRONOUS action, so the
  handler resolves every answer. A generated password is never in the reply.
  Refused before anything changes for neither or both of `password` and
  `random` (`STS-ADMIN-0802`) and for what the register refuses (no KDC,
  nobody, disabled); after the password was set, a keytab that could not be
  made says the password WAS set (`STS-ADMIN-0803`). The job drives it last in
  its Kerberos round trip, because it re-derives the keys the clears emptied.

* **NINE SINCE 2026-09-23 (#169)**: `rotate-krbtgt` and
  `rotate-krbtgt-invalidate` (`confirm: "invalidate"`), the realm's krbtgt key.
  **Neither rotates in the request**: each QUEUES a run of
  `krb5.krbtgt-rotate-now` (`kerberos/krb5_krbtgt_rotation.ts`), which runs
  once on the scheduler's leader, and answers `queued` and the `runId` — the
  shape `POST /admin-api/keys/rotate` has for #48's reason. Neither answer, nor
  the GET's new `krbtgt` block (source, kvno, enctypes, created, last rotated,
  kept versions, `scheduled`, `offReason`, `nextDueAt`), carries a key.
  Refused: the invalidate form without the word (`STS-ADMIN-0610`), a
  scheduler that will not queue it (`STS-ADMIN-0611`), a realm with no KDC
  (`STS-KRB-0128`). `drop-previous-service-keys` takes `krbtgt/<REALM>` too.
  `GET /admin-api/kerberos`'s `status` carries the same `krbtgt` block as the
  console's settings page (rule 7). `admin-core/` reaches the rotation module
  LAZILY: it is built at 23b-iii, long after the console.

**`sts_admin_api_operations.js` HOLDS ALL SEVEN OUT OF ITS EXAMPLE REPLAY**
(`REPLAY_HELD_BACK`) — for the same reason as the truststore's: the replay runs
in a throwaway realm and these write in the default one. Its
`theKerberosPrincipalsRoundTrip()` drives them at the root instead, with a read
back after every write. **The two krbtgt actions are in its `NOT_DRIVEN_HERE`**
(#169): `sts_kerberos_krbtgt_rotation.js` drives them in a throwaway realm with
a KDC of its own, because an invalidation ends every TGT of the realm it runs
in, and a rotation is checked by a TGT across it, which a 2xx cannot show.


## `/admin-api/pki` — FOUR OPERATIONS, AND A MODULE REQUIRED IN THE ORDINARY DIRECTION (2026-09-10)

`GET /admin-api/pki` and `POST /admin-api/pki/{build,issue,revoke,clear}`,
mirroring `/admin/pki`. Rule 7 exactly: every control on that page has an
operation and both go through the SAME functions in `admin-ui/pki_admin.ts`, so
this API decides nothing that console does not.

**THE MODULE IS A PLAIN REQUIRE AND NEEDS NO SLOT**, which is the one thing
about this resource worth knowing. It sits at **18a** in
`common/protocol_stack.ts` — after `admin-ui/admin` and BEFORE this file — so by
the time this require runs it is a cache hit and registers nothing; and it
requires only `admin.js` and `common/pki.js`, which is a LIBRARY (rule 3), so
there is no route it could move and no cycle it could close.
`admin-ui/crypto_metadata.ts` is the contrast: it is at 20a because it reads an
algorithm table out of `tls/tls_server.js` at 20, so it needed the seventh slot.
Rule 3e says a slot is what you pay for a require that would close a cycle or
move a route, and this one would do neither.

**`pkiAction()` RESOLVES**, so this is the second action handler in this API
that awaits — `/ssf/:action` is the first, and for a related reason. A rejection
is turned into a 500 with the message rather than being left as an unhandled
one.

**A QUEUED ACT ANSWERS 201, WHERE `keys/rotate` AND A SCHEDULER RUN ANSWER 202
(#1651).** `build`, `build-scope` and `recertify` with `async` make a run with
an address of its own, named in `Location` in the realm that was asked. The 202
of `build-scope` has meant "held for a second administrator" since 1.2.0, so a
queued act there cannot also be one, and the three answer alike.

**NO PRIVATE KEY IS EVER IN THE REPLY.** `common/pki.js`'s `describe()` drops
every one of them on the way out, so a handler here could not leak the Root's
key by forgetting. The CERTIFICATES go out whole, because a certificate is the
half of a key pair meant to be handed around and the Root is the one thing a
relying party has to be given out of band. An application's own private key is
on its directory entry, in the clear, which is `oauthClientSecret`'s decision
and is documented as such rather than hidden.

**`revoke` IS NAMED FOR THE BUTTON AND THE DESCRIPTION KEEPS THE CLAIM
HONEST.** It takes a key pair OFF an application and puts nothing on any
revocation list. The word on the console is `revoke`; the sentence that says
what it does and does not do is in the operation's `description`, which is
where a caller reads it.

**THAT SENTENCE USED TO REST ON AN ABSENCE AND NOW RESTS ON A DISTINCTION,
WHICH MAKES IT MORE IMPORTANT RATHER THAN LESS.** It read *this service
publishes no CRL and answers no OCSP, so the operation does not revoke
anything* — true until 2026-09-11, when every certificate authority here grew
a CRL and an OCSP responder. **There are now two operations on this resource
with the word `revoke` in them and they do completely different things**:

| Operation | What it changes |
|---|---|
| `revoke` | an application's DIRECTORY ENTRY — seven attributes for `jwt`, six for `saml`. This service stops ACCEPTING what that key signs. The certificate still chains. |
| `revoke-certificate` | an issuer's REVOCATION LIST. This service's CRL and OCSP responder say `revoked` for that serial. Nobody loses a key and nothing stops chaining for a party that does not check. |

**THE OLDER NAME WAS KEPT AND THE NEW ONE WORKED AROUND IT**, which is the
decision worth recording: this action list is PUBLISHED — `GET /admin-api/pki`
carries it and a machine chooses from it — so renaming `revoke` to make room
would have broken every caller that already had it, in order to fix a confusion
two descriptions can carry instead. `release-hold` is its pair, and only a
`certificateHold` can be released.

## RECOVERY CODES: A SETTINGS RESOURCE AND A CLEAR, AND DELIBERATELY NOTHING ELSE (2026-09-10)

Rule 7 again — `/admin/backup-codes` arrived on the console and owes an
operation in the same change — and the interesting half is what this API does
NOT get.

| Operation | What it is |
|---|---|
| `GET /admin-api/backup-codes` | the four `backupCodes.*` settings, with the MECHANISM in `status`, read from `common/backup_codes.ts` |
| `POST /admin-api/users/clear-backup-codes` | deletes a person's set, which re-arms the automatic issue |

**THERE IS NO OPERATION THAT ISSUES A SET AND THERE WILL NOT BE**, for the same
reason there is no `enrol` beside `clear-totp` and `clear-key`: a set is created
by the ACT of enrolling a second factor and by nothing else, and a management
API that minted one would be an administrative door handing a working second
factor to any account. `POST /users/clear-backup-codes` is the only route to a
second set, and what it does is DELETE.

**AND THERE IS NO OPERATION THAT READS A CODE.** `GET /users` reports the counts
on each row and never the strings; the person reads their own set on
`/portal/mfa` and nowhere else. That is asserted rather than trusted —
`tests/protocol/sts_portal_backup_codes.js` walks this API's own OpenAPI
document for a path that looks like a reader, and then checks that no code it
holds appears anywhere in a `GET /users` reply.

**The settings resource needs no POST**, like `/totp` and `/webauthn` beside it:
every form on the page posts `set-many` to `/admin/config`, so a write here
would be a second way to change one value.

**Unlike `/totp`, its description carries no paragraph about affecting new
enrolments only.** That one has to, because a TOTP parameter was told to an app
this service cannot reach. Nothing here is told to anybody — a recovery code is
a string compared against a stored string — so shortening `backupCodes.length`
changes what the next set looks like and leaves an existing one matching exactly
as it did.

## `/admin-api/policies`, AND `users/create` GENERATING A PASSWORD BY DEFAULT (2026-09-12)

Two operations mirroring `/admin/policies`: `GET /admin-api/policies` over
`adminViews.passwordPoliciesView()` and `POST /admin-api/policies/{save-password-policy,reset-password-policy}`
over `adminActions.passwordPoliciesAction()`. **The action names stutter** for
`/permissions/define-permission`'s reason: they are the console's hidden
`action` values, and the page will hold more than one kind of policy.

**THE SAVE'S REQUEST SCHEMA IS BUILT FROM `password_policy.FIELDS`**, for
`narrowDoorProperties()`'s reason, and each field is `oneOf` its JSON type or a
string: this file's ajv runs with `coerceTypes` off, and a body copied from the
console carries `"12"` and `"TRUE"`. The module parses both and refuses anything
else by name. `required` is published and — as everywhere here — enforced by the
handler, which says WHICH field was missing and why a save needs all of them.

**`POST /admin-api/users/create` DEFAULTS `credential` TO `generate`**, which is
a behaviour change for every caller that sent none: the reply now carries
`password` once, and each create costs one scrypt hash. rcbj chose it for both
doors. A caller that means nobody to hold anything sends `credential: "none"`;
`sts_directory_bulk_load_api.js`, `sts_second_factor_pages.js` and
`sts_portal_totp.js` were changed to say so. A typed password on this door, and
a generated one, meet the realm's password policy in product mode, and
`set-password` does the same.

### The attribute policy's two acts (#396, 2026-10-19)

`POST /admin-api/policies/{save,reset}-attributes-policy` are the sixth
kind's save and reset, generated from its FIELDS like every kind's; the field
is `requiredAttributes`, `oneOf` a list or a comma-separated string (the
`attributeList` type). Beside them are the first two actions a kind has OF ITS
OWN, `define-person-attribute` and `remove-person-attribute`, described by the
kind (`PolicyKind.extraActions`: summary, description and request body) and
answered through `policiesAction()`'s `act` verb — the same resource, the same
console form target, so rule 7 needed no new operation. **#700 added a third,
`update-person-attribute`** (a definition's label, description and portal
flags; syntax and cardinality fixed), described and answered the same way. `GET
/admin-api/policies` grew `missing=count`, a walk of the realm's people asked
only on request. **Since #1241 both policies routes may answer late**: `GET`
is `adminViews.policiesViewAsync()` (the people naming each named attribute
profile, a holder question asked asynchronously), and `POST` returns the
promise of a `policiesAction()` whose kind's `reset()` answered a promise
(the delete of a named attribute profile, refused while named,
STS-LDAP-0197). Express does not wait on that promise; the handler's
`.then` sends. An in-process caller waits on the return
(`tests/admin_api_nominated_actor.js`).

## A PERSON'S KEY PAIRS: SEVERAL, AND `revoke` REVOKES ONE (#1290, 2026-11-03)

Rule 7 for #1290: the console's person controls changed and so did the
operations behind them, with no new action. `POST /admin-api/pki/issue` and
`/pki/upload-certificate` with `target=person` ADD a key pair (an optional
`label`; `STS-PKI-0223` at `pki.personSigningKeyMax`), and `/pki/revoke` with
`target=person` REVOKES the one named by `handle` (its `kid` or thumbprint, or
its serial) with `reason` — on the CRL, the private half dropped, the
declaration cleared with the last valid one. The person arm no longer takes
anything off, and there is no per-key clear for administrators: a clear is
what the ticket retired. The application arm of `revoke` is unchanged.
`GET /admin-api/users?user=` answers `credentials.keyPairs[].keys` per profile.

## `upload-certificate` AND `regenerate-secret` (2026-09-13)

Two operations for the Credentials section of an application's console page,
in the same change as the page (rule 7):

* `POST /admin-api/pki/upload-certificate` — on the PKI resource beside `issue`
  and `revoke`, because it writes the same attributes through the same table
  (`pki_admin.js`'s `PURPOSE_WRITES`) and a key pair should be taken off with
  one act however it arrived. The chain rules are `common/pki.js`'s
  `registerCertificate()`.
* `POST /admin-api/applications/regenerate-secret` — on the applications
  resource, because the secret is an application attribute and the mint is
  `applications.regenerateClientSecret()`. **The reply is the one place this
  act hands the value out**; the audit row names the attribute. It refuses
  `sts-api-client` (`sts-management-api` until #1139) while
  `adminApi.clientSecret` pins that secret, because
  every token for this API is minted with the setting and seeding never
  rewrites an existing entry — regenerating it would be this API locking its
  own bootstrap out wherever a secret is checked.

`GET /admin-api/applications?application=` grew `credentials`, and no GET was
added: the page is the application drill-down, which already had its operation.

**`POST /admin-api/applications/generate-secret` (2026-09-18)** is the
*Generate Secret* button beside `oauthClientSecret` on
`/admin/applications/new` (rule 7). It names no application and WRITES
NOTHING: it hands back `applications.mintClientSecret()` — the one definition
of a client secret, which `regenerate-secret` and `POST /oauth2/register` now
share — and the value becomes a credential only when `create` carries it. The
create then records `client_secret_basic` unless it names another method, and
the token endpoint takes the secret by a Basic header or a `client_secret`
form parameter alike under that method (`oauth-oidc/client_auth.js`), which is
why the single-valued `oauthTokenEndpointAuthMethod` was not made a list. The
console's button is a submit with a `formaction`, not a script: the form goes
to `POST /admin/applications/new`, which draws the page again with every box
as it was posted and the secret in its box. An off-screen default submit at the
top of the form keeps Enter creating the application rather than pressing the
first submit in tree order, which would otherwise be this one.

## `issue-tls-client-certificate` AND `revoke-tls-client-certificate` (2026-09-13)

The Mutual TLS subsection of an application's Credentials section, in the same
change as the page (rule 7), as two arms of `applicationsAction()` over
`common/tls_client_certificates.js` — issuing to an application is that module's
`issue()` with `kind: 'application'`, which a person's portal certificate already
went through. **The issue's reply is the only copy of the private key**: `files`
holds the PKCS#12 (base64), the encrypted PEM key and the chain, all under
`password`, which is neither stored nor audited. The action is a PROMISE, answered
through the handler's existing `refresh-metadata` branch. The revoke looks among
THIS application's certificates only. Codes `STS-ADMIN-0720..0723`,
`STS-PKI-0180..0181`. **`/admin-api` also checks RFC 8705's `cnf["x5t#S256"]`
since the same change** (`STS-API-0110`) — see `oauth-oidc/CLAUDE.md` 3an. **The
DPoP half of that check was missing until #34 (2026-09-15)**: see *THE GATE
READS `DPoP` TOO* above.

The same two action names on `POST /admin-api/users` issue and revoke one
for a **person** (`issueUserTlsClientCertificate`,
`revokeUserTlsClientCertificate`). The subject is the directory entry's
name, the subjectAltName is `urn:sts:person:<username>` (`urn:sts:sa:` for
a service account, #1827; `implicitName` says which), and the leaf is
not written to `userCertificate`. The list is `mfa.tls` of
`GET /admin-api/users`, which adds `subjectDn`, `entryDn` and
`caAvailable` to the signing list's shape. Codes `STS-ADMIN-0939` through
`0942`; a refusal the certificate module already marked keeps that code.
The application's operations are unchanged.

## `issue-software-statement` (2026-09-13)

`POST /admin-api/applications/issue-software-statement` mirrors the *Issue a
statement* control in the Software statements section of an application's
console page (rule 7, same change). It calls `applicationsAction()`, which calls
`oauth-oidc/software_statement.ts`'s `issue()`; the reply carries the statement,
which is not a secret. **The issuer comes from the ROUTE'S context** — both
doors add `base: baseUrlOf(req)` beside `authorizationServers` — and never from
the body, because a registration must match the issuer at the address it
arrives on. `metadata` and `lifetimeSeconds` are `oneOf` object-or-string and
integer-or-string, for the console form's text. `GET
/admin-api/applications?application=` grew `softwareStatements` (declared
issuers, usable keys, the issued statement and whether it verifies now, and how
the client registered); no GET was added.

## `GET /admin-api/certificates` — THE CERTIFICATE DETAILS DIALOG, FOR A MACHINE (2026-09-13)

One operation, two shapes, `?certificate=` deciding which — the arrangement
`/permissions/groups` argues. Without it: every certificate this realm holds,
one row per certificate with every place it appears, paged and filterable by
`q`. With it: that certificate's every field and its trust chain, from
`admin-core/certificate_views.ts`, the same function the dialog on `/admin/pki`
and `/admin/crypto-metadata` is drawn from. **No POST**: the dialog is a view
and has no control.

A fingerprint is looked up and never parsed from the request, so anything this
realm does not hold is refused — `400` for a value that is not a SHA-256 (`STS-ADMIN-0640`),
`404` for one not held here (`STS-ADMIN-0641`), `500` for one that could not be
described. A certificate from another realm is reached under that realm's
prefix, which is the realm boundary rather than an inconvenience.
`tests/protocol/sts_admin_api_operations.js`'s `theCertificateDetailsAnswer()`
drives both shapes, the colon spelling, and the refusal at the default realm's
door of a certificate a throwaway realm holds.

## `pqc` ON THE KEY LIST AND THE PKI KEY-PAIR ROWS (2026-09-13)

`GET /admin-api/keys` rows and `GET /admin-api/pki`'s `issued` and `persons`
rows carry `pqc` — `null` for a classical key, otherwise `{ kind, algorithm,
label, family, standard }` with `kind` one of `pq`, `composite`, `kem` or
`hybrid` — which is the answer the post-quantum icon on `/admin/keys` and
`/admin/pki` is drawn from (`common/pqc_support.ts`). It is in `KeyList`'s
schema. No operation was added: the icon is a view of data both resources
already carried. `sts_admin_api_operations.js`'s
`theKeyListMarksPostQuantumKeys()` asserts every signing-key row's kind.

## `target=person` ON `issue`, `upload-certificate` AND `revoke`, AND `credentials` ON A USER (2026-09-13)

No new operation: the Credentials section of `/admin/users?user=` posts the same
three PKI actions with `target=person`, so rule 7 is paid by three schema edits.
`upload-certificate`'s `target` enum was `['application']` with
`additionalProperties: false`, which would have REFUSED a person upload at the
validator before the handler saw it; `issue` and `revoke` said a person refuses
`purpose=saml` and that `revoke` ignores `purpose` for one, both now false. `GET
/admin-api/users?user=` answers `credentials` — both profiles' key pairs, no
private key — documented on `UserDetail` beside `ldap`.

**A pre-existing mismatch noticed, not fixed**: `issue` documents `keyAlg` while
`pkiAction()` reads `leafKeyAlg` (the console's field name), so the API's `keyAlg`
is accepted by the schema and ignored.

## `GET /admin-api/rbac` PAGES EVERY LIST IN ITS REPLY (2026-09-13)

`grants` was already paged by `page` and `per`. The other two lists were not:
`candidates` (everybody a role could be granted to) and each role's `members`
and `claimed` — on a directory of thousands, thousands of rows on every read of
the roster. Now:

* **`candidates` is paged by `candidatesPage` and the shared `per`**, answered
  in `candidatesPaging` — `detailPagingParameters()`'s naming, so the request
  is spelt from the reply. Its default page size is twenty rather than
  `DEFAULT_PER_PAGE`, because the console's results pane shows twenty and the
  two should not disagree about who is on a page. `personq` narrows it;
  `personfrom`, the pane's offset, is honoured as the page it falls on when
  `candidatesPage` is absent.
* **`roles[]` carries counts and no member lists.** `members` and `claimed`
  are the same rows `grants` pages, and `?role=` narrows `grants` to one role,
  so keeping them would have been an unpaged second copy. Nothing in either
  suite read them.

`sts_admin_api_operations.js`'s `theAdminRolesRoundTrip()` asserts all three.

## `POST /admin-api/console/directory/reveal-value`: A CONSOLE FORM HELPER THAT ONLY RECORDS (ASVS 5.0.0 14.2.6)

The console's Show on a masked value (`common/CLAUDE.md`,
`sensitive_values.ts`). A `console` row whose action DECLARES
`writesNothing` and **`readsOnly`**, and the marker is what the gate and the
budget read — never a path written in the gate:

* **the gate asks ADMIN_READ of a `readsOnly` POST** rather than a form
  helper's ADMIN_WRITE, and the access policy is asked for a read
  (`AdminApi.readsOnlyAction()` finds the row the way express will):
  whoever may read the page may see what it already holds;
* **the write budget still counts it**, in a bucket of its own
  (`admin-read-act`) to the same `adminApi.writesPerSubject` and burst
  numbers, refused 429 `STS-API-0148`, so a stolen token cannot walk every
  person's masked values at a script's rate; a plain `writesNothing` form
  helper is still not counted. No recent sign-in, never held.

It returns no value and changes nothing in the directory; it writes
`directory.value-revealed` unless the entry is the caller's own
(`callerPersonOf()`). **That row records a Show pressed in the console, not
access to the data**: the page, every API answer, the exports and the
reports already carry the value, so a missing row does not mean nobody saw
it. Refusals: STS-ADMIN-0995 (400), 0996 (400), 0997 (404). `GET
/admin-api/me` and `GET /account-api/me` answer `masking`.
`tests/admin_api_write_budget.js` section 5 holds the marker and the
bucket.

## `issue-pep-credential`: A PEP'S KEY FROM ITS OWN REQUEST (#1827's follow-up, phase 3)

`POST /admin-api/xacml/issue-pep-credential` takes `name` (a username under
the realm's `ou=users`, no `ou=peps` row needed) and `csr`, and answers a
PROMISE like `issue-pep-certificate` below. Gated as every XACML act (Admin
Write, `admin:write`); the answer is `XacmlPepCredentialAnswer`, public
material only — **this service never had the private key**, so unlike
`issue-pep-certificate` there is nothing to hand over once. A refusal's code
is the inner one (`STS-XACML-0298`, `0299`, `0301`, `0302`, `STS-PKI-0278`/`0279`, the
enrollment reader's), carried through `xacmlAction()`'s conversion. The
documented example's request is not a real CSR, so the operations walk's
replay is refused about its referent, which counts as driven.
`xacml/CLAUDE.md` argues the act.

## `issue-pep-certificate`: THE ONE XACML ACTION THAT AWAITS (2026-09-13)

`POST /admin-api/xacml/issue-pep-certificate` issues a registered remote PEP the
key pair for its HTTPS listener, from the realm's `pep-tls` Issuing CA, and
mirrors the **Issue certificate** control on the Remote PEPs tab of
`/admin/xacml` through the same `pepAction()` — rule 7 in the ordinary way.
Three things about it:

* **`/xacml/:action` SETTLES A PROMISE NOW.** This action answers one and the
  other XACML actions answer a result, so `admin-core/admin_actions.ts`'s
  `xacmlAction()` converts either and the handler here `Promise.resolve()`s it,
  turning a rejection into a 500 naming the message. It is the third action
  handler here that awaits, after `/ssf/:action` and `/pki/:action`.
* **THE PRIVATE KEY IS IN THE REPLY**, once, like `/pki/issue`'s, and
  `sendJson()`'s `no-store` is what keeps it out of caches. `GET
  /admin-api/xacml/peps` carries the certificate on each row as
  `listenerCertificate` — never the key — read from `pki.js`'s register.
* **`keyAlg`'s ENUM IS READ FROM `pki.TLS_SERVER_KEY_ALGS`**, which is why
  this file requires `common/pki.js` (a library, a cache hit): the document
  cannot offer an algorithm the module refuses. The example names a PEP that is
  not registered in the replay's throwaway realm, so the ledger records it as
  refused about its referent, which is the correct reading.

## `protocolEndpoints` ON THE GET THAT MIRRORS A PROTOCOLS PAGE (2026-09-13)

Every Protocols console page lists its realm's endpoints, and rule 7 asks the
operation mirroring it to answer the same. **No handler changed.** The
registration loop wraps a GET whose `mirrors` is exactly `GET /admin/<page>`
for a page in `admin-core/protocol_endpoints.ts`'s table, putting the rows on
`res.locals`; `sendJson()` adds them as `protocolEndpoints` to a 200 whose body
is a plain object. A `mirrors` naming two pages is a mirror of neither and gets
nothing — the one whose `mirrors` reads `GET /admin/pki and GET
/admin/crypto-metadata` is the case. `admin_api_spec.ts`'s `operationOf()` says so in those operations'
descriptions from the same test (37 of them), rather than in each response
schema: every one is an `openObject`, and the member is added outside the view
every schema describes.

## SIX MORE USERS ACTIONS (2026-09-13)

`POST /admin-api/users/{reset-password, issue-password-reset,
disable-primary-keys, disable-mfa, require-mfa, stop-requiring-mfa}` mirror the
*Password and second factors* section of a person's console page, through the
same `usersAction()`. Each documents a `{ user }` body with an example on
`alice`, which `sts_admin_api_operations.js` replays in its throwaway realm. The
handler passes `base: baseUrlOf(req)`, so `issue-password-reset`'s `resetUrl`
names the realm the call was made in. **`reset-password` answers `password` and
`issue-password-reset` answers `resetUrl` in the JSON body, once** — neither is
retrievable afterwards, and neither is in the audit row.

**Since #1135 a passkey has no role**, and the two removals say so:
`disable-primary-keys` (its name kept) removes every passkey and
`disable-mfa` the authenticator app, the recovery codes and every passkey;
both are refused (STS-AUTHN-0161) where the person has no password and a
passkey is their way in. `begin-passkey-enrolment` still ACCEPTS a `role`
and ignores it, and `savePostLoginPolicy` still accepts `noPasskeyRole`
and ignores it — each declared in its schema as ignored, because
`additionalProperties: false` would otherwise refuse a body written before
#1135. The protocol jobs are maintained here since #430. No answer carries a
key's `role` any more; `primaryKeys` and `mfaKeys` on the user and MFA
views are the same keys counted by what the realm lets a key do.

## WHO MAY ACT FOR WHOM (#108, 2026-09-23)

The delegation policy for WS-Trust and RFC 8693 (`../common/CLAUDE.md`, rule
3az) has three doors here, and rule 7 is kept by construction rather than by a
new resource:

* **The application attributes** (`appAllowedToDelegateTo`,
  `appAllowedToActOnBehalfOf`, `appDelegationSemantics`,
  `appDefaultDelegationSemantics`, `appDelegationSubjectGroup`,
  `appNotDelegated`) are ordinary `EDITABLE` rows, so `POST
  /admin-api/applications/{add,set,remove,update}` edits them exactly as the
  application's console page does. `STS-REG-0194` refuses a flag that is not
  TRUE or FALSE, a semantics that is neither, and a subject group that is not
  a DN.
* **The person's three** are `POST /admin-api/users/set-not-delegated`
  (`{ user, value }`, value defaulting to true), `/set-may-act`
  (`{ user, delegate }`, a DN; empty clears) and `/set-delegation-semantics`
  (`{ user, semantics, default }`; #186), through the same `usersAction()`
  the person's console page posts — `STS-ADMIN-0805`, `0806` and `0841`.
* **`GET /admin-api/delegation/policy`** is the read, answered by
  `adminViews.delegationPolicyView()` — the function the *Who may act for whom*
  section of `/admin/delegation` draws — three lists PAGED on parameters of
  their own (`policyPairsPage`, `intermediariesPage`, `peoplePage`, and `per`
  for all three), because the people list is a walk of the directory with no
  natural bound. It is read only, like `GET /admin-api/delegation`: a second
  write door onto an attribute that already has one would be the drift rule 7
  exists to catch. The console's JSON carries the same object as
  `delegationPolicy`.

## FEDERATION LINKS (#109, 2026-09-22)

`POST /admin-api/users/federation-link` and `/federation-unlink` mirror the
*Federation links* panel of a person's console page, through the same
`usersAction()` (`admin-core/admin_actions.ts`'s `federationLinkAction()`), and
the link a request names goes through `federation/federation_links.ts`'s
`resolveRequest()` — the check SCIM's extension uses too. Their examples name a
relationship the throwaway realm of `sts_admin_api_operations.js` does not
have, so the replay there is a refusal, which is what that job asks of an
example it cannot satisfy. What they write is READ in two places, both paged
(rule 7): `federationLinks` / `federationLinksPaging` on `GET /admin-api/users?user=`
and `links` / `linksPaging` on `GET /admin-api/federation?relationship=`. An
unlink ends the sessions the partner made after the answer, so the reply says
they are "being ended" rather than counting them.

## APP PASSWORDS (2026-09-22, #101)

Two more users actions — `create-app-password` (`name`, `doors` as an array or
the console's `door_<id>` checkboxes; the password answered ONCE in
`appPassword`) and `revoke-app-password` (`id`) — through
`admin-core/admin_actions.ts`'s `credentialAdminAction()`, each audited and a
CAEP `credential-change`; and `GET /admin-api/users/app-passwords?user=`,
PAGED (`page`, `per`), mirroring the App passwords block on the person's
`/admin/users` page and, for the person, `/portal/app-passwords`. It carries
no hash and no password, and `passwordOnlyDoors` says which doors refuse the
person's own password. `GET /admin-api/users?user=` carries the same list
unpaged in `factors.appPasswords` (bounded by `appPasswords.maxPerPerson`,
at most fifty), the precedent `admin_views.ts` sets for a list that cannot
grow past fifty.

## STORED CERTIFICATES (#1061, 2026-10-27)

Two more users actions — `add-certificate` (`user`, `certificate`: one PEM
block or base64 DER, the leaf only) and `remove-certificate` (`user`,
`sha256`) — through `admin-core/admin_actions.ts`'s
`storedCertificateAction()`, each audited (`certificate.stored`,
`certificate.unstored`) and a CAEP `credential-change` of type `x509`; and
`GET /admin-api/users/certificates?user=` (`storedCertificatesOf()`),
mirroring the Stored certificates block on the person's `/admin/users` page.
Refusals: not one certificate `STS-ADMIN-0897`, no such person `0898` (no
entry is created), already stored on another entry `0899`, not stored here
`0900`. Why the doors need it is `common/CLAUDE.md` 3ag. The OpenAPI rows are
in the `POST /users/:action` table; the rule-7 parity job
(`sts_admin_api_operations`) needs a stack and was not run in #1061's
session.

**THE APPLICATION'S HALF (#1227, 2026-10-30)**: `add-certificate`
(`application`, `certificate`) and `remove-certificate` (`application`,
`sha256`) on `POST /applications/:action`, through the same
`storedCertificateAction()` with `kind` 'application', and the list as
`credentials.stored` of `GET /admin-api/applications?application=`
(`applicationStoredCertificatesOf()`) rather than a GET of its own — the
application's credentials already arrive on that answer, as the person's
`mfa.signing` does. The route now passes `via: 'api'` and the caller's name
in the context, which these two audit with. Refusals as the person's, but an
identifier the registry does not hold is `STS-ADMIN-0906` (0898 says
person). The CAEP event goes under the application's own subject
(`application` on the notice, `ssf/CLAUDE.md`'s #221 P5), which mails
nobody. `tests/application_stored_certificates.js` holds it.

## A REALM'S OWN TOKEN (2026-09-14, #32)

A trust realm has administrators of its own (`admin-ui/CLAUDE.md` 8d), and rule 7
owes them this API as well as the console. rcbj chose a realm-scoped
`sts-management-api` token per realm over reusing the service token — the
realm's `sts-api-client` since #1139. The gate
keeps the SERVICE credential exactly as it was and adds a second, narrower one:

* **TRIED SECOND, AND ONLY UNDER A REALM PREFIX.** A token that does not verify
  under the default realm's key is tried under the AMBIENT realm's key when the
  request is under `/realm/<id>/admin-api`, and never at `/admin-api` itself, so
  one realm's key is never asked about another realm's request.
* **THE REALM'S ISSUER AND AUDIENCE.** `realmIssuerAccepted()` asks
  `jwtAccessToken.isHostedIssuer()` against the request's realm base, and
  `realmAudienceAccepted()` wants `<base>/realm/<id>/admin-api` — what
  `resource=` at that realm's token endpoint gives. `adminApi.audience` pins the
  service's audience and is not consulted.
* **~~ONLY FROM THAT REALM'S `sts-management-api`~~ (`STS-API-0111`, RETIRED
  2026-09-22, #110) — NOW ONE RULE FOR BOTH REALMS: THE CLIENT DECLARES THE
  SCOPE.** The token endpoint did not restrict who could ask for `admin:*`, so
  this check stood in for the realm while the SERVICE token was accepted from
  ANY client carrying the scopes — any client that could use
  `client_credentials` in the default realm minted Admin Write, and in
  development, where a client credential is not verified, that was any
  `client_id`. Since #110 the token endpoint issues `admin:*` only to a client
  whose `oauthAllowedScope` lists it (`common/CLAUDE.md`, `scope_policy.ts`), a
  registration cannot declare it, and `declaredAdminScopes()` asks every token,
  in the realm that ISSUED it, whether its client still declares the scope the
  operation needs: 403 `STS-API-0123` if not, and an undeclared scope the
  operation does not need is dropped before the roles are read. Removing a
  declaration therefore cuts off tokens already issued. The seeded
  `sts-api-client` and `sts-admin-console` (the API explorer mints as the
  console) declare both in every realm; an administrator may declare them on
  any other client, which is then a door too.
* **THE CONSOLE'S SCOPE, READ OFF THE OPERATION** (`STS-API-0112`).
  `consoleOperationOf()` maps the request to the console path and action it
  mirrors — `POST /admin-api/pki/build-root` is `build-root` on `/admin/pki` —
  and `admin_scope.refusalFor()` answers as it does for the console. So the two
  doors refuse a realm administrator the same things by construction.

The realm's client secret is minted per start and is not pinned by
`adminApi.clientSecret`, which is the service client's; a realm administrator
reads or regenerates it on their realm's console
(`/realm/<id>/admin/applications?application=sts-api-client`). The
pinned-secret refusal on `regenerate-secret` applies in the default realm only.
With `adminApi.authRequired` off, a console SESSION reaching this API is confined
the same way when its authority is a realm's.

## Several nodes: users/create and groups/create claim their names (2026-09-14, #46 section 3)

`runClaimed()` wraps the two action endpoints: for `action=create` where a
create can race another process (`directory_create_claims.active()`), the name
is claimed across nodes first; a create that finds it claimed waits for the
release (up to five seconds) and then meets the directory's own check, answering
409 (`STS-LDAP-0092`) only if the name is still claimed after that, or 503
when the store cannot be asked (`STS-LDAP-0093`); an action that threw after
claiming gives the claim back and answers 500 (`STS-API-0113`). Everywhere else
the handler runs synchronously as it did. The directory module is found in the
require CACHE, never required: it is below this module in the route order. The
design is `ldap/CLAUDE.md`'s, *Several nodes: a create claims its name*.

## `/admin-api/mode` (#181, 2026-09-23)

One operation, `getMode`: `admin-ui/mode_admin.ts`'s `modeView()`, which is
`common/mode.js`'s `report()` for the realm the call is in — what
`/admin/mode?format=json` answers (rule 7). It changes nothing; `global.mode`
is written through `POST /admin-api/config/set` like every other setting. Call
it under `/realm/{id}/admin-api/mode` for a realm's answer.

## `/admin-api/vc-status` (#38's follow-ups, 2026-09-17)

Two operations, and both are `admin-ui/vc_status_admin.ts`'s own functions
(rule 7): `GET /admin-api/vc-status` feeds Monitoring → Verifiable
Credentials, `/admin/vc/monitor` (the Credential status tab of `/admin/vc`
until #752, which moved the page and changed neither operation; their
`mirrors` name the new page) — where this realm's status lists are served,
their size and
lifetimes, the counts, and a page of every issued credential's index and
status — and `POST /admin-api/vc-status/{suspend|reinstate|revoke}` with
`{ idx }` is the page's three buttons, through `statusAction()`. The action is
a PATH SEGMENT, as every other action here is, so one operation per verb
appears in the OpenAPI document with its own `operationId` and its own
description of what it does to the lists.

## `POST /admin-api/risk/upload`: THE FIRST OPERATION WHOSE BODY IS A FILE (#215, 2026-09-24)

The twin (rule 7) of Monitoring → Risk's upload form. **The body is the
dataset file itself** — `application/octet-stream`, `application/gzip` or
`application/zip`, none of which decides how it is read (its first bytes do)
— and the fields are **query parameters**, checked by name by the handler
(`handlerOwnsBody: true`; an unknown or repeated one is refused). It is a
plain `path` row placed ABOVE `/risk/:action`, which would otherwise take
`upload` as an action it does not know; `consoleOperationOf()` still reads it
as the `upload` action on `/admin/risk` for the policy and `admin_scope.ts`,
and the handler asks the realm rule again with the query's fields.

**Nothing here reads the body.** `common/app.js` leaves this path unread and
`risk/risk_upload.ts` streams it to disk (`risk/CLAUDE.md`). **It answers 202**
once the file is stored and the version recorded `loading`, 200 for a version
already recorded, 400 for a refusal before that, 413 over
`risk.uploadMaxBytes` (from the declared length, before a byte is read), 415
for another body type and 507 when the upload directory has no room — every
refusal with `Connection: close`, so a client is not left sending a large
body into an answered request.

**Two members the spec builder learned for it** (`admin_api_spec.ts`):
`requestBodyTypes` publishes the body as `type: string, format: binary`
under each type, and `extraResponses` adds statuses beyond 200 and 400.

## EVERY CLOSED SET IS HELD, AT EVERY DOOR (#86, 2026-09-26)

**THE `enum` IS ENFORCED NOW, AND THAT REVERSES A DECISION THIS FILE'S
VALIDATOR MADE ON 2026-09-06.** `structureOnly()` stripped `enum` (and
`required`) from the compiled copy, on the rule *the validator never
duplicates a check the handler already makes better* — and the handler that
explains itself, `createApplication`'s kinds refusal, was the example. The
rule is still right; the example was the exception. The #86 audit found
closed-set fields whose handler silently ignored a value outside the set,
silently replaced it with a default, or STORED it, and a few where the
replacement was the dangerous one: an XACML rule whose `effect` was anything
but exactly `Deny` was written as **Permit**. So:

* **ONE DECLARATION, THE DOCUMENT'S `enum`, AND THREE DOORS.** ajv enforces it
  on a request body (`STS-API-0009`); `checkQueryEnums()` in the registration
  loop holds a query parameter's declared enum on a GET or a POST
  (`STS-API-0124`); and the console gate (`admin-ui/admin.ts`, after the
  query check) holds a form POST (`STS-ADMIN-0820`). The console has no copy
  of any set: `registerConsoleClosedSets()` puts each action's top-level enums
  in `common/closed_sets.ts`'s register under every `POST /admin…` page its
  `mirrors` names — an action's own `mirrors` winning over its route's, as in
  the document — and the gate reads the register. A register in a leaf both
  modules require, NOT a slot (rule 3e): neither calls the other.
* **ONE SENTENCE AT EVERY DOOR**, `closedSets.sentence()`: the field, the
  value, how many values it accepts and every one — `"deliver" is "fax",
  which is not one of the 2 values it accepts: "show", "mail".` That is as
  good as the kinds sentence it replaces (`sts_admin_api_operations.js` now
  reads this one, and still holds the named kinds to `GET
  /applications/new`'s), and it is not ajv's *must be equal to one of the
  allowed values*, which is useless without the document open.
* **AN EMPTY STRING IS ABSENT.** `structureOnly()` compiles each enum with
  `""` added: this API takes form-encoded bodies copied from the console, and
  an untouched `<select>` posts `name=`. The sentence names the declared set
  without it. The console and query doors skip an empty value too.
* **CASE IS EXACT.** Three handlers lower-cased before comparing (`role`,
  `doors`, a policy `profile`) and PKI's key algorithm too; they are refused
  now in any other case, because the declared set is what the handler
  compares and a validator that accepts what the handler then refuses is two
  answers to one question.
* **A SET IS READ OFF ITS OWNER, NEVER RETYPED.** `closedLists()` builds the
  sets the table declares from the constant each handler checks against —
  `riskDatasets.CATALOGUE`, `mailTemplates.BUILT_IN`, `applications.KIND_IDS`
  and `editableAttributes()`, `stats.ISSUED_FAMILIES` / `REVOCABLE_KINDS`,
  `audit`, `delegation`, `usedAssertions`, `issuanceGate.KINDS`,
  `pki.keyAlgorithms()` / `signatureAlgorithms()` / `USE_CASE_IDS`,
  `countryCodes.ALPHA2`, `federation.editableFields()`, `xacmlModel.EFFECT`
  — and three retyped lists had gone stale when the audit read them: the
  application `kind` filter (8 of 11), `revoke-kind` (no
  `gnap_access_token`), federation `add-value` (no `fedSubjectGroup` or
  `fedSubjectDomain`, which the console's own form posts). **One is written
  out** because its owner cannot be loaded at 19 — CAEP's four
  `initiating_entity` values (`ssf/ssf_events.js`) — and `tests/closed_sets.js`
  holds it equal to its owner.

**What is deliberately NOT an enum**, each with its reason: EST's and SCEP's
`profile` (a closed set, and the ONE case the suite found where the handler's
refusal is the better one — `checkProfile()` tells a caller who asked for
`root-ca` that a Root CA is a trust anchor, and the validator runs first, so
an enum would replace that with a list; `sts_scep_enrollment.js` asserts the
sentence); a claim-set or
credential-claim `attributes[]` (LDAP attribute names, which RFC 4512 makes
case-insensitive, and the handler refuses an unknown one by name); the
verifier's `format` (the handler turns a form-decoded space back into `+`);
`config/set`'s `key` and a setting's `value` (a per-key set, which
`config.js`'s TYPES check holds); `getErrorCodes`'s `subsystem` (a read
filter that is case-insensitive by design); the XACML function, data type and
combining-algorithm URIs (a 275-entry library a node's type narrows, refused
by the editor); the SSF event types a stream delivers (per stream); the
revocation `ca` and a key `unit`/`slot` (the realm's, at run time); the
federation `set` `value` (its set depends on `field` — `federation.update()`
holds a row's own `enum` instead, `STS-FED-0150`); and filters that are read
off the data (`protocol`, `origin` on the directory, the logout `family`).

**ONE MARKER KEEPS AN ENUM PUBLISHED AND LEAVES IT TO THE HANDLER**:
`x-refused-by-handler: true` on the property (`REFUSED_BY_HANDLER` in
`admin_api.ts`, honoured by `closed_sets.ts` and both tests). The first was
`spiffe/entries/update`'s `field`, whose handler refuses a field that records
what HAPPENED differently from one that does not exist, and
`sts_admin_api_operations.js` asserts which a caller met. It is not a way to
switch the check off where a handler also refuses — nearly every handler does;
a use needs a refusal the validator cannot say. **#1394 added four**
(`groups/set-policy`'s `attribute`, `hardware-tokens/enrol-piv`'s `profile`,
`truststores/create`'s `kind`, `xacml/authzen/set-attribute`'s `dataType`):
sets the document had not stated at all, published under the rule below.

**A REQUEST SCHEMA STATES WHAT ITS HANDLER REFUSES, AND A RULE THE HANDLER
STATES IN ITS OWN WORDS STAYS THE HANDLER'S** (#1394, rcbj's decision of
2026-12-12). The fuzz gate's measurement (`STS_SCHEMATHESIS_MEASURE=conforming`,
`tests/CLAUDE.md`) found bodies that conformed to the published schemas and
were refused 400; the schemas were tightened to say what the handlers refuse —
a blank name (`pattern: "\\S"`), an identifier's syntax, a length, a range, a
list's length, a policy's yes-or-no text (`SwitchText` in
`models/api/common.tsp`). **Each such keyword is named in the node's
`x-handler-refuses` list** (`HANDLER_REFUSES` in `admin_api.ts`), and
`structureOnly()` drops it, as it drops `required`: the behaviour is the
handler's, with its sentence, exactly as before the document said so, and a
pattern written wrongly misdescribes a request rather than refusing a good one.
A rule that hangs on the mode, a setting, stored state or two members at once
("exactly one of", "product mode requires") is a sentence in the description
instead. `tests/request_schema_rules.js` holds the marker to keywords a node
carries, and the openapi-breaking gate passes each tightening only as a row of
`tests/tools/oasdiff-tightened.txt` (`tests/tools/oasdiff-gate.sh`'s header).
**A new rule in a request schema follows the same test**: if the handler already
refuses it in words a caller can act on, publish it with the marker; if it is
new, the door may enforce it.

**THE PKI PANE IS THE ONE CONSOLE FORM THE REGISTER CANNOT HOLD**: it posts no
`action` (the pressed button is the action) and its API schema takes any
member. `PkiAuthoring.closedFieldProblem()` holds its five closed fields
instead, before any pane action, for both doors (`STS-PKI-0203`) — two of
them fell back silently to a default before.

`tests/closed_sets.js` holds all of this in process, through the route
wrapper itself; `tests/protocol/sts_admin_closed_sets.js` (ours) holds the
running service at every door, discovering every enum from the published
document.

## `/admin-api/secret-destinations` (#221 P3, 2026-10-06)

The register of secret push destinations and its four acts —
`add-destination`, `update-destination`, `remove-destination` and
`test-push` — declared in `mgmt-api/secret_destinations_api.ts` and spread
into the table as the attribute source operations are; each handler calls
`common/secret_destinations.ts`'s `view()` or `act()`, which is also what the
static console's page sends its forms to (rule 7, `mirrors: POST
/admin/secret-destinations`). The audit actor is the gate's caller
(`res.locals.apiCaller`), handed to `act()` beside the body (#1579).
**`credential` is the one member here that is
WRITE-ONLY**: taken by add and update (`writeOnly: true` in the schema), and
in no answer of this resource or of `/applications`; `reveal-secret` refuses
it. The provider and payload `enum`s are read off `common/secrets.js`'s
`DESTINATION_PROVIDERS` and `DESTINATION_PAYLOADS`, so the document cannot
offer what the push refuses — `file` included, which the handler refuses in
product mode (`STS-SECDEST-0006`). `common/CLAUDE.md` 3ce argues the rest.

## `/admin-api/devices` (#164, #218, 2026-09-26)

Four GETs and one action resource, all `admin-ui/devices_admin.ts`'s own
functions (rule 7): `GET /admin-api/devices` is `/admin/devices?format=json`
(paged in `devicesPaging`, filtered by `q`, `ownerKind`, `owner`,
`application`, `compliance`, `attestation`, `keyKind`, `status`; `?device=`
one device, `found: false` for an unknown id);
`POST /admin-api/devices/{create|update|remove|add-key|remove-key}` is the
list page's five forms through `action()`; `GET /admin-api/devices/monitor`
and `GET /admin-api/device-registration` mirror the Monitoring and Protocols
pages; and `GET /admin-api/ldap/devices` is the ninth directory page, through
`directoryPageJson('devices')`. A body's `proof` or `attestation` is never
read: a key added through the API is `admin`-proven and `self-asserted`, as
it is on the console.

## `POST /admin-api/device-compliance` — THE ONE OPERATION THAT IS NOT AN ADMINISTRATOR'S (#164, 2026-09-26)

rcbj's decision 2 on #164: an MDM or posture feed sets device compliance
"through its own `/admin-api` operation under a protected scope". So the gate
makes exactly one exception to "a read needs `admin:read`, anything else
`admin:write`": `isDeviceComplianceFeed()` — a POST to
`DEVICE_COMPLIANCE_PATH` — needs **`device:compliance`**, which the policy
reads as the built-in role **DEVICE_COMPLIANCE** (`common/roles.js`), and
NOTHING ELSE on this API accepts that scope. Three things follow, and each is
deliberate:

* **The feed holds nothing else.** Its token cannot read the directory or
  change anything but a device's compliance, which is the whole reason it is
  a scope and a role of its own rather than `admin:write`.
* **An `admin:write` token is refused here.** The feed records `source: mdm`
  with the calling client as the actor; an administrator's token posting to it
  would make a feed's report indistinguishable from an administrator's vouch,
  and an administrator already has `POST /admin-api/devices/set-compliance`.
* **It is a protected scope under #110** (`common/scope_policy.ts`): issued
  only to a client whose `oauthAllowedScope` declares it, in both modes, and
  `declaredAdminScopes()` holds it to the same re-check on every call as the
  admin pair. The gate leaves the verified client id on `res.locals.apiClientId`
  for the handler.

`admin_api_spec.ts`'s `scopeForMethod()` states the same exception, and
`tests/admin_api_document_security.js` compares the two and reads the
exception out of the gate's source. `admin-ui/devices_admin.ts`'s `mdmFeed()`
is the handler. It was shared with development's test control at
`/devices/test/compliance` until #597 deleted that route; the feed is the one
door in both modes.

## `POST /admin-api/pep-audit` — A REMOTE PEP'S DECISION RECORDS, THE SECOND OPERATION THAT IS NOT AN ADMINISTRATOR'S (#1827, 2026-11-16)

rcbj: "Every log event pushed to iya-sts must be through an authenticated
request on the mgmt API. Tie access to the built in group of remote PEPs."
A remote XACML PEP pushes the records of the decisions it made in its own
process here, and `xacml/pep_audit.ts` records each as an audit row
(`xacml/CLAUDE.md`, *A remote PEP's decision records*). The gate's half is
the device feed's above, made a second time:

* **`isPepAuditFeed()`** — a POST to `PEP_AUDIT_PATH` — takes
  **`xacml:pep-audit`**, which nothing else here takes, and the access policy
  is asked for **REMOTE_PEPS**. It is not under `/xacml/:action` on
  purpose: that route would take `pep-audit` as an unknown action.
* **REMOTE_PEPS AUTHORIZES THE PERMISSION, AND IT IS A GROUP, NOT A
  ROSTER.** It is the built-in role of `roles.remotePepGroup`'s members
  (`common/roles.js`), and since #1827 it carries `permission:
  'xacml:pep-audit'`, which puts it on `roles.AUTHORIZING_BUILT_INS` beside
  the two owner roles. `role_permissions.ts` gates the scope with it at
  issuance and held ∩ carried on every call: `heldRoles()` adds a held
  authorizing built-in to the configured list, and `effectiveRoles()` takes
  one ONLY through that list, never from `rolesOf()`'s built-ins — so an
  `admin:write` token whose subject happens to be in the group is not a PEP's.
* **THE GATE REFUSES BOTH CROSSINGS ITSELF (`STS-API-0147`)**, as it does a
  security change without SECURITY_ADMIN: a push without `xacml:pep-audit`
  and REMOTE_PEPS, and a token carrying `xacml:pep-audit` at any other
  operation. With `xacml.enforceAccess` off the policy allows everything,
  and a PEP's token must not be one setting away from administering.
* **THE TOKEN IS THE PEP'S OWN RFC 7523 SELF-ASSERTION** (`common/CLAUDE.md`
  3ab), presented through the seeded public client **`sts-remote-pep`**,
  which holds the one delegated permission grant
  (`urn:sts:admin-api:xacml:pep-audit`) and declares bound tokens, so the
  token endpoint issues it only over mutual TLS (#1050's STS-OAUTH-0489) and
  this gate honours it only on that certificate. The audit actor is the
  token's subject, the PEP's entry, which since #1760 is a service account:
  a service account's policy governs the browser and the password doors, and
  a self-assertion is neither.
* **THE PERMISSION IS FILLED INTO AN EXISTING `sts-management-api`**
  (`applications.js`'s `fillApiPermissions()`, a name listed in
  `PERMISSIONS_ADDED_SINCE_SEED` and absent from the entry), because a seeded
  entry that already exists is otherwise left alone and the grant would name
  nothing on a service upgraded from 1.1.0.

* **AND ON A DPoP KEY SINCE THE PEP'S TOKEN CREDENTIAL (#1827's
  follow-up, rcbj-approved plan, 2026-11-16).** `sts-remote-pep` is a
  DPoP-bound public client now (`sender_constraints.js`), and its
  `/admin-api` token is bound to the PEP's key, whose proof RFC 9449 section
  7's check below asks for. Through phase 3 of that plan its entry still
  declared certificate-bound tokens and a DPoP binding stood for that
  declaration (`dpopStandsForCertificate()`, past `STS-API-0137`, and
  `accessTokenRefusal()`'s `certificateStands`). **PHASE 4 (rcbj,
  2026-11-16) DROPPED THE DECLARATION AND THE EXCEPTION**: the seed no
  longer declares the flag, an entry an earlier build seeded has it cleared
  at start (`applications.js`'s `fillRetiredClientFlags()`), and
  `STS-API-0137` holds for `sts-remote-pep` exactly as for any client, which
  now never asks it of that client because the client declares nothing.

`admin_api_spec.ts`'s `scopeForMethod()` states the exception and
`tests/admin_api_document_security.js` holds the two together.
`tests/remote_pep_audit.js` drives the whole path in process, and
`tests/remote_pep_token_door.js` (A1) the push on a DPoP-bound token over a
connection with no certificate.

## ONE COPY OF THE COMPONENTS BEHIND EVERY VALIDATOR (#365, 2026-09-30)

Each request schema is compiled wrapped in a root that carries the
document's named schemas as `components`, so a `$ref` into them resolves
(`admin_api.ts`, above `NOT_ENFORCED_HERE`). Until #365 `compilable()` built
that wrapper with a fresh `structureOnly(spec.SCHEMAS)` each time — a deep
copy of the whole components table, about 170 KB, for each of the 363
validators — and ajv keeps every root it compiled for the life of the
process. **A heap snapshot of a fresh front process put 61 MB of its 190 MB
under this module.** `compileRequestSchemas()` now makes the copy once and
every root points at it; ajv reads a schema and never writes to it, so the
shared subtree is the same value the copies were. Measured on the service
image: the module's retained size 60.9 MB → 1.9 MB, the live heap 190.5 MB
→ 131.3 MB. What each validator accepts and refuses, and the sentence it
refuses in, did not change.

**Do not make the wrapper per operation again** — not by cloning "to be
safe", and not by giving an operation a components table of its own. A
second shared copy costs 170 KB once; a per-validator one costs it 363
times, in every process (#339).

## THE VALIDATORS ARE COMPILED ON FIRST USE (#617, 2026-10-14)

Compiling all of them was the bulk of what the management API cost every
process at start: about 3 s between the console modules' banners and this
API's on 8081, of which **`compileRequestSchemas()` was 1,144 ms** in the tests
image against 4 ms for `buildRoutes()` and 2 ms for the closed sets — for 363
validators (427 with the action rows) a given process mostly never reaches.
`wire()` now only RECORDS each schema under its validator key, and
`validatorFor()` compiles one the first time a request reaches its operation
and keeps it (a schema that will not compile is remembered as null, logged
once). The components copy above is made with the first validator. **What
did not move:** the gate and every route are registered where they were (rule
1), the console's closed sets are registered at wiring as before, and what a
validator accepts and refuses — and the words — are unchanged. **What did:**
STS-API-0010 for a broken schema is said at that operation's first request
rather than at start, so `compileAllRequestSchemas()` compiles the lot on
demand and `tests/admin_api_lazy_validators.js` holds that wiring compiles
none, a request compiles its own and is held to it, and every schema still
compiles. The OpenAPI document was already built per request
(`admin_api_spec.ts`) and is not part of this.

## `updateApplicationFields` — THE FIELD GRID'S SAVE (2026-09-30)

`POST /admin-api/applications/update-fields`, body `{ application, fields,
protocols }`, is what the console's application field grid posts
(`admin-ui/CLAUDE.md`). Each member of `fields` gives what an editable
attribute should hold: a single-valued one is SET (empty clears it), a list has
the values not given removed and the new ones added — `set`, `add` and `remove`
per attribute, so every rule those hold still holds, and an unchanged attribute
is not written. `protocols` replaces the declared families and is written
first, so a family-scoped attribute can be set in the same call. Neither given
is `STS-ADMIN-0835`; an empty list box `0834`; a partial save `0836`, naming
what was saved and what was refused. **Each attribute is a savepoint of
the request's unit (#1590 P7, rcbj's Q4)**: the partial save stays, and an
attribute it refused is exactly as it was. Its removes are written before its
adds, so a refused add used to leave the list with values taken out and
nothing put in. `users/update-fields` is the same, with the whole save a
savepoint around them, because #1555 made it all or nothing: a refusal rolls
it back, which replaced #1555's putting back by hand inside a unit (still the
path outside one). `tests/unit_field_grid.js`. Its resource's `mirrors` names three
console paths (`/admin/applications`, `/admin/applications/new`,
`/admin/applications/edit`).

**THE SHARED SIGNALS OVERRIDES ARE WRITTEN THROUGH IT, AND READ BACK UNDER
`sharedSignals`** (2026-10-01). The twenty `ssf*` overrides (`ssf/CLAUDE.md`)
are ordinary editable attributes, so `update-fields`, `set` and `create` take
them, refusing an unusable value with `STS-REG-0202`.
`GET /admin-api/applications?application=` answers `sharedSignals`: the
streams the application owns, with the members their receiver set, and each
override's value in force and its source. That is the same view model the
console's Shared Signals section draws. Pausing and enabling a stream is
`POST /admin-api/ssf/status`, as it always was.

## `admin:security`: A SECURITY CHANGE TAKES THE SECURITY ADMINISTRATOR (#645, 2026-11-02)

The gate asks `securityChangeOf()` — `common/security_operations.ts` over the
console operation the request mirrors — before it picks the scope. A
security change wants `admin:security` and `requiredRoles: [SECURITY_ADMIN]`
in place of `admin:write` / ADMIN_WRITE, never takes the owner path, and is
**refused in the gate** (`STS-API-0138`, in words) when the kept scopes lack
`admin:security` or the effective roles lack SECURITY_ADMIN — the policy
below is asked too, but with `xacml.enforceAccess` off it allows everything,
and this must not be one setting away from gone. A security change depends
on the BODY, so the OpenAPI document says `admin:security` only for
`/admin-api/policies/{action}`, where every action is one, and the scheme's
description names the rest. `/me` answers `security`. `sts-api-client` and
`sts-admin-console` declare it; **an entry seeded before #645 is not
migrated** (no migrations), and needs a delegated permission grant of
`urn:sts:admin-api:admin:security` — `docs/v1.3.x/security-administrator.md` says
so. The harness's token asks for it (`tests/tools/admin-api-token.js`).
`admin-ui/CLAUDE.md` 8a-ii has the role.

## 3cc. THE CONSOLE'S OWN OPERATIONS ARE A SECOND KIND (#454, 2026-10-06)

**Since #446 the console is a static application whose one data source is
this API, and to draw itself it added operations that exist only for it** —
its frame, its drawings, its form helpers. They answer in the shape a
renderer wants (an SVG laid out on the server, a select's options, the
sidebar), which changes whenever a page does, so they are not a contract an
external client should build on. rcbj's decision on #454: they are a
separate KIND, at `/admin-api/console`, behind a separate scope. **It is a
boundary for cleanliness and not for security** — nothing there shows an
administrator anything they could not already reach.

**Every row of `ROUTES` is `management` or `console`, and everything follows
from that field** (`withConsoleRoutes()`):

* **The path IS the kind.** A console row is under `/admin-api/console`, a
  management row is not, and the gate decides on the path of a request it
  has not routed (`isConsoleOperation()`), so a console row outside the
  prefix would be gated as a management one.
* **Two documents, two lists.** `/admin-api/openapi.json` and the index
  describe the management rows; `/admin-api/console/openapi.json` and
  `GET /admin-api/console/operations` (the table the console resolves a form
  through) the console's. The API explorer — Server configuration → API
  explorer — is built from the management rows alone.
* **The scope is `admin:console`.** It is the permission of the native role
  ADMIN_CONSOLE, which nobody holds as a member: it is CONFERRED by the
  console's client on everybody who signs in through it
  (`roleConferredBy`, `common/CLAUDE.md` 3cc). A console operation asks
  `requiredRoles: [ADMIN_CONSOLE]` and, unless it is the frame or the
  operation list, `requiredAllRoles: [ADMIN_READ]` (a form helper
  ADMIN_WRITE) — the access-control document's every-one-of conjunct
  (`xacml/CLAUDE.md`). So one decision mixes a role the client confers with
  one the person holds. A token without `admin:console` gets 403
  `STS-API-0127`, said in words because the policy's refusal would only say
  a role was missing.
* **`/me` is either kind's**: who-am-I is the console's first question and an
  integrator's, so it asks ADMIN_READ or ADMIN_CONSOLE.

**RULE 7 IS UNTOUCHED, AND THAT IS WHAT THE SPLIT IS CHECKED AGAINST.** A
console operation is a read, or a form helper that writes nothing
(`writesNothing` on each of its actions); every console CONTROL keeps its
management operation. `tests/admin_api_kinds.js` holds that, the prefix
rule, the two documents, and the console's set by operationId — a row
moving across is a decision, made where the list is.

**THREE SHAPES OF MOVE**, and which one a new console-only answer takes is
the question to ask:

1. **Moved outright** — the frame, the explorer's own facts,
   `delegation-settings`, the four delegation drawings and the federation
   map. Written as console rows where they are declared; the data each draws
   is already a management operation (`/delegation`, `/permissions`,
   `/permissions/groups`, `/federation`).
2. **A twin** — `/status`, `/applications/new`, `/delegation/user` and
   `/delegation/application` carry data found nowhere else, so they stay;
   their console twin answers the whole thing and the management row names
   the members it leaves out (`consoleMembers`, taken off in `sendJson()`)
   and refuses `format=svg` (`STS-API-0129`).
3. **A form helper** — `pki/apply-profile`, `generate-keys`,
   `generate-alt-keys`, `use-key` and `applications/generate-secret` moved to
   a console action route over the SAME handler; the management route
   refuses them by name (`STS-API-0128`, 404) rather than letting the one
   handler behind both carry them out.

**AN ENTRY PERSISTED BEFORE #454 IS NOT MIGRATED** (no migrations): a
`sts-admin-console` seeded earlier declares no `admin:console`, and the
console's frame answers 403 `STS-API-0127`, whose text names the fix.

## `GET /admin-api/account-api` — THE OTHER API'S DOCUMENT (#568, 2026-10-12)

The user portal became a static application over `/account-api`
(`account-api/CLAUDE.md`), whose OpenAPI document that API publishes itself,
to anybody, at `/account-api/openapi.json`. This operation answers the same
document — for the realm the call is in, since the account API is per realm —
with where it is published and how many operations it holds, so the console's
*Account API* page (`/admin/account-api`) is drawn from an operation here like
every other page, and rule 7's parity check finds its management GET. It
requires `admin:read` and changes nothing.

## `/admin-api/verifications` — WHERE A VERIFICATION STARTS AND IS READ (#587, 2026-10-12; the only doors since #594)

`POST /admin-api/verifications/start` (Admin Write) and `GET
/admin-api/verifications` (Admin Read) start an OpenID4VP verification and
read what was decided, as JSON and in every mode. They were the twins of the
demonstration Verifier's `/oid4vp/start` and `/oid4vp/result/:state`, which
left for the development companion on #594 (`companion/`, whose bar door is
an application calling these); an operator, every job
(`sts_oid4vp_wallet.js`, `sts_siop.js`, `sts_oid4vp_x509.js`,
`sts_oid4vp_status_reference.js`, `sts_oid4vp_conformance.js`) and the
companion start one here.

* **`redirect_uri`: THE STARTER'S OWN COMPLETION PAGE (#594).** OpenID4VP 1.0
  section 8.2 lets the Response Endpoint answer a `redirect_uri` the wallet
  sends the browser to. It named the demonstration's `/oid4vp/done` for every
  verification — a 404 in product — so whose page it is now belongs to the
  start: `vcVerifier.completionUriFor(asked, res.locals.apiClientId)` holds it,
  where only registered addresses are accepted, to the CALLING CLIENT's
  registered redirect URIs (matched whole), and to an absolute http(s) URL
  with no fragment anywhere; 400 `STS-VC-0123` otherwise, never replaced. It
  rides on the transaction (`record.completionUri`), the answer says it back
  as `redirectUri`, and a start that names none is answered by the Response
  Endpoint with no `redirect_uri` — `{}`, the section's MAY.

* **`start` IS AN ACTION OF `/verifications/:action`**, not a literal path
  (2026-10-12), for `/cells/:action`'s reason: the suite probes every POST
  resource with an action nobody has heard of and wants a 400 naming the
  ones there are, and the literal answered Express's 404.
* **ONE FUNCTION PER QUESTION, AND THE VERIFIER OWNS BOTH.**
  `vcVerifier.startVerification(req, asked, where)` validates what was asked
  against the page's own schema, issues the x509 certificate first where one
  is needed, calls `buildVpRequest()`, builds the query and applies the
  wallet rule, and RETURNS what it built; this operation answers it.
  `verificationOutcome(state)` is what `GET ?state=` answers with `found:
  true`. The refusals, status and code: 400 `STS-VC-0032`, 400
  `STS-VC-0033`, 500 with the builder's code (`STS-VC-0092`,
  `STS-VC-0110`–`0113`), and 404 `STS-VC-0042` for an unknown state.
* **THE START IS THE ONE WRITE THAT CALLS A PROTOCOL MODULE RATHER THAN AN
  `admin-core` ACTION**, and it is argued, not drifted into: building a
  request reads the REQUEST's origin a dozen times below it (the Response URI,
  the did:web, the OpenID Federation entity identifier, the x509 name), and
  an action never sees a request (`tests/admin_actions_layer.js`). Rule 7
  loses nothing — the static console's form posts to this operation, so there
  is no second admin door. The READ is an ordinary view,
  `adminViews.presentationVerificationsJson(req)` (named apart from #127's
  `verificationsJson()`, a person's identity verifications).
* **WITHOUT `state` IT LISTS, AND THAT IS WHAT MAKES IT A RESOURCE.** The
  realm's open verifications, newest first, at most 25 of `total`, each what
  it asked and what it decided — the claim NAMES, never a value, and no
  wallet sign-in (a person signing in, with their name on the transaction).
  `sts_admin_api_operations.js` reads every GET bare and reads a written
  resource back, so a bare GET that answered 404 would have failed both.
  `GET /admin-api/verifier-request` carries the same list as
  `recentVerifications` (and the start's menus as `startChoices`) because
  the Verifier request tab is drawn from that view alone; one function
  answers both.
* **THE CLOSED SETS ARE THE VERIFIER'S** (`START_VOCABULARY`), and `format`
  is deliberately not one, for `/verifier-request/format`'s reason: a
  form-encoded `+` arrives as a space and is put back.
* **THE CONSOLE'S TWIN** is the *Start a verification* form and the *Open
  verifications* list on the Verifier request tab
  (`oid4vc/web_vc_verifier_config.ts`). The form posts to
  `/admin/vc-verifier-config` with `action=start`, which `vcTabLinks()`
  moves to the tab and `WebForms.resolve()` sends here through this row's
  `mirrors`; the answer's `message` is what the strip shows.
* **CELLS (#98) ARE NOT FOLLOWED.** This read answers from the cell it
  arrives at (the demonstration's `/oid4vp/result/:state` was placed on the
  cell that minted the state).
  A start and its read through the same address meet in the same cell, which
  is every caller here; a cross-cell read is not built.

## `/admin-api/oid4vci/last-request` and `/admin-api/oid4vci/notifications` — WHAT THE ISSUER SAW (#594)

Admin Read, every mode. They were the non-spec, development-only `GET
/oid4vci/last_request` and `GET /oid4vci/notification/:id`, answered to
anybody; what a wallet sent and what it said it did with a credential are an
operator's facts, and a wallet under test (and the job driving it) asks them
here with a token. `vcIssuer.lastCredentialRequest()` and
`notificationRecord(id)` answer them, the second as a query parameter
(`?id=`) because no GET in this table takes a path parameter; an unknown id is
404 `STS-VC-0024`. No console page draws them (`mirrors` says so).

`GET /admin-api/kerberos/principals` gained `accountPolicy` in the same change
(`anyUsernameAuthenticates`, `neverCreated`, `serviceHosts` — the facts
`/krb5/principals` published, from the same places, without either shared
password), so `random_username.js`'s `requireKnownOrCreatable()` has an
administrator's door to ask. **Since #595 it is the only door**: that
demonstration document was deleted, and its principal rows are this
operation's `database` (`?databasePage=`), which `sts_kerberos_samba.js` reads
for the salts and kvnos it hands Samba.

## AN AGENT AND WHAT LIMITS AGENTS (#3028, 2026-12-23)

`stewardRefusalOf()` asks two things of every write an agent makes, before the
act: whose entry it names (`entriesNamed()`, `common/agent_stewards.ts`) and
whether the route or a setting in its body is something that limits agents
(`common/agent_limits.ts`). **A new first path segment here is refused for an
agent until it is in `AREAS` of `xacml/agent_limits_policy.ts`**, and an act
that writes a policy, gives rights, undoes a revocation, or changes what is
trusted, recorded or accepted goes in that file's other lists.
`tests/agent_limits.js` F2 fails for a segment nobody listed.

## THE AGENT OPERATIONS ASK ONE DOOR (#3028, 2026-12-23)

`agent_door.ts` is what every `/admin-api/agent-*` operation asks before it
reads the body's meaning: `admit()` puts the caller, the object and the act to
the access-control policy (`common/agent_administration.ts`), and audits and
answers a refusal. No module here reads a scope or a role. `/agents` asks from
`common/agents.ts` instead, because the register knows which attributes an
update changes, and `/agent-hosts` asks both: the door for the act, the
register for the owners it would leave. **A new operation passes its kind, id
and act**; `tests/agent_admin_policy.js` 4 walks each module's `ROUTES` with no
policy deciding, and fails on one that answers. **`may()` is for a page that
offers an act**: the same question with `preview`, which the policy point
neither audits, counts nor signals, asked of the rows drawn and no others.

**An unknown action of a resource whose actions are a row each**
(`/agent-hosts/create` and its siblings, where `/users/:action` is one row)
is a 400 naming the actions there are, never Express's 404.
`registerUnknownActions()` makes it from the table, behind the gate and after
every row, so a new resource needs nothing. It is middleware and not a route,
or the metadata page would ask for a description of it.

**`agent_accountability_api.ts` is the exception that asks nothing more**: both
of its operations read the whole realm, so `admin:read` is the gate's to
check. The record is signed on the portal, by the person a setting names, and
no operation here signs it. The audit trail is answered as
`application/jsonl`, a file, and 403 while its setting is off.

## OWNERS: `owner:read` AND `owner:write` (#607, 2026-10-13)

rcbj: a person may update the roles, groups, service accounts and
applications they own, from the user portal, through THIS API — and the check
that they own the object is XACML policy, in one place, never repeated in
`/account-api`. So this API takes a fourth pair of scopes, and its gate asks
the access-control policy a second kind of question.

**WHAT AN OWNER'S TOKEN IS.** One carrying `owner:read` or `owner:write` and
NOT the admin scope the operation needs (`ownerPath` in the gate). The scopes
are protected (#110) — declared on the client, held to it on every call
(`declaredAdminScopes()` holds them too) — and authorized by the computed
OWNER_READ and OWNER_WRITE (`common/CLAUDE.md` 3cn), so held ∩ carried
applies: an owner:read token is OWNER_READ only, and a person taken off the
last thing they owned is refused at once (`STS-API-0125`, said in an owner's
words).

**WHICH OPERATIONS AN OWNER MAY ASK — `OWNER_OPERATIONS`.** One object of the
four kinds, named by the request: `GET /roles?role=`, `/groups?group=`,
`/applications?application=`, `/service-accounts?account=` (a one-account
read added for it), and `POST /roles/{action}`, `/groups/{action}`,
`/applications/{action}`, `/users/{action}` naming the object in the body.
`ownedOperationOf()` reads the request against the table (the body through
`parseBody()`, which is pure), and for an application act every attribute it
would write — the one of `set`, `add`, `remove`; `update-fields`' through
`admin_actions.fieldsCoveredBy()`, the handler's own reading, and
`appAllowedProtocol` where it carries families. Anything else on an owner's
token — a LIST among them (rcbj's decision 6: the portal lists through
`/account-api/owned/*`), and an object in a realm other than the token's — is
refused in words (`STS-API-0132`), since the policy would only say a role was
missing. The table names the object; it decides nothing.

**THE QUESTION.** The administrator's requirement stays as it was
(`requiredRoles` ADMIN_READ / ADMIN_WRITE, the first rule's), and
`ownedObject` is added: `{ kind, id, action, attributes, requiredRole:
OWNER_READ | OWNER_WRITE, person }`. The person goes by username in its own
attribute because `subject-id` here is the token's client
(`claims.client_id`), and putting the person there would add their
configured roles to the decision outside held ∩ carried. Who owns the object,
whether it is closed to its owners and who the person is as an owner are the
PIP's (`xacml/CLAUDE.md`). A refusal by the owner rule is `STS-API-0133`.

**WHAT AN OWNER IS ANSWERED.** A read whose answer is more than the one object
is narrowed in `sendJson()` (`res.locals.ownerProjection`, the row's
`project`): a role's read is `{ role }` (the register around it is the whole
realm's); a group's the group, its members and owners (the drill-down also
carries every group); an application's its identity, the attributes an owner
may write (`OWNER_APPLICATION_FIELDS`, the template's defaults) and its
owners (the drill-down carries what the console draws its tabs from, other
applications' permissions among them). An administrator's read is untouched.

**THE AUDIT ROW SAYS SO**: `res.locals.apiCaller.owner`, read by
`common/audit.js`'s HTTP row — `as an owner` on the summary, `via: owner` in
the detail.

**`/admin-api/ownership`** answers one object's facts (`GET`, `kind` and
`name`: owners, `protected` with `reasons`, `marked`) and writes the
administrator's mark (`POST /ownership/set-protected`, `kind`, `name`,
`protected`) — rcbj's decision 4, `stsOwnerProtected` on the object's own
entry. Its console control (rcbj, 2026-10-13) is a checkbox on each object's
Owners tab, posting `set-protected` to that tab's route — which is why the
operation `mirrors` the four routes, `/admin/roles/owners`,
`/admin/groups/owners`, `/admin/applications/owners` and
`/admin/users/service-account` — and an `ldapmodify` reaches the attribute
too. Admin Read and Admin Write, as everything here.

## `/admin-api/passkey-report` — MONITORING → PASSKEYS (#942, 2026-10-23)

`mgmt-api/passkey_report_api.ts`, spread into the table like the secret
destinations' operations: `GET /admin-api/passkey-report` (the page's view,
with a page of one list when `list` names one), `GET
/admin-api/passkey-report/export` (CSV or JSON, an attachment, at most
`EXPORT_LIMIT` rows and `X-Passkey-Report-Truncated`) and `POST
/admin-api/passkey-report/recount` (the page's one control, mirroring `POST
/admin/passkey-report`). **All three are `common/passkey_report.ts`'s and
nothing else**, so the page and the operation cannot report different
numbers; **no count is a directory scan** (`common/CLAUDE.md` 3cs). The
recount QUEUES the scheduler job, never runs on the request. A filter refused
is 400 with the report's own code (`STS-AUTHN-0416`); a store that could not
be asked (`STS-LDAP-0139` on the rejection) is 503, anything else 500, both
`STS-AUTHN-0415`. `list` and `lane` are closed sets, held at the gate (#86).
`tests/protocol/sts_passkey_report.js` drives it.

## `/admin-api/hardware-tokens` — DIRECTORY → HARDWARE TOKENS (#1955 P1, 2026-11-20)

`mgmt-api/hardware_tokens_api.ts`, spread into the table as the post-login
activities' are: `GET /admin-api/hardware-tokens` (the page's view: `tokens`,
`paging`, `capped`, `q`, `status`) and `POST
/admin-api/hardware-tokens/lost` (`{ key, evidence }`, mirroring `POST
/admin/hardware-tokens`). Both are `common/hardware_tokens.ts`'s. Nothing
here records a serial: a token reaches the register only from attestation.
The act's answer lists `retired` and `notRetired` WITHOUT their error codes
(the codes are on the audit row). Reporting a Security Administrator's token
lost clears their factors, so `common/security_operations.ts` classifies it
as a holder change (`admin:security`), the holder read from the register,
never the body. 404 for no such token (STS-HWTOKEN-0005), 409 for one
already lost (0006), 400 for an unknown action (0012).

**#1955 P4 adds the imported OATH token inventory** on the same module:
`GET /admin-api/hardware-tokens/oath` (the OATH tab's view, composed under
`oq`, `ostatus`, `opage`) and three more actions on the same route,
`import-pskc` (`{ pskc, preSharedKey | password }`), `assign-oath`
(`{ key, username }`) and `remove-oath` (`{ key }`), all
`common/oath_tokens.ts`'s. **THE SEED FILE'S KEY OR PASSWORD REACHES
`pskc.open()` AND NOTHING ELSE**: no answer, audit row or log line names
it. An import's `skipped` rows carry the reason in English and no code.
404 for no such token (STS-OATH-0040), 409 for one already assigned or
retired (0041) and for removing an assigned one (0049), 400 otherwise with
the act's own code. `clear-hotp` is on `/admin-api/users` and
`/admin-api/mfa` beside `clear-totp`, the same evidence rule, a recent
sign-in (`REAUTHENTICATED_ACTIONS`), and its sessions ended.
`clear-yubi` (#1955 P5) is on those same two routes: it takes the AES key
off the entry, retires the public identity, and ends the sessions that
OTP signed in. A person who holds none is STS-YUBIOTP-0030.

**#1955 P2 adds two acts and one read** (`common/piv_enrolment.ts` argues
them): `enrol-piv` (`{ username, profile, csr, attestationCertificate?,
attestationIssuer? }`, a PIV slot certificate for that person over the EST
Issuing CA, refusals at the core's statuses held to 400/404/409/503),
`recover-key` (`{ username, serial }`, the escrowed key, 403 STS-PIV-0023
unless the access-control policy PERMITS it for PIV_KEY_RECOVERY, which is
asked beside the API's own Admin Write — never instead of it), and `GET
/admin-api/hardware-tokens/escrowed?username=` (a person's escrowed
certificates, never a key). The page's view gains `piv` (the profiles EST
may issue and the two switches) and `escrowed` (the person `q` names), which
the console's Enrol PIV and Escrowed keys tabs draw. A recovered key is the
one answer of this resource that carries a private key; `sendJson()` sends
`no-store` on every answer.

**#2071 adds the two operations the console's tabs lacked** (rule 7 read
the other way: an operation with no read beside it, and a control with no
operation). `GET /admin-api/hardware-tokens/yubiotp` (`getYubiOtpTokens`,
composed under `yq`, `ystatus`, `ypage` for the YubiKey OTP tab and with
`q` the person for their sub-tab) is `yubiotp_store.list()`: a serial read
by its key, `status` by the inventory's `st:` index, a username's tokens
read off THEIR ENTRY (`stsYubiOtpToken`, `token_entries.valuesOfAsync()`),
never a walk of the directory; the unnarrowed list of an on-demand store
is its newest thousand and says `capped`. `issue-ssh` (`{ username,
publicKey, principals?, lifetimeS?, attestation?, attestationChallenge? }`,
`issueUserSshCertificate`) is `ssh_user_ca.adminIssue()`, which runs the
person's own `issue()` — the principals theirs, each the policy's question
about them, the entry written first through the register — with the
administrator as the audit row's actor (the token's subject, or
`audit.currentActor()`). It is not behind `pki.personSelfService` or the
portal's rate limit, which are the self-service door's. 404 nobody
(STS-SSHCA-0004), 403 a refused principal or group, 400 a refused key or
lifetime, 503 no CA or not recorded, 500 a throw (STS-SSHCA-0011); a
failed list is STS-YUBIOTP-0035. Acting on a Security Administrator is
`admin:security` by the body's `username`, as `revoke-ssh` is.

## `/admin-api/post-login-activities` — DIRECTORY → POST-LOGIN ACTIVITIES (#1111, 2026-10-28; #1123)

`mgmt-api/post_login_activities_api.ts`, spread into the table as the
passkey report's: `GET /admin-api/post-login-activities` (the page's view)
and `POST /admin-api/post-login-activities/{start,pause,resume,end}`
(mirroring `POST /admin/post-login-activities`). **Both are
`common/post_login_activities.ts`'s and nothing else.** Nothing here mails
— a start writes a row and the scheduler job mails — and nothing here
reports who was mailed: that is the `postLoginProgress` source in
`/report` (rcbj on #1110). A refusal is 400 with the act's own code
(`STS-AUTHN-0490`..`0492`, and `0530` for a group the realm does not have);
a failure to read or write the store is 500, `STS-AUTHN-0493`. `activity` is
a closed set held at the gate. **Since #1123 the start takes `groups`, a
list** (the union of their members, each person once; none for the realm),
and the GET takes the console's chooser parameters — `groupq`, `groupfrom`,
and `groups` as ONE string, its names separated by `;` (a query value may
hold no control character, so a line break is refused at the gate) — and answers `groupChooser`, so
the page's search is this operation's and nothing console-only (rule 7).
`tests/post_login_activities.js` B and
`tests/protocol/sts_post_login_activities.js` drive it. **Since #1126 a
running started activity also asks its people at sign-in**, so the start,
pause, resume and end descriptions say both, and `activityEnabled` is the
POLICY's own answer, no longer whether a start does anything.

## An application's fine-grained authorization: seven acts and two reads (#564 P5, 2026-10-30)

**Seven new actions on `POST /admin-api/applications/{action}`, and no new
route**, because each mirrors a form on the application's page, which this
route's `mirrors` already names (`POST /admin/applications`) — so the
console resolves them, `closed_sets` registers them and the scope is the
route's, `admin:write`, with Admin Write on the console:

| Action | operationId | What it calls |
|---|---|---|
| `fga-enable` | `enableApplicationFga` | `fga_policies.enable()` |
| `fga-disable` | `disableApplicationFga` | `fga_policies.disable()` |
| `fga-create-policy` | `createApplicationFgaPolicy` | `fga_policies.ensure()` |
| `fga-reset-policy` | `resetApplicationFgaPolicy` | `fga_policies.reset()`, with `confirm` |
| `set-access-type-row` | `setApplicationAccessTypeRow` | the type's value, one `xacml` row added or replaced |
| `remove-access-type-row` | `removeApplicationAccessTypeRow` | one row taken off |
| `set-not-for-policy` | `setApplicationAccessTypeNotForPolicy` | the `notForPolicy` list replaced |

**`fga-enable` answers `peps` (#1210)**: the realm's REMOTE_PEPS holders it
granted AUTHZEN_PEPS and the application's scope (`granted`, each with
`member` and `scope`), those that `held` both, and those that `failed`
(`why`, `code` STS-FGA-0025), which never fail the act; its `message` says
the same in English. Every enable re-runs it, so on an enforcing
application it is the re-grant. `via` is `api` for the audit rows, the one
door both the console and a script arrive through. `fga-create-policy`
refuses at `xacml.maxApplicationPolicies` with STS-FGA-0024.

`set-access-type` also takes `xacml` and `notForPolicy`, for a type written
whole. The reads are `page.fga` on `GET /admin-api/applications?application=`
and `applicationPolicies` on `GET /admin-api/xacml/policies`;
`POST /admin-api/xacml/delete` refuses the policy an application still names
(STS-FGA-0022).

* **The handler's refusal is the better one, twice, so neither is an
  `enum` or `required`.** `fga-reset-policy`'s `confirm` is published as the
  listeners mapping's (`true`, `'true'`, `'on'`) and NOT required: an
  unticked box posts nothing, and STS-FGA-0020 says what the reset would do
  where the validator could only say a member is missing. The row's
  `category`, `dataType` and `multiplicity` are plain strings: the grammar
  takes a short name OR its XACML URI, and its refusal (STS-FGA-0023) names
  the `field`, which the console draws under the box. **`field` IS IN THE
  RESPONSE MODEL since #40 (2026-11-15)**, on `WithOkMessageErrors97`, which
  the five access-type acts share: until then the refusal was not a valid
  answer of its operation, so #1353's check replaced every 400 of the three
  mapping acts with a 500 and STS-API-0139 (`sts_fga_codes` S3 pinned it).
* **The three mapping acts rewrite the type's ONE value through
  `updateApplication()`**, the door `set-access-type` takes, after the
  grammar's own `FgaMap.parseRow()` has read the row — so the reserved
  identifiers are held at both, and an enforcing application's coverage
  (STS-FGA-0019) keeps its own code through `refusedBy()`.
* **The four FGA acts reach `xacml/fga_policies.ts` lazily** from
  `admin-core/admin_actions.ts` (built at 23c, this file's actions at 18),
  and keep its codes: `errorCodes.codeOf()` on its refusal, `errors: [why]`
  for the console's strip, `failure` for a caller.
* **The examples name `payments-api`**, `set-access-type`'s, so the replay
  in `sts_admin_api_operations.js` meets the same application it declares a
  type on.

`tests/fga_console.js` holds the operations' presence and the acts.

## Audit export (#641, 2026-11-01)

`mgmt-api/audit_export_api.ts` spreads two operations onto the management
API, tag Monitoring. `GET /admin-api/audit-export` (`getAuditExport`) is the
general gate's GET, so `admin:read`. `POST /admin-api/audit-export/:action`
(`add`, `update`, `remove`, `enable`, `disable`, `test`) is `admin:write`.
There is no separate monitor scope: it is the console's Admin Read and Admin
Write. The handler calls `common/audit_export`'s `view` and `act`.
An answer carries `tokenSet` and `secretHeaderSet` and never the sealed
values. The OpenAPI example is a syslog destination
(`{ id, type, host, transport }`) and names no token. `common/CLAUDE.md`
(3da) is the delivery. The console page is `admin-ui/CLAUDE.md`.

## A person's published DIDs: one read and one act (#1291, 2026-11-03)

`GET /admin-api/users/published-dids?user=` (`mirrors: 'GET /admin/users'`,
`admin_views.publishedDidsJson()`) lists the did:web this realm publishes for
the person — id, DID, document address, custody, state, provenance, versions
with their keys and authorizations, never a private key — and
`POST /admin-api/users/deactivate-published-did` (`did`: the DID or its
`rid`) is the console's Deactivate, one act (rule 7) in `admin_actions.ts`
that `oid4vc/person_did.ts` decides and audits (`admin.did.deactivated`, the
administrator as the actor). **An administrator never creates or changes
one** — rcbj's design on #1291: that is the person's act — so there is no
publish, add or rotate here, and `remove-self-issued-subject` on a published
DID DEACTIVATES it rather than leaving a document published for a subject
that is gone. The operations walk drives the act's example
(`sts_admin_api_operations.js`): the example names a DID nobody holds, which
is refused about the referent (`STS-VC-0172`).

## Sign-in appearance (#717, 2026-11-04)

`mgmt-api/branding_api.ts` spreads three rows onto the management API, tag
Configuration, mirroring Server configuration → Sign-in appearance, each
calling `common/branding.ts` in the AMBIENT realm:

* `GET /admin-api/branding` (`getBranding`): `Branding.describe()`, plus
  `realm`, `previewUrl` and `logo.src` under the realm's own prefix (the
  core's addresses are unprefixed, which in a realm would name the default
  realm's), and the page's `settings`. `colours` is the light palette;
  `dark` is the dark one, the same `colours`, `derived` and `contrast`
  shape (#1324).
* `POST /admin-api/branding/logo` (`uploadBrandingLogo`): THE BODY IS THE
  IMAGE, `handlerOwnsBody`, `requestBodyTypes` image/png, image/jpeg,
  image/webp and application/octet-stream, `alt` a query parameter. ABOVE
  `/branding/:action`, as `/risk/upload` is above `/risk/:action`. The body
  parsers have already read it, bounded at 5 MB: octet-stream is the raw
  parser's Buffer, an `image/*` type the text parser's string with the
  BYTES kept in `req.rawBody` — the string is not the image. The
  `branding.logoMaxBytes` cap (2 MiB at most) is then the core's.
* `POST /admin-api/branding/:action`, `save` (`saveBranding`, the thirteen
  realm-carried `branding.*` keys — the eight of #717, the four dark
  colours of #1324 and `hideProduct` of #3010 —
  `additionalProperties: false`, no colour `pattern` so
  the core's `color` type is the one judge and its code is the one
  recorded) and `remove-logo` (`removeBrandingLogo`). `action` and the
  gate's `actor` are taken out of the body before `saveSettings()`, which
  refuses any key that is not an appearance setting.

**POST, NOT PUT AND DELETE.** #717's design named `PUT` and `DELETE` on
`/branding/logo`. The route table registers GET and POST only, and so do the
document builder, both walking jobs and the static console's form
resolution (`web_forms.ts`); a third verb for one resource would have been
the only one. The logo is an action of `/branding`, and the unknown-action
sentence names all three (`save, logo, remove-logo`), risk's `upload`
precedent, so `tests/protocol/admin_api.js` and
`sts_admin_api_operations.js` see `logo`.

`GET` is `admin:read`, every POST `admin:write`; nothing here is a security
change and nothing is refused to a realm administrator in their own realm.
A save is recorded as `/config/set` records one — no audit row of its own;
the upload and the removal are audited by the core with the caller's name
(`res.locals.apiCaller`). An unknown action and an unexpected failure are
marked `STS-API-0038` (the configuration action code); the save and the
logo carry the core's codes (`STS-AUTHN-0544`–`0548`, `0551`,
`STS-CORE-0004`, `STS-CORE-0006`). The walk drives `logo` with a real PNG in
its throwaway realm (`theSignInLogoRoundTrips()`), since a bytes body has no
JSON example to replay. `tests/branding_api.js` holds the rows in process.

## WHAT A REQUEST MAY NAME (#1476, rcbj 2026-11-09)

**The table's `parameters` are the whole of what an operation takes.** The
wrapper in `registerRoutes()` refuses, before the handler and after the
enums, a query name the operation does not declare (`STS-API-0142`), a value
its type does not hold (`STS-API-0143`, `ClosedSets.checkQueryDeclared()`) and
a custom header (`STS-API-0144`, `common/request_headers.ts`, which carries the
rule and the provider families). **Parsing is the handlers': `parseInt`-shaped
integers, an empty value as absent, a repeat as each of its values, no range
check, because the document clamps a page rather than refusing it.**

**A handler reading a query name it does not declare is a bug now**, and
#1476's audit was the reason this was safe to turn on: a static taint of every
handler, a live read of `req.query` through a Proxy with a filled query, and
every name the console and `tests/` send. Reads it found no meaning for were
deliberately left undeclared: `ldap/directory`'s `format` (a debug line),
`mfa`'s `protocol` and `kind` (`AdminViews.unfiltered()`, a shared reader
that decides a cache), `passkey-report/export`'s `page`, `per` and `from`
(`listOf()` parses them for the list and the export ignores them), and
`format` on the management halves of the delegation drawings, which
`consoleOnly()` refuses first.

`declareImplicitParameters()` adds `DPoP` and `cell` to every row once, in
`wire()`, reading them from the model's `x-iya-every-operation`
(`openapi.every.json`; `models/CLAUDE.md`), where they are stated once. **`consoleOnly()` now runs before the query check**, so `format=svg`
at a management address is still told where the drawing is rather than called
an unknown name. `tests/admin_api_request_names.js` holds the rules, the
wrapper and every `x-sts-` name; `schemathesis_kit.js`'s
`probeStrictRequests()` holds the running service.

**A family of names is ONE parameter: an object, `style: form`, `explode:
true`, with `patternProperties`** (#3025, 2026-12-19). `GET /admin-api/pki`
pages and searches each authority's two lists by names of their own
(`ca-<scope segment>-<ca>-issuedPage`, `…-issuedq`, `…-orphansPage`,
`…-orphansq`), which no list of exact names can declare; they are
`revocationLists`, whose name is never on the wire.
`ClosedSets.memberOfExploded()` takes a name a pattern matches as a parameter
of the type that pattern gives it, and the console forwards the family
because the page's row names it (`exploded` in `admin-ui/web_pages.ts`).
They were refused as undeclared from #1476 until then, and the console
dropped them without a word, so no authority's list could be searched or
turned past its first page — `tests/protocol/sts_pki_revocation.js` was the
first caller to send one.

## `/admin-api/openpgp` — DIRECTORY → OpenPGP KEYS (#1955 P6, 2026-11-20)

`mgmt-api/openpgp_api.ts`, spread into the table as the hardware tokens'
are: `GET /admin-api/openpgp?user=` (one person's key, challenge, Web Key
Directory publication, S/MIME certificate and mail choice, plus the realm's
WKD switch and domains) and `POST /admin-api/openpgp/<action>` with `{ user,
… }` for the portal's seven acts (`issueOpenPgpChallenge`,
`registerOpenPgpKey`, `removeOpenPgpKey`, `publishOpenPgpKey`,
`withdrawOpenPgpKey`, `setMailEncryption`, `setSmimeCertificate`). **A
registration is still the person's proof**: the administrator issues the
challenge and pastes back what the person signed. The actor is the token's
subject (#1579). Not a security operation: no OpenPGP key is a way in.

## `POST /admin-api/console/certificates/inspect` — certificate sign-in's reader (#2080)

A console form helper (3cc, a row of one action, `writesNothing`): the PEM
certificates handed in, each with its subject, issuer, serial, validity,
SHA-256 and SubjectPublicKeyInfo SHA-256, and with `bindings: true` the
`stsCertificateBinding` values the first is found by — `spki-sha256`, and
`issuer-serial` and `issuer-ski` from the first other certificate or client
trust anchor whose key verifies its signature. It is how the console's
editors (`admin-ui/CLAUDE.md`, *Certificate sign-in's settings as form
fields*) show what a certificate is without hashing in a browser.
**It describes what it is handed**, which `GET /admin-api/certificates`
deliberately never does; the difference is that this is a POST with the
administrator's own text, answered to the page that sent it, and that one is
a link anybody can be sent (`CertificateViews.inspectView()` argues it). At
most 262144 characters and 64 certificates; none, or a block that is not a
certificate, is a 400 (`STS-ADMIN-0953`, `STS-ADMIN-0954`). What it leads to
stays a management operation: `config/set` and `users/add-attribute`.
`GET /admin-api/tls/trust`'s rows carry `spkiSha256` since the same change.

## A protected directory field needs `admin:write` AND ADMIN_WRITE (#2971)

The gate runs each operation under `writePrincipalFor()`'s principal
(`ProtectedFields.as()`): it holds ADMIN_WRITE only when the token carries
`admin:write` and its subject holds the role now (`effectiveRoles()`, asked
at the write). So development's open API changes no protected field (a
membership, a name; `ldap/CLAUDE.md`, *THE PROTECTED FIELDS*), and an
owner's token (`owner:write`) changes one kind only, below. **A Security Administrator's token (`admin:security`)
changes exactly one thing that is protected: who holds SECURITY_ADMIN**
(rcbj, 2026-12-19, on #2978) — the change #645 reserves to that role, which
Admin Write does not reach, so refusing it left nobody able to make it.
SECURITY_ADMIN is held in two entries: the role entry's three member lists
(applications, groups) and, for PEOPLE, the roster's Security Administrator
group's `member` (`admin.securityGroup`; `roles.write()` refuses a person on
a console role, so `/admin/rbac`'s grant is how a person comes to hold it).
`writePrincipalFor()`'s `mayChange` states both
(`AdminApi.isSecurityAdminMembers()`: those two DNs, those fields only), and
asks SECURITY_ADMIN at the write as
`holdsAdminWrite()` asks ADMIN_WRITE. Another role, another group (the
Admin Write group included) or a name is still refused;
`tests/protected_fields.js` D3–D9. **rcbj confirmed it on 2026-12-19**: "the
security administrator should be able to add other security
administrators", and "a security admin should be able to remove other
security admins from the group as well" — with no Admin Write, each audited
as `admin.role.change` naming the actor; the gate's #645 rule refuses Admin
Write alone either way (`STS-API-0138`). **The last one is never removed**
(`admin-ui/admin_rbac.ts`, `revoke()` and `revokeOnce()`, `STS-ADMIN-1135`
and `STS-ADMIN-1136`; `admin-ui/CLAUDE.md` 8a-ii), which is why
`/rbac/:action` answers from a promise. **A realm's Security
Administrator acts in that realm only**: the grant also requires the token's
realm to be the default realm (the service roster) or the realm being
written, asked at the write beside the gate's `realmTokenRefusal()`
(D18–D24).

**AN OWNER CHANGES THE MEMBERS OF A ROLE THEY OWN (rcbj, 2026-12-19, after
#2978).** #2978 left the portal's owner edits (#607) refused for every role,
a role's three member lists being protected; rcbj's decision was that a
role's owners keep adding and removing its members, and that ONLY the
Security Administrator role's membership stays Admin Write's (and, above,
its own holders'). So `mayChange` also answers yes for an `owner:write`
token whose subject is a person, when the write changes only
`roleMemberUser`, `roleMemberGroup` and `roleMemberApplication` of one entry
in this realm's `ou=roles` (`AdminApi.ownedRoleOf()`), the role is not
SECURITY_ADMIN — refused BY NAME, for everyone, its owners included, so the
exception does not rest on the role being native — the subject owns it now
(`ownership.owns()`, directly or through a group) and it is open to its
owners now (`ownership.protectionOf()` empty: not native or built in, not
authorizing a protected permission, not marked). The gate's owner policy
decided the same before the handler ran; it is asked again at the write, so
an owner taken off or a mark set while the request waits is refused its
write. **A GROUP's owners likewise** (rcbj, 2026-12-19): `member`,
`uniqueMember` and `memberUid` of one entry in this realm's `ou=groups`
(`AdminApi.ownerMayChangeGroupMembers()`), the subject owning it and it
open to its owners now — and never a console roster group (read, write,
or the Security Administrator's, refused by DN beside
`ownership.protectionOf()`, which names the three too). A role's or a group's
name is not covered.
`tests/protected_fields.js` D10–D17, and `tests/protocol/sts_portal_owner_edits.js`
over HTTP. The directory refuses (`STS-LDAP-0308`); `sendJson()` turns any
4xx answer made after such a refusal into a 403 (`STS-API-0152`), so the
caller is told it was not allowed rather than given the action's own 400.

## Transaction replay protection (#2447)

`admin_transactions.ts` is create, status and revoke for the management
document. Its probes are `postAdminTransactionsProbe` (`api`) and
`postAdminTransactionsProbeNavigation` (`navigation`). **Since #2491 the
sensitive acts are marked in `management.tsp`** — passwords, second
factors, deletions, console roles, signing-key and KEK rotation, client
secrets, krbtgt, role members, grants; `tests/transaction_protection.js`
holds the list. The route table is hand-built, so `wire()` derives each
marked row's (or action's) `Iya-Transaction-ID` parameter from
`transactions.json` (`declareTransactionHeaders()`) rather than 35 rows
carrying it by hand. `GET /admin-api` and
`GET /admin-api/console/operations` both add `transaction` on every
row, `{ type }` or `null`. The console document declares no transaction
operations of its own. The binding rules are `common/CLAUDE.md`.

The operation ids are this document's own. The registry stores the
operation id and not the document, so an account probe's id is not a
management declaration.

The management gate refuses a missing scope before the route wrapper.
Create, revoke and the probes need `admin:write`. Status is
`readsOnly`, so it needs `admin:read` and is counted as an admin read.
A token that lacks the scope never creates an identifier. The account
API counts the write before the handler challenges the target scope;
this gate does not.

`proceed()` calls `enforce()` after a dual-control hold returns false
and before the handler. A 202 hold does not redeem. `replayHeld()`
calls the handler directly and bypasses the wrapper. A marked act that is
dual-controlled (a held 202) therefore leaves its identifier issued, to
expire; the approval's replay is the second administrator's act, not the
first one's call.

The probes declare `Iya-Transaction-ID` on the route. `queryRefused`
runs before `enforce`, and an undeclared header is `STS-API-0144`.
Create, status and revoke are unmarked, so they do not declare it. The
body is checked before `proceed()`. A schema 400 does not redeem.

The registry is required inside the handler. When that require fails,
every POST that reached `proceed()` is 503 `STS-TXN-0014`. A GET is
not. A throw from create itself, once the module has loaded, is
`STS-TXN-0001`; status and revoke throw as `STS-TXN-0014`. The
sentences are
`{ ok: false, errors, error }`. They are not catalog keys.
`requiredScopes` on create is `['admin:write']`, a backstop behind the
gate. The caller is the token's subject, realm, client and scopes, and
`jti` from `res.locals.apiTokenClaims`. An empty subject is
`STS-TXN-0004` before anything is written. Development with
`adminApi.authRequired` off has no caller and no `jti`, so create
refuses the same way. Nothing invents a `jti`.

The five routes have no console page. `mirrors` says the console calls
the path. `tests/protocol/admin_api.js` accepts that string. The
console's helper is `admin-ui/CLAUDE.md`.

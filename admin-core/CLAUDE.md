# admin-core/

**What the admin console and the management API both do, in a directory
neither of them owns.** Two files arrived on 2026-09-12 out of
`admin-ui/admin.ts`, and two more were written here on 2026-09-13:

| File | | |
|---|---|---|
| `admin_actions.ts` | **what CHANGES state** | 31 actions, the tables they dispatch on, the helpers they share |
| `admin_views.ts` | **what ANSWERS a question** | 38 functions that compute a JSON answer and build no markup |
| `certificate_views.ts` | **which certificates a details view may open, and the view** | the catalogue and `detailsView()` / `listView()`, read by `/admin/pki`, `/admin/crypto-metadata` and `GET /admin-api/certificates` — see the section at the foot |
| `protocol_endpoints.ts` | **which endpoints each Protocols page lists** | the page-to-route table and `forPage()`, read by `admin.respond()` and `admin_api.js`'s `sendJson()` — see the section at the foot |
| `policy_transfer.ts` | **a realm's policies, out and back in, signed** (#1713) | `exportPolicies()`, `inspect()`, `importPolicies()`, answered by `admin_actions.ts`'s `policyTransferAction()` — see the section at the foot |
| `dual_control.ts` | **two-person approval of high-risk acts** (#2166) | `HELD`, the one table of held `/admin-api` operations, the per-realm store of held acts, the decisions, the expiry job — see the section at the foot |
| `create_forms.ts` | **which fields each directory create takes, and which it refuses without** (#1132) | `CreateForms.fieldsOf()`, answered as `createFields` by every `GET /admin-api/<object>/new` — see the section at the foot |
| `properties.ts` | **the fixed bounds this directory uses** | page sizes, evidence length, certificate caps, policy-export caps, dual-control retention — see the section below |

**Read each file's own header first.** They carry the argument at length: what
may be in them, what may not, why they are not in `common/`, and why the
collaborators they need are still the console's. This file is the part that
does not belong inside either one.

**The require between them goes ONE WAY.** `admin_views.ts` requires
`admin_actions.ts` for the tables they share — a page draws the buttons its
action dispatches on, and one table with two readers is what stops a page
offering a control its action does not have. Nothing in `admin_actions.ts`
reaches back, and nothing may: an action consulting a view would depend on how
its own result is going to be displayed.

## Why the directory exists at all

Rule 7 says every control on `/admin` owes an operation on `/admin-api`, and
until this directory existed the way the two were kept from disagreeing was
that **`mgmt-api/admin_api.ts` required `admin-ui/admin.ts` and called its
action functions**. That enforced the rule in the strongest possible way — a
page and its operation could not disagree, because they were the same call —
and it cost something real: the surface a machine drives was downstream of the
surface a person reads, and the console was the declared home of logic that was
never the console's.

**The functions themselves were never the problem, and that is the only reason
this was a cheap change.** Not one of the thirty-one had ever touched `req`,
`res` or markup. Each took a parsed body and an actor, called the domain module
that owns the change, wrote its audit row and returned `{ ok, errors, … }`.
They were a shared logic layer already; what was wrong was where they lived.

So this was a MOVE and not a rewrite. Every function in `admin_actions.ts` is
the one that was in `admin-ui/admin.ts`, carrying the comment that argued it.

## What actually moved, and what deliberately did not

| | |
|---|---|
| **Moved** | 31 actions, the tables they dispatch on, and the pure helpers they share with the pages that draw their buttons — 61 symbols, about 3,100 lines with their comments |
| **Stayed: `respondToAction()`** | It turns a result into a 303 back to the page or into JSON. That is TRANSPORT, and it belongs to the surface that has a page |
| **Stayed: `respondToApplicationAction()`** | Same, plus it reaches for the console's paging (`listViewFromBack()`, `queryWith()`) |
| **Stayed: `listField()`** | It reads `req` — the repeated-checkbox parse that `helpers.parseBody()` cannot answer. It sits at the transport edge and stays there |
| **Stayed: every view** | A `*View()` returns `{ json, inner }`, and `inner` is HTML. Splitting those into a model and two renderings is the next increment and has not been done |

**`listField()` staying is the fact that made the whole move possible, and it
is worth understanding rather than noting.** `applicationsAction(body,
protocols)` takes the repeated values as a PARAMETER; the route parses them and
hands them down. Somebody drew that boundary long before this directory
existed, and every action was on the right side of it.

## The seven collaborators

Seven actions need something filled by a module further down the require order:
the logout reader, the directory and group writers, the three Shared Signals
reporters, and the XACML pages. Those are inverted hooks on `admin-ui/admin.ts`
(rule 3e), filled by `ldap/ldap_server.js`, `ssf/ssf.ts`, `logout/logout.ts`
and `xacml/xacml_admin.ts`.

**AN EIGHTH ARRIVED ON 2026-09-12: THE CLIENT-CERTIFICATE TRUSTSTORE**, which
`truststoreAction()` here and `truststoreJson()` in the views layer both reach
through `admin.setTruststore()`. It is the one collaborator whose slot is
filled by `common/protocol_stack.ts` rather than by the module that owns the
array (`tls/tls_server.js`), because that module is first loaded from inside the
console's own require and could not fill it without a cycle —
`admin-ui/CLAUDE.md` argues it. It changes nothing about the rule below: one
setter, two destinations, one writer in each half.

**The slots did not move, and that was a choice about prose as much as code.**
Every filler in the tree names `admin.js`, and so does every sentence of
CLAUDE.md explaining why each hook has to exist. Moving them would have meant
editing four fillers and rewriting that argument to say something no less true
and no more useful. So the console FORWARDS what it was handed, from inside the
setter it already had.

That is **one decider with two caches, which is not the same as two answers** —
and the difference has to be stated, because this repository refuses the
second. Nothing in the layer is ever assigned from anywhere but the console's
own setter, so the two cannot drift; what would make them two answers is a
second writer. `tests/admin_actions_layer.js` asserts there is exactly one.

## Where it may be required

**At 18 or later, and nowhere earlier.** `admin_actions.ts` requires `oauth2`,
`saml2`, `saml11` and `federation`, every one of which registered routes when it
was required (rule 1) until #50's R1 — so anything that loads this file loads
them. That is free from the console (18) and the management API (19), where all
four are already loaded and every require is a cache hit. From position 4 it
would have pulled the authorization server and both SAML profiles into the
router ahead of themselves, and the symptom would have been a handler winning
somewhere else entirely. **Since R1 all four are TypeScript and register
nothing when required** — `common/protocol_stack.ts` calls their
`registerRoutes(app)` in its own order — so an early require no longer moves a
route; it still runs their load-time code (stores, slot fills, and whatever
JavaScript route module THEY require) out of order, which is reason enough to
keep the rule.

**That is why this is not in `common/`.** That directory reads as *anything may
require this, at any point in the order*. This one may not.
`tests/admin_actions_layer.js` walks the tree and fails if any module outside
its named `allowed` list requires `admin_actions.ts` or `admin_views.ts` — the
console, the management API and a handful of view/action layers that all load
at 18 or later.

## What the move cost, which is the honest part

The in-process suite passed unchanged — it does not drive either surface over
HTTP, so it could not have caught what was wrong. The first run of
`tests/protocol/sts_admin_api_operations.js` failed with

```
POST /applications/__no_such_action__ should be refused 400; it answered 500
  "ReferenceError: numberWord is not defined"
```

on one refusal path, because `numberWord` and `signJwt` come from a destructure
in `admin-ui/admin.ts` spread over thirty comment-interleaved lines and the
first pass of the move did not carry them across. A second run found
`SPIFFE_ACTIONS is not defined` the same way.

**FIVE OF THESE SHIPPED IN TOTAL ACROSS THE TWO MOVES, AND THEY ARE ALL ONE
DEFECT.** `numberWord`, `signJwt`, `baseUrlOf`, `stsKeysFor` and `sessions` —
the first two in the actions, the last three in the views. `admin-ui/admin.ts`
pulls fourteen names into scope through destructured requires, from
`common/helpers` and from `authn/authn`, and both of those are spread over
comment-interleaved lines. A function that used one read perfectly well in the
file it came from and threw a `ReferenceError` in the file it moved to, on
whichever branch happened to reach it. Each was found by a different HTTP job,
one at a time, and `npm test` was green for all five.

`tests/admin_actions_layer.js` now asks the question statically — *is this name
in scope here* rather than *did a test reach it* — which is the check the move
needed and did not have. A sixth would fail there.

**A SIXTH DEFECT WAS OF A DIFFERENT KIND AND IS WORTH KEEPING SEPARATE.**
`admin-ui/api_explorer.ts` called `admin.gateStateFor()`, which stopped
existing the moment the console stopped re-exporting what moved. It loaded
fine and threw a `TypeError` when somebody opened the page. The management API
had been repointed deliberately; a console page calling a moved function had
not been looked for. That is pinned too.

**All of them were found by a job driving the running surface, and none could
have been found by reading.** That is the argument for running the owned jobs after
a change of this shape — see `tests/CLAUDE.md`, and
[the rule about `npm test` missing `/admin`](../tests/CLAUDE.md).

## The views: what came across, and the measurement that decided it

The second move, the same day, and it could not be made on a hunch. Of the
**eighty-nine** view-shaped functions in `admin-ui/admin.ts`, forty-six return
a json half — and **only three of those separate at a clean boundary.** The
other forty-three build row markup part-way through the computation, inside the
`.map()` that walks the rows.

So the line was drawn somewhere else: **thirty-eight functions that were
already pure** — they compute an answer and reach no markup at all, directly or
through anything they call. Those needed no surgery and moved exactly as the
actions did.

**Two kinds of thing stayed behind, and only one of them is about markup.**

* **Anything that builds HTML**, which is the forty-three above and the views
  that wrap them. `{ json, inner }` computed in one pass is the strongest form
  of rule 7 there is — the page and the operation cannot disagree because one
  function computes both — and splitting it has to preserve that rather than
  degrade it to *tested not to*. That is the next increment and it is bespoke.
* **THE CONSOLE'S OWN STRUCTURE, even though it is perfectly pure.**
  `consoleJson()` (which pages exist, from `NAV`), `configJson()` and
  `settingsGroupsFor()` (where a settings group is edited, from
  `SETTING_HOMES`), `protocolSettingsJsonFor()` and `configSettingsJson()`. A
  caller asking *what pages does this console have* is asking the console about
  itself. **Purity was not the test; ownership was.**

`scimJson()` is the one function that reaches back for that knowledge — it
embeds the SCIM settings block — and does so through `configSettingsJson`,
which the console hands over like any other collaborator. The alternative was
for the page and `/admin-api/scim` to assemble that block separately, which is
the drift rule 7 exists to prevent.

**THE REQUEST RULE IS NOT THE SAME FOR THE TWO HALVES.** An action is handed a
parsed body and an actor and never sees the request. The actor is an
ARGUMENT — the `context` (`{ via, actor, … }`) beside the body — and never a
member of the body: until rcbj's decision on #1579 (2026-11-11) the
management API wrote it into the body as `actor` and nine actions read
`body.actor`; now no action reads a body member the Management API model
does not declare (`mgmt-api/CLAUDE.md`). A view is parameterised by
the QUERY STRING — which page, which filter, which user — and reads
`req.query`, exactly as it did on the console. Nothing else off the request:
a header, a cookie or a body would not mean the same thing arriving at the API.
Neither half touches `res`.

## And then the interleaved ones, which had to be SPLIT

The thirty-eight above needed no surgery. The rest did, and they were done one
family at a time: new-application, new-person, RBAC, SAML 2.0, SAML 1.1,
authorization servers, groups, applications, federation, users, the
second-factor roster and sign-out.

**THE TRANSFORMATION IS THE SAME EVERY TIME AND IT IS WORTH KNOWING, because it
is the one that keeps rule 7 rather than weakening it.** A page computed a
dozen facts, built markup from them, and assembled a json from the same facts
at the bottom. So: the computation and the json move here; the page takes the
model back in one call and its markup is untouched.

```js
// admin-core/admin_views.ts
function xListJson(req) { …compute…; return { …the facts…, json: {…} }; }

// admin-ui/admin.ts
function xListPage(req) {
  const view = adminViews.xListJson(req);
  const rows = view.rows;            // the same names the markup already used
  …markup unchanged…
  return { inner: inner, json: view.json };
}
```

**The page and the resource are now ONE computation with two renderings, which
is stronger than what was there before** — before, they were one function that
happened to build both, and nothing stopped a later edit computing the json
from something else.

**WHAT STAYED, AND THE LINE IS OWNERSHIP RATHER THAN PURITY.** Four things, and
`/admin-api` still calls exactly these four on the console module:

| | |
|---|---|
| `consoleJson()` | which pages this console has, from `NAV` |
| `configJson()` | every setting, and which page edits each group |
| `protocolSettingsJsonFor()` | the settings one protocol page owns |
| `listField()` | the repeated-checkbox parse, which reads `req` |

The first three are the console describing ITSELF; a layer beneath it could not
know the answer. The fourth is transport. Everything else the API needs it now
gets from `admin-core/`.

**ONE FUNCTION LEFT THE CONSOLE ENTIRELY.** `mfaView()` built the second-factor
roster and returned somebody else's markup with it; the page it belonged to had
split into `/admin/totp` and `/admin/webauthn` and its columns had moved onto
`/admin/users`, so nothing on the console drew from it any more. It is
`mfaRosterJson()` here — the resource, and only the resource.

## What the splitting cost, which is the honest part

**Every family but one shipped a defect that the two HTTP jobs caught**, and
they are worth listing because they are all the same KIND of mistake — a name
that meant one thing in the page's scope and another in the layer's:

* `prefill` — a page PARAMETER dropped when the signature was rewritten, so a
  refused create came back with empty boxes.
* `an` and `bn` — locals of a sort COMPARATOR, lifted as though they were the
  page's.
* `pagedGroup` — declared after the markup that needed it, so the layer
  returned a name it never bound.
* `looksGuessed` — the same, one regex the json published and the page drew.
* `?id=` where the page reads `?relationship=` — the resource answered the
  LIST for every drill-down, and nothing errored.
* the no-directory branch of `groupsJson()`, missing until a build without
  `ldap_server.js` would have thrown where the page answers a sentence.
* a blanket `json: info` replacement that hit four other functions.
* `spiffeJson()` returning the answer where its two siblings return
  `{ json, paging }` — so `.json` on all three sent one resource `undefined`,
  which reaches a caller as a string.

**None of these was found by reading and none by `npm test`.**
`tests/protocol/sts_admin_api_operations.js` and `sts_admin_console.js` found
every one. That is the whole argument for running the owned jobs against a
change of this shape — see `tests/CLAUDE.md`.

## THE USERS LIST PAGES BEFORE IT DECORATES (#352, 2026-09-29)

**On testidp (29,267 people) `GET /admin-api/users` took ten seconds a
request, whatever the page and whatever `?q=`**, and the request worker that
served it missed its read barriers while it did (STS-WORKER-0027). The list
was built WHOLE and then sliced: `peopleRows()` asked
`credentials.secondFactorHolders()`, which asked `mechanismsFor()` of every
name — about nine directory reads, a copy of the entry for the mail factor
and an unseal of the TOTP secret per person — for five thousand directory
people (the scan cap) plus everybody the register had seen, and then
`usersListJson()` showed fifty. `/admin-api/mfa` answers out of the same view
and paid the same.

**The order is now list, filter, page, decorate, and each step reads only
what it needs:**

* **List.** `peopleRows()` folds the register's rows with
  `credentials.secondFactorPopulation()` — the same union, deduplication,
  sort and cap as before, and nothing read per name. A row comes back with
  `factors: null`; beside the rows, `spellings` records which population
  names folded into which row, in the order the old fold applied
  `mergeFactors()`. `isApplicationRow()`'s third test uses the directory's
  `applicationMatcher()`, one listing of `ou=applications`, where it used to
  ask `applications.get()` per register row.
* **Filter.** `?q=` and `?protocol=` read the row. `?factor=` needs every
  row's factors, and so do the seven tiles, so both read `peopleCensus()`:
  `credentials.factorCensus()` over every spelling, from ONE call into the
  directory (`credentialCensus()`), united per row by the same
  `mergeFactors()`. The census carries seven facts and never the recovery
  codes or the authenticator's detail, which no count reads. **The API's
  two doors ask it asynchronously (#621)**: `usersJsonAsync()` and
  `mfaRosterJsonAsync()` build the population and its census first
  (`peopleAndCensusAsync()`: the first names, then
  `credentials.factorCensusAsync()` through the directory's
  `credentialCensusAsync()`) and hand both to `usersListJson()`
  (`opts.population`, `opts.census`), which then asks nothing for them. In
  a windowed process the synchronous census was one blocking round trip
  per person; `ldap/CLAUDE.md` (*the window*) has the counts.
  `tests/users_page_before_decoration.js` section 8 holds that both doors
  answer what the synchronous views answer.
* **The register's subjects, asked once a while (#790, 2026-11-20).** The
  population is built inside `stats.withSubjectsResolvedAsync()`, which
  names every held token's and artifact's `urn:uuid:` subject — on demand
  up to the 20,000 tokens a process holds, and every artifact. The kept
  population's entry carries a memo of those names (`entry.subjects`), and
  a rebuild asks the directory only for the subjects the last build did not
  meet. The memo holds exactly the last walk's subjects. It is dropped whole
  two minutes after the walk that asked them all (`SUBJECT_NAMES_KEPT_MS`,
  the staleness an unfiltered page already accepts), and whenever this
  process renames or deletes a person (`renameIdentity()`,
  `forgetIdentity()` move a generation). **The cost is a rename or delete
  made by ANOTHER process, which shows up to two minutes late.** The read
  could not be bounded to the fifty shown rows instead (rcbj's decision on
  #790): the list is sorted by name over every source, and a subject has no
  name until it is resolved. `tests/users_population_async.js` P9.
* **Page, then decorate.** `pagedRows()` takes `options.decorate(row)` and
  applies it to the shown slice only. `decoratePerson()` builds each shown
  row's full factors from `credentials.factorHolderRow()` — which is
  `mechanismsFor()` — per spelling, exactly as the old fold did for
  everybody. **The API's two doors decorate the shown rows together and
  asynchronously (#820, 2026-10-22)**: they pass `deferDecoration` and hand
  the view to `usersListRowsAsync()`, which asks
  `credentials.factorHolderRowsAsync()` (the directory's
  `credentialRowsAsync()`, read as the census reads), `personDnsAsync()`
  and, while the token register is on demand, `stats.userRowsOfAsync()` for
  every shown row at once — the shown rows' own subjects one
  `subjectsForNamesAsync()` of their identity keys, not `subjectForName()`
  per row, and the name warm not on this path (#881) — then decorates as
  `decoratePerson()` does. On
  8081 fifty rows of about nine synchronous reads each spent the request's
  store budget (STS-LDAP-0175) and the page could not be drawn. A store
  that refuses leaves each row's factors null (unknown) and its DN empty
  (STS-AUTHN-0410). The console's page and `?user=` still decorate a row at
  a time. `tests/users_page_rows_async.js` holds it.

**The service-account roster and the people count are asked before the
view (#798).** `usersListJson()` reads `serviceAccounts.names()`, which on
a cold cache walks `stsServiceAccount` through `holders()` — a synchronous
`withAttribute` per windowed container, and a synchronous `byKeys` per row
the window does not hold. `usersJsonAsync()` and `mfaRosterJsonAsync()` ask
`namesAsync()` beside the population (`serviceAccountNamesAsync()`,
`holdersAsync()`) and hand the names in as `opts.serviceNames`, so the view
does not ask again; an empty list is a list. The people count
`secondFactorPopulation()` asks (`personCount()`, `recentCountUnder()`,
held ten seconds) is asked the same way (`personCountAsync()`,
`directoryPeopleCount()`) inside `buildPeopleAndCensusAsync()` and handed
in as `directoryPeople`. A count of 0 is a count. A failure is recorded as
`STS-AUTHN-0334` and the page draws no count. **`newUserContainer()` calls
`usersDn()`.** It used to call `directoryReader('')`, which is
`objectFor('')` and counts the realm — one synchronous `count` per
windowed container — to learn a DN. The group index is not asked: the
shown rows no longer call `mechanismsFor()`, which is what built it.
`?user=` still decorates one row synchronously.
`tests/users_population_async.js` P3 and P4 hold the questions.

**The census interprets nothing in the directory.** `ldap_server.js` hands
back raw attribute values; which values are keys, what a sealed TOTP record
is, and when an emailed factor is held are still decided in
`common/credentials.ts` and `common/mail_factor.ts`, through the same
functions the one-name path uses — that file's header argues why the console
must not learn what an enrolment is, and a directory that did would be a
second answer to it.

**The one unseal left is remembered.** Whether a sealed TOTP secret opens is
a pure function of the sealed text and this process's keys, so
`credentials.ts` keeps the verdict (`credentials.totp-verdicts` on
`/admin/caches`), stamped with `keystore.kekEpoch()`, which moves when the
keys do. Each secret is opened at most once per process and key set and not
at all on a repeat request. `verifyTotp()` never reads the memo; it opens the
secret every time.

**`?user=` no longer builds the list to find one row**: `stats.userDetail()`
asks `stats.userRow(key)`, which runs the same builder for that key only, and
`knownUserKeys()` — nine pages' "can this member's name be a link" — asks
`stats.userKeys()` instead of building every row to read their keys.

**AND SINCE 2026-10-22 (#820) IT ASKS ONLY THE NAMES READ.** `userKeys()`
still built every key: about 940,000 user records and token holders on 8081,
walked synchronously for each page view. That covers a token's lineage on
Monitoring → Tokens, the audit log, and the delegation pictures. While the
register is on demand, `knownUserKeys()` now answers each name it is asked,
once per request, through `stats.userKeyTest()`. That test checks the user
records (this process's and the replicated ones), the token holders, and the
bounded artifacts. It does so with no walk of the store.
- The roles page lists its candidates from the keys, so it asked
  `allUserKeys()`, the whole set — and then compared every candidate with
  every key (`markSeen()`, rows times keys). **Since the same day it does
  neither while the register is on demand**: the candidates are the
  directory's people (a windowed directory's page, as #359 made them; the
  in-memory directory's whole list otherwise), and "seen" is
  `seenKeyOf()` — the name, its lower case and its normalised key, each asked
  of `knownUserKeys()`. Held whole, the union of the directory and the people
  seen is built as before, and the keys are folded to lower case ONCE
  (`foldedKeysOf()`) rather than once per row. The picked person's fallback
  asks the same one name. So, on demand, somebody who signed in and has no
  directory entry is no longer offered — the windowed answer's rule; a typed
  name can still be granted.
- The delegation pages (`/admin/delegation`, its map and its user page) draw
  their person chooser from `userGraph.userCatalogue()` (`common/CLAUDE.md`,
  3p): on demand, the delegation's identities and an exact-name search, and
  `delegationChooser()` answers `search` (`contains` or `exact`) and
  `complete`; `/admin/delegation/user`'s answer carries `usersComplete`.
- A snapshot that reads no user counts (token lifetimes, SAML assertions)
  passes `withoutUsers` and builds no user rows.
- Monitoring → Metrics builds its user rows with `userRowsAsync()`, as the
  dashboard does.

`tests/console_known_keys.js` covers this, and
`tests/console_delegation_roles_scale.js` the roles and delegation pages.

**THE TILES COUNT THE DIRECTORY AND THE LIST IS CAPPED, AND THEY ARE
DIFFERENT NUMBERS (#610, 2026-10-13).** With a bulk load running into 8081,
`/admin/users` said 7,014 people while the directory held 25,000: every tile
counted the LIST — at most `credentials.factorScanLimit` directory names
united with the register's — and `scanned`, the only count of the
directory, was the length of `persons()`, every name listed to be counted.
rcbj wanted the numbers defined without a full scan, and refused both a
larger cap and listing everybody. So:

* **The list** asks `personNamesUpTo(limit)` for the first `scanLimit`
  names and whether there were more (`capped`); `scanned` is how many it
  read. In a windowed process that is the first names in the STORE's key
  order, which under a non-C collation is not `persons()`'s prefix. The
  `?factor=` filter, `factors` and `authenticatedHere` stay the list's.
* **The tiles** are `directoryCounts` on `/admin-api/users` and
  `/admin-api/mfa`, over every person under `ou=users`: `people`, and
  `signedInHere`/`neverSignedInHere` — the register's authenticated NAMES
  asked of the directory (`countPeopleNamed()`: the username index in
  memory, `byKeys` and one `withNames` statement in a window), so it costs
  O(register), and a sign-in the register (`stats.MAX_USERS`) has forgotten
  counts as never — and the credential tiles from
  `credentials.directoryFactorCounts()`: the directory COUNTS its people and
  those holding a password (`countHolding`, one `count(*) FILTER` over
  `attr_names` in a window) and hands over, raw, only the holders of the
  attributes `credentials.ts` names (WebAuthn, TOTP, the mail factor's
  opt-in), which that file interprets as for one person — key roles, the
  sealed TOTP verdict, the emailed factor under the realm's policy — so
  nothing is approximated by presence but the password (an empty first
  value counts as one there and not in the census). The "listed below" tile
  is gone: the capped warning and the paging say how many rows there are.
* **Cost**: in a window, two counts that are linear in the realm's rows
  (13–15 ms for 29,303 on 8081) and O(holders + register) entries read; in
  memory, one pass over `ou=users` reading those attributes — a walk. Kept
  until `ou=users` is written, and in a window ten seconds at most besides
  (`ldap.credential-tallies` on `/admin/caches`).
  `tests/users_page_before_decoration.js` section 7 compares every tile
  with a count of every person.
* **Which number is which, said on the page (#684, 2026-11-03).** `known`
  stays the LIST's length — giving it the directory's meaning would undo
  the cap — and past the cap it stood still while people outside the
  slice were deleted, thousands away from SCIM's `totalResults`. The
  footer now says so (`body.knownCapped`, `body.knownUncapped`) and draws
  `directoryPeople` beside it, the figure a client compares with SCIM.
* **The tiles' count has an AGE, and the page says it (#684).** The ten
  seconds above mean two workers can answer two figures, and during a
  fast delete a tile rose on the next load by the deletes another process
  committed meanwhile. The tally carries `countedAt` and `keptForSeconds`
  (null in memory, where nothing can lag); `directoryTilesOf()` lifts them
  out of `directoryCounts`, which stays the tiles alone, into
  `directoryCountedAt` and `directoryCountsKeptFor`, and the page draws
  the time, the age and the bound (`body.tilesAge`) wherever the bound is
  not null. `tests/users_page_count_age.js` covers both.

Every other Directory page counts its container with `ldap_server.js`'s
`countUnderContainer()` (`ldap/CLAUDE.md`, *the window*).

The other Directory pages were audited for the same fault on that day and
had none: none caps its list, so its count is its list's length, and only
devices and groups grow with the directory. Devices' `total` was already a
count and is now `countUnderContainer()`'s; their ROWS are still the whole
of `ou=devices` paged per request in a windowed process, which is a listing
to bound, not a count to fix. Groups are walked because a group may sit
anywhere (`groupRuleFor()`), and the walk is the list.
`/admin/sessions` asks `stats.issuedArtifactsOfKind('Kerberos TGT')` for the
tickets rather than building `issuedList()`.

**A sign-on session's row names its browser's account set (#561)** —
`accountSet`, from `session.accountSetId` — only where it is in one, which
is where several signed-in accounts in one browser are on
(`authn/CLAUDE.md`); with the setting off the row is unchanged. Drawing the
column is the console's step of #561.

**What was measured, and what holds it.** `tests/users_page_before_decoration.js`
seeds three thousand people and asserts that page one, a far page, `?q=` and
each `?factor=` call `mechanismsFor()` at most once per row shown, that a
first request opens each sealed secret at most once and a repeat opens none,
and that every answer — tiles, counts, scan cap, the rows with their factors
— equals the old algorithm's, computed there independently. In that test the
old algorithm took about 600 ms for the population and the new page about
90 ms on a first request and 70 on a repeat. The remaining cost is building
the register's rows and listing the directory's names, both in memory, and
the name list is `persons()`, whose own cost is `ldap/`'s to make small.

**Not done, and why.** The census is not memoized across requests. It would
have to be keyed on every input a fact depends on — the people subtree's
version, the realm's authentication policy and mail settings for the emailed
factor, and the key epoch — and a request that already reads no secret and
makes one call into the directory does not need it. Under #349's windowed
directory the requests ask `credentialCensusAsync()` (#621): `byKeys` five
hundred names at a time and a `byName` per name not at `uid=<name>`, all
asynchronous; `credentialCensus()` there is still a round trip per person,
for a synchronous caller.

## A pasted token is read, never kept (#2863, 2026-12-17)

**`AdminActions.jtiFrom()` is the one reader of what an administrator
pastes** to revoke or restore a token (`/admin-api/tokens`' revoke and
restore, and `/admin-api/logout`'s `restore-token`). It took a value it could
not read a jti out of as the jti itself, so an opaque handle, another realm's
encrypted refresh token or a mangled JWT became a key of the persisted
`revokedJtis`, a line of the log and a sentence of the answer, in full.
rcbj's rule (2026-12-17) is that no token is stored or logged unless a
specification requires it.

It now answers a jti only when it READ one: out of the payload of a JWT this
realm recorded or signed (below), out of an
encrypted refresh token this realm can open, out of an opaque access token
this realm issued (`opaque_access_token.jtiOf()`, which looks the handle up
by its digest), or as a bare value the register or the revoked set already
holds. Anything else is `unread`, refused `STS-ADMIN-1133`, and the action
puts the value nowhere: not into the set, not into a log line of its own,
not into the refusal's sentence. **What it does not cover**: in development
mode at debug level, `app.js`'s call log records request bodies, this one
included (`redactsRequestLog()` is product-only). The cost is that a bare jti this realm has forgotten (the register
is capped) can no longer be revoked by typing it; pasting the token itself
still works. `tests/admin_token_paste_kept.js` holds it.

**A JWT of another realm is refused, `STS-ADMIN-1137` (#3219, 2026-12-24)**, at
revoke, restore and `restore-token`. A revocation counts only in the realm that
issued the token (`common/token_standing.ts`), so one recorded elsewhere must
not be answered as done. A JWT is this realm's when the register
or the revoked set holds its jti, or one of this realm's keys signed it (the
register is capped). The refusal names the realm to go to, taken from the
token's own `iss` and only where that has a realm's shape; nothing says whether
that realm exists. **It is not revoked there from here**: that would let a
realm's own administrator act on another realm, which `admin-ui/admin_scope.ts`
refuses. The siblings already say so or count honestly: a bare jti or a handle
of another realm is `STS-ADMIN-1133`, an artifact or a set not found is
refused, a session that is not here is refused, and a revocation by person,
client or kind reports how many it revoked. `tests/token_standing.js` section 5.

## `properties.ts`: the fixed bounds (2026-12-13)

The numbers this directory used to spell at the use — page sizes, the
identity-assurance evidence length, the certificate inspect and fact caps,
the policy-export caps, and the dual-control interval, retention and pending
cap — are static fields of `AdminCoreProperties`. The file's header is the
argument. It is a leaf, so it moves no route. It is not a setting and not an
error code, and it is not a second copy of `HELD`, the create-form fields,
the policy kinds or the action-name lists. Each module keeps the name it
already exported, assigned from the class. `admin-ui/web_kit.ts` keeps its
own copy of `DEFAULT_PER_PAGE` and `MAX_ROWS`, because a browser bundle
cannot require this file; `tests/console_web_bundle.js` holds the two equal.

## `certificate_views.ts`: THE CERTIFICATE DETAILS DIALOG'S CATALOGUE (2026-09-13)

`/admin/pki` and `/admin/crypto-metadata` open a certificate's every X.509 field
and its trust chain in a dialog over the page, and `GET /admin-api/certificates`
answers the same thing for a machine. **This file is the one place that decides
which certificates any of the three may open**, which is the half of the feature
that is not a rendering. The model is `common/certificate_details.ts` and the
dialog is `admin-ui/certificate_dialog.ts`; the file headers argue each.

Four decisions, and each is a refusal:

* **A CERTIFICATE IS NAMED BY ITS SHA-256 AND LOOKED UP, NEVER SENT.** A view
  that described a PEM from the query string would render an attacker's
  certificate — subject, extension values, chain status — under this console's
  header from a link somebody was sent. The only certificates that resolve are
  the ones in the CATALOGUE: what this service holds.
* **THE CATALOGUE IS PER REALM.** The service Root, the process branch, and THIS
  realm's Intermediate, Issuing CAs and what they certified, plus this realm's
  signing keys, the workbench store, the TLS listeners, the SPIFFE authorities
  and the key pairs issued to applications and people. Another realm's branch is
  not in it, so its certificates are refused here and open under that realm's
  prefix — `verifyLeaf()`'s boundary, drawn on a page.
* **THE CHAIN IS BUILT OVER THE AUTHORITIES AND NEVER OVER THE HOLDERS.** The
  authorities are a few dozen certificates in memory; the holders walk the
  directory, which a bulk-loaded realm holds fifty thousand people in. A lookup
  asks the authorities first, and a leaf signs nothing, so it is never a
  candidate issuer.
* **`tls/tls_server.js` AND `spiffe/spiffe_ca.ts` ARE REQUIRED INSIDE THE
  FUNCTIONS**, for rule 1: `admin-ui/pki_admin.ts` requires this file at 18a and
  the TLS module registers routes at 20. A request runs after every module has
  loaded, so inside a function the require is a cache hit. `admin_views.ts` is
  required lazily too, for the same reason read the other way.

**THE LIST PAGES BEFORE IT PARSES (#352, 2026-09-29).** `listView()` parsed
every certificate in the catalogue with pkijs — subject, issuer, notAfter —
before it filtered and sliced; the holders are the part of the catalogue that
grows with the realm. The catalogue is in the order its sources were read and
nothing sorts it, so without `q` the page is a slice and only the slice is
parsed; with `q` a certificate is asked the cheap question first (the labels of
where it appears, text already in hand) and parsed only when that does not
match, against the same haystack the old filter searched. What a parse finds
is kept in `certificates.parsed-facts` — CONTENT-KEYED (the fingerprint, or
the SHA-256 of the PEM text for `pqcOf()`), so it can never be wrong in this
process or any other and needs no version or invalidation; bounded at 4,096,
the oldest dropped, and on `/admin/caches` (rule 3ap). `pqcOf()` is the same
memo put in front of `pqc_support.of()` for `/admin/pki`. **The details
lookup's miss path parses nothing it does not open**: it fingerprints the
holders' certificates (a SHA-256 of the DER, not an X.509 parse), and the
holders themselves come from `person_assertions.holders()`, which reads
presence in one walk. `tests/certificate_listing_bounds.js` counts it.

It is here rather than in `common/` because both surfaces read it and it reads
the two route-registering modules above — lazily, but it reads them — which is
what this directory's position rule is about. `tests/admin_actions_layer.js`
still passes with it here, and `tests/certificate_details.js` pins the
catalogue and its boundary.

## `protocol_endpoints.ts`: WHAT EACH PROTOCOLS PAGE LISTS (2026-09-13)

A fourth file, and a library: one table from console page to the routes and
sockets that page lists, and `forPage(req, page)` turning a row into concrete
`{ name, methods, url }` rows for the realm the request is in. Both surfaces
read it at their TRANSPORT EDGE rather than in a view: `admin.respond()` adds
`protocolEndpoints` to the page (`admin-ui/CLAUDE.md`, the foot), and
`mgmt-api/admin_api.ts` adds the same member to the GET whose `mirrors` names
exactly that page. So no view function learnt an argument and the two doors
cannot disagree.

**IT NEVER LOADS A ROUTE-REGISTERING MODULE, NOT EVEN LAZILY.**
`sts_metadata.ts` (names, the router walk), `ldap/ldap_server.js` (the realm's
base DN), `kerberos/krb5_kdc.js` (the realm name) and `spiffe/spiffe_server.ts`
(the bindings) are read out of `require.cache` by `loaded()` only if something
already loaded them. `certificate_views.ts` requires inside a function, which
is a cache hit once the stack is up; this goes one step further because the
first of those four must be LAST and requires the console. An in-process caller
without the stack gets rows named by their paths and no methods — and no
`registered` verdict, since nothing was checked. No slot was added: rule 3e's
test is about a require, and there is none.

It is here rather than in `common/` for this directory's reason: both admin
surfaces read it, and what it reads is route-registering, lazily or not.
`tests/protocol_endpoints.js` holds it.

## `policy_kinds.ts`: WHAT A KIND DECLARES, SO THE CONSOLE AND THE API NEED NOTHING PER KIND (#1235, 2026-10-30)

A kind on Directory → Policies is a module and a row here (#64,
`common/CLAUDE.md` 3bd). Since #1235 the named-policy machinery reads only
what the kind declares, so the six kinds of #1234 (#1236–#1241) each adopt
named policies without touching the console, the API or each other:

* **On the module**: `SELECTORS` (the save's selector fields — the
  `precedence` row for a kind whose holders name its policies; the locale
  and post-login policies list nothing since #1238 and #1239),
  `REFERENCES` (`{ application?, group?, person? }`, the attribute by
  which each holder names a profile) and `namedBy(name)` (`{ applications,
  groups, people }`). `admin_views.policyKindMember()` publishes them as
  `selectors`, `references` and each named row's `namedBy`; `admin_api.ts`
  describes a field per `SELECTORS` key; `web_policies.ts`'
  `namedProfileParts()` draws what is declared.
* **On the row**: `tabbed: true` draws the Default / Named policies / New
  policy sub-tabs (carried to the console as `kind.tabbed`).
* **The ranking and the recipe** are `common/policy_selection.ts`'s,
  `common/CLAUDE.md` 3cx; the group and person halves are
  `ldap/CLAUDE.md`'s.

## `policy_transfer.ts`: A REALM'S POLICIES, OUT AND BACK IN, SIGNED (#1713, 2026-11-13)

rcbj's issue, in his words: export and import "within a realm or between
realms", JSON, digitally signed, the signer's whole trust chain in the
document, a realm's own signer trusted automatically, another realm's
(**even on the same instance**) only after a person is asked, the accepted
chain added to the signer truststore, **full paranoid validation**, a new
Issuing CA per realm for it, and a configurable algorithm defaulting to the
realm's JOSE default. The file's header is the argument; what a maintainer
must not undo:

* **WHAT IS EXPORTED IS WHAT THE REALM STORES.** Every kind in
  `policy_kinds.ts`, filtered on `stored`, as the BODY its save takes — so
  an import goes through each kind's own `save()` (and the authentication
  policy's `saveNamed()`), with every refusal those make. Nothing here writes
  the directory. A kind added to `policy_kinds.ts` is exported the same day.
* **THE DOCUMENT IS A FLATTENED JWS** (RFC 7515 section 7.2.2), `typ`
  `policy-export+json`, the whole chain — leaf, `policy-signing` Issuing CA,
  Intermediate, service Root — in the protected `x5c`. Verified with
  `crypto.verifyCompactJwsWithCertificate()`, which reads the SPKI with
  asn1js so an ML-DSA leaf verifies too.
* **A FRESH KEY PER EXPORT, CERTIFIED INTO ONE SLOT AND NEVER SUPERSEDED.**
  Superseding revokes, and yesterday's export must still import: `certify()`
  keeps a displaced serial in the register, which answers `good` until it
  expires. The private key is dropped after the one signature.
* **THE BOUNDARY IS THE ISSUING CA, NOT THE ROOT.** Every realm of a service
  shares the Root, so `own` is "this realm's own Policy Export Signing CA
  issued it", and an administrator's yes is pinned to the Issuing CA they
  were shown (`issuerFingerprint`): trusted means the signer truststore
  holds that Issuing CA AND its Root for `policy-signer`. Reading the store
  with `list()` for that pin is deliberate and is the only read outside the
  door; the PATH is always the door's.
* **PARANOID IS FORCED WHILE ITS ROW IS ON.** The site passes `force` from
  `CertificateTrust.rowOn('policy-signer')`, so development validates what
  product does; off, the row is an ordinary one the master decides. Forced
  verdicts are not counted by the door, so the acts are audited here
  (`admin.policies.export`, `.trust-signer`, `.import`).
* **THE READ BESIDE THE THREE ACTS IS `view()`** (`GET
  /admin-api/policies/transfer`, through `admin_views.ts`'s
  `policyTransferJson()`; the Export and import tab composes it as
  `transfer`). It was missing when #1713 merged, and
  `sts_admin_api_operations`' read-back found it: every write's resource
  owes a read. It READS: `pki.describeIssuer()`, never `ensureScope()`, so
  a realm with no Policy Export Signing CA answers `issuingCa: null` rather
  than having one built by a GET. Certificates only, and its model is
  closed, so a member added here owes `models/api/management.tsp`.

* **A SELECTION IS FEWER PROFILES, NOT ANOTHER FORMAT** (rcbj,
  2026-11-14: "import / export individual policies"). `policies`, a list
  of `{ kind, name }`, narrows an export or an import; absent is
  everything, exactly as before. The export checks it FIRST, before a key
  is made (a name the realm does not store is STS-ADMIN-0937), carries
  only the kinds with something selected, and records the list as the
  payload's `selection`; a whole export carries no such member, so its
  document is unchanged. The import checks its selection against the
  inspection's `profiles` BEFORE the trust question (STS-ADMIN-0938), so a
  mistyped name trusts nobody; the trust is still about the whole
  document's signer. `inspect()` answers `profiles` with `replaces` (this
  realm stores one of that kind by that name), and `view()` answers
  `policies` (what may be selected). The console's boxes post each policy
  as JSON under `policies`, which `web_runtime.ts`'s `shapeFields()` parses
  per item for a list of objects.

`tests/policy_transfer.js` holds it in process (the export's shape, own and
foreign realms, the pin across a third and a fourth realm, refusals,
revocation, every algorithm, the action layer, the console's question and
the view);
`tests/protocol/sts_policy_transfer.js` over HTTP.

## `create_forms.ts`: WHAT EACH DIRECTORY CREATE REQUIRES (#1132, 2026-11-20)

**A field is required exactly when its create refuses without it today, and
every other field is optional** (rcbj on #1132). So the table DESCRIBES the
creates' own refusals and is not a second set of rules: nothing reads it to
refuse anything. That is why it can be one table beside eight doors without
becoming the thing they disagree with — and why `tests/create_forms.js`
calls each door without each required field (refused) and with the required
fields alone (accepted). A field added to a create, or a refusal added to
one, owes a row here, and that test fails otherwise.

* **A name is the name the form posts and the create takes**, so a caller can
  build the body from `createFields`.
* **`requiredWhen`** is a field required for some choices only (a secret
  destination's region is AWS's). It remains `required: false`; the console
  outlines it, says required, names it in the note and makes it required in
  the browser only while that choice is selected.
* **The policies are not in the table.** A named policy is a save under a new
  name, and its fields are the kind's own (each module's `FIELDS`, its
  `optional` rows the ones a save keeps in force), so `newPolicyJson()` in
  `admin_views.ts` derives them; a second copy here would be the drift.
* **A name given empty is refused; a name left out is the default**
  (`policiesAction`, STS-ADMIN-0549, "A name is required."). A save whose
  `profile` is null or blank after trim is refused, and so is the console's
  new-policy create (`newProfile`) without one: either used to overwrite
  `cn=default`. A save that OMITS `profile` edits the default profile, as
  it did in 1.0.0 — rcbj's backwards-compatibility directive forbids
  refusing an input an earlier release accepted. `save-named-authn-policy`
  is the kind's own act: its `name` is always required and is never
  `default`, and its refusal is `authn_policy.ts`'s STS-AUTHN-0532, as it
  always was. A reset that omits the name still resets the default.
* **A library (rule 3)**: it requires `helpers` alone, so any module may
  require it without moving a route or closing a cycle.

## `dual_control.ts`: two-person approval (#2166, ASVS 5.0.0 2.3.5)

rcbj's decision of 2026-11-24: built, OFF by default behind
`admin.dualControl` (a realm's setting). The design comment is on #2166; the
file's header argues each point. What a maintainer needs quickly:

* **`HELD` is the one place an act is made high-risk**: a row per
  `/admin-api` operationId, with a `when(body)` predicate where only some
  bodies are (an administrator role, a CA certificate, the setting turned
  off) and an `alsoIn(body)` where another realm's own setting also holds it
  (a realm removed, a realm's setting written from outside, a PKI scope; the
  service's own branches are the default realm's). A row's `run` names the
  scheduler's job the act queues: **a Run now of it is held AS that act**
  (#3174, `actOfRun()`), under its own operationId and body, so the model's
  list names no second operation, and it replays through its own handler, in
  the realm the run named. **An act that reaches past the realm it is asked
  in is held in the DEFAULT realm** (`holderOf()`, #3174): `admin_scope.ts`
  says which those are, so nobody approves what they could not ask for, and
  the single-administrator rule counts the service's administrators and not an
  empty realm's. A service administrator's `resetAllSettings` at a realm's
  address is one, since it names no setting and clears the service-only ones.
  **Either roster decides (rcbj on #3174)**: `alsoDecides()` names the realm
  whose own business such an act is (a run in it, its removal, its settings)
  while that realm's setting is on, whatever service-only settings are
  written with its own, and the row's `also` keeps it from then on; that
  realm's page lists the row and a decision runs in the default realm
  (`homeOf()`), on the one row and claim. An act held in a realm counts the
  default realm's administrators too (`decidersOf()`), who may act there. A
  service-wide act (the KEK, the Root, a truststore) has no second roster, and
  nor has a setting that lands on the process at any address
  (`config.isProcessWide()`); one posted unchanged is left out of the held
  body, and one changed together with the realm's own control is refused
  (`splitProblem()`, `STS-ADMIN-1138`), or it would carry that past the realm.
  **Whether an act is held never depends on the address**: `heldRowFor()` reads
  the setting of the holder and of the subject. **A service administrator's
  act at a realm that turned the control off is held in the default realm while
  the service's is on** (rcbj on #3174), and that realm has no say in it: its
  opt-out is for its own administrators, whose acts follow its setting alone.
  The row's `realm` is where it runs. Adding an action
  is one row; `tests/dual_control.js` I holds every row to a management API
  POST that mirrors a console page. **And one name in the model (#2671)**:
  a held body and an approved answer are held to the model of the operation
  they name, keyed by the list in `$byOperation` on `DualControlRequest`
  and `DualControlDecision` (`models/api/management.tsp`; how, in
  `models/CLAUDE.md`), and K4 fails when that list is not `HELD`'s.
* **Every way the management API can make somebody hold a console role is a
  row (#3279)**: a member of a role's group, and a change of a setting that
  names one, whoever is in the group named. The settings are
  `common/roles.js`'s. **The group of Agent Supervisors is held as well
  (#3271)**, because they release from quarantine; its setting is a realm's
  own, so `setRealmSetting` and `unsetRealmSetting` hold it by the realm's
  control and `realmGroupBasis()` reads it there. **So is a change of who
  supervises one host (#3523)**: `createAgentHost` with `supervisors`, and
  `updateAgentHost` whose `supervisors` differ from the host's now, whose
  `basis` is that list. **A row's `basis` is what
  the act would do that its body
  does not say**, kept with the request and read again at the approval; one
  that differs is not run (`STS-ADMIN-1140`), so what is approved is what was
  asked for. `replayHeld()` asks again which authority the act needs. **A door
  that ends in a membership or a setting owes `tests/dual_control_doors.js` a
  line**: E1 counts the callers and E2 the operations whose body names one.
* **LDAP and SCIM cannot hold an act, so they refuse it** (rcbj, 2026-12-24, to
  the merger): `ldap/ldap_server.js`'s `roleHolderAdded()`, argued in
  `ldap/CLAUDE.md`. **Switching `scim.protectAdministrators` off is held**
  (`endsScimProtection()`), judged by its value now and after, so a section
  saved unchanged is not.
* **`REFUSED` is for an act that another, held one replaces**: a role's group
  is not created with members (`STS-ADMIN-1142`), because adding one is held.
  **The seven acts on an application's names on a host with rules of its own
  are rows of it too (#3586, rcbj 2026-12-30)**: the held act that replaces
  them is the host's own change (`updateAgentHost`), and each refusal says so
  (`STS-AGENT-1047`; a row's `code`, `refusal` and `instead`). A row is
  refused only where `refusesForSecond()` says a second approval would really
  be needed: `!runsOnOneWord()` (#3670), so not in development mode nor
  while nobody else could decide it.
  None is a row of `HELD`, whose operations the published
  `DualControlRequest.operationId` lists: a new value there fails the
  openapi-breaking gate, as `authzen/CLAUDE.md` says of `verifiedBy`.
* **The choke point is `mgmt-api/admin_api.ts`'s POST wrapper**
  (`holdForSecondAdministrator()`), after the gate and the request schema and
  before the handler. The static console sends every form there, so parity
  holds by construction. A held act is answered 202 with `approval.id` and a
  `Location`; each held operation's model has that 202 (`DualControlHeld`).
* **The approval REPLAYS the stored operation through its own handler**
  (`replayHeld()`): the body re-checked against the schema, the caller the
  requester (whose authority is re-checked with `effectiveRoles()` first),
  the `authTime` the approver's — every held act is one #2161 puts under the
  recent-sign-in rule, so the approval asks it (`AdminApi.signInIsStale()`, #2161's one rule; the POST step asks it of the decision operations as well, by their `Admin roles` tag) and the
  replay carries what it verified. A replay carries `__dualControlReplay` and
  is never held again.
* **The single-administrator rule: the act PROCEEDS** (`STS-ADMIN-0976`, or
  `0963` where the open development API names nobody) when fewer than two
  people could decide it. Refusing the setting instead would test the roster
  once and could later hold every act — the off switch included — for ever.
  The lone-administrator door it leaves (revoking the others) is a row: a
  revoke leaving fewer than two holders is held. A Security Administrator
  counts as an approver only while also holding Admin Write, because the
  decision operation is a write at the gate. `/admin/mode` draws `state()`.
* **Development mode asks nobody else** (#3670, rcbj 2026-12-30): `hold()`
  runs the act first thing, before the single-administrator rule and the
  `REFUSED` rows, when `mode.asksSecondAdministrator()` says no, audited as
  `admin.dual-control.proceeded` with `STS-ADMIN-1161`. It is asked of every
  realm the act touches (the holder, `realm` and `also`), and any one in
  product holds it. `splitProblem()` asks it of the realm and the default
  realm, and `state()` reads not in force (and says when the default
  realm, in product, still holds what reaches it). LDAP's and SCIM's
  refusals take the same answer (`waivedInDevelopment()` in
  `ldap/ldap_server.js`), and the door that MAKES the write records it,
  once, after it is stored (`recordRoleWaiver()`): `putEntry()` for every
  door but an LDAP modify or rename, whose handlers record it at their
  commit. Recorded when asked, a later refusal or a claim's retry would
  have left a row for a write that never happened, or two.
  **Leaving product mode is held**: a write of `global.mode` to anything
  but `product`, or a reset of it (`settingWrite()`), its approver told so
  (`leavesProductText()`), since otherwise one administrator's switch
  would be the way round every held act. **A realm created with any
  override `settingWrite()` would hold on an existing realm is REFUSED**
  (`createsUnheld()`, `STS-ADMIN-1164`, rcbj 2026-12-30, a `REFUSED` row):
  holding it as `createRealm` would add a value to
  `DualControlRequest.operationId`, which oasdiff reports as breaking, and
  made in product and then switched, the switch is held. A value the write
  refuses anyway (`config.checkOverride()`) is never held
  (`refusedValue()`).
  `runsOnOneWord(spec, approvers)` is both halves as one answer, for a path
  that refuses in place of a hold (`refusesForSecond()` is its
  negation).
  The default realm's fresh configuration, one administrator, is the
  single-administrator rule's case, in either mode; another realm always
  counts the service's administrators beside its own.
* **The patterns are #1180's, not its module**: a `realms.map()` store
  declared here (`dualControl.requests`, GLOBAL tier, minted rows, so no
  table), the deadline at every read, the realm-scope
  cluster job `admin.dual-control` as the only periodic work, an
  `InstanceSlot` built by the root at 18i-ii. Generalising
  `authzen_access_request.ts` was rejected: its task, binding and callback
  semantics are the AuthZEN profile's.
* **One decision per request, on any node (#1590).** Approval, refusal,
  withdrawal and expiry each first take the request's one cluster claim
  (`admin.dual-control`, GLOBAL tier, for the rest of its wait and its
  retention). Until then an act ran twice when it was approved at two nodes
  at once, and ran though its requester had been told it was withdrawn. Who
  comes second is answered 409, saying who decided and how
  (`STS-ADMIN-0978`, or `0983` while that cannot be read yet). A claim store
  that cannot be asked is 503 `STS-ADMIN-0984`, and nothing is decided.
* **What an approval leaves behind.** `approved` is committed on its own
  before the act starts, and from there the claim is kept:
  - the act is refused: `failed` with its answer (`0980`), keeping what it
    wrote about its refusal;
  - the act fails (5xx, or it throws) before the time limit: it runs in a
    unit of its own and is undone, and the row and the audit log say
    `failed`, undone (`0988`);
  - the act has not answered within `DUAL_CONTROL_ANSWER_MS`: the approval
    answers 202 (`0987`), and nothing the act wrote is undone, because it
    may still be writing. The row stays `approved` under its claim and is
    ended with the act's own answer when it comes, as done or as failed and
    NOT undone. The row records the node and start running it (`runner`),
    and the job leaves it while that node is alive (`cluster.js`'s
    `runnerAlive()`; a request worker answers its front's start, handed on
    by `request_pool.js`'s `threadEnvironment()`), up to
    `DUAL_CONTROL_RUNNING_MAX_S`: a record saying a
    live act stopped would invite running it twice. An outcome that arrives
    after the row was ended changes the audit log only;
  - the approval itself is rolled back after the act ran: the act's writes
    are undone with it and the row says `failed`, undone (`0986`). The
    audit row saying it ran is written only once the approval commits, so
    a rolled-back one leaves only the failure;
  - the node stops while the act runs: the row stays `approved` and the job
    ends it as `failed`, outcome unknown (`0985`), after
    `DUAL_CONTROL_ABANDONED_S`. It says the service stopped only when the
    node is known to be gone, and "may still be running" otherwise;
  - the request worker THREAD running it dies while its front lives on
    (#2825): the start still reads alive, so the runner also names the
    thread's own run (`cluster.js`'s `threadRun()`, drawn by
    `request_pool.js`'s `fork()`), and the front's `reap()` records the run
    in `dualControl.goneThreads` (default realm, global tier, kept
    `RUNNING_MAX_S` and an hour). The job reads a runner whose thread is
    listed there as gone, and ends the act as the service stopped after
    `DUAL_CONTROL_ABANDONED_S`, not at the day's limit;
  - the approval is rolled back while the act is still running: `failed`,
    outcome not known (`0985`), never "undone".
  None of them can be approved again: the administrator asks again. What an
  act did outside this service's store is not undone by a rollback.
  A refusal or withdrawal that is rolled back gives the claim back, and so
  does an approval whose save failed, even when putting the row back failed
  too: nothing ran, so a later decision is safe. Its 503 says the row may
  read `approved` until the job ends it, rather than "try again".
* **A read never writes the expiry.** `get()` answers `expired` past the
  deadline; the job writes it, under the claim, and leaves a request somebody
  is approving to them.
* **What is pending is read from the rows.** It was an index row written
  whole by every hold and decision, so two nodes dropped each other's. The
  limit of pending acts is counted from the rows a node holds, so acts held
  at several nodes at once can pass it by as many.
* **Not held, and recorded only**: a person removed from an administrator
  group over LDAP or SCIM, or deleted. Those doors name no administrator to
  hold the act for.

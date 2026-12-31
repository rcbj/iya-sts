# CLAUDE.md — `account-api/`

**The Account API OpenAPI document is written in `models/api/account.tsp` since #1390.**
An operation's summary, description, tag, mirrors, statuses and answer model are there;
its routing row (here and in `portal/`) keeps the path, the handler and the zod schemas,
and `tests/model_openapi.js` holds those schemas to the model.

## 3ck. THE USER PORTAL'S ONLY DOOR (#568, 2026-10-12)

`/account-api` is what the user portal draws every page from and sends every
form to, since the portal became a static application on the admin console's
pattern (#446). `rust/DESIGN.md` section 5.2 planned it under this name;
rcbj's decisions on #568 are that it is built on the Node service now, that
the portal is a PUBLIC client with DPoP (reversing #444's D9 for the portal as
#446 reversed it for the console), that the pages nobody is signed in to are
drawn the same way, and that the console-session adoption of 2026-09-30 is
dropped.

Two files:

| File | What it is |
|---|---|
| `account_api.ts` | The gate, the route wrapper, the operation table gathered from `PROVIDERS`, the cell placement, and four operations of its own: the index, the document, `GET /account-api/me` and `GET /account-api/locale`. |
| `account_transactions.ts` | Create, status and revoke on the transaction registry, and the two probes (#2447). |
| `account_api_spec.ts` | The OpenAPI 3.1 document: a pure function over the table, on `mgmt-api/admin_api_spec.ts`'s rule. |

The shapes the two halves agree on are `types/account-api.d.ts`
(`AccountOperation`, `AccountContext`, `AccountCaller`, and the browser's
`PortalPage` and `PortalRenderContext`).

**An operation's handler is typed by the model (#1579)**: `AccountOperation` is
the model's operations discriminated by `operationId`, so a handler's request,
validated `input` and response, and `ctx.json()`'s answer at a literal 2xx
status, are its operation's. A helper a handler hands `res` to takes
`AccountAnswering<'<operationId>'>`. A handler names no parameter type of its
own, which would opt it out. `models/CLAUDE.md` (*The API types type the
handlers*) argues it.

## THE RULE THAT MATTERS MORE THAN THE REST: THE PERSON IS THE TOKEN'S

**No operation takes a username, an id or a DN naming whose account it acts
on.** `authenticate()` composes the caller from the verified token —
`claims.username`, or the person `helpers.nameForSubject()` reads off `sub` —
and a handler reads `caller.username` and nothing else. That is the portal's
rule (OWASP A01, `portal/CLAUDE.md`) moved to the layer every portal page now
stands on. An id a body carries (a passkey's credential id, an assessment, a
device) is looked up among the CALLER's own, as it always was.

**Sign-in names (#644) are that person's.** `GET` and `POST
/account-api/pseudonyms` take no username. An email added there stays off
the username index until `GET` and `POST /account-api/verify-pseudonym`
spend the mailed link. That pair is a `link` operation. It is not the
recovery-address link.

**`link` and `public` operations are the exception and are not one**, for
`/portal/activate`'s reason: nobody is signed in, the person comes from the
link, and the single-use secret the link carries is the credential. They keep
every rate limit the pages had.

**An operation that answers about a value the caller names answers only
for one of the CALLER's own** — `GET /account-api/self-issued/did`
(2026-10-20) resolves a DID's document only where that DID is enrolled for
the token's person, and refuses anything else (`STS-PORTAL-0618`) before
saying anything about it, so the door is never a general resolver, or a
way to learn whether somebody else holds a subject.

**`POST /account-api/self-issued/dids` (#1291) names a published DID by its
`rid` and acts only on the CALLER's** — `person_did.ts` looks the id up in the
token's person's own records, so another person's id is `STS-VC-0172`
exactly as a made-up one is, and nothing says whether it exists. A downloaded
private key leaves through this operation's answer once (`view.fresh`) and
through no GET.

**`GET /account-api/delegate/candidates`, and `GET /account-api/agent-people`
(#3322) over the same `lookUp()`, are the operations that answer
about OTHER people (2026-10-20, `/portal/delegate`'s search)**, and it is
built for that: it needs at least three characters, matches only the `uid`,
answers at most ten native people of the caller's realm, each as uid, cn
and DN only, and says `more` instead of paging. It is audited
(`portal.delegation.search`) and has a rate limit of its own:
`websecurity.attemptShared()`, thirty a person and 120 an address in each
`security.rateLimitWindowS` window, across the cluster (`STS-PORTAL-0621`).
`agent-people` answers only somebody the access-control policy lets name a
person on a form about agents (`STS-AGENT-0874`), is not switched by
`delegation.enabled`, and is audited as `agent.people.search`.
`GET /account-api/agent-delegations/groups` is the same search for groups, as
cn and DN, for whoever may delegate to an agent (`agent.groups.search`). It
reads the group index and walks no directory. It leaves out the groups of the
console's three roles, and a grant refuses one with the sentence for a group
that does not exist (`AgentDelegations.mayBackUp()`).
The other limits are per door: the reset, the TOTP code, an app password.

**EVERY WRITE COUNTS AGAINST ITS PERSON'S BUDGET (#2167, ASVS 5.0.0
2.4.2).** `run()` counts each `person` operation that is not a `GET`, after
the gate and the recent-sign-in step-up and before the request's shape is
checked, in `websecurity.subjectActShared('account-write', …)`, keyed by
the realm and the token's `sub` — never the address, so an office behind
one NAT shares nothing — at `account.writesPerSubject` in
`account.writeWindowS` (300 in 600 s in product, 0 = off, the development
default, as the per-address ceiling is). Past it: 429, `Retry-After`,
`STS-ACCOUNT-0024`, `{ ok: false, errors, messages }` with
`refusals.limits.tooManyActs`, which the portal draws in its own language:
`localeData()` ships the `refusals.limits.*` keys beside the portal's
catalogs (not the whole namespace), and the runtime's generic refusal flash
reads `messages` through `WebSaid`. Reads are not counted. A POST marked `readsOnly` is not counted
either (#2447): `POST /account-api/transactions/status` is a read of the
registry. Create, revoke and the two probes still count, and a create
that fails the scope check has already been counted, because the budget
is asked before the handler. Every write
counts, refused or not, because what is bounded is work, not guesses. A
door with its own tighter limit (the delegate search, the signing key)
keeps it; this budget is beside it. **And a burst bound beside the
window** (ASVS 2.4.2's human timing): `account.burstWritesPerSubject` (20
in product, 0 in development) in `account.burstWindowS` (10 s), through
`subjectActShared()`'s `burst`, the same refusal, asked only while the
window budget is on. `tests/subject_act_budgets.js`. It answers nothing a
person could not already name by typing a DN. `portal/CLAUDE.md` has the
rest.

## THE GATE, IN ITS ORDER

Each step is a credential that stopped being one, answered 401 with a
`WWW-Authenticate: DPoP` challenge, or a 403 where the token is a credential
but not for this:

1. a token is presented (`STS-ACCOUNT-0001`);
2. it verifies under THIS realm's key, any generation (`0002`) — not the
   default realm's, which is the management API's choice and the opposite one:
   that API's token is a service credential, and this one is a person's in
   the realm they are in;
3. not expired (`0003`); RFC 9068 section 4: `at+jwt` (`0004`), an issuer this
   realm publishes at the address the request reached (`0005`), the audience
   this realm's `/account-api` (`0006`, 403);
4. not revoked or disowned, the person not disabled (`0007`), their
   registration status one that signs in (`STS-SREG-0014`), an agent's
   delegation not ended (`0007`), all through `common/token_standing.ts` as
   at the other two APIs, 503 where it cannot be read (`0102`); and the sign-on
   session it was issued on still live (`0008`) — the management API's three
   checks (#36, #446). A token the registry forgot (it is capped) answers no
   session and is honoured until it expires, for that API's reason;
   in product, not a token that says `sts_unverified_subject` (`0104`): every
   operation acts as the person it names. In development one approves nothing
   (`0105`, `common/approving_acts.ts`), asked in `run()` once the body has
   validated;
5. RFC 8705's certificate binding (`0009`); RFC 9449's DPoP binding — never as
   Bearer (`0010`), the proof checked with a nonce asked for where the service
   wants one (`0011`); and `sender_constraints.js`'s rule that the portal's
   client, public, is DPoP-bound always, beside #34's two settings;
6. a PERSON's token, never a client's own (`0012`); carrying `account:manage`
   — or, on a GET or HEAD only, `account:read` (#2168: what the portal signs
   in with; it changes nothing, and `account:manage` still reaches every
   operation, so an old token or client is answered as before) — (`0013`,
   whose `insufficient_scope` challenge names what this method takes, which
   is how the portal knows to ask a second authorization for
   `account:manage`). The one POST that also accepts `account:read` is
   create (`acceptsReadScope`, #2447): the handler then challenges the
   target operation's own scope, which for an account operation is
   `account:manage`. Issued to a client that STILL declares it (`0014`,
   #110's rule asked on every call);
7. the access policy, as the portal's pages asked it: `user-portal`, `read` for
   a GET and `manage-own` otherwise, the owner the subject (`0015`).

**A RECENT SIGN-IN IS ASKED AFTER THE GATE, NOT AS PART OF IT (#1515, #1564,
ASVS 5.0.0 7.5.1).** An operation that changes how the person signs in
declares `recentAuth: true` in its provider's table, and `run()` answers it
`200 { ok: false, stepUp: { prompt: 'login', maxAge } }` when the latest event
of the sign-on session is older than `account.recentAuthMinutes` (0, never, in
development; 15 in product). It is not a 401: the token is still a credential,
and a 401 would have the runtime renew a token that is not what is stale. The
runtime draws it as any `stepUp` (below). The flag, not a list here, is the
record of which operations need it, so a new provider declares its own.

**Two more members of the same table (#3643).** `recentAuthFor(body)` asks it
of some acts of an operation only, once the body has validated: letting
somebody in is asked, stopping them is not. `recentAuthRefused` answers the
same `stepUp` with 403 (`STS-ACCOUNT-0103`) where the operation's 200 has
members it always carries, because an answer without them would break its
callers. A published operation that gains the question takes `stepUp` as an
optional member of its 200 model, never a union: `oasdiff-gate.sh` refuses
the union.

The caller carries `session`, in the server-rendered portal's session shape,
so a handler moved from a page reads the members it read there. **Its `id` is
the SIGN-ON session's** — the session the token was issued on, from the token
registry — which is what the portal's CSRF token was bound to and what a risk
answer, a CIBA approval and a device link name.

## THE WRAPPER

`run()` checks the operation's zod `query` and `body` before its handler runs
(`0016`, `0018`), refuses a POST body that is not JSON (`0017`), and turns a
handler that throws into a 500 (`0019`). **The schemas are the documentation**:
`account_api_spec.ts` converts the very objects the wrapper checks with, so a
parameter documented and a parameter refused are one declaration.

**Since 2026-10-12, as `/authn-api`, `/gnap-api` and `/admin-api` do:**

* **A body field the operation does not declare is REFUSED** (`0018`, naming
  the field), not stripped — `AccountApi.unknownFields()` over the body
  schema's object shape; a schema that is not an object, or a `passthrough`
  one, is left to itself. The document says `additionalProperties: false` on
  every such body. The portal's own forms send nothing else:
  `tests/account_api.js` 2d checks every named control of every form a page
  draws against its operation's documented body.
* **The media type is exact** — `^application/json\s*(;|$)` — and asked of
  every body-carrying request, whether or not the operation declares a body
  (`0017`, 415). It matched `/json/i` anywhere, so a cross-site page could
  reach an operation that takes no token (activation, reset, a forgotten
  password) with a CORS-safelisted `text/plain; x=json` and no preflight.
  `tests/account_api.js` section 6.

**What a request may name (#1483, `/admin-api`'s #1476 rule).** After the
gate and before the zod query, `run()` asks
`common/request_headers.ts`'s `checkRequest()`, over the very parameter list
the document publishes (`AccountApiSpec.parametersOf()`, cached per
operation): an undeclared query name (`STS-ACCOUNT-0020`), a value its
declared type does not hold (`0021`; a `vt.integer()` page documents as an
`anyOf` and is left to zod, `0016`), a custom header (`0022`). Every operation
declares `DPoP` and `X-Requested-With` (`implicitHeaders()`). `GET
/account-api` carries `query` on each GET, the names its operation declares,
and the portal's runtime sends a page's query filtered through them
(`web_portal_runtime.ts`, `operationQuery()`): a page's address holds names
only it means. `tests/api_request_names.js` holds it.

**Examples (#1483, on #1475's rules).** In `models/api/account.tsp`, on each
operation, replayed by Schemathesis's Examples phase with the fuzz
person's real token: each is valid against its schema and names a thing that
does not exist, or a page, so nothing is created, changed or signed out.

## WHAT AN ANSWER IS

The portal's runtime (`portal/web_portal_runtime.ts`, `answered()`) draws a
POST's answer by these members, and every provider keeps to them:

| Member | Drawn as |
|---|---|
| `message` | The page asked again, with the message. In the person's language: a provider translates with `ctx.translatorFor()`. |
| `view` | The page drawn from it, in place — a secret, codes, a key, download links shown ONCE, never on a URL or in the history. A view that draws its own refusal says so (`refused`, `notOffered`, `tooMany`) and the refusal is not drawn twice. |
| `go` | Another portal page, with the message. |
| `errors` (with `ok: false`) | The page asked again, with the refusal. |
| `stepUp` | A sign-in again with `prompt=login` and the `acr_values` or `maxAge` it names, back to the page (CIBA, GNAP, and the recent sign-in above). A GET's view may answer it too. An act so answered is not sent again: the page says once that it was not sent (`portal/CLAUDE.md`, *An act a sign-in interrupted*). |
| `location` | Another site (a Claims Provider's sign-in, a connected account's provider). |
| `leaving` (with `location`) | The leaving notice's dialog instead of going (#2588, ASVS 5.0.0 3.7.3): set by a provider whose `location` is outside this service while `security.protocolLeavingNotice` holds — `RedirectNotice.enabled()` and `leaves()`, as GNAP's `/gnap-api` does. A new provider that answers an outside `location` sets it too. |
| `files` | Each saved, `{ name, mime, base64 }`. |

## WHO CONTRIBUTES OPERATIONS

`PROVIDERS` lists the modules, in the column's order; each exports
`accountOperations(ctx)`. The table is built once, when the routes are
registered — at 8a, right after the portal (`common/protocol_stack.ts`) —
after the composition root built every provider. **A portal control has an
operation here in the same commit** (rule 7's twin, `rust/DESIGN.md` 5.2):
`mirrors` names the portal page or form, and the runtime finds a form's
operation by it.

## SERVED AT THE PERSON'S HOME (#98)

`placeRequest()` relays a request, whole and before the gate, to the home cell
of its person: the token's (its claims read only to route — the home cell
verifies it) or the person a link names. `common/cell_placement.ts` places
`/account-api` by this handler and `/portal` locally, since the portal is a
static document.

## ON A WORKER

`/account-api` is in `workers.fanout`'s default beside `/admin-api`: every
request carries its own credential, so nothing about one has to be remembered
to answer the next.

## THE DOCUMENT IN THE CONSOLE

`GET /admin-api/account-api` answers the document for the realm the console is
in, and **Service → Account API** (`/admin/account-api`,
`admin-ui/web_account_api.ts`) draws it. It CALLS NOTHING, which is the
difference from the management API's explorer: every operation here acts on
the signed-in person's own account, with their token, and a console token is
not one.

## TRANSACTION REPLAY PROTECTION (#2447)

`account_transactions.ts` is the last provider. Create, status and revoke
are the registry's doors. Besides the two probes, the sensitive account
writes are marked since #2491 (`account.tsp`; `tests/transaction_protection.js`
holds the list), and `redeemIfProtected` redeems for each. `GET /account-api` adds `transaction` on every
row: `{ type }` when the map marks the operation, `null` otherwise, so an
existing operation's row gains a member and nothing else.

Every identifier is bound to the sign-on session of the token that
created it. Create resolves that session from the token's `jti` and
refuses when the lookup is empty (`STS-TXN-0004`). Redeem requires the
presenting token's `jti` to resolve to the same session
(`STS-TXN-0012`). A later token of that session matches. The access
token itself is not stored.

Every identifier is also bound to the one operation named at create.
Redeem on any other operation is refused and leaves the identifier
issued: `STS-TXN-0012` when the kind matches, `STS-TXN-0013` when it
does not. The operation it was created for can still redeem it, once,
on that session.

`run()` calls `enforce()` after the body has been validated and before the
handler. A schema refusal does not redeem the identifier. A missing header
on a marked operation is `STS-TXN-0007` from the registry, not the
undeclared-header refusal: the header is declared on those operations. On
every other operation the header is still undeclared (`STS-ACCOUNT-0022`).

The sentences are this module's `refuse()`, in English, with `error` on
the body. They are not catalog keys. A refusal the registry already coded
is passed through; the handler's own unexpected throw is `STS-TXN-0001`
on create and `STS-TXN-0014` on status and revoke. The registry is
required at the request. The module not loading refuses that operation,
whether or not the map marks it, because the module is how the mark is
known.

## TESTS

`tests/protocol/portal_signin.js` signs in as the portal (PKCE, DPoP) and is a
client of these operations — `page()`, `draw()`, `act()`, `api()`, and
`nobody()` for a link's.

## WHAT A PERSON OWNS IS CHANGED ELSEWHERE (#607, 2026-10-13)

`GET /account-api/owned/<kind>` lists what a person owns, and each row now
says which name opens it (`id`) and whether it is closed to its owners
(`closed`). CHANGING one is NOT an operation here: rcbj wanted the check that
the person owns the object in one place, the access-control policy's owner
rule, so the portal's owner pages go to the MANAGEMENT API with a second
token from the same sign-in (`owner:read`, `owner:write`; `portal/CLAUDE.md`,
`mgmt-api/CLAUDE.md` *OWNERS*). This API's gate and `account:manage` are
unchanged; the portal's sign-in names this API and `/admin-api` as its two
resources, and the code is redeemed for this one.

## A protected field is changed only by an administrator (#2971)

Every operation runs under `writePrincipalFor()`'s principal: the signed-in
person, holding ADMIN_WRITE only while the roster says so (never the open
development console). A person's `uid`, `cn` and `sn` are protected
(`ldap/CLAUDE.md`, *THE PROTECTED FIELDS*), so the profile form refuses a
change to one before writing (`portal/portal_registration.ts`,
`STS-SREG-0048`, 403), and the directory refuses any other door's. **So a
person does not change their own name** (rcbj, 2026-12-19, on #2978): an
administrator does, on the console or `/admin-api`, or a provisioning
application holding ADMIN_WRITE over SCIM.

**The principal also carries who else the token names** (`caller.parties`,
#3028), so an agent, whoever its token's subject is, is held here to what
holds it at the management API: its own client (`common/agent_stewards.ts`)
and what limits agents (`common/agent_limits.ts`).

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`AccountApiProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

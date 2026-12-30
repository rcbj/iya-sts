# CLAUDE.md — `risk/`

**Risk scoring (#62).** The plan, with the libraries and the schema, is on
issue #62: the plan comment (§1–§9) and the library comment after it. This
file is the maintainer's half: what is here, why it is shaped as it is, and
what is not here yet.

| File | What it is |
|---|---|
| `risk_store.ts` | Where risk scoring keeps what it keeps. The postgres driver's `risk*` methods when the driver has every one (`RISK_GROUP`); the same methods over maps in this process otherwise. The address arithmetic (`addressNumber`, `addressText`, `rangeOf`, `prefixOf`) every lookup rests on. |
| `risk_datasets.ts` | The external datasets: the catalogue, the formats, import, verification, activation, rollback, deletion, retention, the dataset directory, lookups, and the two scheduler jobs. |
| `risk_failures.ts` | Every refused password, attributed to a person or a name's digest and a network. |
| `risk_model.ts` | **The Freeman et al. score, ported** from das-group's notebook (MIT; the notice is at its head and in `LICENSE.md`). Pure: it reads counts and answers a number. |
| `risk_engine.ts` | **Assessing one sign-in**: enrichment, the device, the history read before it is moved, the model, the evaluators, the level, and every row it writes. Since P3 also the FACTS the issuance policy decides on (`factsOf()`, `factsForIssuance()`), the step-ups an authentication meets (`satisfiedBy()`), whether a risk Deny is enforced, each person's standing per process, and the decision written back onto the assessment (`settle()`), which is also where a TLS stack held back from the score is counted, on success (#1389). **It decides nothing itself**: the issuance policy does. |
| `risk_terms.ts` | **Whose data, on what terms, and who accepted them**: the provider table, each provider's credit as its licence asks (`attributionOf()`), and the recorded acceptance without which no provider's data is imported. |
| `risk_install.ts` | **The install-time loader**: an operator's CLI, not part of the running service, that pulls each dataset into the database under the provider terms the operator accepts by name. |
| `risk_upload.ts` | **A dataset file uploaded** (#215): the console's multipart form and `POST /admin-api/risk/upload`, streamed to `risk.uploadDirectory`, hashed on the way, handed to `importVersion()` by path; the per-process `risk.upload-cleanup` job. The directory, the reserve and the free-space reading are `common/staging_directory.ts`'s since #1045, because report jobs are built in the same directory (`report/CLAUDE.md`). |
| `risk_upload_quota.ts` | **The uploads in progress per person and per realm** (ASVS 5.0.0 5.2.4, #2321): a lease taken before an upload's file is opened and given back when `risk_upload.ts` forgets the file. On a shared store a spend against `cluster_counters.js`' budget (`sts_cluster_budgets`, scope `risk.upload-in-progress`, one row per person and one per realm); this process's memory otherwise. No slot. |
| `risk_expand.ts` | **The one expansion path** (#215): gzip and zip told apart by content and expanded as `importVersion()` reads them — an upload, the dataset directory and the loader alike — with the decompression-bomb and one-entry refusals. A utility class of static methods; no slot. |

| `agent_facts.ts` | **What is known of an AGENT's risk (#3028)**: assessments and compromise marks, as rows every process shares. *The risk of an agent*, below. |
| `agent_events.ts` | What the doors see of an agent, scored. |
| `agent_risk_response.ts` | What follows from an assessment: the sessions the policy ends, the audit row, the signal. |

`admin-ui/risk_admin.ts` is Monitoring → Risk; `/admin-api/risk`,
`/admin-api/risk/:action` and `/admin-api/risk/upload` are its rule 7 twins. **Since P3 (2026-09-22) the
issuance policy decides on the score**: see *Risk is decided by the issuance
policy*, below.

## Phases, and where this directory is

| Phase | State |
|---|---|
| P0 | **Done** (2026-09-22): every refused session answered (`authn/CLAUDE.md`), authentication events with context, JA4 on the main port (`tls/CLAUDE.md`). |
| P1 | **Done**: schema version 7, the datasets, the failure history, the page. |
| P2 | **Done** (2026-09-23): the model (a port of Freeman et al. from `das-group/rba-algorithm`, MIT), `sts_risk_assessments`, `sts_risk_feature_counts`, `sts_risk_subjects`, `sts_risk_session_context`, device signals (`bowser`, `isbot`). Observe only. |
| P3 | **Done** (2026-09-22): the risk facts in every issuance request, three risk rules in the built-in `role-issuance` policy, step-up at the doors that can ask, enforced in product and observed in development. The design change is on #62 (comment 5787912263). |
| P4 | **Done** (2026-09-22): the `risk-response` policy and the reactions it permits, taken once per assessment; continuous evaluation of a live session's device, TLS client and network; the `risk.rescore` job; CAEP risk-level-change emitted on its own. |
| P5 | **Done** (2026-09-22): FIDO MDS3 — the `fido.mds3` dataset, the BLOB verified to the FIDO root and its chain's revocation checked, a rollback refused, the latest BLOB only, and `authenticator-compromised` scored at sign-in and by the rescore job. Mail (#63) is its own ticket. |
| P6 | **Done** (2026-09-22): "this was me" / "this wasn't me" on `/portal/sign-ins` (schema 9's `feedback`); breached passwords by the Pwned Passwords k-anonymity range API (`common/breached_passwords.ts`); optional browser fingerprinting, off by default, scored `new-device` (`authn/CLAUDE.md` argues the script). |

## THE LICENCE BOUNDARY: NOTHING THIRD-PARTY IS SHIPPED (2026-09-22)

An independent licence review of the plan's libraries and data sources (the
comment on #62 after the library comment) found the software clean and the
DATA the thing to be careful with. Its recommendations are built in, and they
are one rule with three consequences:

**iya-sts distributes no third-party dataset.** Every dataset is an
ADMINISTRATOR-SUPPLIED input, obtained by the deployment under its provider's
terms and pulled into the deployment's own database at install time. There
are three classes of asset, and only the first ships:

| Class | What | Rule |
|---|---|---|
| **A. Dependencies that ship** | `bowser` (MIT), `isbot` (Unlicense), FingerprintJS ≥5 or ThumbmarkJS (MIT), the Freeman port (MIT — keep das-group's notice with the ported code, P2), JA4 in-tree (BSD-3, notice in `LICENSE.md`) | Licence-compatible with MIT. |
| **B. Administrator-supplied datasets** | DB-IP Lite, IPinfo Lite, the Tor exit list, FireHOL lists, FIDO MDS3, Pwned Passwords, MaxMind GeoLite2 | Inputs, never project assets. `PROVIDERS` in `risk_datasets.ts` carries each one's terms, and the page draws them. |
| **C. Test data** | Every fixture | SYNTHETIC: documentation and reserved address ranges (RFC 5737, 3849, 2544), documentation ASNs (RFC 5398), invented names — each provider's FORMAT, none of its DATA. `tests/no_third_party_datasets.js` fails on a provider's file in the tree. |

**One exception ships, and it is not a provider's data (#255).** Monitoring
→ Geolocation draws country outlines from Natural Earth, which is in the
PUBLIC DOMAIN, so no redistributor is bound by anything. It is class A in
effect, a dependency with no terms, and it sits in
`admin-ui/natural_earth/`. `admin-ui/CLAUDE.md` (*`/admin/geolocation` is the third drawing*)
argues it. The page counts what `risk_store.geography()` answers from the
assessments here, and draws DB-IP's link beside any place a DB-IP version
gave.

**A second exception ships since #3040 (rcbj's decision, 2026-12-19), and it
is not a provider's either**: `common/common_passwords.txt`, SecLists'
`Passwords/Common-Credentials/10k-most-common.txt` copied byte for byte from
commit `e43bcbec4a09ceb4ddadc5e689993d3f5e5fbba9`. SecLists is under the MIT
licence (copyright Daniel Miessler), which permits redistribution with its
notice — `LICENSE.md` carries it and `REUSE.toml` annotates the file. It is
not Pwned Passwords and nothing of HIBP's is in it. Its name names no
provider, and `tests/no_third_party_datasets.js` says so by name, as it does
for Natural Earth.

What each provider's terms change here:

* **DB-IP Lite (CC BY 4.0) — a link, not a sentence.** Its licence asks a web
  application for a link back on every page that displays or uses its
  results. So the attribution is DATA on the version (`attribution`,
  `parameters.attributionUrl`), every lookup carries `attributions` with the
  link, and Monitoring → Risk draws it as an anchor beside the dataset and
  under every lookup. A later page that shows a result (P2's assessments)
  owes the same, which is why it travels with the values.
* **IPinfo Lite (CC BY-SA 4.0) — ShareAlike.** Supported as an
  administrator-supplied import only; nothing IPinfo-derived ships. A
  deployment that distributes its own populated database has ShareAlike to
  resolve first, and the page says so.
* **FireHOL is an aggregate**, not "public": level 1 carries DShield, Feodo,
  Fullbogons and Spamhaus DROP, each under terms of its own. Supplied and used
  internally; never shipped.
* **The Tor exit list**: the exact list's terms are the operator's to check.
* **FIDO MDS3 is contractual metadata, not open data** (P5): the latest valid
  BLOB is used and a statement no longer in it is deleted — so, unlike a GeoIP
  dataset, **an MDS3 version gets no rollback retention** — and the metadata is
  not copied or redistributed. Tested with a SYNTHETIC BLOB signed by a test
  key.
* **Pwned Passwords is not CC BY 4.0** (that is HIBP's breach and paste data):
  the API carries no licensing or attribution requirement, and the
  downloadable corpus's terms are checked before the filter is built — by the
  deployment, from its own download (P6). The filter is never shipped.
* **GeoLite2 stays unsupported** until the EULA question is settled
  (`supported: false`; an import naming it is refused).
* **A provider's attribution cannot be replaced by the importer**: only the
  operator's own list may carry one of its choosing.

**Pulling the data at install time is `risk_install.ts`.** `node
risk/risk_install.js --manifest datasets.json --accept-terms
dbip-lite,tor-project`, run in a container of the service's image. A dataset whose provider
is not named in `--accept-terms` is refused and its terms printed; a URL is
fetched over HTTPS only, kept as it arrived, and imported exactly as an
upload is — a `.gz` or `.zip` expanded by `risk_expand.ts` as it is read
(#215; the loader gunzipped by the address's NAME until then). It is an operator's tool, run by an init container or a deploy
step — **for the datasets it loads, the running service dials nobody**. The
one exception is the FIDO MDS3 BLOB since #105: MDS3 section 3.2 says a FIDO
server MUST be able to download it, so `risk.mdsUrl` (empty by default) is
fetched by the `risk.mds-refresh` scheduler job — see *The FIDO metadata*,
below, and the root `CLAUDE.md`'s row of addresses the service dials. It imports the service's datasets and the
default realm's lists; another realm's list goes through the console or the
API, where the realm is known to exist.

**THE LOADER'S DATABASE CONNECTION IS THE SERVICE'S OWN (#213,
2026-09-26).** It dialled `STS_DATABASE_URL` as written and nothing else, and
every stack this repository ships keeps the password out of that URL (OpenBao
in compose, Secrets Manager on AWS) — so on a new deployment's first install,
the one occasion the loader exists for, it could not sign in, and the only
way round was the operator reading the secret into `PGPASSWORD`. It also
never verified the server's certificate where the service did. Now
`RiskInstall.driverOptions()` asks `persistence.databaseConnection()` — the
same `resolveDatabaseUrl()` injection and `verifiesDatabaseTls()` the
service opens its pool with, SHARED rather than copied, so the two cannot
drift — through `config.js`, which reads the same `CONFIG_FILE` the image
names. A password in `STS_DATABASE_URL` still works where no provider is
configured. **"No database named" is not "no URL"**: `persistence.databaseUrl`
has a development default, so the loader refuses (`STS-RISK-0012`) when
neither `STS_DATABASE_URL` is set nor `persistence.mode` is postgres, rather
than dial localhost. A provider configured and unreadable is `STS-RISK-0040`
and dials nothing. `persistence.js` is required inside `driverOptions()`, not
at the top, so a test loading the loader for its argument parsing does not
load the settings graph. **Tests**: `tests/risk_install_connection.js` (in
process: the injected URL through `pg`'s parser, `verifyTls` followed and
PASSED to `persistence_postgres.create()`, the two refusals) and
`run-tests.sh`'s `riskInstallCheck` step, which `docker exec`s the loader
with no extra environment in every postgres mode (`single-node`, `cluster`)
against the OpenBao-backed database and imports a synthetic operator list.

## AN ACCEPTANCE IS RECORDED, AND AN IMPORT NEEDS ONE (2026-09-23)

The second licence review on #62 approved the plan on four conditions, and
this is the first of them: **operator accountability for third-party terms**.
Until it, only the install-time loader asked, and it recorded nothing; the
console, the API and the dataset directory imported a provider's data with
nobody having agreed to anything.

* **No provider's data is imported without an acceptance of its CURRENT
  terms** (`STS-RISK-0014`), from any door: the loader's `--accept-terms`,
  the console's checkbox or its *I have read and accept these terms* button,
  the API's `acceptTerms: true` or `POST /admin-api/risk/accept-terms`. The
  dataset directory never accepts on anyone's behalf; it needs one recorded
  already. The operator's own list needs none.
* **An acceptance is a row in `sts_risk_terms_acceptances` (schema 8)**,
  appended and never changed: the provider, the terms TEXT as this build
  states it and its DIGEST, who (the console's administrator, the loader's
  `--operator` or OS user, or "a management API client", whose request the
  audit log names), the door, the deployment (host name), the provider's
  terms-page digest when the loader fetched it, and when. Also an audit row
  (`risk.terms.accept`), and a JSON line in the loader's `--terms-log` —
  written where the loader runs, never in the source tree. **Acceptances are
  not personal data about the people who sign in**, so they go to the
  database whenever there is one, sealing or not.
* **Terms that change must be accepted again.** The acceptance is of the
  digest: a build that restates a provider's terms stops that provider's
  imports until somebody accepts the new text, and the page says *the terms
  changed since they were accepted*. The loader's `--check-terms` fetches the
  provider's own terms page and warns (`STS-RISK-0015`) when it differs from
  the page seen at the last acceptance, which is how a change on the
  PROVIDER's side is noticed.
* **A credit is what CC BY 4.0 section 3(a) asks**: the attribution linked to
  the source, the licence named and linked, and that the data was imported
  and reformatted here (`attributionOf()`). Every lookup and every assessment
  carries its providers' credits, and Monitoring → Risk draws a *Data
  credits* block under everything it shows — the failures' networks
  included — for every provider an active dataset holds.
* **The review's other conditions**: DB-IP's attribution on every output (the
  credits block); IPinfo documented in the operator-facing README as data that
  must stay in the deployment's database and never be bundled with a
  software distribution, with DB-IP the documented default; and the
  fingerprinting opt-out, which binds P6 — off by default, per realm, a
  console and API switch, and its own scripted-page argument. The README's
  *What is kept about the people who sign in* is the privacy statement a
  deployment builds its own notice from; the lawful basis is the
  deployment's.

## THE DATA IS IN THE DATABASE, AND THAT IS A POSTGRES GUARANTEE

rcbj's rule (2026-09-22): **everything a score takes from an external source is
kept in the database.** So a dataset is imported into `sts_risk_*` rows by
version, with its provenance in `sts_risk_dataset_versions`, and looked up with
SQL — one descending probe of the primary key per lookup. That is why the
`maxmind` library proposed at first is not a dependency: the CSV releases of
DB-IP Lite and IPinfo Lite are imported, and a `.mmdb` never has to be read.

**The schema has thirteen tables and P1 uses six of them.** The other seven
(`assessments`, `feature_counts`, `session_context`, `subjects`,
`fido_authenticators`, `geo_locations`, `dataset_blobs`) were added in the same
schema version so that the schema moves once for the subsystem. `postgres/
CLAUDE.md` and the driver's block argue the DDL; the plan's §7 gives every
column.

**On `memory` and `ldif` there are no risk tables**, and `risk_store.ts`
answers the same methods from maps in the process. The data is gone at the next
restart and `describe()` says so on the page. A GeoIP file of millions of rows
imported into memory costs memory; postgres is where that belongs.

## A DATASET ARRIVES AS A FILE, AND IS VERIFIED BEFORE IT IS ACTIVE

`risk_datasets.ts`'s header has the four rules. What they cost to get right:

* **The service fetches nothing.** A version is pulled in at install time
  (`risk_install.ts`), uploaded as a file or pasted as a list (on the page or
  the API), or dropped in `risk.datasetsDirectory` with a JSON manifest by an
  operator pipeline.
* **A refused version is kept.** A SHA-256 that does not match
  (`STS-RISK-0002`), a file with no row (`STS-RISK-0004`), a version that
  shrank past `risk.datasetShrinkLimitPercent` (`STS-RISK-0003`, the truncated
  download) — each is a row in `sts_risk_dataset_versions` with its reason, and
  the active version is untouched. A version already recorded is never loaded
  twice: `beginVersion()` inserts `ON CONFLICT DO NOTHING`, which is also what
  makes the directory job safe on every node.
* **The version's name is its SHA-256 by default**, so the same file seen again
  is the same version.
* **Activation is one transaction with a `risk-dataset` change row**, so every
  other process drops its lookup cache through `persistence.js`'s applier. In
  memory the store tells its own listeners. Nothing polls.
* **Stale counts for nothing and never refuses.** A lookup leaves a stale
  dataset out and names it in `stale`. The page draws the state.
* **An operator list is per realm**, and refused for a realm that does not
  exist; every other dataset is the whole service's (`realm = ''`).
* **Remove unloads the active version (#1152, rcbj).** `deleteVersion()`
  refuses only a version still `loading`. For the active one,
  `store.deactivate()` (`riskDeactivate`, one transaction and a
  `risk-dataset` change row, like `riskActivate`) first leaves the dataset
  `empty`, with no active version and its `previousVersion` kept, and only
  then are the rows deleted, so no lookup reads a half-deleted version.
  Nothing is activated in its place; the registry still offers Roll back,
  reading `previousVersion` off the dataset row because `activeVersions()`
  has no entry for an empty dataset.
* **A removed version can be loaded again by an administrator (#1155,
  rcbj).** The console's upload and paste and `/admin-api/risk/import` and
  `/upload` pass `reloadDeleted`. `beginVersion()` then reuses a `deleted`
  record: postgres does it in the same `INSERT … ON CONFLICT DO UPDATE …
  WHERE state = 'deleted'`, so any other state still returns no row. The
  scheduled downloads, the directory job and the loader do not pass it, so
  a job never undoes a Remove. FIDO's rollback check is unchanged: it reads
  the `active` and `superseded` serials.
* **A removed version's row brings it back (#1157, rcbj).** `reloadable()`
  is true only for a dataset in `DOWNLOADS` (Android status, FIDO MDS3)
  whose record's `sourceUri` is the address configured now. `reloadVersion()`
  then downloads it through `fetchPublished()` with the job's cap, builds the
  content as the job does (the BLOB trimmed), and refuses a different
  SHA-256 (`STS-RISK-0053`): that is a newer version, the job's to load.
  Every other removed version gets an Upload again form in its row
  (`web_risk.ts`'s `uploadAgain()`). No new address is dialled: these are
  the tenth and eighteenth rows of `federation/CLAUDE.md`'s list.
* **A version name has a shape, held before the store is asked (GitHub run
  #500's fuzz finding).** `RiskDatasets.versionProblem()`: not empty, at most
  200 characters, no control character (C0, DEL, C1) and no half of a
  surrogate pair. `activateVersion()`, `deleteVersion()` and
  `reloadVersion()` refuse anything else `STS-RISK-0057` as their first act,
  and an import's `admission()` does the same for a version it is given,
  along with a NUL or lone surrogate in the licence, attribution, source or
  SHA-256 it records or quotes (free text otherwise). Until then a version
  holding a NUL reached PostgreSQL — `invalid byte sequence for encoding
  "UTF8": 0x00` — and `POST /admin-api/risk/activate` answered 500. It is
  here rather than at `risk_admin.ts`'s door (which holds the realm and the
  dataset) so that the console, the API, an upload's query and the jobs all
  meet one rule; and it is not a general body rule on `/admin-api`, whose
  members are mostly free text with legitimate line breaks and whose model
  says only `string`. The refusal is not audited and quotes nothing of the
  value. `tests/risk_datasets.js` I4.

**Retention is a scheduler job**, `risk.retention` (hourly, cluster):
superseded versions past `risk.supersededRetentionDays` and refused versions
lose their rows, and failures past `risk.failureRetentionDays` are deleted.
Batched `DELETE`, because the application role has no `TRUNCATE` and cannot
create a partition. **The directory import is the other job**,
`risk.dataset-directory`, off while `risk.datasetsDirectory` is empty.

## A DATASET FILE IS UPLOADED, STREAMED, AND EXPANDED AS IT IS READ (#215)

rcbj (2026-09-24): pasting a DB-IP city file into a text box does not work,
so Monitoring → Risk takes a FILE — `POST /admin/risk/upload`, a plain
multipart form with no script — and `POST /admin-api/risk/upload` takes the
same file as its body with the fields as query parameters. `risk_upload.ts`'s
header has the six rules; what they cost to get right:

* **THE BODY PARSERS SKIP EXACTLY THESE TWO PATHS.** `common/app.js` drains
  every body into memory at 5 MB, and a handler reading a drained stream
  waits for ever. `app.isStreamedUpload()` is the one predicate — method and
  path after the realm prefix, case-insensitive with an optional trailing
  slash, because that is how express routes — and it reads `baseUrl` too,
  since the console gate asks it from inside `app.use('/admin', …)` where
  express has taken the mount off `req.path`, and a predicate reading
  `req.path` alone would leave the gate checking a token it cannot see. A
  body that reaches the
  handler already read is refused, STS-RISK-0031, rather than waited on.
* **AUTHENTICATION IS ON THE HEADERS, THE REST IS IN THE FIELDS.** The gate
  (session, role, policy) and the API's token gate run before the route. The
  console's CSRF token and a realm administrator's reach are in the form, so
  the gate leaves the token to the upload (the same predicate), and the form
  sends its FIELDS BEFORE ITS FILE — the token first, as `withCsrf()` puts it
  — and `receiveForm()` checks the token, the realm (`admin_scope.ts`'s
  `/admin/risk` rule) and `datasets.precheck()` (dataset, format, realm,
  provider, terms) when the file part begins, before it writes a byte. A
  field after the file is refused, but only after the fields before it
  passed, so a forged form is refused as forged. A declared length over
  `risk.uploadMaxBytes` (STS-RISK-0028) and a directory with no room
  (`statfs`, STS-RISK-0029) are refused before the body is read at all.
* **A REFUSAL NEVER DESTROYS THE REQUEST.** `stream.pipeline()` would, and
  its first stream is the request whose socket the 413 still has to go out
  on. The request is unpiped and drained, and the route answers
  `Connection: close`.
* **THE DISPATCH PATH ALREADY STREAMS**: `request_pool.js`'s `proxy()` pipes
  the body to its worker, and the parsers — and this exemption — run there.
  The import runs in the process that received the upload.
* **EXPANDED BY CONTENT, NEVER ONTO DISK** (`risk_expand.ts`): gzip by
  1f 8b, zip by `PK\x03\x04`, plain otherwise, streamed into
  `importVersion()`'s line reader — so the disk an upload needs is its own
  size. A zip holds one data entry (directories and `__MACOSX/` aside) or is
  refused as ambiguous (STS-RISK-0033). A symbolic link is refused the same
  way even when it is that one entry: its stored bytes are the link text.
  The expanded bytes are counted and
  refused at `min(risk.expandedMaxBytes, max(16 MiB, risk.expansionMaxRatio
  × stored))` (STS-RISK-0032); a zip entry's declared size is held to the
  same before it is read. A corrupt stream is STS-RISK-0034. The dataset
  directory and the loader share it, so **a `sha256` anywhere is of the file
  as delivered**, compressed.
* **ASYNCHRONOUS**: `importVersion()`'s `onBegun` answers the upload (202)
  the moment the version is recorded `loading`; a refusal before that is the
  answer. The upload hands its streamed digest in (`fileSha256`) rather
  than have the file read twice.
* **CRASH LEFTOVERS HAVE TWO JOBS AND NO TIMER.** Every batch stamps the
  version's `progressAt` through `store.touchVersion()`, which writes only
  while the row is still `loading`; `risk.stalled-imports` (cluster) refuses
  a version with no stamp for `risk.importStallMinutes` (STS-RISK-0035), and
  the importer, finding its stamp refused, stops rather than write `ready`
  over it. `risk.upload-cleanup` (per process, quiet) touches the files its
  process holds, removes its own unheld ones and another process's untouched
  for the same time (STS-RISK-0036), and never a file whose name is not an
  upload's. In the cluster stack each node has its own upload volume.
* **A PERSON'S AND A REALM'S UPLOADS IN PROGRESS ARE BOUNDED (#2321, ASVS
  5.0.0 5.2.4)**: `risk.uploadsInProgressPer{Person,Realm}` and
  `risk.uploadBytesInProgressPer{Person,Realm}` (2 / 4 GiB, 4 / 8 GiB).
  `RiskUpload.admit()` takes the lease after the fields pass (so a forged
  form spends nothing) and before the file is opened; every path that lets
  go of a file goes through `forget()`, which gives it back. Counted where
  every node agrees: one conditional upsert per row on
  `sts_cluster_budgets` (period 0), the person's spend refunded when the
  realm's is refused; this process's memory where no store is shared (one
  process, dispatch being refused there). A store that cannot be asked
  refuses, STS-RISK-0060. **A dead process's lease ends with its periods
  (#2373's review)**: the row's expiry, moved forward by every renewal
  (GREATEST), kept a busy realm's row alive for ever, dead leases and all.
  Time is cut into periods of `risk.importStallMinutes`; each key is two
  rows, one per parity of the period (`<key>#0`, `<key>#1`), and the budget
  starts a row again when a newer period is spent into it. A lease is spent
  into the current period and the next, at admission (both held to the
  limits) and at each renewal (no limit), and refunded in each period it
  was spent into (a row moved past it refunds nothing). So a dead lease
  leaves the count within two periods however busy the row, and a live one
  is always in the current period's row. `tests/user_upload_quotas.js` B11.
* **NODE'S 300 s `requestTimeout` BOUNDS AN UPLOAD**, which the docs say:
  a very large file over a slow link goes through the loader or the
  directory. The cluster stack's balancer is L4 and needs nothing
  (`tests/cluster/haproxy.cfg` says why).

## THE FAILURE HISTORY IS WRITTEN WHERE EVERY PASSWORD DOOR MEETS

`credentials.verify()` and `verifyAsync()` call `noteRefusal()`, which requires
`risk_failures.ts` LAZILY and records the refusal without anybody waiting. The
sign-in screen and its password factor, the password grant, an LDAP bind,
WS-Trust, SCIM and SSF Basic and EST all arrive there. **Kerberos does not**,
because pre-authentication is decided in `krb5_kdc.js`, which does not call
`credentials.verify()`: the KDC calls `recordFailure()` itself
(`notePasswordRefused()`; `kerberos/CLAUDE.md`), for a person only.
Left out on purpose: `no-store` and `store-error` (the service failed) and
`password-reset-required` (the password was right).

**What a row holds is the argument of the plan's §7 and it is not negotiable
here**: the person's `sub` when the name resolves, otherwise a keyed digest of
the name (people type their password into the username field); the /24 or /48
prefix; the address only sealed; never the name as typed. **It goes to the
database only where it can be sealed** — a key-encryption key exists, which
product mode requires — and is held in the process otherwise.

## EVERY SIGN-IN IS SCORED, AND NOTHING IS DECIDED BY IT (P2, 2026-09-23)

`authn/authn.ts`'s `assessRisk()` hands every session that is established or
re-authenticated to `risk_engine.ts`'s `assess()`, and does not wait. A keyed
API caller (SCIM, SPIRE) and an unauthenticated session are not assessed.
Token-only grants (the password grant, an LDAP bind) make no session and are
not assessed yet; they reach the decision in P3 through the issuance gate.

**THE MODEL IS A PORT, AND THE TEST SAYS SO.** `risk_model.ts` follows the
notebook's code — its weightings, its unsmoothed user side, its smoothing at
the first level only, its quarter of the population likelihood for a value
the person never used, its refusal to score a first sign-in — and departs
from it in one case the notebook drops rather than scores: a level whose
lookup found nothing (#502, below). Its own test
vectors come from das-group's RBA dataset, which is third-party data and not
here, so `tests/risk_model.js` holds the port to the notebook's functions,
run unchanged on a synthetic seeded history: all 82 scores reproduced exactly.
**That is why its MIT notice travels with the file**; had it been written from
the paper alone, the review on #62 would have wanted that recorded instead.

**THE FEATURES**, the notebook's two hierarchies:

| Feature | Levels (weight) | Where the value comes from |
|---|---|---|
| address | the address (0.6), its ASN (0.3), its country (0.1) | a KEYED DIGEST of the address — never the address — and the active datasets |
| browser | the User-Agent (0.539), browser and major version (0.268), OS and version (0.188), device type (0.005) | the event's `uaFingerprint`, and `bowser` on the header, read and dropped |

The history is `sts_risk_feature_counts`: a row per (subject, level, value)
for the person and for the realm's population (`'*'`), the population's
combination rows (`ip>asn`, valued `<address digest>|<asn>`) for the one
distinct count the smoothing needs, and a `user` row per person for the
number of users. It is read BEFORE the sign-in is counted — the notebook's
order — and moved with one statement, so two nodes never lose a count.

**THE HISTORY ALSO HOLDS THREE FEATURES OF THE ENGINE'S OWN, outside the
model, for the person only**: `ja4` (the TLS stack, `new-tls-stack`),
`credential`, and **`device-id`** — which device: `registered:<id>` for the
person's own registered device, the browser fingerprint otherwise
(`new-device`). `risk_engine.ts`'s `HISTORY_FEATURES` names them.
**`device-id` WAS `device` UNTIL #506 (2026-10-07)**, the name of the model's
device-type level, and a feature key is just a name in
`sts_risk_feature_counts`: the two shared one history per person, so a
fingerprint was counted as a device type and a device type made a
fingerprint "seen" — a fingerprint reading `desktop` was never `new-device`
for a person who had signed in from a desktop, and moved the model's
`device` count beside the device type's. The model keeps Freeman et al.'s
name; the engine's feature moved. **No migration (rcbj's rule)**: rows
counted as `device` before #506 stop moving where they were fingerprints,
the model asks for its device types by value only, and
`risk.historyRetentionDays` (180 days since last use) ages out the rest. The
cost is one `new-device` (×2) per fingerprint already seen, the first time
it signs in after the upgrade. **No name of the engine's may be a level of
the model's**: `tests/risk_engine.js` J1 holds that, J2–J3 that the two are
counted apart and neither makes the other seen, and J4 that the model's
factors are the same with colliding fingerprints as with none.

**`ja4` IS COUNTED WHEN THE SIGN-IN SUCCEEDS (#1389).** `assessNow()` used
to move it while it scored, before any decision, so a refused attempt
taught the history the stack and the retry was no longer `new-tls-stack`.
A sign-in with no session id yet holds the value (`tlsPending` on the
answer, enumerable so a step that crosses workers still carries it, and a
process-local map for a settle that is given the id and not the object).
`settle()` counts it once, on success: a session, or a decision of
`permit` or `observe:` with no error code. A refusal clears the pending
value and records nothing. A second settle of the same assessment —
WS-Trust settles at the door and again when the session starts — is marked
for `RiskProperties.TLS_LEARNED_MS` so it does not count twice. A session
that already exists still counts the stack inside `assessNow()`. A live
session's re-assessment (`phase` `session`) still pushes the feature onto
the move list and does not increment, and holds nothing pending. Neither
map is a registered cache: a JA4 is identifying. Both are capped at
`RiskProperties.PENDING_TLS_KEPT`.

**THE EVALUATORS** are factors on the score, in `SIGNALS`: a Tor exit (×5),
the reputation list (×5), the operator's deny list (×20; ×50 until #226) and allow list
(×0.2), an automated client (×10), a JA4 this person has not successfully
signed in with (×2; #1389, recorded on success), five refused passwords
for the person in the last hour (×3), twenty from
the network (×3). **They are a first calibration and deliberately visible**:
every assessment on the page lists its signals, and what they should be is
read off that record before P3 lets anything be decided by them.

**THE SCORE HAS THREE FACTORS, AND THE RECORD SHOWS ALL THREE (#499,
2026-10-06).** Freeman et al.'s Eq. (7) is the product of a ratio per feature,
p(x^k) / p(x^k|u,L), and the USER TERM p(u|A) / p(u|L) — p(u|A) uniform over
the people who have signed in, p(u|L) this person's share of the realm's
sign-ins (section II-B). The model's row carries them as `factors.ip`,
`factors.ua` and `factors.user`, which multiply to its `score`, and `terms`
holds the user term's three counts (`users`, `signIns`, `userSignIns`); the
API answers that row and Monitoring → Risk draws it in the Signals column.
Until #499 `factors` showed the two features only, and a score of 1.49 with
factors 0.964 and 0.805 looked like a bug in the model. It was the user term
(1.92): **the user term is the same for every context a person signs in
from, and above 1 for anybody who signs in less than the realm's average.**
Where everybody shares one address and one browser — a NAT, a VPN, a
container bridge, the test stacks — both feature factors are near 1 and the
score IS the user term, so a person with a stable setup and below-average
activity is MEDIUM at a threshold of 1 as soon as they are scored. That is
the paper's score, and what was wrong was the line it was compared with:
Eq. (4) puts it at θ = p(L)/p(A), the prior odds of a legitimate sign-in,
and Eq. (7) drops further p(A) terms "compensated for by adjusting the
decision threshold θ", which the paper sets on a validation set for a chosen
false-positive rate (section II after Eq. (4), section IV-C). **rcbj's
decision (2026-10-06, option A): `risk.mediumScorePercent` defaults to 300,
θ = 3** — a calibrated line rather than 1, above the largest user term seen
on a shared-network stack (1.98); `risk.calibrationMediumPercent` is how a
realm tunes it. HIGH stays at 10 (`risk.highScorePercent` 1000); what that
does to the evaluators is in `docs/v1.3.x/risk-scoring.md`, *Levels*.
`tests/risk_model.js` holds the decomposition on all 82 notebook scores and
the shared-network case; `tests/risk_engine.js` C2–C3 the record and the page.

**A LEVEL WHOSE LOOKUP FOUND NOTHING IS UNSEEN, ON BOTH SIDES (#502,
2026-10-06).** The levels above the first are lookups — the ASN and country
of the address, the browser, OS and device type bowser reads from the
User-Agent. Until #502 a lookup that found nothing was the value `''`, and
the person's history and the population both held it, so the network and
country of an UNMAPPED address read as known: every private, loopback or
bridge address, and every address on a service with no ASN or geolocation
dataset (or a stale one). A brand-new address on an unmapped network moved
H2's score from 2.01 to 2.06 (#499); with the datasets it moved by ×4.
**The rule, from the paper**: a coarser level is the entity h_k the value
belongs to, p_k(x) = p(x|h_k)·p(h_k) (section II-C, Eq. 9), and p(h_k) is
the unsmoothed ML estimate, "zero for unseen ISPs (or countries)" (Fig. 1:
p_1 = p_2 = 0). An unanswered lookup names no entity, so `''` is not an ISP
every unmapped address belongs to: the level adds nothing to Eq. (11)'s
interpolation on either side — the same, in the ratio, as renormalising the
weights over the known levels — and is no "known ISP" in the unseen count
M_{h_k}. **The person's history does not count it either, in both modes**:
section II-C ends "similar procedures can be exploited for events
conditioned to a given user ... restricting the available counts" — one
estimator, two sets of counts — so there is no mode predicate. The
person's own address still counts at the address level, which is what
keeps repeated sign-ins from one bridge address familiar
(`tests/risk_engine.js` I1). **The first level is not a lookup**: an empty
User-Agent is something the client did (a KDC request sends none) and stays
a value, or every KDC sign-in would be a never-seen browser (×4).

So: `risk_model.ts`'s `missing()` skips the level, `historyOf()`'s distinct
counts leave it out, and `risk_engine.ts` neither asks for nor RECORDS a
missing value (nor an `ip>asn` combination row for one). The model row
carries `unknown` — the level names, recorded whether or not the sign-in
was scored — which `GET /admin-api/risk` answers and Monitoring → Risk
draws after the factors (`unknown: asn, country`). **The notebook never
meets the case**: it `dropna()`s every sign-in with a missing value before
scoring, which a service cannot do (no private address would ever be
assessed); its 82 test scores have every level known and are unchanged.
**Rows a store already holds for `''`** are never asked for again; one
can still add one to a distinct count (M) until `risk.historyRetentionDays`
ages it out — no migration, by rcbj's rule. **With the known-context cap
(#226)**: a known context is counted on the address digest and the UA,
never on the ASN or country, so it is unchanged — a familiar bridge address
is still known after `risk.minimumHistory` sign-ins, and a new unmapped one
is not, as for a mapped one. **With `risk.listsMatchSpecialPurpose`**: a
special-purpose address is never mapped, so its ASN and country are always
unknown; the setting sets LISTS aside and says nothing about the model, so
a new private address is still ×4 with it off (`tests/risk_engine.js` I4).
**What it costs a shared-network stack**: a person who signs in from an
address they never used — another bridge, another node behind a balancer —
is ×4 against the user term, MEDIUM at θ = 3 once they have
`risk.minimumHistory` sign-ins. That is the point of the issue; the
suite's chain jobs sign in from one address and are unaffected.

**THE LEVEL** is CAEP's own: LOW, MEDIUM from `risk.mediumScorePercent` (300,
a score of 3 — Eq. (4)'s θ calibrated, not the even odds a line at 1 would
assume; #499), HIGH from `risk.highScorePercent`
(1000); UNSCORED for a first sign-in with no signal — **and for every
sign-in before the person has `risk.minimumHistory` (5) earlier ones**
(2026-09-23, rcbj): with one or two sign-ins the model is mostly the
population's prior, and a new person's second sign-in read as MEDIUM and was
asked for a security key. `new-device` and `new-tls-stack` wait for the same
history; the evidence signals (lists, an automated client, refused passwords,
a compromised security key) apply however new the person is. The person's standing
(`sts_risk_subjects`) keeps the level it came from, which is what P4's
`risk-level-change` will say.

**WHAT IS KEPT is personal data, so it follows the failures' rule**: in the
database only where the key-encryption key can seal and digest it, in the
process otherwise. An assessment holds the address sealed and as a prefix,
the provider attributions with the values (DB-IP's link travels with every
row that shows a location), the dataset versions that answered, and the
signals. `risk.assessmentRetentionDays` and `risk.historyRetentionDays` bound
it, through the `risk.retention` job.

**THE DISTINCT COUNTS ARE ONE STATEMENT (2026-10-22, #820).** `historyOf()`
asked `riskDistinctValues()` once per feature level, two for each, awaited
one after another: about seven round trips per sign-in on 8081, and 8,310
statements a minute. It now asks `distinctValuesMany()`, which with the
history in postgres is one statement (`riskDistinctValuesMany`, an `unnest`
of the asks with a counting subquery each, index-only, 0.4 ms on 8081). It
runs beside the population count, not after it. A driver without the
batched door is asked one at a time, as before. `tests/risk_distinct_batch.js`.

**THE POPULATION COUNT IS NEVER WAITED FOR ONCE HELD (#1074, 2026-10-28).**
`populationUserCount()` (#779) kept the realm's user count for
`risk.populationUsersCacheS`, and the sign-in that found it due counted
again AND WAITED: on 8081 (a million people, the pages cold, the machine
busy) an administrator's password step took 11 s, 9.6 s of it this
`count(*)`. Now a held count past its time is answered, and
`recountPopulation()` counts again behind it — one at a time, never
rejecting; a failed recount keeps the held number and the next due sign-in
asks again. Only a realm's FIRST count is waited for, and a realm under
`POPULATION_KEPT_FROM` is still counted every time (it is never held). So a
score may use a count up to one recount old: it enters as 1/n.
`tests/risk_population_users.js` U2/U3, U8.

## RISK IS DECIDED BY THE ISSUANCE POLICY (P3, 2026-09-22)

**rcbj's directive: every authorization decision is XACML policy**, so the
rules can be changed in `ou=policies` without a rebuild. So nothing in this
directory decides anything. `risk_engine.ts` states FACTS, the embedded PEP
(`xacml/xacml_role_pep.ts`) puts them in the ENVIRONMENT category of the
issuance request every door already asks (`common/issuance_gate.js`), and the
built-in `role-issuance` policy decides roles and risk in ONE evaluation. A
separate `risk-decision` policy asked only at `startSession()` was the first
design and was dropped the same day: one policy is what every session AND
every token passes through.

| Attribute (`xacml_templates.ts`'s `RISK_ATTRIBUTE`) | What |
|---|---|
| `urn:sts:xacml:risk-level` | LOW, MEDIUM, HIGH, UNSCORED |
| `urn:sts:xacml:risk-score` | the score (absent for a first sign-in) |
| `urn:sts:xacml:risk-signal` | a bag of `SIGNALS` keys that fired |
| `urn:sts:xacml:risk-satisfied` | a bag: `second-factor` (acr `mfa`), `security-key` and `second-factor` (amr `hwk`) |
| `urn:sts:xacml:risk-held` | a bag (#226): what the person HOLDS — `second-factor` (an app or a key), `security-key` (a key) — from `credentials.mechanismsFor()`, asked by the PEP's `heldFactors` dep |
| `urn:sts:xacml:risk-tls-only` | `true` when the rise is `new-tls-stack` alone and the score without that factor is below MEDIUM (#1389). Sent only then. Absent is not tls-only |

**THE THREE RULES** are Deny rules ahead of the role rule, under
ordered-deny-overrides, each carrying the obligation
`urn:sts:xacml:obligation:risk` (`risk-action` refuse or step-up,
`risk-step-up-factor`): HIGH refuses; MEDIUM with a key signal (template
parameter `keySignals`, default `automated-client, new-tls-stack`) asks for a
security key, except a MEDIUM that is the TLS stack alone (`tlsOnly`,
#1389); any other MEDIUM asks for a second factor, with the same exception.
**The obligation is how the PEP tells a risk Deny from a role Deny**, which
matters twice: the
risk one is only OBSERVED in development (`mode.observesRiskOnly()`,
`risk.enforceInDevelopment`) — the PEP asks again without the facts and the
roles decide — and only a risk Deny can be answered by a step-up.

**A TLS-ONLY RISE IS NOT A STEP-UP (#1389).** `tlsOnly` is true when
`new-tls-stack` is the only raising signal and the score divided by that
factor is below the MEDIUM line. A lowering-only signal is not another
signal. ×2 cannot push a sub-MEDIUM score to HIGH, so the HIGH rule is
unchanged; a factor an operator set large enough that one times it reaches
HIGH still refuses. `riskOf()` copies the flag. `factsOf()` copies it and
treats a missing flag as false, so a caller that built the risk by hand
keeps the old step-up. The PEP sends the attribute only when it is true.
`new-tls-stack` stays in the default `keySignals`, so a companion signal
still asks for a key. A stored `role-issuance` document that lists the
signal and does not read the attribute keeps the old step-up until it is
rebuilt. `loadStanding()` recomputes the fact from the subject row's score
and the factors this process holds now. There is no column, and no release
bump. An operator who changes a factor afterwards can change that reading.
The level and the signal stay on the assessment.

**AND A FOURTH, KEYED ON THE SIGNAL (#503, 2026-10-26).** #499 moved the
MEDIUM line to 3 and left the factors alone, so a single list signal lifts
a familiar sign-in to MEDIUM less often: `tor-exit` (×5) from a model score
of 0.6 where it was 0.2. The ticket offered three ways out, and the one
taken is a policy rule rather than a rescaling — **the factors are evidence
about the sign-in and θ is the population's prior odds (Eq. (4)), so raising
the factors by θ, or raising the HIGH line with the MEDIUM one, would count
the prior twice**; and what a loaded list says is about the ADDRESS, not
about this person's habits, which is a decision and therefore policy
(rcbj's rule). `risk-signal-step-up`, after the two MEDIUM rules: below
MEDIUM, a signal on `stepUpSignals` (default `tor-exit, reputation,
operator-deny`; `none` builds no rule) asks for a second factor. A fifth,
`risk-signal-refuse` after `risk-high`, is built only when `refuseSignals`
names something, and refuses at any level; it is empty by default for
#226's reason, and the MEDIUM rules exclude it so the rules stay exclusive.
The `neverLockOut` applications are stepped up or alarmed on either list,
never refused, through the same `elevated` test as HIGH. The lists are
template parameters and not settings, because the rule is the realm's
issuance document's. `tests/risk_decisions.js` B8–B16.

## #226: THE DAY RISK LOCKED EVERY ADMINISTRATOR OUT (2026-09-25)

**What happened.** With IPinfo, FireHOL-style block lists and Pwned loaded on
a compose stack, every sign-in to the console and the portal was refused:
`operator-deny` ×50 on `172.29.0.1`, the Docker bridge, over a model score
of 0.42 — 21.1, HIGH, and `risk-high` refused the console like anything
else. A block list carried the bogons (172.16.0.0/12), and every person
arrives through the bridge from the same address, so the whole population
was listed at once. rcbj had to wipe the instance; `STS_RISK_ASSESS_SIGN_INS
=false` would have recovered it and nobody knew. **Three changes, rcbj's
decisions of 2026-09-26:**

* **`risk.listsMatchSpecialPurpose`** (ON by default: lists mean what they
  say). Off, `RiskEngine.countedLists()` sets the Tor, reputation and deny
  lists aside for a loopback, private, link-local or reserved address — the
  set `federation_http.ts`'s `internalAddressProblem()` refuses to dial, so
  the service has one list of internal addresses. **The reputation list is
  set aside for such an address whatever the setting says (#3003, rcbj
  2026-12-19: "The default settings should allow risk scoring data to be
  loaded and basic functionality to work without changes.")**:
  `NEVER_SPECIAL_PURPOSE_LISTS`. FireHOL's level 1, which the catalogue
  suggests, carries the full bogons, so at the default every private-network
  sign-in scored reputation ×5 and a first sign-in in a product lab was
  refused. A bogon there is about the public internet; the Tor list never
  names one, and the deny list says what the operator means, so those two
  keep the setting. `tests/risk_decisions.js` J2. The allow list is never
  set aside. The model row of the assessment names what was
  (`listsSetAside`). The rescore job reads the same function.
* **AN ALLOW-LISTED NETWORK IS NOT COUNTED AS HOSTILE (#311, rcbj
  2026-09-28).** `network-failures` is not asked for an address on the
  realm's operator allow list: the operator declared that network trusted,
  and counting its refused passwords against everybody behind it said the
  opposite. The person's own `account-failures` and `totp-replay` still
  count — the list vouches for a network, not an account. Found on testidp,
  where the in-AWS suite (allow-listed by `run-suite.sh`) refuses passwords
  on purpose, and a job adding one signal of its own went MEDIUM and was
  refused a step-up. `tests/risk_decisions.js` L1.
* **A known context caps the ADDRESS evidence at MEDIUM** (`ADDRESS_SIGNALS`:
  the three raising lists and `network-failures` — what everybody behind one
  NAT shares). Known means `risk.minimumHistory` earlier sign-ins from this
  address digest AND this User-Agent fingerprint, counted separately from
  the person's own history (the two are not a joint count; nothing records
  the pair, and a new one would start empty). The score is held just under
  the HIGH line rather than the level relabelled, so score, level and the
  bands stay one story; the model row says `knownContext` and what was
  `capped`. `riskOf()` carries `knownContext` so the rescore job caps a list
  a session gains later. Credential evidence is never capped.
* **The console is never refused on risk.** `role-issuance`'s `neverLockOut`
  (default `sts-admin-console`; `none` for no application, since a blank
  answer is the default) excludes those applications from the three rules
  and adds two Deny step-ups (a key if the person holds one, else a second
  factor if they hold one) and a PERMIT rule, ANDed with the role condition,
  whose obligation `urn:sts:xacml:obligation:risk-alarm` makes the PEP audit
  `xacml.issuance.alarm` and warn under STS-RISK-0038. **A policy decision,
  not an `if`**: the PEP only supplies `risk-held` and reads the obligation.
  It is the one place a step-up the person cannot answer is not a refusal,
  and it is rcbj's call that a bricked cluster is worse than an alarmed
  permit. **ASVS 5.0.0 8.4.2 made it switchable, off by default (rcbj:
  "build it, but leave off by default")**: `risk.refuseProtectedHighWith-
  outStepUp` puts `refuse-protected-high` in the `urn:sts:xacml:risk-policy`
  bag the issuance PEP sends with the risk facts, and the template's
  `risk-protected-refuse` Deny (a protected application, HIGH, nothing
  held) overrides the alarm's Permit; its obligation's action is
  `refuse-unanswerable`, a refusal an older PEP reads as `refuse`, which
  this one records as STS-RISK-0058. MEDIUM keeps the alarm. A realm's own
  `role-issuance` document must be rebuilt to carry the rule. `operator-deny` went from ×50 to ×20 the same day.

**Two more found on rcbj's stack the same day.** (1) The six second-factor
finishers in `authn.ts` handed `startSession()` no application, so after a
step-up the policy was asked about `""` and the console's rules never
matched — see the comment at the gate call in `startSession()`. (2) A
sign-in that CROSSES into HIGH triggers `risk-end-sessions`, taken a moment
after the assessment is answered — after the door has started the session
the policy just permitted on that same risk. It ended that session: the
`admin` user's alarm-permitted console sign-in lost its authorization code
150 ms later. So `answerStanding()` takes, for a sign-in (`phase` user), the
ids of what the person holds IN THE SAME TICK as the assessment
(`account_state.heldBy()` → `logout.heldIds()`), and the reaction ends only
those; nothing held means nothing ended (an empty selection is a GLOBAL
logout to `terminate()`). A session re-assessment or the rescore job still
ends everything. The alarm is raised on the SESSION decision only, once per
sign-in, not on every code and token issued on it.

**UNKNOWN NEVER DENIES.** No assessment puts no attribute in the request, and
every risk rule is then inapplicable: the datasets' rule carried into the
decision.

**WHERE THE FACTS COME FROM**, in the gate's order: the caller's own
(`startSession()` hands in the assessment its door made BEFORE the session
existed); the session the caller hands the gate (`session.risk`, what the
sign-in established, with the session's own `amr`/`acr` — the authorization
endpoint, the token endpoint by the grant's `sid`, SAML 2.0 and 1.1,
WS-Federation, GNAP); otherwise the person's STANDING held in this process
(`risk.standingValidMinutes`, `/admin/caches`' `risk.standings`) — which is
all a Kerberos SERVICE ticket has, because the TGS asks synchronously, and
what a delegated WS-Trust hop reads from the store before it asks (the
requester's and, since #499, the `OnBehalfOf` / `ActAs` subject's).
**A standing held per process is a known gap**: a node that did not see the
sign-in or read the store holds none, and decides that ticket on roles.
**A standing that could not be READ is held as unread for thirty seconds**
(`UNREAD_STANDING_MS`), which refuses in product: long enough for the decision
the read was made for however slowly its door gets there, and renewed by
every read that fails; short enough that a store that is back is asked again.
A door that reads first (WS-Trust) is refused for as long as the store is
down; a Kerberos service ticket reads nothing, so after those thirty seconds it
is decided on roles, as on a node that never held the standing.

**#666 (found 2026-10-17 on 8081, two request workers): A HELD STANDING WAS
STALE, AND A PRE-AUTHORIZED CODE READ IT.** A sign-in refused on risk
(HIGH, `automated-client`) left the person HIGH in the worker that assessed
it; their next sign-in, UNSCORED, was assessed in the OTHER worker and wrote
UNSCORED to the store — so "This was me" found nothing to lower and was
right not to. The first worker went on holding HIGH for
`risk.standingValidMinutes` (720), and the wallet's token request for an
offer made on `/portal/wallet` named no session, so the gate read that
standing and refused every credential for twelve hours. Two changes:

* **A pre-authorized code is judged on the session its offer was made on.**
  `vc_offers.ts` records the offer's `sessionId` on the code;
  `oauth2.ts` passes it to the issuance check as `decided_on_session_id`
  (warmed into the session window first) — not `session_id`, so the tokens
  are not made the session's own (no `sid`, not ended with it). An offer
  made on no session, or on one that has ended, still reads the standing.
* **A change of LEVEL is a `risk-standing` change row** (the postgres
  driver's `riskUpsertSubject()`, from `RETURNING previous_level`), and
  `persistence.js`'s applier calls `noteStandingMoved()`: the standing this
  process holds is dropped at once and read back from the store
  (`loadStanding()`). `standingNames` maps realm and `sub` to the held key,
  since the row names the `sub` and the standing is held by name. Only a
  change of level is recorded, and not a person's first standing, so a
  sign-in that leaves the level alone writes nothing more. A row that cannot
  be recorded is `STS-RISK-0054`; the standing is still written. On the
  memory store there is nothing to announce: processes do not share it.

`tests/portal_wallet.js` 2f, 3b, 3c and `tests/risk_decisions.js` D3, D4.

**WS-TRUST AND THE KDC DECIDE AT THE DOOR (#499, rcbj's decision 2,
2026-10-06).** Until then both decided on the STANDING an earlier sign-in
left — WS-Trust read it from the store, then assessed the sign-in after its
session — so a refused attempt started no session, was never assessed, and
the person stayed at MEDIUM for `risk.standingValidMinutes` (720) however
their score would have moved. Now:

* **WS-Trust** (`wstrust.ts`'s `doorAssessment()`): an Issue or a Renew that
  delegates nothing is AUTHENTICATED by the route before the exchange, then
  `authn.assessSignIn()`, and `handleRst()` is handed the authentication
  (never verified twice: a refused password would count twice) and asks the
  gate with that assessment's facts; the decision is written onto the
  assessment, and the session takes it as `detail.risk`. A delegated request,
  a Validate and a Cancel are as they were.
* **The KDC**: once an AS-REQ's pre-authentication verified,
  `principals.decideSignIn()` asks the key source (`krb5_person_keys.ts`'s
  `decideSignIn()`), which assesses the sign-in (the address is the KDC's
  ambient audit source), RECORDS it — so the TGS-REQs after it decide on it
  — and asks the gate with no application, so only a Deny about risk
  refuses: `KDC_ERR_POLICY` with `STS-RISK-0016` / `0017`. An OTP meets a
  second-factor step-up, a hardware PKINIT key a security-key one. (No new
  require reached the parent project's COPY set, owed until #1280.)

The evidence signals refuse exactly as before: they are in the assessment the
door now decides on. `tests/risk_decisions.js` M1–M3 hold both doors: a
MEDIUM attempt refused and the next one ASSESSED AGAIN, and the person let
through at the default line. **The TLS stack is not one of those recoveries
(#1389).** The assessment does not move `ja4` when the sign-in has no
session yet. `settle()` counts it when the exchange succeeds, from the
process-local map when the outcome carries no assessment object (the KDC,
WS-Trust's door) and from `tlsPending` on the object otherwise. A refused
attempt leaves the stack unseen, so the next attempt from the same browser
is still `new-tls-stack`. The KDC's eText and WS-Trust's fault stay the
generic refusal.

**THE GATE'S TWO SHORTCUTS WAIVE THE ROLE QUESTION ONLY.** No application
named, or `roles.enforceIssuance` off, used to answer "allowed" without
asking; with risk facts the policy is asked with `rolesWaived`, and only a
Deny about risk refuses. Either shortcut would otherwise be a way round every
risk decision.

**THE DOORS.** Each door that authenticates a person calls
`authn.assessSignIn()` after the credential verifies and before
`startSession()`:

| Door | A step-up |
|---|---|
| the sign-in screen (`finishPasswordSignIn()`) | asked for there, as a configured second factor is; the assessment rides on the step and the finisher's session is decided on it again with both factors |
| the wallet door (`beginSecondFactorAfterWallet()`) | asked for after the presentation |
| `/oauth2/authorize` on an existing session | sends the person to re-authenticate with the factor demanded, RFC 9470's road |
| SPNEGO, federation's ACS, WS-Trust, the token endpoint, the KDC | cannot ask: refused, unless the event already meets it (a ticket or an assertion claiming `mfa`) |
| `GET /tls/sign-in` | not assessed before its session — it runs inside a realm switch an await could lose — so it is decided on the person's standing and assessed after, as in P2 |

**A STEP-UP NEVER ENROLS.** A person holding nothing that answers the demand
is refused (STS-RISK-0018), because an elevated risk suspects exactly the
password-holder who would enrol their own authenticator.

**A CLIENT IS TOLD NOTHING.** The PEP's refusal sentence is "Authentication
failed." or "A stronger authentication is required." — issuance sites put
`why` in an error_description, a SOAP fault or a SAML status — and the level,
the signals and the assessment are on the audit row (STS-RISK-0016, -0017).
**The sign-in screen is the exception (#1389).** When this service already
accepted the password, or verified a wallet or a partner, and then its own
policy refused (`STS-RISK-0016`, `-0017`, `-0018`), the screen says the
credential was accepted and the sign-in was refused by policy. It does not
name the level or a signal. `refusedSession()`, `finishPasswordSignIn()`,
the wallet's refuse and federation's holding-neither use the two catalog
keys. A protocol client — the password grant, a WS-Trust fault, the KDC's
eText — keeps the generic sentence.

**WHAT WAS DECIDED is written back onto the assessment** (`settle()`): the
decision (`permit`, `step-up`, `refuse`, `observe:<action>`), the policy, the
refusal's code and the session it became. An assessment made after the
session (a door that assessed nothing) keeps `observe`.

**A REALM OVERRIDE WRITTEN BEFORE P3 READS NO RISK ATTRIBUTE** and decides
nothing on risk; `issuancePolicyState()` says so on the console rather than
rewriting the operator's document.

## A CHANGE OF RISK IS ANSWERED BY POLICY TOO (P4, 2026-09-22)

**The reactions are rules**, for P3's reason: ending somebody's access is an
authorization decision. When an assessment moves a person's standing
(`sts_risk_subjects`) to a new level, `risk_engine.ts`'s `respond()` asks
the built-in **`risk-response`** policy (`xacml/xacml_risk_pep.ts`,
`xacml.riskResponsePolicy`) — ONCE PER REACTION, the action-id naming it
(`RISK_RESPONSE` in `xacml_templates.ts`) and a Permit meaning do it:
`risk-announce` (CAEP risk-level-change, `ssf.ts`'s `riskAutoEmit()`),
`risk-end-sessions` (`account_state.endEverything()`),
`risk-credential-compromise` (RISC, `account_signals.ts`) and `risk-disable`
(`account_state.setDisabled()`, RISC reason `hijacking`). **Not one question
with a list of obligations**: a combining algorithm that stops at its first
Permit returns that rule's obligations only, and a reaction dropped by the
combining is the worst way for this to fail.

**The built-in document** announces every change but a person's first LOW
(every new person's second sign-in), ends everything on crossing into HIGH,
tells RISC on crossing into HIGH with a credential signal
(`credentialSignals`, default `account-failures`), and **builds no disable
rule** unless `disableFromScore` is given: a reaction an attacker can aim at
somebody else is the operator's decision.

**ONCE PER ASSESSMENT**: `claimAction()` records, per reaction, the
assessment it was last taken for (`sts_risk_subjects.actions`; a
conditional UPDATE on postgres), so a retry or a second node answering the
same change takes nothing. (A change that is owed is claimed on its own
entry, below, and noted in the same place.) **Development announces and observes the rest**
(`enforced()`), one `risk.response` audit row either way.

**A CHANGE IS OWED ITS REACTIONS UNTIL IT IS ANSWERED.** `moveStanding()`
writes a level that moved together with what it owes, in one transaction:
`actions.owed.<LEVEL>` on the standing's row, stepped through by
`persistence/risk_owed.js` on the locked row, the same functions for
PostgreSQL, MariaDB and the memory store. What a maintainer needs:

* **The level it moved from is the row's own**, read under its lock and not
  by a read before the write, so two sign-ins at once see one change.
* **It stays owed where the answer could not be had**: the policy does not
  load or its evaluation throws or is Indeterminate (an Indeterminate{D}
  could not have been a Permit, so it refuses; a DISABLED policy is an
  answer, nothing), a reaction could not be claimed, what the person held
  could not be listed, or `ca_service.reevaluate()` answered `undecided`.
  Each is `STS-RISK-0020` or `STS-CA-0002` on a log line.
* **It is answered again** at the person's next standing, whatever level
  that is, and by the cluster job `risk.owed-reactions`. The job is the one
  caller of `owedAfter()`, which reads the table: no request may.
* **For its first ten seconds it is left to the first attempt**
  (`beingAnswered()`), by a standing and by the job alike. That attempt alone
  has the ids of what was held before the sign-in (below), and another that
  claimed from it in the same moment would end the session just permitted.
* **Each reaction is claimed once**, by one caller of every node. A reaction
  claimed and FAILED (`STS-RISK-0021`) is not tried again, nor is one whose
  process stopped between the claim and the act: trying twice could take it
  twice. Conditional access is asked again until it can say; what it does
  twice it does to a person who holds nothing.
* **What a sign-in's change ends is what began before it.** The first
  attempt has the ids (#226). They are not written down, because a session's
  handle is its bearer's secret; a later attempt goes by when each thing
  began (`logout.heldIds(key, before)`). That is kept to the second for a
  session, so one begun in the same second is ended too, the side to err on.
* **The shape is shared with the Rust service** (#444), which reads and
  writes the same rows. A member is added in both or in neither.
* The policy may have changed by the time it is asked again, and the policy
  in force then decides.

`tests/risk_owed_reactions.js`, `tests/risk_response.js` K and
`tests/protocol/sts_risk_owed_reactions.js`.

**A reaction happens only where somebody proved the password**: a sign-in is
assessed after its credential verified, so an attacker who knows a name and
not the password cannot end its owner's sessions by signing in badly.

**CONTINUOUS EVALUATION.** `authn.ts`'s `sessionOf()` compares every
presented session with the authentication it rests on — the device FAMILY
(`familyOf()`: browser and OS without versions, carried on `session.risk`),
the JA4 and the /24 or /48 — and on a change assesses it again in the
background, `phase: 'session'`: scored against the history and NOT counted
into it, since a replayed cookie's context is not where the person signs
in. The answer becomes `session.risk` (`adoptSessionRisk()`). A context is
assessed once (`riskDriftKey`). A browser updating itself is not a new
device; that was the first false positive the test found.

**THE `risk.rescore` JOB** (`risk.rescoreEveryS`, a cluster job) re-checks
every live session against the lists and the failure history and RAISES one
that gained a signal (`rescoreSession()`, `phase: 'rescore'`) — never lowers
it: a list that rotated an address out is not a reason to trust a session
more than its sign-in did. A session that already holds
`authenticator-compromised` or `compromised-device` with a score still under
the HIGH line is raised by the same floor; one already at the line, with
nothing else fresh, is left unwritten. The device and the model cannot move
without a request, which is continuous evaluation's business.

## A SUCCESSFUL UNUSUAL SIGN-IN IS TOLD TO THE PERSON (#2162, 2026-11-24)

ASVS 5.0.0 6.3.5. **Not a reaction of the risk-response policy, and that is
deliberate**: a reaction decides about somebody's access (rcbj's rule that
authorization is XACML policy), and telling a person what happened on their
own account decides nothing. So it is the engine's own step, with three
settings of the mail channel's (`mail.signInAlerts`, `mail.signInAlertLevel`,
`mail.signInAlertWindowS`), and it is asked on every SUCCESSFUL sign-in, not
on a change of standing: a person who is MEDIUM every time is told of each
new kind, which a level change would not see.

- **WHAT IS UNUSUAL** is `ALERT_KINDS` over the signals (`new-device` and
  `unregistered-device`, the three address lists, `account-failures`), plus
  `new-country` — not a signal, it moves no score — where the person has
  `risk.minimumHistory` and the country's count in their own history is 0,
  plus `unusual` for MEDIUM or above with none of those
  (`alertKindsOf()`). They ride on the assessment as `alerts`, enumerable,
  because the answer may cross `pendingMfa`; `amend()` recomputes them.
- **A NEW COUNTRY AND A TOR EXIT IGNORE THE LINE** (ASVS 5.0.0 6.3.5,
  rcbj 2026-11-30: "send an alert for new countries or a new Tor exit").
  `anyLevelKindsOf()` names them from the same facts — `new-country`, and
  `anonymiser` only for the `tor-exit` signal, never the reputation or deny
  lists — as `alertsAnyLevel` beside `alerts`. Below the line `signedIn()`
  tells those alone, LOW and UNSCORED included; at or above it, every kind.
  An assessment carrying no `alertsAnyLevel` (a step persisted before it
  existed) is told as it was. "New" for a Tor exit is the outbox's window,
  as for every kind: no second detector and no store of its own.
- **A REFUSED SECOND FACTOR** is not this directory's: `authn.ts`'s
  `noteSecondFactorRefused()` asks `mail_uses.ts`'s `secondFactorRefused()`
  (`authn/CLAUDE.md`).
- **WHEN IT SUCCEEDED** is two places, one per kind of door: `settle()` when
  the session's start hands the assessment and the username in (a door
  that assessed before the session), and the end of `assessNow()` when the
  input names a session (`assessRisk()`, a door that assessed after it).
  `signedIn()` holds the level line and leaves out `phase: 'session'`.
- **ONCE PER WINDOW PER KIND** is the mail outbox's: `mail.ts`'s
  `dedupWindowS` and `dedupAlso`, and `queuedWithin()`, so a message about
  two kinds is found by either later, cluster-wide. No store of this
  directory's own and no timer.
- **A RUN OF REFUSED PASSWORDS** is `risk_failures.ts`'s `noteRun()`, after
  each row is recorded: the subject's refusals in `security.rateLimitWindowS`
  counted from this register, told when they reach
  `security.rateLimitPerIdentity` — the limiter's numbers — and at most once
  in `mail.signInAlertWindowS`. Counted only while the alerts could be sent.

**Impossible journeys are not detected.** A listed assessment carries no
coordinates (`riskListAssessments()`), and a country change is what
`new-country` already tells. `tests/sign_in_alert_mail.js`.

## THE FIDO METADATA (P5, 2026-09-22)

**Since #105 (2026-09-23) it is also WebAuthn's trust source**, and two things
here changed for it rather than a second MDS client being written:

* **`lookupAuthenticatorBy(kind, key)`** finds a model by AAGUID, AAID or
  attestation key identifier (`acki`, how a fido-u2f authenticator is found),
  and the row's `metadataStatement` — kept whole but for its icon since P5 —
  carries the `attestationRootCertificates` the attestation chain must reach.
  The postgres driver's `riskLookupFido()` returns the statement too; the
  memory store always did.
* **`risk.mds-refresh`**, a cluster scheduler job, downloads the BLOB from
  `risk.mdsUrl` through `federation_http.fetchPublished()` (with `maxBytes`,
  `risk.mdsMaxBytes`: a BLOB is megabytes) daily, hourly once the active one is
  past its nextUpdate, and hands it to `importVersion()` — the recorded
  acceptance and every check below apply unchanged. A published serial not
  above the active one is not imported (the ordinary day, and not a rollback
  worth an audit row); a download that fails is `STS-RISK-0027`.
  `mdsState()` / `mdsSnapshot()` report the active BLOB to `/admin/webauthn`.
* **`describeAuthenticator(input)`** (#1080) is the administrator's lookup —
  Monitoring → Risk's *Look up an authenticator*, `GET /admin-api/risk
  ?authenticator=`, answered as the view's `authenticatorLookup`. The two
  lookups above answer null for four reasons, right for something that
  decides; this one tells the kind by the key's shape (UUID, `XXXX#XXXX`,
  forty hex digits), says WHY in a token the page translates (`not-a-key`,
  `all-zero`, `no-blob`, `not-listed`, `unreadable`), and **asks a stale
  BLOB too, saying `stale`** — an administrator asking what the loaded data
  says is not deciding on it. Nothing that decides reads it.
  `tests/risk_mds.js` L0–L5.

`authn/webauthn_attestation.ts` refuses a registration from a model this data
calls compromised (`STS-AUTHN-0237`) — the same `compromised` flag the scorer
reads.

`fido.mds3` is a dataset like the others — imported by `importVersion()`
from the loader, the directory or an upload, under a recorded acceptance of
`fido-mds3`'s terms — with its own path, `importMds()`, because it is one
signed document rather than lines, and MDS3 section 3.1.8 says what must be
true of it before a byte is kept:

* **Signature and chain**: `pki.verifyFidoMdsBlob()` — the header's `x5c`
  to the FIDO root with `verifyPathToAnchors()`, the signature with
  `crypto.verifyCompactJws()` and an algorithm list named here. **The root is
  not shipped**: with `risk.mdsTrustAnchors` empty it is GlobalSign Root CA -
  R3 out of node's `tls.rootCertificates`, by name. A chain and signature
  check belongs in `pki.js` and `crypto.js` (rcbj's rule of 2026-09-21), and
  that is where it is.
* **Revocation**: `revocation_status.verdictFor()` on the chain, fetching
  its CRLs, under the mode's revocation policy — the same question a
  presented chain is asked. In the loader it is the loader that dials; on an
  upload it is the service, as for any presented chain.
* **Rollback**: the serial `no` must exceed every BLOB already processed
  (`parameters.mdsNo`), or STS-RISK-0024.
* **The signature override** (2026-09-26, rcbj: FIDO published a BLOB
  whose signature does not verify): `overrideSignature` on an UPLOAD, the
  console's checkbox and the API's query field, never the download job.
  `pki.verifyFidoMdsBlob()` lets through exactly the anchor, path and
  signature failures, reading the payload unverified; the JWS shape, the
  `x5c` and the payload's shape are still required. Revocation is skipped
  (an unverified chain has none worth asking), the rollback check is not.
  The version is `verification: overridden` with `signatureOverride` and
  `signatureOverrideBy` in its parameters, and the audit row and a warning
  carry STS-RISK-0043. Any other dataset asking for it is STS-RISK-0001.
  `tests/risk_mds.js` J. **A verified chain whose revocation status cannot be
  established is overridden too** (the reason says so); a chain the verdict
  calls REVOKED is refused whatever the override says (K3, K4).
* **The revocation walk is handed the VERIFIED PATH, anchor included**
  (`verifyFidoMdsBlob()`'s `chainPems`, 2026-09-26), not the `x5c`. FIDO's
  `x5c` ends below GlobalSign Root CA - R3, so the walk found the top
  certificate's issuer "neither held here nor in the chain that was
  presented", and under hard-fail every genuine BLOB was refused
  (STS-RISK-0023). `tests/risk_mds.js` K1, K2 shape the `x5c` as FIDO does.
* **The latest only** (`latestOnly`, FIDO's terms): activating a BLOB
  deletes every older version's rows at once; the version rows stay as the
  record. The shrink check does not apply — the signature is the integrity
  check, and a BLOB may legitimately list fewer models.
* **Stale** past its own `nextUpdate` plus `risk.mdsStaleGraceDays`.

The rows (`sts_risk_fido_authenticators`, from schema 7) are one per key a
model is listed under — AAGUID, AAID, attestation key identifier — with the
status reports, the latest status by date, the certification level, and
**`compromised` if any report ever said REVOKED, USER_VERIFICATION_BYPASS or
one of the three KEY_COMPROMISE statuses** (a later "update available" does
not recall a key the model already leaked). The metadata statement is kept
without its icon.

**Scored**: `lookupAuthenticator()` by the AAGUID the WebAuthn ceremony
recorded on the event; a compromised model is `authenticator-compromised`
(×50 — HIGH on its own). The floor, not the factor alone, is what makes it
HIGH once a model score is below 0.2 (`floored()`, after the factor product
and after the known-context cap). The assessment records the BLOB's version
and the model's certification level. The rescore job checks a live session's
key the same way, so a BLOB that newly reports a model reaches the sessions
resting on it, including one whose stored score times 50 stays under that
line. `risk-response`'s default `credentialSignals` include it, and
RISC `credential-compromise` then names a FIDO credential. An unlisted
model, and the all-zero AAGUID of an authenticator that attests nothing, are
unknown and decide nothing.

## THE REGISTERED DEVICE (#164 phase 5, 2026-09-26)

rcbj's decision 4 on #164: "full integration with risk scoring". The device
register (`common/devices.ts`) is a second source of facts about a sign-in,
beside the datasets, and it enters the engine the way everything else does —
as SIGNALS on the score — so nothing here decides on it either.

**THE FACT ARRIVES WITH THE SIGN-IN.** `authn.assessSignIn()` recognises the
device (`device_recognition.recognize()`, through `registeredDeviceFor()`)
BEFORE it asks the engine, and hands it in as `registeredDevice`; a door that
assesses after the session hands in the event's. The recognition is
remembered on the request, so the event built a moment later is the same
answer and the device's last use moves once. A certificate on the
connection is scored at every door, and a door that assesses after its
credential (federation, SPNEGO, a session started directly) scores whatever
it recognised.

**A DOOR THAT ASSESSES BEFORE A WEBAUTHN CEREMONY IS AMENDED AFTER IT (#259,
2026-10-07, rcbj's option 3).** The sign-in screen assesses BEFORE its own
ceremony (P3's order — the assessment decides whether to ask for one), and so
do the wallet and the emailed first factor before a key as their second. Until
#259 a linked platform credential presented THERE was on the session's
event, and so in the policy, the acr and the token claims (phase 6), and NOT
in that sign-in's score: a person signing in from their own registered device
could be `unregistered-device`, and the lowering factors never applied. Now:

* **The door says so**: `assessSignIn({ deviceAwaited: true })`. The
  assessment holds back the one thing the device decides in the history — the
  `device-id` feature — and its device level, and carries `deviceAwaited`
  (the fingerprint and whether there was history enough) on the answer. It
  is an ordinary field because the answer crosses `pendingMfa`, a persisted,
  replicated step, and it is set after the row is written, so no store
  keeps it.
* **The session's start amends it** (`authn.startSessionHere()`, the funnel
  every finisher reaches), with the device that authentication recognises —
  the event's recognition — BEFORE the issuance policy is asked, so the
  decision, the session's risk and Monitoring → Risk read one answer.
  `RiskEngine.amend()` asks only the device's signals again
  (`deviceSignals()`, the function `assessNow()` uses; `DEVICE_SIGNALS` is
  what it takes off first), takes off `new-device` where the device is the
  person's own, and re-makes the score from the model's own score with the
  known-context cap, the floor under a compromising signal and the UNSCORED
  rule as `assessNow()` applies them. It
  never ADDS `new-device`: the fingerprint was looked up when the sign-in
  was assessed.
* **One assessment, one history move.** The amendment rewrites the SAME row
  (`store.amendAssessment()`, `riskAmendAssessment()` in postgres) and counts
  only the held-back `device-id` — `registered:<id>` for the person's own
  device, the fingerprint otherwise. The total, the address, the browser,
  the credential and the failures were counted once, by the assessment. The
  TLS stack was not, when the assessment had no session yet (#1389): it is
  still pending, and `settle()` counts it on success. `amend()` recomputes
  `tlsOnly` before the standing is held, so a device signal that arrived
  here is no longer tls-only. The memory amendment copies the flag. The
  database amendment writes signals, score and level only, and
  `loadStanding()` works the fact out again. An assessment never amended (a
  sign-in refused before its session) counts no device, and a refusal that
  settles counts no TLS stack either.
* **A change of level is a change**: the standing is set to the amended
  level, and the risk-response policy is asked about the move from the
  assessed level, its reactions claimed under `<id>:device` — the assessed
  level's reactions were claimed under the id, and would otherwise refuse
  the amended level's as already taken. The person's own device takes the
  amended level. A write that fails is `STS-RISK-0047`; the session stands
  on the amended answer.
* **Synchronous**, because the policy is asked about it in the same tick;
  the writes are not awaited, as `settle()`'s are not.

`tests/device_risk.js` I holds it.

| Signal | Factor | When |
|---|---|---|
| `compromised-device` | ×50 | the recognised device is marked compromised — HIGH on its own, as `authenticator-compromised` is. The floor, not the factor alone, is what makes it HIGH once a model score is below 0.2 |
| `non-compliant-device` | ×3 | the recognised device is `not-compliant` (evidence: not held back for history) |
| `unregistered-device` | ×2 | no device of the PERSON'S OWN was recognised — none, or somebody else's — and they have registered one (`devices.holdsAny()`, an index lookup) or `devices.expectRegistered` is on; waits for `risk.minimumHistory` |
| `compliant-attested-device` | ×0.5 | their own device, compliant, attested |
| `compliant-device` | ×0.8 | their own device, compliant, self-asserted |

**THE SCOPE OF `unregistered-device` IS THE ARGUMENT.** In a realm where
nobody has registered anything it would fire on every sign-in and move
every score by the same factor — calibration noise, not evidence. So it is
about people who registered a device, or a realm that says it expects
everybody to; and it is an ABSENCE, which is why it waits for history as
`new-device` does (a device owner's second sign-in from a laptop would
otherwise be MEDIUM and asked for a second factor on this alone).

**THE LOWERING FACTORS NEEDED NO NEW MACHINERY**: the score is a likelihood
ratio times the evaluators' factors, and `operator-allow` (×0.2) already
lowered it. Two rules keep them honest: a lowering factor alone never makes
an UNSCORED sign-in scored (`LOWERING_ONLY`), and a compromised device is
never "compliant".

**THE DEVICE FEATURE.** Where the person's own registered device proved the
sign-in, the history's `device-id` feature (`device` until #506, above) is
`registered:<id>` rather than the browser fingerprint (P6), and it is never `new-device`: its key was proven
theirs at enrolment, which is stronger than any history. `riskOf()` carries
the id as `device.registered`. Somebody else's device changes nothing about
the fingerprint path.

**THE DEVICE'S OWN LEVEL** (`setDeviceLevel()`): after a sign-in (phase
`user`) the person's own device proved, the device takes THAT SIGN-IN'S
LEVEL through `devices.setRiskLevel(…, { source: 'risk' })`, which sends
CAEP risk-level-change with principal DEVICE only when the level moves. The
same level, not a score of its own: the model is one ratio over the whole
context and nothing in it says which part is the device's; the latest
sign-in the device proved is the best evidence there is about what is
happening on it. UNSCORED sets nothing; a compromised device's HIGH is held
by `setRiskLevel()` itself; a live session's re-assessment sets nothing; a
device that is somebody else's is not moved by this person. A register that
will not store it is STS-DEVICE-0036, and the sign-in stands.

**`assess()` HAS THREE ANSWERS (2026-12-29)**: the assessment; null, when
nobody asked for one (no subject, `risk.assessSignIns` off); and
`{ unread: true }`, when the store or a dataset could not be read, which the
issuance gate takes as a policy fault (STS-XACML-0363 in product). One that
was made and could not be RECORDED is answered with its score. `unread` is
never kept on a session.

Monitoring → Risk draws the device beside the browser on every assessment
(the model row's `device`, which is a JSON value in both stores, so no
column moved); Monitoring → Devices draws the levels. `tests/device_risk.js`
holds all of it.

## WHAT THE PERSON SAYS ABOUT A SIGN-IN (P6, 2026-09-22)

`/portal/sign-ins` (`portal/portal_sign_ins.ts`) lists a person's own
assessments of thirty days, and `risk_engine.ts`'s `feedback()` records what
they say about one — once, and only about their own (schema 9's
`sts_risk_assessments.feedback`, `feedback_at`):

* **"This wasn't me" is taken at its word**: the standing goes to HIGH with
  `reported-not-me`, and the change is answered by the risk-response policy —
  everything the person holds ended (this session included), RISC told the
  credential is compromised (`reported-not-me` is in the default
  `credentialSignals`). Anybody who can sign in as the person can say it,
  and the worst it does is what should happen to anybody holding the
  password.
* **"This was me" vouches only from somewhere trusted**: it lowers the
  standing to LOW only when said from ANOTHER session that is itself LOW or
  unscored. From the flagged session it is recorded — calibration reads it —
  and moves nothing, or a hijacked session could talk itself back to LOW.

Monitoring → Risk shows each answer beside its assessment.

## MONITORING → RISK SCORING (2026-09-22)

rcbj asked for "a Monitoring → Risk Scoring page that includes metrics about
the risk scoring system". It is `/admin/risk-scoring`, drawn by
`admin-ui/risk_admin.ts` beside `/admin/risk`, and returned as JSON by
`GET /admin-api/risk/metrics`.

**It shows two kinds of number, and the page keeps them apart.**

* **Counts over a window**: the assessments by level, door, decision,
  phase, country, score band, signal and feedback, a series per bucket,
  and the standings. These are rows, so the STORE counts them:
  `risk_store.assessmentMetrics()` and `subjectLevels()`. On postgres the
  driver groups them with GROUP BY, and on the memory store they are counted
  in process. Both hand back the same grouped rows to `metricsOf()`, so the
  two stores cannot answer in different shapes.
* **Counts this process keeps**: things that are not rows (the time to
  assess, a failed assessment, the reactions taken, the rescore runs, the
  breached-password screening). The engine's `tally` and
  `breached_passwords`' own counts hold them for THIS process since it
  started. They are the one per-process part of the page, and the page says
  so.

The score bands are decades around the level thresholds (see
*Calibration*, below). `RiskStore.bandOf()` spells them in TypeScript, and
the driver spells them again in SQL. The 2026-09-22 probes ran a throwaway
postgres and the driver against `tests/risk_metrics.js`'s rows, the
calibration rows included, and gave the same answers from both stores.

## CALIBRATION (2026-09-22)

rcbj asked for the factors to be calibrated. **Nothing can be calibrated
without real sign-ins**, so what was built is the means:

* **The report**: `RiskEngine.calibrate()`, on Monitoring → Risk Scoring
  and in `/admin-api/risk/metrics`.
  - Thresholds come from the window's own score quantiles:
    `percentile_disc` on postgres, and the same index rule in memory.
  - A factor's suggestion is the current factor scaled by its signal's
    "not me" rate against the baseline, where the rates come from the
    answers on `/portal/sign-ins`.
  - Below 100 assessments no threshold is suggested, and below 20 answers
    for a signal no factor is (constants in the engine, both stated on the
    page).
  - `reported-not-me` is left out, because it is the answer rather than
    evidence for one.
* **The knob**: `risk.signalFactors`, per realm, read by `factors()` at
  every scoring site: the evaluators, the live-session re-check and the
  report itself. That makes the report's suggestion the value it
  measures from.

**The answers are a biased sample**, since a flagged sign-in is likelier to
be asked about. The report says so, and it never applies itself.

**The score bands were wrong in the first version of the page.** They were
decades up to "≥ 1", as though the thresholds were fractions of 1. The
score is a likelihood ratio, and MEDIUM and HIGH begin at 1 and 10, so
everything MEDIUM or worse fell into one band. They now run from below 0.01
to 100 and over, and those two thresholds are edges.

## A REALM ADMINISTRATOR ON THE RISK PAGES (2026-09-22)

Both pages were service pages until rcbj asked for "realm admins see
/admin/risk". **Most of what they show is a realm's**:

* the assessments;
* the standings;
* the refused passwords;
* the operator allow and deny lists, whose rows carry the realm.

So they are realm pages now, **with the service's parts cut out in two
places that agree**:

* **The gate**: `admin_scope.ts`'s `/admin/risk` action rule refuses a
  provider's terms, any dataset but a per-realm one, and a list of another
  realm. Its read rule refuses `?realm=` naming another realm.
* **The page**: `risk_admin.ts`'s `realmOnly` view drops the service's
  datasets, providers and acceptances (the acceptances name service
  administrators). The page drops the settings, all `risk.` rows and so all
  service-only, and the scoring page drops `process`, since this process's
  counts are every realm's.

**The data credits stay**, because DB-IP's licence asks for them on any page
that displays its results.

**The unnamed realm is the one the page is drawn in** (`realms.currentId()`),
which it was not before: `realmOf()` answered `default`, and that was right
only while nobody but a service administrator in the default realm saw the
page.

## A PERSON'S RISK ON THEIR USER PAGE (2026-09-22)

rcbj asked for it "large and colorful": `admin.ts`'s `riskBadge()` opens
the Directory → Users page of a person with their standing, in the level's
colour. **The standing is read before the page is drawn**, by
`admin_views.riskFor(req.query)`, which both the console's route and
`/admin-api/users` await and hand to the view as an argument: the user
views are synchronous and the standing is a row in a store that is not.
**It is an argument, not a field on the request**, because
`tests/admin_actions_layer.js` holds that a view reads nothing off the
request but its query — the first version hung it on `req` and failed that. `engine.standingFor()` never rejects;
a store that cannot answer draws the grey UNKNOWN badge, the same as a
person never assessed, because the page must still open.

## BREACHED PASSWORDS (P6, 2026-09-22)

rcbj chose the **range API** over a filter built from the downloadable
corpus (whose terms were the open question): `common/breached_passwords.ts`
sends the first five characters of the password's SHA-1
(`crypto.pwnedPasswordDigest()`) to `risk.breachApiUrl` through
`federation_http.fetchPublished()`, matches the suffix itself, and caches the
answer per prefix. It is in `common/` because every password door reaches
it, and it is a password rule (NIST SP 800-63B 3.1.1.2) before it is a risk
signal.

**THE DOORS STAY SYNCHRONOUS**: `screen()` is awaited at each door and
leaves a VERDICT for a few minutes; `credentials.preparePassword()` —
synchronous, and inside LDAP's atomic modify — reads it with `verdictOf()`
and refuses a breached password (STS-AUTHN-0222). The doors: the portal's
three (activation, reset, change), the forced change at sign-in, the console
and `/admin-api` users routes (`screenAll()` before `runClaimed()`), a typed
keytab-reset password, and LDAP add/modify (`screenedThen()` wraps the two
handlers, which are now `ldapAddNow()` / `ldapModifyNow()`). A door that
did not screen sets the password and is named in the log (STS-AUTHN-0223);
an API that did not answer sets it too (STS-AUTHN-0224). **Product mode
only**, and **OFF in every test run**: `tests/run.js` and
`docker-compose-run-tests.yml` default it off so no run dials the internet;
`tests/breached_passwords.js` turns it on with the API stubbed.

**THE BUNDLED LIST, AND FAILING CLOSED (#3040, rcbj's decision of
2026-12-19, ASVS 5.0.0 6.2.4 and 16.5.3).** Until then an air-gapped
deployment, or an outage, screened nothing. Now `listed()` checks the ten
thousand most common passwords (the second shipped exception above), in
lower case, from a set read once per process; `screen()` refuses a listed
one without asking, and `preparePassword()` asks `listed()` itself, so even
a door that did not screen refuses one — both under STS-AUTHN-0222, because
it is the same refusal: the password is on a list people guess from. An
unanswered API now leaves an `unanswered` verdict rather than none, so
`preparePassword()` tells an outage from a door that never screened
(STS-AUTHN-0223), and `risk.breachCheckFailClosed` — OFF by default in every
mode — turns that verdict into a refusal saying to try again
(STS-AUTHN-0646). A list that cannot be read is STS-AUTHN-0647 and leaves the
API to screen alone. **A second list since #3635** holds the ten thousand most
common of 12 characters or more, product's minimum length
(`common_passwords_long.txt`; `common/breached_passwords.ts` says how it was
drawn); `listed()` reads the two as one set.

At sign-in (`risk.breachCheckAtSignIn`), a verified password that is
breached sets `pwdReset`, and the existing change step asks for a new one,
saying why. **Since #231 it also sends RISC `credential-compromise`
(`password`) and `account-credential-change-required`**, once per demand —
not again while `pwdReset` still stands (`ssf/CLAUDE.md`).

**#237's side finding — "`resetPersonKeytab` ignores the screen's result" —
is not a defect**: like every door, it awaits `screen()` for the verdict
`preparePassword()` then reads, so a listed password is refused
STS-AUTHN-0222 before anything changes. `tests/kerberos_person_keytab.js`
now shows it with the API stubbed.

## TWO SIGNALS FROM OUTSIDE A SIGN-IN'S OWN EVIDENCE (#231, 2026-09-26)

* **A CLONED SECURITY KEY is `authenticator-compromised`.** A key whose
  signature counter went backwards, every other check passing (WebAuthn
  Level 3 section 6.1.1), is refused where it always was; since #231
  `credentials.noteKeyCloned()` also calls
  `RiskEngine.noteAuthenticatorCompromise()`, which does what
  `feedback()`'s "this wasn't me" does — the standing to HIGH at once, the
  change answered by the `risk-response` policy — with the signal the FIDO
  metadata already used for a compromised model. A standing that cannot be
  recorded is STS-RISK-0044; the RISC event is sent regardless. **One key,
  one SET (#294):** the direct event is kept so that it does not depend on
  the policy, and the change it hands the engine says so
  (`compromiseAnnounced`); where the policy is installed and enforced,
  `respond()` still CLAIMS its `risk-credential-compromise` reaction and
  records it as *already sent by its detector* (the `alreadySent` list and
  the audit row) instead of sending the same event about the same key
  again. The fact travels on the change rather than being looked up in a
  window or a store, because the detector and the reaction are one call
  chain in one process: there is no interval to choose, and nothing for
  another node to disagree with, while the claim still makes the reaction
  once per assessment for the cluster. The same signal from the FIDO
  metadata (a model reported compromised) carries no such fact, and the
  policy tells receivers as before. `tests/risk_response.js` J.
* **A REPLAYED ONE-TIME CODE is `totp-replay` (×2)**, rcbj's decision on
  #231: RFC 6238 section 5.2 refuses it (STS-AUTHN-0106), and it says too
  little to be a Security Event Token — a person who pressed submit twice
  looks exactly like one replaying an observed code. `credentials.ts`
  records it in the FAILURES register under its own door
  (`risk_failures.TOTP_REPLAY_DOOR`, 'a replayed one-time code', code
  STS-AUTHN-0106), which already keeps a row per person and network,
  sealed where it can be and purged by its job; the engine counts rows
  under that door within the hour as `totp-replay` at the next assessment
  and at the `risk.rescore` job, and **leaves them out of
  `account-failures` and `network-failures`** (`excludeDoor`, in memory
  and in the postgres query alike), because the code was RIGHT. Monitoring
  → Risk's failures list shows the rows under that door name.

## CONSUMER AND SOCIAL PROVIDERS (#565, 2026-10-19)

rcbj's risk decisions on #565. The federation side is
`../federation/CLAUDE.md`, *CONSUMER AND SOCIAL PROVIDERS*.

* **`new-federated-provider` (×2)** fires on a person's first sign-in
  through a federation relationship they never used, once there is history
  enough (`risk.minimumHistory`), as `new-device` does. Every federated
  sign-in's credential is `{ kind: 'federation', id: <relationship id> }`, so
  the credential feature already counts it; nothing new is stored.
* **`network-signups` (×3)** counts accounts federated sign-ins from one
  prefix created in the hour, against `risk.networkSignupThreshold` (10). The
  rows are in the FAILURES register under their own door
  (`FEDERATED_SIGNUP_DOOR`, code `STS-RISK-0050`), sealed and purged as every
  row there. The password signals leave that door out (`NOT_PASSWORD_DOORS`:
  `excludeDoor` takes a list now, in both stores). It is an ADDRESS signal:
  capped in a known context, and not counted for an allow-listed network
  (#311's rule).
* **`federated-provider-weight`** is the operator's factor on one
  relationship, `federation:<id>=<factor>` in `risk.signalFactors`
  (`factors().relationships`). It is in `LOWERING_ONLY`, because an
  operator's weight is not evidence and never makes an unscored sign-in
  scored by itself.
* **A NEWCOMER IS ASSESSED under a provisional subject.** A sign-in that will
  CREATE the person has no entry and so no `sub`. Until #565,
  `authn.assessSignIn()` answered null for it, which made a consumer
  provider's bulk sign-up invisible to every evidence signal. The federation
  door names `urn:sts:federation-newcomer:<digest>`, one per partner
  subject, and the sign-in is a first sign-in under it: unscored on the
  model, decided on the evidence.
* **The issuance policy is asked `create-account`** (`issuance_gate`'s
  `ISSUANCE.ACCOUNT`) before a newcomer's session, with the risk facts and
  the partner's `authn-category`, `authn-provider` and `email-verified`
  (`xacml/CLAUDE.md`). The built-in risk rules apply to it as to a session,
  and an operator's rule can refuse creation alone.
* **A step-up after a partner is answered with a factor held here**
  (`authn.beginSecondFactorAfterFederation()`, the wallet's path with the
  partner as the first factor). The door's row in *The doors* above changes:
  federation's ACS CAN ask now, for an existing person, never with a
  password, and never by enrolling.

## THE REQUIRE ORDER, AND THE TRAP IT HIT

The five libraries (the store, the terms, the datasets, the failures and,
since #215, the upload) and the page are built at **18j** in
`common/protocol_stack.ts`, after the scheduler page. **Nothing may require
them before the root does**: a module on the `InstanceSlot` pattern that is
loaded before `deferToRoot()` builds its own default instance, and the root's
install then throws. `persistence.js`, `credentials.ts` and `authn.ts` are
loaded long before 18j, so each reaches this directory with a `require()`
inside the function that runs at request or start time. `tls/client_hello.ts`
hit the same trap through `request_pool.js` in P0.

## THE RISK OF AN AGENT (#3028, 2026-12-23)

**`agent_facts.ts` decides nothing.** `common/agent_question.ts` reads
`evaluate()` once for each question, the level goes into the request as
`urn:sts:xacml:agent:risk-level`, and the boundary and the realm's
`agent-authorization` policy decide. Six things to keep:

1. **The rows are append-only, with a random key**, so two writers never meet
   on one. The order is `sequence`, `max(now, newest + 1)`, kept in the row: a
   clock that is behind cannot make a newer row older. Of a tie the higher
   score counts.
2. **What counts is the newest of each SOURCE, and the highest of these.** With
   the newest alone, a quiet request would hide what a partner reported. An
   administrator's row `settles` what came before it, or nobody could lower a
   partner's. **Of a partner's rows (`reported`) the highest counts**, and they
   do not make an agent an assessed one: a partner raises a level and never
   lowers it, also when two of its events arrive at once.
3. **Unreadable throws.** `agents.unassessedRisk` and the agent's own answer
   only for an agent with no rows. `REFUSE` is not a level a score can have:
   the boundary refuses it, so no realm's policy can permit it.
4. **The address of a refused credential is not the agent's.** Counting it
   would let anybody who knows a client id make the agent HIGH from a listed
   address. For the same reason those refusals have a door of their own
   (`AGENT_DOOR`), which the signals about people leave out.
5. **A session ends when an assessment is recorded**, by asking the realm's
   policy alone with the action `continue`. Only a rule that reads that action
   or no action answers it, which is why the template's other rules exclude it.

6. **The level that is sent is the one the policy is told**
   (`agent_risk_response.ts`, `tell()`), so what one agent counts as while
   nobody has assessed it is a level too, and a first score equal to it sends
   nothing. `restated()` is called by the register when that agent's own answer
   changes. **A change of the realm's setting is not sent**: it would be an
   event for each such agent, found by a walk of the register, and a stream
   keeps `ssf.maxQueuedEvents` and drops the oldest, so a realm with more
   agents than that would lose its other events to it.

`compromise()` only marks. Suspending the agent as well is
`Agents.compromised()`'s, which the API and the received signal both call.
`clearCompromise` is a Security Administrator's (`SECURITY_ACTS`). **The mark is also on
the agent's entry** (`stsAgentCompromised`): the shared row decides while there
is one, and the entry where there is none, which is what a restart leaves in
development. The assessments are minted state and come back in product only.

## Tests

`agent_risk.js`, `agent_facts_retention.js`, `agent_risk_nodes.js` (two nodes),
`agent_risk_policy.js` (the real PDP) and `agent_risk_events.js` are the
agents'; over HTTP, `protocol/sts_agent_risk.js`, the console page in a browser
in `protocol/sts_agent_risk_console.js`, and a restart in product mode in
`protocol/sts_persistence_postgres.js`.

* `tests/risk_datasets.js` — in process, on the memory store: the address
  arithmetic, every format, the refusals, activation, rollback, deletion,
  retention, staleness, per-realm lists, the directory, the failure history,
  the page's actions.
* `tests/risk_upload.js` (#215) — in process: gzip, zip and plain through
  both doors to `active`, the bombs, the ambiguous and corrupt archives, the
  cap and a full disk, the form's CSRF and field order and the route's role
  check, the API's body types, the exemption predicate, both crash jobs, and
  a `.gz` and `.zip` by path. `tests/protocol/sts_admin_risk_upload.js`
  (`local: true`) — the same over HTTP in every mode: a `.gz` through the
  API and a `.zip` through the console with a real session and token, a
  realm's upload, and the refusals.
* `tests/user_upload_quotas.js` (#2321) — the upload quota on this process's
  ledger, two quotas over one budget double as two processes (admitted in
  one, refused in the other, freed by a release in either, a dead process
  freed at expiry and a renewed lease kept), a store that cannot be asked,
  and the upload refused at the quota and released when its import ends.
* `tests/protocol/sts_admin_risk.js` (`local: true`) — over HTTP in every mode,
  so the postgres driver's SQL answers in `single-node` and `cluster`, and in
  `cluster` a version activated on one node is answered by both.
* `tests/postgres_schema.js` — the thirteen tables are in both copies of the
  DDL.
* `tests/risk_model.js` — the port against the notebook, on a synthetic
  history.
* `tests/risk_engine.js` — the device, UNSCORED then LOW, the evaluators to
  HIGH, nothing kept in the clear, the standing and the session context,
  never a rejection, and (#1389) a TLS stack held until the sign-in
  succeeds. `tests/authn_session_refusals.js` C7: a real sign-in is
  assessed.
* `tests/risk_decisions.js` (P3) — the built-in policy and its XML round trip,
  every decision through the gate, the two shortcuts, facts from the session
  and from the standing, development observing, and over HTTP: a step-up
  refused for a person with no factor, answered with a code by one who has
  one, a session at HIGH issued no code, a MEDIUM session with a device
  signal sent back for a key, an operator deny list refused — and observed
  in development.
* `tests/risk_mds.js` (P5) — a SYNTHETIC BLOB (a root and signer minted in
  the test): an entry as rows, the verification's four refusals, import,
  rollback refused, the latest only, lookup, staleness, a revoked model
  scored HIGH, still HIGH when the model scores below 0.2 (the floor, for
  that signal and for `compromised-device`) and a rescore reaches that line
  even when the stored score times 50 does not, and a BLOB under another
  root refused and recorded.
* `tests/risk_response.js` (P4) — the `risk-response` policy in both shapes
  and its round trips, its decisions, sessions ended once per assessment,
  development observing, a realm override that disables, CAEP's new act, a
  browser update not assessed and a replayed cookie assessed and ended, and
  the rescore job raising a session whose address became a Tor exit; and a
  policy that cannot say, its change answered by the job later.
* `tests/risk_owed_reactions.js` (P4) — the owed change's shape, its contract
  in memory and on both databases with two drivers racing, and the engine
  over a policy, a store, a session list and conditional access that each
  cannot answer and then can.
* `tests/risk_metrics.js` — Monitoring → Risk Scoring on the memory store:
  every count of a window, the old and the other realm's left out, the
  signals beside their factors, a series that adds up, the standings, this
  process's counts, and the page without a script.
  `tests/protocol/sts_admin_risk.js` sections 8 and 9 hold the postgres
  driver's GROUP BY to the same sums over HTTP.
* `tests/risk_realm_admin.js` — a realm administrator on both risk pages:
  the gate's refusals and permissions, the realm-only views, and the pages
  drawn for them.
* `tests/risk_user_badge.js` — the badge on a person's Directory → Users
  page in each colour, grey when never assessed, the same standing on
  `/admin-api/users?user=`, and the link narrowed to the person.

**Not tested yet**: a real DB-IP or IPinfo release at full size — and it will
not be tested with one in this repository, because none may be committed; a
deployment's install-time run is where that is measured. GeoLite2 is not
supported until the EULA question on #62 is settled.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`RiskProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.
`PENDING_TLS_KEPT` and `TLS_LEARNED_MS` are the cap and the
learned-mark lifetime of the TLS stack held until `settle()`
(#1389, `risk_engine.ts`).

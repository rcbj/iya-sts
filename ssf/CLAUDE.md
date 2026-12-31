# ssf/

The Shared Signals Framework (OpenID SSF 1.0, **final 2 September 2025**), and
the four IETF documents it is assembled from. The **seventeenth** protocol
family here and the first one that TALKS BACK.

| File | What it is |
|---|---|
| `ssf.ts` | The routes. The metadata document, the stream management API, status, subjects, verification and poll delivery. The two endpoints that were not SSF at all — `POST /ssf/receive` and `GET /ssf/received`, this service acting as a RECEIVER so that a client could be the transmitter — were deleted by #593 (see *The roles reversed are the test peer's*, below). |
| `ssf_subjects.js` | **RFC 9493** subject identifiers: the eight formats with their CLOSED member sets, SSF's complex subject, and the nesting ban. A LIBRARY. |
| `ssf_events.js` | The event vocabulary — SSF's two — and the **RFC 8417** Security Event Token they travel in. A LIBRARY. |
| `ssf_streams.ts` | The streams, their subjects and their queues, per trust realm — the queue as a row per SET since 2026-09-13. A LIBRARY. |
| `ssf_http.ts` | **THE SECOND OUTBOUND REQUEST IN THIS REPOSITORY.** RFC 8935 push delivery. A LIBRARY. |
| `ssf_auth.ts` | Who may drive a stream: three schemes (OAuth 2.0, Basic, GNAP) and two scopes. A LIBRARY. |
| `caep.ts` | **CAEP's session register**: what state CAEP believes each session is in, and how many events of which type have been sent about it. A LIBRARY, and one of the two files here that are not vocabulary. |
| `risc.ts` | **RISC's account register**: the three states RISC tracks per account, the opt-out gate, and how many events of which type have been sent. A LIBRARY, and `caep.ts`'s SIBLING rather than a generalization of it — see below. |
| `ssf_receivers.ts` | **THIS SERVICE'S OWN TWO SURFACES AS RECEIVERS** (2026-09-10): the seeded streams, the inboxes, what a receive endpoint checks, and the per-person filter the portal narrows with. A LIBRARY — the two receive endpoints and the two inbox pages are registered by the SURFACES, because a receiver hosts its own endpoint. |
| `ssf_dead_letter_report.ts` | What the dead-letter queues hold, counted, for Monitoring → Shared Signals → Dead letters and `/admin-api/ssf/dead-letters` (2026-09-14). A LIBRARY. |
| `ssf_cluster.ts` | Several nodes (2026-09-14, #46): one report per stream health transition, one prober, and the GNAP key-proof spend as route middleware. A LIBRARY. |
| `account_signals.ts` | What a credential change on the admin and portal doors says over CAEP and RISC (2026-09-13), read out of `require.cache`. A LIBRARY. |
| `ssf_model.ts` | **The model, as the family reads it** (#1579): the tables `models/generated/ssf.json` holds, and the holding of what is answered and sent. A LEAF. |
| `application_sessions.ts` | **An application's stream is about the people signed in to it** (#2234): the subject scope `ssf.ts` registers, the ended-session record, and what Add Subject asks. A LIBRARY. |

Thirteen of the fourteen register nothing (rule 3), so their position in the
route order is not a position. `ssf.ts` is required at **23b in
`common/protocol_stack.ts`** — after `admin-ui/admin.ts`, whose slots
(`setSignalsReporter`, `setCaepReporter`, `setRiscReporter`) it fills, and
before `sts_metadata.ts`, which is last for everybody.

---


## THE SHAPES ARE THE MODEL'S (#1579, 2026-11-10)

rcbj's decision on #1579 brings every protocol family into the model; this
one is `models/ssf/ssf_events.tsp` (every event type: SSF's two, CAEP's
eight, RISC's fourteen, this service's own six, each payload member's shape
and prose) and `models/ssf/ssf.tsp` (the eleven subject formats with their
closed member sets and the check each value is held to, the complex subject,
the delivery methods, the statuses, the credential types, every document and
the `err` values). The build writes `models/generated/ssf.json` and
`ssf_model.ts` reads it. **The model describes and validates the wire; it does
not reshape it**: `tests/ssf_model_wire.js` holds 201 answers and 185 verdicts
recorded before the switch, byte for byte, in four realms.

* **The rows are BUILT from the model.** `ssf_subjects.js`'s `FORMATS`,
  `PERSON_FORMATS`, `COMPLEX_MEMBERS` and `MEMBER_NAME`, `ssf_events.js`'s
  `EVENTS` (and its four family slices), `STATUSES`, `CREDENTIAL_TYPES` and the
  two common-member lists, `ssf_streams.ts`'s `DELIVERY_METHODS` and the
  Transmitter-Supplied members `transmitterSuppliedMismatch()` compares, and
  `ssf_transmitters.ts`'s status list. The literals are gone, and the exports
  keep their shapes.
* **What stays in code is what a row DOES**, never what it is:
  * each value CHECK and its sentence (`ssf_subjects.js`'s `CHECKS`, keyed by
    the check `@subjectMember` names: `acct`, `addrSpec`, `e164`, `did`,
    `absoluteUri`, `issuer`, `jwtIssuer`, `ipAddresses`, `identifiers`) — a
    refusal's words are the wire, and a pattern with no sentence would be half
    a check;
  * each event's payload GENERATOR (`ssf_events.js`'s `GENERATORS`, by URI;
    a row with no member makes `{}`; the key-rotation family's rows share one
    generator read off the row's own members, so a sibling URN is a model and
    nothing here). `tests/model_ssf.js` B holds every generated payload to its
    row;
  * everything that needs STATE, the mode or a setting: which delivery methods
    a deployment offers, the stream limit and verification interval, an
    owner's `ssfAllowedEvents`, the `aud` association, whether an endpoint URL
    can be dialled, the opt-out gate. `assignAudience()`'s "a string or a
    non-empty array" stays there with the association it is the first half
    of;
  * the two delivery URNs and the SET media type as constants the code
    branches on.
* **The answers are HELD, as OAuth holds its claim sets**: the metadata (both
  forms), every stream configuration (`streamView()`, its `delivery` too),
  both status answers and the poll answer to their documents (STS-SSF-0159);
  every `err` through `fail()` to the declared list (STS-SSF-0160); every SET
  `buildSet()` makes to RFC 8417's claims (STS-SSF-0161). A problem is logged
  and the answer sent unchanged — a 500 here would change a specification's
  endpoint, which #1579 forbids. The payload was already refused on its row
  (`validateEvent()`, STS-SSF-0027), and the row is the model's now.
* **The receiver half, at a federation partner** (`ssf_transmitters.ts`'s
  `heldTo()`, STS-SSF-0162, a warning): what this realm SENDS — a stream
  request, which may carry only Receiver-Supplied members and `stream_id`, a
  status, a subject, a verification, a poll — and what the partner SENDS — its
  configuration, a stream configuration, a poll's answer, a SET's claims, all
  held OPEN, because a partner may extend them. Nothing is refused there: the
  receiver's own checks (issuer, `jwks_uri`, `configuration_endpoint`, `typ`,
  `iss`, `aud`, `jti`, `events`) still decide. This service's own receivers
  poll this service's own transmitter, whose answer is held at the route.
  The keys a received SET is verified with are the `ssf-set` use case's
  (#2149): by default the discovered `jwks_uri`, plus any key set bound to
  `federation:<fedId>` (`common/CLAUDE.md`, *Named truststores*).

## Internal delivery is not applied in every process (2026-10-21, #820)

**rcbj's decision: keep RFC 8936 internal delivery, stop replicating it.**
Each credential change is a SET the service delivers to its own receivers by
polling itself, and each delivery queued, recorded, acknowledged and deleted
rows of `ssf_streams.queued` and `ssf_receivers.inbox` and rewrote the
stream's record — about 35,000 change-log rows a minute on 8081 under a
password load, every one applied by all nine processes, which made eight
workers cost twice four. Now:

* **`ssf_streams.queued` is on demand, filed by stream** (`queuedOn()`):
  a stream's queue is a lookup, oldest first by `order`, and a row lives at
  most seven days. On demand, `enqueue()` reads no queue; the cap
  (`ssf.maxQueuedEvents`) is kept by `poll()`, which reads it anyway.
* **`poll()` writes the record once, and only when it changed something**
  (an acknowledgement, a refusal, a first delivery, a cap drop); on demand
  the first-delivery re-set of a SET's row is not written at all — the same
  rule shared stores already had.
* **`ssf_receivers.inbox` is on demand, filed by surface** (`keysFor()`),
  trimmed to `ssf.maxReceivedEvents` every fifty records rather than at
  each, and gone after thirty days whatever the cap.
* **A burst of events writes its stream's record once** (`touchSoon()`, two
  seconds after the first): the counters, the totals per type and the
  `queued` log lines, which are numbers on a page (see the header on
  `queued` in `ssf_streams.ts`). Held whole, every write is immediate, as
  before.

`tests/ssf_on_demand.js` holds it.

## ONE STREAM PER SURFACE, HOWEVER MANY PROCESSES SEED IT (2026-09-12)

**This is the second half of the fix the receiver TOKEN got on 2026-09-11, and
the first half is why the second was needed at all.** That day made the token
derived — an HMAC over the realm and the surface — because each process seeded
its own random one and every loopback push was refused as the wrong
authorization header: 132,546 refused pushes in half an hour.

What it left random was the stream's IDENTITY. `createStream()` minted `'ssf-'
+ randomId(12)`, so each process still created a stream **of its own**. In
development mode that is invisible: minted state is per process, nothing
reconciles it, and the token fix made the pushes land. With a **persisted,
coordinated store** the duplicates are shared and they SURVIVE — the front
process and every request worker seed a pair per start, and every start adds
more.

**AND `emitProtocolEvent()` FANS OUT TO EVERY STREAM THAT ASKS FOR THE TYPE**,
so the cost of a single session event grows with how many times this service
has ever started. Measured on a four-hour test stack in `dispatch` mode:

| | |
|---|---|
| streams in the default realm | **14**, where 2 belong — seven pairs, at seven timestamps |
| events in one bulk-load run | 16,421, each logged `went to 12 of 12 stream(s)` |
| loopback pushes that implies | ~197,000, each signing a JWS and opening a TLS connection to this service from itself |
| `connect EAGAIN` on the worker sockets | **19,737** in the worst run, and it appeared in all eight dispatch runs that day (3,930 to 19,737) |

The front process pinned at a full core and stopped answering; four bulk-load
jobs failed on a **10-second connect timeout** rather than on any assertion,
which reads as a hang rather than as a fan-out.

### The fix is to derive the id, and its two rules are NOT the token's

`internalStreamId()` is `'ssf-internal-' + realm + '-' + surface`, and
`createStream()` takes it **on the context and never from the body** — that
argument is in `ssf_streams.ts` beside the line: `body` is the request body at
`POST /ssf/stream`, so an id read from there would let a receiver name its own
stream and therefore somebody else's. The store writes with
`store.set(stream_id, …)`, so a second process seeding the same id overwrites
rather than adds.

Two rules it has to satisfy that the token does not:

* **IT MUST NOT USE `internalSecret()`.** That secret was per RUN — generated
  at startup, put in the environment so a forked worker inherits it (a store
  several nodes share has kept one since #46, *Several nodes* below) — which
  is right for a credential and fatal here: an id derived from it agrees across
  the processes of ONE run and mints a fresh set on the next start, which is
  this defect moved one level along.
* **IT IS NOT A SECRET AND MUST NOT LOOK LIKE ONE.** A stream id is published
  on `/admin/ssf` and in every stream configuration, so it is the realm and the
  surface written out rather than a hash of them. A reader who sees
  `ssf-internal-default-admin-console` knows what it is; a hash would only have
  hidden which of fourteen streams was which.

### Two things came with it

**`streamFor()` asks for the derived id FIRST and the marker second**, and the
order is the point. `internalSurface` is set on the record after
`createStream()` returns and is not an SSF member, so it is the half of that
lookup a persisted round-trip can lose — and a lookup that missed would now
seed again, which with a derived id means OVERWRITING the stream that is there.
That would quietly undo a pause, and *an existing stream is left exactly as it
is* is that function's whole job.

**`sweepDuplicates()` removes what already accumulated**, because the fix stops
new duplicates and does nothing about a store carried over. It identifies them
by **where they deliver** rather than by the marker — the endpoint is a core
member of every stream configuration and cannot have been lost, which the
marker can — refuses to touch anything carrying the derived id, and says out
loud what it removed, since a stream disappearing is otherwise
indistinguishable from a receiver that was never registered.

**What `tests/ssf_receivers.js` could not see before, and now does.** Its
existing check seeds twice and asserts nothing is made — which passes in ONE
process and always will, because the second call finds the first call's record
in the same in-memory store. Section B2 is the arrangement that actually
happens: a process that never set the marker, a legacy duplicate delivering to
the same path, and the per-run secret rotated under it. Three mutants, all
caught.


## THE QUEUE IS ONE ROW PER SET, AND A STREAM RECORD IS TOUCHED (2026-09-13)

**A stream's queue was an array on the record, and nothing that changed it was
ever written down.** `realms.map()` journals a `set()` and a `delete()`;
`enqueue()` pushed onto `record.queue` and `poll()` filtered it, and neither
called either — nor did a PATCH, a status change or a subject added. In one
process that is invisible. In `dispatch` mode it made the queue PER WORKER:
`sts_ssf_allowed_events` emitted through `/admin-api/risc/emit` (one worker),
polled a control stream (another) and got `[]`; `sts_gnap_signals` acknowledged
a SET on one worker and was handed it again by the next, which RFC 8936 section
2.4 forbids. Both green in the two single-process modes, red in the last three
dispatch runs. **Six parallel polls against the kept stack after one
acknowledgement answered 0, 0, 1, 1, 1, 1** — two workers had the ack and four
had the SET. Sequential polls from an idle client all landed on one worker and
passed, which is why re-running either job alone never reproduced it.

**THE FIX IS TWO THINGS AND THE SECOND IS THE ONE THAT NEEDED ARGUING.**

* **`touch()` on the record**, `caep.ts`'s precedent, at every in-place edit —
  and `liveRecord()` beside it for the two places in `transmit()` that cross an
  `await` (the signature, the push), because a record another worker's write
  has REPLACED in the meantime is a copy `touch()` refuses to write back.
* **The queue moved to `ssf_streams.queued`, a store of its own keyed
  `<stream_id> <jti>`.** A `touch()` alone would have made the queue replicate
  and left it WRONG: a record is whole-valued, the later write wins, and a SET
  is often queued by a transmission that runs AFTER its request answered (a
  GNAP revocation answers and then signs) on a worker that has not yet applied
  an acknowledgement committed a moment earlier — so its whole-record write
  puts the acknowledged SET back, and the reverse race loses one outright.
  With a row per SET, queueing is a new key nobody else writes and an
  acknowledgement is a DELETE of one key, and the two cannot overwrite each
  other in either order. **A poll writes a SET's row only on its FIRST
  delivery**, because a row write is the one thing that could resurrect a SET
  another worker has just deleted.

**What is still whole-valued** is the rest of the record — counters, the log,
`eventCounts`, the agreement — so a concurrent write can still lose an
increment or revert a field another process changed in the same instant. That
is a number on a console page rather than a security event delivered twice.
**Nothing reads `record.queue` any more**: `queueOf()` is the reader,
`tests/ssf_queue_rows.js` fails on the member coming back, and a record an
earlier build wrote has it dropped at its first `touch()` rather than adopted —
nothing ever journalled a change to it, so what a stored one holds is whatever
was waiting at creation.

`tests/ssf_queue_rows.js` holds it by making "another worker wrote this" the
two accessor calls `persistence_minted.js`'s `applyLocally()` makes, in a child
process with a real persist observer. Four mutants, all caught.

## SEVERAL NODES (2026-09-14, #46 section 6) — capability `ssf.delivery`

The section above made the queue correct between the workers of ONE container.
Between containers four things were still decided by whichever process was
looking. `ssf_cluster.ts` holds three of them; `ssf.ts` provides the capability.

* **AN ACKNOWLEDGED SET, POLLED ON ANOTHER NODE.** A SEQUENTIAL ack on A then a
  poll on B needed nothing new: the ack's response is held until its row delete
  commits and B's poll catches up first (the cluster barrier). A CONCURRENT
  poll on B that hands a SET out for the first time while its ack commits on A
  used to write the row back (the first-delivery write above), after the
  delete — the SET queued again until acknowledged a second time. **On a store
  a claim store is shared by (`persistence.clusterStore()`) `poll()` writes no
  first-delivery row**: `deliveredAt` stays the local node's view and
  `counters.delivered` may count one SET once per node that first handed it
  out — a number on a page, where the other was a resurrected event. Two
  concurrent polls on two nodes both RETURNING one unacknowledged SET is left
  alone, and deliberately: one node already returns it on every poll until it
  is acknowledged, and RFC 8936 section 2.4 lets a transmitter redeliver ("MAY
  redeliver SETs it has previously delivered") and tells the recipient it
  "SHOULD accept repeat SETs and acknowledge the SETs regardless". What the RFC
  frames as done is acknowledgement (section 2.1, "redelivery is no longer
  required"), and that is now never undone. A claim per delivery would make a
  poll asynchronous to stop a repeat the receiver is told to expect.
* **A SESSION'S END, ONCE.** `authn/authn.ts`'s `sessionEndOnce()`; see
  `authn/CLAUDE.md`. Every `session-revoked` this family sends starts there.
* **STREAM HEALTH.** Declared dead and revived are each REPORTED once
  (`transitionOnce()`: a claim on the realm, stream and transition for half
  `ssf.deadStreamTimeoutS` — the same transition cannot recur inside one
  timeout); a store that cannot be asked reports anyway (`STS-SSF-0098`). **One
  process PROBES**: `leadsProbes()` is the front process of the node holding the
  `ssf.dead-stream-probes` lease (`cluster.lead()` at require time, contended
  on each heartbeat), never a request worker, and every process outside
  active-active as before; half-open goes with the probe. **The four dead-stream
  members stay on the record, which is last writer wins**: a node whose copy
  predates a declaration and writes the record for a counter can revert it. It
  does not oscillate — `failingSinceMs` is already past the timeout on every
  copy, so the next failure anywhere declares it again at once, and the claim
  keeps that from being reported twice — and lost updates to the record are
  section 3's.
* **GNAP ON THESE ENDPOINTS.** `ssf_auth.ts` judged a GNAP token with the
  synchronous `gnap_rs.presentation()`, whose key-proof replay check is this
  process's memory. `ssfCluster.spendGnapProof` is middleware on the twelve
  gated routes: it runs the presentation and `gnap_proof.spendProof()` (a claim
  per replay key) before the handler and leaves both on the request, and
  `attemptGnap()` reads that rather than presenting again — which the in-memory
  cache would refuse as a replay. A spend that lost refuses with the GNAP code
  (`STS-GNAP-0715`/`0716`); on a shared store a GNAP request that reached the
  gate without the middleware is refused (`STS-SSF-0099`).

**WHAT STAYS PER PROCESS, STATED FOR SIZING A CLUSTER.** `ssf.pushConcurrency`
and `ssf.pushBacklog` are a gate in each process: N nodes of P processes push up
to N×P×`pushConcurrency` at once. Each sweep's `STS-SSF-0094` summary counts the
SETs its own process dead-lettered, so N nodes log N lines about N different
sets of pushes — a sum, never a duplicate. Both are left per process: a shared
cap would be a database round trip per push, to bound a number an operator can
set per node.

**TWO DEPLOYMENT REQUIREMENTS, which no node can check for another.**
* **Every node needs the same `global.port`.** The console's and portal's own
  receivers poll `https://<loopback>:<global.port>/ssf/poll` (#771;
  `ssf_http.ts`'s `loopbackOrigin()`), and a stream set back to push carries
  the SEEDING node's port, so a node pushes to that port on its own loopback. With different ports that is
  nothing — ECONNREFUSED, a dead stream, two empty inbox pages. (A same-host test
  with two ports works by accident: node B's loopback reaches node A.)
* **`global.publicBaseUrl` must be pinned.** Unpinned, a seeded stream's `iss`
  and every request-derived issuer is whichever address the seeding node or the
  client used; `publicBaseUrl` is in the cluster agreement fingerprint, so
  pinned it is also checked. **Active-active refuses to start with it empty
  (`STS-CLUSTER-0026`, 2026-09-14)**: every issuer a client verifies — tokens,
  the SSF `iss`, the management API's audience — needs one name for the
  cluster, and an empty value "agrees" on every node while meaning a different
  name on each. The refusal is in `cluster/cluster.js`'s `resolve()`.

`tests/cluster_signout_signals.js` sections 3–6 hold the four, each with its
control (the old behaviour on a store that is not shared); five mutants caught.

## THE ONE PARAGRAPH TO READ FIRST: SSF IS THE PIPE AND NOT THE VOCABULARY

SSF says how a RECEIVER and a TRANSMITTER agree a **stream**, who the events on
it are about, what they travel in, and how they get delivered. It defines
**exactly two events of its own**, and both are about the pipe rather than
about a person:

* **verification** — the receiver asked "is this stream alive?", and this is the
  answer travelling the ordinary delivery path. It is the ONLY end-to-end test
  a stream has: a 200 from the management API says the configuration was
  accepted and says nothing whatever about whether an event can reach the
  receiver.
* **stream updated** — the stream's status changed and the receiver is being
  told IN BAND rather than having to poll. It is the one event a receiver gets
  without asking for it, and the one whose absence is hardest to notice: a
  stream quietly paused at the transmitter looks exactly like a service where
  nothing has happened lately.

The vocabularies are **CAEP** (what happened to a SESSION) and **RISC** (what
happened to an ACCOUNT). **CAEP has been here since 2026-09-03 and RISC since
2026-09-04.** The family is complete.

**THE PROMISE THIS FILE MADE WAS KEPT TWICE, AND THE SECOND TIME IS THE ONE
THAT PROVES IT.** The claim was that adding a vocabulary would be rows in
`ssf_events.js`'s table and nothing else, because the envelope, the subject
grammar, the delivery, the queues, the stream management, the console page and
the management API are all vocabulary-independent. CAEP tested it once and
this file then recorded four things outside the table that had to change.
**RISC changed NONE of those four.** `checkMember()` grew not one value type;
`transmit()`'s subject refusal was already written against the ROW and did not
move; `streamCoversSubject()`'s complex-subject rule is CAEP's and RISC's
subjects are plain, so it was not touched. Fourteen event types cost the
catalogue's machinery nothing at all, which is the only kind of evidence a
claim like that can have.

What RISC did add outside the table is one thing CAEP also added and one
genuinely new: a REGISTER of its own (`risc.ts` — an account is not a session)
and an observer on a DIFFERENT store. CAEP watches `authn.js`; RISC watches
`ldap_server.js`. That is not a second copy of one mechanism, it is the
provisioning layer and the authentication layer, and the whole difference
between the two profiles is which of them the sentence is about.

Eight event types later, the things outside that table that had to change
were:

* **`caep.ts`**, which is not vocabulary. A row says what an event MEANS; that
  file holds what the events are ABOUT — a session, the state CAEP believes it
  is in, and what has been said concerning it. None of that is a property of
  any event type or derivable from the catalogue.
* **one refusal in `transmit()`**, and it is written against the ROW rather
  than against a vocabulary: an event whose row says `subject: 'required'` and
  that carries none is refused. RISC's rows are `required` too, and that line
  did not change for them.
* **one rule in `streamCoversSubject()`**, without which CAEP would deliver
  nothing at all: a stream that names a PERSON covers a complex subject naming
  a session of theirs. That is SSF section 4's own intent rather than CAEP's,
  and it was simply unreachable while no event carried a complex subject.
* **`checkMember()` in `ssf_events.js`**, which grew four value types —
  number, array-of-strings, object and language map. That is the catalogue's
  own machinery and not a branch naming an event type.

Nothing else. If a function anywhere in this directory grows a branch that
names one of SSF's own two event types, one of CAEP's eight or one of RISC's
fourteen, that is the design going wrong.

---

## WHAT RISC COST, AND WHY `risc.ts` IS `caep.ts`'s SIBLING AND NOT ITS
## GENERALIZATION

* `ssf/ssf_events.js` — fourteen rows, three common members written once and
  used on ONE of them, one shared `CREDENTIAL_TYPES` array (RISC 1.0 section
  2.7 defines `credential_type` BY REFERENCE to CAEP's, so the two lists are
  one list and not two alike ones), a `subjectFormats` column, a `deprecated`
  column, `subjectAdvice()` and `nearestMember()`. **No new value type in
  `checkMember()`.**
* `ssf/risc.ts` — the register, three state machines and the opt-out gate.
  NEW, and a LIBRARY.
* `ssf/ssf.ts` — the require, `risc.noteTransmitted()` beside CAEP's,
  `riscAutoEmit()`, `sendOneRiscEvent()`, the observer installation and the
  tenth admin slot's filler.
* `ldap/ldap_server.js` — **`setAccountObserver()`, an INVERTED HOOK**, on the
  same terms as `authn.setSessionObserver()` and with five call sites rather
  than one. See below.
* `common/config.js` — a `RISC` group of eleven, `env/defaults.js`
  regenerated.
* `common/audit.js` — four actions in the existing `signals` category.
* `admin-ui/admin.ts` — the tenth slot, `/admin/risc`, `/admin/risc-accounts`
  and `/admin/risc-accounts/account`, `riscAccountChooser()`, two `SECTIONS`
  rows, two `LIST_PARAMS` rows and a `SETTING_HOMES` row.
* `mgmt-api/admin_api.ts` — two GETs and a POST with three actions;
  `mgmt-api/admin_api_spec.ts` — the `Risc` schema.
* `sts_metadata.ts` — one `SPECS` entry and **six** `ENDPOINTS` rows, three
  admin and three management API — which is the count the CAEP block's own
  note warns about: a family's protocol endpoints are obvious and the CONSOLE
  and MANAGEMENT API rows it also costs are the ones a checklist forgets.
* `tests/risc_register.js` — the three state machines, the gate and the
  register in process.

**WHY THE REGISTER IS A SECOND FILE.** A session and an account are not the
same kind of thing. A session begins, is used and ends, and there are many of
them per person; an account IS the person, has no beginning this service can
see, and outlives every session on it. A register serving both would have one
row that is sometimes one and sometimes the other. Three further differences
each fall out of that and none of them is a preference:

* **`observe()` answers with a LIST.** A session act is one act. A directory
  write is not: one `PUT /Users/:id` can set `active` to false AND change a
  mail address, which is two RISC events about one write, and an observer that
  returned the first would drop the second with nothing anywhere saying so.
* **The register is keyed on the PERSON and not on the subject.** A RISC
  subject is composed in whichever format `risc.subjectFormat` names, and the
  two identifier events ignore that setting and use `email` — so one account
  legitimately produces two different `subjectKey()`s, and a register keyed on
  the subject would split one person into two rows *at exactly the moment
  their identifier changed*, which is the one moment the row is worth having.
* **The state is three things.** A lifecycle, an opt-out state and a
  credential standing, moving independently: an account can be opted out and
  perfectly healthy, or compromised and still enabled. A CAEP row has one
  `state` because a session is alive or it is not.
* **The holder's opt-out stands against another node's event (#1590).** Every
  event rewrites the account's whole row from the copy a node holds, so an
  account event at one node and an opt-out at another, a moment apart, kept
  one of the two: the opt-out was answered and came undone. The rows are
  merged at the save and at the apply (`RiscRegister.mergeRows()`). The opt
  state comes from the copy with more counted opt moves (`optGen`). **Only
  the holder's own moves and the job that makes an opt-out effective
  count**, and each is counted ONCE, at the act (`countOptMove()`, called by
  `ssf.ts` before any SET of it is built; `applyDue()` where no stream takes
  it). Its payload is marked under a symbol, and the SETs that come back
  through `noteTransmitted()` — once per stream, after signing — leave the
  opt state alone: applying them would re-date a move the merge had already
  decided against, and a holder's cancel at another node was lost to the
  job's own SET that way. A SET that reports the state already held changes
  nothing. Only one an administrator sent by hand that changes the state
  moves it, uncounted, so it does not undo at another node an opt-out the
  holder made there.
* **So the register follows the ACT for the holder's moves and the job's,
  and what was SENT only for a SET sent by hand.** A holder's or the job's
  move is recorded whether or not any SET of it is signed or sent: a signing
  failure or a refused push leaves the move recorded (and the portal answers
  200), exactly as when no stream takes the type (`applyDue()`). Until this
  change a signing failure on every stream left the state where it was. A
  hand-sent SET moves the state only once it is signed, or at once when no
  stream takes it (`riscEmit()` applies it to the register itself). A unit
  of work that is rolled back undoes the move with the rest of its writes:
  the register is `editedInPlace`, because every write edits the held row. At the same
  count, the holder's move stands over the job's (`optBy: 'job'`), so a
  cancel the holder was told had worked is not lost to an opt-out-effective
  the job made from the same state; then an opt-out the job has taken stays
  taken; then the later move (`optAt`). **Neither state is preferred.** A
  node of an older build changes `optOut` without touching the stamp, so a
  row whose state is not its `optMark` is dated by its `updatedAt`: its
  opt-out or opt-in, one after another, stands as it did before. Everything
  else comes from the copy changed last. Every tie compares a key-sorted
  form, so the merge is the same whatever order a row's members were
  written in. A row from before counts no move.
* **What a merge cannot do.** Two opt moves at two nodes at the same count
  are decided by time, so the earlier is lost: two such moves need two nodes
  of an older build, or a hand-sent event racing the holder. When the
  holder's cancel stands over the job's opt-out-effective, the receivers
  were sent both, in whichever order they arrived. An opt-in sent by hand
  after the holder's opt-out has reached that node does undo it, as it
  does on one node: for a hand-sent SET the register follows what the
  receivers were told. A
  move made at a node of an older build is dated by that node's clock, so
  skew between the two can lose it — finish upgrading first.
* **A dropped row is a MARKER, not a delete (#2841, 2026-12-17).** A delete
  removed the row in the store whatever another node had written there, so
  `clear()`, the cap's `trim()`, a rename and `retireNamesake()` at one node
  removed an opt-out another node had just recorded. `dropRow()` writes a
  marker (the row's identity, `dropped`, and for a reset or the cap the opt
  state this node holds), and `mergeRows()` decides its opt state against
  the stored row like any other copy. Every reader goes through `register`,
  a facade over the map: an opted-in marker is no row, and one carrying an
  opt-out reads as the blank row with the holder's choice (its mark taken
  off the held copy, so an in-place move to opt-in leaves a row).
  **Markers count against `risc.maxAccountsTracked`**: `trim()` compares
  everything the store holds (`registerRows.size`, O(1)) with the cap, and
  over it deletes the opted-in markers past `RISC_MARKER_SETTLE_MS` (ten
  minutes), oldest first, before it evicts a row; an evicted row becomes a
  marker that leaves at a later trim, so the store holds the cap and at most
  the markers of the last few minutes. An opted-in marker a day old
  (`RISC_MARKER_KEEP_MS`) is deleted by `purgeMarkers()`, which the
  `risc.opt-out-effective` job runs every five minutes.
  **What it cannot do**:
  - A rename's or a namesake's marker carries no opt state. An opt move the
    OLD account makes under the old name at another node before the rename
    or the move reaches it is merged onto the old name's marker: after a
    rename it stays there and does not follow the row to the new name; after
    a namesake's move it lands on the name, where the next holder reads it.
    Carrying it over needs the marker's `movedTo` to survive a merge with the
    later copy, which a rename back to the old name then breaks, so it was
    left out (the review of #2860).
  - The day-old delete, and the cap's delete of a settled marker, are still
    deletes.
  - **A node on an older build during a rolling upgrade** reads a marker as
    a blank row; an in-place edit it writes back merges as a newer row, and
    can hide activity the new nodes recorded meanwhile. It never loses an
    opt-out: the opt state is merged by its own rank.

---

## THE ADMIN CONSOLE AND THE USER PORTAL ARE RECEIVERS (2026-09-10)

Each has a **stream of its own**, seeded per trust realm, asking for every CAEP
and every RISC event type; each hosts a **receive endpoint**; and each draws
what arrived on a page of its own — `/admin/signals` and `/portal/signals`.
`ssf_receivers.ts` is the module and carries the design at length. Six things
about it reach outside that file and this is the index of them.

**THE ARGUMENT IS `common/oidc_rp.ts`'s, MADE A SECOND TIME.** That file turned
these same two surfaces into OpenID Connect relying parties on 2026-09-06, and
its complaint was that this service's own two applications were the only
applications in the process that did not use the protocol this service exists
to demonstrate — a real relying party has no access to the provider's session
store and these two read it. The same sentence was true here: a page drawing a
security event by reaching into `caep.ts`'s register is not a receiver, it is
this service reading its own notes. A receiver is something a stream was agreed
with, that gets a signed document it has to verify, addressed to an audience it
has to recognise.

**1. DELIVERY IS A REAL RFC 8936 POLL OVER THE LOOPBACK INTERFACE SINCE #771
(2026-10-20), AND THE IN-PROCESS VERSION WAS WRITTEN FIRST AND TAKEN OUT.**
Handing the SET to the inbox by function call would have skipped the request,
the credential and the signature — everything a receiver does, leaving only
the part that looks run. **It was RFC 8935 push until #771**, one loopback
request per SET; every password write sends CAEP credential-change to both
surfaces, so under twenty writes a second that was forty requests a second on
the one worker the batch lane is confined to, which then missed the read
barrier often enough to be the sign-in's five-second p95 on 8081. rcbj chose
poll over push with batching and over in-process delivery: each surface now
collects from this service's own `/ssf/poll` (`ssf_http.ts`'s `pollOwn()`,
this process's loopback origin only, `pushSet()`'s pin) from the
`ssf.internal-poll` job every `ssf.internalPollMs`, up to `ssf.pollMaxEvents`
SETs to a request, and every SET goes through the checks a push went through
(`take()`), then is acknowledged — or refused in `setErrs` — on the next
request. **The cost is latency**: a received signal ends a surface's session up
to one interval later than a push did. The job is a CLUSTER job once for the
service, handed to a request worker (#408), and dials only a stream this
process sees something waiting on, so a realm nobody uses costs a walk of an
empty queue and no request. `/ssf/poll` answers an internal stream to its own
receiver's credential only (`authorizesPoll()`, `STS-SSF-0145`), since no
remote caller owns one; a stream seeded as push before #771 is moved to poll by
the next seeding, **and since #793 by every run of `pollAll()` as well**
(the `ssf.internal-poll` job, `moveToPoll()`): seeding runs as the module
loads, before a persisted store's push record arrives and wins, so on 8081
the move made there never stuck. The move clears the dead-stream fields and
lifts a `pausedForHealth` pause, since that pause was about pushes a poll
stream never receives (the console's stream was paused with 356,000 SETs
queued); an operator's pause is kept. A push stream an operator pointed
elsewhere is left
alone. The receive endpoints stay, and refuse a push while the stream is poll
(`STS-SSF-0146`). `tests/internal_signals_poll.js` holds it.

**THE POLL HELD A REQUEST WORKER FOR UP TO 28 s, AND NOW GIVES THE LOOP BACK
(#2614, 2026-12-24).** In three cluster runs' logs every block report of a
second or more named this job, and nearly every one counted 100 synchronous
`minted.byIndex` reads of `admin_stats.tokens` and 20 `session.surface`: one
answer's twenty SETs (`ssf.pollMaxEvents`), taken in one turn, five index keys
each. A reproduction (20,000 tokens held, 3,000 of one person in the store,
twenty events about them) held the loop 9.1 s. **72% of it was not the
database**: every `lookup()` of an on-demand store walked everything HELD,
asking each record for its index keys. A quarter was unsealing the person's
3,000 rows again for each event, of which 60 were the console's. It also
outlasted the poll's own next request, so the acknowledgements failed and the
SETs were acted on again.

* **Fewer reads.** What is held is indexed (`common/realms.js`, `DemandMap`).
  A surface asks for the person's tokens OF ITS CLIENT (`minted.byIndexBoth`),
  a named session by `sid:` alone, and a subject's `session` member is no
  longer looked up as if it were a person.
* **Asynchronous, and in slices**: `admin_stats.revokeUnderAsync()`,
  `authn.endRelyingPartySessions()`, a turn between two SETs.
* **Afterwards**: the longest hold is 0.3 s, once, as the process warms up,
  and none of the longest is the acting.

**What other work running meanwhile may change**, each held by
`tests/internal_poll_interleavings.js`:

* *The order.* The SETs of a stream are taken one after another, each
  finished before the next begins.
* *A token or a session issued meanwhile.* The tests above are put to each
  one in the turn that ends it. One of a later second is kept, as before; one
  issued before the act began is held or in the store by the time it is asked.
* *A disable followed by an enable.* `enabledAgain()` is asked at that moment
  too, so an enable that came while the event was acted on is honoured.
* *Two runs at once.* The scheduler gives a realm's run to one process until
  its time limit; past it `stillOwner()` answers false and the old run takes
  no further SET. Where two do overlap each token is revoked once, and the
  inbox row is one, keyed by the `jti`.
* *A node that dies.* **An acknowledgement waits for the commit of what the
  event ended** (`commitBeforeAcknowledging()`), where it used to race it: a
  node that died between the two lost the revocation and the SET. Dying
  before it leaves the SET queued, and acting on it again ends nothing twice.

**"Could not be read" is not "none".** A failed index read used to answer no
tokens, and the SET was acknowledged having revoked nothing. Now what could be
read is ended, the SET stays queued unrecorded, and so does everything behind
it (`STS-SSF-0177`), **for as long as that lasts**: it may be a revocation, and
while the store cannot be read nothing behind it could be acted on either. The
log says so once when it begins and once when it ends, in each process that
ran the poll meanwhile. A row that is read and will not open is not waited
for, nor is an act that threw: the event is recorded as failed and
acknowledged, with an ERROR under `STS-SSF-0111`, once per change of what
stopped it rather than per event, and ended by an info line once the surface
has acted for `ACT_FAILURE_QUIET_MS` without a failure. **However many
tokens there are, one poll ends them all**: they are read a page at a time
from a cursor (`oauth-oidc/CLAUDE.md`, *More tokens than one question
answers*).

**What nothing would send again goes to the job that revokes what an act could
not** (`oauth2.authorization-revocation`, #3258, `oauth-oidc/CLAUDE.md`): what
a SET pushed to a surface could not read, and a row that will not open,
however its SET arrived. A SET that stays queued or owed is not handed to it.

**The same holds for a signal that waits to be DECIDED on** (`owed_signals.ts`,
#3263): where what it ends cannot be read when it is answered, it stays owed
and its one-time claim is given back, or is kept on the row as `begun` where
the store would not take it back. It is given up after 29 days
(`STS-SSF-0175`).

**What bounds that wait is the transmitter's queue.** A stream holds
`ssf.maxQueuedEvents` (200 by default, 10,000 at most); past it `poll()` (on
demand) or `enqueue()` (held whole) drops the OLDEST, which here is the event
being waited for, with a `queue` line in the stream's log and nothing in the
service's. A row also expires after `QUEUED_KEEP_MS`, seven days. The queue is
itself in the store: a process that cannot read it sees only what it holds,
so an outage of the whole store drops nothing because of itself.

**A RUN WHOSE STEPS TAKE A SECOND SAYS WHERE (#2614, 2026-12-19)**, at info:
finding what is waiting, and per SET reading and verifying, `actOn()`,
`record_()` with `keepAnnouncement()`, the audit row; the longest SET; and the
time awaited (the loopback polls, the catch-ups, the commits). Times elapsed
since 2026-12-24: STS-STORE-0192 says what was HELD. Figures only, never a SET
or who it named. `tests/internal_signals_poll.js` P3, P6b.

**2. TWO OF `ssf_http.ts`'s FOUR BOUNDS DO NOT APPLY TO THAT ONE ADDRESS, AND A
THIRD DELIBERATELY DOES.** `ssf.pushAllowedHosts` exists to stop this service
dialling a host somebody named in a stream configuration, and this host is not
named by anybody — it is computed from `global.port`. The https rule exists
because a SET is somebody's security posture in transit, and a request from this
process to itself does not traverse a network. **`ssf.pushDelivery` does not
govern the poll (#771)**: it stops this service POSTing an event to an address a
receiver chose, and a poll is the receiver dialling the transmitter. It still
governs a stream an operator set back to push, and `status()` says so then. `isOwnLoopback()` is an
ORIGIN comparison and never a substring match, and `tests/ssf_receivers.js`
asserts the refusal rather than the match.

**3. THE ANCHOR IS PINNED RATHER THAN THE CHECK RELAXED.** The listener's
certificate is issued by this service's own Root (or, with none, is
self-signed per start) — nobody a public truststore knows — so the ordinary
check would refuse every internal push, and `ssf.pushSkipTlsVerification` is
NOT the way round it, because that setting turns the check off for every
receiver in the world to fix a connection to ourselves — and is not honoured in
product mode at all (#171). Our own trust anchor
(`tls_server.serverCertificate().trustAnchorPem`), the hostname check skipped:
`oidc_rp.js`'s back channel does exactly this and these are the same three
lines.

**4. THE STREAMS ARE IN EVERY REALM.** This point once contrasted them with the
console's client entry, seeded in the default realm only; that entry is in
every realm since 2026-09-11 (`applications.js`), so the contrast is gone and
the reason is the streams' own: events happen in the realm they happen in,
streams are per realm, and the console draws one realm at a time — so a
console with no stream in `acme` would show an empty page in `acme` while
`acme`'s sessions were being revoked. **A client entry is about signing
somebody IN and a stream is about what HAPPENED.**

**5. THE RECEIVE ENDPOINTS ARE GUARDED BY THE STREAM'S OWN
`authorization_header`** — on a stream set to push; since #771 the same derived
value is the credential each surface PRESENTS at `/ssf/poll` instead — minted
per stream and per start and given to nothing but this service's own
transmitter, compared in constant time; then the `aud`,
refusing `invalid_audience`; then the signature. **That member had never been
set by anything here before** — a receiver supplies it, and this service had
never been one — so the code path that sends it had never run against a receiver
that reads it. It is what lets `/admin/signals/receive` sit outside the console's
gate without being a hole, which `admin-ui/CLAUDE.md` argues as the console's
third gate exemption.

**AND IT IS DERIVED RATHER THAN RANDOM SINCE 2026-09-11, WHICH IS THE ONE PLACE
"per start" WAS NOT A COMPLETE SENTENCE.** `seedStreams()` runs at startup in
whichever process is starting, and a dispatched service starts FOUR: the front
process and every request worker load the whole protocol stack. These streams
are minted state, which development mode neither persists nor coordinates, so
nothing reconciled them afterwards — each process seeded its own pair with its
own `randomId(32)`. The transmitter ran in the process the event happened in and
the loopback push landed on whichever worker the front process routed it to, so
the two almost never agreed: **every push this service made to itself was
refused with "the wrong authorization header"**.

Measured on 2026-09-11 in `dispatch` mode: **132,546 refused pushes in half an
hour** across eight realms, while the SCIM bulk load ran — a real HTTP request
each, through the proxy, competing with the traffic under test for the workers'
unix sockets until they answered `EAGAIN`. That job died on the suite's
thirty-minute bound.

**NOTHING COULD SEE IT, AND THAT IS THE part worth keeping.** No assertion
anywhere fails when a receiver hears nothing: an inbox that was never delivered
to and an inbox that refused everything are the same empty page, and
`ssf/CLAUDE.md`'s own list of what an empty inbox can mean did not have this on
it. The only signal was a `warn` line in a log nobody reads while the suite is
green.

So the token is DERIVED — one per-run secret in the environment, which a forked
worker inherits (the cluster's shared secret since #46; see *Several nodes*
above), and an HMAC over the realm and the surface, so every process
arrives at the same answer without being told and the console's token is still
not the portal's. `crypto.js`'s `deriveSharedCredential()` is the derivation,
because that is the one place this service does cryptography.
`tests/ssf_receivers.js` asserts it by computing what a SECOND process would
derive rather than by starting one — the property is that two processes agree
WITHOUT talking, so a test that made them talk would be testing something else.

**6. THE PORTAL'S FILTER FAILS CLOSED AND THAT IS A RULE RATHER THAN A
SETTING.** One stream carries events about everybody the portal serves, so the
narrowing is on the way out and the person is composed from the session and from
nothing else. An identifier the filter cannot resolve to an account — a phone
number, an opaque id this service did not compose — is **not** a match: showing
one person another person's account lockout is a disclosure, and failing to show
somebody one of their own is an incomplete page, and those are not the same size
of mistake. The page says so out loud. `portal/CLAUDE.md` argues it as this
directory's hardest A01 case.

**AND ONE THING IT COST OUTSIDE SHARED SIGNALS ENTIRELY, WHICH NOTHING HERE
WOULD HAVE PREDICTED.** `authn.js` mints an ARRIVAL SESSION on the front doors,
matched by prefix, and both receive endpoints are registered UNDER a front door
— `/admin` and `/portal`. So every delivered event minted a browser session for
a machine that will never send the cookie back: a service telling its own
console about every sign-in minted a second session for every session. That is
the failure that file's own comment names ("one row per metadata poll, for
ever") arriving from a direction a prefix match cannot see, and it is fixed by
`NOT_ARRIVAL_PATHS` there rather than by moving the endpoints, because the path
is what says which receiver a SET was delivered to. **It was found by running
the thing, not by reading it.**

**WHAT THE READING OF A SET COST THIS DIRECTORY** is three functions moving:
`readSet()`, `verifySet()` and `publicKeyForHeader()` are `ssf_events.js`'s now
and were private to `ssf.ts`, because three receivers reading a SET three ways
would be three opinions about what arrived. Building a SET and reading one back
are the two directions of one format and belong in one file.

## AND THEY ACT ON WHAT THEY RECEIVE (#62, 2026-09-22)

rcbj asked for "surfaces act on signals". Until then both receivers only
recorded what arrived. #117 pointed out that recording only was the one thing
keeping an unverified SET harmless. So acting came with #117's rule, and the
rule is enforced in code, not in policy.

* **Nothing acts on a SET unless it verified.** `actOn()` runs only for a
  SET that passed every check `accept()` makes (typ, iss, aud) AND whose
  signature verified. That holds whatever `ssf.receiveRequireSignature` says
  about accepting it. An unverified SET is recorded, and nothing else
  happens.
* **What a verified SET may do is policy.** `xacml/xacml_signal_pep.ts` asks
  the built-in `signal-response` policy (`xacml.signalResponsePolicy`) once
  per event type in the SET. Its one reaction today, `signal-end-sessions`,
  ends the RECEIVING surface's own relying-party sessions for the person
  named, through `authn.endRelyingPartySessions()`. It never ends the
  provider's sessions: those are the transmitter's to end, and it has
  usually ended them already (the cascade in `dropSession()`).
* **Who the SET is about is `isAbout()`**, the portal's fail-closed match,
  with the person composed as `personOf()` composes one.
* **Confined to the realm the SET arrived in.** The console keeps every
  realm's sessions in the default realm's partition, so a session is matched
  on the realm it came from (`derivedFromRealm`) as well as the person.
  `alice` in one realm is not `alice` in another.
* **Development observes** (`mode.observesSignalsOnly()`), unless
  `ssf.actOnSignalsInDevelopment` is on. A suite driving the console emits
  events about the people it is signed in as.
* **The row says what was done.** `reactions` is written onto the inbox row
  BEFORE the row is recorded, because rows are written once and never
  rewritten. The row shows whether it was taken and how many sessions it
  ended, observed, or failed (`STS-SSF-0111`). A policy that cannot be
  loaded is `STS-SSF-0110`.

**AN INBOX ROW KEEPS THE SET'S DIGEST, NEVER THE SET (#614).** A row is
`tokenDigest` (`crypto.credentialDigest()` of the compact SET), the header
and the claims read when it arrived, and the verdict and reactions decided
then. It kept the whole signed token until #614 — 1–4 kB a row, up to
`ssf.maxReceivedEvents` per surface per realm, replicated into every process
— for a `describeEntry()` option, `withToken`, that no page, operation or
test ever passed. The option is gone and every described row carries
`tokenDigest`, which matches a row against the SET a transmitter logged.
The OUTBOUND stores stay whole, and that is the exception the issue names:
`ssf_streams.queued` and `ssf_streams.deadLetters` hold the SET until the
receiver acknowledges it, because a poll (RFC 8936) or a re-push sends those
exact bytes. `tests/vc_store_digests.js` section 7 holds the inbox's shape.

`tests/signal_response.js` covers the policy, its decisions, and a real
signed SET through `accept()`: development observes; the person's own
console session is ended, once; somebody else's event, an unverified SET
and an unpermitted event end nothing; and a disabled policy ends nothing.

**A FEDERATION PARTNER's events are acted on since #153** (see *A PARTNER'S
SHARED SIGNALS*, below; on the relationship since #373), under the same
rule: nothing acts unless the SET verified, and what it does is the same
policy's decision. **Since #432 that includes `signal-revoke-grants`** — a
partner's word about a person revokes their GNAP and OAuth grants and tokens,
behind `ssf.signalsRevokeGrants` — and only from a partner: this surface's
own receivers hear this service's own events.

---

## A STATIC SURFACE HOLDS A TOKEN, AND `/report` IS THE THIRD RECEIVER (#1042, 2026-10-27)

rcbj: "I want /report to be a third receiver. Fix the admin console and user
portal so that they correctly receive and process CAEP / RISC signals
again."

**What had stopped working.** `signal-end-sessions` ends the receiving
surface's relying-party sessions (`authn.endRelyingPartySessions()`), and
since #446 (the console) and #568 (the portal) neither surface makes one:
each is a static application holding a DPoP-bound token its own client was
issued. Only the embedded debugger still runs the server-side flow. So
every verified signal recorded "ended 0" and changed nothing; what still
held a person out was the token gates' own three checks (a revoked jti, a
disabled account, an ended sign-on session).

**What the reaction does now** (`SsfReceivers.revokeSurfaceTokens()`): it
still ends any relying-party session the surface has, and it revokes the
tokens the surface's OWN client holds for the person — `sts-admin-console`,
`sts-user-portal`, `sts-report`, the `audience` on its SURFACES row — so
the next call to `/admin-api`, `/account-api` or `/report-api` is refused
and the surface signs in again. Four tests on each token, the session's
rules read for a token:

* issued to this surface's client, and no other (the store's to answer
  since #2614);
* `isAbout()` on the token's own username and subject (and the address the
  directory's mail index gives a name), fail-closed as the portal's page is;
* a `session-revoked` naming a session reaches only tokens issued on it
  (`record.sessionId`);
* a token issued at or after the event instant is left alone. Compare the
  event timestamp in epoch seconds with the token register's millisecond
  issuance time directly, so a token from the same second is not revoked —
  the event's
  `event_timestamp`, else the SET's `toe`, else its `iat` (2026-11-10: RISC
  gives `event_timestamp` to one type of fourteen, so an activation or reset
  link's `account-credential-change-required` narrowed nothing and revoked a
  portal token issued on a sign-in made after the link; G9, G10);
* and a `credential-change` whose `change_type` is `create` reaches no
  token and no session (2026-10-27, run #4 of the suite): a credential
  ADDED takes nothing away, and the suite's own habit — create a person
  with a password, sign them in within the same second — met the delivery
  a moment later and "the same second is ended". `update`, `revoke` and
  `delete` still end them. `tests/signal_response.js` E4b and G1b;
* and a RISC `account-disabled` about a person who is ENABLED now reaches
  nothing (the same day): the disable ended what it had to end when it
  happened, and an enable superseded it before the event was acted on —
  `sts_second_factor_doors` disables, enables and signs the person in to
  the portal within one second. Asked of `account_state.isDisabled()` per
  token; where nothing can be asked the event acts. G7 and G8.
* **and a RISC event reporting the ACCOUNT HOLDER'S OWN act reaches nothing
  (2026-11-03)** — the `initiating_entity: user` rule for the profile that
  has no such member. A person revoking their own RFC 7523/7522 key pair
  (#1290) or TLS client certificate for `keyCompromise` on the portal sends
  CAEP's `credential-change` revoke (`user`, skipped) AND RISC's
  `credential-compromise`; the portal acted on the second and revoked the
  token the person had just made the report with, refresh token included,
  so the portal's next call was `STS-ACCOUNT-0007`
  (`sts_portal_signing_key` section 9, single-node: development only
  observes). **The fact is not put on the wire**, since RISC defines no
  member for it: `ssf.ts`'s `sendOneRiscEvent()` notes the act's `txn` on
  the account's RISC row (`risc.ts`'s `noteOwnAct()`, `ownActs`, bounded by
  `risc.eventsPerAccount`) when the door said `initiatingEntity: 'user'`,
  before any SET of it is built, and `actOn()` skips a RISC SET whose `txn`
  that row names (`ownAct()`). Only this service's own receivers share the
  register, so a partner or a remote receiver is told exactly what it was.
  A detector's compromise and an administrator's still act. **A SET whose
  row the receiving process has not yet applied** was a third, a race the
  change-log's latency bounded: the internal poll runs on whichever request
  worker the scheduler picks, and in run 45236493306's mariadb mode (three
  workers) it acted on the person's own report and revoked their portal
  token. Since then `pollSurface()` pulls the change log
  (`catchUpBeforeTaking()`, `persistence.syncNow()`) before it takes a
  batch: the SET it was answered was committed, and the row was written
  before it. A pull that fails still errs towards acting. H1 to H4.

**FOUND THROUGH THE INDEX, NEVER A WALK** (`tokenKeysNamed()`): the token
register's `u:` and `s:` keys for every identifier the SET spells, and for
an address the people the directory's mail index names (the directory found
in the require cache, never required). Every password write sends a signal
to every surface, and #767 measured what a walk per signal cost. Revoked
through `admin_stats.revokeUnderAsync()` with the initiating entity `policy`; the
row's reaction carries `revoked` beside `ended`, and the `ssf.event.act`
audit row says both.

**`/report` IS THE THIRD SURFACE** (`id: 'report'`, audience `sts-report`,
`sees: 'own'`): a stream per realm seeded with the others, polled by the
same job, a receive endpoint at `/report/signals/receive` for a stream set
back to push (`report/report_app.ts`), and `GET /report-api/signals`
(the application's Signals page was removed by #1090; the API stays). The receiver row says `own` — the portal's
fail-closed rule — and the report API widens it to the realm for a report
ADMINISTRATOR (`rights.isAdmin()`), as the console sees everything for an
administrator; an application caller sees nothing.

**AND THE CONSOLE'S RECEIVE ENDPOINT IS BACK.** The #446 cutover deleted
`POST /admin/signals/receive` with the server-rendered pages, so a console
stream an operator set back to push was POSTed to a 404 (the static shell's
STS-ADMIN-0843) while the portal's twin answered. It is registered above
the shell again, STS-ADMIN-0019 un-retired for its refusals.

`tests/signal_response.js` section G, `tests/ssf_receivers.js` section A and
`tests/report_access_policy.js` C32-C34 hold it.

## AN ANNOUNCEMENT RIDES THE RECEIVER STREAMS (#1086, 2026-10-28)

rcbj: an administrator broadcasts a message to everybody signed in to the
console, the portal and reports, shown as a banner; "if the CAEP SSF stream
can be reused for this signal, do that". So it is one more member of the `sts`
family, `announcement` (no subject; `realm`, `message`, `surfaces`), on the
three internal receiver streams and nowhere else:

* **Sending** is `ssf.ts`'s `broadcastAnnouncement()`, from
  `/admin/broadcast` and `POST /admin-api/broadcast/send`. It refuses
  (STS-SSF-0153) an empty or over-long message (`ssf.announcementMaxChars`)
  and an unknown surface, and sends only to the internal stream of each
  surface chosen, found by `receivers.streamFor()` — never to a remote
  receiver that asked for every `sts` type, which has no tab to draw it in.
  **Never by the `internalSurface` marker alone (#1088)**: the marker is the
  half of a record a persisted round trip can lose, and on 8081 a sender
  that selected by it found nothing. Nothing delivered is STS-SSF-0154, and
  the answer names each surface's reason (no stream, disabled, does not
  take the event). `everyRealm` runs it in every realm; WHO may ask
  for that is the API's check (a service administrator in the default realm,
  `broadcastView()`), not this file's.
* **The streams ask for it**: `seedStreams()` adds it to what they request,
  and `askForAnnouncements()` adds it, once, to a stream seeded before it
  existed (`moveToPoll()`'s argument; a disabled stream is left alone).
* **The receiver keeps it**: after `actOn()`, `keepAnnouncement()` puts a
  VERIFIED announcement naming the surface in `ssf_receivers.announcements`
  (persisted, so the worker a tab's poll lands on has what the leader's
  internal poll took in; rare, so replicating it costs nothing). An
  unverified one stays in the inbox and is shown to nobody — #117's rule for
  acting, read for showing.
* **A tab collects it**: `announcementsFor(surface, since)`, behind
  `/admin-api/announcements`, `/account-api/announcements` and
  `/report-api/announcements`. The first ask answers only `now`; the tab
  sends THAT `now` as `since` ever after (a fixed point, so a row a lagging
  replica had not applied is found by the next ask) and skips ids it has
  drawn. A row past `ssf.announcementKeepS` is never answered and is deleted
  by the read that finds it — the read-side expiry, no sweep and no timer.
* **The `attention` event (#3322)** goes to the portal's stream alone and names
  a person and a page. The portal's receiver keeps it (`keepAttention()`), and
  the portal's ask for announcements answers it to that person's own token
  only. A page nobody signalled still works: it is read when it is opened.
* **The banner** is `common/web_announcements.ts`, one class all three
  runtimes start (the console when its shell is fetched, again on a realm
  switch; the portal with `/me`; reports at its first paint with a token),
  asking through `sendOnce()` so a background poll never begins a sign-in.
  The message is `textContent`; styles go through the CSSOM.

`tests/ssf_announcements.js` holds all of it.

## THE OPT-OUT GATE, AND THE EXCEPTION WITHOUT WHICH IT IS A TRAP

RISC section 2.8 gives an account three states — `opt-in`,
`opt-out-initiated`, `opt-out` — and says the last means it is NOT
participating in event exchange. `risc.honourOptOut` is on by default because
that is the conforming behaviour, and a suppressed event is counted on the row
(`suppressed`), which is the one number in this console that says a receiver
heard nothing **on purpose**.

**The four opt-out events are never suppressed**, and that exception is the
whole rule rather than a convenience:

* `opt-out-effective` is the event that ANNOUNCES the account has reached the
  silent state. Gating it would enter that state without telling anybody, so a
  receiver would see the signals simply stop — indistinguishable at the far end
  from a transmitter that has gone down.
* `opt-in` is sent FROM the opt-out state by definition. It is the only way a
  receiver ever learns the account came back, and gating it would make the
  opt-out permanent for every receiver in the world.

The middle state exchanges everything, and the specification says why: it
exists to stop a hijacker from opting out the moment they take an account over
and silencing the very events that would report them.

**AND THE GATE IS FOR AN ACCOUNT HOLDER, WHICH TWO KINDS OF ACCOUNT HAVE NOT
(#221 P5, rcbj's decision of 2026-10-05).** An APPLICATION entry and a SERVICE
ACCOUNT (a person entry flagged `stsServiceAccount`) have nobody whose choice
section 2.8's opt-out is. So `risc.optOutApplies()` answers no for both, and
the gate is NOT APPLIED — and says so rather than silently: `gate()` answers
`notApplicable` with the sentence, the row keeps it in its notes once,
`optOutOf()` offers no move and carries `applies: false` and `why`,
`report()` carries `optOutApplies`, and `/portal/signals` shows a service
account the sentence instead of a button (a POST of a move is the same 409,
STS-PORTAL-0075, with that sentence). Whether a person entry IS a service
account is read off the directory write (`RiscRegister.serviceAccountIn()`,
the attribute), the one function to point at P1's `isServiceAccount()` when
`common/service_accounts.ts` lands.

**One more asymmetry, and it looks like a bug until it is stated.** A
suppressed AUTOMATIC event still moves the register and a suppressed HAND
EMISSION does not. In `observe()` the directory really changed — somebody was
deleted, `active` really did go false — so the register follows the act whether
or not anybody was told. In `riscEmit()` the act IS the emission: nothing
happened except that somebody asked this service to say something and it did
not, and applying the state would leave a register asserting that an account
was purged on the strength of a message never sent.

---

## WHAT RISC IS SENT BY ITSELF, AND FROM WHERE (rewritten for #146, 2026-09-22)

| Act | Event | Where it is noticed |
|---|---|---|
| a person is deleted | `account-purged` | `deletePerson()` and the LDAP delete handler |
| `pwdAccountLockedTime` appears | `account-disabled`, with `reason` only when an administrator gave one (`hijacking`, `bulk-account`) | every write of the entry: `account_state.ts`'s disable, SCIM `active: false`, an `ldapmodify` |
| `pwdAccountLockedTime` goes | `account-enabled` | the same |
| any value of `mail` / `telephoneNumber` / `mobile` moves or is removed | `identifier-changed`, the subject the OLD value, `new-value` absent for a removal (#234) | the same |
| a create or a contact change takes an address another account released within `risc.recycleWindowDays` | `identifier-recycled`, the subject the address | the same, read against the register's `releasedIdentifiers` |
| the recovery address (first `mail`, verified or not) added, changed, removed or verified on an UPDATE | `recovery-information-changed`, after any `identifier-changed` (#235) | every write of the entry, `writePersonFlag()`'s of `stsMailVerified` included |
| a password reset, a reset link, an activation link for somebody who exists (#235) | `account-credential-change-required` | the admin doors (`observeAct()`) |
| a reset link, an activation link for somebody who exists, a recovery code at sign-in (#235) | `recovery-activated` | the admin door, `authn.ts` `finishBackupCode()` |
| a reset marked "the credential was compromised" | `credential-compromise` (`password`) | the admin doors |
| recovery codes cleared, or confirmed on the portal, or ONE SPENT at sign-in or on the forgot-password form (#235) | `recovery-information-changed` | the admin doors, `/portal/mfa`, `finishBackupCode()`, `mail_uses.ts` `requestReset()` |
| the account holder opts out, cancels, opts in | `opt-out-initiated`, `opt-out-cancelled`, `opt-in` | `POST /portal/signals` |
| an opt-out's delay has passed | `opt-out-effective` | the `risc.opt-out-effective` scheduler job |

**THE DIRECTORY OBSERVER SITS ON THE STORE AND NOT ON A DOOR**, which is why
there are several call sites in `ldap_server.js` rather than one in `scim.js`.
The same act reaches this directory over SCIM, over LDAP and from the console,
and a feature that noticed only the SCIM one would report a deprovisioning
done with a PATCH and stay silent about one done with an `ldapmodify`. That is
a transmitter lying by omission about half its own traffic. **CAEP shipped
exactly that defect for one revision** (`session-presented` from the OAuth2
authorization endpoint alone), and it took a test naming every protocol to
find it, because a count of zero is also what *nobody asked for that type*
looks like.

**AND IT IS HANDED THE ATTRIBUTES BEFORE AND AFTER, AND `risc.ts` DECIDES.**
The directory knows what a write is; it does not know that a lock appearing is
an `account-disabled`. The one thing it carries besides the attributes is the
administrator's RISC `reason` for a disable (`notice.reason`, threaded from
`admin_actions.ts` through `account_state.ts`, `credentials.ts` and
`writePersonFlag()`). A reason is never invented. Until #146 every disable
said `hijacking`, which told receivers an account had been taken over when
somebody had merely left.

**AN ABSENT ENTRY IS NOT AN ACTIVE ONE.** `activeIn()` answers `null` for a
create's `before` and a delete's `after`, so creating a person is not an
`account-enabled` and deleting a disabled one is not either.

**A NAME TAKEN AGAIN STARTS FRESH (2026-11-16, #1612's rule).** The register
is keyed by the name and keeps a `purged` row on purpose, so a person made
again under a deleted person's name found it — the holder's opt-out (which
`gate()` honours by suppressing every event), the credential standing, the
counts. `retireNamesake()` runs on every person's write (from
`riscAutoEmit()` before SSF's switch is read, and from `observe()`): when the
write's entry has a `urn:uuid:` other than the one the row recorded, the row
is MOVED to that recorded subject — still on `/admin/risc-accounts`, still
matched by `matchAccount()` — and the name starts with no row. A row with no
recorded subject is moved when it is `purged`, under `<name>#<updatedAt>`. A
rename keeps the subject, and its row. `ldap/CLAUDE.md` has the rest of what
a delete forgets.

**`identifier-recycled` IS READ FROM THE REGISTER'S OWN HISTORY.**
- Each row keeps `releasedIdentifiers`: an address it moved off, or everything
  it held when purged, each with its time.
- An account taking one of those within the window is the act, and the event's
  subject is the address.
- The memory is the register's, so it is also bounded by
  `risc.maxAccountsTracked`: a trimmed row forgets what it released.

**THE ACCOUNT HOLDER'S OPT-OUT.** Section 2.8 makes it their choice, so
`/portal/signals` offers the one move the state diagram allows from where the
account is (`risc.optOutOf()`).
- Opting out stays in `opt-out-initiated`, and receivers keep being told
  everything, until `risc.optOutDelayHours` has passed; the scheduler job then
  sends `opt-out-effective`. The delay is the section's own defence: somebody
  who has just taken an account over cannot silence it at once.
- The row's `optOutInitiatedAt` is what the job reads. It is set on both paths
  that move the state: `applyOptOut()` when the event is transmitted, and
  `applyActLocally()` when it is not.
- A move is refused unless the register actually moved (STS-PORTAL-0075 and
  -0076). With Shared Signals off there is nothing to record it.

**Three older gaps #146's HTTP job found:**
- **`createUser()` never told the account observer.** The console,
  `/admin-api` and SCIM all create through it, and only an LDAP add told the
  observer. So an account created disabled sent no `account-disabled`, and a
  created address could not be recycled. It calls `noteAccountChange()` now.
- **Identifiers are released when the directory says so** (`observe()`), not
  only when an event about it has been delivered. The next write can take the
  address before a push has come back.
- **A `phone_number` subject is read back** (`accountIdOf()`). A transmitted
  phone `identifier-changed` matched no account before, and
  `applyToState()`'s identifier branch filed every change as the email.

**`optOutsDue()` CLAIMS what it returns.** The state moves to `opt-out` only
after delivery, so without the claim a second run of the job would send
`opt-out-effective` twice (seen).

**Not here:**
- ~~`credential-compromise` has no detector (#62).~~ Since #62 risk scoring's
  reaction sends one, and since #231 (2026-09-26) five detectors do: see
  *Detected compromises, and the last credentials* below.
- ~~A person cannot start recovery themselves until there is a mail channel
  (#63).~~ Since #63 (2026-09-22) a person starts it at
  `/portal/forgot-password`, and `recovery-activated` is sent with the person
  as the initiating entity (`common/mail_uses.ts`).
- ~~The deprecated `sessions-revoked` is by hand only.~~ Since #164 a person's
  device compromised or removed sends it (the table below), where
  `risc.autoEmitTypes` names it, which by default it does not. By hand it is
  always available.
- A received event is acted on only by the console's and portal's own
  receivers (#62), and by a realm receiving a federation partner's Shared
  Signals (#153, #373).

---

## THE HOLDER'S CHOICE, IDENTIFIERS AS SETS, AND RECOVERY (#233-#235, 2026-09-26)

**A RESET OR CLEAR OF THE REGISTER NEVER MOVES THE OPT STATE (#233).** Until
then `reset()` put a row back to `opt-in` and `clear()` dropped it, sending
nothing: a receiver told `opt-out-initiated` or `opt-out-effective` went on
believing the account was opted out while this transmitter behaved as if it
had opted in, and a pending opt-out never became effective. Sending
`opt-out-cancelled` or `opt-in` from the reset was the other mend, and it
would be an administrator making the holder's section 2.8 choice for them.
So `reset()` keeps `optOut` and `optOutInitiatedAt`, and `clear()` re-creates
blank every row not in `opt-in`, keeping both; the job still finds a pending
one. `tests/risc_register.js` N.

**EVERY VALUE, AS A SET (#234).** `identifierMoves()` read the first `mail` and
the first of `telephoneNumber` then `mobile`, and wanted an old AND a new one.
Now each format's values (`mail`; `telephoneNumber` with `mobile`) are a set
before and after. A value that LEFT is a change, paired with one that arrived
in the same attribute first and then anywhere in the format; unpaired, it is a
removal, sent without `new-value` (section 2.5 makes it optional). Every value
that left is released, a purge releases every value held, and every value that
ARRIVED is checked for recycling. A number moving between the two phone
attributes is no change, nor is an address changing case (addresses compare
case-insensitively). The subject names the value that moved, so
`moveIdentifier()` moves the row's `email`/`phone` only when that value WAS
the row's; `followEntry()` then sets them from the entry's first values. An
absent entry — a create's before, a delete's after — has no moves.

**THE RECOVERY ADDRESS IS READ OFF THE WRITE (#235).** `recoveryChannelActs()`
takes the channel to be the first `mail` and whether `stsMailVerified` names
it, because that is what `/portal/forgot-password` mails. Any change of that
pair on an UPDATE is one `recovery-information-changed` (section 2.10: "a
recovery email address was added or removed"), after the
`identifier-changed` a change of address also is. A create, and a second
address, are not. `ldap_server.js`'s `writePersonFlag()` now hands a write of
`stsMailVerified` to the account observer, which is how the portal's
verification link is heard; it did not before. **The other two #235 items are
door calls through `account_signals.ts`**: a recovery code spent sends
`recovery-information-changed` (the set shrank) and, at sign-in,
`recovery-activated` with `mailNotice: false`; an activation link for somebody
who exists sends `recovery-activated` and
`account-credential-change-required`, as issue-password-reset does, and one
issued at create sends nothing. `tests/risc_identifiers_recovery.js`,
`tests/mail.js` 15f, `tests/protocol/sts_risc_register_recovery.js`.

**AND THE CAP NEVER FORGETS AN OPT-OUT (#260).** `trim()`
(`risc.maxAccountsTracked`) drops the oldest OPTED-IN row, never a row whose
holder opted out and never the row just added. When nothing else is left to
drop, the register stays over its cap and logs `STS-SSF-0130` rather than
choose whose choice to lose. `tests/risc_register.js` section O.

**A DIRECTORY WRITE KEEPS A ROW ONLY WHEN IT LEAVES THE REGISTER SOMETHING TO
REMEMBER (#618 phase 2, 2026-10-14).** `observe()` made a row for every
account any write touched, so a bulk load wrote one blank row per person and,
past the cap, journalled the eviction of the oldest — about 2.3 of the 9.7
change-log rows each LDAP add cost on 8081, for a register that holds the
last two hundred accounts anyway. A row the write would make is now kept
(`keepsFreshRow()`) when the write produced an act — which covers every write
that releases an identifier, the history `identifier-recycled` is read from
— or names a service account, which the opt-out gate reads off the row. A
row the register already holds is updated as before. Every reader answers an
absent row with the row's defaults (`opt-in`, the gate applies, `get()` is
null), and the next write that matters makes the row from its own snapshot.
**What is given up**: `/admin/risc-accounts` listing accounts nothing has
happened to, and a hand-sent event naming such an account's address or
number being matched to it rather than to the identifier — what every
account past the cap already got. `tests/change_rows_per_add.js` section 3,
`tests/risc_acts_units.js` G (its row is made by hand now).

---

## A BURST OF RISC EVENTS IS ONE LINE (#351, 2026-09-29)

A SCIM Bulk of a thousand deletes is a thousand `account-purged` events, and
each said "went to N of M stream(s)" (or "NO STREAM takes it") at info.
Every SET is still built and sent per subject, as SSF requires; only the
sentence is gathered. `riscTally()` counts each event's outcome by type, and
once nothing is in flight and the event loop has turned it says the burst:
the old sentence word for word when it was one event, a count when it was
more. `/admin/risc-accounts` keeps the per-account record either way.

## THREE THINGS ABOUT RISC'S ROWS THAT SURPRISE SOMEBODY WHO KNOWS CAEP

* **Eleven of the fourteen have no payload members at all**, and only
  `credential-compromise` has a required one. **The subject carries the entire
  message**, so a subject naming the wrong person is not a partly wrong event —
  it is a wholly wrong one with nothing else in it to notice by. That is what
  makes `risc.subjectFormat` the consequential setting in the group.
* **The four common claims are not common here.** CAEP section 2 gives four to
  all eight of its events. RISC gives THREE — no `initiating_entity` — and
  gives them to exactly ONE of its fourteen. A reader porting CAEP's
  `withCommon()` across would attach four members to fourteen rows and produce
  thirteen events carrying members their specification does not define, which
  nothing would report.
* **One member name in the whole of Shared Signals uses a hyphen**, and it is
  `identifier-changed`'s `new-value`. `new_value` typed from habit produces an
  event that is well-formed, delivers, and tells the receiver nothing.
  `nearestMember()` in `ssf_events.js` names the near miss, and the generator
  deliberately does **not** silently correct it: a mock that quietly repaired
  the commonest mistake in an event type would be a mock that hid it.

**AND ONE OF THE FOURTEEN IS DEPRECATED BY ITS OWN SPECIFICATION.**
`sessions-revoked` — plural, every session the account has — is replaced by
CAEP's `session-revoked` — singular, the one the subject names. It is offered
by default and warned about on every event, because a transmitter that cannot
produce a deprecated event cannot be used to find out what a receiver does with
one, and receivers in the field still send and expect it.

**RISC SECTION 3.1 IS THE ONLY DELIBERATE DEFECT IN THIS SERVICE THAT A
SPECIFICATION ASKS FOR BY NAME.** Google's production RISC transmitter spells a
subject identifier's discriminator `subject_type` rather than `format`; the
specification records this, says the usage is deprecated, says new services
MUST NOT use it, and then tells relying parties they need code to work around
it anyway. `risc.googleSubjectType` renames the member on every RISC subject
this service sends, and on nothing else: CAEP and SSF's own events keep
`format`, because their specifications never had the problem.

---

## WHY THE SUBJECT GRAMMAR IS WRITTEN OUT HERE

`common/crypto_impl/` and `kerberos/`'s eight codec modules began as copies of
the parent project's files, so one wire codec would not exist twice. Both are
this service's own since #1280 and are not re-synced. `ssf_subjects.js`
deliberately does not follow that copy: **one wire codec must not exist
twice.**

A subject identifier is not a wire codec. It is JSON, and the defect that
matters in it is a READING — an accepted extra member, a missing required one,
a format name spelt from memory. If both ends of this project read one
implementation, a misunderstanding they SHARE is one neither can see: the round
trip passes and the workflow interoperates with nothing.

So the debugger has `client/src/ssf_client.js`'s grammar, this service has
`ssf_subjects.js`, they were written independently, and the parent project's
`tests/ssf_protocol.js` drives one against the other **over the wire** — every
one of the eight formats, the complex subject, and three refusals. That is the
argument `common/pq_jose.js` makes about the composite construction, applied to
a grammar instead of to a signature.

**THE CLOSED MEMBER SET IS THE CHECK THAT EARNS IT.** RFC 9493 section 3 gives
each format a closed set of members and every conforming receiver MUST reject
an identifier carrying one it does not recognise — it cannot tell whether the
member NARROWS the subject. A transmitter that accepted a loose subject would
teach a receiver to send documents nothing else takes, and the sender would
never find out.

**AND TWO INDEPENDENT GRAMMARS STILL SHARED A MISTAKE, WHICH IS WORTH KNOWING
(#144, 2026-09-22).** Both copies spelt two format names from the drafts,
`issuer_subject_id` and `decentralized_identifier`, where RFC 9493 and its IANA
registry say `iss_sub` and `did`. Both also shaped the complex subject the
pre-final way, with no `"format": "complex"`. The round trip passed because
both ends were wrong in the same way. Independence catches a misreading only
one end makes, and a name both ends copied from the same draft slips through.
The check that would have caught it is the one #144 used: read the final text
and the registry, not the other implementation. This file now has the
registry's names, SSF 1.0 section 3.5's three formats and the final complex
shape. The debugger's copy is rcbj/id-proto-debugger#300.

---

## `ssf_http.ts` IS THE SECOND OUTBOUND REQUEST, AND IT IS A WEAKER CASE THAN
## THE FIRST

`federation/federation_http.ts` is the first, and its header makes an argument
this one **cannot**:

> THOSE URLS ARE SUPPLIED BY THE CALLER. THESE ARE SUPPLIED BY THE
> ADMINISTRATOR.

It enforces that by refusing to take a URL at all: `fetchJson()` takes a
relationship record and the NAME of an attribute on it, and there are three
legal names.

**A push delivery endpoint cannot work that way, and pretending otherwise would
be the dangerous version of this feature.** RFC 8935 push delivery IS the
receiver telling the transmitter where to post — that is what the delivery
method is, not an implementation choice here — so any transmitter that speaks
push takes a caller-supplied URL, including every commercial one.

So the honest statement is that this file makes an outbound request to an
address a caller chose, and these are the four bounds:

1. **`ssf.pushDelivery` turns it off entirely.** With it off this service still
   speaks the whole of SSF over POLL delivery, where nothing is dialled at all,
   and `delivery_methods_supported` then advertises only `urn:ietf:rfc:8936` —
   so a receiver finds out at stream creation rather than by never receiving
   anything.
2. **`ssf.pushAllowedHosts` is an allowlist and is EMPTY BY DEFAULT, meaning
   any.** That default is the one deliberate looseness here and it is what makes
   this usable as a mock. It is a HOST list rather than a URL list on purpose: a
   receiver legitimately moves its endpoint path and does not legitimately move
   to another host.
3. **https only, with the receiver's certificate verified** (#171, 2026-09-23).
   What travels on a push is not a credential, it is an EVENT — that somebody's
   session was revoked, that an account was disabled — which is somebody's
   security posture in transit, and the receiver's own `authorization_header`
   travels beside it. Both halves want TLS, and RFC 8935 requires the receiver
   authenticated. It was ONE setting, `ssf.pushAllowInsecure`, that allowed
   plain http AND turned verification off, and product mode honoured it. Three
   now, asked through `common/outbound_tls.ts` (shared with GNAP, federation
   and XACML): `ssf.pushAllowHttp` (development only; product refuses plain
   http, `STS-SSF-0108`), `ssf.pushSkipTlsVerification` (development only;
   ignored in product, `STS-SSF-0109`, and refused on write, `STS-CORE-0103`)
   and `ssf.pushCaFile` (a private CA beside node's store; unreadable refuses,
   `STS-CORE-0104`). This service's own receivers are exempt from all three —
   the pin in point 3 above is what that connection checks. Every insecure
   request is LOGGED rather than only the setting being logged once.
4. **No redirects, a capped body and a timeout.** A 302 from a push endpoint is
   not a protocol this service speaks, and following one would post the event —
   and the receiver's authorization header — wherever the Location said.

**One thing is NOT a bound and must not be mistaken for one.** The management
API is gated unconditionally — `mode.gatesSharedSignals()`, where this was
`ssf.authRequired` until 2026-09-06 — but Basic is a turnstile in
development: any username with any password but `invalid` passes it (in product
mode the Basic password is verified — see *Three schemes* below). **A token's
scope is tied to its client in both modes since #110 (2026-09-22)**: the token
endpoint and GNAP issue a Shared Signals scope only to a client whose
`oauthAllowedScope` declares scopes granting every permission it grants, and
write includes read (#334): declaring `ssf.manage` authorizes `ssf.read`,
and declaring only `ssf.read` does not authorize `ssf.manage`.
`undeclaredRefusal()` asks every OAuth and GNAP token whether its client
still declares a scope granting what the call needs (`STS-SSF-0107`), so
withdrawing the declaration cuts off tokens already issued
(`common/scope_policy.ts`).
"A receiver created the stream" is therefore not evidence of much.

---

## IT DOES NOT RETRY A FAILED PUSH BY DEFAULT, AND THAT IS DELIBERATE

RFC 8935 section 2.4 lets a transmitter retry. This service does not unless
`ssf.pushRetries` says to — **0 by default since that setting arrived on
2026-09-12, which is exactly the old behaviour** — because a mock that retried
would make a receiver's ONE-SHOT failure invisible: a client under test that
answers 500 to the first push and 202 to the second looks, from its own logs,
like a client that works. A deployment is the other case, and
`ssf_http.ts`'s `pushSetWithRetries()` retries only what could go differently
(no connection, a timeout, a 5xx, a 429) and never a 400 refusal, with a linear
`ssf.pushRetryDelayMs` between attempts.

~~The failure is recorded on the stream's own log, the event stays on the queue,
and `POST /admin-api/ssf/transmit` sends another when somebody asks.~~ **Since
2026-09-14 a final failure goes to the stream's DEAD-LETTER QUEUE**, with the
reason, for inspection — see the next section. Nothing resends it; `POST
/admin-api/ssf/transmit` still sends another when somebody asks.

---

## UNDELIVERABLE SETs, DEAD STREAMS AND THE PUSH CAP (2026-09-14)

**What asked for it.** A `dispatch` run's SCIM bulk load emitted two events per
directory write to forty-two push streams — forty of them other realms' console
and portal receivers, put in the default realm by the partition leak
`common/CLAUDE.md` records under `realms.js` — all at once through
`emitProtocolEvent()`'s `Promise.all()`. Every refused SET stayed on the live
queue for ever (`queueOf()` is a scan and a sort on every event sent), wrote an
`ssf.event.refused` audit row whose code put a line in the log (30,698 in one
second when a session sweep revoked 1,398 sessions), and the pushes back into
this service's own receivers filled every worker. The service answered nothing
for fourteen minutes. rcbj chose all four answers below.

**THE PUSH CAP** (`ssf_http.ts`'s `pushSetGated()`): `ssf.pushConcurrency` (8)
pushes in flight per PROCESS, the rest waiting in a queue PER RECEIVER, at
most `ssf.pushBacklog` (2000) in each; past that the push is not made and the
SET is dead-lettered with `STS-SSF-0092`. A freed slot goes to the receivers
in turn (2026-09-27): with one queue for all, a SCIM bulk load's pushes to
this service's own receivers held up the OpenID conformance suite's
solicited verification event until the suite gave up. A retry waits for a slot of its own. The
dispatcher's batch lane (`common/CLAUDE.md`, `request_pool.js`) is the other
half: the receive endpoints are batch paths.

**THE DEAD-LETTER QUEUE** (`ssf_streams.deadLetters`, a store of its own keyed
`<stream_id> <jti>` for `queued`'s reason). In: a push that failed after
`ssf.pushRetries`, a push over the backlog, everything waiting when a stream is
declared dead, and every SET sent to a dead stream — the last UNSIGNED, because
signing what nothing will receive is the cost this exists to stop. Each letter
keeps the claims, the token if signed, the reason, the code and the receiver's
status. Out: after `ssf.deadLetterRetentionS` (3600), the oldest past
`ssf.deadLetterMaxPerStream` (1000), a delivered probe, a deleted stream, or
`clear-dead-letters`. **Nothing resends a dead letter** except a probe.

**DEAD STREAMS** (`notePushFailure()` / `notePushSuccess()`). A push stream whose
pushes have all failed for `ssf.deadStreamTimeoutS` (300; 0 off) is DEAD —
four members on the record (`failingSinceMs`, `deadSinceMs`, `nextProbeAtMs`,
`deadReason`) so the state replicates with it. **It is not an SSF status**: the
stream stays `enabled`, because `paused`/`disabled` are the receiver's and the
operator's words and rewriting one would tell a receiver somebody paused it. A
dead stream is not pushed to; once per timeout the SWEEP pushes its oldest dead
letter (signing it if it was not) and a success revives it. With no letter left
it goes HALF-OPEN: the next SET is pushed and one failure kills it again. A
`verification` event is pushed to a dead stream anyway — a receiver asking to
verify is the probe it asked for. `revive` by hand refuses a live stream
(`STS-SSF-0095`).

**LOGGING IS PER STREAM OR PER SWEEP, NEVER PER SET** — rcbj's rule, "do not log
every undeliverable signal". One audit row and log line when a stream is
declared dead (`ssf.stream.dead`, `STS-SSF-0093`) and one when it revives
(`ssf.stream.revived`); one line per realm per sweep
(`ssf.deadLetterSweepS`, 60) counting what was dead-lettered since the last,
by stream and by code (`STS-SSF-0094`); a sweep that only expired or
orphaned letters writes that count at debug; and on the stream's own log one line
when a run of failures STARTS, not per failure. `ssf.event.refused` is no longer
written by a push. **Every process sweeps**: deletes are idempotent, the counts
summarised are each process's own, and `nextProbeAtMs` is set before a probe so
processes rarely probe one stream twice in a period. **In active-active mode
one process of the cluster probes** (#46; *Several nodes*, above).

**Where to look**: `/admin/ssf` (a DEAD marker, the dead letters, *Revive* and
*Drop its dead letters*), `GET /admin-api/ssf` (`streamDetail[].dead`,
`deadLetters`, and `deadLetters.pushes` — this process's cap), and `POST
/admin-api/ssf/revive` / `/clear-dead-letters`. `tests/ssf_dead_letters.js`
holds it, eight mutants caught. **The counts over every stream at once are
Monitoring → Shared Signals → Dead letters** — the next section.

**AND THE SEEDER SWEEPS ANOTHER REALM'S RECEIVER STREAMS**:
`ssf_receivers.ts`'s `sweepDuplicates()` also removes a stream whose id is
`ssf-internal-<other realm>-<surface>`, so a store that already holds the leaked
copies heals at the next start or realm creation. By id, because the endpoint of
a leaked copy names the other realm's prefix. `tests/ssf_receivers.js` B3.

## MONITORING → SHARED SIGNALS → DEAD LETTERS (2026-09-14)

`/admin/ssf/dead-letters` and `GET /admin-api/ssf/dead-letters`: every held
dead letter in the ambient realm COUNTED — by cause, error code, the receiver's
HTTP status, event type, time and stream — and the letters searched
(`dlq`, exact `dlstream` and `dlcause`) and paged (`lettersPage`). rcbj asked
for it as a new section of Monitoring → SSF; Monitoring had no such group, so
the three Shared Signals pages already there became one (`admin-ui/CLAUDE.md`).
rcbj chose: the group, all four sets of numbers, read-only with the controls a
link away on each stream's card (its own page since 2026-12-19,
`/admin/ssf/stream`), and the ambient realm only.

**`ssf_dead_letter_report.ts` IS THE ONE PLACE THE NUMBERS ARE COMPUTED**, a
library registering nothing, reached through a `deadLetters` member of
`setSignalsReporter()` rather than a slot of its own — rule 3e's test for a
new slot is a new cycle or a moved route, and a second reader of one family
through one require adds neither. `admin-core/admin_views.ts`'s
`ssfDeadLettersJson()` adds only the narrowing and the slice, for both doors.

* **THE QUEUE IS PER REALM, NOT A GLOBAL QUEUE WITH A REALM ON EACH ROW.**
  `deadLetters` is a `realms.map()` — one Map per realm partition; in
  PostgreSQL the rows share `sts_minted` with the realm in the primary key.
  rcbj asked for that to be confirmed, and it is what the page's first
  sentence says.
* **FOUR CAUSES, NOT ONE PER CODE.** `STS-SSF-0092` (backlog full), `-0093`
  (waiting when declared dead) and `-0096` (sent to a dead stream) say this
  service decided not to push; every other code is a push that FAILED, and the
  code is still on every row and in `byCode`. The cause is what an operator
  acts on differently.
* **THREE THINGS ARE PER PROCESS AND SAY SO**: the push cap — per process and
  SHARED BY EVERY REALM, the one limit here that is not per realm, so a storm
  in one realm dead-letters another's with 0092 — the recent-sweep history, and
  the since-start totals. In a dispatched service the console is answered by a
  SURFACE worker whose push gate is not the protocol workers', which is why the
  reply names the pid and the role. A sweep's *held*, *expired* and *orphaned*
  are the shared store; its *new* is its own process's pushes.
  `sweepSignalsRealm()` calls `noteSweep()` before the probes run.
* **NO TOKEN LEAVES**, as on `/admin/ssf`; a row says whether it was signed.
* **STREAM STATES ARE FOUR WORDS**: `dead` (`isDead()`), `half-open` (failing
  for at least `ssf.deadStreamTimeoutS` without being dead — what `halfOpen()`
  leaves, and one more failure kills it), `failing`, and — for letters whose
  stream this process does not hold — `unknown`. A delivering stream with no
  letters is not a row.
* **THE TIMELINE** is the retention window in round buckets (sixty at most,
  epoch-aligned); a letter older than the window is counted beside it as
  `olderThanWindow`, not piled into the first bucket.

`tests/ssf_dead_letter_report.js` holds the report and the narrowing, five
mutants caught. Verified over HTTP by hand against an isolated instance: real
refused and 503 pushes, a stream declared dead and sent to, and
`sts_metadata.js`, `admin_api.js`, `sts_admin_api_operations.js` and
`sts_admin_console.js` passing with the page and operation in their lists.

## THE THREE OUTCOMES OF A PUSH ARE THREE AND NOT TWO

A 202 is delivery. A **400 with `{err, description}`** is the receiver
REFUSING — it read the SET and would not take it — and that is a completely
different fact from a network failure. It is also the most interesting thing a
receiver ever says, and `pushSet()` reports it separately for exactly that
reason: the stream's log can then tell "nothing answered" from "the receiver
said invalid_audience".

200 and 204 are accepted as well, and **not silently**: a receiver answering one
of those is very slightly wrong, the event did arrive, and a mock that refused
would be testing the transmitter's pedantry rather than the receiver's
behaviour. The note says which it was.

---

## EACH STREAM IS ITS RECEIVER'S, AND `aud` IS THE TRANSMITTER'S (#144, 2026-09-22)

**Until this date every management call looked a stream up by id alone**, and a
`GET /ssf/stream` with no id returned every stream in the realm with its
`authorization_header`. So any caller holding the read scope could read the
console's and portal's receiver tokens (and, with #117, inject rows into their
inboxes), and any caller holding the write scope could PATCH another receiver's
`endpoint_url` to itself or delete its stream. In product mode HTTP Basic is on
by default and every verified directory person gets both scopes. SSF 1.0
section 8 says the authorization "MUST associate a Receiver with one or more
stream IDs and aud values"; nothing here did.

* **The owner is `createdBy`**: the identifier the creator authenticated as
  (`ssf_auth.ts`'s principal: a client's `client_id` in both modes, a person's
  `sub`, a GNAP client instance, a Basic username). `ssf_streams.ts`'s
  `ownedBy()` / `streamOwnedBy()` / `streamsOwnedBy()` are the only reading of
  it, and every `/ssf/*` route that takes a `stream_id` goes through
  `ssf.ts`'s `ownedStream()`.
* **Not yours answers exactly as absent: 404, the same sentence.** The
  specification's own words are "no Event Stream with the given stream_id FOR
  THIS EVENT RECEIVER", and any other answer tells a caller which ids exist.
* **This service's own two streams are nobody's.** They are marked
  `internalSurface` AT CREATION, from the context and never from the body, and
  `ownedBy()` refuses a marked stream whatever `createdBy` says. `createdBy`
  alone would not do: they are created as `internal`, and in development any
  Basic username authenticates, including that one. They are managed on
  `/admin/ssf` and through `/admin-api` only.
* **A cluster member is a stream of its own** (#1760 phase 3). Members of
  one application client authenticate as that one principal, so
  `streamsOwnedBy` cannot tell them apart. A caller may send
  `X-Iya-Pep-Name`, its registered PEP name. `GET /ssf/stream` with no
  `stream_id` then returns only the streams whose `pepMember` is that
  name, and an empty list when there are none, so the caller creates one.
  `POST /ssf/stream` records `pepMember` from the header, through
  `contextOf()`, and never from the body. A header that is present and
  not a PEP name is 400 (`STS-SSF-0163`) on that GET and that POST; it is
  not read as no header. Absent, the list is every stream of the
  principal, which is what a receiver that is not a cluster member has
  always seen. `pepMember` is bookkeeping, like `subjects` and the queue:
  `streamConfiguration()` does not put it on the wire. Poll, PUT, PATCH
  and DELETE stay by `stream_id`.
* **`ssf.maxStreams` is per owner**, and a create past it is a 403 (section
  8.1.1.1's "not allowed to create a stream"). It was per realm, so one
  receiver could use up everyone's allowance.
* **`aud` is Transmitter-Supplied** (section 8.1.1). This file used to argue the
  opposite: that `aud` was the receiver's, required and never defaulted, because
  a receiver given a default would never learn it was required. The final text
  settles it the other way, so `assignAudience()` gives a new stream the
  identifier its creator authenticated as. A receiver may instead name any of
  the values it is associated with (`audiencesFor()`: that identifier, and the
  application identifier and `ssfReceiverId` values on the application entry
  `applications.ssfAllowedEventsFor()` finds for it), and nothing else. An
  update may carry `aud`, or any other Transmitter-Supplied member, only
  unchanged (`transmitterSuppliedMismatch()`, sections 8.1.1.3/8.1.1.4).
  In-process callers that need a particular audience (the seeded receivers, the
  in-process tests) pass it as `ctx.audience`, which a remote caller cannot
  build.

The receivers still CHECK `aud`, and now `iss` and `typ` too (sections 4.1.6 and
4.1.1): `ssf_receivers.ts`'s `accept()` against the stream's own values.
`/ssf/receive` checked them against `ssf.receiveIssuers` /
`ssf.receiveAudiences` until #593 deleted it with both settings.

---

## A PERSON'S STREAM IS ABOUT THAT PERSON (#336, 2026-09-28)

**Found from a relying party's side.** A CAEP receiver signed a person in with
the authorization code grant, then created its stream with that person's
access token (the read and the write scope; the client's `oauthAllowedScope`
declared both, so #110's check passed). Under `default_subjects: ALL` it was sent every
other person's `session-established`, `credential-change` and
`risk-level-change`. The CAEP Interoperability Profile allows exactly this kind
of token (section 2.7.1: client credentials OR authorization code), and SSF
1.0 section 10.1 requires "that only authorized parties can access the shared
signals". A person is an authorized party for their own signals and nobody
else's. Basic had the same gap: in product mode every verified directory
person can create a stream.

* **What kind of party authenticated is on the decision.** `ssf_auth.ts` puts
  an `owner` on every accepted decision:
  * `person`: a token whose principal is not its own client, so it was issued
    FOR somebody. It carries the `sub` and the client.
  * `client`: the client's own token, in either spelling of `sub`.
  * `basic`: a name and password.
  * `gnap`: a GNAP application.

  `ssf.ts`'s `contextOf()` carries it to `createStream()`. It comes from the
  context and never from the body, for the same reason as `internalSurface`.
* **The owner is recorded at creation** as `ownerPerson` (`sub`, client,
  username). `ownerPersonOf()` resolves the username:
  * A public `sub` resolves through `nameForSubject()`.
  * An ephemeral one resolves through `pairwise_subjects.localFor()`, AT
    CREATION, while the mapping still exists.
  * A pairwise one cannot be reversed, so it is matched FORWARDS at delivery:
    the event's public `sub` is mapped through the owner's client and compared.
    Only for a client whose `subject_type` is `pairwise`, because asking an
    ephemeral client's mapping would mint one per event.
  * A Basic name counts as a person only when the directory holds it. In
    development any name authenticates, and every receiver under test relies
    on a made-up name keeping the old behaviour.
* **`ownerPersonCovers()` is the one decision**, asked in two places:
  * by `streamCoversSubject()`, BEFORE the subject list and the family scopes,
    so a list naming somebody else cannot widen the stream;
  * by `POST /ssf/subjects/add`, which refuses with `403 access_denied`
    (STS-SSF-0131). SSF 1.0 section 8.1.3.2 lets a transmitter ignore such a
    request silently, but a receiver that believed it had subscribed would wait
    forever. A malformed subject still gets its 400 (STS-SSF-0017) first.

  It matches:
  * an `iss_sub` by `sub`;
  * `email`, `phone_number`, `account` and `opaque` through
    `risc.accountIdOf()`, the register that already knows every identifier an
    account has had. `risc.ts` requires nothing in this directory but
    `ssf_events` and `ssf_subjects`, and it is required lazily, so there is no
    cycle;
  * `aliases` when any alias matches;
  * a complex subject by its `user` member. With no `user` it names nobody.
  * An event with no subject (SSF's own two) still goes to the stream.
* **Built in, not a registered subject scope.** It is the same shape as GNAP's
  scope (it takes events away and never adds one), but it is about who OWNS
  the stream, which is `ssf_streams.ts`'s own fact. Registering it through
  `setSubjectScope()` would make the store depend on a hook to know its own
  records.
* **A stream from before** carries no `ownerPerson`. If its `createdBy` is a
  person's `urn:uuid:` subject, `ownerPersonOfRecord()` treats it as theirs, so
  existing user-token streams are narrowed without being recreated. A pairwise
  or Basic owner from before is not recognised.
* **Unaffected:** a client's own stream, a GNAP application's, this service's
  own two (`internalSurface`), and everything while
  `ssf.personStreamsSelfOnly` is off.
* **The `ssf.defaultSubjects` description said the opposite of the code.** It
  said that with ALL "adding one narrows nothing", and the comment above
  `addSubject()` said the same. `streamCoversSubject()` has always narrowed to
  a non-empty list. Both now say so, and add that removing the last subject
  widens the stream back to everybody. A receiver that believed the old text
  kept its list empty and received the whole realm.

`tests/ssf_person_streams.js` asserts all of the above in a child process:
twenty-two assertions. Eight mutants, all caught: the coverage hook removed;
person tokens reported as client tokens; the legacy `createdBy` fallback
removed; the pairwise forward match removed; the ephemeral mapping removed; a
complex subject judged whole rather than by `user`; every Basic name treated as
a person; the internal streams recorded as a person's. The Add Subject 403 in
`ssf.ts` is not covered by it; a vendored job with a person's token would be.

---

## AN APPLICATION'S STREAM IS ABOUT THE PEOPLE SIGNED IN TO IT (#2234, 2026-11-25)

**rcbj's rule: "By default, a subscribing app should only receive CAEP &
RISC events about users that have active sessions on their app."** Until
then an application's own stream, under `default_subjects: ALL`, was sent
every person's events in the realm: on 8081 `gnap-demo-user`'s CAEP events
reached the OIDC demo's stream although that person never signed in to it.
SSF 1.0 section 7.1 leaves "appropriate for the stream" to the transmitter,
section 9.2 says it SHOULD validate it is permitted to share an event, and
10.1 that it SHOULD NOT leak information about subjects. #336 answered that
for a person's stream; this answers it for an application's.
`application_sessions.ts`'s header carries the argument; what a reader of
this directory needs:

* **A REGISTERED SUBJECT SCOPE, NOT BUILT IN** — the opposite of #336's
  choice, for #336's own reason read the other way: who OWNS a stream is the
  store's fact, but whether a person has a session on an application is
  `authn/`'s and GNAP's. `ssf.ts`'s `installHooks()` registers
  `scope()` with `setSubjectScope('application-sessions', …)`, so it can only
  take events away, and `POST /ssf/subjects/add` asks the same function:
  `403 access_denied`, STS-SSF-0164, after #336's check and after a
  malformed subject's 400.
* **"An active session on this application" is read off the ONE model of a
  live session** (`logout/CLAUDE.md`), never a register of its own: a live
  sign-on session (not expired, not an arrival session) whose relying-party
  lists name the application — `oidcClients`, `saml2ServiceProviders`,
  `saml11RelyingParties` (and their `providerId`), `wsfedRealms` — matched
  against the application's registry identifier and every identifier
  attribute its entry carries (`applications.ssfAllowedEventsFor()`'s cached
  answer now holds `names` and `kinds`); or, for a GNAP client, a live grant
  the person approved to it (`gnap_store.ts`'s new `indexBy` on the grants
  and `grantsApprovedTo()`). The sessions come from `sessionsHeldUnder()`,
  two indexed columns (#774), asked once per person per turn of the event
  loop however many streams a candidate filter offers the event to (a memo
  emptied on a microtask — a per-operation cache, not a timer).
* **THE ENDING EVENT, AND WHY THERE IS A SHORT-LIVED RECORD.** A sign-out's
  `session-revoked` is built after the session is gone, and a RISC
  `account-disabled` / `account-purged` may be sent after the sessions its act
  ended. So `caepAutoEmit()` calls `noteEnded()` on every `revoked` notice
  BEFORE the event is built, and `logout.ts`'s `terminate()` calls it for
  every session it is about to end BEFORE its `wsfed-rp` and `saml2-sp` rows
  strip those parties off the session (the `oidc-rp` row leaves a client on
  a session that ends in the same act; those two did not). The record,
  `ssf_application_sessions.ended` (cell-local, persisted with expiry, indexed
  by username and subject), keeps the parties two minutes; two notes of one
  session are a union. An event naming the session (`session` member) is
  covered for every party on it; an event about the person within the
  grace is covered for those parties too — which is what makes the RISC
  event arrive whichever order its door sends it in, and an account-purged
  arrive after the entry is gone (an `iss_sub`'s `urn:uuid:` is the key).
  GNAP's `session-revoked` names `gnap-grant:` / `gnap-token:`, which outlive
  their end in the GNAP store and are read there.
* **NO OPINION** (undefined) on: an event with no subject; **a subject naming
  no PERSON** — only `iss_sub`, `email`, `phone_number`, `account`, `aliases`
  of those, and a complex subject's `user` name one, so an application's
  own credential changes, a device's or workload's events, GNAP's
  user-less token subject and #2028's `pep-policies-changed` (the
  application's complex subject, on its own stream — the four Rust client
  libraries' local PEPs refresh policy on it) all pass untouched; a stream no
  application owns (a person's, #336; `internalSurface`; a made-up Basic
  name; a pre-#336 person's `urn:uuid:` `createdBy`); a GNAP resource
  server's stream (#432's `rsCovers()` is its rule); and everything while
  `ssf.applicationStreamScope` is `all`.
* **AN EVENT ABOUT THE STREAM'S OWN APPLICATION IS COVERED WHATEVER THE
  SUBJECT LIST SAYS** — `ssf_streams.ts`'s `namesOwnApplication()`, BUILT IN
  this time, because it ADDS an event a list would take away, which no scope
  can. Found by a live run of the WS-Federation library: a receiver that
  adds its signed-in people narrows its stream to them, and stopped hearing
  `pep-policies-changed` (subject: the application). A subject naming no
  person — a complex subject's `application` member with no `user`, or a bare
  `opaque` — whose id is the stream's `createdBy` or one of its registry
  entry's names goes to the stream, after #336's check and the scopes, ahead
  of the list and `ssf.defaultSubjects`. The libraries also Add Subject
  `{ "format": "opaque", "id": <the application> }` when the receiver starts
  and never remove it: that names no person, so the scope has no opinion and
  the add is ACCEPTED. A person's session on the application (`user` and
  `application`) is still the person's to judge; another application's
  events still follow the list.
* **FAILS CLOSED**: a session store that cannot be read (`sessionsHeldUnder()`
  answers null) or a scope that throws withholds the event from that stream
  and logs STS-SSF-0165.
* **`default_subjects` stays `ALL`**, now meaning every subject with an
  active session on the receiver's application. An added subject stays on
  the list; its events stop when the session ends (the list is not pruned).
* **What it costs that was not asked for.** `session-established` reaches no
  application stream: the session records its first relying party at the
  authorization response, after the event. A first `session-presented` to a
  second application is the same. Neither is a session ON the application
  yet. An OAuth grant or token held without a browser session (the password
  grant, client credentials for a person, a refresh token outliving its
  session) is not an active session here.

`tests/ssf_application_sessions.js` holds the scope through the real
`streamCoversSubject()` in a child (36 assertions). Ten mutants, each run
against the compiled module, all caught: the SAML 2.0 list not read (3 red),
the ended record not consulted for the person (2), the session-id check
removed (1), a complex subject with no `user` read as a person — the
pep-policies-changed case (2), the setting ignored (1), the per-turn memo
never emptied (2), the GNAP grant ignored (1), an expired session counted
live (2), the two notes of one session not merged (1), and an arrival
session's id counted (1); and three on `ssf_streams.ts`'s own-application
rule, all caught: the rule removed (1), a subject with a `user` taken as the
application (1), any application taken as the owner (1). `tests/protocol/sts_ssf_application_sessions.js`
is the wire: two applications and three people, Add Subject's 200 and 403,
A's own credential change reaching it with alice on its list, its own
opaque id added (200) and the change still reaching it,
a verification event, a sign-out's session-revoked reaching only its
application, a disable's session-revoked AND account-disabled reaching only
alice's application, a person signed in nowhere reaching neither, `all` in
its realm, and the application's own credential-change unfiltered.
`pep-policies-changed` itself is #2028's and not on develop when this
landed: the in-process file holds its subject's shape, and the wire job an
application's own credential change, which has the same subject.

**Fourteen older jobs set `all` in their throwaway realms** — their
receivers hear about people never signed in to them, which is what they
test, not the scope: `sts_ssf_allowed_events`, `sts_ssf_subject_issuer`,
`sts_ssf_conformance`, `sts_caep_credential_changes`, `sts_risc_acts`,
`sts_risc_register_recovery`, `sts_credential_signals`, `sts_devices`,
`sts_ca_hierarchy_signals`, `sts_second_factor_doors`, `sts_native_sso`,
`sts_email_verification`, `sts_ssf_foreign_receiver` (its people are linked,
not signed in), `sts_gnap_signals` (its unscoped control stream); and
`sts_ssf_oidf_conformance` in its plan realms. `tests/ssf_model_wire.js`
replays answers recorded before #2234, so its child runs with
`STS_SSF_APPLICATION_STREAM_SCOPE=all`.

---

## STATUS CHANGES, IN THE ORDER SECTION 8.1.5 GIVES (#144)

SSF 1.0's three statuses, and the difference between the middle one and the last
is the whole reason a receiver has a pause: it is "I was not listening" against
"it did not happen". `setStatus()` drops the queue on a disable and says how
many went.

**Every door that changes a status goes through `ssf.ts`'s `changeStatus()`**:
the receiver's `POST /ssf/status`, the console and `/admin-api`, the inactivity
timeout and a dead stream. Stopping a stream (enabled to paused or disabled)
transmits the `stream-updated` event FIRST and changes the status once that has
settled, because section 8.1.5 says the event MUST be sent "before stopping the
stream". Enabling changes the status first, then transmits, then `drainHeld()`
pushes what a paused push stream held, in queue order. Until #144 every path set
the status and transmitted afterwards, so a disable dropped the queue before the
event could go.

* **A paused PUSH stream holds.** `transmit()` queued the SET and then POSTed it
  whatever the status was, so a receiver that paused its stream kept receiving
  (section 8.1.2.1: "MUST NOT transmit"). Now the SET waits on the queue.
* **A stopped POLL stream hands out its stream-updated events and nothing
  else**, and a disable keeps them when it drops the rest
  (`clearQueueFor(id, true)`). On poll, "sent" means "collectable", so dropping
  that event with everything else would announce the change to nobody.
* **SSF's own two events are sent whether or not the stream agreed them**
  (sections 8.1.4 and 8.1.5 both say MAY), because the transmitter MUST send
  stream-updated when it changes a status and an agreement check would make that
  impossible.
* **A DEAD stream is paused** (`pausedForHealth`), with the announcement
  attempted first (it lands on the dead-letter queue with the rest). A revival
  (a probe, a delivered push, or Revive) enables it again and announces it,
  but only when this transmitter was the one that paused it. While paused for
  health, a verification event is still pushed, because it is the probe.

---

## INACTIVITY AND TRANSMITTER-INITIATED VERIFICATION ARE ONE SCHEDULER JOB (#144)

**A PERSON'S POLL STREAM HAS A DEFAULT OF ITS OWN (#1094, 2026-10-28).** A
browser receiver (rcbj/oidc-caep-client) creates its stream with the
person's token and deletes it at sign-out; a tab closed for good left it for
ever, and a person who kept losing the stored id reached `ssf.maxStreams`.
`ssf_streams.ts`'s `inactivityTimeout()` / `inactivityAction()` give a
stream that `isPersonPollStream()` — person-owned (`ownerPersonOfRecord()`),
not internal, poll delivery — `ssf.personStreamInactivityTimeoutS` (86400)
and `ssf.personStreamInactivityAction` (`delete`) when neither its owning
application nor `ssf.inactivityTimeoutS` sets a timeout. Push is excluded for
the global setting's own reason. The job's `off()` asks `inactivityTimeout()`,
so it runs while such a stream exists. `tests/ssf_person_streams.js` 7.

`ssf.stream-maintenance`: cluster, realm, every `ssf.streamMaintenanceSweepS`,
off while both of its settings are 0, which is the default. `inactivity_timeout`
(section 8.1.1) is `ssf.inactivityTimeoutS`. Activity is any management call a
receiver makes about its stream, and a poll; `noteActivity()` records it. The
timeout is published on the stream configuration while it is set, and
`ssf.inactivityAction` chooses pause, disable or delete. **Off by default
because a push receiver never has to call back after creating its stream**, so
a timeout that was on by default would pause every healthy push stream.
`ssf.verificationEveryS` sends each enabled stream a verification event with no
`state` (section 8.1.4.2 forbids one the receiver did not supply); the console's
**Send a verification event** and `POST /admin-api/ssf/verify` do it once. Both
leave the internal streams alone.

`POST /ssf/verify` answers **204 once the event is queued** (section 8.1.4.2:
receivers "MUST NOT depend on the Verification Event being transmitted
synchronously"). It waited for the push and answered 400 on a failure until
#144; a failure is a dead letter now, like any other.

---

## THE PATHS USE A SLASH WHERE SSF's EXAMPLES USE A COLON

SSF's own examples write `/subjects:add`, and **express reads `:add` as a route
parameter** — so a route registered that way matches
`/ssf/subjectsANYTHING` and matches the literal path only by accident.

Nothing about this is visible on the wire: SSF fixes no paths and publishes
every endpoint in its configuration metadata, so a receiver reads
`add_subject_endpoint` and never composes one. It is written down because the
next person to "fix" the paths will reach for the colon.

---

## THE METADATA DOCUMENT IS NEVER GATED, AND ANSWERS WHILE THE FAMILY IS OFF

Two separate decisions, both deliberate.

**Never gated**, whatever the endpoints it describes require: a receiver has to be able to
read what the endpoints are and which schemes they take BEFORE it can
authenticate to one, and a transmitter whose discovery document needs a
credential is one nothing can bootstrap against. It is the rule
`scim.authDiscovery` expresses for the ServiceProviderConfig, with the setting
left out because there is no version of this that is useful closed.

**Answers while `ssf.enabled` is off**, when every other endpoint answers 501:
a receiver that finds this document and then a 501 has learned something
specific, where a 404 would leave it unable to tell "this service does not speak
SSF" from "the path is wrong".

---

## FOUR SCHEMES AND TWO SCOPES

SSF 1.0 section 8 requires these endpoints to be protected and — unlike RFC
7644, which names six schemes and leaves it there — has the transmitter
**publish** what it accepts, in `authorization_schemes`. So a receiver discovers
how to authenticate rather than guessing, and `ssf_auth.ts`'s list and that
member are one table.

**Two schemes and not six, and that is a decision** — the third, GNAP, came
later and for a different reason (below). SCIM offers all six of RFC
7644's because that RFC names all six and a provisioning client meets them in
the wild. SSF names none — `authorization_schemes` is an open list of
`spec_urn` values and the only one its examples use is OAuth 2.0 — so this
offers that one and HTTP Basic beside it, which exists so that a client under
test that has not implemented a token flow yet can still reach every endpoint.

**`ssf.read` and `ssf.manage` differ in what they permit**, which is the second
place in this service after SCIM where two scopes do. A read token is refused
for every write with a 403 NAMING THE SCOPE, because a refusal a caller cannot
act on is worse than none.

**THE SCOPES ARE THE CAEP PROFILE NAMES, AND WRITE INCLUDES READ (#334).**
CAEP Interoperability Profile 1.0 section 2.7.3 says the authorization server
MUST support `ssf.read` and `ssf.manage`, and that `ssf.manage` includes every
`ssf.read` permission. They are the defaults of `ssf.authScopeRead` and
`ssf.authScopeWrite`, and both stay accepted in both modes whatever the
settings say. **This service's own colon names, `ssf:read` and `ssf:write`,
are gone — rcbj's decision on #334 (2026-10-19), with no alias**, because
this repository keeps no backwards-compatibility shims.

The rule is one statement, in `common/ssf_scopes.ts`'s `permissionsOf()`: a
read name grants read; a write name grants read and write. It holds for a
renamed write scope exactly as for `ssf.manage` — the write setting names this
service's manage scope, and the profile says manage includes read — and for a
name set on both settings, which is a write name. Everything else asks that:

* **Issuance** (`declarationCovers()`): a client may be issued a scope when the
  names it declares grant every permission that scope grants. Declaring a
  write scope authorizes the read scope; declaring only a read scope does not
  authorize a write scope. "Write includes read" is the ONLY way a client
  that declares only a write scope gets read.
* **The token** (`covers()`): a call is attempted when some name the token
  holds grants what it needs.
* **The re-check** (`stillDeclared()`, `STS-SSF-0107`): the token holds a name
  granting what the call needs AND the client still declares one. A
  manage-only token whose client now declares only `ssf.read` keeps its read
  and loses its write — what that client could be issued today.

**Until 2026-10-19 the PR that introduced the profile names (#686) kept
`ssf:read` as an always-accepted alias and gave only `ssf.manage` the
inclusion of read**, so a renamed write scope could not read, a name set on
both settings could not read, and a manage-only client could not be issued
`ssf.read`. Three rules where the profile states one; the review found them
disagreeing, and the alias went with them.

Discovery's `scopes_supported` lists every published name. The default
access-token lifetime (`oauth2.accessTokenTtlS`, 3600 seconds) meets the
profile's sixty-minute ceiling; these tokens have no separate cap. Operations
the profile does not name stay where they were: update, subjects and status
are write; poll is read. **A poll that ACKNOWLEDGES is write (rcbj on #695,
2026-11-04)**: RFC 8936's `ack` and `setErrs` delete events from the stream's
queue, which is changing what this transmitter holds, so a non-empty `ack` or
`setErrs` needs the write permission (`ssf.manage`) and a read-only token gets
the 403 naming it; a poll that only collects is still read. This service's
own receivers present their own credential and are not gated this way.

Basic grants BOTH, and says so: a scheme with no scope in it cannot express the
difference, and returning a read-only decision would be a refusal with nothing
a client could send to get past it.

**IN PRODUCT MODE THE BASIC PASSWORD IS VERIFIED, SINCE 2026-09-12**, through
`common/credentials.ts` — the call `scim_auth.js` makes. Until then this file
never asked the mode, so a product deployment's streams could be driven with
any name and any password. A verified person still gets both scopes, which is
SCIM's identical grant; `ssf.authBasic` turns the scheme off (and out of
`authorization_schemes`) for a deployment that wants the scope split enforced
for every caller.

**A THIRD SCHEME SINCE 2026-09-12: GNAP.** `ssf_auth.ts`'s `attemptGnap()` accepts
a key-bound GNAP access token whose access names the read scope (`ssf.read`)
or the write scope (`ssf.manage`, which includes read), or an object of type
`ssf` with that action (`write` reads as well), so a
GNAP web application owns a stream as ITSELF — which is what
`gnap/gnap_signals.ts`'s subject scope needs. It takes only the `GNAP` scheme;
`Bearer` on these endpoints stays OAuth 2.0.

**A GNAP RESOURCE SERVER OWNS A STREAM THE SAME WAY (#432, 2026-10-03)**, and
the second scope is `gnap/gnap_signals.ts`'s `rsCovers()`: a stream whose owner
is a `gnap-resource-server` entry hears `session-revoked` only for the
`gnap-token:` and `gnap-grant:` sessions audienced to it. Nothing changed
here — the scheme already made the owner the application, and the scope is a
registered subject scope that only takes events away. GNAP now also emits a
`session-revoked` with NO `user` member for a token nobody approved;
`ownerPersonCovers()` already refuses such a subject on a person's stream, and
the internal receivers match a GNAP session id against no session of theirs.
`gnap/CLAUDE.md` argues it.

**A FOURTH SCHEME SINCE 2026-10-27: THE RECEIVER'S TLS CLIENT CERTIFICATE
(#1049, part of #520).** rcbj's decision on #520: stream management and poll
accept a receiver authenticated by its certificate, resolved to the
receiver's APPLICATION by the identity gate, beside its bearer token.
`ssf_auth.ts`'s `attemptClientCertificate()` carries the argument; what a
reader of this file needs:

* **One mapping, not a new one.** `common/tls_client_certificates.js`'s
  `checkSocket()` (the realm boundary included) and `stillHeld()`, the two
  questions RFC 8705's implicit mapping and GNAP's PKI trust model ask.
  Nothing here reads a DN or a CN. A certificate from an anchor somebody
  installed at `/admin-api/tls/trust` named nobody here and was ignored until
  #1061; since then it is asked `{ stored: true }` and is the application
  whose entry stores it in `userCertificate` (`common/CLAUDE.md` 3ag), held
  to everything below like one this realm issued, and refused STS-SSF-0151
  (stored on no entry) or 0152 (on more than one). Stored on a PERSON it is
  0147, as a person's issued certificate is. The positive outside case over
  the wire (`sts_ssf_client_certificate`) needs a stack and was not run in
  #1061's session.
* **Only with no Authorization header**, SCIM's rule; a header is the
  caller choosing its credential, and a certificate-bound token already
  reaches its binding through the OAuth attempt.
* **The principal is the application's identifier** — what a GNAP token for
  it owns as and what `findSsfOwner()` finds an entry by. A stream made with
  a client_credentials token is owned by the client_id, so the two reach the
  same streams where the client_id is the identifier, the usual
  registration, and not otherwise. That was chosen over "the client_id when
  there is exactly one", which would have made `ssfAllowedEvents` and
  `ssfReceiverId` stop finding the entry for an application whose client_id
  differs.
* **Its scopes are what a token would be issued, asked on every call**:
  the SSF names its `oauthAllowedScope` declares LITERALLY, through
  `role_permissions.ts`'s `narrowScope()` (SSF_READ, SSF_MANAGE, the
  issuance policy), then write includes read. Literally, because the implied
  `ssf.read` of a manage-only declaration is a name SSF_MANAGE does not
  authorize, and asking for it would audit STS-ADMIN-0821 on every poll.
* **Refused in both modes**, only where the endpoint needs a permission:
  STS-SSF-0147 (issued here and not an application of this realm, a
  person's included), 0148 (no longer held), 0149 (403, nothing authorized),
  0150 (revoked; the certificate's own code audited beside it). A wrong
  credential is a refusal like Basic's reserved password; development's
  turnstile is for a request that presents nothing.
* **`authorization_schemes` publishes `urn:ietf:rfc:8705`**, the URN SSF
  1.0's own transmitter configuration example lists beside RFC 6749.
  `ssf.authClientCert` (on, as `ssf.authBasic` is) removes both.

`tests/ssf_client_certificate.js` holds every branch;
`tests/protocol/sts_ssf_client_certificate.js` the wire. No console page or
`/admin-api` operation was added: `/admin/ssf` draws the setting and
`GET /admin-api/ssf`'s `authentication.schemes` says whether the scheme is
offered (rule 7).

## `ssfAllowedEvents`: THE ONE PLACE AN APPLICATION ENTRY LIMITS A STREAM (2026-09-12)

rcbj asked for it after asking whether ticking Shared Signals on the application
screen enabled CAEP and RISC. It did not, because no declaration does anything:
a receiver chose its event types in `events_requested` and nothing on its entry
could narrow that. **This attribute can**, and it is the first thing on an
application entry that limits this family — so the registry's "declaring grants
nothing" sentence now names it as one of two exceptions.

* **Values** are `caep`, `risc`, or event type URIs this transmitter knows;
  anything else is refused at both write doors (`STS-REG-0053`), and the
  attribute is family-scoped to `ssf` like `oauthTokenExchangeRefreshToken` is
  to OAuth (`STS-REG-0010`). **Empty means unrestricted**, which is every entry
  that existed before it.
* **The owner is `createdBy`** — whatever authenticated to `/ssf/stream` —
  matched as an application identifier or among an entry's `ssfReceiverId`s.
* **It is asked twice, and a mutation run showed why both matter.**
  `ssf_streams.ts` narrows `events_delivered` when a stream is created or
  updated, and `deliversEvent()` asks again at every delivery — the candidate
  filters in `ssf.ts`, `transmit()` itself (`STS-SSF-0081`), and the per-receiver
  "takes" columns all go through it, and `streamConfiguration()` reports the
  effective list. Delivery alone would let a limit lifted later hand back types
  withheld at agreement; agreement alone would let a receiver escape a tightened
  limit by having created its stream first.
* **SSF's own two events are always allowed**, because a receiver refused its
  verification event cannot learn that its stream works.
* **This service's own events that name NOBODY are always allowed too**
  (`allowedEventsFor()`), being about the transmitter. **One that names a
  subject is not** (#2028): `pep-policies-changed`, about the application an
  embedded PEP is in, is withheld unless the list names its URI, as a CAEP or
  RISC type is. The catalogue row's `subject` decides (`none` or not), so no
  type is named in the code (`xacml/CLAUDE.md`, *An embedded PEP hears of a
  change over Shared Signals*).

`tests/protocol/sts_ssf_allowed_events.js` holds all of it against an
unrestricted control stream; six mutants, all caught, two only after the job
was tightened.

---

## THE OWNER LOOKUP IS CHEAP AND CACHED (2026-09-14), AND IT WAS A 58-SECOND STALL

`deliversEvent()` asks `allowedEventsFor()` for every event on every stream, and
it called `applications.get()` then `applications.list()` — a whole view of every
application, sealed keys opened — to read one attribute. The console's and
portal's own streams are owned by `internal`, which names no application, so
every call walked the registry. A postgres-mode session sweep that expired 2,412
sessions (a session-revoked each, to two streams) blocked the one process for 58
seconds and an LDAP modify in `sts_directory_bulk_load_ldap` timed out.
`applications.ssfAllowedEventsFor()` reads raw attributes and keeps its answer
per realm until the directory's `applicationsVersion()` — the `ou=applications`
subtree clock — moves: 2,400 expiries with 300 applications registered take
344ms. `tests/ssf_allowed_events_cache.js` asserts every change is seen at once,
the LDAP modify handler's unlocated touch included; two mutants caught.

## A FOURTH VOCABULARY OF ONE EVENT: THIS SERVICE'S OWN (2026-09-22, #42)

`urn:iya:sts:secevent:event-type:signing-key-rotated`, `family: 'sts'`, no
subject — rcbj's D4. `common/signing_rotation.ts` calls
`ssf.signingKeyRotated()` after a rotation has happened, and every stream that
asked for the type gets one SET naming the realm, the units rotated (`<unit>
<previous kid> -> <kid>`), the reason (`scheduled`, `requested`,
`emergency`) and the JWKS and crypto metadata addresses. It is a URN of this
service's own because no specification defines the event; a receiver that
does not know it ignores it, as SSF says. The refresh-token encryption keys
rotate in the same act and are never named: they are published nowhere. An
emergency rotation also sends CAEP `session-revoked` and RISC
`sessions-revoked` (#48, P4) — those are about PEOPLE, and this is not.

**A PIN IS A ROTATION TOO (2026-09-27, #263).** Where a realm signs with
pinned keys (`pki.pinnedSigners`), `signing_rotation.ts`'s `pinSigningKey()`
and `unpinSigningKey()` send the same event with reason `requested`: a pin as
`<unit> <kid that signed until now> -> <pinned kid>`, sent at the pin, which is
when the key is PUBLISHED (`pki.pinnedSignerLeadMinutes` before it signs,
#42's order for a next key); an unpin as `<pinned kid> -> <generated kid>`, the
generated key having been published all along. The same URN and not a sibling,
by #245's own test: the document a receiver fetches again is the same JWKS. A
pin with the setting off, or an unpin of a pin that never signed, changes no
signer and sends nothing. An `xml` pin is also the realm's decryption key
(one certificate for both uses), and the one event covers both halves: what
a receiver does with it — fetch the metadata again — is the same.

## THE OTHER KEYS A RELYING PARTY PINS, AS SIBLING URNs (2026-09-26, #245)

`federation-key-rotated`, `spiffe-authority-rotated` and
`tls-certificate-changed` join `signing-key-rotated` and
`kerberos-tickets-invalidated` in the `sts` family, and
`ssf.serviceKeyChanged(kind, notice)` sends them. **They are SIBLING URNs and
not more units of #42's event, and the reason is the receiver's handling.** A
stream chooses what it receives BY TYPE, and each type means one action: fetch
THIS document again (the JWKS, the Entity Configuration, the SPIFFE bundle, the
listener's anchor). Widening the #42 event would have handed every receiver that
caches the JWKS three kinds of change it cannot act on. It would have had to
parse `rotated` to tell them apart, and the event's `jwks_uri` would name the
wrong document for all three. So each keeps #42's members (`realm`, `rotated` as
`<unit> <from> -> <to>`, `reason` from the same three words, one `*_uri`,
`event_timestamp`). SPIFFE adds `trust_domain` and `bundle_changed`, which is
false for an X.509 authority re-issued under the Root, because the bundle
publishes the Root. The type `boolean` is new to `checkMember()` for that
member.

The OWNERS do not require this module. `ssf/service_signals.ts` is a library in
`account_signals.ts`'s shape: it reads `ssf.ts` from `require.cache`, runs the
send inside the key's realm (in every realm for the listener, `*`), and never
throws into the rotation. `oidfed/federation_keys.ts` announces `rotate()` and
`revoke()`, but not a next key merely published. `spiffe/spiffe_ca.ts`
announces both rotations, `scheduled` from its job and `requested` otherwise.
`tls/tls_server.js` announces a listener certificate it REPLACES. The first
certificate a process takes over its self-signed bootstrap is compared, once
the port is bound, with the fingerprint the SERVICE last announced, kept in
`tls.listenerAnnounced`. It is announced with the reason `restarted` when they
differ (#264, `tls/CLAUDE.md`). That reason belongs to
`tls-certificate-changed` alone: `keyEventRow()` takes a row's own extra
reasons as `spec.reasons`.
`admin-ui/pki_admin.ts` announces a realm whose SPIFFE Issuing CA an act on the
hierarchy moved. **Not in any setting**: the `sts` family is always offered
(`supportedEventUris()`), so #86's closed sets needed no new value.
`kerberos-tickets-invalidated` gained the reason `nothing-retained`: an
ORDINARY rotation by hand with `krb5.retainedKeyVersions` 0 keeps nothing, and
until #245 it ended every TGT unannounced (`kerberos/CLAUDE.md`).
`tests/service_key_signals.js`, `tests/protocol/sts_service_key_signals.js`.

## A CHANGE TO THE CERTIFICATE HIERARCHY TELLS THE PEOPLE UNDER IT (2026-09-26, #244)

`ssf/service_signals.ts` also carries the fan-out that `/admin/pki`'s acts on
the TIERS owe the people holding leaves. `caRevoked()` handles an Issuing CA or
Intermediate put on its parent's list: it walks down to every live
person-held certificate beneath it and sends `revoke`, plus RISC
`credential-compromise` for `keyCompromise` / `cACompromise`, through
`accountSignals.credentialCompromised()`, the funnel #231 uses for a leaf.
`snapshot()` before, and `hierarchyChanged()` after, `build`, `build-root`,
`build-scope`, `reissue-use-case`, `recertify`, `import-ca` and `clear`, which
compare per certificate. A slot re-minted from the current tree gets `update`,
naming the new certificate. Anything else gets `revoke`, naming the old one.
**What is re-minted is settled from the code, not assumed.** Only the
register's SLOTS are re-minted (a person's TLS client certificate). The issued
register (RFC 7523/7522 key pairs, every ACME, EST and SCEP enrolment) never is,
because this service holds no key for them. A branch rebuild re-certifies only
the realm's signing keys, so a TLS client certificate is orphaned there. Only
certificates live under the CURRENT tree count, so a rebuild never re-announces
what an earlier act orphaned. **The fan-out is batched**: 50 people at a time,
each batch handed over (into the queue and the push cap) before the next, with
a turn of the event loop between batches and the console's answer ahead of all
of it. `tests/ca_hierarchy_signals.js`,
`tests/protocol/sts_ca_hierarchy_signals.js`.

## A STREAM THIS TRANSMITTER DELETES IS TOLD FIRST (2026-09-26, #245)

`retireStream()`: the console / `/admin-api` delete and
`ssf.inactivityAction: delete` used to call `streams.removeStream()` directly.
They now go through `changeStatus(record, 'disabled', reason)`, which transmits
BEFORE it stops the stream, and only then remove it. SSF 1.0 has no delete
event, and this is the one notice available. A push is attempted and settled
before the removal. On a poll stream the SET leaves with the stream, as for any
disable. An already-disabled stream and this service's own receivers are
removed without a notice. The receiver's own `DELETE /ssf/stream` sends
nothing, because it asked.

## WHAT THIS FAMILY DELIBERATELY DOES NOT DO

Each of these is on `GET /ssf` in the same words, because a mock's omissions are
the half a reader cannot discover from a protocol trace.

* **~~It generates no event on its own.~~ IT DOES NOW, AND CAEP IS WHY.** That
  sentence led this list until 2026-09-03 and the reason it could is exactly
  the reason it no longer can: SSF defines no event about a session, so a
  transmitter that emitted one would have been inventing a vocabulary — and
  CAEP *is* that vocabulary. A sign-in emits `session-established`, a session
  presented again and honoured emits `session-presented`, and a sign-out emits
  `session-revoked`, on every stream that asked for the type and whose subjects
  cover that session, with nobody having typed anything.

  **THE MIDDLE ONE WAS OIDC-ONLY UNTIL 2026-09-03, and it was the one real gap
  in this feature.** The other two go through a FUNNEL — `startSession()` and
  `dropSession()`, which every browser SSO profile here reaches — so both were
  protocol-independent from the day CAEP landed. A presentation has no funnel:
  it is a thing each protocol endpoint decides it is doing, and only
  `oauth-oidc/oauth2.ts` called `authn.notePresented()`. `saml2_sso.ts`,
  `saml11_sso.ts` and `wsfed.ts` each read `sessionOf(req)` to answer a request
  out of an existing session — which *is* single sign-on — and reported
  nothing. So a receiver watching a SAML or WS-Federation session saw it start
  and end with every single sign-on between the two **missing**, and the
  evidence was a count of zero, which in this protocol is also exactly what
  *nobody asked for that type* looks like. All four call it now, each from the
  branch that HONOURS the session rather than from `sessionOf()` (which runs
  several times per request, so an event there would be several events for one
  act) and below the branches that refuse or step up — a `wauth` this session
  cannot satisfy, an `authn_error`, an IsPassive with nothing usable — since
  those end in a refusal or a new sign-in and nothing was honoured. `tests/caep_presented_every_protocol.js`
  holds all four to it. `caep.autoEmit` puts the old behaviour back rather
  than leaving it only in the history of this file. `credential-change`
  (2026-09-13, every door since #145) and `assurance-level-change`
  (2026-09-14) have automatic triggers too, and `token-claims-change` goes out
  for a directory change to a claim somebody's live tokens carry (#145) and a
  modified GNAP grant, and `risk-level-change` (#62 P4) when a person's risk
  level changes and the `risk-response` policy permits announcing it
  (`riskAutoEmit()`), and — since #164 — the device register sends
  `device-compliance-change`, a device's `risk-level-change` and its
  credentials' `credential-change` (*A DEVICE'S EVENTS*, below). Every one of
  CAEP's eight now has an act here.
* **It does not retry a failed push unless `ssf.pushRetries` says to.** See
  above.
* **It sends nothing when a realm's authentication policy is TIGHTENED**
  (#243, 2026-09-26). A live session keeps the `acr` it was established at —
  that authentication did happen at that level — and CAEP 1.0 has no event
  for "the level this realm requires went up": `assurance-level-change` says
  a subject's assurance moved, and it did not. The next sign-in or step-up is
  held to the new policy.
* ~~It is not a receiver of anybody else's transmitter~~ — **reversed
  2026-09-26 (#153)**: a realm receives a federation partner's Shared
  Signals, configured on the relationship since #373; see *A PARTNER'S
  SHARED SIGNALS*, below.
* **It verifies nothing about a subject.** A stream may name somebody who has
  never been here, which is what a receiver's "I do not know this subject" path
  needs.
* **A `verified: true` on an Add Subject request is believed.** SSF lets a
  receiver say it has already confirmed the subject; a real transmitter may then
  skip a confirmation step, and there is none here to skip.
* **Streams are in memory and die with the process IN DEVELOPMENT**, like
  everything else this service mints. `persistence/CLAUDE.md`'s rule decides it:
  the signing key is regenerated there, so a queue restored from disk would be
  tokens nothing can verify. In product mode on postgres `ssf_streams.streams`
  persists with the rest — and so, since 2026-09-12, do the CAEP and RISC
  registers (below), and since 2026-09-13 the queue, as rows of its own (see
  *THE QUEUE IS ONE ROW PER SET* below).

---

## THE TWO DELIBERATE DEFECTS

The same device as `oauth2.breakIdTokenNonce` and the Kerberos names that stay
unknown: a permissive transmitter is hard to write error handling against, so
the errors have to be reachable on purpose.

* **`ssf.legacySubClaim`** adds the deprecated `sub` claim beside `sub_id`. RFC
  8417 section 2.2 discourages it and SSF uses `sub_id` because the thing an
  event is about may be a person AND a device AND a session at once; a client
  written against a transmitter that gets this wrong reads nothing from a
  conforming one, and this is how that client is caught.
* **`ssf.breakSetSignature`** changes ONE CHARACTER of the signature after
  signing.

**BOTH ARE DEVELOPMENT MODE'S ONLY (#104, 2026-09-23).** Product mode honoured
them until then, which let a deployment emit SETs nothing had signed. Each row
carries `onlyWhile: 'spoilsOnPurpose'` — refused on write in a product realm
(`STS-CORE-0103`) — and `ssf_events.js` reads both through
`mode.valueInForce()`, `buildSet()` for the claim and `signSet()`'s `.then()`
for the signature, so a realm switched to product with either still stored
stops producing the defect on its next SET and says so once (`STS-CORE-0106`).
`caep.omitEventTimestamp` and `risc.omitEventTimestamp` are NOT marked: they
are conforming. `risc.googleSubjectType` — non-conforming on purpose, and
honoured in product — was found in the same sweep and left for a decision of
its own, which **#181 (2026-09-23) took**: it carries `spoilsOnPurpose` too,
and `risc.ts`'s `googleSubjectType()` and the RISC view read it through
`mode.valueInForce()`.

**And the second one has a trap in it that cost a test run.** It changes the
**first** character of the signature and not the last, and that is not a style
choice: the last character of a base64url string usually carries PADDING BITS
the decoder discards. An RS256 signature is 256 bytes — 2048 bits in 342
base64url characters of six bits each — so its final character has four bits
nothing reads, and changing `A` to `B` there produces a token that looks
altered, **decodes to the same bytes, and verifies perfectly**. A deliberate
defect that is not a defect is worse than none at all, because a test passes
against it.

It is a character change rather than a truncation for a different reason: a
truncated signature is refused by the base64url decode and never reaches the
verify, so a client reports a MALFORMED TOKEN rather than a BAD SIGNATURE — two
different bugs for whoever is being tested.

---

## THE SIGNATURE GOES THROUGH `helpers.signJwtAs()` AND GETS THE WHOLE TABLE

`ssf_events.js` has no signer of its own, which is what gives this family every
algorithm the rest of the service has for no code at all: RS256, the PS and ES
families, EdDSA, and the **post-quantum** ones — ML-DSA at three sizes, SLH-DSA
at two, and the seven composite ML-DSA + traditional algorithms.
`ssf.signingAlgorithm` picks one.

**A SET is the document in this service most worth signing that way.** It
records that something HAPPENED, RFC 8417 section 4.1.4 forbids it to expire,
and it is therefore read long after it was written — which is the case a
harvest-now-decrypt-later argument is actually about.

`signSet()` is **asynchronous and must stay that way**: an SLH-DSA-SHAKE-128s
signature measured 14.6 seconds on this service's own thread on 2026-08-29,
during which it answers nobody. `signJwtAsAsync()` routes a post-quantum
signature to the worker pool and resolves an RS256 one in place.

### IT ALSO FOUND A DEFECT IN `common/crypto.js`, AND THAT IS WORTH KEEPING

RFC 8417 section 2.2 gives a SET `typ: "secevent+jwt"`, and a receiver that
dispatches on the media type — several do — drops one without it with no error
anybody sees. `ssf_events.js` asks for that header.

`jsonwebtoken` merges `options.header`, so the library path had always honoured
it. **The other two signers did not**: the `ownSigner` branch (EdDSA and ES256K,
the two the library refuses) and the post-quantum branch each hard-coded
`typ: 'JWT'` and ignored `options.header` entirely — so the SAME call produced a
different header depending on which algorithm was chosen, and no caller could
have seen that coming. `protectedHeaderFor()` in `common/crypto.js` is the fix
and all three paths go through it now; `alg` and `kid` are still that function's
to set, because the algorithm and the key are what was actually used.

---

## THE CONSOLE AND THE MANAGEMENT API

`/admin/ssf` and `/admin-api/ssf` reach this directory through
**`admin.setSignalsReporter()`**, the eighth slot on `admin-ui/admin.ts`, and
rule 3e's test answers yes in both directions at once: a require from
`admin.js` to `ssf.ts` would CLOSE A CYCLE (this file requires that one for the
page shell and the gate), and a require from `mgmt-api/admin_api.ts` would MOVE
ROUTES — every `/ssf` endpoint and the well-known document ahead of the
management API's own and of ldap, scim and spiffe.

The slot carries ONE object, validated whole, because a filler that installed
the reader without the action would leave that page able to LIST streams and
unable to change any of them. **It carries `deadLetters` since 2026-09-14**, the
dead-letter report for Monitoring's page — a member and not a ninth slot, see
the section on that page above.

**`action` returns a PROMISE and it is the only slot here that does.** Every
other action function in that console answers from memory; transmitting a
Security Event Token signs a JWS — possibly on the worker pool — and then POSTs
it to somebody else's endpoint. Neither can be done synchronously, and
pretending otherwise would mean the page reporting "sent" before anything had
been.

**There is deliberately no `create` action**, on the page or in the API, and
that is rule 7 read exactly rather than a gap. A stream carries a delivery
endpoint THIS SERVICE WILL DIAL, and the one place that URL may come from is a
receiver that authenticated at `POST /ssf/stream` and asked. A console form or a
management API operation that could mint one would be a second door, reached
with a credential any holder of the client secret can mint,
onto the outbound request `ssf_http.ts` spends its header bounding — so there is
no control to mirror, and the parity holds.

---

## WHAT ADDING A PROTOCOL FAMILY COST HERE

For the next person adding one, this family's full list:

* `common/config.js` — a `SSF` group, and `env/defaults.js` regenerated with
  `node env/generate_defaults.js`;
* `common/applications.js` — a row in `PROTOCOLS`, two rows in
  `SCHEMA.attributes`, two in `EDITABLE`, and **a new `deliveryAttribute` role
  in `declarationAttributes()`**: a push endpoint is where an EVENT goes, which
  is the same question `redirectAttribute` answers for a browser family and is
  not a browser redirect, and calling it one would make a table this repository
  reads literally say something false about the one attribute here with an
  outbound request behind it;
* `common/audit.js` — a `signals` category and eight actions;
* `admin-ui/admin.ts` — the eighth slot, `/admin/ssf` and its action route, a
  `SECTIONS` row with its `blurb`, and a `SETTING_HOMES` row;
* `admin-ui/crypto_metadata.ts` — a row in `FAMILIES`, whose `name` must match
  the card in `sts_metadata.ts`'s `PROTOCOLS` exactly, or the drift check
  reports it in both directions;
* `mgmt-api/admin_api.ts` — a GET and a POST with four actions;
  `mgmt-api/admin_api_spec.ts` — the `Ssf` schema;
* `sts_metadata.ts` — five `SPECS` entries, **fourteen** `ENDPOINTS` rows and a
  `PROTOCOLS` card. It was eleven until 2026-09-01, and the three that were
  missing are the ones that are not `/ssf/*` at all: `/admin/ssf`,
  `/admin-api/ssf` and `/admin-api/ssf/:action`. That is worth knowing because
  it is the shape of the mistake rather than one instance of it — a family's
  own endpoints are obvious and the CONSOLE and MANAGEMENT API rows it also
  costs are the ones a checklist forgets. `tests/protocol/sts_metadata.js` is
  what caught them, in the direction only it checks: registered and described
  nowhere;
* `oauth-oidc/oauth2.ts` — the two scopes in `scopes_supported`;
* `server.js` (now `common/protocol_stack.ts`) — the require, at 23b.

---

## AND WHAT ADDING A VOCABULARY OVER IT COST, WHICH IS THE MORE USEFUL LIST

CAEP is the first, RISC is the second, and the two lists are different sizes on
purpose — the point of the section above is that this one is short.

* `ssf/ssf_events.js` — eight rows, the four common claims written once, and
  four value types in `checkMember()`;
* `ssf/caep.ts` — the register, the state machine and the report. NEW, and a
  LIBRARY;
* `ssf/ssf.ts` — the require, the subject refusal in `transmit()`, the
  `caep.noteTransmitted()` call, `caepAutoEmit()`, the observer installation
  and the ninth admin slot's filler;
* `ssf/ssf_streams.ts` — the complex-subject coverage rule;
* `authn/authn.ts` — **`setSessionObserver()`, an INVERTED HOOK**, because
  `authn` is 8 in the require order and this directory is 23b. Plus
  `notePresented()`, spent once from `oauth-oidc/oauth2.ts`;
* `common/config.js` — a `CAEP` group of ten, and `env/defaults.js`
  regenerated;
* `common/audit.js` — four actions in the EXISTING `signals` category, because
  a CAEP event travelling is an `ssf.event.transmit` and a second category
  would have split one delivery across two filters;
* `admin-ui/admin.ts` — the ninth slot, `/admin/caep` and
  `/admin/caep-sessions` with their action routes, two `SECTIONS` rows with
  their blurbs, and a `SETTING_HOMES` row;
* `mgmt-api/admin_api.ts` — a GET and a POST with three actions;
  `mgmt-api/admin_api_spec.ts` — the `Caep` schema;
* `sts_metadata.ts` — one `SPECS` entry and **four** `ENDPOINTS` rows, of
  which the two that are easy to forget are again the CONSOLE and MANAGEMENT
  API ones rather than the protocol's own;
* `tests/caep_register.js` — the state machine and the register in process.

**THE ONE THING THAT IS NOT A FILE**, and it is the same one the eighth slot's
section warns about: the refusal sentence is `Unknown action "x". The three
are: …`, with the count from `helpers.numberWord(CAEP_CONSOLE_ACTIONS.length)`.
It is READ by `tests/protocol/admin_api.js` and
`tests/protocol/sts_admin_api_operations.js`, and a handler that writes it its
own way turns both checks off with nothing failing.

---

## THE ACTS THIS SERVICE CAN OBSERVE, AND THE EVENTS IT CANNOT CAUSE

`caep.autoEmitTypes` names the observable ones and drops anything else with a
warning, and the division is not arbitrary. This heading said THREE until two
more acts arrived: `credential-change` on 2026-09-13 (the section on
administrator credential acts below) and `assurance-level-change` on
2026-09-14.

| Act | Event | Where it is noticed |
|---|---|---|
| a session is created | `session-established` | `authn.startSession()` |
| a session is presented and honoured | `session-presented` | `authn.notePresented()`, from `oauth-oidc/oauth2.ts`'s authorization endpoint and Native SSO exchange, `saml2_sso.ts`, `saml11_sso.ts`, `wsfed.ts`, `gnap/gnap_interact.ts`, `portal/portal_ciba.ts`'s approval and `oid4vc/vc_offers.ts`'s pre-authorized offer (the last three #240) |
| a session ends | `session-revoked` | `authn.dropSession()`, which every sign-out door reaches |
| the same person re-authenticates on a session they hold, and `acr` moves | `assurance-level-change` | `authn.reauthenticateSession()`'s `reauthenticated` notice |
| a person's identity assurance level moves (#243) | `assurance-level-change`, same act | `common/identity_assurance.ts`'s one write, through `account_signals.assuranceChanged()` — *EVERY OTHER DOOR*, below |

**A RE-AUTHENTICATION IS NOT A SESSION EVENT, AND THAT IS WHY THE FOURTH ROW
EXISTS.** Until 2026-09-14 the same person stepping up in the same browser went
through the change-of-person path, and a receiver was told `session-revoked`
then `session-established` about a session nobody had signed out of. Now
`observe()` emits `assurance-level-change` only when `acr` actually moved. A
re-authentication that leaves it where it was (an elapsed `max_age` answered
the same way) emits nothing and still updates the row. The scale is
**`urn:sts:acr`**, with levels spelt the way every token here carries `acr`
(`0`, `1`, `mfa`), because mapping them onto NIST's AALs would assert a
conformance nobody assessed (rcbj's choice). `caep.assuranceNamespace` stays
the default for an event emitted BY HAND. `change_direction` comes from
`oauth-oidc/step_up.ts`'s `LEVELS`, required rather than copied so that step-up
and this event cannot disagree about which way is up. `authn/CLAUDE.md`, *What
an authenticated identity is here*, carries the design and the probe.

*(Superseded, in stages: this paragraph said token claims, device compliance,
risk level and most credential changes had no act here. #145 gave the first
and last one, #62 the risk level, and #164 device compliance — so every CAEP
type now fires on its own, and `/admin/caep`'s hand emission is for an event
on demand. A row in `caep.autoEmitTypes` naming something that is not one of
`AUTO_ACTS` is still dropped with a warning rather than honoured.)*

**THE FIRST PRESENTATION OF A NEW SESSION IS NOT REPORTED**, and without that
rule the feature would be noise. Every sign-in here ends with the browser
coming back to the authorization endpoint, which *is* a presentation — so a
`session-established` and a `session-presented` would arrive milliseconds
apart, every time, and the event that is supposed to mean *single sign-on
happened* would mean nothing. `startSession()` sets a flag and
`notePresented()` spends it, which is exact rather than a time window.

---

## THE REGISTER OUTLIVES THE SESSION, ON PURPOSE

`authn.js` forgets a session the moment it is signed out. `caep.ts` does not: a
row whose state is `revoked` is the **only remaining evidence** that the
session existed and was revoked, and *"did anything go out when I signed that
person out?"* is the entire question `/admin/caep-sessions` answers.
`caep.maxSessionsTracked` caps it and the oldest goes first.

The two can also disagree the other way — a session this service still holds
whose row says `revoked` means somebody emitted a revocation by hand — and the
page says so rather than reconciling, because which of the two is wrong is
exactly the question.

**BOTH REGISTERS ARE PER TRUST REALM AND PERSISTED WHERE MINTED STATE IS, SINCE
2026-09-12, AND BOTH WERE ONE `new Map()` FOR THE PROCESS.** The streams they
count against have been per realm since this family arrived and the session
store and the directory they describe are too, so every realm's
`/admin/caep-sessions` listed every realm's sessions and a deletion in `acme`'s
directory put a `purged` row on the default realm's `/admin/risc-accounts`. They
are `realms.map({ persist: 'caep.register' })` and `'risc.register'`, merged by
replacement (a row is whole-valued), and the cap is per realm. CAEP's is
`independent` of the operation that writes it (#3295), so it counts what was
SIGNED: an automatic emission whose operation rolls back after the signature
is counted and never sent (`tests/caep_two_operations.js`). RISC's is not,
because its row holds the holder's opt-out, which must go back with the
operation that made it; two operations at once about one account can still
roll one of them back. **The ambient
realm is the right one on every path**: `observe()` is reached from inside the
request or the realm-scoped expiry sweep, `noteTransmitted()` from `transmit()`,
and a directory write on the LDAP socket runs inside
`realms.run(realmFor(dn))`. **Each file has a `touch()`**, because the state
machines edit a row already in the map and `realms.map()` journals only a
`set()` — without it product mode would write every row as it was created.
`tests/realm_isolation.js` holds both registers both ways round, across a purge,
and against a real persistence observer.

---

## THE COUNTS ARE NOT THE LIST

Each row carries `counts` (per event type, never forgotten) and `events` (a
ring of the last twenty-five). They answer different questions — *how many
session-revoked have gone out about this person* and *what were the last few
jtis* — and a page that answered the first out of the second would say
twenty-five where there were thirty. `tests/caep_register.js` sends thirty and
asserts both.

**AND ONE THING THAT IS NOT A FILE: THE REFUSAL SENTENCE HAS TO BE SPELLED THE
WAY EVERY OTHER ACTION HANDLER SPELLS IT.** `consoleAction()` answered an
unknown action with `"x" is not an action on this resource. The ones that are:
…` until 2026-09-01, which reads perfectly well and is INVISIBLE to the two
checks that depend on it: `tests/protocol/admin_api.js` requires
`/unknown action/i` before it parses the list — that is the console/API parity
check, so `/ssf`'s four actions were being compared against nothing — and
`tests/protocol/sts_admin_api_operations.js` matches `Unknown action "x".
<count phrase>: <list>.` across every documented resource, which is what caught
it. It is `Unknown action "x". The six are: …` now (four then), with the count
coming from `CONSOLE_ACTIONS.length` through `helpers.numberWord()` rather than
from a word typed beside it. **This sentence is not prose — it is READ**, and
that is the whole reason it is worth a paragraph in this file.

---

## The CAEP page's session picker is a SEARCH, not a `<select>` (2026-09-03)

`/admin/caep`'s *Emit one by hand* form chose its session from a dropdown built
out of the whole register. That register **grows by one row per sign-in for the
life of the process and never shrinks** — `caep.ts` keeps a row after the
session is signed out, deliberately, because the row is the evidence it existed
and was revoked — so a console left running for an afternoon of testing had a
dropdown of several hundred options, each labelled with a 24-character random
identifier and sorted by nothing a reader knows.

It is `chooserPane()` now, the same control `/admin/delegation` uses for its
application and user searches, with the same twenty-a-page and the same
clamping of a stale offset. Three things about it are decisions rather than
mechanics:

* **The search is over the PERSON and the results are SESSIONS.** Nobody knows
  a session identifier by heart — it is random, and it is the thing they came
  here to find — but everybody knows who they signed in as. So the searchable
  names are the username and the subject (and the session id, for a reader who
  has one from a log), and the result line carries the session with the
  **protocol that minted it** and its state beside it.
* **Only LIVE sessions are offered.** A revoked row stays in the register and
  stays on `/admin/caep-sessions`, where it is evidence; it is not offered here
  because the model's one hard refusal is a `session-presented` about a session
  already revoked, and a control that lists rows the very next click would be
  refused for is one that invites the mistake.
* **The form does not draw at all until a session is picked.** A CAEP event
  names a session; there is nothing for the form to be *about* until one is
  chosen, and a `?session=` naming a row that is gone says so rather than
  posting an identifier the register will not recognise.

`sessq`, `sessfrom` and `session` are in `LIST_PARAMS` for `/admin/caep`, so a
reader who searched a username, paged to the second twenty and picked a session
keeps all three across the reload that pressing **Emit** causes.

---

## `initiating_entity` IS NOT ALWAYS `admin` OR `user` (2026-09-04)

`observe()` chose between those two on a `revoked` act — `admin` when an
administrator did it, `user` otherwise. A SESSION THAT EXPIRED is neither: a
lifetime this service configured ran out, nobody did anything, and the event
would have gone out claiming the person signed themselves out. That is not
vague, it is false, and a receiver acting on `reason_user` would have shown them
a sentence about a sign-out that never happened.

The notice's own `initiatingEntity` now wins where it has one, validated against
CAEP section 2's four words, and `authn.js`'s expiry gives `policy` — the word
for a policy evaluation, where `system` is a maintenance activity and the other
two name a person. `reasonForUser()` takes the notice too, so an expiry says
"Your session expired" rather than "You have been signed out".

**IT IS ALSO THE FIRST TIME `session-revoked` FIRES WITH NO REQUEST BEHIND IT.**
The expiry sweep in `authn.js` runs on a timer, inside each realm, so
`issuerFor(null)` is what builds the subject — which is why that function must
go on answering without one. `authn/CLAUDE.md` argues the sweep.

**THE `admin` BRANCH WAS UNREACHABLE UNTIL THE SAME DAY, AND THAT IS THE OTHER
HALF OF THIS.** `dropSession()` decides between `admin` and `user` by testing
the `via` it is handed for `admin` or `console`, and every door went through
`logout.ts`'s session family, which passed one hard-coded string. So a support
desk ending somebody's session from `/admin/logout`, the Revoke button on
`/admin/sessions` and the management API all emitted an event saying **the
person had signed themselves out** — the one distinction this member exists to
draw, got wrong in the direction that matters, with no symptom anywhere: the
event is conforming and the value is a legal one. `logout/logout.ts` carries the
caller's own words on the context now, and the same phrase reaches
`reason_admin`, so the two cannot disagree about who ended a session.
`tests/caep_initiating_entity.js` is the guard, mutation-tested against five
mutants.

**AND THEN THE WORDS WERE READ THE WRONG WAY ROUND (#242, 2026-09-26).**
Reading the entity out of the sentence made the console's own Sign out button
("the Sign out button on the admin console") an ADMINISTRATOR ending the
session of a person who signed themselves out, with every child it cascaded
to, and made an emergency key rotation and the risk engine the PERSON. So the
regex is gone: every door STATES `admin`, `user`, `policy` or `system` —
`logout.terminate({ initiatingEntity })`, `authn.endSessionById(id, via,
entity)`, `endEverySessionIn()`, `endRelyingPartySessions()` — and the words
reach `reason_admin` only. A derived session ends with its parent's entity; a
door that says nothing is `system` with `STS-AUTHN-0290`. The table of doors
and their entities is `docs/v1.3.x/caep-events.md`'s `session-revoked` section.
`caep.ts`'s own fallback (`byAdmin`, then `user`) is kept for a notice from
elsewhere that states nothing; `authn` always states one.

**AND THE WORDS ARE A NOUN PHRASE (#294).** `reasonFor()` builds *The session
was ended by <via>.*, and every door's `via` (or `logout.terminate()`'s `by`)
names what ended it as a noun phrase — *an administrator disabling the
account*, *a new sign-in in the same browser*, *the end of the sign-on session
it came from*, *a SAML 2.0 Single Logout request from <sp>*, *the person's risk
going to HIGH*. It was *ended at <via>* with half the doors passing a clause
(*the account was disabled by an administrator*, *replaced by a new sign-in*,
*saml2-slo <sp>*), which read as no sentence at all. The same phrase finishes
the mail notice's *… were ended at <when> by <by>*. A new door states a noun
phrase; `tests/caep_initiating_entity.js` F reads each changed door's
sentence and scans the callers for a clause.

**A REALM BEING REMOVED TELLS ITS RECEIVERS FIRST (#232, 2026-09-26).**
`retireRealmStreams()` is this family's `realms.onRetire()` deliver hook
(`common/CLAUDE.md`, *`retire()` and `onRetire()`*): it waits, bounded, for
the realm's SETs in flight — `transmit()` is now a thin wrapper that counts
them per realm around `transmitNow()` — so the `session-revoked` and
`account-purged` the realm's removal caused reach their receivers; counts what
is still queued (a push not taken, a poll nobody collected); then sends
`stream-updated` `disabled` on every stream through `changeStatus()`, so the
event goes before the stop. A poll stream is not waited on: collection is the
receiver's act. What was not delivered is reported and logged as
`STS-CORE-0120`, and the queues go with the realm.

**AN ARRIVAL SESSION IS NEVER ANNOUNCED (#242).** `authn.notifySession()`
drops every notice about a session with `chosen: false` — the anonymous
tracking row a cookie-less visitor gets at a front door — so its expiry, the
sweep and a realm's every-session end no longer send a `session-revoked`
about a session no receiver was ever told was established.

## PER-RECEIVER STATISTICS, AND THE COUNTER THEY NEEDED (2026-09-04)

`caepApplications()` answers what this transmitter has said to each RECEIVER
across every session — the third table on `/admin/caep-sessions`, the
`applications` member of the CAEP report, and therefore the same document
`/admin/caep` and both management API reads answer with.

**IT NEEDED A NEW COUNTER AND COULD NOT BORROW ONE.** The stream's `counters`
are about the PIPE — queued, delivered, failed, acknowledged — and none of them
knows an event TYPE. The register knows types and counts them PER SESSION,
keeping only the last twenty-five events per row, so summing its rings would
have been right until the first busy session and wrong afterwards. So
`ssf_streams.ts` gained `eventCounts` on the record, incremented by
`countEvent()` from `transmit()` beside `caep.noteTransmitted()` — at the same
moment and for that function's reason: the count is of what was SAID, so it
moves when the SET is built and queued, and a poll stream nobody has polled yet
still shows what is waiting for it.

**THE JOIN IS `createdBy` AND NOT `aud`, AND THE OBVIOUS ONE IS WRONG.**
`applications.js`'s `ssf` row says a receiver's identifier is "the `aud` those
SETs carry", and that prose is loose: `normaliseAudience()` requires `aud` and
deliberately never defaults it to the authenticated caller, while
`applications.seen()` files the entry under the PRINCIPAL. They coincide for a
receiver that sends its own name and diverge for one that does not — which is
legitimate — so the table carries both and says "the same" where they agree.

**TWO ROWS ARE THE POINT OF THE TABLE RATHER THAN EDGE CASES.** An application
with NO STREAM is the commonest state a receiver under test is in, and a list
that showed only receivers with streams would answer "where is my application"
with silence. And a row for streams belonging to no application at all is what
a stream agreed unauthenticated produces — no principal, nothing recorded, and the events
are real; dropping them would make this table's totals disagree with the two
above it.

## THE 2026-09-12 AUDIT OF HARD-CODED VALUES, AND WHAT IT CHANGED HERE

`tests/ssf_spiffe_scim_hardening.js` holds every item below.

* **THE REALM PREFIX WAS ADDED TWICE.** `helpers.baseUrlOf()` already carries
  it, and `ssf.ts` appended `realms.currentPrefix()` again for the issuer, every
  endpoint in the metadata, `jwks_uri` and `metadataUrl`, as did the seeded
  streams' issuer in `ssf_receivers.ts`. In any realm but the default one a
  receiver discovered `…/realm/acme/realm/acme/ssf/stream` and matched every
  SET's `iss` against a string no SET carried. Fixed in every mode.
* **THE ISSUER WITH NO REQUEST** was `baseUrlOf(null)` — `http://localhost:<port>`
  whatever `global.https` said — for a seeded stream and for the CAEP expiry
  sweep. `ssf_http.ts`'s `ownBaseUrl()` is `global.publicBaseUrl` where set,
  else the loopback origin in the listener's own scheme, prefixed once; and
  `transmitterIssuer()` beside it is now the ONE computation `ssf.ts` and
  `ssf_receivers.ts` share.
* **A CONFIGURED `ssf.issuer` IS PER REALM.** It was returned verbatim in every
  realm — two transmitters under one name. A value the REALM carries is used as
  it stands; a process-wide one gets the realm's prefix. Not in `realms.js`'s
  NAMED_BY_REALM, which seeds at creation and would miss every realm created
  before the setting was pinned.
* **THE INTERNAL PUSH DIALLED `127.0.0.1` LITERALLY**, which reaches nothing when
  `global.host` binds one interface or IPv6 only. `loopbackOrigin()` uses
  `helpers.loopbackHost()` and `hostForUrl()`.
* **SUBJECTS INVENTED ADDRESSES.** `subjectForUser()` knew only a username, so
  an `email` subject was `<name>@example.com` and a DID `did:example:<name>`
  even where RISC's row held a real `mail`. It takes `facts` (`mail`, `phone`,
  `did`) and a real value wins in both modes; where there is none,
  `mode.inventsClaimValues()` decides — development invents as before, product
  falls back to the issuer/subject pair. RISC's two identifier events, whose
  subject MUST be an address or a number, get NO subject in product when there
  is neither, and `transmit()` refuses them. The portal filter's invented-address
  match is development-only for the same reason.
* **A FOREIGN RS256 SET READ "INVALID".** `publicKeyForHeader()` sent every
  RS256 SET to this service's RSA key whatever its `kid`; it matches on the
  `kid` and falls back to the algorithm only when there is none, so a SET
  somebody else signed is *not verifiable here*.
* **SETTINGS FOR LITERALS**: `ssf.pushMaxResponseBytes` (65536),
  `ssf.pushRetries` (0), `ssf.pushRetryDelayMs` (1000), `ssf.authBasic` (true),
  `caep.eventsPerSession` (25), `caep.historyPerSession` (10),
  `risc.eventsPerAccount` (25), `risc.historyPerAccount` (10).
  `risc.EVENTS_PER_ACCOUNT` is a getter over the setting now.

**Left alone and said so**: the two internal surfaces' audiences
(`sts-admin-console`, `sts-user-portal`) and receive paths. They are the seeded
client ids and the routes the surfaces register; deriving them from
`common/oidc_rp.ts`'s table would put a require from this directory into a
module the portal loads just after `authn` (8) for two strings that change
only with those files.

## CREDENTIAL CHANGES FROM THE ADMIN DOORS: `account_signals.ts` (2026-09-13)

A person's `/admin/users` page gained controls that reset passwords, issue
reset links and remove second factors, and each owes a signal. The acts are:

| Door | CAEP `credential-change` | RISC |
|---|---|---|
| reset-password, set-password | `password`, `update` | reset only: `account-credential-change-required` |
| issue-password-reset | `password`, `revoke` (if one was removed) | `account-credential-change-required` |
| `/portal/reset-password` completed | `password`, `create`, initiated by `user` | — |
| disable-primary-keys, clear-key | `fido2-roaming`, `delete`, per key, label as `friendly_name` | — |
| disable-mfa | `app` and `fido2-roaming`, `delete`, per credential | `recovery-information-changed` if codes went |
| clear-totp | `app`, `delete` | — |
| clear-backup-codes | — | `recovery-information-changed` |

**`ssf/account_signals.ts` IS A LIBRARY THAT READS `ssf.ts` OUT OF
`require.cache`**, because the doors are at 18 (the actions layer) and just
after `authn`, 8 (the portal), and a require of `ssf.ts` from either would
register every `/ssf` route ahead of theirs and close a cycle through the
console. Not a slot: there is no require at all, only a cache lookup —
`admin-core/protocol_endpoints.ts`'s arrangement. A process that never loaded
SSF gets a no-op that says so. Nothing in it throws and callers do not await it: a slow receiver must not hold a page,
and a failed emission must not undo a credential change already written.

**`ssf.ts` gained `emitCredentialChange()` and `emitRiscAccountAct()`**
(`STS-SSF-0090`, `-0091`). The first builds the SET through `caep.buildPayload`
and sends it with a complex user subject (`iss_sub`) to the streams
that asked for the type and cover the person; it obeys `caep.autoEmitTypes`
through `caep.autoEmitActs()`, which gained `credential`. The second goes
through `risc.observeAct()` — `observe()`'s loop extracted into `dueForActs()`,
so an admin act meets the same `risc.autoEmitTypes` switch and the same opt-out
gate a directory write does — and `sendOneRiscEvent()`. `risc.ts`'s
`applyActLocally()`, `reasonFor()` and `reasonForUser()` know the two new acts.
**Both `autoEmitTypes` defaults name the new types**, so an unedited service
sends them; a deployment that pinned the old list sends none.

**The key credential type is `fido2-roaming` for every key**, because a stored
key records no authenticator attachment, and the label goes out as
`friendly_name` so two keys can be told apart. **The portal's own credential
pages and the LDAP socket emit nothing**, which is the scope that was asked for
(the admin user-page doors and the reset link), not a claim that nothing else
changes a credential. *(Both superseded by #145, below.)*

## EVERY DOOR, AND TOKEN-CLAIMS-CHANGE FROM THE DIRECTORY (#145, 2026-09-22)

**`credential-change` now goes out wherever a person's credential changes.**
Where one function is the only way to change a kind of credential, the event is
sent THERE, so no door can miss it:
* `common/person_assertions.js` `write()` and `clear()`, for signing key pairs;
* `common/cert_enrollment.ts` `issue()` and `revokeEnrolled()`, for ACME, EST
  and SCEP;
* `common/tls_client_certificates.js` `issue()` and `revoke()`;
* `oid4vc/vc_issued.ts` `record()` and `disown()`, as `verifiable-credential`.

Passwords, security keys and authenticator apps are written through
`common/credentials.ts` from many doors, and the admin doors already emitted
with their own reasons. So those are sent PER DOOR: the portal (password change,
activation, TOTP, keys), sign-in (a forced password change, MFA setup, a key
registered), an LDAP add or modify of `userPassword` (`notePasswordWritten()`,
where the bound DN decides `user` against `admin`), a person created with a
password, and `/admin/pki`'s revoke of a person's certificate (the holder read
from the authority's issued register). **A new door that changes a credential
through `credentials.ts` owes its own call.** A central hook there would
double-send every admin door.

**Security keys record `attachment` and `aaguid` at enrolment** (they were
handed to `addKey()` and dropped). `accountSignals.keyCredentialType(record)`
makes `platform` into `fido2-platform` and anything else `fido2-roaming`. The
AAGUID is kept as a UUID string (`Credentials.aaguidString()`), and all zeros
means none. A key stored before this change has neither and reads as it always
did; nothing is migrated.

**A certificate goes out as `x509` with `x509_issuer` and `x509_serial`**,
through `accountSignals.certificateChanged({ pem })`. That call uses
`common/crypto.js`'s `certificateIdentifiers()`: the issuer as an RFC 4514
string, and the serial as the lower-case hex the PKI registers use. An
APPLICATION's certificate is sent too since #221 P5, under the application
subject (*An application's own subject*, below).
**Recovery codes have no CAEP type**, so the portal's confirm sends RISC's
`recovery-information-changed`, as the console's clear does.

**`token-claims-change` from the directory.** The observer `ldap_server.js`
calls is `ssf.ts`'s `directoryChanged()` now:
* a person's own write still goes to `riscAutoEmit()`;
* both kinds go to `claimsAutoEmit()`.

The directory also reports a group's membership change, per affected PERSON,
as `kind: 'membership'` (`noteMembershipChange()`: `putEntry()`, the LDAP
modify, delete and rename of a group, `deleteGroupEntry()`). RISC never sees
that kind.

`caep.claimsChangeFor()` reads which claims moved: catalogue attributes by
their claim names, `null` for an emptied one, and the groups claim as the whole
new list for a membership or `memberOf` change. `claimsAutoEmit()` asks the
cheap questions first (SSF on, the act chosen, a stream that takes the type),
decides the rest on a promise so a bulk group write returns at once, and sends
only when `admin_stats.holdsLiveIssuance()` finds a valid access, ID or refresh
token or an unexpired SAML assertion for the person. **That check comes BEFORE
`claimsChangeFor()`**, because the groups claim rebuilds the group index every
group write invalidates. With the order reversed a SCIM membership in the bulk
load cost 21.8 ms against 11.6 ms before #145; in this order, 10.5 ms. The subject is the person
(`iss_sub`): the change is to every token they hold. `caep.autoEmitTypes` names
it by default.

**`fp_ua`** on `session-established` and `session-presented` is
`crypto.userAgentFingerprint()`, the base64url SHA-256 of `User-Agent`. It is a
fingerprint, as CAEP defines the member, and not the header.

**Not here:**
* `device-compliance-change` is emitted by the device register (#164)
  whenever a device's compliance changes.
* Acting on a RECEIVED event: the console's and portal's receivers (#62)
  and federation partners (#153, #373), a received `device-compliance-change`
  included (below).

## TOKEN-CLAIMS-CHANGE FROM EVERY OTHER DOOR, AND TO EVERY HOLDER (#238, 2026-09-26)

#145 made the directory's account observer the one input; a claim that came
from anywhere else could never produce the event. Now:

* **A role** (`ou=roles`) is reported by `ldap_server.js` as an observer
  notice of its own, `kind: 'roles'`, once per person it moved
  (`noteRoleChange()`: `putEntry()` — so `roles.write()` and `ldapadd` —
  `deleteRole()`, and the LDAP modify, delete and rename). **`roles` and
  `membership` are `SharedSignals.CLAIMS_ONLY_KINDS`**: `directoryChanged()`
  hands neither to RISC. A `membership` notice carries `rolesMoved` when a
  role's `roleMemberGroup` names the group, and `claimsChangeFor()` adds the
  roles claim (`roles.claimFor()`, or `null`) — unless `groups.claimName`
  equals `roles.claimName`, where the groups claim wins in every token.
* **`email_verified`** is read off an `updated` notice as `stsMailVerified`
  against `mail`; `writePersonFlag()` now tells the observer about
  `stsMailVerified` as it does about the lock.
* **Doors that are not the directory** — `identity_assurance.ts`
  (`verified_claims`) and `claims_providers.ts` (`_claim_names` /
  `_claim_sources`) — go through `account_signals.claimsChanged()` to
  `emitClaimsChange()`, which is `claimsAutoEmit()` with `kind: 'claims'`.
  The notice's `claims` may be a FUNCTION, called only after the live-issuance
  check, so nothing is computed for somebody who holds nothing. A notice may
  name its `protocol`, `initiatingEntity` and reasons.

**THE FAN-OUT** is `claimsFanOut()`, for a configuration change that moves a
claim in every holder's tokens: `admin_stats.liveClaimBearers(match)` lists
each PERSON once with their newest live access token, ID Token or SAML
assertion the change shaped (the record's claim set is `claimSet` — never
`setId`, which a token record already carries), and `claimsFor(bearer)` gives
the moved claims, usually `admin_stats.claimValuesFor()` — what that set would
carry for that holder and audience now, `null` for gone. Each holder goes
through `claimsAutoEmit()` with `liveChecked: true` (the listing WAS the
check; asking again would walk the register once per holder). **It walks in
slices of `FAN_OUT_SLICE` (100)**, each slice's deliveries awaited and the
next started on a later turn of the event loop, so requests keep being
answered and at most one slice queues behind the push cap. That is this
family's half of the batch lane; `request_pool.js`'s batch lane is about
inbound requests and is not involved.

The doors that call it, each lazily and never into its write:
`applications.js` (a permission revoked where grants are enforced, removed
from its resource, or an allowed scope the policy now refuses: `scope` less
the value), `admin_stats.setClaimSet()`, `claim_attributes.setSelection()`, a
`roles.claim*` / `groups.claim*` setting through `config.js`, and a federation
release list (`federation.js`'s `announceReleaseChange()`) —
`admin_stats.announceClaimsReshaped()` for the last four. **Not sent:**
adding a grant or scope (a token carries what was asked for),
`appRequiredRole` (who may be ISSUED a token, no claim in one) and the
UserInfo set (built per call). An application's own `client_credentials`
tokens are a holder of their own since #221 P5 (below).

**IDENTITY ASSURANCE (#243)** — `identity_assurance.ts`'s `store()` is the
one write for `record()`, `remove()` and `recordAutomatic()`, and announces
what moved: `verified_claims` when a framework, level or claim moved (not a
`time`, so a sign-in rewriting its own record says nothing), and the level
from `assuranceOf()` through `emitIdentityAssuranceChange()`:
`assurance-level-change` about the PERSON, on the `reauthenticated` act. The
namespace is `urn:sts:ial` with the verification's own `assurance_level`,
and `NIST-IAL` only for `nist_800_63A` with IAL1–3 (rcbj's reason for
`urn:sts:acr`: no mapping onto a conformance nobody assessed). `previous_level`
only when the namespace stayed; `change_direction` only where the levels are
ordered.

`tests/caep_claims_doors.js` and `tests/protocol/sts_caep_claims_doors.js`
hold both.

## A PARTNER'S SHARED SIGNALS: THIS REALM AS A RECEIVER (#153, 2026-09-26; #373 and #374, 2026-10-01)

#153 built a register of foreign transmitters (`ssf.foreignTransmitters`)
that had to name a federation relationship to map subjects. **rcbj's call on
#373: a foreign transmitter is a federation partner in spirit** — a party
that asks this service for nothing and makes statements about people who
sign in through it, which is what a service-provider-side relationship
already is. So the stream is CONFIGURED ON THE RELATIONSHIP
(`federation/federation.js`, the `fedSignals*` fields) and
`ssf/ssf_transmitters.ts` keeps only what is MINTED: the discovered
configuration, the stream at the partner, the push secret's digest,
verification, the inbox and the account locks, keyed by `fedId`. The
register was dropped with no migration. **#374 added the partner that signs
nobody in** — an MDM, an EDR, an HR feed — as a sixth relationship protocol,
`ssf`. `federation/CLAUDE.md` carries the relationship half; what a reader
of this directory needs:

* **A stream's state is changed at any node and MERGED FIELD BY FIELD
  (#1590, 2026-12-17).** It was written whole by `save()`, from a stream act
  that had awaited the partner and from every push and poll, so a node that
  had not yet heard of a rotated push secret (`signals-replace-stream`) or a
  deleted stream wrote its older copy back, the later flush stood, and the
  old secret was accepted again. Now `stateOf()` hands out a deep copy and
  keeps what it read; `save()` applies only the fields the caller changed
  since, onto the row as held NOW, all under ONE stamp in `at` later than
  any the row holds, and the counts as the increments they are, of the
  standing epoch only (an older epoch's are never kept, so the row does not
  grow with each deletion). `mergeStreams()` (`mergeRow`, `mergeOnApply`) is
  associative: each field, a REMOVED one included (its stamp stays in
  `at`), from the copy that stamped it later, a tie by its text; each
  the standing epoch's counts the larger. **`save()` and `purgeMarkers()` are the only
  writers of the store**, so a new act cannot write a field unstamped;
  `tests/ssf_stream_state.js` F scans for it, and H fuzzes the merge.
  **A forgotten relationship (`forget()`) leaves a MARKER**, not a delete:
  every field cleared and stamped, `deleted`, and a new `epoch`. It reads
  as itself, so a count bumped on it writes the count and never its
  identity; **a save whose caller read the state BEFORE the forget writes
  nothing** (its epoch is not the row's) and answers false, so a poll in
  flight across the forget is dropped, and a `createStream()` or stream act
  whose partner answered meanwhile is refused (STS-SSF-0113), the stream at
  the partner left for an administrator to delete there. **A discovery
  whose state was read before the forget is refused the same way**
  (#2890), unaudited, rather than answered as having worked. Discovery makes
  the relationship anew and ends the marker, writing EVERY field fresh
  under a new epoch in that one save, because a node that had not heard of
  the forget may have merged a stream, a delivery or a push secret into the
  marker under a later stamp, and a deleted relationship passes nothing on.
  That write reads nothing, so `save()` cannot tell it is stale: discovery
  checks itself that the row still holds the marker's epoch it read, and a
  relationship forgotten AGAIN while the keys were fetched is refused
  STS-SSF-0113 too, its second marker left as it was (#2890). A view shows a marker as
  `new`. The `ssf.foreign-poll` job deletes markers a day old
  (`SsfProperties.STREAM_MARKER_KEEP_MS`); the store has no cap for them to
  count against. **Limits**: two nodes changing the SAME field at once keep
  the later stamp, so their clocks order it; counts from two nodes merge by
  the larger, so a few can be lost; a save read before a marker was purged
  (a day) would write a fresh row; and a node on an OLDER build during a
  rolling upgrade reads a marker as a relationship with no stream (`state`
  `forgotten`), and writes rows with no stamps, whose fields lose to every
  stamped one, so an act it makes may not stand until every node runs this
  build.
* **Only a relationship an administrator configured, enabled, with its
  signals on.** The issuer is `fedSignalsIssuer`, else `fedPeer` — so a
  partner's SSF issuer is checked against the partner, which #153's register
  never did. The configuration document is fetched from
  `/.well-known/ssf-configuration` inserted before the issuer's path
  (section 7) and must name it, a `jwks_uri` and a `configuration_endpoint`;
  every address dialled afterwards is one that document named, through
  `federation_http.fetchPublished()` (root CLAUDE.md's fifteenth "Dial a URL"
  row). Discovery runs on its own act or before a stream is created, and
  again whenever the issuer changes.
* **This realm authenticates to the partner** by client credentials —
  `fedSignalsTokenUrl`, `fedSignalsClientId`, `fedSignalsClientSecret`,
  each falling back to the sign-in relationship's own `fedTokenUrl`,
  `fedClientId`, `fedClientSecret` — or a `fedSignalsBearer`. The two
  signals credentials are SEALED under the key-encryption key wherever keys
  persist (`STS-FED-0154` refuses rather than writes one in clear); the
  sign-in secret is in clear and says so.
* **Push** is `POST /federation/signals/{id}` (it was
  `/ssf/transmitters/{id}/push`). The relationship must be enabled with its
  signals on, then the Authorization header this realm gave the partner is
  compared, as its digest, in constant time. **Poll** is the
  `ssf.foreign-poll` cluster job, per realm, over every relationship
  streaming by poll; what was received is acknowledged (`ack`) or refused
  (`setErrs`) on the next request.
  **One poll of a stream at a time (2026-11-18, GitHub Actions run #493).**
  The job and an administrator's `signals-poll-now` used to reach the
  partner side by side, and the conformance suite's CAEP interoperability
  module (release v5.3.1, poll) loses what it generates when a second poll
  arrives during its one-second wait inside the acknowledgement of its
  verification: reproduced against the suite's own image with a second
  poller 30, 300 and 900 ms behind the first (six SETs made and handed to
  nobody, the module WAITING until it timed out), and at 0 and 5 ms the
  module died of a NullPointerException. Run #493's `rx-caep-poll` was the
  job's tick landing in that second. Now `pollOnce()` chains the polls of
  one `<realm>|<relationship>` in a process, and across processes a poll
  marks the shared stream row (`pollingBy`, `pollingUntil`, bounded by what
  one poll may take): the job skips a stream another process is polling,
  and a poll-now waits for the mark to clear or expire.
  `tests/ssf_transmitters.js` N1 and N2.
* **Verification** is done here, against the configuration's `jwks_uri` —
  not the sign-in relationship's keys, which may be another set — reusing
  `oauth-oidc/client_jwks.js`'s cache. Then `typ`, `iss` (the discovered
  issuer), `aud` (the stream's) and a `jti` seen once. Product refuses an
  unverified SET (`invalid_key`); development records it and acts in no way.
* **Reactions** are the `signal-response` policy's, asked with the surface
  `federation:<id>` and a new environment attribute, the relationship KIND
  (`sign-in` or `signals-only`). rcbj's decisions:
  * a SIGN-IN partner's `session-revoked` (and credential-change,
    sessions-revoked, credential-compromise, account-purged) ends **only the
    sessions that relationship started for the person** —
    `signal-end-partner-sessions`, through `logout.endPartnerSession()` as
    the partner's own sign-out does (#167) — the one a `complex` subject's
    `session` names, else every one. A local sign-in and other partners are
    untouched. (#153 ended every session.)
  * its `account-disabled` **blocks its sign-ins of the person**
    (`signal-block-relationship`, `federation/federation_blocks.ts`) and ends
    its sessions; `federation_sp.ts`'s `subjectDecision()` refuses the next
    one with `STS-FED-0156`; its `account-enabled` lifts it
    (`signal-unblock-relationship`), and so can an administrator
    (`signals-unblock`). The local account stays enabled. (#153 locked it.)
  * a SIGNALS-ONLY partner's events are **recorded and nothing more** by
    default; `signal-end-person-sessions` and `signal-disable-account` exist
    for an operator's policy to permit, and `signal-enable-account` lifts
    only a lock that relationship's own event put there (`ssf.relationshipLocks`).
  * either kind's `device-compliance-change` sets the device
    (`signal-set-device-compliance`, permitted by default) — **through the
    policy and the development observe gate**, which #153's code skipped.
  * a global sign-out from a sign-in partner exists as
    `partnerGlobalSignOutEvents`, empty by default.
  * **ITS WORD REACHES WHAT THE PERSON DELEGATED (#432, 2026-10-03; rcbj's
    decision 1).** A sign-in partner's `session-revoked`, `account-disabled`,
    `account-purged` and `credential-compromise` permit
    `signal-revoke-grants`: `logout.revokeGrantsOf()` ends every GNAP grant
    the person approved and every OAuth grant, token and unredeemed code held
    for them — for a `session-revoked`, only what was issued on the sessions
    that relationship started (worked out BEFORE `signal-end-partner-sessions`
    ends them, since the sessions are gone afterwards and what was issued on
    them is still recorded against their ids). It ends no session: that is
    the reactions above. A signals-only partner's
    (`signalsOnlyRevokeGrantEvents`) is empty, #374's rule. **`ssf.signalsRevokeGrants`**
    (on by default; rcbj: "provide a flag to disable this behavior") turns it
    off, and the row then says `skipped`. #117's rules hold unchanged — a
    verified SET only, the realm it arrived in, development observes — and
    the row records what was revoked (`revoked`, and per family). It
    REVERSES `gnap/CLAUDE.md`'s "signals do not revoke grants", which was
    written when the only signals here were this service's own; this
    service's own receivers still get no such reaction, for that reason —
    acting on its own `session-revoked` about a grant it had just revoked
    would be a loop.
* **Subjects.** A sign-in partner's `iss_sub` (its `iss` being `fedPeer` or
  the SSF issuer) is the ONE person whose `federationLink` is
  `<id> <fedPeer> <sub>` — the identifier the partner signs them in with,
  which for SAML is the persistent NameID: a SAML partner's transmitter must
  send that NameID as `sub`. A signals-only partner's links are written by
  an administrator on the person's page: `<id> <iss> <sub>` for an iss_sub
  subject (any `iss`), `<id> opaque <id>` for an opaque one. An `email`
  subject matches only where `fedSignalEmailMatch` is on. A `complex`
  subject's `user` is what is mapped. Anything else names nobody and is
  recorded.
* **The console.** Configuration and every act — Discover, Create stream,
  Read, Send fedSignalsEvents, Verify, Poll now, Pause, Enable, Delete
  stream, Unblock — are on the relationship's page (`#signals`), each
  `POST /admin-api/federation/signals-*` (rule 7). An identity-provider-side
  relationship shows, read only, the streams its application owns on this
  service's own transmitter. `/admin/ssf/transmitters` is now Monitoring →
  Signals from partners, read only, with `GET /admin-api/ssf/transmitters`
  its twin. Deleting a relationship deletes its stream at the partner first
  and forgets everything minted for it; accounts a partner disabled stay
  disabled.

* **ONE EVENT OF THIS SERVICE'S OWN IS ACTED ON (#3028).**
  `agent-runtime-compromised` names an agent and no person, so `actOn()`
  answers it before a person is looked for: the policy's
  `signal-suspend-agent`, from either kind of relationship, then
  `agents.compromised()`, the one door for a compromise from anywhere: it
  makes the mark (`risk/agent_facts.ts`), suspends, and tells the streams.
  **CAEP `risk-level-change` whose subject has an `agent` goes the same way**
  (`aboutAgent()`), by `signal-score-agent`, to `agent_facts.reported()`: one
  more score, which raises a level and never lowers one.
  *WHAT HAPPENS TO AN AI AGENT* has the sending half.

* **One SET, one act** (`receive()`'s header). A `jti` counts as seen once a
  SET that VERIFIED was acted on, never because the inbox holds a row: a
  forged or refused SET names whatever `jti` its sender wrote, and has a row
  of its own (`<id>|unverified|<jti>`). The memory is two cluster claims, not
  the inbox, which is a page's list with a cap: `ssf.partner-set-handling`
  while a copy is acted on (a second copy is a 503 with Retry-After,
  STS-SSF-0170, and in a poll neither acknowledged nor refused), and
  `ssf.partner-set-done` afterwards. The second is written AFTER the act, so
  a process that dies in the middle leaves the partner's next attempt to
  act. A claim lives 30 days at most, so a SET issued more than 29 days ago
  is recorded and not acted on (STS-SSF-0171), and `iat`, which RFC 8417
  section 2.2 requires, is required.

* **What could not be decided stays owed**: *A received signal is owed its
  reactions until it is answered*, below.

`tests/ssf_transmitters.js` holds all of it in process, with
`tests/ssf_partner_set_once.js` for the last point;
`tests/protocol/sts_ssf_foreign_receiver.js` (`local: true`) over HTTP, with
one realm's transmitter as the partner.

### WHAT THE CONFORMANCE SUITE'S RECEIVER PLANS FOUND (#932, 2026-11-02)

**CREATING, CHANGING AND DELETING A STREAM AT A PARTNER IS DONE BETWEEN TWO
UNITS (#1590, 2026-12-16)**, through `persistence/remote_intents.js`, one
act at a time per relationship. What recovers an act nobody recorded is
`recoverStream()`:

* **A creation is deleted at the partner.** Its id is in the intent once the
  partner answers. A process that stopped before that leaves no id, so the
  stream's `description`, which section 8.1.1.1 makes the receiver's free
  text, ends with the intent's id in brackets, and recovery finds the stream
  by it in the partner's list.
* **An update or a replacement is put again** from what this realm holds, so
  the partner is brought back to the recorded stream. The authorization
  header a push replacement sent is sealed in the row, as the held one is.
* **A deletion is finished**, not undone.

A second act on a relationship while one is unsettled is refused,
STS-SSF-0167. Verification, status and subject calls change nothing that
has to be undone, and are made with `outside()`: the unit is committed
first and none is open during the call. `pushEntry()` is too, for an
operator's own push (`now: true`). `ssf_http.ts`'s `pushSet()` refuses a
push with a unit open. `tests/unit_remote_acts.js` section B holds it.

`tests/protocol/sts_ssf_receiver_conformance.js` runs the OpenID
Foundation's `openid-ssf-receiver-test-plan` and its CAEP interop twin, push
and poll, with the suite as the partner's transmitter and an `ssf`
relationship as the receiver. Each module waits for the receiver's acts, so
the job presses the relationship's buttons. What the receiver lacked or got
wrong, each fixed here and held by `tests/ssf_transmitters.js` section L:

* **`signals-replace-stream`** (section 8.1.1.4): a PUT of the stream_id
  and EVERY receiver-supplied property — `receiverSupplied()` builds them
  for creation and replacement alike. A push stream gets a NEW
  authorization header, and the digest held moves only once the partner
  accepted it, so a refused replacement leaves the old header working.
* **`signals-read-status`** (section 8.1.2.1). The status is held
  (`streamStatus`), from a read, a set, or a `stream-updated` event
  (section 8.1.5, which was received and ignored).
* **A 401 asks for one fresh token.** The token cache trusted
  `expires_in`; a transmitter that restarted or forgot the token refused
  every act until the cached one ran out. A pasted `fedSignalsBearer` is
  not retried.
* **Discovery forgets the cached key set** (`client_jwks.forget()`): a
  rediscovered partner with a new key had every SET unverified for
  `oauth2.clientJwksRefetchS`, the throttle on refetching for an unknown
  kid.
* **`fedSignalsScope` defaults to `ssf.read ssf.manage`.** The profile
  makes `ssf.manage` include read (this service's own transmitter does,
  #334), but a transmitter checking each scope by name refused the reads
  and the polls; asking for both is right under either reading.
* **A `session-revoked` initiated by `policy` is a revocation.** It was
  dropped as "an expiry at the partner", because THIS service's
  transmitter says `policy` for a lifetime that ran out (*`initiating_entity`
  IS NOT ALWAYS `admin` OR `user`*, above). CAEP 1.0 section 2 makes
  `policy` a policy evaluation — the suite's own example is a device
  policy violation — and section 3.1 says the session has been revoked. The
  signal-response policy decides, as for every entity.
* **A verification with no `state`** (transmitter-initiated, section 8.1.4)
  is recorded as such and leaves `verifiedAt` alone; only the state this
  realm asked with verifies the stream.

**The job asserts the effect.** A signals-only partner's events change
nothing by default (#374, rcbj's decision, unchanged), so the job builds
the `signal-response` template with `signalsOnlyEndSessionEvents` and
chooses it through `xacml.signalResponsePolicy`, signs the person in, and
requires the suite's `session-revoked` to have ended the person's sessions
with the reaction recorded.

## DETECTED COMPROMISES, AND THE LAST CREDENTIALS (#231, #236, #237, 2026-09-26)

**Every row goes through `account_signals.ts`**, so `caep.autoEmitTypes`,
`risc.autoEmitTypes`, the opt-out gate and each stream's own types and
subjects hold as for every other act.

**RISC `credential-compromise` from what the service DETECTS (#231):**

| Detector | `credential_type` | Also | Where |
|---|---|---|---|
| a password found in a breach at the sign-in screen (`risk.breachCheckAtSignIn`) | `password` | `account-credential-change-required`; once per demand — nothing more while `pwdReset` stands | `authn/authn.ts` |
| a security key whose signature counter went backwards, every other check passing | `keyCredentialType()` | the person's risk standing HIGH, `authenticator-compromised` (`RiskEngine.noteAuthenticatorCompromise()`) | `credentials.noteKeyCloned()`, from `spendAssertion()` and from the ceremony doors (`authn.ts`, `device_enrolment.ts`) when `clonedKeyVerdict()` says the counter was the one failed check |
| a leaf certificate revoked for RFC 5280 `keyCompromise` | `x509` | the CAEP revoke it always sent | `tls_client_certificates.revoke()`, `cert_enrollment.revokeEnrolled()`, `/admin/pki`'s `revoke-certificate` (a CA's own revocation is #244's) |
| the emailed factor turned off at its failure limit | `urn:iya:sts:credential-type:email-otp` | CAEP `delete` by `system`; `mailed: true`, because the factor already mails the person | `mail_factor.noteFailure()` |

**A replayed one-time code is NOT a SET** (rcbj's decision): a person who
pressed submit twice looks exactly like a replay. It is a risk signal,
`totp-replay` (`risk/CLAUDE.md`). And **a cloned key is ONE SET (#294)**:
the direct event is kept so that it does not depend on the `risk-response`
policy, and where that policy is installed and enforced its own
`risk-credential-compromise` reaction to the HIGH standing is recorded as
*already sent by its detector* rather than sent again — the change the
detector hands the engine carries the fact (`risk/CLAUDE.md`, *Two signals
from outside a sign-in's own evidence*, argues why that and not a window).

**CAEP `credential-change` for the credentials no registered value fits
(#236).** CAEP 1.0 section 3.3.1's list is open ("or any other credential
type supported mutually"), and RISC 2.7 takes the same values, so these are
URNs in this service's namespace, following `devices.ts`'s precedent. Each
is sent from the one function that writes the credential (#145's rule):

| Credential | `credential_type` | Funnel | `change_type` |
|---|---|---|---|
| the emailed second factor (#64) | `urn:iya:sts:credential-type:email-otp` | `mail_factor.optIn()`, `clear()` | create; update (code to link); delete |
| a SIOPv2 self-issued subject (#129) | `urn:iya:sts:credential-type:self-issued-key` | `siop.enrol()`, `remove()` | create; delete |
| an ACME EAB key | `urn:iya:sts:credential-type:acme-eab-key` | `cert_enrollment.createEab()`, `deleteEab()` | create; delete |
| a SCEP challenge password | `password`, `friendly_name` naming it | `createScepChallenge()`, `deleteScepChallenge()` | create; delete |
| a HOBA key | `urn:iya:sts:credential-type:hoba-key` | `scim_auth.registerHobaKey()` | create; update (the same kid) |
| a person's Kerberos keys | `urn:iya:sts:credential-type:kerberos-key` | `krb5_person_keys` `derive()`, `clearPersonKeys()`, `dropPreviousPersonKeys()` | create (first key); update (a new password's kvno); revoke (previous versions dropped); delete (cleared) |
| a device's JWK key, a Native SSO secret (#164) | `...:device-key`, `...:device-secret` | `devices.ts` | above |

**A person's Kerberos keys carry their password act's initiating entity and
instant (#2236).** `derive()` runs after the password is written, on a
queue, so its own `system` and its own clock said "somebody else changed
this person's credential, after the sign-in" — and the console, the portal
and the reports application, which act on every `credential-change` not the
person's own (`ssf_receivers.ts`, `actOn()`), revoked the token issued on
the sign-in at which the person had just chosen that password (STS-API-0122,
then STS-OAUTH-0214, in every product mode). `credentials.notifyPassword()`
now hands the observer `initiatingEntity` (`user` for a verification, the
caller's `setPassword(…, { initiatingEntity })` for a set, nothing
otherwise) and `atMs`, and the event carries both (`eventTimestamp` on
`credentialChanged()`). The doors that set a password the person chose say
`user`: the forced change at the sign-in screen, and the portal's change,
reset and activation. A set that names nobody is still `system`.

A SCEP challenge IS a password; the friendly name keeps it apart from the
account's own, for a receiver and for the person's "password changed" mail
(which is sent only for an unnamed `password`). Binding an EAB key and
redeeming a challenge send nothing: the certificate each produces is
already `x509`. A person's credential is sent about the person, and an
application's EAB key or challenge about the application (#221 P5). **#86's closed sets name
no credential type** (`CREDENTIAL_TYPES` is an `openenum`: an unknown value
is a warning, never a refusal), so nothing there changed.

**AND THE DOORS THAT CHANGED A REGISTERED TYPE SILENTLY (#237):**
- an LDAP write of a credential attribute is REFUSED, in both modes and for
  an administrator too (STS-LDAP-0111, `ldap/CLAUDE.md`) — the doors that own
  those attributes check and signal, and a raw write did neither;
- an LDAP delete of `userPassword` is `password` `revoke`, and a pre-hashed
  value kept in development is `create` or `update`;
- `pwdReset` set over LDAP is RISC `account-credential-change-required`;
- the CIBA user code is `pin` — create, update, delete (`ciba.setUserCode()`);
- a bootstrap administrator's password, at startup and when a realm is
  created, is `password` `create` by `system`
  (`credentials.noteBootstrapPassword()`); a realm that young has no stream,
  so it goes nowhere until one exists.

`tests/credential_signals.js` holds every row in process;
`tests/protocol/sts_credential_signals.js` the ones a wire can reach.

## A SUBJECT IS NAMED UNDER THE STREAM'S ISSUER (#154, 2026-10-05)

The doors that raise an event with no request in hand — `/admin-api`'s
set-password, disable and enable, and the automatic CAEP and RISC emissions —
named the person `iss_sub` under `issuerFor(null)`, this process's own
address, while each SET's `iss` is the stream's: the issuer its receiver
discovered. Behind a published port or a proxy the two differ, so a receiver
refused the subject, and a stream that had ADDED the person under the
discovered issuer was never a candidate (`subjectKey()` is the pair).
`ssf.ts`'s `subjectUnderStreamIssuer()` re-issues, per stream, an `iss_sub`
naming that request-less issuer — at the top or as a complex subject's
member — under the stream's `iss`; `coversSubject()` asks every emitter's
candidate filter with it, and `transmitNow()` sends it. A partner's subject
and one already under the stream's issuer are untouched.
`tests/ssf_subject_issuer.js` holds it in process, with the published issuer
set on the stream by hand; `tests/protocol/sts_ssf_subject_issuer.js` over the
wire, with the issuer DISCOVERED at the URL the suite reaches, which is where
the mismatch happens (every local mode and an AWS target).

## A RENAMED ACCOUNT KEEPS ITS RISC ROW (2026-09-14)

The RISC register is keyed by the account's name, and a rename reaches `observe()` as an
update naming the NEW one. Where no row holds that name, the entry's subject (off the
snapshot) finds the row already recorded under the old name; it is re-keyed, its counts
and state move with it, and the old name joins `formerIdentifiers` so an event naming it
still matches. `tests/stable_subject.js` D13.

## A SECOND-FACTOR PERSON'S BASIC PASSWORD, AND APP PASSWORDS OVER CAEP (2026-09-22, #101)

`attemptBasic()` passes `door: 'ssf'`, so in product a person who holds or must
hold a second factor is refused their own password with the one `STS-SSF-0009`
401 a wrong password gets, and uses an app password scoped to `ssf`.
`authn/CLAUDE.md` owns the rule. Making or revoking an app password — on
`/portal/app-passwords` (`initiating_entity` `user`) or on `/admin/users` and
`/admin-api` (`admin`) — is a `credential-change` (`password`, `create` or
`revoke`, the app password's name as `friendly_name`) through
`account_signals.ts`.

## A DEVICE'S EVENTS (#164 phases 3 and 4, 2026-09-26)

`common/devices.ts` is the device register's FUNNEL — the console, `/admin-api`,
the MDM feed, the portal, EST and SCEP and Native SSO all change a device
through it — so it is where a device's events are sent, through
`account_signals.ts`'s `deviceEvent()` and `sessionsRevoked()` (the same
`require.cache` arrangement) to `ssf.ts`'s `emitDeviceEvent()` and
`emitRiscAccountAct()`:

| Act | Event | Notes |
|---|---|---|
| compliance changes | CAEP `device-compliance-change` (act `compliance`, the eighth `AUTO_ACTS` row) | CAEP section 3.5.1 has TWO values, so `unknown` is sent as `not-compliant` and an event goes out only when the sent value moves |
| risk level changes | CAEP `risk-level-change`, `principal` `DEVICE` (act `risk`) | `devices.setRiskLevel()`, which #164 phase 5 calls; a compromise raises it to `HIGH`; `previous_level` only where there was one |
| a key added, re-issued, removed; a Native SSO secret issued, revoked | CAEP `credential-change` (act `credential`) | `x509`, `fido2-platform`/`fido2-roaming`, and two URNs of our own for a JWK key and a device_secret (#236) |
| a person's device compromised | RISC `credential-compromise` per kind of credential it held, and `sessions-revoked` | complex subject: the account AND the device |
| a person's device removed | RISC `sessions-revoked` | the same subject |

**THE DEVICE IS NAMED `iss_sub`**: this realm's issuer and the device's id,
the form CAEP section 3.5.2's own example uses. The id is unique only within
the realm that assigned it, which is exactly what an issuer-scoped identifier
says; `opaque` would say nothing about whose it is, and the
`urn:sts:device:<id>` a device certificate carries names no issuer either.
`caep.subjectFor()` names the session events' device the same way (it was
`opaque` and never filled until #164), from the `registeredDevice` on the
session's latest authentication event, so a receiver that added the device
gets its session events too.

**RISC'S SUBJECT IS COMPLEX FOR THESE TWO AND NO OTHER**, and `risc.ts`'s
subject section still holds: a complex subject on `account-disabled` would
mean nothing. On `sessions-revoked` the device member is what makes the
deprecated event TRUE — "all the sessions for the account" becomes every
session of the account on that device, which is what was ended; each ended
session also sends CAEP `session-revoked`, which RISC 1.0 section 2.11 points
at, and `risc.autoEmitTypes` can drop the RISC one. `accountIdOf()` reads a
complex subject's `user` member so the register still counts the event.

**STREAM SUBJECTS MATCH BY SSF 1.0 SECTION 8.1.3.1** (`complexSubjectsMatch()`
in `ssf_streams.ts`): a complex subject a receiver ADDED matches an event's
complex subject when every member both define is identical — and, a condition
the section's letter omits and all its examples meet, at least one member is
defined by both. Without it `{ device }` would match every session event of
every person, none of which names a device.

**What a compromise and a removal CAUSE** — sessions ended, certificates
revoked, the secret revoked — is `devices.ts`'s header; this directory only
reports it.

**A PAIRWISE OR EPHEMERAL STREAM OWNER IS TOLD THE DEVICE AS ITS TOKENS ARE
(#164 phase 6).** `subjectForReceiver()` has rewritten the `user` member to
the owner client's `sub` since #149. It now rewrites a person's `device` the
same way, through `pairwise_subjects.deviceIdFor()`:
* a pairwise client is told the sector-derived id its tokens' `device_id`
  carries;
* an ephemeral client is told no device, and the member is dropped;
* a public client is told the register's id.

An application's device has no `user` member: since #221 it carries an
`application` member naming its owner (format `opaque`, the application's
identifier — the member every other event about the application carries),
and its device id is sent as it is, because pairwise subjects protect
End-Users. `oauth-oidc/CLAUDE.md` 3bo argues the claim.

**RISK SCORING SETS A DEVICE'S LEVEL** (#164 phase 5): after a sign-in the
person's own device proved, the device takes that sign-in's level, so the
`risk-level-change` with principal `DEVICE` above now fires on risk as well
as on a compromise (`risk/CLAUDE.md`, *The registered device*).


## A RECEIVER APPLICATION'S STREAMS ARE SENT WITH ITS OWN SETTINGS (2026-10-01)

rcbj asked for an inbound CAEP or RISC stream to be tied to the application
that created it, and for the settings that make sense per receiver to be
exposed on that application. A stream's owner is its `createdBy` principal,
matched to an application by identifier or by `ssfReceiverId`
(`applications.ssfAllowedEventsFor()`'s lookup, cached per realm on
`applicationsVersion()`, so it costs nothing per event).

**Twenty settings may be overridden on the application entry** —
`ssfCaepIncludeReasons`, `ssfCaepReasonLanguage`, `ssfCaepOmitEventTimestamp`,
their three RISC twins, and `ssfSigningAlgorithm`, `ssfMinVerificationInterval`,
`ssfInactivityTimeoutS`, `ssfInactivityAction`, `ssfVerificationEveryS`,
`ssfStreamStatusOnCreate`, `ssfMaxStreams`, `ssfMaxSubjectsPerStream`,
`ssfMaxQueuedEvents`, `ssfPollMaxEvents`, `ssfDeadLetterMaxPerStream`,
`ssfPushTimeoutMs`, `ssfPushRetries` and `ssfPushRetryDelayMs`. An empty one
inherits the service setting, which is the default every new stream starts
from. **Left off, each for a reason:** `ssf.defaultSubjects` and
`ssf.deliveryMethods` (published transmitter metadata, one answer for every
receiver), `caep.defaultRiskLevel` and `caep.assuranceNamespace` (facts about
the SUBJECT, not the delivery), `risc.subjectFormat` (the stream's own
`format` already chooses it), `risc.honourOptOut` (the account holder's RISC
section 2.8 choice is not a receiver's to waive), and the `enabled` and
`eventsSupported` switches (`ssfAllowedEvents` narrows per receiver already).

**NOTHING HERE CAN MAKE A SET NON-CONFORMANT, AND THAT IS HOW THE LIST WAS
CHOSEN.** The reason and timestamp switches move only OPTIONAL members, and a
reason stays an object keyed by a language tag, which is BCP 47-checked at the
write. Every algorithm `ssf.signingAlgorithm` allows is asymmetric with a key
in this transmitter's JWKS. The limits, timeouts and retries are this
transmitter's own behaviour. Pausing and enabling still go through
`changeStatus()`, so the receiver gets `stream-updated` first (SSF 1.0 section
8.1.5). A stream's receiver-set members are the receiver's (section 8.1.1) and
are shown, never edited, on the application's page.

**ONE PAYLOAD, MANY STREAMS.** `caep.ts` and `risc.ts` build a payload once
and every stream is sent it. `commonClaims()` now hangs a non-enumerable
`Symbol.for('sts.ssf.commonSource')` on it: the family, the timestamp and the
two reason texts. `ssf.ts`'s `commonClaimsForStream()` rebuilds a COPY for a
stream whose owner overrides one of the three, and returns the payload
untouched otherwise. `signingOptionsFor()` and `pushOptionsFor()` do the same
for the algorithm and the push's timeout and retries. The limits read
`SsfStreams.ownerSetting()` through `limit()`, with the owner passed at each
place a limit is read; an internal stream asks no application.

`tests/ssf_application_settings.js` holds it (five mutants, all caught); the
console section is `admin-ui/CLAUDE.md`'s, the write rule `common/CLAUDE.md`'s.


## AN APPLICATION'S OWN SUBJECT, AND THE NON-HUMAN ROWS (#221 P5, 2026-10-06)

rcbj's 2026-09-27 table on #221 listed every act on a non-human identity that
#231–#245 stopped at, because each sent signals about a PERSON only. Each row
is now a funnel change at the place the table named, on the same patterns.

**THE SUBJECT.** SSF 1.0 section 3.3's complex subject has an `application`
member, and an application entry is named
`{ "format": "complex", "application": { "format": "opaque", "id": <id> } }`,
the id being the identifier the realm's registry holds it under — an OAuth
client's `client_id`. `ssf_subjects.js`'s `applicationSubject()` builds it and
its header argues the three choices:
* **`opaque`, not `uri`**: a client_id is usually not an absolute URI, and a
  `uri` would have to be a name nobody was issued; `opaque` carries the value
  the receiver holds. The SET's `iss` scopes it to the realm, which is what
  RFC 9493 section 3.2.4 asks of an opaque id.
* **not `iss_sub`**: that pair names a PERSON here (an ID Token's `iss` and
  `sub`); a receiver reading one reads a user.
* **always complex**: a bare `opaque` says nothing about what kind of
  principal it is. RISC's subject is complex here too, which the plain-subject
  argument in `risc.ts` allows: the member IS the account, it narrows nothing.

A SPIFFE workload is the same member with format `uri` (its SPIFFE ID); a
registration entry's removal names it as a plain `uri`. A SERVICE ACCOUNT is
a person entry (P1) and keeps a person's `iss_sub`.

**THE GRAMMAR AND THE FILTERS NEEDED NOTHING NEW**: `ssf_subjects.js` already
accepted the member and `streamCoversSubject()` already matched it — a stream
that adds the complex subject, or the bare opaque member, covers every event
about the application, with or without a session.

| Row | What is sent | Where |
|---|---|---|
| client secret added / regenerated or rotated / removed or expired | CAEP `credential-change`, `urn:iya:sts:credential-type:client-secret`, create / update / revoke | `common/applications.js` `save()`: the record carries its credential snapshot from `recordFromAttributes()`, and the writes of one act are merged and flushed on a microtask (`noteCredentialWrite()`, `announceCredentialChanges()`) |
| registered `jwks` / `jwks_uri` | `urn:iya:sts:credential-type:jwk`, create / update / revoke | the same |
| RFC 7523 key pair issued or uploaded; RFC 7522 key pair and certificates; SAML certificates | `x509` (with issuer and serial), `jwk` for a key set alone; ONE event per act (seven writes on `/admin/pki`) | the same |
| TLS client certificate issued / revoked | `x509` create / revoke; RISC `credential-compromise` for keyCompromise | `common/tls_client_certificates.js` `issue()`, `revoke()` |
| ACME / EST / SCEP certificate, EAB key, challenge | `x509`; `...:acme-eab-key`, `password` | `common/cert_enrollment.ts` `issue()`, `revokeEnrolled()`, `signalEnrolmentCredential()` |
| a certificate revoked on `/admin/pki` | `x509` revoke; RISC `credential-compromise` | `admin-ui/pki_admin.ts` `revoke-certificate` |
| an authority above it reissued, rebuilt or revoked | `x509` update / revoke; RISC `credential-compromise` | `ssf/service_signals.ts` — `holdingsOf()` walks application slots and `subjectKind: 'application'` key pairs |
| its own tokens' claims moved (permissions, allowed scopes, claim configuration) | `token-claims-change` | `admin_stats.liveClaimBearers()` lists a client_credentials token under the APPLICATION (`applicationOfToken()`); `ssf.ts` `claimsFanOut()` → `applicationClaimsEmit()` |
| its own role (`roleMemberApplication`) | `token-claims-change`, the roles claim | `ldap/ldap_server.js` `noteRoleChange()` → `noteApplicationRoleChange()` |
| its client_credentials grant revoked | `session-revoked`, session `oauth-grant:<id>` | `oauth-oidc/oauth_grant_signals.ts` `observe()` / `subjectFor()` |
| entry deleted | RISC `account-purged`; register row `application:<id>`, `kind: 'application'` | `ldap/ldap_server.js` `noteApplicationRemoved()`, from `deleteApplicationEntry()` and the LDAP delete handler; `account_signals.applicationPurged()`; `risc.observeAct()` |
| a session it authenticated (SCIM, WS-Trust), a SPIRE caller's | session events under `application` (opaque / uri) | `ssf.ts` `principalOfSession()`, asked once per CAEP row (`caep.observe()`'s `classifyPrincipal`) |
| SPIFFE registration entry removed | `credential-change`, `...:spiffe-registration`, update (another still names it) / delete (the last) | `spiffe/spiffe_registry.ts` `signalRegistrationRemoved()` |

**DECIDED HERE, AND WHY:**
* **No `account-disabled` for an application**: the registry has no disabled
  state (`applications.js`, *A GNAP client's grants end with its entry*).
  Deletion is the one lifecycle act.
* **No `session-revoked` for a SPIFFE registration removed**: nothing ended —
  an SVID already issued verifies until it expires, and a workload holds no
  session here.
* **The seeding of this service's own applications is quiet** (`save(record,
  { quiet: true })`): provisioning at start, which a development process would
  otherwise announce on every start; any later change is announced.
* **The initiating entity of an application credential change** is `admin`
  where the door named an actor (the console, `/admin-api`) and `system`
  otherwise (registration, the expiry job).
* **No mail notice**: the security-notice mails are a person's
  (`AccountSignals.notPersonal()`).

**AND OVER THE LDAP SOCKET** (#221, closing what P5 left): an add or modify of
an application entry over the socket is committed by the directory itself,
not through `save()`, so the directory hands the entry's attributes as they
were and as they are to `applications.noteDirectoryWrite()` — the SAME
comparison and the same queue, so an act that also passed through `save()` is
announced once, and the bound DN makes the entity `admin`. A delete is not:
the application is gone, and RISC `account-purged` says so. A SPIFFE
registration entry deleted over the socket is reported through
`spiffe_registry.noteEntryRemovedOutside()` exactly as `deleteEntry()` reports
its own. A GNAP client's key (`gnapKey`) is GNAP's own and ends its grants
instead.

`tests/application_signals.js` holds every row in process (the recorder sits
on `ssf_streams.ts`'s three filters, so the real emitters build each event);
`tests/protocol/sts_application_signals.js` subscribes a receiver to an
application and rotates its secret over the wire.

## The roles reversed are the test peer's (#593, 2026-10-12)

`POST /ssf/receive` and `GET /ssf/received` were the receiver "for the debugger's benefit": a SET pushed AT this service, recorded whether or not it verified, with `typ`, `iss` and `aud` checked against `ssf.receiveIssuers` / `ssf.receiveAudiences`. #585 made them development only; #593 deleted them, because the test peer (`tests/peer/peer_ssf.js`, #586) is an SSF push receiver that talks to this service only through the protocol, and this service's own receivers are the console's and the portal's (`ssf_receivers.ts`), which are not demonstrations and are unchanged. What went with them: the inbox store (`ssf_streams.received`, a `merge: 'own'` accumulator), the console's *Pushed at this service* section and its `clear-received` action (and `POST /admin-api/ssf/clear-received`), the settings `ssf.receiveEnabled`, `ssf.receiveIssuers` and `ssf.receiveAudiences`, and `STS-SSF-0022`–`0025` and `0106` (retired). `ssf.receiveRequireSignature` stays — the console's and portal's receivers and a federation partner's signals read it through `mode.refusesUnverifiedSignals()` — and so does `ssf.maxReceivedEvents`, the receivers' inbox cap. **Owed by the parent project**: its `caep_page.js` pushes at `/ssf/receive`.

## The description page is a static surface's shell (#584, 2026-10-12)

`GET /ssf` is this service's own documentation, at a path no specification defines, so #584 made it the description pages' shell (`common/description_pages.ts`, `common/CLAUDE.md` 3cl): the view in `data-sts-state`, drawn in the browser by `ssf/web_ssf_description.ts` from the `describeSsf` catalogs, with `/ssf/description.js` — the one bundle the six description pages share — served on this family's own path. `?format=json`, or an `Accept` preferring JSON where the query names no format, answers the JSON form. The JSON form is the description document, to the byte as before; the shell's view adds each stream's delivery method by name. **The streams list and `push.allowedHosts` are filled only where `mode.opensTestControls()`** (2026-12-29): in product `streams` is empty and the page draws no streams section (`streamsShown`, in the shell's view, since the JSON form gains no member). The protocol endpoints beneath are not converted (#569's rule). `tests/description_pages.js` holds it.

**HTTP Basic needs Admin Write in product (#1473, ASVS 5.0.0 8.2.1)**: it grants both scopes and a password carries neither. `STS-SSF-0157`.

## A stream's record: configuration and bookkeeping (#1590, 2026-12-16)

One row holds both what a receiver or an operator ASKED FOR (status,
delivery, event types, subjects) and what HAPPENED on the stream (counts,
the log, how its pushes fare). The two are written by different people, so:

* **A change is the operation's, and a rollback puts it back.** The record is
  edited in place, so until this date a rolled-back pause stayed in force
  though its answer said it had failed. The store is `editedInPlace`
  (`common/realms.js`).
* **Bookkeeping is no operation's** (`touchAside()`), and is not written at
  all while an open operation has written the record: apart, it would carry
  that operation's pause into the store, and in the caller's unit it would
  make a sign-in wait for an operator. The operation's own write carries it.
* **Two nodes' copies merge** (`ssf_stream_rows.ts`, the store's `mergeRow`).
  **Every change of the configuration MARKS what it changed** (`revised()`):
  the status, the delivery, the event types, the format, the description, and
  each subject by itself. Each is taken from the copy with the later mark;
  counts, the log and push health merge by member. One counter for the whole
  configuration did not do: a pause answered 200 at one node was dropped when
  another changed the description or added a subject at the same moment. And
  `askForAnnouncements()` raised none, so an older copy took the event type
  away again. A NEW PLACE THAT EDITS THE CONFIGURATION CALLS `revised()`;
  `tests/ssf_stream_rows.js` D makes every change there is.
* **A mark is the time, or one more than the mark it replaces**, so a change
  made knowing of another is the later whatever the two clocks say. Two
  changes of the SAME thing made at once end as the later of them, and both
  were answered 200: what two requests in a row would have done.
* **A removed subject is remembered for an hour** (`removedSubjects`, its key
  and its mark, at most a thousand), or a copy that still names it would put
  it back.
* **Rows and nodes from before the marks.** A row stored without any counts
  as changed, whole, at its `updatedAt`; one never changed since it was made
  gives way. A node on the older build carries a row's marks along and raises
  none, but it does set `updatedAt`, so a row whose `updatedAt` is not the
  one its marks were made with counts as changed, whole, at that time. The
  older node still writes the row whole and can undo another's change, as it
  always did, and a subject removed there can come back. So this holds once
  every node runs it.
* **A deleted stream stays deleted**: its key leaves a tombstone, so an older
  copy cannot bring it back. Not for `ssf-internal-…`, this service's own
  receivers, which are made again under the id they had. One of those deleted
  on one node can still be brought back by another: A KNOWN LIMIT.
* **A row that ARRIVES is merged too** (`mergeOnApply`). The first run on two
  real nodes (2026-12-16) answered an enable 200 and then went back to paused:
  the other node's older row replaced the copy in memory before the change was
  saved, and was saved in its place. And a stream deleted at a node came back
  at that node, from a row read before the delete: `persistence/CLAUDE.md`,
  *A key ended here*.

`tests/ssf_stream_rows.js` and `tests/cluster_lww_stores.js` E hold it over a
database double, and `tests/protocol/sts_ssf_cluster_streams.js` over real
nodes in the `cluster` mode.

## WHAT HAPPENS TO AN AI AGENT (#3028, 2026-12-23)

`agent_signals.ts` turns what an agent register stored into an event and
hands it to THIS transmitter; `docs/v1.3.x/agents.md` lists the events. It
replaced an inbox of its own that nothing read: 128 events a realm, no
stream, and its own idea of who was refused. Four things to keep:

* **It keeps nothing and decides nothing.** The registers refuse the next use;
  a failure here is logged (`STS-AGENT-0560`, `0562`) and never fails the act.
* **`emitOwnEvent()` is `emitProtocolEvent()` for a type CAEP has no name
  for**: the same stream filter and the same `transmit()`.
* **An agent has no session on an application**, so
  `application_sessions.ts` asks `covers()` who is concerned. The `sts` types
  do not go to every stream, unlike the subject-less ones. One that cannot be
  decided is withheld (`STS-AGENT-0563`).
* **A revoked delegation or credential still counts for the two minutes a
  just-ended session does**, or the application would not hear of the end.

`tests/agent_signals.js` holds the mapping and the scope,
`tests/protocol/sts_agent_signals.js` the doors, the volume and the partner.

## WHAT A PARTNER'S ASSERTIONS BOUGHT ENDS WITH ITS EVENT (#3513, 2026-12-28)

A token issued for a partner's identity assertion (ID-JAG) rests on no session
of this service's, so ending the sessions a relationship started left it in
force. `revokeAsserted()` ends those tokens too: the ones whose register row
says that the event's own partner asserted the person (`assertedBy`), found by
the person the event's subject resolved to and never by a name in it. An event
about one session of the partner's ends them all, because the assertion does
not say which session it came from. A sweep that could not be read is still
owed. `tests/identity_assertion_withdrawal.js` holds it.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`SsfProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## An event is withheld where its receiver cannot be worked out

* **`subjectForReceiver()` answers null**, and the event is not sent
  (STS-SSF-0172), where the owning client is told pairwise or ephemeral
  subjects and this person's could not be derived. A pairwise client with no
  redirect URI and no `sector_identifier_uri` is registered without
  complaint and has no sector, which is what a receiver that only asks for
  its own tokens looks like. It was sent the public `sub`.
* **NEW ACCESS IS NOT ANNOUNCED TO A CLIENT THAT IS ISSUED NOTHING**
  (`untypedReceiver()`, STS-OAUTH-1133): one whose stored subject type is not
  known. The types are `ssf_events.js`'s `ANNOUNCES_ACCESS`, and a type is on
  that list only when it can do nothing but announce access:
  `session-established`, `session-presented` and `account-enabled`. Every other
  is sent, because it ends or reduces access or may
  (`token-claims-change`, `credential-change`, `assurance-level-change`,
  `device-compliance-change` and `risk-level-change` move both ways; an
  `opt-in` or `opt-out-cancelled` says the ending events are coming again).
  A new event type is asked this question. **The withholding is recorded once
  per stream and value held, per process**, and again once the client was read
  as known (`withholdUntyped()`, `common/said_once.ts`, bounded by
  `MAX_UNTYPED_NOTED`, no timer), because `session-presented` may be sent at
  every use of a session. The report says it was not sent every time.
* **`application_sessions.ts`'s `applicationOf()` throws when the registry is
  there and cannot be read**, and `scope()` withholds. Null is only for a
  process with no registry and a stream no application owns.
* **A table read by a name a caller wrote has no prototype**
  (`FORMAT_BY_NAME`, `EVENT_BY_URI`; in GNAP `SUB_ID_FORMATS` and
  `HASH_METHODS`; `joseTable()`): a plain object answers `constructor`.

`tests/ssf_partner_set_once.js` holds these too.

## A received signal is owed its reactions until it is answered

`owed_signals.ts`, whose header argues the rules, is shared by both receivers
(`ssf_receivers.ts`, `ssf_transmitters.ts`). What this directory's reader
needs beyond it:

* **"Could not be decided" is the PEP's word** (`xacml_signal_pep.ts`'s
  `undecided`): the policy could not be read, does not load, or is
  Indeterminate in a way that a Permit could have been. A DISABLED policy has
  decided, and so has Indeterminate{D}. Each case is STS-SSF-0110 once, at
  arrival. A partner's reaction is also undecided while the sessions it would
  end cannot be read; a block stands at once and only the ending is owed.
* **The event is accepted, and the row is committed before it is**:
  `writeScope.outside('ssf.owed-signals', …)` before a poll acknowledges and
  before `ssf.partner-set-done` is claimed. One that cannot be kept
  (STS-SSF-0174, the bound) or written is a 503 by push, and in a poll neither
  acknowledged nor refused. A surface whose register is full stops
  collecting, so the rest stay on its stream.
* **What the owed reaction reaches is fixed at arrival** (`row.at`): sessions
  and grants begun since are not its to end (`heldIds(username, before)`,
  `revokeGrantsOf()`'s `before`). A surface's tokens were already narrowed by
  the event's own time.
* **A partner's events about one person are answered in the order they
  happened**, so an `account-enabled` waits behind the `account-disabled`
  before it (#3263). Two pushed at once arrive in any order at any worker, so
  the tokens are asked: each row has one time of its own, the event's where it
  states one, else its `iat`, then arrival (`owed_signals.ts`, `timeOf()`). It
  was decided per group until the review of #3340, and a third event that
  stated no time could turn two others round between runs. A worker's count
  orders only what that worker kept. The surfaces' reactions only end things,
  so their rows name no subject and wait for nobody.
* **The page's row** says `not decided yet` until the answer replaces it.
* **An AI agent's stop and its raised risk are owed too** (#3028,
  `aboutAgent()`), also while the agent register cannot be read.
* The job is `ssf.owed-signals`, every minute; STS-SSF-0173 says once per
  receiver and reason that something is still owed, and STS-SSF-0175 that one
  was given up after 29 days, one day less than a claim is kept.

`tests/ssf_owed_signals.js` in process, and
`tests/protocol/sts_ssf_owed_signals.js` over the wire.

# CLAUDE.md — `cluster/`

Several containers of this service against **one** postgres store (issue #46,
built from 2026-09-14 on `feature/46`). Inside one container the processes
agree because the front process coordinates its workers over IPC; between
containers the only link was `sts_changes`, so a second container started,
looked healthy and gave wrong answers nothing reported. This directory is what
makes the containers a cluster: membership, leases, the fence every write is
held to, the gate in front of each mode, atomic claims, the shared secrets, and
the barrier that makes one node see what another committed.

## What is in here

| File | What it is |
|---|---|
| `cluster.js` | Membership, heartbeat, leases, the fence provider, fail-stop, the settings agreement, and `gate()` — which `persistence.js` calls before anything is restored. |
| `cluster_capabilities.js` | The table of what active-active mode depends on, one row per failure #46 describes, each `provide()`d by the module that fixed it. |
| `cluster_claims.js` | `claim()` / `release()`: an atomic "once" in the store for every single-use value; `claimMany()` / `releaseMany()` / `releaseAtCommit()` for several at once, released in the writer's commit (#628). Memory on a store that cannot be shared. |
| `cluster_counters.js` | `advance()`: a value that may only go UP, agreed by every node — a WebAuthn signature counter, the last RFC 6238 step spent, an RFC 4226 HOTP token's next counter (#1955 P4, `authn.hotp-counter`: the next counter, so never the 0-to-0 case). One conditional upsert in the store. Memory on a store that cannot be shared. And `next()` (#2352): the next number of a sequence every node shares — the XACML policy repository's revision — built on `advance()` alone, so never handed out twice and never below one handed out before; its scope is the global tier's (`persistence/tiers.js`'s `counterTierOf()`). And `countInWindow()`: a rate-limit bucket's count inside a fixed window, one budget for every node. |
| `cluster_secrets.ts` | The secrets every node must agree on (the CSRF key, the ACME nonce key, the SSF receiver secret, and the BBS key pair), sealed in the store, first writer wins. |
| `cluster_barrier.js` | The middleware that makes a request wait for other nodes' commits, and holds a writing response until its own commit lands. Active-active only. |
| `scheduler.ts` | **The one scheduler every periodic job runs on** (#49, 2026-09-22): a leader on the `ops.scheduler` lease, a claim and a fence per run, slots by the database clock, manual runs and a step-down as command rows in the store, cluster and per-process jobs. `/admin/scheduler` draws it. See *The scheduler*, below. |
| `node_snapshots.ts` | **Every node on Monitoring → Worker Pools and → Node Health** (#332, 2026-09-28): the per-process job `cluster.node-snapshot` that writes this node's own views to `sts_node_snapshots` every 15 s, one row per node name, and the read every page does — this node live, every other from its row, marked `stale` past 45 s, `gone` when membership has no live row by the name, `no-snapshot` when it has written none; never dropped. Names, never addresses: a name that is an address is drawn as a digest, and IPv4 literals are scrubbed from what is written and answered. See *Every node on two pages*, below. |
| `spiffe_targets.js` | **The SPIFFE target groups stay equal to the running tasks** (#323): the cluster job `spiffe.target-reconcile`. ECS allows five target groups on a service and the node services use them, so those groups are registered by address at apply time and reconciled afterwards. The algorithm is the file's header; the AWS constraint is `deploy/aws/CLAUDE.md`. |

The SQL is `persistence/persistence_postgres.js`'s — the driver owns every
statement, as it does for `/admin/database`, and sends it as raw `$n` text
over a connection Knex holds since #326 (`persistence/CLAUDE.md`, *Knex is
the one door*): nothing in this directory touches a connection — and the six
tables
(`sts_cluster_nodes`, `sts_cluster_leases`, `sts_cluster_claims`,
`sts_cluster_secrets`, `sts_cluster_counters`, `sts_cluster_windows`) are in
`postgres/schema.sql` at schema version 5, beside `sts_change_readers`
(`persistence/CLAUDE.md`). **Since #677 every coordination statement also has a
portable form** (`persistence/cluster_portable.js`, used on an engine that is
not PostgreSQL or with `persistence.sqlDialect=portable`), and the join lock
is then a row of `sts_cluster_locks`. **Since #770 the fence's share lock is
a row of that table on every engine**, named with the lease token or the
origin reservation (*Leases and the fence*). `persistence/CLAUDE.md` says
what the portable statements cover.

## rcbj's decisions (2026-09-14)

1. **Straight to active-active** as the goal. Active-passive exists because it
   is the safe default while active-active is incomplete, not as a stage to
   stop at.
2. **A node without the service lease WAITS BEFORE IT RESTORES OR BINDS
   ANYTHING** — rather than a warm standby answering 503. `gate()` runs right
   after `driver.open()` in `persistence.openStore()`, while `restoring` is
   still true, so every "something changed" door is closed and a standby cannot
   write to a store another node owns. The cost is the restore at takeover.
3. **On by default in product mode on postgres**: `cluster.mode=auto` resolves
   to `active-passive` there and `off` everywhere else, so nothing that ran in
   development mode, or on memory or ldif, changes.
4. **The fence is checked inside every write transaction, and a node that
   cannot renew its membership exits.**
5. **A development-mode sign-in's auto-created entry gets a RANDOM
   `entryUUID` on every node** (2026-11-16, #1612's rule; it was name-derived
   wherever two processes could race from #46 until then, which handed a
   namesake the deleted person's subject). Two nodes creating one name's entry
   at once are reconciled by `mergeCreateRace()`, the loser's value kept as an
   alias — `ldap/ldap_server.js` `putEntry()`; an entry already carrying a
   derived value keeps it.
6. **The barrier holds a response for its audit row only when that row is a
   REFUSAL** (chosen 2026-09-15). A successful call that wrote nothing else is
   answered at once and its row reaches the other nodes on their next pull, so
   a cross-node audit read straight after a successful read may miss it;
   holding for it would put a commit under every read in the service. See
   *What the barrier cost* below.

## Membership

A **node is a container, not a process**. The front process joins with a fresh
UUID, heartbeats, and holds the leases; its request workers are the same node.
`gate()` puts the node id, the mode and the service lease's token into
`process.env` under `STS_CLUSTER_INTERNAL_*`, and `request_pool.js` starts
each worker thread (`worker_threads` since #364, no longer a fork) with
`env: Object.assign({}, process.env, …)`, so every worker inherits them and
`attach()`es — the same fence, no row, no heartbeat.

**Every time is the database's clock** (`DB_NOW` in the driver). Two
containers' clocks differ, and a lease that expires by whoever-is-asking's clock
is a lease two nodes both hold.

**A membership row that has expired is dead for good.** The heartbeat's UPDATE
refuses to renew an expired row, so a node that paused past its lifetime cannot
come back quietly; its next heartbeat reports `alive: false` and it exits
(`STS-CLUSTER-0005`). A node whose heartbeats fail for `ttl − heartbeat` exits
on its own (`STS-CLUSTER-0004`), because the others may already have taken over.

**The join is serialised by an advisory lock** (`JOIN_LOCK`) and compares only
the MODE. **The settings are compared afterwards**, in `agree()`, because the
fingerprint is an HMAC keyed by the key-encryption key, which the keystore opens
after the join. A bare hash in a database row would be a dictionary attack on
`krb5.krbtgtPassword`. `AGREEMENT_SETTINGS` is the list; `global.port` is
deliberately NOT on it (it is per host, and a local two-node test binds two).
`realms.maxCount` is on it (#368), so every node holds the same cap;
`common/CLAUDE.md` argues the cap. `global.mtlsBaseUrl` is on it for the
same reason as `global.publicBaseUrl` (#1342): two nodes that disagree
publish two alias hosts for one issuer. `agree()` does not re-run on a
later runtime write, the same hole `global.publicBaseUrl` already has.

### Two bugs the first real run found, both mine

* **The fence was installed before the join, and the join is a transaction.**
  The first node fenced itself for having no membership row inside the
  statement that wrote it. `fenceFor()` answers null until `joinedAt` is set.
* **The join compared fingerprints, which a joining node does not have yet**,
  so the second node was always refused. Mode only at join; settings in
  `agree()`.

### A node's thread and its lifetime (2026-09-14)

**A heartbeat is a JavaScript timer, so a node whose event loop is blocked does
not heartbeat, and its row expires by the database's clock while nothing in it
runs.** That is correct and stays: to every other node a stall is a partition,
and the stalled node may already have lost what it held. What was wrong was
the load that caused it and the sentence that reported it.

* **The cause that was measured — a realm's key set generated on the thread.**
  Twenty realms created through node A's `/admin-api` and then listed on node
  B (which held no keys for them): both nodes exited with `STS-CLUSTER-0011`,
  B's heartbeat 11.2s late; twenty concurrent first requests to those realms
  on B: B exited the same way. With the fix both survive — the list of 20
  answered in 7.4s while B answered 54 other requests (worst 452ms), a list of
  40 in 17.5s (worst 415ms), twenty first-use JWKS fetches with 173 requests
  answered alongside (worst 984ms). `helpers.prepareKeySet()` generates the
  RSA half in node's thread pool before a read needs it (`common/CLAUDE.md`,
  *A realm's key set, made off the event loop*).
* **`STS-CLUSTER-0025`** is logged whenever a heartbeat runs a heartbeat or
  more late, measured on the monotonic clock, and `STS-CLUSTER-0005` /
  `STS-CLUSTER-0011` append *the likely cause is THIS NODE* when a recent
  stall was longer than the lifetime. `0011` used to say only that the row
  "has expired or been left", which sends an operator to the database. The
  status object carries `lastStallMs`.
* **`cluster.nodeTtlMs` is 30000 (it was 10000).** The largest computation a
  supported console action then made on the thread was an SLH-DSA-SHAKE-128s
  signature on `/admin/pki`'s authoring pane: 13.7s measured with the vendored
  signer (`common/CLAUDE.md` 3aa says why that pane does not use the pool),
  past 10000 − 2000 and inside 30000 − 2000 with its own length to spare.
  Since #1464 that signature and the key generation run on libuv's thread
  pool (`common/crypto_impl/CLAUDE.md`), so the thread no longer stalls on it;
  the default was not lowered. The
  cost is an active-passive takeover after a CRASH (up to 30s); a clean stop
  releases the lease and hands over in one heartbeat either way, and in
  active-active serving never waited on the lifetime. The fence is unchanged.

### The roster on `/admin/cluster` (2026-09-17)

`admin-ui/admin.ts`'s `clusterStatusBlock()` lists the members, and **the only
thing one node knows about another is that node's row**: there is no channel
between two containers but the store, so anything the page shows about a member
had to be written into `sts_cluster_nodes.info` by that member first.
`nodeInfo()` is what goes in it and is rewritten on the join and **on every
heartbeat**, which is why nothing in it is computed and nothing in it grows — a
member that cost a query would put that query on the beat a node's life depends
on. What is in it: the host, the port and the pid (which is how an operator
finds the log), the process's uptime, how many processes answer requests there,
and `lastStallMs` — the stall that explains a late heartbeat and that no other
node can see. The worker count is a LAZY require of `common/request_pool`,
`versionString()`'s pattern and for a reason of its own: this module is called
from inside the store's own gate, and a require at the top of the file would
pull the keystore in there, which is the thing `gate()` exists to run before.

**AND THE NODE'S CACHE FIGURES (2026-09-18)**, as `info.caches`: the compact
`cache_registry.snapshot()` — per store the name, size, fullest realm, valid
count, bound and four counters, about sixty bytes a store — so another node's
`/admin/caches` can show them with no request crossing between nodes. It
breaks the "nothing in it is computed" rule in the only way that keeps it: the
snapshot is taken on a timer of its OWN (`CACHE_REPORT_MS`, thirty seconds,
first five seconds after the join), because it walks every store's rows, and
`nodeInfo()` attaches the last one taken. So the beat stays a lookup, and a
report that cannot be taken costs the other nodes this node's figures and
never a heartbeat. `cache_registry.js` requires only `config` and
`error_codes`, so it is a plain require at the top of this file.

**AND THE LEAVES ITS MAIN PORT PRESENTS (2026-09-26, #248)**, as
`info.listenerCertificates` (base64 DER, no key): the SAML identity
provider's metadata publishes the back channel's TLS certificate, each node
presents a leaf of its own, and a service provider behind the balancer
resolves an artifact at whichever node it reaches — so a document has to
name EVERY live node's. `server.js` hands them over with
`setListenerCertificates()` when the port binds as HTTPS and again from
`tls_server.onServerCertificateChange()` after a re-issue;
`listenerCertificatesOfLiveNodes()` reads them back out of `snapshot()`,
skipping a node that left or whose row lapsed. It is a stored value, not a
computation, so the beat stays a lookup; the cost is a few kilobytes on each
row (an ML-DSA leaf is about seven), and a new node's key reaches the other
nodes' documents at most a heartbeat late.

**The certificate details view reads them too (2026-11-24, run
45326782254's `cluster` mode).** `/admin/crypto-metadata` drawn by node A
linked A's own leaf; the details view landed on node B, which holds only its
own listener row (the row carries the private key), and answered 404
STS-ADMIN-0641. `admin-core/certificate_views.ts` adds every live node's
leaf as an authority, and a fingerprint it does not find waits for one
`refreshState()` before it is refused.

**THE LAST LISTENER CERTIFICATE ANNOUNCED IS THE SERVICE'S, NOT A ROW OF THIS
TABLE (#264).** `tls-certificate-changed` at restart compares with a
fingerprint kept in the shared minted store (`tls.listenerAnnounced`), not
with anything on a membership row. A membership row belongs to a node id that
a restart replaces, and a receiver sees the service rather than a node.
A node's start is therefore announced whenever another node announced after
it, because each node has its own listener key; a node restarted with
nothing else changed presents the key and certificate it kept
(`tls.listenerKeys`, keyed by `cluster.nodeName` — 2026-10-08), so its own
restart alone announces nothing. `tls/CLAUDE.md` argues it.

Three things the page decides rather than reads:

* **Live and gone are separated**, and the gone fold under a `<details>`. A row
  whose lifetime has passed is dead for good, and a node that expired while its
  process kept running is this file's own failure mode — so the rows are folded
  rather than dropped.
* **Serving or standby is read from the LEASE TABLE and not from the node's own
  mode.** In active-passive one member holds the service lease and serves while
  every other one has restored nothing and bound nothing, and a member's row
  cannot say which of the two it is.
* **Every time on it is the database's clock** (`state.now`), for the reason
  the rest of this file gives. `info.uptimeMs` is the one exception and is
  labelled as the node's own, because no other clock can say how long a process
  has been running.

The section is drawn in `off` mode too, saying there is no membership to list:
a section that disappears reads as a page that has not loaded. **And a
clustered process with no snapshot yet says THAT, not the same sentence**
(2026-09-18): the first version said *cluster.mode resolved to off* for both,
and on testidp — where `/admin` is served by a request worker and a worker's
first draw started the read it could not wait for — it told somebody looking at
a healthy three-node active-active cluster that it was not clustered.
`attach()` now starts the read when a worker attaches, so a first draw
normally has one; the page still says *has not read the member list yet* for
the gap, which is the true sentence. `GET
/admin-api/cluster` answers the same rows under `status.nodes[]`, `info`
included (rule 7).

### Folded by name, and every cell's (2026-09-30, #311, #361)

A restarted node joins under a fresh node id, so its old rows stayed for the
24-hour sweep and the page counted each as a node that had left or expired
(testidpna drew 24 beside three healthy members). `foldMembers()` reads the
rows by NAME — the persistence origin's and the Worker Pools pages' key: a
dead row whose name is running is that node's restart history, counted on
its running row; only a name with no running row is listed, once, with its
earlier lives. `GET /admin-api/cluster` carries it as `status.members`. A
cell conversion (`persistence/cell_convert.js`) forgets the dead membership
rows a restored database carries, and keeps the leases (their fencing
tokens). And in a service of several cells the page also draws every other
cell's cluster, asked over the inter-cell channel — `common/CLAUDE.md`, 3bx.

## Leases and the fence

A lease is a named role one node holds, with a **fencing token that goes up
every time it changes hands**. A released lease is expired, never deleted, so
the token never goes back to 1. Re-acquiring a lease you still hold returns the
same token — a re-ask is not a new tenure — which is also what lets any process
of a node acquire a role on the node's behalf: renewal is by `holder = node`,
so the front process's heartbeat renews it.

`checkFence()` runs first in every `withTransaction()`: the membership row must
be live (unlocked — only its own heartbeat renews it), and every lease the write
needs must still be held at its token. **The share lock is a row of
`sts_cluster_locks`, not the lease or the claim (#770).** The name is
`fence:lease:<name>:<token>`, and an origin claim's is
`fence:origin:<key>:<reservation>`. The check locks that row `FOR SHARE`, held
to COMMIT, and the next statement reads the lease or the claim with no lock of
its own. READ COMMITTED rechecks only the locked row after a wait, so locking
the data row in the same statement would keep a stale holder; the second
statement takes a new snapshot, and a takeover deletes the name in the same
transaction as it changes the token, so it waits for this one or the name is
already gone. `MINTED_FLUSH` stays one statement and fails closed the same
way: the name it share-locks contains the token, and a takeover's delete of
that name makes the flush's `FOR SHARE` find nothing. Takeover, release and
leave delete the row with the data change. The heartbeat and `renewOrigin()`
update the data rows and do not touch the lock rows.

**A heartbeat that waits is a node that fences itself (#770, observed
2026-10-20).** On single-node 8081, under LDAP password writes and sign-ins,
the heartbeat's `UPDATE` sat `Lock:transactionid` for the membership lifetime
and the node exited (`STS-CLUSTER-0011`) with no `STS-CLUSTER-0003` and no
`STS-CLUSTER-0025`. Nothing in a write sleeps that long. A lapsed origin
claim was re-asserted by an `UPDATE` of the claim row inside the write, so
the exclusive lock lasted as long as that write waited on anything else, the
heartbeat queued behind it, and the next fence queued behind the heartbeat.
`reassertOrigin()` is now a short bounded autocommit on the liveness
connection. The heartbeat's own statement has `lock_timeout` and
`statement_timeout` — a third of the lifetime, at most two seconds — and a
timeout rejects (`55P03`, `57014`) instead of answering that the membership
is dead. The next beat is armed when the previous fires, whether or not it
has settled, and a beat that has not landed is `STS-CLUSTER-0003`; past the
lifetime it is still `STS-CLUSTER-0004`. A fenced write can still last as
long as it waits on other row locks. That wait no longer blocks the renewal.
A single-node deployment has nothing else to fence against, and its own
writes no longer cost it the process.

**AND A TAKEOVER WAITS IN BOUNDED ATTEMPTS, BESIDE THE BEAT (#770's review,
2026-11-13).** #770 left `acquireLease()` unbounded on purpose — a takeover
deletes the old token's lock row, so it waits for the old holder's fences —
and a standby asks for the service lease every heartbeat
(`waitForServiceLease()`), as every node asks for its roles in `contend()`.
Two ways that brought the hang back, in the node that was TAKING OVER:
the liveness connection serialises its callers (`liveExclusive()`), so the
standby's own heartbeat queued in JavaScript behind an acquire waiting on a
thirty-second write, where the heartbeat's two-second bound had not started;
and `beat()` returned `contend()`, so a role's acquire that waited held the
beat in flight and every later beat was skipped. Either way the renewal
never settled and the node exited (`STS-CLUSTER-0004`). Now:

* **The acquire has the heartbeat's bound** (`renewalBoundMs()`), on both
  engines — the native statement as a bounded autocommit, the portable one
  as a bounded liveness transaction (`liveTransact(fn, boundMs)`). A timeout
  rolls the whole takeover back (token and lock rows) and the driver answers
  `{ held: false, pending: true }`; the next beat asks again. **The takeover
  still waits for the fences** — it cannot commit until they have — and
  meanwhile the old holder's fences find their lease expired and start no
  new write. `cluster.acquire()` logs `STS-CLUSTER-0165` at info once per
  wait. `releaseLease()` (a step-down) is bounded the same way and its
  timeout is `STS-CLUSTER-0041`.
* **The contention is not part of the beat.** The heartbeat timer runs
  `renew()`, the renewal alone, and `heartbeatInFlight` clears when it
  settles; the contention it asks for runs beside the next beats through
  `contendOnce()`, one at a time, so beats do not stack asks. `beat()`, the
  exported form, still waits for both.

So the heartbeat now waits behind at most a few bounded statements on the
liveness connection, never an unbounded one. **What is still unbounded
there**: `leaveCluster()` (a clean stop, after which the heartbeat is
moot), and a statement that falls back to the pool when the liveness
connection cannot be opened on MariaDB (STS-STORE-0070), whose limits are
the session's and a pooled connection is somebody else's next.
`tests/cluster_heartbeat_lock.js` sections C, D and E hold it.

The error carries `reason: 'node' | 'lease'`:
a lost membership, or the service lease in active-passive mode, is fatal
(`STS-CLUSTER-0011`); a lost role lease under active-active fails that one
write and the node stays up. `withLease(name, fn)` is how a lease-guarded write
is made — an AsyncLocalStorage context the fence reads.

**What is NOT fenced:** single statements on the pool rather than in a
transaction — the used-assertion claims, the cluster claims, the purges.
(`deleteKeys` left this list on 2026-09-14: it is a transaction that logs a
change row now, so a rotation reaches the other nodes.) A claim is a decision rather than a state write, and a deposed node
making one decides for a request it is still answering.

### The heartbeat and the leases have a connection of their own (2026-09-29, #351)

The heartbeat, `acquireLease()`, `releaseLease()`, `leaveCluster()` and the
persistence origin's renewal run on the postgres driver's LIVENESS connection
(`liveQuery()` in `persistence/persistence_postgres.js`), not the pool: on
testidp a SCIM Bulk load held all four of a worker's pooled connections past
the origin claim's 30 s, and the worker exited. The fence checks run inside
the write's own transaction, on its client, and share-lock `sts_cluster_locks`
rather than the rows this connection updates (*Leases and the fence*, #770).
`persistence/CLAUDE.md` has the connection.

## The two modes

**Active-passive.** The service lease (`SERVICE_LEASE`). The first node takes
it and serves; the rest wait in `waitForServiceLease()`, asking every
heartbeat. A clean stop releases it in `persistence.stop()` → `cluster.leave()`,
so a standby takes over in one heartbeat; a crash costs one lifetime.

**Active-active.** Every node serves. `resolve()` refuses it without an
operator key-encryption key (`STS-CLUSTER-0008`) — a key generated per process,
or development mode's ephemeral KEK shared only inside one container, is a
different key on every node — and **without `global.publicBaseUrl`
(`STS-CLUSTER-0026`, 2026-09-14)**: every issuer a client verifies (a token's
`iss`, the management API's audience, a Shared Signals stream's `iss`) is that
setting or the address the request came in on, behind a load balancer the
second is a different name per node, and an empty value is the same value on
every node, so the settings agreement cannot catch it. Active-passive is not
refused — one node answers at a time. `gate()` refuses it while any row of
`cluster_capabilities.js` is missing and not named in
`cluster.acceptMissingCapabilities` (`STS-CLUSTER-0009`). **There is no
wildcard**: a list somebody has to write is a list somebody has read.

**A capability is provided at REQUIRE TIME by the module that implements it**,
never on a runtime success: `gate()` checks the table before anything later in
startup runs, so a capability declared by a step that succeeds later would
never count. `tests/cluster_foundation.js` holds every `provide()` call to a row
and to the file the row names.

## The barrier (active-active — and its second rule everywhere, #351)

**Since 2026-09-29 (#351) rule 2 is not a cluster rule**: it holds in every
process whose store is a database, postgres or MariaDB
(`persistence.answersAfterCommit()`), one node
or many, and a commit that FAILS answers the request 503 with `Retry-After`
(STS-STORE-0066), or an LDAP operation `unavailable` (52, STS-STORE-0067),
instead of the success its handler wrote. A worker on testidp answered SCIM
deletes 204 before their write, exited before the retry, and ~600 people came
back. Rule 1 stays active-active only. `persistence/CLAUDE.md`, *A write is
answered after its commit*, has the design.

Two rules, argued in `cluster_barrier.js`: a request is served after its node
has applied everything committed before it arrived (one shared change pull per
batch of requests that arrived before it started), and **a request
that wrote is answered only once its writes have committed** — without the
second, a redirect answered by A reaches B before A's flush and B's read of the
head misses it. `request_worker.js` rejected commit-before-answer on 2026-09-07
as unaffordable because the flush then diffed the whole directory; the journalled
flush (2026-09-08) removed that cost, which is why it is acceptable here.

It is installed in `app.js` directly below `requestPool.middleware()`, so it
runs in the process that serves a request and never in one that only proxies.
**A socket's operation is not an HTTP request and reaches rule 1 by asking
for it**: SPIFFE's gRPC handlers through `syncShared()` (2026-09-24) and
every LDAP operation but unbind through `catchUp()` (2026-11-18, run #510,
where a bind on node B accepted a password node A had just required a second
factor beside). A new socket listener owes the same call — `ldap/CLAUDE.md`,
*And caught up with the OTHER NODES first*.
It does not make CONCURRENT requests serialisable — that is `cluster_claims.js`.

### What it says about each pass, and how to read it (#2101, 2026-12-19)

**#2101 stays open to catch a recurrence** (rcbj, 2026-12-19): once, in
the cluster mode, a sign-in finished on node A and 36 ms later node B
read the session as the arrival it had been (STS-AUTHN-0346), and no
line said what B's rule 1 pass had done. Now `cluster_barrier.js` records
each pass on its request (`passOf()`) and says it:

* **`cluster barrier pass: … (…)` at DEBUG**, every pass, guarded; beside
  it `persistence_replication.js`'s `replication: applied seq N <kind>
  "<handle>" realm "<r>" key #<digest> from <origin> in pull #P.` for each
  row a pull applied. That logger is registered with `config.js` since the
  same change, so `STS_LOG_LEVEL=debug` reaches it at last.
* **At INFO, at most one line per outcome per second with a count of the
  rest**: a pass that waited `SLOW_PASS_MS` (250) or more (`, waited (`),
  one met by a pull that started BEFORE the request reached the barrier
  (`was met by a pull that started before it arrived` — rule 1 says this
  cannot happen), and one served with no pull (`the store does not
  coordinate`). A give-up stays STS-CLUSTER-0018's warn, with the same
  words added.
* **STS-AUTHN-0346's line ends with the evidence**
  (`describePass()`): the session as `keyTag()` (a digest, never the sid),
  `node <id> front|worker thread <n>`, `pool ticket <n>|none` (the
  request pool's, which is per node and names no other node's write), the
  pass — `waited W ms; needed a pull above #N, met by #M started D ms
  after the request reached the barrier; caughtUp, coordinating; applied
  A of T at the pass, X ms ago` — or `no pass recorded on this request`,
  or `rule 1 does not run here`, and `now applied A2 of H2, K hole(s)`.

**Reading a recurrence**: `no pass recorded` or `does not run` is the
request having had no barrier; `D` negative, `caughtUp false` or
`coordinating false` is the barrier passing too early; a pass that
caught up with `D` ≥ 0 started after the request arrived, so A's change
either was not committed yet (compare A's answer time with B's pull
start) or was applied and lost in the merge — the debug run's `applied
seq` lines for `authn.sessions` from A's origin in pull #M tell those two
apart. `tests/cluster_barrier_pass_log.js` holds every line.

### And it decides every operation's unit of work (#1590 P1)

**The barrier runs in every process, store or not, while
`persistence.atomicUnits` is on**: each HTTP request, LDAP operation
(`answerAfterCommit()`) and KDC exchange (`writePosition()`,
`settleAnswered()`, `abandon()`, `commitAnswered()`) is one unit in
`persistence/write_scope.js`, rolled back on a failure and committed
otherwise (rcbj's Q1). An exception or a `next(err)` marks the response
(`noteFailure()`, from `app.js`'s body handler and the `failureMarker()`
`protocol_stack.ts` installs after every route), so the rollback does not
depend on the status a later handler chose. A unit that wrote on top of
another open one waits for it before its answer, and is refused 503 with
`Retry-After` (LDAP `unavailable`, `KDC_ERR_SVC_UNAVAILABLE`) when that one
fails, the wait runs out or the write closed a cycle. A response that
closes unanswered commits, so no unit outlives its connection. An LDAP
operation ends its unit however it finishes, in whichever process runs it: a
refusal through `next(err)` by its result code, a throw and a rejected promise
by rolling back (`tests/ldap_unit_ends.js`). Where rule 2
holds the unit ends after its commit: a value the store dropped rolls it
back, a transient failure keeps it (#351) until P4. `persistence/CLAUDE.md`,
*ONE BUSINESS OPERATION IS ONE UNIT OF WORK*, has the rest. **No member was
added to `stats`**: `/admin-api/cluster`'s model is closed; the counts are
`unitReport()` and `write_scope.unitStats()`.

### And the replication change underneath it

`persistence_replication.js` used to stop at the first hole in `seq` (a
transaction still committing), wait up to four seconds, and then skip it for
ever. With several nodes committing at once there is nearly always a hole, so
every node's view stalled behind every other node's slowest transaction, and a
transaction slower than four seconds was lost in every process that skipped it.
It now applies everything visible, remembers each hole, re-asks for the holes on
every pull, and gives one up only when the database says it was rolled back
(`STS-STORE-0049`; `persistence/CLAUDE.md`, #3459). **This is safe because every applier reads the CURRENT row
rather than replaying an operation** — order of application does not matter. A
barrier is satisfied only by a pull that STARTED after it was called
(`lastCompletedStartNo > needNo`) — since 2026-09-14 that is the whole proof and
the head query is gone (*What the barrier cost*, below). The rule's test is
`tests/cluster_barrier_throughput.js` section 3: a page read before a row
committed, which `cluster_foundation.js` section 2 could not time.

### Measured, and the control that made the measurement mean something

Two nodes, two request workers each, `workers.dispatch=*`, product mode: a user
created through node 1's `/admin-api` and read from node 2 on the next request.
**`cluster.mode=off`: 0 of 40 seen** (the same read against node 1: 20 of 20;
against node 2 after two seconds: 20 of 20, so the probe is sound).
**`active-active`: 120 of 120 seen.** The first probe tried — a sign-in form
minted on one node and posted to the other — passed 40 of 40 with the cluster
OFF: that handler answers "Authentication failed" without needing the pending
record, so it measured nothing. Run the off control before believing a probe.

The recipe (scratchpad scripts, not in the tree): nodes on offset ports against
one database, `ADMIN_API_CLIENT_SECRET` pinned and `STS_PUBLIC_BASE_URL` set to
one address on both (the token's audience), a client_credentials token with
`resource=<base>/admin-api`, and node 1 started FULLY before node 2 — until
`keys.agreement` exists, a simultaneous cold start gives two signing key sets
and node 2 refuses node 1's tokens.

### What the barrier cost, and where it went (2026-09-14, #46 follow-up)

The suite's `cluster` mode measured a management-API create at 190ms (5/s)
against 2.3ms in `postgres` mode, a SCIM create at ~500ms, and the 5,000-user
SCIM load hit its thirty-minute watchdog at 3,500. Profiled on two nodes (a
preload wrapping `pg`'s queries and the persistence entry points, scratchpad),
four costs, in order, and what each became:

1. **The audit ring was one `sts_minted` row** — 2.3 MB sealed and written per
   flush, read and opened by the other node per request: 3.3 MB of the 3.4 MB
   of minted rows 100 creates wrote. It is stored in segments of 32
   (`realms.arr({ segment })`, `common/CLAUDE.md`).
2. **Every request was held for ANY pending write** (`pendingWrites()`), and the
   call log's rows from the previous request were always pending: 1,705 of
   1,706 requests held on one node, a discovery document at 23-66ms. A request
   is now held only when the store's write position moved while it was handled,
   and only for the flush covering it (`persistence/CLAUDE.md`, *SEVERAL
   CONTAINERS*). After: 456 of 6,187 held under a mixed load.
3. **The barrier read the log's head first**, a query that walks back past the
   node's own rows — the whole log on a node answering alone, so reads slowed as
   the log grew (4ms, then 23ms, then 68ms). Removed; the pull is the proof.
4. **A barrier polled a running pull every 5ms**; it now waits on its promise.

**What rule 2 now covers that it did not**: the call log (`app.js`) records the
statistics and the audit row in `res.end()` rather than on `finish`, and tells
the barrier where the write position was before it did. A request that wrote is
held and its call-log rows ride the same commit; a request that wrote nothing
else is held for its row ONLY IF THE ROW IS A REFUSAL — so `admin_api`'s
refused `POST /healthcheck` on node A is in node B's next audit read (live: 1 of
60 read back across nodes before, 60 of 60 after; same node 20 of 20). A
successful call that wrote nothing else is NOT held for its row: that would put
a transaction under every read in the service, which is cost 2 again. Its row
commits within one flush and reaches the other node's next pull; it is the one
row rule 2 does not promise, and `cluster_barrier.js` argues why.

**Rule 2 holds for a MESSAGE this node sends, too (2026-09-27).** Rule 2 only
held a RESPONSE. An outbound delivery (`oauth-oidc/outbound_delivery.ts`:
provider commands, CIBA ping and push, back-channel logout) was sent as soon
as it was prepared. So a Command Token's `callback_token`, minted a moment
earlier, could reach the relying party before it committed. The answer came
back through the balancer to the other node, which caught up to a head that
did not include it, and the callback was refused 401. The mock relying party
answers in process on whichever node the balancer chose, so
`sts_provider_commands` failed in the cluster mode whenever that was the other
node. The queue now waits for `cluster_barrier.commitBeforeSending()` after
preparing a message and before dialling. `tests/cluster_barrier_throughput.js`
section 5 holds it.

**A decision counted is not a write either (2026-09-15).** The XACML monitor's
counters were journalled only when created, so each node's page added its live
tally to the other's frozen row and `sts_portal_sessions` read two totals for
one service (`xacml/CLAUDE.md`). Journalling every decision would have put a
commit under every console, portal and `/admin-api` read, because the access
PEP counts one on each — the cost this section removed. So the store is
declared `observation: true` and the barrier compares the minted position LESS
the observed count (`mintedWrites()`): a request whose only rows are tallies is
answered at once, like a success's call-log row; a request that wrote anything
else is held and `commitThrough(now)` takes its tallies with it, `now` being the
whole position. Decision 6 is unchanged — nothing that was unheld is held. A
tally from an unheld request reaches the other node within one flush, as a
success row does. `tests/cluster_observation_counters.js` section 3.

**Anything this node SENDS because a store changed must leave after the
commit** — the receiver may ask another node next. The remote PEP's nudge went
from inside the write, its pull landed on the other node, and it converged on
its heartbeat (2018ms, 916ms; 65ms after): `xacml/CLAUDE.md`, *The nudge*. The
same question applies to any new push a family adds.

**And a realm created on node A was a 404 on node B's first request** (live,
before: 3 of 12 cross-node requests matched; after: 12 of 12; a realm that
exists nowhere is still `Cannot GET`). The realm middleware now catches up first
on an active-active node — `common/CLAUDE.md`.

**MEASURED, before and after in one sitting** (development mode, one process per
node, sequential client alternating nodes, keep-alive, audit rings filled to
5,000 per node first; this machine's load average was 6-9 throughout and moves
every number by up to 2x, so compare within a row):

| mean ms (rps) | `postgres`, 1 node | active-active, 1 node | active-active, 2 nodes |
|---|---|---|---|
| `/admin-api/users/create` before | 1.6-3.7 | 131 (7.6/s) | 117 (8.5/s) |
| after | 2.8-3.0 | 29 (34/s) | 32 (32/s); 16 (63/s) at load 6 |
| SCIM `POST /Users` before | 7.5-13.6 | 158 (6.3/s) | 264 (3.8/s) |
| after | 9.4-13.0 | 45 (22/s) | 53 (19/s); 20-26/s over 1,200 fresh-connection creates, no upward trend |
| `GET /admin-api/users?user=` before | 2.7-4.8 | 74 | 63 |
| after | 3.8-5.2 | 6.7 | 7.1 |
| discovery document before | 1.0-1.6 | 72 | 69 |
| after | 1.5-1.8 | 3.0 | 3.1 |

`postgres` mode is unchanged within noise (two interleaved before/after pairs).
**What is left in a create is commits**: a directory-create claim, the directory
transaction and the minted transaction, each a fsync on this disk (2-26ms here).
The next biggest rows a SCIM create writes are not the audit ring any more but
`ssf_streams.streams` (~35 KB, twice per create), `admin_stats.scimCounts`
(~16 KB, a whole counter row that grows) and `caep.register` (~8.5 KB) — each
rewritten whole per event. Not changed here.

## Claims and shared secrets

`cluster_claims.claim({ scope, value, ttlMs })`: the key stored is SHA-256 of
scope and value, never the value; the lifetime is the database's clock; a store
that cannot be asked answers `reason: 'store'` and the caller refuses (fail
closed). **A won claim answers `claimedAt` as well since 2026-09-17**, the
store's own clock: a claim re-taken after its lifetime lapsed carries a LATER
time than the one it replaced, so a caller can use it as a FENCING TOKEN. The
back-channel Logout Token deliveries do — one claim per delivery attempt, and
the row keeps whichever copy carries the higher claim time, so a process that
stalled past its lease cannot overwrite the outcome of the one that took over
(`oauth-oidc/CLAUDE.md`, 3aq). `releaseUnlessSucceeded(res, handle)` gives a claim back when the
response is not 2xx/3xx. On memory or ldif it is this process's map, which is
exactly as atomic as the map it replaces.

**A CLAIM THAT GUARDS A CHANGE IS GIVEN BACK WHEN THE CHANGE IS ROLLED BACK,
and only then (#1590)**: the caller registers
`writeScope.compensate(() => claims.release(handle))`, because a claim is no
row of the operation, and undoing its rows left the act undone AND
impossible to repeat. The GNAP answers and continuations
(`store.unspendOnRollback()`) and the device and CIBA redemptions do. A
value spent by being SHOWN (a proof's nonce) does not. With no operation open
the claim is kept. This module still never reaches the write scope
(`tests/unit_independent_writes.js`). The release is one more call to the
store: where the store itself is what failed, it fails too
(`STS-CLUSTER-0014`) and the claim lasts its lifetime.
`tests/claims_after_rollback.js` runs every one.

**Several values at once, and a release in the writer's commit (#628,
2026-10-14).** `claimMany({ entries, ttlMs, realm })` claims every value or
none under one reservation, in ONE statement on postgres (the driver's
`claimMany()`: a multi-row `INSERT … ON CONFLICT` in (scope, key) order, whose
final SELECT turns a PARTIAL take into an ERROR so the statement aborts with
every row it took — PostgreSQL logs it, naming `sts_cluster_claims: a partial
claim`); `releaseMany(handles)` is one DELETE; and `releaseAtCommit(handles)`
hands the rows to `persistence.releaseClaimsAtCommit()`, which deletes them
AS A STATEMENT OF the flush transaction that commits this process's directory
writes made so far — or alone, at once, when those have committed already. A
transaction that fails rolls the release back with the entry, so the claims
stay until they expire (`STS-CLUSTER-0164`). `claimMany()` and a `releaseMany()` of its own commit
with `synchronous_commit` off (the driver's `NO_FLUSH_WAIT`, argued there).
`claim({ noFlushWait: true })` commits that one postgres statement without
waiting for the WAL flush. The refresh spend is the caller
(`oauth-oidc/CLAUDE.md`, #886). `release()` is unchanged. **A
`releaseMany()` deletes a fence lock (#884) only for a handle
`claim({ fence: true })` fenced**, or for every handle when
the caller passes `{ fences: true }` because its handles were read back from
the table (`releaseAbandoned()`); #884 first deleted them for every handle,
in a synchronous transaction of its own, and every refused directory create
paid a BEGIN and a COMMIT again (2026-11-12). A store without
`claimMany` /
`releaseClaims` (a test's double) is asked row by row. The caller is a
directory create (`ldap/CLAUDE.md`, *SEVERAL NODES: A CREATE CLAIMS ITS
NAME*), and **only in `active-active`**: on one node — cluster `off` or
`active-passive` — its front process decides those claims in memory over the
worker channel (`ldap/directory_create_arbiter.ts`) and the table is not
touched.

`cluster_secrets`: values are TEXT (callers derive with the string, as before).
The front process reads the store's value (sealed; first writer wins) and puts
it in the environment variable before it forks, so workers inherit it; an
operator's variable set before start wins; a store that cannot share, no KEK, or
**an ephemeral KEK** (which changes at every restart, so last run's row would not
open) leaves one value per container, as before. The DPoP server nonce is NOT a
shared secret: it is a persisted store of issued nonces, which the barrier makes
current on every node.

**They ROTATE since #2220, with an overlap, and two of them never do.** The
stored value becomes an envelope (`current`, `next`, `previous`, dates) at the
`cluster.secret-rotate` job's first sight of it — dated, not changed, so an
upgrade rotates nothing — and then two steps: a NEXT value published (every
process accepts it, none MACs with it), promoted `ACTIVATION_LEAD_MS` (ten
minutes, forty refreshes) later with the old one kept as PREVIOUS for
`cluster.secretOverlapS`. Each write is a compare-and-set
(`replaceSharedSecret()`), so two leaders cannot both rotate. `text()`/`get()`
stay the current value; a VERIFIER asks `texts()`/`keys()` — the CSRF check,
the ACME nonce, the SSF receiver token, the OpenID Federation page pointer,
the sign-out result and DBSC's challenge and cookie. A worker inherits the
envelope through `STS_CLUSTER_SECRET_STATE` and re-reads it every fifteen
seconds (`cluster.secret-refresh`). **`oidc-pairwise` and `bootstrap-name` are
IDENTIFIERS** (`identifier` on the row): the first derives every pairwise
`sub`, the second the generated bootstrap administrator's name, which was
derived from the CSRF key until #2220 and is now SEEDED from the CSRF value the
store held (`seedFrom`), so the name survived the CSRF key starting to rotate.
A new secret that keys a MAC needs its verifier to ask `texts()`; one whose
output is stored and compared later is an identifier and must say so. The
module's header argues it.

**The BBS key pair WAS the fourth (2026-09-14 to 2026-09-22, capability
`vc.keys-agreement`)** — one per service, offered by a `generate` on its row
and handed to workers in `STS_BBS_KEYPAIR` — so that `/bbs/keys/1` answered
one `publicKeyMultibase` on every node. **It left this table on 2026-09-22
(#49 P5, rcbj's D6 answer)** to become a member of each REALM's key set — the
unit `bbs:BBS`, with generations, rotated with the realm's signing keys —
because a secret made once for the store can never change while the service
runs. It is agreed across nodes and workers the way every member is (the
store's first writer, the sibling channel's enrichment rule), which is what
`vc.keys-agreement` still stands for; `/bbs/keys/<kid>` and the DID document
publish every live generation, and a realm no longer shares its BBS key with
another.

**The rest of the per-process key material was checked the same day and has
not got this shape:** the did:web document's JOSE keys are the realm's key set
(`keys.agreement`); the OpenID4VCI request-encryption key, the RFC 9101 request
object keys, the refresh-token keys and the post-quantum keys are all members of
that set (`common/helpers.js`); a did:jwk is made per request by design.

**The process certificate authority is one for the cluster too (#162,
2026-10-05).** `pki:*process`, the branch every node's TLS listener
certificate comes from, is a shared, merged row. Each node makes its own
listener key once and keeps it, sealed, in its own row of the shared minted
store `tls.listenerKeys`, keyed by `cluster.nodeName` (2026-10-08); no node
holds another's. Only the certificate's record and serial are shared. **A
node's name is therefore what its listener key is filed under**: two nodes
given one name would share it, and a renamed node makes a new one. Any node
answers OCSP and serves the CRL for any node's listener. No node's own
address is published anywhere: rcbj refused that outright. A node waits for
its listener record to land before it serves, and a responder that has no
record of a serial reads the row once before it answers `unknown`.
`common/CLAUDE.md`, *THE PROCESS BRANCH IS ONE AUTHORITY FOR THE CLUSTER*,
has the detail.

## Counters: when "once" is not the property (2026-09-14)

`cluster_counters.advance({ scope, key, value })` exists because two
credentials are defended by a number that must never go BACKWARDS, and a claim
cannot say that: a claim refuses the same value twice and accepts a LOWER one
after a higher one. A WebAuthn signature counter that one node recorded at 11
and another wrote back at 10 (the entry is last writer wins) let a cloned
authenticator presenting 11 in everywhere; `totp.verify()` refuses every step
at or below the last, not only the last. So `sts_cluster_counters` holds one
row per counter and `advanceCounter` is one `INSERT … ON CONFLICT DO UPDATE …
WHERE value < new`: of two advances to one value exactly one gets a row back,
and the stored value is the highest ever given whatever order commits land in.

* **Zero is not a refusal** when the stored value is zero (WebAuthn Level 3
  section 6.1.1 — every synced passkey reports 0 for ever); zero after a real
  value is a counter that went backwards.
* **Fail closed**, `cluster_claims.js`'s rule (`STS-CLUSTER-0022`).
* **A row is never removed** (one per credential ever used, a few dozen bytes);
  `updated_at` is there for the day somebody sweeps rows of removed keys.
* The entry keeps its copy and stays the FIRST check (no round trip for the
  ordinary repeat); the counter decides the race.

### And a budget spent against a limit (#432 phase 5, 2026-10-03)

`spendBudget()`, `refundBudget()` and `purgeBudgets()` are the fourth shape:
spend `amount` and `count` only while this period's totals stay within the
limits, reset at a new period, give a failed operation's spend back. A GNAP
right's limits are kept per grant by the resource server (rcbj's decision 2
on #432), and `gnap/gnap_spend.ts`, the reference for one, runs on every
node, so a read-add-write through a replicated row would be last writer wins on a
ledger. `sts_cluster_budgets` (schema version 15) and one upsert whose
`SELECT` proposes a row only when the spend alone fits, and whose `DO UPDATE
… WHERE` writes only totals within the limits and never for a period older
than the row's; nothing returned is the refusal. Amounts are millionths as
bigint. **No memory fallback** (`countInWindow()`'s rule): `sharesBudgets()`
first, and `gnap/gnap_spend.ts` keeps its own persisted ledger on one
process; a shared store that cannot be asked is `STS-CLUSTER-0162` and the
operation refused. Capability `gnap.limits`. A row carries its grant's end,
and `gnap.spend-purge` deletes it after.

### And a count inside a window: the rate limiter (2026-09-14)

`countInWindow()`, `peekWindow()` and `clearWindow()` are the third shape: a
count that RESETS, which neither "once" nor "only up" is. `sts_cluster_windows`
holds one row per rate-limit bucket (the key digested, the realm '') and
`countWindow` is one upsert — `count = CASE WHEN the window has passed THEN 1
ELSE count + 1 END` — returning the count this attempt made. "Now" is read once
in that statement (from the inserted row's own window end), because two
readings of `clock_timestamp()` at the boundary would reset the count and keep
the old window. There is **no memory fallback in this file**: `websecurity.js`
asks `sharesWindows()` first and keeps its own buckets where nothing is shared,
and a store that cannot be asked is `STS-CLUSTER-0023` and the limiter's own
buckets deciding (`common/CLAUDE.md`, *Several nodes: one rate-limit budget*).
Finished rows are swept at most once a minute by whichever process counts next
(`STS-CLUSTER-0024` if that fails). Measured against a real postgres: a hundred
concurrent counts of one bucket from two driver instances returned the counts
1 to 100 once each, and a count after the window passed returned 1.

## The scheduler (2026-09-22, #49)

rcbj's directive of 2026-09-21 (root `CLAUDE.md`, *Anything periodic is a
scheduler job*) made this the place every periodic job in the service runs;
the plan and rcbj's answers D1–D10 are on #49. `scheduler.ts`'s header is the
argument; what a maintainer needs to find quickly is this.

**Registering a job** is one call at the owner's load time, and starts
nothing:

```js
scheduler.register({
  id: 'authn.session-expiry',        // dot/hyphen words; the page's key
  title: 'Session expiry', describe: '…', owner: 'authn/authn.ts',
  kind: 'cluster',                    // default; or 'per-process'
  scope: 'service',                   // default; or 'realm' (one run per realm)
  everySetting: 'authn.sessionSweepS', everySettingUnit: 's',
  // or everyMs: () => n, or cron: '0 3 * * *' (UTC, croner), or manualOnly
  off: (realmId) => '',               // why it is off now, or ''
  manual: true,                       // may an administrator Run now
  askedAt: '/admin/pki',              // manualOnly: only its owner queues it
  maxQueued: 5,                       // runs by hand that may wait, per realm
  keepsAnswer: true,                  // the row keeps the result's `answer`
  exclusiveRealm: (realm, params) => 'default', // whose hold a run takes
  unconfirmed: (params) => null,      // what Run now lacks: { errorCode, why }
  runParams: ['units'],               // the params Run now may send; else none
  timeoutS: 600,                      // default scheduler.runTimeoutS
  run: async (ctx) => ({ summary })   // ctx.stillOwner(), ctx.nowMs(), …
});
```

**RUN NOW IS A SECOND DOOR TO WHAT A JOB'S OWN OPERATION DOES** (#3174), so
it asks what that operation asks.

* A job whose operation needs a typed confirmation gives `unconfirmed`.
* **`runParams` names the params a person may send**, and any other is refused.
  A job's params are also how its owner's own code tells it which key was
  revoked, so a job that reads one a person must not write leaves it out and
  says so. A job with no `runParams` is handed none.
* **Who asked is `ctx.requestedBy` and `ctx.requestedVia`**, from the run's row,
  on the front and on a worker. A body never reads them out of its params.
* An operation two-person approval holds names the job it queues (`run`, in
  `admin-core/dual_control.ts`'s `HELD`), and Run now of that job is held as
  that operation, once `SchedulerAdmin.readRun()` has passed it.
* A person is asked for a recent sign-in for every job
  (`mgmt-api/admin_api.ts`, `RECENT_SIGN_IN_ACTIONS`).

A registration missing a member is refused WHOLE and thrown
(`STS-SCHED-0009`). A setting of 0 for an interval means OFF, and the page
says so; it is never read with `|| n`.

**A QUEUE, AND A CAP ON RUNS GOING AT ONCE (2026-09-27).** A slot is a
multiple of its interval, so every hourly job in every realm falls due on the
same second. In the cluster mode, with 68 realms, the leader asked for about
three hundred claims at 11:00:07. Each needed one of the postgres pool's four
connections (`persistence_postgres.js`'s pool, four then; `poolMax()`
since, twice the node's request workers and at least four), so for ninety
seconds
nothing else on that node reached the store: LDAPS timed out and a provider
command was never delivered. Now each tick lines up everything due, a
person's Run now first and then the scheduled runs whose slot ends first
(*The run whose slot ends first goes first*, below). It starts
at most `scheduler.maxConcurrentRuns`. **Its default is 0 since 2026-11-10
(rcbj): two runs, or one fewer than the node's protocol request worker threads
when that is more** (the floor was one for a day, which starved the partner
refresh again in the memory mode) — a body runs on the least-loaded protocol worker (#408),
so N − 1 leaves one worker with no body on it; a value of 1 or more is an
operator's own cap. What waits is not claimed, so it is
still due at the next tick, and a run that ends asks for that tick at once.
**The cap is never more than one fewer than the pool holds**, whatever the
setting says (`maxConcurrentRuns()`), so the scheduler cannot take every
connection from the requests. `tests/scheduler.js` section M holds it; the
mutant that drops the tick after a run ends fails three assertions.

**THE RUN WHOSE SLOT ENDS FIRST GOES FIRST (2026-11-13).** The line was
oldest-due first, and that starved every job with a short interval once the
line was longer than the cap could clear. `report.drain` is a realm job every
two seconds: eighty realms are forty runs a second, the memory mode runs them
inline under a cap of two, and on a loaded machine the line never emptied.
Each of those runs was due from the start of its own slot, at or before the
start of `ssf.internal-poll`'s one-second slot, so the poll was always behind
them, its slot ended unrun, and the next began behind the next two seconds'
runs: run 23's memory mode did not deliver a broadcast for thirty seconds
(`sts_broadcast_announcement`), and a development-mode memory service given
170 realms on an idle machine ran the poll twice and then not again. Only the current slot is ever
due, so a slot's END is the deadline, and the line is ordered by it, then by
the lower `nice`, then by the older due time: an hourly job waiting a few
seconds loses nothing, a one-second job waiting one loses its run. A line
the cap can never clear still leaves something waiting; it is the run with
the most time left. `tests/scheduler.js` section Q holds it, with the
oldest-due order as its mutant. **What it does not change** is the load:
`report.drain`, `report.retention` and `report.schedule` are realm jobs on
the front (`report/CLAUDE.md`), so their cost grows with the realms whether
or not anything is queued in them.

**ONE RUN OF A JOB IN A REALM AT A TIME (#1757, rcbj 2026-11-15: "prevent
the overlap").** A manual run and the scheduled run of the same job in the
same realm have different run ids, so each won its own `scheduler.run`
claim and the bodies overlapped (`federation.partner-refresh` claimed each
entry against it, #1756; any other body was exposed). Now, after its own
claim, a run takes one more in the same table and scope —
`exclusive|<job>|<realm>`, for the run's time limit — and gives it back when
it ends, however it ends. **It is not a second lock**: it is a claim, so it
lapses with the run's own, and a crashed node's hold ends exactly when its
run can be taken over. A run that cannot have it gives its run claim back
and WAITS, as a run waiting for the cap does — not claimed, so still due at
the next tick: a manual run until it runs, a scheduled one until it runs or
its slot ends (only the current slot is due). The waiting run is recorded
once, `STS-SCHED-0024` in an info line, and on a manual run's queued row as
its `errorCode` and `why` until it starts; a scheduled run's row is not
written while it waits, since a queued row its slot left behind would stay
for good. In one process the wait is decided before any claim
(`exclusiveHolders`); between nodes the claim decides. The line's order,
`nice`, the cap and the takeover are unchanged. `tests/scheduler.js`
section T holds it, on one node and two, both ways round.

**SEVERAL JOBS MAY SHARE THAT HOLD (#1392): `exclusiveGroup`.** A job that
names a group takes `exclusive|group:<group>|<realm>` instead of its own id,
so a run of any job of the group waits while another is going in that realm,
on this node or any other. It is the #1757 hold rather than a claim taken
inside the bodies because that hold is already what this table is for: it
lapses with the run's own claim (a crashed node's hold ends when its run can
be taken over), a waiting run is recorded and runs when the other ends, and
a body that took its own claim would either fail a run an operator asked
for or have to invent a wait. `signing.rotate`, `signing.rotate-now` and
`signing.retire` are the group `signing-keys.realm` (`common/CLAUDE.md`, *A
revoked live signing certificate rotates*): each writes the realm's key
generation, and a revocation now queues `signing.rotate-now` while the
hourly job may be going on another request worker. A job with no group is
held as before, under the same claim value, so a node of an earlier build
still sees it; a group is new, so during a rolling upgrade an old node's run
of one of those jobs does not hold a new node's run of another.
`tests/scheduler.js` section U holds it across two nodes.

**A TICK READS THE PENDING ROWS, NOT THE HISTORY (#623).** Finding the
queued manual runs read every row of `scheduler.runs` in every realm, and
the step-down commands the default realm's whole partition, at every tick:
13–19 s of the front process's thread at some ticks on 8081, whose history
was some 42,000 rows. Now the scheduler keeps `pendingRows`, an index of
every queued or running MANUAL run and every queued COMMAND, and the tick,
`obeyCommands()` and `requestRun()`'s "already queued" match read it —
O(pending), whatever the history holds. **KEPT ON WRITE, CHECKED ON READ:** an
entry is added by `writeRow()` (this process's only writer of run rows) and
by the store's `watch()` — `runStore`'s `reconcile.restore` hook, which sees
every row read back at a start or brought by the change log, so a run queued
by a request worker or another node is indexed where the leader is. Nothing
removes an entry when a row ends: `pending()` reads each entry's row and
drops the ones gone (purge, tombstone) or no longer pending, so no path that
ends a row — several, some in other processes — has to know the index
exists; `forgetRealm()` drops a removed realm's. A test's store without
`watch()` is written by this process alone. `tests/scheduler.js` section O
holds it, counted: 10,000 history rows, a tick that iterates no partition and
reads twelve rows by key.

**EVERY PROCESS MUST REGISTER THE SAME JOBS (2026-09-22).** A registration is
the owner's load-time call, so a job registered LAZILY — at a process's first
claim, first count, first assertion — is listed by the processes that have
done that thing and by no others. With request workers that is visible from
outside: `/admin/scheduler` is answered by a SURFACE worker and
`GET /admin-api/scheduler` by a PROTOCOL worker, so the two doors reported
different job lists and `sts_scheduler`'s *the page and the API agree* failed
in `single-node` — once for `cluster.claims-purge`, then again for
`cluster.rate-window-purge`, which is the same defect in the next owner.

The three shared-table sweeps — `cluster/cluster_claims.js`,
`cluster/cluster_counters.js` and `common/used_assertions.js` — are therefore
registered at the foot of `scheduler.ts`, which calls each `ensure…Job()` with
the scheduler INSTANCE. It is done from here rather than at each owner's own
load because two of the three require this module back, and passing the
instance is what keeps that from being a cycle. Each owner keeps its lazy call
for the process that reaches the store first; it finds the job already there.

**And the `…Registered` guard is set AFTER the registration, never before.**
It was set on the way in, so a call that reached a HALF-BUILT scheduler
through the cycle marked the job registered while registering nothing, and no
later call could put it right — a job missing from one process for the life of
that process. A guard that latches before the work is done is a guard that
remembers a failure as a success.

**Four things that are easy to get wrong:**

* **A run is idempotent per SLOT, and only the current slot is ever due.**
  An interval job's slots are multiples of its interval on the database clock
  (so every node agrees on the next time); a cron job's slot is its most
  recent occurrence. A slot missed while nobody led runs ONCE. So a job that
  must not run at a fresh start — a signer rotation — decides from its own
  state (the key's age), not from being called.
* **The claim is the fence, not the lease.** The leader claims
  `scheduler.run` for the run's id for its time limit, writes the claim's
  database time on the row as `fenceAt`, and writes the outcome only while
  the row still carries it. A run whose claim lapsed and was re-taken is
  recorded `abandoned` (`STS-SCHED-0011`), and the late outcome is fenced out
  (`STS-SCHED-0003`). `ctx.stillOwner()` is the question a job asks before a
  step it cannot take back.
* **A run left running in a slot that has PASSED is abandoned too
  (2026-11-03).** The takeover above happens only when a tick attempts the
  row again, and a tick attempts only the current slot's run; a claim lasts
  the run's time limit (600 s by default) while many jobs fall due every two
  minutes, so a crash's run usually outlived its slot and stayed `running`
  for good. `abandonOrphans()`, at the end of each leader tick, reads the
  `runningRows` index (kept as `pendingRows` is: added on every write and
  every admitted row, pruned on read): a scheduled cluster run nobody here
  is attempting, not in the current slot and past its expected end, has its
  claim asked for — granted only once the runner's has lapsed — and is
  recorded `abandoned` (`STS-SCHED-0011`, `abandonedOf` its own id). The
  passed slot is not run again. `tests/scheduler_cluster.js` I holds it;
  the live crash takeover's step 4 found it.
* **It never starts at require time or in a standby, and a request worker
  never SCHEDULES a cluster job — but since #408 it RUNS one's body.**
  `server.js` calls `start('front')` after the state is restored and before
  it binds; `common/request_worker.ts` calls `start('per-process')`. See
  *Where a cluster run's body runs*, below.
* **Everything the page draws is in the store** (`scheduler.runs`, a
  persisted per-realm `realms.map`): runs, the leader's row, each process's
  latest per-process run, and the command rows. A manual run or a step-down
  asked of any node is a row the leader obeys at its next tick. **The page
  and its API are the FRONT process's since #617** — see *A request worker
  does not read the history back*, below.

**THE RUN HISTORY'S BOUND IS PER JOB (2026-09-29, #338).** Measured on
testidp: 126,160 run rows, growing by about a thousand every few minutes, and
every process restored all of them at every start. The only bound had been
thirty days and 5000 runs PER REALM, and `oauth2.claim-sources-refresh` —
every minute, in every realm — is 1440 runs a day in each of 135 realms. Now
a finished run is KEPT while it is one of its job's last
`scheduler.runHistoryCount` (100) runs in its realm, or it ended within
`scheduler.runHistoryHours` (1 since 2026-10-21, #820 part 3 — at 24 a day
of every per-minute job in every realm was 199,000 rows on 8081, all read
back by the front process at every start), whichever keeps more; the latest run of
every job is always kept (a job that runs every ninety days still shows when
it last ran), so is every run inside the window, failed ones included, and a
queued or running row is never touched. A run of a job this build does not
register keeps the time rule only. A command row goes once finished and past
the window; a per-process row once it has not been written for the window or
three of its intervals (a stopped process leaves its pid-keyed row); the
leader's row never. `scheduler.historyDays` and `scheduler.maxRuns` are gone.

* **`scheduler.history` does the deleting**, a CLUSTER job every ten minutes
  (`purgeHistory()`): the deletes are journalled like any other write, so
  every process drops the rows as it applies them, in batches of 2000 with
  the job waiting for each to be written down (`deps.settle`, a
  `flushThrough()`) before the next, at most 25 a run and asking
  `ctx.stillOwner()` between them. What a run leaves is the next run's. The
  run's summary records what it removed or pinned; that log line is debug.
  `STS-SCHED-0017` when it fails.
* **A start reads less than the table holds**: the run store declares #333's
  `expiresAt`, answered by `Scheduler.expiryOf()` — for a finished run, its
  end plus the longer of the window and `(count + 1)` of its job's
  intervals, plus two hours of slack; for a command, its end plus the window
  and the slack; nothing for a per-process row (#883: a non-null expiry
  would leave it out of the front's restore, and the history walk still
  deletes a stale one by its end); nothing for the leader's row, a queued or
  running run, a run of an on-demand job or of a job not registered here.
  That is never earlier than the purge would first be free to delete the
  row — as long as the job runs on its slots. **A job that stopped running**
  (switched off, its setting at 0) has no newer runs to push its old ones out
  of the count, and a bound RAISED after a row was written moves the purge's
  line past the row's expiry; so the purge PINS every kept row whose expiry
  is within an hour — rewrites it with `keepUntil` a day ahead, which the
  hook takes the later of. A regularly running job never has a pinned row:
  the slack is what keeps its rows out of the pin window.
* **Rows written before #338 carry no expiry** and are all restored until the
  purge has been through them: on testidp, with its backlog, that is a few
  runs of the job after the deploy.

**A REQUEST WORKER DOES NOT READ THE HISTORY BACK (#617, 2026-10-14).** Even
bounded, the history was **42,740 of the 52,234 minted rows** each of 8081's
processes restored at every start (34 MB of 55 MB of sealed bodies), and in a
request worker nothing reads it whole. So `runStore` declares
`restoreInWorkers: false` (`common/realms.js`), a worker's restore leaves its
rows out of the query (`persistence_minted.js`, `notInWorkers()`), and
`/admin/scheduler` and `/admin-api/scheduler` (with `/run` and `/step-down`)
are pinned to the front process (`request_pool.js`'s `NEVER_DISPATCHED`),
which restores the rows that carry no expiry (#883, below) and runs the
front's read barrier before it answers. That also ends the arrangement above
in which the page was a surface worker's and the API a protocol worker's.
**What a worker still does:** it
applies every run row the change log brings after its start, writes its own
per-process rows and any manual run a request queues (merged with the stored
row by `mergeRow`, as always), and runs its per-process jobs from
`processSlots`, which never read the store. What it gives up is the
"already queued" match of `requestRun()` against a run queued BEFORE it
started and not yet picked up by the leader — a window of one tick, in which
a second click on a worker that has just started queues a second manual run.
`tests/worker_minted_restore.js` holds it.

**THE FRONT DOES NOT RESTORE AN EXPIRING RUN (#883, 2026-11-11).** #617 left
the history in the front process, and a soak still restored about 239,000
`scheduler.runs` rows there at every start. `runStore` declares
`restoreExpiring: false`: the restore's query leaves out a row of that store
whose `expires_at` is not null, and the restore loop drops one a driver
returned anyway. What a start still reads is a row with no expiry — the
leader's, a queued or running run, a finished manual or cron run, a process
row, and a run written before #338 that still has none. A finished interval
run is not held after that either: the store's reconciler tells the watchers
and then deletes it, and a tick drops a body this process wrote once the
flush has it (`dropHeld`, which refuses a key still journalled, and only when
minted persistence is on — in development the map is the only copy).
`scheduler.history` walks only the rows the process holds, so the tighter
count and hour trim does not reach interval history left in the table; that
history lives until `expires_at`, which the minted expiry purge deletes. The
page asks the sort index for a bounded newest window (twenty rows a realm,
two hundred on the page) and does not cache those rows into the map.
**A job filter also reads that job's own last twenty slots by id**
(2026-11-14, `jobSlotRuns()`): the window is twenty rows a realm across every
job, which the one-second service jobs fill within seconds, and the filter was
applied after it, so `?job=authn.session-expiry` on a leader that had just
taken over answered no run at all (run 28's crash takeover, step 3; from #883
on that step had passed on two lucky slots). A run's id is its slot's, so one
batch read per realm answers it; `tests/scheduler.js` section R, whose mutant
(the read removed) fails R1 to R3;
`lastRun` is the resident rows plus one remembered row per job and realm, and
a job that has been off for many slots may show none until it runs again,
because that one row is not restored. A tick learns the current interval slot
and the one before it from one batch read per realm per slot generation
(`readMany`). **An absence is remembered for the slot whoever said it**
(#883's review, 2026-11-13): an id the store has no row for, and since then
an id a reader with no store answered null for, which until then was asked
again every tick in every realm; both are forgotten with the slot, as a
finished one is. **A read that fails holds back only the jobs it could not
answer**: until #883's review a rejection failed the whole tick
(`STS-SCHED-0013`), so one row the store could not open stopped every job
in every realm, manual runs included. Now the realm's batch is asked again
one job at a time; a job whose read still fails is held back for that tick
(`unknownSlots`, neither run nor taken as finished) and asked about at the
next, and the rest run. Two job reads failing in a row is an outage, so the
tick asks nothing more and holds back every job it has not heard about. One
`STS-SCHED-0023` line a tick names what was held back. `tests/scheduler.js`
section P. Rows written before #338 still
come back once — a keyed digest has no prefix a query can filter on — and the
history walk deletes them from the rows it holds. Startup was not
re-measured on 8081.

**A WHOLE ANSWER GOES BEFORE ITS ROW (#1651).** An on-demand run's row carries
no expiry, so every front process restores and holds the last
`scheduler.runHistoryCount` of them for good. A `keepsAnswer` job's row also
holds what the run answered, which for a certificate authority is a chain with
its signatures. The answer is for the caller that polls, so
`scheduler.history` takes it off all but the newest ten runs of a job in a
realm (`ANSWERS_KEPT`), and off every run an hour after it ended
(`ANSWER_KEPT_MS`). The row stays. The change log carries only keys, so a
large answer costs it nothing.

**A REMOVED REALM'S JOBS GO WITH IT (#338).** A realm job is registered ONCE
and runs in every realm `realms.list()` names (`realmIdsFor()`), so there is
no per-realm registration to undo: a realm that leaves the list — in the
process that removed it, and in every other through `persistence.js`'s
replicated removal, which calls `realms.remove()` there too — has no
scheduled run, no row on the report and no Run now (`STS-SCHED-0012`) from
that moment. Its run history is its own partition of `scheduler.runs`, purged
in memory by the removal and deleted from `sts_minted` in the same
transaction as the registry row (#333's orphan clause collects a flush that
was in flight). What #338 added is the rest: `realms.onRemove()` calls
`forgetRealm()` in every process, which forgets its per-process slots and
fences out a run of that realm still going there, so its outcome is not
written — `writeRow()` refuses any row for a realm that is not defined,
because `realmMap()` of a removed id makes a new partition that nothing would
ever delete; a run whose realm went between the tick and the claim is not
started at all (it used to run in the DEFAULT realm, `realms.get()` answering
null) — both `STS-SCHED-0018`. And the history purge deletes, whatever their
age, the rows in a defined realm's partition that name a realm that is gone.

**What testidp showed, read against that** (2026-09-29): the 2,458 job rows
were `realms.list()` of the process that answered — 135 realms × the realm
jobs, plus the service jobs — so that process held 135 realms. A realm
removed from `sts_realms` is not in any process's list after a restart, so
after the deploy only realms still in the registry have job rows; if 135
remain, the suite run after the removal left them (it leaves its realms
standing), and they are live realms whose jobs ought to run.

**The step-down** (`POST /admin-api/scheduler/step-down`, D10) is
`cluster.stepDown('ops.scheduler')`: the lease is expired at the token held,
`onLose()` fires, and this node does not contend for the role again for three
heartbeats — without the hold-off it would take the lease straight back on its
next beat. It is the one addition this feature made to `cluster.js`.

**WHERE A CLUSTER RUN'S BODY RUNS (#408, 2026-10-19).** The leader is a
front process, the thread that answers the main port, LDAPS and the KDC,
and #408 found sixteen of fifty-nine jobs doing synchronous work there for
tens of milliseconds to minutes (a key generation, a walk of every session,
a CRL encoded per authority). A time limit is a `Promise.race` and cannot
interrupt that. rcbj's decisions: every cluster job moves off the front by
default, onto an EXISTING request worker (no dedicated job worker), and the
per-process jobs and the algorithmic fixes are a follow-up. `scheduler.ts`'s
*WHERE A CLUSTER RUN RUNS* has the argument; what a maintainer needs:

* **Only `run()` moves.** The lease, the claim, the fence, the time limit and
  the run row stay with the leader. `runClaimed()` hands `{ runId, jobId,
  realm, trigger, params, clockOffsetMs }` to the ready protocol-pool worker
  with the fewest requests in flight, then the shortest event-loop delay
  (`request_pool.js`'s `schedulerRunner()`). The worker runs it with
  `runDelegated()`, flushes, announces its commit, and answers. The leader
  writes the outcome as before, and the row says where it ran (`ranIn`).
  Never a surface worker: those are kept for a person waiting on a page.
* **Nothing new is needed for correctness**, because a cluster job already
  runs on whichever node leads and reaches the others through the store. In
  the worker its writes replicate like a request's. The commit is announced
  BEFORE the answer, so the pool's read-your-write generation moves for them
  (no request finished to make `CommitAnnouncer` say so otherwise). A key set
  or hierarchy it makes goes up the key and PKI channels, each change at a
  newer generation (`receivePublishedKeys()`). A directory sign-out it makes
  goes to the front on the channel (`{ ldapDrop }`), since no response is in
  flight.
* **AND THE WORKER CATCHES UP BEFORE IT RUNS THE BODY (2026-11-16, GitHub
  Actions run 43913216604).** A request waits at the pool's read barrier; a
  body handed over the channel did not, so it could read a realm's settings
  from before a write another worker had just made. `sts_post_login_activities`
  turned mail off, ran the reminder job at once, and the body still saw mail
  on. `runSchedulerJob()` now calls `persistence.syncNow()` first; the time
  it takes counts against the job's limit.
* **Fenced, not interrupted.** At its time limit, on a lost lease or a
  removed realm, the leader sends `{ schedulerFence }` and stops waiting. The
  worker's `ctx.stillOwner()` answers false from then on. The front's timer
  now fires on time, because its thread was never the one held. A worker
  that ends under a run fails it at once with `STS-SCHED-0019`.
* **AND THE BODY'S OWNERSHIP IS A GRANT, NOT THE ABSENCE OF A FENCE (#1305,
  2026-11-04).** #695's review of #705 found that `stillOwner()` on the
  worker was only "no fence has arrived". A fence that never came — the
  front's thread stuck, the message lost, or a takeover the leader saw
  only through the change log and sent nothing for — left a body owning a
  run another node had claimed. And whether the job was on was asked at
  the tick alone, so a switch-off did not reach a body already running.
  Both are now decided by the leader, which looks at every run in flight
  every 5 s (`watchRun()`, `checkRun()`); the worker decides only what
  needs no message to arrive:
  * **The worker's `stillOwner()` is true only while** no fence came, no
    renewal said the job was switched off, the run's time limit has not
    passed, and its last grant has not run out (`delegatedOwns()`). The
    hand-off carries `deadlineMs` (the time limit) and `grantUntilMs` (a
    first grant of 20 s), both instants on the process's clock, which the
    worker thread shares. Each false is final: a renewal that arrives late
    cannot hand back a run its body has stopped owning. A request with no
    instants owns nothing.
  * **The leader renews while it still owns the run** — what its own
    `stillOwner()` asks: it leads, the run has not timed out, the realm is
    defined, the row still carries this attempt's fence — with `{
    schedulerRenew, runId, untilMs, off }`. If it no longer does, it sends
    the fence instead, which is the takeover case's fence; that outcome was
    already not written (`STS-SCHED-0003`). A grant that runs out on the
    worker is `STS-SCHED-0021`, said once per run, and the body stops at
    its next step. Four renewals missed is twenty seconds in which the
    front ran no timer, when the leader cannot stand behind anything it
    handed out.
  * **The time limit is the bound that matters across nodes.** A run's
    claim lasts its time limit and a second, so no other node can claim it
    while the worker still believes it owns it, even if the leader's thread
    never runs again. The grant is shorter, for the cases inside that bound:
    a lost lease, a takeover, a switch-off.
  * **Rejected: the worker reading the run row itself.** A worker does not
    restore `scheduler.runs` (#617) and sees the leader's `running` row only
    once the change log brings it, so "no row" or an older attempt's row
    would have to mean "owned" — and a stuck front, the case that matters
    most, changes no row at all.
  * **A switch-off is the scheduler's three switches**: `scheduler.enabled`
    off, the job in `scheduler.disabledJobs`, its interval set to 0
    (`serviceOffReason()`). Once one answers, the run's `stillOwner()` is
    false INLINE AND ON A WORKER, the leader keeps waiting for the body's
    answer (no fence), and the run is recorded as it ends — a switch-off is
    no failure, so no code — with a `why` saying it was switched off. **NOT
    the job's own `off()`**: that is mostly "nothing to do" (no Claims
    Provider registered, no post-login activity running), which a body's
    own work makes true halfway through; a job whose own switch must stop
    a run reads it itself. `tests/scheduler_workers.js` J and K hold both
    halves.
  * **A success may say why it did less (#1313)**: a body whose result is
    an object with a string `why` has it written on the `succeeded` row,
    with no code — the minted expiry purge skipping its orphan check while
    the global registry is down is the one that does. A body on a worker
    sends it beside its summary (`runDelegated()`'s answer, the pool's
    `receiveSchedulerRunDone()`), because only the summary's text crosses
    the channel; a switch-off's own `why` comes first.
    `tests/scheduler_workers.js` L holds it.
  * **The 5 s look is a timer of one run**, armed when the run starts and
    cleared when it ends, like its time limit: a timeout inside one
    operation, not periodic work (root `CLAUDE.md`).
* **A worker that does not know the run's realm yet** (one created a moment
  ago) answers `unknownRealm`, and that one run is inline; a realm removed
  meanwhile runs nothing (`STS-SCHED-0018`, #338's rule). A worker's load
  counts the bodies it is already running as well as its requests, and a
  pool's `stop()` fails the runs of the workers it stops as `reap()` does.
  The hold below is asked only once a place under the cap is free, so a run
  waiting for the cap keeps the instant it was first held.
* **Inline, as before #408,** where there is no ready worker: none
  configured, a pool that gave up, or a store that does not coordinate,
  where there are no workers at all. Also for a job a worker answers it has
  not registered (an owner that registers only in the front process, at
  `listen()` or a first use there). That job is logged `STS-SCHED-0020` once
  and runs on the front for the process's life.
* **An exemption is a reason**: `onFront: '<why>'` on the registration. An
  empty or non-string one is refused (`STS-SCHED-0009`), and
  `tests/scheduler_workers.js` F holds it. Five jobs carry one. The first
  two because they must:
  `scheduler.history`, which deletes the null-expiry rows only the front
  restores (`scheduler.runs` is not restored by a worker, #617) and leaves
  finished interval runs to the minted expiry purge (#883); and
  `spiffe.target-reconcile` (added in the review of #705), whose halt while
  stopping reads `SpiffeTargets.stopping`, a static only the front's
  `beginStop()` sets — in a worker a reconcile would register this task
  again after `onStop()` had deregistered it. The other cluster jobs were
  audited against front-only state (sockets, the run store, memory nothing
  replicates) and found to work through the store or the pool's channels.
  The ticket key and the TUF root are persisted shared maps, the SPIFFE
  authorities are a persisted realm map, key rotations bump the key set's
  generation, and every outbound delivery is claimed per row. The third,
  fourth and fifth, `report.drain`, `report.retention` and
  `report.schedule` (#956), stay on the front because the fence of a
  running report is a set in this process, which a worker does not share
  (`report/CLAUDE.md`).
* **Two left the front in #704.** `saml2.sp-metadata-refresh` was there only
  because `server.js`'s `listen()` was the one place that registered it;
  `saml/sp_metadata.ts`'s wire step registers it in every process now.
  `keys.data-key-reencrypt` was there because `keystore.resealOwnRows()`
  re-seals the rows the RUNNING process holds sealed in memory — and that
  pin protected the front alone: with `cluster.mode=off` every request
  worker kept its copy of a realm's key set under the superseded key, and
  lost its signing keys when the pass later destroyed it
  (`keystore.applyStoredChange()` did not read a key row where the store
  does not arbitrate). Every process now takes a re-sealed key-set row of
  the set it holds (`adoptResealedKeyRow()`, `common/CLAUDE.md`, *Rotation,
  re-sealing, destruction*), so whichever process runs the pass, the others
  follow it from the change log, days before any destruction.
* **A body on any process gives that process's loop turns (#704).** A
  worker answers requests too, so moving a body off the front moved its
  stall rather than ending it. A body that walks a store does it in slices
  — `common/loop_slices.js`'s `walkInSlices()` and `eachInSlices()`, or a
  `setImmediate()` every few rows — and makes a key pair in node's thread
  pool rather than with `generateKeyPairSync()`. The per-process jobs, which
  cannot move at all, do the same: `cluster.cache-report` counts rather
  than lists (`cacheRegistry.snapshotAsync()`), `caches.eject-expired`
  ejects in slices (`ejectExpiredAsync()`), and `persistence.change-log-pull`
  yields every 25 rows of a page. `tests/job_slices.js` holds each.
* **Every run's end is logged with WHERE it ran (#2614, 2026-12-10)**:
  the job, the realm, the node, the thread (`front`, or the worker by the
  pool's name, `protocol worker 3 (thread 9)` — `schedulerWorkers()` hands
  the name beside the load), the start instant, the outcome and the
  duration, so a body can be lined up with an STS-STORE-0068 window. At
  info for a run of at least `RUN_LOG_INFO_MS` (1 s) and at debug
  otherwise, the start line always at debug: both at info for every run
  is a line per per-minute job per realm, the noise this service does not
  log. A body is also an activity of its thread while it runs
  (`asJob()`), so a block report (STS-STORE-0192) names one still running.
* **Nice: a run held for load, never for long.** A due SCHEDULED run of a
  job whose `nice` (0–19, default 10) is above 0 waits before its claim,
  while even the least-loaded worker is heavy. Heavy means
  `scheduler.niceBusyThreshold` requests in flight, or a 99th-percentile loop
  delay of `scheduler.niceLagMs` in its last ten-second report
  (`persistence.event-loop-lag` sends `{ loopLag }` up; a report over 30 s
  old is none). A run is held at most `scheduler.niceMaxDeferS` × nice/19,
  and never more than half its interval. That bound is measured from when
  the run was FIRST held, in the leader's memory keyed by runId, so a new
  slot or a lost lease drops it. Past the bound it runs regardless. Each
  hold and each forcing through is one info line, and the row keeps
  `deferredMs`. Never held: a manual run, an on-demand job (registered nice
  0), a job of nice 0, and an inline run. The front has no queue to measure,
  and its loop delay is mostly the I/O it exists to do.

**The jobs registered today**, and where each is argued. Every cluster
row's body runs on a request worker except those marked **front**:

| Job | Kind, scope | Owner and argument |
|---|---|---|
| `authn.session-expiry` | cluster, service | `authn/authn.ts`, `authn/CLAUDE.md` |
| `authn.account-set-expiry` | cluster, realm; every minute, a pass an hour, its session reads asynchronous (#784, #780) — every browser's account set brought up to date, a remembered account past `authn.rememberedAccountDays` dropped, an empty set deleted (#561) | `authn/authn.ts`, `authn/CLAUDE.md` |
| `agents.decisions-retention` | cluster, realm; hourly — the recorded decisions about agents past `agents.decisionRetentionDays` | `xacml/agent_explanations.ts` (#3028) |
| `pki.crl-directory-refresh` | cluster, service | `common/pki_revocation.js` |
| `pki.tls-owed-revocations` | cluster, realm; every five minutes, off while the realm's `tls_client_certificates.owed` (cell tier) is empty — revokes the TLS client and message-signing certificates a rotation replaced, or an issuance made and could not keep (its lock ran out, or a crash), whose revocation did not happen at the time (`STS-PKI-0325`), and settles an issuance whose process stopped once its mark is older than the holder lock's life; 50 rows a slice under a claim of its own, at most 20 slices a run, `stillOwner()` between them; a revocation made twice is harmless (#2373's follow-up) | `common/tls_client_certificates.js` (`drainOwed()`) |
| `pki.replaced-key-listing` | cluster, realm; every five minutes, off while the realm's `person_assertions.listPending` index (cell tier) is empty — puts on their authority's CRL the person signing key pairs a rotation replaced whose listing failed at the time, 50 people a slice under a claim of its own, at most 20 slices a run, `stillOwner()` asked between them; the listing is idempotent and the lazy retry at the person's next act stays (#2373's review) | `common/person_assertions.js` (`drainPendingListings()`) |
| `scheduler.history` | cluster, service, **front**; every ten minutes — the run history past its bound (per job, `scheduler.runHistoryCount` runs or `scheduler.runHistoryHours`, whichever keeps more, the latest always) and every row naming a removed realm, in batches of 2000, at most 25 a run, each written down before the next; pins a kept row whose expiry is near (#338) | `cluster/scheduler.ts`, *The run history's bound*, above |
| `signing.rotate` | cluster, realm; hourly, deciding per unit from the NEXT key's age | `common/signing_rotation.ts` (#42) |
| `signing.retire` | cluster, realm; hourly | `common/signing_rotation.ts` (#42) |
| `signing.rotate-now` | cluster, realm; manual only, ON in every mode — what `/admin/keys` and `POST /admin-api/keys/rotate` queue, and what revoking a realm's live signing certificate queues (#1392): the published next key signs, the revoked certificate stays published through the grace, and a new next key is minted. Revoking the next certificate replaces that next key | `common/signing_rotation.ts` (#48, #1392) |
| `pki.hierarchy-now` | cluster, realm; manual only, ON in every mode — a `build`, `build-scope` or `recertify` sent with `async` (#1651), at most five waiting per realm (`maxQueued`). **Only its owner queues it** (`askedAt`): Run now would pass by two-person approval and a realm administrator's reach. Owner `admin-ui/pki_admin.ts` |
| `krb5.krbtgt-rotate` | cluster, realm; hourly, deciding per realm from the krbtgt key's own age (`krb5.krbtgtRotationIntervalDays`, 180) and never while the version the last rotation kept is inside its window; off in development and with `krb5.retainedKeyVersions` 0; makes a product realm's first key | `kerberos/krb5_krbtgt_rotation.ts` (#169), `kerberos/CLAUDE.md` |
| `saml.xml-rsa-grandfather` | cluster, realm; every five minutes until each generation's configuration and people records are made, off where minted state does not persist — records the RSA keys under 3072 bits, a 2048-bit pass and then a 3072-bit pass (the second also stored `jwks` and `assertion_jwks`), that the realm's configuration holds (global tier) and, per cell, its people's stored certificates (cell tier, paged from a cursor under a two-minute budget); one record per step under a claim (#2404, #2461) | `common/xml_rsa_grandfathered.js`, `common/CLAUDE.md` |
| `krb5.keytab-export-backfill` | cluster, realm; every five minutes until done, off with a development KDC — marks the people whose keytab exported before 1.2.0 still holds their current kvno, from the realm's retained `krb5.keytab.person` audit rows, a hundred a slice, and records the audit horizon (#2404) | `kerberos/krb5_keytab_backfill.js`, `kerberos/CLAUDE.md` |
| `krb5.krbtgt-rotate-now` | cluster, realm; manual only, ON in every mode — what `/admin/kerberos/principals` and `POST /admin-api/kerberos/principals/{rotate-krbtgt,rotate-krbtgt-invalidate}` queue; `params.invalidate` keeps nothing | `kerberos/krb5_krbtgt_rotation.ts` (#169) |
| `krb5.service-key-rotate` | cluster, realm; hourly, off in development and with `krb5.retainedKeyVersions` 0 — the key this service made for its own acceptor replaced once it is `krb5.serviceKeyRotationIntervalDays` old, never while the version the last rotation kept is in its window; a key whose keytab was handed out is reported as due in the run's result, not rotated (#2220) | `kerberos/krb5_krbtgt_rotation.ts`, `kerberos/CLAUDE.md` |
| `pki.ca-renew` | cluster, service; daily, both modes, no Run now — the Root, then each Intermediate, then each Issuing CA inside its lead renewed over the same key and subject; a renewed Root's predecessor stays published as `root-previous.cer` (#2220) | `common/key_renewal.ts`, `common/pki.js` (`renewCaCertificate()`) |
| `pki.hsm-key-destroy` | cluster, service; daily, both modes (off with `pki.hsmKeyDestroyGraceDays` 0 or no CA key in an HSM), no Run now — a CA key in the HSM that no CA holds destroyed in its token once its grace and its certificate's validity have passed, each audited (`pki.ca.hsm-key-destroy`); a failure kept and tried at the next run, `STS-PKI-0331` (#2354) | `common/key_renewal.ts`, `common/pki.js` |
| `keys.credential-signer-rotate` | cluster, realm; hourly, off in development and with `keys.credentialSigner` `realm-key` — a dedicated credential signer family's next generation once its key is `keys.credentialSignerRotationIntervalDays` old, counted from first sight (`keys.renewalClock`); the old generation stays published (#2220) | `common/key_renewal.ts`, `common/credential_signer.js` |
| `keys.encryption-key-rotate` | cluster, realm; hourly, off in development — the request object, OpenID4VCI request and KEM decryption keys replaced once `keys.encryptionKeyRotationIntervalDays` old, counted from first sight; the replaced key decrypts for `keys.encryptionKeyOverlapDays` and `signing.retire` drops it (#2220) | `common/key_renewal.ts`, `common/helpers.js` (`rotateEncryptionKeys()`) |
| `tls.server-certificate-renew` | per-process; hourly, off in a request worker — the front process's listener certificate re-issued over the same key at a third of its validity or inside `tls.serverCertificateRenewLeadDays`, through `request_pool.js`'s one listener pass, which hands it to the workers (#2220) | `tls/tls_server.js`, `tls/CLAUDE.md` |
| `tls.ocsp-staple-refresh` | per-process; every quarter of `pki.crlLifetimeMinutes` (30 s – 15 min), off in a request worker, while `tls.ocspStapling` is not in force, and until a listener of the process has been asked for a staple — re-makes every OCSP staple this process's listeners served in the last day from this service's own responder, so a staple is always well before its `nextUpdate` and a revocation made elsewhere reaches it; drops the idle ones (#2254) | `tls/ocsp_stapling.ts`, `tls/CLAUDE.md` |
| `cells.delivery-sweep` | cluster, service; `cells.deliverySweepS`; registered once the service loads where it is deployed as cells | `common/cell_deliveries.ts` (#98): what one cell owes another, attempted when due, after a restart too |
| `oauth2.backchannel-logout-sweep` | cluster, service; `oauth2.backchannelLogoutSweepS` | `oauth-oidc/backchannel_logout.ts` (P5) |
| `oauth2.ephemeral-subjects-purge` | cluster, realm; hourly — removes each ephemeral subject mapping past the longest token or session of its authentication (#149) | `oauth-oidc/pairwise_subjects.ts` |
| `oauth2.claim-sources-refresh` | cluster, realm; every minute — refreshes each person's Claims Provider token five minutes before it expires and drops link requests older than ten minutes (#147); off in a realm with no Claims Provider registered and no link request pending (#338) | `oauth-oidc/claims_providers.ts` |
| `attribute-sources.refresh` | cluster, realm; every minute — for each attribute source whose scheduled interval is due (or asked for by Read everyone now), reads the next `attributeSources.refreshBatch` people after its cursor onto their entries (#94) | `attribute-sources/attribute_sources.ts` |
| `gnap.grant-expiry` | cluster, realm; every five minutes — finalizes each GNAP grant whose interaction or grant lifetime (`gnap.grantLifetimeS`) ended with no request touching it, recording `expired` or `rejected` (#432 phase 7) | `gnap/gnap_grants.ts` |
| `gnap.spend-purge` | cluster, realm; hourly — deletes the running totals kept for a GNAP grant's limits once the grant has ended, in `sts_cluster_budgets` and in the ledger a store that cannot be shared keeps (#432 phase 5) | `gnap/gnap_spend.ts` |
| `oauth2.grant-management-purge` | cluster, realm; hourly — removes each Grant Management grant past its last token's exp, and each token row past its own (#142) | `oauth-oidc/grant_management.ts` |
| `oauth2.grant-management-ended` | cluster, realm; every minute — revokes each token recorded under a revoked Grant Management grant that the list of revoked tokens does not hold yet, for the status list and the other cells; a run that finds them all listed writes nothing (#1590) | `oauth-oidc/grant_management.ts` |
| `oauth2.ciba-sweep` | cluster, service; `oauth2.cibaSweepS` | `oauth-oidc/ciba.ts` (#131): CIBA pings and pushes due, requests nobody answered expired |
| `oauth2.device-code-sweep` | cluster, per realm, every 300 s | `oauth-oidc/device_authorization.ts` (#150): expired and answered RFC 8628 device codes removed |
| `oauth2.command-sweep` | cluster, service; `oauth2.commandSweepS` | `oauth-oidc/provider_commands.ts` (#151): Command Token deliveries due (the shared outbound queue), expired callback tokens and finished tenant runs dropped |
| `oauth2.authorization-revocation` | cluster, realm; every 5 s, off in a realm with no pending change — revokes the tokens of the people and clients a large authorization change took something from, after the write revoked the first 100 itself (ASVS 5.0.0 8.3.2). The change is a small header row of `oauth2.authorizationRevocations` and a chunk of 100 subjects per row of `oauth2.authorizationRevocationChunks`, so a slice writes only the header's cursor; every slice is held to the change's instant (a token minted after it is never revoked); each slice is claimed (`oauth2.authorization-revocation`, two minutes) and the cursor moved by compare and set, so a run that died is finished by the next on any node and revoking twice is harmless. **Since #2321's policy half it also re-decides**: a policy write's units (`redecide`, the tokens under `r:<role>` or `ad:<type>`) are handed to it whole, and a realm-wide policy write is a SCAN row with no chunks — a cursor into the token register (`admin_stats.tokensPage()`, one store page of 500 a slice, claimed `<row>|scan|<cursor>`, moved by compare and set), every live token whose claims were read before the change decided again by `oauth-oidc/token_redecision.ts`; at most 20 pages a run, the next run continuing from the cursor, and every scan row waiting folded into ONE walk before its first page by the drainer holding that page's claim, the store's compare and set (a row per change, so no write is lost; a change arriving mid-walk is the next walk); a page it cannot read is `STS-OAUTH-1029` and the row waits | `oauth-oidc/authorization_revocation.ts` |
| `oidfed.key-rotate` | cluster, realm; hourly, off in development (`mode.rotatesSigningKeys()`): a Federation Entity Key where there is none, a `next` key where there is none, and a rotation once the current key is older than `oidfed.keyRotationDays` and the next one has been published for `oidfed.keyOverlapDays` | `oidfed/federation_keys.ts` (#132) |
| `oidfed.key-rotate-now` | cluster, realm; manual only, ON in every mode — what `/admin/oidfed` and `POST /admin-api/oidfed/rotate-key` queue; `params.emergency` revokes the current and next keys as compromised | `oidfed/federation_keys.ts` (#132) |
| `oidfed.collection-crawl` | cluster, realm; `oidfed.collectionCrawlS` (hourly), off while `global.publicBaseUrl` is empty — a job has no request to take the realm's Entity Identifier from, and Crawl now on `/admin/oidfed` (`POST /admin-api/oidfed/crawl-collection`) runs one with the administrator's; walks every entity beneath the realm and keeps what it finds in `ou=oidfed` for every node (#136) | `oidfed/entity_collection.ts` |
| `mail.deliver` | cluster, service; `mail.deliverS` — every realm's outbox: the messages due, dead-lettering past `mail.retentionS`, removing finished rows (#63) | `common/mail.ts` |
| `ssf.dead-letter-sweep` | per-process; `ssf.deadLetterSweepS` — its summary and history are the process's own | `ssf/ssf.ts` (P5) |
| `ssf.internal-poll` | cluster, service; `ssf.internalPollMs`, `nice` 0 — the console and the portal collect their streams by RFC 8936 poll, each realm walked in the run, only streams with something waiting dialled | `ssf/ssf.ts`, `ssf/ssf_receivers.ts` (#771) |
| `ssf.owed-signals` | cluster, service; every minute (`SsfProperties.OWED_SIGNALS_EVERY_MS`) — asks the signal-response policy again about every received signal it could not answer when it arrived, at the three surfaces and from the federation partners, in every realm, and takes each reaction once (#62, #373) | `ssf/ssf.ts`, `ssf/owed_signals.ts` |
| `ssf.stream-maintenance` | cluster, realm; `ssf.streamMaintenanceSweepS`, off while `ssf.inactivityTimeoutS` and `ssf.verificationEveryS` are both 0 — SSF 1.0's inactivity timeout and transmitter-initiated verification | `ssf/ssf.ts` (#144) |
| `risc.opt-out-effective` | cluster, realm; every 5 minutes, off while `risc.enabled` is off — sends RISC `opt-out-effective` for each account whose holder opted out on `/portal/signals` at least `risc.optOutDelayHours` ago (RISC 1.0 section 2.8, #146) | `ssf/ssf.ts` |
| `risk.dataset-directory` | cluster, service; `risk.datasetsDirectoryScanS`, off while `risk.datasetsDirectory` is empty — imports each manifest's dataset file once (#62) | `risk/risk_datasets.ts` |
| `risk.mds-refresh` | cluster, service; `risk.mdsRefreshS` (hourly once the active BLOB is past its nextUpdate), off while `risk.mdsUrl` is empty — downloads the FIDO MDS3 BLOB and imports it when its serial is newer (#105) | `risk/risk_datasets.ts` |
| `risk.owed-reactions` | cluster, service; every five minutes (`RiskProperties.OWED_EVERY_MS`) — asks the risk-response policy and conditional access again about every change of a person's risk still owed its reactions, in every realm, and takes each once; the one reader of the whole `sts_risk_subjects` table for them (#62 P4) | `risk/risk_engine.ts` |
| `risk.rescore` | cluster, service; `risk.rescoreEveryS`, off while `risk.assessSignIns` is — re-checks every live session against the datasets and the failure history and raises one that became riskier (#62 P4) | `risk/risk_engine.ts` |
| `conditional-access.sweep` | cluster, realm, in every cell (its three stores are cell tier; not a global job); every five minutes — the conditional access signals past `conditionalAccess.signalTtlMinutes`, the stored session caps whose policy was changed, removed, disabled or put out of enforce, the lifts older than a day, and the decision rows past their 30 days or the cap. Housekeeping only: a signal's lifetime and a cap's policy are checked at the read (#1396) | `conditional-access/ca_service.ts`, `conditional-access/CLAUDE.md` |
| `risk.retention` | cluster, service; hourly — deletes the rows of superseded and refused dataset versions and the failures past their retention (#62) | `risk/risk_datasets.ts` |
| `risk.stalled-imports` | cluster, service; `risk.uploadSweepS` — refuses a dataset version left `loading` with no progress for `risk.importStallMinutes`, the import whose process stopped (#215) | `risk/risk_datasets.ts` |
| `risk.upload-cleanup` | per-process, quiet; `risk.uploadSweepS` — touches the upload files this process is importing and deletes the leftovers of one that stopped from `risk.uploadDirectory` (#215) | `risk/risk_upload.ts` |
| `saml2.sp-metadata-refresh` | cluster, service (registered in every process by the module's wire step since #704; on the front until then); `saml2.spMetadataRefreshIntervalS` | `saml/sp_metadata.ts` (P5) |
| `persistence.change-log-pull` | per-process, **quiet**; `persistence.pollInterval` | `persistence/persistence_replication.js` (P5) |
| `persistence.change-log-purge` | cluster, service; five minutes — replaced the `ops.change-log-purge` lease | `persistence/persistence_replication.js` (P5) |
| `persistence.minted-index-backfill` | cluster, service; five minutes, registered by every front process's restore that has an on-demand store (since 2026-10-27; until then only where an index was incomplete, so the nodes' job lists disagreed and a non-leader's registration never ran), the run doing nothing once every index is complete — files the rows stored before schema version 24 in `sts_minted_index` and writes the completion mark (#820) | `persistence/persistence_minted.js` |
| `persistence.granting-key-backfill` | cluster, service; two minutes, at most 45 s of work a run, registered in every process from `common/protocol_stack.ts` (23b-iii-b), off where the directory is not kept in a database and, **in every process, once the done mark is written** ("finished: every directory entry has its grantinggroup keys"; in cells both tiers' marks) — `off()` answers from the mark as the store holds it, primed without waiting at `install()` and from `off()` itself at most once an interval while unseen, cached once true (#1316) — gives every directory entry written before #1306 its `grantinggroup` index keys, 500 rows a page in primary-key order after a cursor kept in `sts_minted_index`, compare-and-set on the blob, then writes a done mark per database (#1311) | `persistence/granting_index_backfill.js`, `persistence/CLAUDE.md` |
| `persistence.username-fold-key-backfill` | cluster, service; the granting walk's schedule, budget and off-everywhere rule (`keyBackfill()`), registered in every process from `common/protocol_stack.ts` (23b-iii-b2) — gives every directory entry written before #1395 its `usernamefold` and `registrationpending` keys, so self-registration's lookalike refusal and its quota find it in a windowed process; its own handle and mark ("finished: every directory entry has its usernamefold keys") | `persistence/fold_index_backfill.js`, `persistence/CLAUDE.md` |
| `persistence.remote-compensate` | cluster, service; a minute, registered in every process from `common/protocol_stack.ts` (23b-iii-b3). Undoes at a partner what this service made there and never recorded, under a claim per target (#1590) | `persistence/remote_intents.js` |
| `persistence.tombstone-purge` | cluster, service; ten minutes, registered at the first flush (and at start-up in every process). In a service deployed as cells it sweeps THIS CELL'S database only (#1313), in batches of 5000 and at most 20 per run, failing under STS-STORE-0055; a single database is swept in the same batches with no tier named (#1315) | `persistence/persistence_minted.js` (P5) |
| `persistence.tombstone-purge-global` | cluster, service, **a global job** (`GLOBAL_JOBS`, so ONE cell runs each slot: whichever wins `scheduler.run.global`); a cell that loses the claim does not ask again until the claim's lifetime ends, or its oldest-due runs would hold every place under `scheduler.maxConcurrentRuns` (`claimedByAnotherCell`, #98); ten minutes; off unless the store is tiered ("this store has no global tier") — the global tier's tombstones, in the same batches. Until #1313 every cell's tombstone sweep reached the global tier through one `Promise.all` call to both databases; its failure is STS-STORE-0165 and does not touch the cell's sweep. Kept apart from the expiry pair rather than folded into it: another schedule, another rule and its own code | `persistence/persistence_minted.js` |
| `persistence.minted-expiry-purge` | cluster, service; five minutes, registered at start-up in every process, off where minted state is not persisted — deletes from `sts_minted`, in batches of 5000 and at most 20 batches of each kind per run, the rows no start reads any more: past their own `expires_at`, of a realm no longer in `sts_realms` (written over an hour ago), and a `retain: 'age'` store's rows with no expiry older than `persistence.mintedRetention`. The restore used to do the last of these in every process at every start (#333). In a service deployed as cells it purges THIS CELL'S database only (#695): each tier is its own job, with its own batches, stop test and failure. **An unreadable global realm registry SKIPS its orphan check (#1313)**: the run succeeds with a `why` naming the skip, STS-STORE-0164 is logged once per outage, and only a failure of its own deleting fails it | `persistence/persistence_minted.js` |
| `persistence.minted-expiry-purge-global` | cluster, service, **a global job** (`tiers.js` `GLOBAL_JOBS`, claimed under `scheduler.run.global` in the global database, so ONE cell runs each slot: whichever wins the claim); five minutes; off unless the store is tiered ("this store has no global tier") — the same three kinds of row and the same bounds as `persistence.minted-expiry-purge`, in the global tier's `sts_minted`. Until #695 every cell's leader purged the global tier, through one call to both databases with one shared limit; its failure is STS-STORE-0162 and does not touch the cell's purge | `persistence/persistence_minted.js` |
| `persistence.event-loop-lag` | per-process, quiet; ten seconds, in every process that started its store (any mode) — reads and resets `perf_hooks.monitorEventLoopDelay()`, keeps the window for `/admin/persistence`, warns STS-STORE-0068 past 5 s naming the node and thread, and STS-STORE-0192 past `persistence.blockReportMs` with what the thread had in flight (#351, #2614) | `persistence/persistence.js` |
| `cluster.cache-report` | per-process, quiet; front processes that joined | `cluster/cluster.js` (P5) |
| `cluster.node-snapshot` | per-process, quiet; every 15 s, joined front processes of a cluster whose store is shared — writes the node's Worker Pools and Node Health views to `sts_node_snapshots` (#332) | `cluster/node_snapshots.ts` |
| `cluster.node-snapshot-purge` | cluster, service; hourly, off with no cluster store — deletes the row of a node that is not a live member once its snapshot is older than `cluster.nodeSnapshotRetentionHours` (24); never a live member's, nothing while membership cannot be read (#332) | `cluster/node_snapshots.ts` |
| `cluster.claims-purge` | cluster, service; a minute, registered at the first claim against a database | `cluster/cluster_claims.js` (P5) |
| `cluster.secret-rotate` | cluster, service; a minute — one step of each shared secret that is a key: date a bare value, publish a next value every `cluster.secretRotationDays`, promote it ten minutes later, drop the previous one after `cluster.secretOverlapS` (#2220). Registered at the foot of `scheduler.ts` | `cluster/cluster_secrets.ts` |
| `cluster.secret-refresh` | per-process, quiet; fifteen seconds — reads every shared secret this process holds again from the store (#2220) | `cluster/cluster_secrets.ts` |
| `persistence.database-password-refresh` | per-process, quiet; `persistence.databasePasswordRefreshS` (3600) — reads the database password again and dials new connections with a changed one (#2220). Registered by `persistence.start()`, so it is drawn in English | `persistence/persistence.js` |
| `oauth2.access-token-block-reap` | cluster, service; a minute, registered from `service_state.start()` in every process (before the scheduler starts), off with no shared claims table — releases access-token status-list blocks whose stable origin no longer holds a live origin claim — one lapsed for more than `ORIGIN_LAPSE_GRACE_MS` (90 s, #884's review), so a late renewal keeps its block — or whose node membership has left or expired (#884). A start also releases that process's own origin once, which this job never does | `oauth-oidc/access_token_status.ts` |
| `cluster.rate-window-purge` | cluster, service; a minute, registered at the first shared count | `cluster/cluster_counters.js` (P5) |
| `oauth2.used-assertion-purge` | cluster, service; a minute, registered at the first claim against a database | `common/used_assertions.js` (P5) |
| `transactions.expire` | cluster, service; every minute — issued transaction identifiers past their lifetime to EXPIRED, one statement on the writer, or the in-process map without a database (#2447) | `common/transactions.ts`, `common/CLAUDE.md` (*Transaction replay protection*) |
| `transactions.purge-body` | cluster, service; every ten minutes — settled rows past `transactions.bodyRetentionS` to hash tombstones; a pending row is never selected (#2447) | `common/transactions.ts` |
| `transactions.retire-pending` | cluster, service; every five minutes — redemptions still PENDING after `transactions.pendingRetireS` to UNKNOWN, the identifier left used: the outcome of a response that never settled because its process stopped or the write failed (#2482) | `common/transactions.ts` |
| `transactions.purge-tombstone` | cluster, service; daily — tombstones past `transactions.tombstoneRetentionS`, then the oldest beyond `transactions.maxTombstones` (#2447, #2482: the cap used to refuse creates) | `common/transactions.ts` |
| `ldap.back-link-repair` | cluster, realm; daily, Run now — sets every entry's `memberOf` and `stsMemberOfRole` to what the groups and roles say; a realm's first run (no `stsBackLinkVersion` on its base entry) drops each client-written `memberOf` no group backs, one `directory.memberof-dropped` audit row per value (#1622) | `ldap/ldap_server.js`, `ldap/back_links.ts` |
| `ldap.connection-mirror-maintenance` | per-process, quiet; registered in every process when wired, off in one holding no mirrored connections | `ldap/ldap_cluster_connections.ts` (P5) |
| `federation.encryption-key-retire` | cluster, realm; five minutes, off while `federation.enabled` is off — removes the encryption key a relationship's rotation replaced once `federation.encryptionKeyGraceS` has passed (it stopped decrypting at that instant already) | `federation/federation_encryption.ts` (#168) |
| `federation.client-certificate-renew` | cluster, realm; hourly, off while `federation.enabled` is off — issues a TLS client certificate to each FAPI 1.0 Advanced relationship that holds none, and renews one `federation.clientCertificateRenewDays` before it expires, with the same subject | `federation/federation_client_certificate.ts` (#931) |
| `federation.provision-idle` | cluster, realm; five minutes, off while `federation.enabled` is off — disables a person whose only sign-in path is one relationship once `federationLastSeen` is older than that relationship's `fedProvisionIdleMinutes`; empty or `0` leaves everybody; the entry and the link are kept. It runs in every cell and is not a global job | `federation/federation_provision.ts` (#358), `federation/CLAUDE.md` |
| `federation.partner-refresh` | cluster, realm; fifteen seconds, off while `federation.enabled` is off — for an OpenID Connect relationship with `fedRefreshTokens` on, refreshes the partner's tokens of each session holding one once it is due (`fedRefreshEverySeconds`, else the access token's expiry, else an hour), holds the answer to Core section 12.2, and ends the session when the partner refuses or the answer does not name the person; it reads only `federation_sp.partnerRefresh`, never the sessions | `federation/federation_sp.ts` (#930), `federation/CLAUDE.md` |
| `tls.ticket-key-rotate` | cluster, service; `tls.sessionTicketRotationS`, off outside active-active — replaces the TLS session-ticket key every node's LDAPS listener shares (not the main port's or the debugger's: they ask for client certificates), deleting the old one | `tls/session_tickets.ts`, `tls/CLAUDE.md` |
| `spiffe.authority-rotation` | cluster, realm; hourly, from each authority's own age, in both modes | `spiffe/spiffe_ca.ts` (D6) |
| `spiffe.listener-certificate` | per-process, quiet; five minutes, off in a process holding no SPIFFE listener — a new certificate for each realm's SPIRE Server API and Broker API listener once the one it presents is past half its life | `spiffe/spiffe_server.ts`, `spiffe/CLAUDE.md` |
| `spiffe.sigstore-tuf-refresh` | cluster, service; `spiffe.dockerSigstoreTufRefreshS` (daily), off while `spiffe.dockerSigstoreTufRootFile` is empty — the sigstore trust root through TUF, a failure keeping the last verified set (#170) | `spiffe/spiffe_sigstore_tuf.ts`, `spiffe/CLAUDE.md` |
| `spiffe.target-reconcile` | cluster, service, **front** (its stopping flag is the front's); every 15 s, off when `ECS_CONTAINER_METADATA_URI_V4` is unset, while this process is stopping, and when the elastic load balancing and ECS clients are not installed (#1334, logged once, shown on the scheduler page) — each running node task's private address (a task whose `group` is `service:<cluster>-node-…`; a `run-task` task or another service's is not a node, #695) registered in this cluster's SPIFFE target groups, an address no running task still has deregistered; a failure is `STS-CLUSTER-0027` and the service keeps serving (#323) | `cluster/spiffe_targets.js`, `deploy/aws/CLAUDE.md` |
| `process.memory-report` | per-process; every 5 minutes — records, in this process, the run's summary with its role and its memory (rss, heap used and total, heap limit, external and array buffers); the log line is debug. A request worker also sends its figures to the front process, which reports them beside that worker's exit (#341) | `common/process_memory.ts`, `common/CLAUDE.md` |
| `keys.memory-residency` | per-process; a fifth of `keys.dataKeyIdleS`, between a second and a minute — drops every data encryption key this process holds unused for `keys.dataKeyIdleS` (unwrapped again at use; one wrapped by a KMS or an HSM is kept), and warns once OpenSSL's secure heap is 80 % used (`STS-KEYS-0250`). The same sweep runs at a DEK's use when it is due (ASVS 11.7.2) | `common/memory_protection.ts`, `common/keystore.js`, `common/CLAUDE.md` (*THE KEYS IN MEMORY*) |
| `caches.eject-expired` | per-process, quiet; every minute — each store's own `eject()` | `admin-ui/caches_admin.ts`, `common/CLAUDE.md` 3ap (P5) |
| `devices.android-status-refresh` | cluster, service; `devices.androidStatusRefreshS` (daily), off while `devices.androidStatusUrl` is empty — downloads Google's Android attestation status list and activates it, which queues the recheck | `common/attestation_revocation.ts`, `common/CLAUDE.md` 3cf |
| `devices.android-status-recheck` | cluster, service (loops over realms); daily and on a list's activation — the people and devices MARKED as holding an Android-attested key, asked of the store asynchronously, a realm skipped when neither the list nor the registrations moved since its last complete recheck (#615) | `common/attestation_revocation.ts`, `common/CLAUDE.md` 3cf |
| `passkeys.client-learning-sweep` | cluster, realm; hourly and Run now — removes the learned passkey clients (#1112) never learned whose failures all aged out of `webauthn.clientLearningWindowHours`; a learned one is kept until a success or a clear | `common/passkey_clients.ts`, `common/CLAUDE.md` 3ch |
| `agents.records-retention` | cluster, realm; hourly and Run now — writes down the agent execution sessions that died unread and deletes ended sessions, exchange bindings and correlation rows past their retention (#3028) | `common/agent_retention.ts` |
| `agents.host-counters` | per-process, realm; hourly and Run now — removes this process's own counter rows (`admin_stats.agentHostCounts`) of agent hosts that were deleted and of host sessions no longer kept, at the second run that finds nothing for a row (#3028) | `common/agent_retention.ts`, `common/agent_metrics.ts` |
| `agents.reviews` | cluster, realm; hourly and Run now — reminds the people of an agent two weeks before its review and reports an overdue one, each once (#3028) | `common/agent_watch.ts` |
| `agents.pause` | cluster, realm; every minute and Run now — asks the policy whether each running agent with a pause rule may go on, and suspends or quarantines the one that may not (#3028) | `common/agent_watch.ts` |
| `agents.approvals` | cluster, realm; every minute and Run now — puts a transaction nobody answered in half its time to the group, expires the ones whose time is over and deletes rows a day later (#3028). The expiry is checked at each read as well | `common/agent_approvals.ts` |
| `pki.pins.audit` | cluster, realm; daily at 03:00 UTC and Run now — holds what the realm pins and its signer truststore to the checks of paranoid PKI mode, keeps the result `/admin/pki/trust` draws, and logs and mails only what changed (#1360) | `common/certificate_trust.ts`, `common/CLAUDE.md` (3dd) |
| `passkeys.report-recount` | cluster, realm; daily and Recount now (`POST /admin-api/passkey-report/recount`) — counts the realm's passkeys from the HOLDERS of `stsWebauthnCredential`, a slice after a key cursor at a time, `stillOwner()` asked between slices, and makes the count the report's new baseline (#942); then writes the day's passkey history row and removes the rows past `webauthn.passkeyHistoryDays` (#1109) — in this job rather than a sibling, because the scheduler orders no job after another | `common/passkey_report.ts`, `common/CLAUDE.md` 3cs |
| `post-login.activity-mail` | cluster, realm; every 10 minutes and Run now, off in a realm with no started post-login activity running — one slice of each running one's people after a key cursor (the realm's through `passkeyScanAsync()`, the union of its groups' through `groupMembersAfterAsync()`, #1123), each person `post_login.dueFor()` names mailed a reminder to sign in unless inside the interval or past its maximum; the cursor starts over at the end of the people; `stillOwner()` and its state asked before each person; one audit row per started activity per run (#1111) | `common/post_login_activities.ts`, `common/CLAUDE.md` 3ct |
| `post-login.mail-classical-retire` | cluster, realm; hourly and Run now — the rows of `openpgp.classicalKept` (one per person keeping a classical OpenPGP key beside a post-quantum one, #2009 P2, rcbj's D3) walked with `scanAsync()`, never the directory; a key past `keptUntil` removed from the entry (and so the Web Key Directory) with an `openpgp.classical-retired` audit row, a row whose person is gone dropped, at most 500 a run, `stillOwner()` asked between people; a failure is STS-OPENPGP-0032 and the next run tries again | `common/post_login_mail.ts`, `common/openpgp_keys.ts`, `common/CLAUDE.md` 3ct |
| `oauth2.expired-token-purge` | cluster, service; hourly — a token record past its expiry and `oauth2.expiredTokenRetentionS`, and the revocation of an expired token, dated by the `exp` the revocation carries since #345 (not per-process: the revocation set is replicated, so one delete on the leader reaches every process) | `common/admin_stats.js` (P5; the ticket's "tracked tokens"), `common/CLAUDE.md` 3b |
| `oauth2.client-secret-expiry` | cluster, realm; daily — first ROTATES the secret of every application listed in `oauth2.clientSecretAutoRotate` that expires within `oauth2.clientSecretAutoRotateDays`, pushing it to its secret destination before the commit (#2220); then warns (audit + log) about secrets expiring within `oauth2.clientSecretExpiryWarningDays` or applications whose every secret has expired, and removes expired secrets an application holds an unexpired one beside (never its last) | `common/signing_rotation.ts`, `common/applications.js` (P5) |
| `keys.data-key-reencrypt` | cluster, service; hourly — re-seals every value under a superseded data key and destroys one nothing is sealed under. On the front from #408 to #704, because `keystore.resealOwnRows()` re-seals the rows the running process holds sealed in memory; every other process takes the re-sealed key-set row since #704 (*Two left the front*, above) | `common/data_key_rotation.ts`, `common/CLAUDE.md` (*Rotation, re-sealing, destruction*) |
| `keys.data-key-usage-rotate` | cluster, service; hourly, and queued by the keystore when a reservation takes a current AES-GCM data key past three quarters of `keys.dataKeyMaxEncryptions` — gives every such key a successor (ASVS 5.0.0 11.3.4, #2321) | `common/data_key_rotation.ts`, `common/CLAUDE.md` (*Encryptions per data key*) |
| `report.drain` | cluster, realm, **front**; every 2 s — claims queued report jobs up to the concurrency caps and writes each artifact. The fence is a set in this process, so the body stays on the front (#956) | `report/jobs.ts`, `report/CLAUDE.md` |
| `report.retention` | cluster, realm, **front**; every 60 s — deletes artifacts past their retention, drops finished job rows past theirs, and fails a running job whose fence is gone (#956) | `report/jobs.ts`, `report/CLAUDE.md` |
| `report.schedule` | cluster, realm, **front**; every 60 s — enqueues a job for each due definition, as its owner, while that owner can still run it. A stored parameter default is used; a missing parameter does not consume the slot (#956) | `report/jobs.ts`, `report/CLAUDE.md` |
| `report.drain.here` | per-process, realm, quiet; every 2 s — `report.drain` on the process that holds `ops.reporting` (`STS_REPORT_NODE=true`); a no-op otherwise (#956) | `report/jobs.ts`, `report/CLAUDE.md` |
| `report.retention.here` | per-process, realm, quiet; every 60 s — `report.retention` on that same holder (#956) | `report/jobs.ts`, `report/CLAUDE.md` |
| `report.schedule.here` | per-process, realm, quiet; every 60 s — `report.schedule` on that same holder (#956) | `report/jobs.ts`, `report/CLAUDE.md` |
| `audit.export` | per-process, realm, quiet; `auditExport.intervalS` — each process delivers its own audit ring to the enabled destinations, cursors `merge: 'own'`, at-least-once (#641) | `common/audit_export.ts`, `common/CLAUDE.md` 3da |
| `ssh-user-ca.krl` | cluster, realm; every five minutes — rebuilds the realm's OpenSSH KRL from the register's revoked rows and the PKI row's, the expired left off (#1955 P3) | `common/ssh_user_ca.ts` |
| `ssh-user-ca.entries` | cluster, realm, in every cell (a person's entry is in their home cell, the register global); every five minutes — the register's `e:1` rows: a `pending` certificate written onto its holder's entry (the master), an expired one taken off; the entry observer, not this job, keeps the index right day to day; on its first run in a process the backfill of certificates issued before #2050 (#2050) | `common/ssh_issued.ts` |
| `mail.credential-expiry` | cluster, realm, in every cell (a person's entry and their index rows are in their home cell); hourly, off while `mail.expiryReminders`, security notices or a transport is not — the expiry index's rows due today or in the last thirty days, one reminder per person naming every certificate due, each once per step of `mail.expiryReminderDays`; a slice of people a run until the backfill of certificates held before 1.2.0 is done (#2247) | `common/credential_expiry.ts` |
| `identity-assurance.evidence-retention` | cluster, realm, in every cell; daily, off while `oauth2.idaEvidenceRetentionDays` is 0 — removes the evidence of each identity verification older than the setting, keeping framework, level, time, process and claims, read from the evidence index after a cursor, the hinted days one shard at a time (at most 4,000 lookups a run), never the directory except a slice of `stsIdaVerification` holders a run until the backfill is done; audits each person and the run (ASVS 5.0.0 14.2.7) | `common/ida_evidence_retention.ts` |
| `account.review-backfill` | cluster, realm, in every cell; hourly — makes the index writes this process failed to make, then files the people who existed before the account review index, a slice a run (`passkeyScanAsync()`), and reads one row once done | `common/account_review.ts` |
| `account.delete-dormant` | cluster, realm, in every cell; daily, off while `account.deleteDormantAfterDays` is 0 (the default) — deletes accounts listed dormant or disabled for that many days more, through `admin_actions.ts`'s `usersAction()` delete naming the subject it expects (the name resolved from the subject now), never a service account, anybody holding a session or a token, or a person counted from before tracking began, and administrators and SCIM- or partner-provisioned people only when `account.deleteIncludes` names them; audits the run | `common/account_review.ts` |
| `registration.expire` | cluster, realm; every five minutes (fixed; each realm's `selfService.registrationExpiration` is read inside the run, and 0 there deletes nobody, including a manual run) — pages holders of `stsRegistrationStatus` and deletes unverified `pending` and `pending-verification` people older than that, through `usersAction()` delete `via: 'job'`, never `pending-approval`, `inactive`, `active` or `rejected`, and never a service account; a parsed `createTimestamp` is the age; a successful delete audits `registration.expire` / `STS-SREG-0021` (#1395) | `common/registration_jobs.ts` |
| `registration.deletion` | cluster, realm; daily — deletes a person whose `stsDeletionRequestedAt` is older than `selfService.deletionRetentionDays` (0 deletes on the next run, still not inside the HTTP request) and whose account is still disabled, through the same act, skipping a service account, and audits `registration.delete` (#1395). Both jobs read each candidate again under `common/registration_lock.ts` before deleting | `common/registration_jobs.ts` |
| `hardware-tokens.entries` | cluster, realm, in every cell; every ten minutes — every hardware token, OATH and YubiKey OTP index row marked `e:pending` written onto its holder's entry again, and on its first run in a process the backfill of every row with a holder (#2051) | `common/token_entries.ts` |
| `hardware-tokens.block-old-losses` | cluster, realm, in every cell; every ten minutes until its one pass of the register is made, then off — blocks the devices reported lost before 1.3.0 and their keys, a page (`pageFrom()`) at a time for at most 45 s a run, its cursor kept in `hardware_tokens.oldLosses`. `hardware-tokens.block-old-losses-again`, manual only and in the same `exclusiveGroup`, starts the pass over: a job that is off cannot be run by hand (#3147) | `common/token_entries.ts`, `common/hardware_tokens.ts` |
| `hardware-tokens.rebuild-index` | cluster, realm; manual only — the register and the two inventories rewritten from the entries, which are the master; a walk of the realm's holders, so never scheduled (#2051) | `common/token_entries.ts` |
| `yubiotp.nonce-sweep` | cluster, realm, **a global job** (`GLOBAL_JOBS`, so one cell sweeps the shared map); every minute — drops YK-VAL nonces older than five minutes, and the oldest past ten thousand. The nonce is a client-chosen replay key on the global tier; a sweep in every cell would delete the same rows (#1955 P5) | `common/yubiotp_store.ts` |
| `applications.token-ends-sweep` | cluster, realm, **a global job** (`GLOBAL_JOBS`: the record is on the global tier, so one cell sweeps it); hourly — removes the record that an application's tokens ended once the longest a token or a request can live (the settings' `max`, 365 days for `uma.pctLifetimeS`) and a minute have passed since the end (#3426) | `common/applications.js` |

**The timers still outside it** are listed, each with the reason it stays, in
`tests/no_periodic_timers.js`, which fails on a new one and on an entry whose
timer has gone. **P5 of #49 emptied the `becomes` half (2026-09-22)**; what is
left is `permanent`: the heartbeat and origin-claim renewal the scheduler
stands on, and one-shot timeouts and debounces.

**NO JOB WALKS EVERY PERSON OR DEVICE WITHOUT SAYING WHY (#615,
2026-10-13).** A job runs on the serving front process, which since #320
holds the directory as a window: a walk of `ou=users` or `ou=devices` there
is the container paged through the SYNCHRONOUS bridge on the thread that
holds every socket — the Android recheck at 191,000 people stopped 8081's
listeners for minutes. A job reads the HOLDERS of an attribute
(`eachHolderOfAny()`, or `holdersAsync()` where it can wait), or one page
after a cursor (`attribute-sources.refresh`'s `peoplePage()` since #615), or
it is on `tests/no_full_directory_walk_in_jobs.js`'s argued exemption list,
which follows each job's `run` by name to the walks and only ever shrinks.
The audit #615 made of every registered job: the Android recheck and the
attribute-source refresh were fixed; `scim-client.reconcile` reads everybody
in scope by design (exempt, with what would remove it); `keys.data-key-
reencrypt` and `keys.data-key-count` walk every row of `sts_ldap_entries`
store-side, asynchronously on the maintenance pool, which needs an indexed
data-key column to avoid (recorded as `INDIRECT`, the name-following cannot
see them); every other job reads holders, resident containers or its own
stores.

**Two things P5 added to the scheduler for them:**

* **A tick is scheduled at the next due job**, bounded by `scheduler.tickS`
  and floored at 100 ms (`nextDelayMs()`), so a job whose interval is shorter
  than a tick — the back-channel sweep's ten seconds, the change-log pull's
  five — runs on its own interval rather than rounded up. The leader's row is
  still refreshed at most once a tick interval.
* **A `quiet` per-process job** records its run in the store only when its
  outcome changes, or once a minute (`QUIET_RECORD_MS`): the change-log pull
  would otherwise write a row per pull per process, which the next pull
  fetches. The report allows a quiet job's row to be that old before calling
  it stale.

**A JOB'S BODY LOGS ONLY WHEN SOMETHING IS WRONG.** Routine info from
`run()` and from everything it calls is written at debug
(`common/job_log.ts`, around the three calls to `run()`). A warning, an
error, and an info line that carries an `STS-` code — a recorded failure,
including an audit refusal — are written as asked. `STS_LOG_LEVEL=debug`
still shows the routine lines. The run row on /admin/scheduler records a
run that succeeded. That success is not an audit event, so the audit
export does not send "Scheduler run … succeeded"; a failure and an
abandonment are audit rows and are exported. Lines outside a body stay:
who leads, a run held for load, an outcome that cannot be written. A
job's `quiet: true` is the store's run-row rate limit (`QUIET_RECORD_MS`,
above) and is a different thing.

**A job registered at first use** (the four purges) requires the scheduler
LAZILY, at that use: `scheduler.ts` requires `cluster_claims.js`, and
`used_assertions.js` was in the parent project's Kerberos COPY closure (an
obligation until #1280; the arrangement stands).

## Every node on two pages (#332, 2026-09-28)

Monitoring → Worker Pools (#327) and → Node Health (#329) describe the node
that draws them, and rcbj asked for every node on both, named and never
addressed. **No request crosses between nodes** — there is no channel but the
store, and no node's address is published — so each node's FRONT process
writes its own views every fifteen seconds (`cluster.node-snapshot`, a quiet
per-process job, off in a request worker and with no cluster) and whichever
node draws a page reads every row.

* **ONE ROW PER NODE NAME, IN A TABLE OF ITS OWN** (`sts_node_snapshots`,
  schema version 11), not on the membership row: `info` is rewritten on every
  heartbeat and read with every retained row on every beat, and a snapshot is
  kilobytes; `persistence/CLAUDE.md` has the driver half. The name is
  `cluster.nodeName` (`STS_CLUSTER_NODE_NAME`), which survives a restart
  where the membership UUID does not, so the table is as long as the list of
  names and never grows with time.
* **MARKED, NEVER SILENTLY DROPPED.** Every age is the database's clock
  (`taken_at` against the query's `now`). `stale` past three intervals,
  `gone` when membership has no live row by the name (its last snapshot kept
  and drawn, saying when it will be removed), `no-snapshot` for a live member
  that has written none; when membership cannot be read, nobody is called
  gone.
* **A GONE NODE EXPIRES AFTER A DAY** (rcbj's answer on #332):
  `cluster.node-snapshot-purge`, a CLUSTER job run hourly on the scheduler's
  leader, deletes every row older than `cluster.nodeSnapshotRetentionHours`
  (24, at least 1) by the database's clock whose name is not a live member's.
  The names to keep are read FRESH (`cluster.state()`), with this node's own
  added; a read that fails, or a state with no membership, deletes nothing
  and says so in the run's summary. The driver refuses an empty keep list for
  the same reason. The run's summary records each deletion; the log line is
  debug. A delete that fails is `STS-CORE-0128`, logged when it starts
  failing, and thrown so the scheduler records the run as failed.
* **THE ANSWERING NODE IS LIVE.** Its own section is its live view; its own
  row is never drawn. The totals are over the nodes not gone.
* **NAMES, NEVER ADDRESSES.** Neither page carries a host name any more — it
  carries `node`. A name that is itself an address (the host name a node
  falls back to, `ip-10-…` on Fargate) is drawn as `node-` and a digest, and
  every IPv4 literal in what is written or answered is replaced.
* **With no cluster nothing changes**: one section, and a sentence saying
  there is no cluster (or no store every node shares).

## What is done and what is not (2026-09-14)

**Done — the foundation:** membership, leases, fence, fail-stop, active-passive
with standby wait, the active-active gate and capability table, settings
agreement, UUID origins, holes applied late, the barrier with
commit-before-respond, claims, shared secrets (CSRF, ACME nonce, SSF receiver),
`/admin/cluster` and `GET /admin-api/cluster`.

**Done — section 2, OAuth** (`oauth.codes-once`, `oauth.refresh-rotation`,
`oauth.dpop-jti`): authorization codes, PAR request_uris, rotated refresh tokens
and their families, DPoP jtis and the hosted surfaces' renewal, each spent
through a claim — `oauth-oidc/CLAUDE.md`, *Several nodes*.

**Done — section 2, credentials and enrollment, and section 8's bootstrap**
(`authn.second-factors-once`, `credentials.links-once`,
`enrollment.credentials-once`, `ops.bootstrap-once`): a TOTP step and a
WebAuthn signature counter advanced through `cluster_counters.js`, a WebAuthn
challenge, a recovery code, an activation or reset link, an EAB binding, a SCEP
challenge and transaction, an ACME nonce and finalize, and a SPIFFE join token
each spent through a claim, recovery codes a stale write-back resurrected made
to converge on their claims, and one bootstrap per realm for the cluster —
`common/CLAUDE.md`, *Several nodes: second factors, links, enrollment
credentials and the bootstrap*.

**Verified against a real postgres** (two nodes on one host, product mode): the
second node waits as a standby and binds nothing; SIGTERM on the active node
hands the lease over in ~1.3s at token 2; SIGSTOP on the active node past its
lifetime lets the standby take over, and on SIGCONT the paused node's heartbeat
finds its row expired and it exits with `STS-CLUSTER-0005`.

**Section 1 — keys and the CA — is provided (2026-09-14)**: `keys.agreement`
(`common/keystore.js`), `pki.agreement` (`common/pki.js`),
`pki.revocation-register` (`common/pki_revocation.js`, with
`common/pki_merge.js`), `scep.ra-agreement` (`scep/scep_ra.ts`) and
`spiffe.authority-agreement` (`spiffe/spiffe_ca.ts`), and — added after the
suite's `cluster` mode found it — `vc.keys-agreement`
(`cluster/cluster_secrets.ts`, the BBS key pair; *Claims and shared secrets*). `common/CLAUDE.md` argues
the store arbitration, the merge and the build claim (*Between nodes the store
is the arbiter*, *One build of a scope in the cluster*). Measured against a real
postgres, two product nodes started together against an empty store:

| Probe | `active-active` | control `cluster.mode=off` |
|---|---|---|
| `/oauth2/jwks` (every kid), with and without 2 request workers each | one set | two sets |
| service Root, process Intermediate, default JOSE Issuing CA | one of each | two when the starts overlap |
| an admin API token minted on one node, used on the other | 200 | 401 |
| a realm created on one node, first used on both at once, 3s later | one JWKS | two |
| twelve concurrent revocations of one CA, alternating nodes | 12 of 12 on both CRLs | 6 of 12 on each |
| SCEP GetCACert on both nodes at once | one RA certificate | two |

**Done — section 2's rate limits, section 5's SCIM and SPNEGO state, and
section 8's operations** (`security.rate-limits`, `scim.challenge-state`,
`spnego.pending`, `ops.change-log-retention`): every limiter door counts in
`sts_cluster_windows` (`common/CLAUDE.md`, *Several nodes: one rate-limit
budget*); SCIM's Digest nonces and HOBA challenges are persisted and a nonce
count or signature is spent through a claim (`scim/CLAUDE.md`, *Several
nodes*); a SPNEGO negotiation is keyed by an id the client carries, or matched
by its MIC, and spent through a claim (`kerberos/CLAUDE.md`); the change log is
trimmed below every reader's reported position (`persistence/CLAUDE.md`, *The
change log is trimmed*). And three that are not capability rows: the OpenBao
seeder's check-and-set and second-stack path (`openbao/CLAUDE.md`),
`global.trustedProxies` with the L4-passthrough requirement, and pool sizing
(`common/CLAUDE.md`).

**Done — section 3, last writer wins** (`store.no-foreign-deletes`,
`directory.concurrent-writes`, `sessions.no-resurrection`): the realm registry
and the settings are saved as deltas against a shadow and delete only what this
node removed; a directory upsert is a three-way merge with the row under `FOR
UPDATE`, and the create doors (LDAP add, SCIM, `/admin-api` users and groups)
claim their names across nodes; an ended session, code or refresh token leaves
a tombstone the upsert cannot overwrite, and two copies of one session merge —
`persistence/CLAUDE.md`, *Several nodes writing one row*. Measured on two
nodes against one postgres (2026-09-14), with a CONTROL build of the same tree
that had the section's fixes reverted: twenty groups each given three members
on each node at once — control active-active kept all six in 2 of 20 (53
members lost), control off 0 of 20 (60 lost); fixed, 20 of 20 in both modes, in
the store and on both nodes. A realm created on node B while node A saved realm
and setting changes in a loop: control lost a realm in 1 of 3 runs active-active
(and 2 of 3 earlier runs with the cluster off); fixed, 10 of 10 in all six runs.
A session revoked on A while B's requests touched it: control left 2 of 8 live
rows in the store active-active; fixed active-active 0 of 8, with the eight
refusals logged (`STS-STORE-0054`). **Explained and fixed on 2026-09-14**: the
same probe with the cluster OFF left 8 of 8 rows live because a minted write
never asked for a flush — nothing called `persistence.mintedChanged()` — so a
revocation's tombstone waited for an unrelated write, and active-active hid it
only because the barrier flushes every writing response. It was not a race:
with no other node touching the session, 4 of 4 stayed live, on one node alone
too, and in single-container dispatch mode 8 of 8 (`persistence/CLAUDE.md`, *A
minted write asks for a flush*). Fixed: 0 of 8 two nodes off, 0 of 4
untouched, 0 of 8 dispatch, 0 of 4 one node. The probe's per-node check
(`/logout` answering 200 with the cookie) measures nothing — treat the session
result as the store rows only.

**Done — section 4, sign-out, and section 6, Shared Signals**
(`ldap.connections-cluster`, `ssf.delivery`): a sign-out writes an instruction
by identity that every other node's socket-holding process acts on, and a
per-node table lists every node's bound connections — reported as instructed,
never closed (`ldap/CLAUDE.md`, *And across NODES*); the certificate sign-in and
the KDC catch up with the cluster before a session or a TGS-REQ — it was the
8443 and 9443 listeners' own handler until both were deleted on 2026-09-16 and
is `GET /tls/sign-in` now
(`tls/CLAUDE.md`, `kerberos/CLAUDE.md`); a session's end is reported once
through a claim (`authn/CLAUDE.md`); a poll on a shared store never writes a
row an acknowledgement deleted, a stream's dead and revived transitions are
reported once and one node probes, and a GNAP proof on the SSF endpoints is
spent across the cluster (`ssf/CLAUDE.md`, *Several nodes*). Measured on two
active-active nodes: an LDAPS bind on one listed on the other 10 of 10 and
closed by a sign-out there 10 of 10 (4–22ms after the answer); with the cluster
off, 0 of 10 and 0 of 10. Refusing active-active with `global.publicBaseUrl`
empty, argued for in `ssf/CLAUDE.md`, is done (`STS-CLUSTER-0026`, *The two
modes*).

**Not done** is exactly the capability rows `/admin/cluster` shows as missing —
the remaining single-use values (section 2).

**The suite runs against a cluster (2026-09-14)**: `--modes=cluster` on either
launcher is two single-process nodes, active-active on one postgres and one
OpenBao, behind an HAProxy in TCP mode, with every job opening a new connection
per request so its requests alternate between the nodes. Not a capability row,
because no node can check it. What it proves, what it does not (UDP 88, per-node
sockets), PROXY protocol v2 from the balancer, and the job that fails
if the alternation stops are in `tests/CLAUDE.md`, *THE `cluster` MODE*.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`ClusterProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

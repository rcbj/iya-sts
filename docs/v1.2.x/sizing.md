---
title: System sizing
nav_order: 15
---

# System sizing

This page gives the memory, disk and CPU an iya-sts deployment needs, from
the number of people, applications, sessions, certificates and audit events
it holds. It gives ranges and orders of magnitude, not exact figures: the
shape of your people (how many attributes and credentials each carries) and
your traffic change the result more than the version does.

It also covers the two services every deployment needs first:
[NTP and DNS](#ntp-and-dns).

Every figure is marked with how it was obtained:

| Mark | Meaning |
|---|---|
| **Measured** | Read from a run of the service. The run is named in [The runs behind the figures](#the-runs-behind-the-figures). |
| **Derived** | Computed from measured figures. The formula is shown. |
| **Estimated** | Not measured. The reason for the number is given. Treat it as a planning figure to confirm on your own data. |

Figures are rounded. At this precision GB and GiB, and MB and MiB, are used
interchangeably.

* TOC
{:toc}

## NTP and DNS

Before sizing anything, make sure of two services that Iya-STS depends on and
does not provide: **accurate time (NTP)** and **reliable name resolution
(DNS)**. Every identity provider depends on both. Without them, sign-ins fail
intermittently, and the errors rarely say that a clock or a name server is
the cause.

They have to be right on every machine that takes part: the hosts Iya-STS runs
on, the database server, the applications that check its tokens, and the
partners and clients it exchanges tokens with.

### Accurate time

Almost everything an identity provider issues or accepts has a start and an
end. When two clocks disagree, a good credential is refused as expired or not
yet valid, or one that should have ended is still accepted.

| What depends on the clock | What goes wrong | How far apart the clocks may be, by default |
|---|---|---|
| Access tokens and ID Tokens | An application refuses a new token, or accepts one that has expired | `oauth2.clockSkewS`, 30 seconds, where Iya-STS reads its own tokens. An application applies its own limit |
| Client assertions and JWT bearer grants | A client cannot authenticate | `oauth2.clientAssertionSkewS`, 60 seconds |
| DPoP proofs | Requests that carry a DPoP-bound token are refused | `oauth2.dpopIatSkewS`, 300 seconds |
| SAML and WS-Federation assertions | The service provider refuses the sign-in | `saml.clockSkewS`, 0 seconds: the validity window is not widened unless you set it |
| Kerberos | No ticket is issued or accepted (`KRB_AP_ERR_SKEW`) | `krb5.clockSkew`, 300 seconds |
| Authenticator app codes (TOTP) | Correct codes are refused | `totp.window`: one 30-second step either way in development mode, and none in product mode |
| Certificates, CRLs and OCSP responses | A certificate or its revocation status is refused, which can stop certificate sign-in | `pki.revocationClockSkewS`, 300 seconds, for revocation. Most checks of a certificate's own dates have no allowance |
| Audit log | Events from different systems appear in the wrong order | None |

What to do:

* **Synchronize every host with NTP**, from at least two independent sources,
  or from your cloud provider's time service. A container uses its host's
  clock, so configure NTP on the host and not in the container.
* **Use the same time sources everywhere**, the database server included. In a
  cluster, leases and scheduled jobs go by the database's clock. A node more
  than five seconds away from it logs `STS-SCHED-0022`.
* **Monitor the offset** and alert well before it reaches a second. Check it
  after a virtual machine is resumed, restored or moved.
* **Do not raise a clock allowance to hide a wrong clock.** It also lengthens
  the time that an expired or stolen credential is accepted.

### Reliable name resolution

Applications find Iya-STS by its name, and that name is part of its issuer
identifier, its certificate and its redirect addresses. Iya-STS looks up names
too, to reach the systems it works with.

| Who looks up the name | What fails when the lookup does |
|---|---|
| Browsers and applications, for Iya-STS | Every sign-in, and every token, key set and metadata request |
| Browsers, for passkeys | Passkeys belong to a domain name and do not work with an IP address |
| Kerberos clients, for services | A different or missing canonical name asks for a ticket for the wrong service |
| Iya-STS, for its database and secret store | The service cannot start, or loses its store while running |
| Iya-STS, for federation partners and clients | Partner sign-ins, key sets fetched from a client's address, logout notices and Shared Signals |
| Iya-STS, for certificate revocation (CRL and OCSP) | Certificate sign-in, where a verified revocation status is required |
| Iya-STS, for its mail relay and log destinations | Emailed codes and links, and exported audit events |

What to do:

* **Run at least two name servers**, in different failure domains, and make
  them reachable from inside the containers as well as from the hosts.
* **Keep the service's name stable.** Changing it changes the issuer, and ends
  the use of every passkey registered under the old name.
* **Make internal and external answers agree in intent.** If a name has a
  different address inside your network, that address must lead to the same
  service and present a certificate for the same name. In product mode, a
  partner's name that resolves to an internal address is refused unless you
  allow it ([Communication inventory](communications.md)).
* **Lower a record's TTL before you move a service**, and move it only after
  the old TTL has passed.
* **Protect the zone.** Whoever controls the DNS records of the service's name
  can redirect its users and may be able to obtain a certificate for it.
  Restrict who can change them, and consider DNSSEC and CAA records.
* **Monitor failures and response times** of lookups from the hosts that run
  Iya-STS.

### Check both

On each host:

```bash
timedatectl                        # "System clock synchronized: yes"
chronyc tracking                   # the offset, where chrony is used
getent hosts idp.example.com       # the address of Iya-STS
```

Then from inside the container, whose name servers can differ from the host's.
Use the names of your own database and partners:

```bash
docker exec sts date -u
docker exec sts getent hosts db.example.com
```

If sign-ins fail for some people or on some nodes only, check these two
before anything else.

## The runs behind the figures

| Run | What it was |
|---|---|
| **The large directory** | One node in product mode on PostgreSQL, with six request workers, grown to 50.2 million directory entries. The first 10 million people were added over LDAP, the rest with the [bulk import](bulk-import.md). Each person was a minimal `inetOrgPerson`: six attributes, no credentials, no group memberships. |
| **The session soak** | The same directory with one million people signed in at once, through the OpenID Connect code flow with PKCE, each holding a refresh token that was rotated before it expired. The node ran four request workers. It held the million sessions for about six hours with no failed request and no restart. |
| **The test suite** | The full test suite on CI runners of 4 vCPU and 16 GB, in each of its modes: `memory` (one process, no database), `single-node` (one node with three request workers and one surface worker, on PostgreSQL) and `cluster` (two such nodes on one PostgreSQL). The directory is small (tens to thousands of entries), but there are many realms and continuous traffic across every protocol. |
| **Small cloud nodes** | AWS Fargate tasks of 0.5 vCPU / 1 GB, 2 vCPU / 4 GB and 2 vCPU / 8 GB, running the test suite against the service. |
| **The door comparison** | 5,000 people, 50 groups and 5,000 memberships, added one request at a time through SCIM, LDAP and the management API. |

## The inputs

Count these for your deployment. The worksheet below uses the letters in
the first column.

| | Input | Where it is stored | What it costs |
|---|---|---|---|
| P | **People** (directory entries) | `sts_ldap_entries`, one row each | Disk, always. Memory only where the whole directory is held in each process (see [Memory](#memory)). |
| G | **Groups**, and their memberships | `sts_ldap_entries`, one row per group, every member's DN inside it | Disk. A group with many members is one large row. |
| A | **Applications** (clients, relying parties, service providers) | `sts_ldap_entries` under `ou=applications` | Disk, a few KB each. A small per-realm cache of the most used ones. |
| D | **Devices** | `sts_ldap_entries`, one row each | Like a person. |
| R | **Trust realms** | `sts_realms`, `sts_keys`, and stores of their own in every process | Memory per process, and keys and certificates on disk. |
| C | **Certificates issued** (TLS client, signing key pairs, enrolled leaves) | The holder's entry, and the issuing realm's certificate register in `sts_keys` | Disk, and memory: a realm's register is one record, read into every process. |
| S | **Live sessions** | `sts_minted` (sealed) and `sts_sessions` (the searchable index) | Disk, and memory in each process that serves them. |
| T | **Live tokens**: refresh tokens, refresh families, grants, revoked token ids | `sts_minted` | Disk, and memory. Rotation keeps each spent refresh token's id until that token would have expired. |
| K | **Consents** and **credentials**: passkeys, TOTP secrets, recovery codes | Attributes on the person's entry | Disk; they make a person's row larger. |
| V | **Verifiable credentials issued** | `sts_minted`, a few rows each | Disk. |
| E | **Audit events** per day | `sts_audit`, one row each | Disk. The database keeps at least the last thirty days. |
| L | **Sign-ins** per day | `sts_audit`, and the risk tables `sts_risk_*` | Disk, through the audit rows and the risk history each sign-in writes. |

Three settings must be raised before a large deployment, because their
defaults are sized for a test install:

* `ldap.maxEntries` (2,000): the directory's ceiling, counted over people,
  devices, groups and applications. Set it above P + D + G + A.
* `authn.maxSessions` (100,000 per realm, at most 10 million): set it above
  the peak of S in each realm.
* `oauth2.maxRefreshTokenFamilies` (2,000 per realm, at most 1 million):
  where refresh tokens rotate, set it above the number of people holding a
  live refresh token. **One million is the ceiling per realm.** A larger
  population with rotating refresh tokens needs several realms.

`oauth2.maxRevokedJtis` (100,000 per realm, at most 10 million) is the fourth
to check where refresh tokens rotate: see
[Sessions and tokens on disk](#sessions-and-tokens-on-disk).

## Memory

### How memory is laid out

A node is **one process**, the front, that holds every listener, and
`workers.requestCount` **request workers** and `workers.surfaceCount`
**surface workers**, which are threads of that process. Each of the three
kinds is an **isolate**: a heap of its own, which holds its own copy of the
code, the caches and the per-realm stores. So a node's memory grows first
with the number of isolates, `1 + workers.requestCount + workers.surfaceCount`.

`workers.heapLimitMb` (0, derive) sets each isolate's heap limit from the
container's memory limit:

```
heap per isolate = (container limit − 15 %, at least 256 MB)
                   ÷ (1 + requestCount + surfaceCount) − 48 MB
                   (never less than 192 MB)
```

An isolate that reaches its limit is replaced (`STS-WORKER-0046`). A node
whose container is too small for its isolates is killed by the kernel
instead, usually at a restart, when every isolate restores its state at once.

### Where the directory is held

`ldap.workerDirectory` decides whether memory grows with the number of
people.

* **`postgres-lru`** (what `auto`, the default, chooses on PostgreSQL with a
  single cell): each process holds a **window** of at most
  `ldap.workerCacheEntries` people and devices (10,000) and reads the rest
  from the database. **Memory does not grow with the directory.**
* **`memory`** (what `auto` chooses with `memory` or `ldif` persistence, on
  MariaDB, and in a deployment of several [cells](cells.md)): **every process
  holds every entry**. Memory grows with P × the number of isolates.

| Figure | Value | Basis |
|---|---|---|
| A person or device held in memory | about 2.5 KB per isolate | **Measured**: 20,000 people cost the front process 47 MB more heap with the whole directory than with the window (2.35 KB each). |
| The window at its default | about 25 MB per isolate | **Derived**: 10,000 entries × 2.5 KB. |
| The window at its maximum (1,000,000) | about 2.5 GB per isolate | **Derived**, the same way. |
| The whole directory, 1 million people, five isolates | about 12.5 GB | **Derived**: 1,000,000 × 2.5 KB × 5. This is why the window is the default where it can work. |
| Live heap after a full collection, windowed, 3.1–3.2 million people | front 214–222 MB, each request worker 173–185 MB | **Measured** (the large directory). The figures did not move between the two directory sizes. |
| The container at 50.2 million entries, six request workers, idle | 0.8–1.2 GB | **Measured** (the large directory). |
| The container at 10 million entries under an LDAP add load, six request workers | 3.6–4.3 GB | **Measured** (the large directory). |

### A process at start, and under load

| Figure | Value | Basis |
|---|---|---|
| A front process alone, no workers, nothing loaded | about 120 MB resident | **Measured**, a cold start in memory mode with an empty directory. |
| A front process alone, under the test suite | 560 MB peak | **Measured** (small cloud nodes, 1 GB task). |
| A front and one request worker, under the test suite | 680 MB peak | **Measured** (small cloud nodes, 1 GB task). |
| Starting one worker | adds 190–390 MB to the process | **Measured**: the service logs this for its first worker at every start (the test suite, every mode). |
| One isolate's heap, windowed, under the test suite | 195–265 MB median | **Measured** (the test suite, `single-node` and `cluster`). |
| A node of five isolates under the test suite | median 4.9 GB, peak 5.5 GB | **Measured** (the test suite, `single-node`). |
| Each node of a two-node cluster under the test suite | median 3.7–3.8 GB, peak 4.5–4.7 GB | **Measured** (the test suite, `cluster`). |
| One process, no workers, no database, under the test suite | median 1.6 GB, peak 2.2 GB | **Measured** (the test suite, `memory`). |
| Each trust realm | about 440 KB per isolate | **Measured**, a probe of one front process. |

The test suite is a heavier mix than most deployments: it creates and removes
many realms, and exercises every protocol, cache and replay store. Its figures
are a fair ceiling for a node with a small directory. The planning figure that
follows from them is **0.75–1.1 GB per isolate**, and 1 GB to plan with, for a
node with a busy small-to-medium deployment (**Derived**: 3.7–5.5 GB ÷ 5
isolates).

### Sessions and tokens in memory

| Figure | Value | Basis |
|---|---|---|
| One million live sessions, each with a rotating refresh token, about 5 million revoked token ids held, four request workers | 7.5–7.8 GB for the container | **Measured** (the session soak). |
| The cost of a live session with its refresh token | about 6–7 GB per million on one node | **Derived**: 7.5–7.8 GB under the soak, less 0.8–1.2 GB for the same directory with no sessions (measured with six request workers). It includes the caches the load warmed, so it is an upper figure. |

The token stores that grow with the population (refresh tokens, grants,
families, account sets) are loaded on demand rather than restored whole at
start, so start-up does not grow with them. The revoked-token register keeps
only keys in memory.

### Caches and their worst case

Every cache and replay store has a maximum; [Caches](caches.md) lists each
one with its bound, and **Monitoring → Caches** shows the current size of
each against it. Most are small and bounded by entry count: a few hundred to
a few thousand entries of under a kilobyte, so a few MB per isolate in all
(**Estimated** from the bounds on that page). The ones worth sizing are:

| Cache | Bound | Worst case | Basis |
|---|---|---|---|
| The directory window | `ldap.workerCacheEntries` (10,000) | 25 MB per isolate | **Derived**, above |
| Fetched CRLs, OCSP answers and issuer certificates | `pki.revocationCrlCacheEntries` (256), shared | 256 × the largest CRL you rely on. A CRL with 100,000 revoked entries is about 4 MB, so 1 GB per isolate in the worst case | **Estimated**: a revoked entry in a CRL is about 40 bytes of DER |
| Sessions | `authn.maxSessions` per realm | see [Sessions and tokens in memory](#sessions-and-tokens-in-memory) | **Derived** |
| Refresh families, revoked token ids | `oauth2.maxRefreshTokenFamilies`, `oauth2.maxRevokedJtis` per realm | the same | **Derived** |

### A realm's certificate register

Each realm's certificate authority is one sealed record in `sts_keys`: its
issuing authorities, every certificate they recorded, and each authority's
revocation list. Every process holds it in memory, because the OCSP responder
and the revocation check read it synchronously. It is about 0.5 MB for a realm
with only its authorities (**Derived**: `sts_keys` held 12 MB for about twenty
realms in the large directory). It grows with every certificate the realm
issues: **Estimated** at 1–3 KB per classical certificate and 6–10 KB per
post-quantum (ML-DSA) certificate, per isolate, from the size of the
certificate in DER plus its register record. **No run issued more than a few
thousand certificates in one realm.** Measure before you issue more than
about 100,000 certificates from one realm.

### The database's memory

The compose stack starts PostgreSQL with `shared_buffers` at 2 GB
(`STS_POSTGRES_SHARED_BUFFERS`; see
[the database's settings](docker-compose.md#the-databases-settings)).

| Figure | Value | Basis |
|---|---|---|
| The directory's indexes | about 0.8 GB per million people | **Measured**: 2.26 GB of indexes on `sts_ldap_entries` at 2.93 million entries |
| An LDAP `uid` search at 50.2 million entries, `shared_buffers` 2 GB | 7–10 ms | **Measured** (the large directory). The host's page cache was much larger than `shared_buffers`. |
| PostgreSQL's container under the test suite | median 1.1–1.4 GB, peak 1.6–1.9 GB | **Measured** (the test suite) |

Size the database host so that **the directory's indexes, plus the live
sessions' rows, fit in memory**: `shared_buffers` at about a quarter of the
host's memory, and the rest left to the operating system's page cache, which
PostgreSQL also reads through. That is the usual PostgreSQL guidance, and it
fits what was measured: lookups stayed fast at 50 million entries because the
hot pages were cached somewhere. On a managed database (Amazon RDS, Cloud
SQL, Azure Database for PostgreSQL) the provider's defaults already size
`shared_buffers` from the instance's memory.

Each process opens up to `persistence.poolSize` connections (0: twice the
node's request workers, at least four) plus two. A node of five isolates with
four request workers opens up to 5 × (8 + 2) = 50. Set `max_connections`
above the sum over all nodes.

## Disk

### The directory

| Directory | `sts_ldap_entries`, with its indexes | The whole database | Basis |
|---|---|---|---|
| 1.03 million entries | 2.8 GB | — | **Measured** |
| 1.2 million entries | — | 4.1 GB | **Measured** |
| 2.93 million entries | 8.4 GB (5.8 GB rows, 0.3 GB overflow, 2.3 GB indexes) | — | **Measured** |
| 10 million entries | 24 GB | 28 GB | **Measured** |
| 50.2 million entries | 111 GB | 114 GB | **Measured** |

**Per million minimal people, that is 2.2–2.9 GB** in the directory table and
**2.3–3.4 GB** in the whole database (**Derived**: the rows above, divided by
the entry counts). The lower figures are for people added by the bulk import:
the last 40 million added 86 GB, 2.15 GB per million. The higher figures are
for people added over LDAP one at a time, which also writes change-log rows and
counters. Early in the run, before two of the directory's indexes were made
partial, the database grew by up to 4.3 GB per million.

**Real people are larger.** The people in the large directory had six
attributes and nothing else. A person with a full profile, group memberships,
a passkey or two, a TOTP secret, recovery codes and consents carries more:
every value is sealed (encrypted and encoded), which adds a third or more to it.
**Estimated: 4–8 KB per person, so 4–8 GB per million**, from the attribute
sizes below added to the measured minimal row.

| What a person carries | Each | Basis |
|---|---|---|
| A passkey (ES256 or RS256) | 0.5–1 KB | **Estimated**: credential id, public key, counters and metadata, sealed |
| A passkey with an ML-DSA key | 2–4 KB | **Estimated**: the public key alone is 1.3–2 KB |
| A TOTP secret, recovery codes | 0.2–1 KB | **Estimated** |
| A consent | 0.2–0.5 KB | **Estimated** |
| A certificate issued to the person (also in the register) | 1.5–3 KB classical, 7–10 KB ML-DSA | **Estimated** from DER sizes |
| A group membership | 0.1 KB on the group's row | **Estimated**: one DN, sealed |

**Groups, applications, devices and realms:**

| | Each | Basis |
|---|---|---|
| A group | 1 KB, plus 0.1 KB per member | **Estimated**. A group of 100,000 members is a row of about 10 MB, read and written whole. |
| An application | 3–20 KB, more with registered certificates and key sets | **Estimated**. 10,000 applications are well under 1 GB. |
| A device | about the size of a person, 2.5–4 KB | **Estimated** by analogy: a device is an entry beside people in the same table and window |
| A realm | about 0.5 MB in `sts_keys`, plus its own entries | **Derived**, above |

### Sessions and tokens on disk

The rows of `sts_minted` averaged **2.8 KB each, with their indexes and
overflow** (**Measured**: 296 MB for 107,000 rows in the large directory).

| | Each | Basis |
|---|---|---|
| A live session alone | 3–6 KB | **Derived**: one sealed row in `sts_minted` (2.8 KB) and one index row in `sts_sessions`, which carries nine indexes |
| A live session with an OAuth 2.0 grant and a refresh token | 10–20 KB | **Derived**: 2.8 KB × 4–6 rows (the session, its index row, the grant, the refresh token, its family, and tokens issued from it). The row count is **estimated**. |
| A revoked token id, kept until the token expires | 0.3–1 KB | **Estimated** |
| A verifiable credential issued | 5–10 KB | **Derived**: 2.8 KB × 2–3 rows (the credential, its subject index, its status entry); the row count is **estimated** |

**With rotating refresh tokens, the revoked ids multiply.** Each refresh
keeps the spent token's id until the spent token's own expiry, so the number
held is about `people with a live refresh token × refreshes during one
refresh-token lifetime`. In the session soak, a million people refreshing
every 9.6 hours with a two-day refresh lifetime held about 5 million.
A 30-day lifetime would have held about 75 million, past the setting's
10 million ceiling. Keep the refresh-token lifetime short where tokens
rotate often.

Expired rows are removed in batches by the `persistence.minted-expiry-purge`
job, so this part of the database follows the number of LIVE sessions and
tokens, not the number ever issued.

### The audit log

The database keeps **every event of the last thirty days in each realm**, and
at least the newest 1,000, whatever `audit.maxEvents` says; `audit.maxEvents`
(5,000) bounds what the console page shows and lets retention remove older
rows beyond that. So the audit table holds **at least thirty days of events**.
Each credential accepted, session started or ended, directory operation,
console and API action, and protocol call is an event.

| | Value | Basis |
|---|---|---|
| An audit row | 1–2 KB | **Estimated**: a sealed JSON event of a few hundred bytes plus the encryption's overhead and two indexes |
| Per million events | 1–2 GB | **Derived** from the row size |
| Events per interactive sign-in | 3–8 | **Estimated**: the authorization request, the credential accepted, the session started, the code and the token issued, and any second factor |
| Thirty days at 100,000 sign-ins a day | about 9–48 GB | **Derived**: 100,000 × 30 × 3–8 × 1–2 KB |

The risk tables add a row per sign-in assessment, kept
`risk.assessmentRetentionDays` (90), and a row per refused password, kept
`risk.failureRetentionDays` (30). **Estimated** at 0.5–1 KB each, so
100,000 sign-ins a day keep about 4.5–9 GB of assessments.

An [audit export](audit-export.md) destination copies events to another
system; it does not shrink the table.

### The rest of the database

| | Value | Basis |
|---|---|---|
| The change log, `sts_changes` | 0.7 GB under a sustained LDAP add load; it is trimmed continuously, so its size follows the write rate, not the population | **Measured** (the large directory) |
| Reports | up to `report.asyncMaxBytes` (32 MB) for each finished report kept | Setting |
| Risk datasets | up to the uploaded size (at most 2 GB a file), per version kept | Setting |
| Cluster coordination tables | a few MB | **Measured** |
| Room for vacuum and bloat | 20–30 % above the live data | **Estimated**, ordinary PostgreSQL practice |

### WAL

The compose stack sets `max_wal_size` to 8 GB, so the WAL directory can reach
about 8 GB between checkpoints, more briefly under a bulk load. **Reserve
10–16 GB for it** on the database volume (**Estimated** from the setting).
If you archive WAL for point-in-time recovery, the archive grows with the
write rate. Plan on 10–20 KB of WAL per person added over LDAP or SCIM and a
few KB per sign-in (**Estimated**: the row, about a dozen index entries, the
change-log and counter rows, and full-page images after each checkpoint; two
of the directory's indexes alone once cost 1.1 KB of WAL per person added,
**Measured**, before they were made partial).

### Backups

A custom-format `pg_dump` (`pg_dump -Fc`) of the store:

| Directory | Dump | Ratio to the database | Basis |
|---|---|---|---|
| 1.2 million entries | 1.2 GB | 29 % | **Measured** |
| 10.2 million entries | 8.2 GB | 29 % | **Measured** |
| 50.2 million entries | 39 GB | 34 % | **Measured** |

**About 0.8–1 GB per million people, or a third of the database.** A backup
is useless without the key-encryption key the rows were sealed under, so keep
the key store's backup (OpenBao's volumes, or your KMS key) beside each one.
How many to keep is your recovery policy; the AWS deployment keeps 14 days of
automated backups. Fourteen daily dumps of a 114 GB database are about
14 × 39 GB ≈ 550 GB (**Derived**). Storage snapshots are incremental, so they
cost less after the first.

### The images and the logs

| | Value | Basis |
|---|---|---|
| The service image | about 0.5 GB | **Measured** |
| PostgreSQL and OpenBao images | about 0.5 GB and 0.2 GB | **Measured** |
| The service log at `info`, under continuous traffic | about 20 MB an hour | **Measured**: the test suite's `single-node` mode wrote 56 MB in about three hours |
| The service log at `debug` | many times that: every function entry and exit | — |
| A temporary directory for reports and risk uploads | 10 GB | The AWS deployment's temporary volume, which reports stage in |

The service does not rotate its own log. Your container runtime's log
retention decides how much of it is kept.

## CPU and processes

| Figure | Value | Basis |
|---|---|---|
| LDAP adds, one client, one at a time | about 30 a second | **Measured** (the door comparison) |
| LDAP adds, 16 clients, six request workers | 175–186 a second, about 335 after the database settings now in the compose stack | **Measured** (the large directory) |
| LDAP adds, 16 clients, two request workers | 47–55 a second | **Measured** (the large directory) |
| Bulk import, one process | 2,927 people a second on average over 40 million: about 4,000 a second at first, about 2,000 a second near 50 million | **Measured** (the large directory) |
| Bulk import, four processes at once | about 2.5 times one | **Measured** (the large directory) |
| Interactive sign-ins (code flow with PKCE and a password), four request workers | 11–18 a second, p95 about 1.5 s, in the runs before the soak; 7 a second average over the soak's ramp, p50 0.84 s, p95 1.6 s | **Measured** (the session soak) |
| CPU used during the sign-in load | about 3.6 cores | **Measured** (the session soak) |
| Refresh-token grants, one million sessions held | 23–37 a second sustained (the load's own rate, not a ceiling), p95 100–220 ms | **Measured** (the session soak) |
| One password hash (scrypt) at the default cost | about 70 ms of one core | **Measured** (the session soak) |
| Password checks one core can do | about 14 a second | **Derived**: 1,000 ms ÷ 70 ms |

**Password hashing is the main CPU cost of a sign-in.** It runs on a thread
pool, not on the isolates (`UV_THREADPOOL_SIZE`, 32 in the compose stack), so
a node needs cores for it beyond its isolates. Post-quantum signing runs on
the same pool.

**Run no more isolates than vCPUs + 1.** The front mostly moves requests to
the workers; a worker beyond one per vCPU adds its memory and no parallelism.
Two to six request workers per node is the measured range; six was used for
the large directory.

**Start-up:**

| | Value | Basis |
|---|---|---|
| 50.2 million entries, six request workers | 14 s to serving | **Measured** (the large directory) |
| About 2 million live session and token rows, four request workers | 12 s to listening, 16 s until every worker served | **Measured** (the session soak, during its ramp) |
| A small directory, three request workers and one surface worker, 4 vCPU | 13 s to listening | **Measured** (the test suite) |

Start-up does not grow with the directory or the number of live tokens.

## A sizing worksheet

Fill in your counts (the letters are from [The inputs](#the-inputs)). The
constants are the planning figures above; use the higher end where you are
unsure.

**Database data:**

```
directory  = P × 5 KB  + D × 3 KB  + G × 1 KB + (memberships × 0.1 KB)
           + A × 10 KB + C × 3 KB (10 KB if post-quantum)
sessions   = S × 15 KB                        (with refresh tokens; 5 KB without)
revoked    = refreshing people × refreshes per refresh lifetime × 0.5 KB
audit      = E × 30 days × 1.5 KB              (E: events a day)
risk       = L × 90 days × 0.75 KB             (L: sign-ins a day)
realms     = R × 0.5 MB
data       = directory + sessions + revoked + audit + risk + realms + 1 GB
```

Use 3 KB instead of 5 KB per person if your people carry little more than a
name and an address (the measured figure).

**Database volume:**

```
volume     = data × 1.3 + 16 GB of WAL      (plus a WAL archive, if you keep one)
backups    = data × 0.35 × the number of dumps you keep
```

**Database host memory:** at least `P × 0.8 KB` (the directory's indexes) +
`S × 15 KB` (the live sessions' rows), and `shared_buffers` at a quarter of
it. Never less than 4 GB.

**Each service node:**

```
isolates   = 1 + workers.requestCount + workers.surfaceCount   (≤ vCPUs + 1)
memory     = isolates × 1 GB
           + sessions served by this node × 6.5 KB
           + isolates × R × 0.5 MB
           + isolates × P × 2.5 KB          (only where the whole directory is held)
container  = memory ÷ 0.85                   (the 15 % the heap derivation leaves)
```

**Nodes:** enough for the peak sign-in rate at about 3 interactive sign-ins a
second per request worker (**Derived**: 11–18 a second on four workers is
2.75–4.5 each), and at least two for availability.

## Size tiers

These are **Estimated** from the worksheet and rounded up to ordinary instance
sizes. People are taken at 3–6 KB each and live sessions at 15 KB. **The data
and volume columns leave out the audit log and the risk history**, which
follow your sign-in rate rather than your population: add them from the
worksheet.

| Tier | People | Live sessions | Service nodes | Database host | `shared_buffers` | Directory and session data | Database volume, before audit |
|---|---|---|---|---|---|---|---|
| Small | 10,000 | 2,000 | 1–2 × 2 vCPU / 4 GB, two request workers | 2 vCPU / 4 GB | 1 GB | under 0.1 GB | 20–50 GB, mostly WAL |
| Medium | 1 million | 100,000 | 2–3 × 4 vCPU / 8 GB, three request workers | 4 vCPU / 16 GB | 4 GB | 5–8 GB | 30–50 GB |
| Large | 10 million | 1 million | 3 × 8 vCPU / 16 GB, six request workers | 8 vCPU / 32–64 GB | 8–16 GB | 45–75 GB | 75–120 GB |
| Very large | 50 million | 2 million | 3–4 × 8 vCPU / 16–32 GB, six request workers | 16 vCPU / 128 GB | 32 GB | 180–330 GB | 250–450 GB |
| Extreme | 200 million | 5 million | 4–6 × 8–16 vCPU / 32 GB, six request workers | 32 vCPU / 256–384 GB | 64 GB | 0.7–1.3 TB | 0.9–1.7 TB |

The database host column follows the rule above: the directory's indexes
(0.8 KB a person) and the live sessions' rows in memory. It is the
conservative choice. The large directory answered quickly at 50 million
entries with `shared_buffers` at 2 GB, but it had no sessions and a large page
cache behind it.

The largest directory run was 50.2 million entries. **The 200 million tier is
an extrapolation**: the per-person cost was flat from 10 to 50 million, and
nothing in the read path walks the whole directory, but it has not been run.

## Worked examples

The three deployments below are **invented**, to show the worksheet in use.

### A company of 5,000 employees with 50 applications

5,000 people, 200 groups averaging 50 members, 50 applications, one realm, 2,000
live sessions with refresh tokens, 10,000 sign-ins a day, 50,000 audit events a
day, no certificates.

```
directory = 5,000 × 5 KB + 200 × 1 KB + 10,000 × 0.1 KB + 50 × 10 KB ≈ 27 MB
sessions  = 2,000 × 15 KB                                           ≈ 30 MB
audit     = 50,000 × 30 × 1.5 KB                                    ≈ 2.3 GB
risk      = 10,000 × 90 × 0.75 KB                                   ≈ 0.7 GB
data      ≈ 4 GB;  volume ≈ 4 × 1.3 + 16 ≈ 21 GB
```

One node of 2 vCPU / 4 GB with two request workers (three isolates, about
3 GB) answers this, and a second node gives availability. A database host of
2 vCPU / 4 GB with a 20–50 GB volume. The audit log is most of the data; the
directory is a rounding error.

### A million customers

1 million people with a passkey each, 100,000 live sessions with refresh tokens,
200 applications, two realms, 200,000 sign-ins a day, 1.2 million audit events a
day.

```
directory = 1,000,000 × 5 KB + 200 × 10 KB                ≈ 5 GB
sessions  = 100,000 × 15 KB                               ≈ 1.5 GB
audit     = 1,200,000 × 30 × 1.5 KB                       ≈ 54 GB
risk      = 200,000 × 90 × 0.75 KB                        ≈ 13.5 GB
data      ≈ 75 GB;  volume ≈ 75 × 1.3 + 16 ≈ 115 GB
backups   ≈ 75 × 0.35 ≈ 26 GB a dump
```

The peak sign-in rate is perhaps ten times the daily average, about 25 a
second: two or three nodes of 4 vCPU / 8 GB with three request workers each
(about 4 GB for the isolates, plus 0.7 GB for the sessions on a node). A
database host of 4–8 vCPU / 16–32 GB, holding the directory's 0.8 GB of
indexes and the sessions' 1.5 GB easily. Most of the disk is the audit log's
thirty days.

### Fifty million consumer identities on three nodes

50 million people at the measured minimal size plus a passkey for a fifth of
them, 2 million live sessions with refresh tokens spread over three nodes, 20
realms, 2 million sign-ins a day, 12 million audit events a day.

```
directory = 50,000,000 × 3 KB + 10,000,000 × 1 KB            ≈ 160 GB
sessions  = 2,000,000 × 15 KB                                ≈ 30 GB
audit     = 12,000,000 × 30 × 1.5 KB                         ≈ 540 GB
risk      = 2,000,000 × 90 × 0.75 KB                         ≈ 135 GB
data      ≈ 870 GB;  volume ≈ 870 × 1.3 + 16 ≈ 1.15 TB
backups   ≈ 870 × 0.35 ≈ 300 GB a dump
```

Each node serves about 670,000 sessions: seven isolates (the front and six
request workers) at 1 GB, plus 670,000 × 6.5 KB ≈ 4.4 GB, plus 20 realms ×
0.5 MB × 7, is about 11.5 GB, and 13.5 GB as a container limit; so nodes of
8 vCPU / 16 GB. The
database host needs the directory's indexes (about 40 GB) and the sessions'
rows (30 GB) in memory: 16 vCPU / 128 GB, `shared_buffers` 32 GB. Here too the
audit log is the largest item; an operator who exports audit events and does
not need thirty days in the database cannot shorten that window, so the volume
must carry it. The measured large directory, with no audit log and no
sessions, was 114 GB at this population.

## Clusters and availability

**What is per node and what is shared.** Every node holds its own isolates,
caches, per-realm stores and directory window, and serves on its own; the
database is the only thing nodes share
([How the cluster works](cluster-concepts.md)).
So:

* **An extra node costs one node's memory and CPU**, its connections
  (`isolates × (persistence.poolSize + 2)`), and a heartbeat and change-log
  reader on the database. It does not add to the database's data.
* **The database is sized once**, for the whole deployment, and is the part
  that grows with the population.
* **Sessions are rows in the shared store**, and any node serves any of
  them. Their memory was measured on one node only (see below). Plan the
  worksheet's memory per session on each node for the sessions that node
  serves; where a balancer spreads every person over every node, plan it for
  all of them on each node.
* **Periodic jobs run once**, on one node, so they do not multiply with nodes.
* **The caches multiply** with nodes and isolates, and so does the
  per-address request ceiling (`security.requestsPerAddressPerMinute`) — see
  [Availability and resource limits](availability.md).

For availability, run at least two nodes in different zones, and a database
with a standby; the [AWS deployment](aws-cluster.md) runs three nodes, one per
zone, and a primary with a same-region replica. Size each node to carry the
load of the one that fails: with three nodes, each needs room for half the
peak, not a third.

**Several regions** ([cells](cells.md)) give each region a database of its
own, holding the people homed there. With cells, `ldap.workerDirectory=auto`
holds the **whole directory in every process**, so a cell's node memory grows
with the people of that cell at 2.5 KB × isolates per person. Size cell nodes
with the last term of the node formula.

## Development mode and product mode

* **Development mode** (the default) with `persistence.mode=memory` keeps
  everything in the process and writes nothing to disk. The directory is held
  whole, `ldap.maxEntries` defaults to 2,000, and a restart forgets all of it.
  Size it at about 1 GB per isolate plus 2.5 KB per person in each isolate.
* **Product mode** on PostgreSQL persists everything the service issues as well
  as the directory: sessions, tokens, flows, the audit log, the certificate
  authority, the signing keys. The disk figures on this page are for product
  mode. Development mode on PostgreSQL persists the directory and the
  configuration but not what it issues, so it needs only the directory's
  share of the disk.

## What was not measured

* **People with realistic attributes and credentials** at scale. Every large
  run used minimal entries; the 4–8 KB per person is estimated.
* **The audit table and the risk tables at volume.** Their per-row sizes are
  estimated.
* **Database growth per live session.** The session soak measured the node's
  memory, not the database; the 10–20 KB per session is derived from the
  average row size and an estimated row count.
* **Many certificates in one realm**: the register is held whole in every
  process, and no run issued more than a few thousand.
* **Large groups**: a group is one row with every member in it, and no run had
  a group of more than a few thousand members.
* **Sessions spread over several nodes**: the session soak ran on one node.
* **A directory of 200 million**: the largest run was 50.2 million.
* **Peak throughput**: the sign-in and refresh rates above are what the load
  asked for and got, on one node. No run looked for the ceiling of a cluster.
* **MariaDB**: every figure here is for PostgreSQL.

## Related

* [Availability and resource limits](availability.md)
* [Caches](caches.md)
* [Persistence](persistence.md)
* [PostgreSQL schema](postgres-schema.md)
* [Bulk directory import](bulk-import.md)
* [How the cluster works](cluster-concepts.md)
* [A cluster in AWS](aws-cluster.md)
* [Configuration](configuration.md)

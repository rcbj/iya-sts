---
title: Dependencies, limits and timeouts
nav_order: 15
---

# What iya-sts connects to, and how it behaves when a dependency is slow, full or down

This page is for operators who size, monitor and run a product deployment. For
every system iya-sts connects to, it says how many connections the service
opens, what happens at that limit, how long it waits, whether it tries again,
and what a caller sees when the system is down. It satisfies ASVS 5.0.0 13.1.2
(connection limits, and behaviour at the limit) and 13.1.3 (timeouts, retries
and fail-open or fail-closed behaviour, per dependency).

Defaults are the same in product and development mode unless a row says
otherwise. Where a limit is fixed in the code rather than a setting, the row
says "fixed" and names the file. Error codes are in [Error codes](error-codes.md).
They are recorded in the audit log and the service log, and never sent to a
client.

## The overall rule

**Every outbound call has a timeout. A request a person or client is waiting on
does not retry a failed call: it fails, or carries on without the answer, at
once.** Work that has to be delivered is written down first and delivered in
the background, and only that background work retries, with a growing wait:

* the scheduler's jobs (see [Cluster concepts](cluster-concepts.md));
* the mail outbox (`mail.deliver`);
* the shared delivery queue for back-channel logout, CIBA notifications,
  Provider Commands and deliveries between cells;
* Shared Signals push and polling;
* the outbound SCIM client;
* audit export (`audit.export`);
* the database write-behind flush.

Two of these retries run on a timer of their own rather than as a scheduler
job, and that is deliberate: each is a retry delay inside one operation,
which the scheduler rule leaves out. The write-behind flush is retried from
1 s, doubling to 30 s, only while a write is failing, and what it writes is
the process's own unsaved state, which no job on another node could reach.
A delivery in the shared queue is retried at its own due time, with the
queue's sweep job as the net for a process that stops. Both are recorded as
retry delays in `tests/no_periodic_timers.js`.

A dependency the service cannot start without (the database, the
key-encryption key) stops the start. A dependency it can run without is
reported and the request fails closed, except where a row below says the
service fails open, and why.

**Exceptions to "no retry in a request".** Each is bounded, and none waits
long:

| Where | What is repeated | Bound |
|---|---|---|
| A database transaction that meets a deadlock or a serialization failure (PostgreSQL `40P01`, `40001`; MariaDB `1213`, `1205`) | The transaction | 3 more attempts, each after a random pause of about 10 to 130 ms (`persistence/persistence_postgres.js`, `DEADLOCK_RETRIES`). MariaDB's portable stores allow up to 8 (`persistence/store_portable.js`) |
| The listener process handing a request to a request worker, when the connection to the worker fails before any answer | The hand-off, once, on a new connection to the same worker | Once (`common/request_pool.js`) |
| A FAPI request to a federation partner answered `use_dpop_nonce` | The request, with the nonce | Once, as RFC 9449 section 8 requires (`federation/fapi_client.ts`) |
| A Claims Provider answering `401` while an ID Token or UserInfo answer is built | The call, after a token refresh | Once (`oauth-oidc/claims_providers.ts`) |
| A transmitter answering `401` to this service's Shared Signals receiver | The call, with a new token | Once (`ssf/ssf_transmitters.ts`) |
| An administrator's **Send event** on a Shared Signals stream | The push | `ssf.pushRetries` times, 0 by default |
| A call to another cell that cannot connect or times out | The call, to the cell's next address | One try per address (`common/cell_channel.ts`) |
| An HSM operation that finds its session or token gone | The operation, on a fresh session | Once (`common/crypto_impl/pkcs11.js`) |
| An OpenBao or Vault Transit call answered `403` | The call, after logging in again | Once (`common/secrets.js`) |
| A call to OpenBao or Vault that got no answer, a `5xx` or a `429` | The call | `keys.storeAttempts` (3) in all, 250 ms apart and doubling. Then `STS-KEYS-0214`. A `4xx` is never repeated |
| A call to a cloud key or secret service (AWS, Google Cloud, Azure) | The call, by the SDK's own retry | `keys.storeAttempts` (3) in all, passed to each SDK |
| A client's `jwks_uri` with no key of the presented `kid` | The fetch | Once, at most every `oauth2.clientJwksRefetchS` (30 s) in each process |
| Creating a directory entry whose name another node has just claimed | The claim | Every 50 ms for up to 5 s, then refused as in progress (`ldap/directory_create_claims.ts`) |

## Infrastructure

| Dependency | Connections or concurrency | At the limit | Timeouts | Retries | When it is down | Settings |
|---|---|---|---|---|---|---|
| **PostgreSQL and MariaDB** (the store) | A pool per process of `persistence.poolSize` connections; 0, the default, is `max(4, 2 × workers)`, where workers is `workers.requestCount` + `workers.surfaceCount`. A second pool of 2 for counters, a read pool of the same size when a read replica is set, and one listening connection (PostgreSQL) per process | A caller waits for a free connection, in order, for up to `persistence.poolWaitMs` (5000), then fails | Connect `persistence.connectTimeoutMs` (5000); an idle connection is closed after `persistence.idleTimeoutMs` (30,000). Every ordinary statement runs under `persistence.statementTimeoutMs` (300,000, 5 minutes): the server cancels it at the limit (`STS-STORE-0178`), and the caller's own failure path follows. Opening the store, its migrations, the restore at start and the online index builds are not under it; backfills run in batches of a few thousand rows. `persistence.metricsTimeoutMs` (5000) bounds the queries behind `/admin/database` | Deadlocks and serialization failures: see above. A failed write-behind flush is retried from 1 s, doubling to 30 s, until it succeeds (`STS-STORE-0002`). The PostgreSQL change listener reconnects from 1 s, doubling to 30 s (`STS-STORE-0035`, `STS-STORE-0036`) | **At start: the service does not start** (`STS-CORE-0036`). Running: a request whose write cannot be committed is answered `503` with `Retry-After: 5` (`STS-STORE-0066`), and an LDAP operation `unavailable` (52, `STS-STORE-0067`). Reads are served from memory | `persistence.mode`, `persistence.databaseUrl`, `persistence.databasePasswordProvider`, `persistence.globalDatabaseUrl`, `persistence.globalDatabaseReadUrl`, `persistence.poolSize`, `persistence.poolWaitMs`, `persistence.connectTimeoutMs`, `persistence.idleTimeoutMs`, `persistence.statementTimeoutMs`, `workers.requestCount`, `workers.surfaceCount` |
| **Secret store: OpenBao or Vault** (key-encryption key, database password, PKCS#11 PIN, mail and other secrets) | 8 connections per process, kept alive (`common/secrets.js`) | Calls wait for a connection | `keys.storeTimeoutMs` (30,000) per attempt, node-vault's own timeout. The `/admin/secrets` probe is bounded by `keys.storeProbeTimeoutMs` (5000). Pushing a rotated password to a Vault destination times out after 10 s, fixed | A call with no answer, a `5xx` or a `429` is made again, up to `keys.storeAttempts` (3) in all (`STS-KEYS-0214` when every attempt failed). A Transit call answered `403` logs in again and repeats once | **At start: the service does not start** when the key-encryption key or the database password cannot be read (`STS-KEYS-0043`, `STS-KEYS-0044`, then `STS-CORE-0035` or `STS-CORE-0036`). Secrets are read once at start and held in memory, so a store that goes down later does not affect a running process. With a Transit key-encryption key, a data key that cannot be wrapped is not written (`STS-KEYS-0103`) | `keys.kekProvider`, `keys.kekVault`, `keys.kekRef`, `keys.kekField`, `keys.kekTransitMount`, `keys.vaultClientCert`, `keys.vaultCaCert`, `keys.storeTimeoutMs`, `keys.storeAttempts`, `keys.storeProbeTimeoutMs`, `secrets.allowLocalSecrets` |
| **Cloud key management and secret managers** (AWS KMS and Secrets Manager, Google Cloud KMS and Secret Manager, Azure Key Vault) | At start, at most 8 data keys unwrapped at once, 4 key rows at a time: 32 calls in flight per process (`common/keystore.js`). One unwrap in flight per data key afterwards | Calls wait | `keys.storeTimeoutMs` (30,000) per attempt, passed as each SDK's own option: AWS's request handler `requestTimeout` (and a connect timeout of at most 10 s), Google Cloud's per-call `timeout`, Azure's per-try request `timeout` | `keys.storeAttempts` (3) attempts in all, passed as AWS's `maxAttempts`, Google Cloud's `maxRetries` and Azure's `retryOptions.maxRetries` | As for OpenBao: no start without the key-encryption key or the database password. A wrap or unwrap that fails at run time is `STS-KEYS-0103`, and the data key stays wrapped | `keys.kekProvider`, `keys.kekRef`, `keys.kekRegion`, `keys.previousKekProvider`, `keys.storeTimeoutMs`, `keys.storeAttempts` |
| **PKCS#11 HSM** | `keys.pkcs11Sessions` (4) sessions per token in each thread, plus one for blocking calls. A warning `STS-KEYS-0210` at start when the total reaches libuv's thread pool size | A call waits for a free session. At most `keys.pkcs11QueueLimit` (1000) wait per token in each thread; one past it is refused at once (`STS-KEYS-0215`) | `keys.pkcs11TimeoutMs` (60,000) for the wait for a session and for an asynchronous operation; past it the operation is refused (`STS-KEYS-0216`), and a session whose operation outlived its caller is discarded when the module answers. A synchronous call cannot be timed. A thread waiting to re-initialise the module waits 30 s, or 2 s for a blocking call (`STS-KEYS-0212`, `STS-KEYS-0213`) | On a lost session or token (`CKR_DEVICE_REMOVED`, `CKR_TOKEN_NOT_PRESENT`, `CKR_SESSION_HANDLE_INVALID` and others), the operation opens a new session, logs in and runs once more, re-initialising the module once if it must | A data key that cannot be unwrapped at start stops the start. At run time the operation is refused (`STS-KEYS-0201`) and the service keeps running. See [Keys in a hardware security module](hsm.md) | `keys.pkcs11Module`, `keys.pkcs11Sessions`, `keys.pkcs11TimeoutMs`, `keys.pkcs11QueueLimit`, `keys.pkcs11PinProvider`, `keys.signingKeyStore`, `keys.signingKeyToken`, `keys.pkcs11SynchronousSign` |
| **Mail relay** (SMTP, Amazon SES, Azure Communication Services, Gmail) | No connection pool: one SMTP connection per message. A process sends at most `mail.concurrency` (4) at a time, in a delivery run and in the first attempt made just after a message is queued. A message that finds no free place stays pending for the next delivery run | The outbox holds `mail.maxRows` (10,000) rows per realm. Past it, the oldest finished rows are removed. A pending message is never removed to make room: a new message that would take the pending rows past the cap is refused, and the sender told (`STS-MAIL-0244`) | `mail.timeoutMs` (30,000) for connect, greeting and each socket read, and the whole SMTP transaction within 1 s more. The same bound for the cloud transports | In the `mail.deliver` job, every `mail.deliverS` (15 s): up to `mail.attempts` (5), waiting `mail.backoffS` (60 s) doubled each time. Only a timeout, a lost connection, an SMTP `4xx` or a cloud throttle or `5xx` is retried. A rejected recipient or a failed sign-in is final | **Fails open for the request**: the action that sent the mail succeeds, and the mail is queued. A message still pending after `mail.retentionS` (7 days) is dead-lettered (`STS-MAIL-0019`) and can be sent again from the console. See [Mail](mail.md) | `mail.transport`, `mail.timeoutMs`, `mail.concurrency`, `mail.deliverS`, `mail.attempts`, `mail.backoffS`, `mail.retentionS`, `mail.maxRows` |
| **Attribute-source databases** (PostgreSQL, MySQL or MariaDB) | `attributeSources.poolSize` (4) connections per source per process | A lookup waits for a connection, up to the source's timeout | Each source's own **timeout** (2000 ms by default, 100 to 30,000) bounds the wait for a connection and the query, which is cancelled at the limit (`STS-ATTR-0003`). No separate connect timeout | None. A failure other than a timeout drops the pool, and the next lookup builds a new one | Each source's **On failure**: `keep` (the default) **fails open**, and the person signs in with the attributes their entry holds (`STS-ATTR-0002`, `STS-ATTR-0003`); `refuse` **fails closed** and refuses the sign-in (`STS-ATTR-0012`). See [Attribute sources](attribute-sources.md) | The source's timeout and On failure; `attributeSources.poolSize`, `attributeSources.hostPatterns`, `attributeSources.refreshBatch` |
| **Malware scanner** (ICAP, such as c-icap with ClamAV) | `malwareScan.concurrency` (8) scans at once per process, one connection each; up to `malwareScan.queueLimit` (64) more wait their turn | A file past the queue is refused `503` (`STS-CORE-0182`) | `malwareScan.timeoutMs` (30,000) of inactivity on the socket, plus 1 s per MiB of a file. An overall deadline of twice that, and never less than `federation.outboundDeadlineMs`, and a connect timeout of `federation.outboundConnectTimeoutMs` | None | **Fails closed** while scanning is on: an upload is refused `503` (`STS-CORE-0169`). A flagged file is refused `422` (`STS-CORE-0168`). With scanning off, files are not scanned. See [Malware scanning](malware-scanning.md) | `malwareScan.enabled`, `malwareScan.url`, `malwareScan.timeoutMs`, `malwareScan.concurrency`, `malwareScan.queueLimit`, `malwareScan.allowCleartext` |
| **Audit export destinations** (syslog, file, webhook, Splunk HEC, LogRhythm) | Each process delivers its own audit log; every destination at once, each in order, one event at a time. A run sends at most `auditExport.batch` (50) events per destination within `auditExport.budgetMs` (2000) | Events wait in the audit ring, `audit.maxEvents` (5000). Rows the ring drops before delivery are counted and logged (`STS-AUDIT-0009`) | `auditExport.timeoutMs` (5000) for connect and each write | In the `audit.export` job, every `auditExport.intervalS` (5 s). The cursor holds and the wait doubles from `auditExport.retryInitialMs` (1 s) to `auditExport.retryMaxMs` (5 min), or follows a `Retry-After` up to 1 hour. After `auditExport.retryMaxPeriodMs` (1 day) of failure, a batch that fails again is given up (`STS-AUDIT-0011`) | **Fails open**: the audited action is never refused because export failed. Delivery is at least once. See [Audit export](audit-export.md) | `auditExport.*`, `audit.maxEvents` |
| **The ECS task metadata endpoint** (only on Amazon ECS, where the platform sets `ECS_CONTAINER_METADATA_URI_V4`; a link-local address with no authentication) | Three readers, one request each: the task's memory limit once at start (`common/process_memory.ts`), the SPIFFE target groups' reconcile job (`cluster/spiffe_targets.js`), and Monitoring → Node Health when the page is drawn (`admin-ui/node_health_admin.ts`) | None | Fixed: 3 s for the start's read, 2 s for the SPIFFE reconcile, 1 s for Node Health | None. The SPIFFE reconcile runs again on its next run | **Fails open**: at start, no memory limit read means no heap limit is set from it; the SPIFFE target groups are left as they are and the failure logged once while it lasts (`STS-CLUSTER-0027`); Node Health says the endpoint did not answer (`STS-CORE-0125`). Without the variable, nothing is dialled. Without the two AWS clients, the reconcile stays off and the log says so once (#1334) | — |
| **Secret destinations** (where a rotated service-account password is pushed: AWS, Google Cloud, Azure, Vault, file) | One push per rotation | None | Vault: 10 s, fixed. Cloud SDKs: the SDK's default | None in the push. The hourly `service-accounts.rotate` job tries the rotation again, and raises an alarm after the policy's **Alarm after failures** (3) | **Fails closed**: the password is not changed unless the push succeeded (`STS-SVCACCT-0044`, `STS-SECDEST-0015`) | The service-account policy |

## Partners, clients and other services over HTTP

Most of these go through one dialer, `federation/federation_http.ts`. It
follows no redirect, stops reading at a size cap, and in product mode dials
a private address and pins it when `security.outboundAllowedHosts` admits it,
and refuses a literal public IP or cloud metadata address, for a location a
partner or caller can name (see
[Communications](communications.md#outbound-locations-a-caller-can-name)).
`federation.outbound` (on) switches the dialer off entirely.

**Every outbound HTTP call shares three limits** (`common/outbound_limits.ts`):

* **A connection cap.** One shared agent per scheme, with keep-alive, holds at
  most `federation.outboundMaxSockets` (64) connections to one destination
  and `federation.outboundMaxTotalSockets` (1024) in all, per process. A
  request past either waits for a connection, within its deadline; nothing is
  refused for the cap. A warning is logged when requests first wait, and
  again only after the queue has drained (`STS-HTTP-0032`). A kept-alive
  connection is reused only by a request pinned to the same vetted address,
  verified under the same certificate check, and made in the same realm.
* **An overall deadline.** `federation.outboundDeadlineMs` (120,000) for the
  whole call: the wait for a connection, the connect, the handshake and the
  answer. A call whose own timeout below is longer gets that instead. The
  timeouts in the table measure inactivity, so without the deadline a peer
  answering a byte at a time kept a call open (`STS-HTTP-0033`).
* **A connect timeout.** `federation.outboundConnectTimeoutMs` (10,000) for a
  new connection, with its TLS handshake (`STS-HTTP-0034`).
* **A bound on what is sent.** A request whose path and query are over 8 KiB
  (`STS-HTTP-0035`), or whose header fields come to more than 16 KiB
  (`STS-HTTP-0036`), is not sent, and the call fails as a network failure
  naming the bound. RFC 9110 asks a server to accept at least 8000 octets of
  path, and 16 KiB is Node.js's own limit on a request's headers. No call this
  service makes comes near either. The bounds are fixed, not settings.

At the deadline or the connect timeout the call ends as a timeout, with the
code its own row gives. A client's `request_uri` is the one call whose deadline is a
setting of its own, `oauth2.requestUriTimeoutMs`, because a browser waits
on it. The streaming read of an OpenID Provider Commands
answer has no overall deadline, because a stream of many accounts is long
rather than slow; its idle timeout and its byte and event caps bound it. The
revocation fetch keeps a connection of its own per fetch (it is the outbound
certificate check's own fetch) and has the deadline and connect timeout. The
calls to other cells keep their own mutual-TLS connection per call.

| Dependency | Connections or concurrency | At the limit | Timeouts | Retries | When it is down | Settings |
|---|---|---|---|---|---|---|
| **Federation partners**: OpenID Connect discovery, token and UserInfo, JWKS, PAR | The shared agent's caps | Waits for a connection | `federation.outboundTimeoutMs` (15,000) of inactivity, within the overall deadline. Answers past `federation.maxResponseBytes` (256 KiB) are refused (`STS-FED-0050`) | None, except FAPI's DPoP nonce (above). Discovery and the partner's JWKS are fetched on every sign-in, not cached. An unknown `kid` is refused, not fetched again | **Fails closed**: the sign-in ends on an error page, `STS-FED-0054` for a timeout, `STS-FED-0055` for a network or TLS failure, `STS-FED-0051` for an error status | `federation.outbound`, `federation.outboundTimeoutMs`, `federation.outboundMaxSockets`, `federation.outboundMaxTotalSockets`, `federation.outboundDeadlineMs`, `federation.outboundConnectTimeoutMs`, `federation.maxResponseBytes`, `security.outboundAllowedHosts` |
| **A client's `jwks_uri`** | The shared agent's caps. At most 256 key sets cached per realm | Waits for a connection | `federation.outboundTimeoutMs` | One fetch more for an unknown `kid`, at most every `oauth2.clientJwksRefetchS` (30 s) in each process. Cached for `oauth2.clientJwksCacheS` (300 s) | Serves the cached set when it has one. Without one, the client's signature is refused (`STS-OAUTH-0599`) | `oauth2.clientJwksCacheS`, `oauth2.clientJwksRefetchS` |
| **A Client ID Metadata Document**, off by default (`oauth2.clientIdMetadataDocuments`) | The shared agent's caps. One fetch of a URL at a time, for all nodes, and at most 60 a minute to one host from each process | Waits for a connection; past the rate, `503` | 5 s for the whole fetch. At most `oauth2.clientIdMetadataMaxBytes` (5 KB) | None in the request. After a failure the host is left alone for a minute when an older document can be used | Uses the last good document for up to a day. Without one, **fails closed**: `503` (`STS-OAUTH-1102`) | `oauth2.clientIdMetadataMinCacheS`, `oauth2.clientIdMetadataMaxCacheS` |
| **A client's `request_uri`** (RFC 9101) | The shared agent's caps | Waits for a connection | `oauth2.requestUriTimeoutMs` (5000) for the WHOLE fetch: it is this call's overall deadline, in place of `federation.outboundDeadlineMs`, and its inactivity timeout. A new connection must also connect within `federation.outboundConnectTimeoutMs`. At most `oauth2.requestUriMaxBytes` (64 KiB) | None. `oauth2.requestUriCacheS` (0, off) caches it | **Fails closed**: `invalid_request_uri` (`STS-OAUTH-0347`) | `oauth2.requestUriTimeoutMs`, `oauth2.requestUriMaxBytes`, `oauth2.requestUriCacheS`, `federation.outboundMaxSockets`, `federation.outboundMaxTotalSockets`, `federation.outboundConnectTimeoutMs` |
| **A protected resource's metadata** (RFC 9728, imported on Applications → New) | The shared agent's caps | Waits for a connection | `federation.outboundTimeoutMs` of inactivity, within the overall deadline and the connect timeout. At most `federation.maxResponseBytes` | None | **Fails closed**: the import is refused (`STS-REG-0085` for a timeout, `STS-REG-0086` for a network or TLS failure); the document can be pasted or uploaded instead | `federation.outbound`, `federation.outboundTimeoutMs`, `federation.outboundDeadlineMs`, `federation.outboundConnectTimeoutMs`, `federation.maxResponseBytes` |
| **A client's `sector_identifier_uri`** | No limit | None | `federation.outboundTimeoutMs` | None | **Fails closed**: registration answers `invalid_client_metadata` (`STS-REG-0169`) | `federation.outboundTimeoutMs` |
| **SAML service provider metadata** and MDQ | The shared agent's caps | Waits for a connection | `federation.outboundTimeoutMs` of inactivity, within the overall deadline and the connect timeout. At most `saml2.spMetadataMaxBytes` (512 KiB) | In the background only: the `saml2.sp-metadata-refresh` job, every `saml2.spMetadataRefreshIntervalS` (300 s). An MDQ lookup a request starts runs after the answer and is not awaited | The metadata held is kept and used. Failures are `STS-SAML-0046` to `STS-SAML-0051` | `saml2.spMetadataRefresh`, `saml2.spMetadataRefreshIntervalS`, `saml2.spMetadataMaxBytes`, `federation.outboundTimeoutMs`, `federation.outboundDeadlineMs`, `federation.outboundConnectTimeoutMs` |
| **Shared Signals: pushing to receivers** | `ssf.pushConcurrency` (8) per process | Each receiver's queue holds `ssf.pushBacklog` (2000) events. Past it an event is dead-lettered (`STS-SSF-0092`) | `ssf.pushTimeoutMs` (10,000) of inactivity, answers up to `ssf.pushMaxResponseBytes` (64 KiB) | `ssf.pushRetries` (0) more attempts, `ssf.pushRetryDelayMs` (1000) apart, for a timeout, network failure, `5xx` or `429`. An application may set its own | The event is dead-lettered. Nothing the receiver does refuses a sign-in | `ssf.pushDelivery`, `ssf.pushTimeoutMs`, `ssf.pushConcurrency`, `ssf.pushBacklog`, `ssf.pushRetries`, `ssf.pushRetryDelayMs` |
| **Shared Signals: polling transmitters** (this service as receiver) | Polled by the `ssf.foreign-poll` job, not by a request | A poll reads at most `ssf.foreignPollMaxRounds` (5) rounds of `ssf.foreignPollMaxEvents` (50) events | `ssf.foreignTimeoutMs` (10,000) | The next run, every `ssf.foreignPollS` (30 s). A `401` is asked again once with a new token | Logged (`STS-SSF-0162`); events wait at the transmitter | `ssf.foreignPollS`, `ssf.foreignTimeoutMs`, `ssf.foreignPollMaxRounds`, `ssf.foreignPollMaxEvents` |
| **Back-channel logout, CIBA notifications, Provider Commands, deliveries between cells** (one durable queue, `oauth-oidc/outbound_delivery.ts`) | Back-channel logout `oauth2.backchannelLogoutConcurrency` (8); CIBA `oauth2.cibaNotifyConcurrency` (8); commands `oauth2.commandConcurrency` (8); cells `cells.deliveryConcurrency` (8) | Each queue keeps up to its **max rows** (logout 2000, CIBA 2000, commands 5000, cells 100,000); past it the oldest finished rows are removed, never a pending one | Logout `oauth2.backchannelLogoutTimeoutMs` (5000); CIBA `oauth2.cibaNotifyTimeoutMs` (5000); commands `oauth2.commandTimeoutMs` (10,000); cells `cells.relayTimeoutMs` (10,000) | Written first, sent after the answer, then retried for a timeout, a connection failure, `5xx`, `408` or `429`: logout 3 attempts from 1 s; CIBA 5 from 2 s; commands 5 from 2 s; cells 12 from 2 s, each wait doubling | A delivery that is never accepted becomes a dead letter, which an administrator can send again. The sign-out or the act that caused it has already succeeded | `oauth2.backchannelLogout*`, `oauth2.cibaNotify*`, `oauth2.command*`, `cells.delivery*` |
| **Outbound SCIM** (provisioning into another system) | A durable queue, delivered by the `scim-client.deliver` and `scim-client.reconcile` jobs | On `429` or `5xx` the client pauses until the backoff ends | `scimClient.timeoutMs` (15,000). Answers up to 16 MiB, fixed (`scim/scim_client.ts`) | Up to `scimClient.attempts` (8), from `scimClient.backoffMs` (10 s) with random spread, up to `scimClient.maxBackoffMs` (1 hour), following `Retry-After`. A `412` is read again and retried `scimClient.etagRetries` (3) times | The change becomes a dead letter. The directory change itself has already been made. **Test connection** in the console makes one attempt | `scimClient.*` |
| **OpenID Federation** (entity statements and trust chains) | No limit | None | `oidfed.fetchTimeoutMs` (5000), at most `oidfed.fetchMaxBytes` (256 KiB) per statement and `oidfed.maxChainDepth` (6) | None. A resolved chain is cached for `oidfed.resolveCacheS` (1 hour), up to `oidfed.resolveCacheMax` (1000) | **Fails closed**: the entity is not trusted (`STS-OIDFED-0024`, `STS-OIDFED-0026`, `STS-OIDFED-0027`) | `oidfed.fetchTimeoutMs`, `oidfed.fetchMaxBytes`, `oidfed.resolveCacheS` |
| **CRL and OCSP responders** (for presented certificates) | One fetch per address at a time; up to `pki.revocationCrlCacheEntries` (256) cached | Other requests wait for the fetch in flight | `pki.revocationFetchTimeoutMs` (3000); a CRL up to `pki.revocationMaxCrlBytes` (1 MiB) | None. A failure is remembered for `pki.revocationFailureRetryS` (60 s) before the address is dialled again | `pki.revocationCheck` `auto`: **fails closed in product** (the certificate is refused, `STS-PKI-0119`) and open in development. See [PKI](pki.md) | `pki.revocationCheck`, `pki.revocationFetchTimeoutMs`, `pki.revocationMaxCrlBytes`, `pki.revocationFailureRetryS` |
| **GNAP push finish** (to a client's `finish` URI) | No limit | None | `gnap.pushTimeoutMs` (5000) | None | **Fails open**: the interaction finishes, the push is recorded as not delivered (`STS-GNAP-0604`) | `gnap.pushFinish`, `gnap.pushTimeoutMs` |
| **Claims providers** (aggregated claims) | No limit | None | `federation.outboundTimeoutMs` | A `401` refreshes the token and asks once more | **Fails open**: the ID Token or UserInfo answer is issued without those claims (`STS-OAUTH-0682`) | `federation.outboundTimeoutMs` |
| **Remote XACML PEPs** (a policy-change notice to `notifyUrl`) | One notice per change, not awaited | None | `xacml.pepNotifyTimeoutMs` (2000) | None, by design: the PEP also polls | Recorded; the PEP picks the change up when it next polls | `xacml.pepNotify`, `xacml.pepNotifyTimeoutMs`, `xacml.pepNotifyAllowedHosts` |
| **Other cells** (synchronous calls, mutual TLS) | A new connection per call | An answer past `cells.maxAnswerBytes` (16 MiB) is not read: the call fails (`STS-CELL-0212`) | `cells.relayTimeoutMs` (10,000) | The next address of the cell, once per address | Handled as the cell being unreachable, under `cells.homeUnreachable` (`STS-CELL-0030`, `STS-CELL-0032`) | `cells.relayTimeoutMs`, `cells.maxAnswerBytes`, `cells.homeUnreachable` |
| **Breached-password check** (the range API) | No limit | None | `risk.breachTimeoutMs` (3000) | None. Answers are cached for `risk.breachCacheMinutes` (60), up to `risk.breachCacheSize` (5000) | **Fails open**: the password is accepted unscreened and the failure logged (`STS-AUTHN-0224`) | `risk.breachCheck`, `risk.breachApiUrl`, `risk.breachTimeoutMs` |
| **Android attestation status list** and the FIDO metadata service | One download, in the `devices.android-status-refresh` and `risk.mds-refresh` jobs | None | `federation.outboundTimeoutMs` | The next run, daily by default (`devices.androidStatusRefreshS`, `risk.mdsRefreshS`) | The list held is kept. Past `devices.androidStatusStaleHours` (48), revocation is recorded as not checked (`STS-RISK-0046` for the failure) | `devices.androidStatusUrl`, `devices.androidStatusRefreshS`, `risk.mdsUrl`, `risk.mdsRefreshS` |
| **An external AuthZEN PDP** (before an RFC 8693 token exchange, only while `authzen.externalPdp` is on) | One request per exchange, through the shared dialer and its caps | Waits for a connection | `authzen.externalPdpTimeoutMs` (5000) | None | **Fails closed**: no answer, a timeout or a refusal means no token is issued. The local decision is not issued in its place | `authzen.externalPdp`, `authzen.externalPdpUrl`, `authzen.externalPdpTimeoutMs`, `authzen.externalPdpClientCertFile`, `authzen.externalPdpClientKeyFile`, `authzen.externalPdpCaFile` |
| **Content Security Policy report forward** | 8 forwards in flight per process, fixed (`common/csp_reports.ts`) | A report past that is counted and not forwarded | 5 s, fixed | None | Dropped; one warning until a forward succeeds again (`STS-HTTP-0031`) | `cspReports.forwardUrl` |
| **A partner's profile photo** | One per sign-in that copies it | None | 10 s, fixed (`common/profile_photo.ts`) | None | The person's photo is left as it was | — |

**Kerberos and LDAP do not dial out.** The KDC issues cross-realm referral
tickets that the client follows, and the directory does not chase referrals.
CRLs published over LDAP are fetched by the revocation check above, over LDAPS
unless `pki.revocationLdap` allows plain LDAP.

## Limits on the service's own listeners

The inbound limits are on [Availability and resource limits](availability.md).
In short:

* **Request bodies** are read up to 5 MB, fixed (`common/app.js`).
* **Connections** per listener: `http.maxConnections` (0, no limit),
  `http.maxRequestsPerSocket` (0, no limit), `http.keepAliveTimeoutS` (60) and
  `http.headersTimeoutS` (0: one second above the keep-alive timeout). The HTTP
  server's own request timeout is five minutes.
* **Requests from one address**: `security.requestsPerAddressPerMinute`, 6000
  in product and no limit in development; past it, `429` with `Retry-After: 60`.
* **Request workers**: `workers.requestCount` (1) and `workers.surfaceCount`
  (0) threads. The listener process holds at most `workers.maxSockets` (64)
  connections to one worker; past that a request waits for a connection.
* **The batch lane** (SCIM bulk, Shared Signals receive): a queue of
  `workers.batchQueueLimit` (5000), waiting at most `workers.batchQueueTimeoutS`
  (60). Past either, `503` with `Retry-After` (`STS-WORKER-0040`,
  `STS-WORKER-0041`).
* **Periodic jobs**: `scheduler.maxConcurrentRuns` and `scheduler.runTimeoutS`
  (600).

## Known gaps

None of the limits this page lists is missing: the eleven gaps the first
version of this page recorded were closed in 1.2.0 (#2220). Where a row says
"fixed", the number is in the code and the row names the file.

## Related

* [Availability and resource limits](availability.md)
* [Communication inventory](communications.md)
* [Where a request waits](request-path.md)
* [Key management](key-management.md)
* [Security in product mode](product-security.md)

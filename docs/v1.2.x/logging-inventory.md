---
title: Logging inventory
nav_order: 15
---

# Logging inventory

This page lists every place iya-sts and its stack write a log, what goes there,
who can read it and how long it stays.

**The destinations are a closed set.** The service process writes log records to
standard output and standard error, to its audit store, to the export
destinations an administrator configures, and, when an administrator sets
`cspReports.forwardUrl`, to one CSP report collector. It writes them nowhere
else. The service never opens a log file of its own and never sends a log over
the network except through audit export and that collector.

## The inventory

| Layer | What is logged | Format | Where it goes | How it is used | Who can read it | How long it is kept |
|---|---|---|---|---|---|---|
| **Service process**, including every request worker | Start-up, configuration problems, each failure with its error code, refusals recorded on the audit log, scheduler activity. Debug level adds every function entry, request and response | Bunyan: one JSON object per line. An unexpected failure starts with its code, `STS-<SUBSYSTEM>-<NNNN>` | Standard output, plus standard error before the logger exists | Diagnosing faults. Codes are listed on [Error codes](error-codes.md) | Whoever can read the container's output | Your container runtime's log retention. The service does not rotate or keep it |
| **Audit log** | Each credential accepted, session started or ended, directory operation, console and API action, and protocol call | Structured rows: time, category, action, outcome, actor, target, address, error code, summary | Memory, and on a database store (PostgreSQL or MariaDB) the sealed audit table, which the service's database role may only add to and read | Security review, investigation, `/admin/audit`, reports | Admin Read in that realm, at `/admin/audit` and `GET /admin-api/audit` (`admin:read`). Report users, in the `auditEvents` report source | `audit.maxEvents` rows (5000) per realm. The oldest are dropped, and the page shows how many. In a database, retention keeps at least the newest 1000 and every event of the last thirty days in each realm |
| **Audit export** | The audit rows, after redaction | RFC 5424 syslog, or one JSON line per event in a file, a webhook or an HTTP collector | The destinations you configure: `syslog`, `logrhythm`, `file`, `webhook`, `splunk` | Your SIEM | Whoever you give access there | The destination's own retention |
| **Content Security Policy violation reports** | One line per report a browser sends to `/web/csp-report`, under `STS-HTTP-0027`: the realm, the directive, the page's path without its query or fragment, the blocked resource's origin or a keyword such as `inline`, and the disposition. The report's sample, source file, original policy and referrer are never recorded. A count per realm and directive is kept beside it | The service log's format. With `cspReports.forwardUrl` set, the same record as JSON, never the report as the browser sent it | Standard output; the counts in the front process's memory; the collector, when set. A collector that stops answering is logged once (`STS-HTTP-0031`) until it answers again | Finding a page whose policy blocks something, or an injection attempt. Monitoring → CSP reports | Whoever can read the container's output. The counts: an administrator of the service, at `/admin/csp-reports` and `GET /admin-api/csp-reports`. The collector: whoever you give access there | The log: your container runtime. The counts: until the process restarts; each node and each process counts its own. The collector: its own retention |
| **A person's sign-in history** | That person's assessed sign-ins | Rows on the portal | Derived from the audit log and the risk tables | Lets a person spot misuse | The person | `audit.authenticationHistoryDays` (30), within the audit log's own cap |
| **Risk history** | Each sign-in's assessment, and refused passwords | Database rows; the address is sealed and kept as a network | `sts_risk_*` tables | Risk scoring | Admin Read in the realm | `risk.assessmentRetentionDays` (90), `risk.historyRetentionDays` (180), `risk.failureRetentionDays` (30) |
| **Scheduler runs** | Each job run and its outcome | Rows | The store | Operations, `/admin/scheduler` | Admin Read | `scheduler.runHistoryCount` and `scheduler.runHistoryHours` |
| **Shared Signals dead letters** | Events that could not be delivered, per stream | Rows | The store | Retrying delivery | Admin Read | `ssf.deadLetterRetentionS` |
| **Remote PEP container** | Its decisions and failures, in the same shape | Bunyan-shaped JSON lines | Its standard output | Diagnosing the PEP | Whoever can read that container | Your container runtime |
| **PostgreSQL** | Slow-query plans and lock waits on the shipped stack, and the server's own messages | PostgreSQL's log format | The database container's output | Tuning | Whoever can read that container | Your container runtime |
| **Secret store** (OpenBao, on the shipped stack) | Its own operations | OpenBao's format | That container's output | Operations | Whoever can read that container | Your container runtime |
| **Reverse proxy or load balancer** | Your choice | Your choice | Your choice | Your choice | Your choice | Your choice |

## Rules that apply to every log

* **No credential is recorded in the audit log or in an export.** No password,
  bearer token, assertion, or request or response body. A capability in a path
  or query is replaced with `(redacted)`. See
  [Data classification](data-classification.md).
* **The audit log never fails an operation.** A write that cannot be recorded
  is logged and the operation continues.
* **An error code is recorded and never sent to a client**, apart from pages
  and fixed help text that are themselves for administrators.
* **An audit row records who acted.** On `/account-api` and `/report-api` that
  is the access token's subject, not whoever the browser's sign-on cookie names.
  Reading the audit log is itself recorded.
* **An audit row can be checked.** Each row carries a keyed checksum under a key
  that is not in the database, and the checksum of the row its process wrote
  before it. `GET /admin-api/audit/integrity` (`admin:read`) lists the rows that
  no longer match and each place a row is missing between two held ones, says
  whether the process's newest rows are still there, and counts rows written
  without a checksum. The oldest rows leave the ring at `audit.maxEvents` by
  design, and that is not reported.

## Log level

The shipped configuration runs at `info`. `global.logLevel` can be changed at
run time.

> **Warning.** At `debug` or `trace` the service log receives every request and
> response, and every token and assertion before and after it is signed. That is
> Restricted and Bearer data. In development mode nothing is removed. Product mode
> leaves out the `Authorization`, `Cookie`, `Set-Cookie`, `DPoP` and `X-API-Key`
> headers, withholds bodies, and writes a token or assertion only as its size and
> the start of its SHA-256 digest (ASVS 5.0.0 16.2.5), enough to match a line to a
> request and not enough to replay it. Product mode also replaces with
> `(redacted)` the value of every URL parameter that carries a credential —
> `code`, `id_token_hint`, `id_token`, `access_token`, `refresh_token`, `token`,
> `assertion`, `client_assertion`, `client_secret`, `password`, `credential`,
> `vp_token`, `response`, `SAMLResponse`, `SAMLart`, `wresult`, `otp` and `h`
> (YK-VAL), `pre-authorized_code`, `tx_code`, `subject_token`, `actor_token`,
> `device_code`, `code_verifier` and `logout_token` — in a
> request's path and query, and in the query and fragment of the `Location`,
> `Content-Location` and `Referer` headers, keeping the rest of the URL. In both
> modes the sign-in capabilities (`authn`, `mfa`, `state`, `response_code`,
> `change`, `t`, `consent`) are replaced. The function entry and exit lines
> remain, so keep `debug` for diagnosing a fault.

The generated password of the first administrator is written to the file
`bootstrap-admin-password` in `persistence.dataDir`, not to the log, unless
`admin.logBootstrapPassword` is on. A trust realm's file is
`bootstrap-admin-password-<realm id>`. A later start deletes a file once the
password in it no longer opens its account.

## Where the service log goes

The service writes to standard output and leaves storage to you. Run it under a
container runtime or a process manager that keeps the output, rotates it, and
limits who can read it. If you need a tamper-evident record, export the audit log
to a destination that provides one. See [Audit export](audit-export.md).

## Related

* [Admin console → Audit log](admin-console.md#audit-log--adminaudit)
* [Audit export destinations](audit-export.md)
* [Error codes](error-codes.md)

## Time

Every timestamp is in UTC. Run the service on hosts whose clocks are synchronized
with NTP, so that timestamps agree across nodes and with the systems you send logs
to. With a database store, a node whose clock differs from the database's by more
than five seconds logs a warning, `STS-SCHED-0022`, once, and a line when the two
agree again. [NTP and DNS](sizing.md#ntp-and-dns) has what else depends on the clock.

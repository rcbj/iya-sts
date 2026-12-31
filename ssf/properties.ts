// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of ssf/. One leaf
// class, static fields, requiring nothing, so a require of it
// moves no route and closes no cycle. It has no function, so
// it has no Entering/Leaving pair: one would be a debug line
// nothing calls.
//
// A field is a number the source used to spell at the use. It
// is not a setting (those stay rows of common/config.js) and
// not an error code (those stay common/error_codes.js).
// 0, 1, -1 and a numeric radix stay at the use. The module that
// published a name keeps publishing it, assigned from here.
//

class SsfProperties {
  // ssf/application_sessions.ts
  static readonly ENDED_GRACE_MS = 120 * 1000;
  // ssf/application_sessions.ts
  static readonly MAX_ENDED = 5000;
  // ssf/service_signals.ts
  static readonly BATCH = 50;
  // ssf/ssf_dead_letter_report.ts
  static readonly MAX_BUCKETS = 60;
  // ssf/risc.ts: a dropped row's marker, far longer than a node is behind
  static readonly RISC_MARKER_KEEP_MS = 24 * 3600 * 1000;
  // How long an opted-in marker is kept before the cap may take it: far
  // longer than another node takes to hear of it.
  static readonly RISC_MARKER_SETTLE_MS = 10 * 60 * 1000;
  // ssf/ssf_dead_letter_report.ts
  static readonly SWEEPS_KEPT = 20;
  // ssf/ssf_http.ts
  static readonly MAX_BODY_BYTES = 64 * 1024;
  // ssf/ssf_receivers.ts
  static readonly INBOX_KEEP_MS = 30 * 24 * 3600 * 1000;
  // ssf/ssf_receivers.ts
  static readonly INBOX_TRIM_EVERY = 50;
  // ssf/ssf_receivers.ts: a surface acts on its events again once it has
  // done so this long without a failure. An event that fails may be one in
  // many, and each change is a line in the log.
  static readonly ACT_FAILURE_QUIET_MS = 10 * 60 * 1000;
  // ssf/ssf_receivers.ts: a run of the internal poll whose own steps took
  // this long says where at info (#2614)
  static readonly POLL_REPORT_MS = 1000;
  // ssf/ssf_stream_rows.ts: far longer than a node can be behind
  static readonly REMOVED_SUBJECT_KEEP_MS = 3600 * 1000;
  // ssf/ssf_stream_rows.ts
  static readonly REMOVED_SUBJECTS_KEPT = 1000;
  // ssf/ssf.ts: the streams and values one process records a withheld event of
  static readonly MAX_UNTYPED_NOTED = 1000;
  // ssf/ssf_streams.ts
  static readonly QUEUED_KEEP_MS = 7 * 24 * 3600 * 1000;
  // ssf/ssf_streams.ts
  static readonly STREAM_TOUCH_MS = 2000;
  // ssf/ssf_transmitters.ts
  static readonly POLL_MARK_RECHECK_MS = 250;
  // ssf/ssf_transmitters.ts: how long one copy of a partner's SET is waited
  // for before another is acted on, its process having gone
  static readonly PARTNER_SET_HANDLING_MS = 120 * 1000;
  // ssf/ssf_transmitters.ts: how long a SET acted on is remembered, the
  // longest a cluster claim lives
  static readonly PARTNER_SET_KEEP_MS = 30 * 24 * 3600 * 1000;
  // ssf/ssf_transmitters.ts: the oldest SET acted on, and how far ahead of
  // this clock its iat may be. Together no longer than PARTNER_SET_KEEP_MS,
  // so a SET is never acted on once it could have been forgotten.
  static readonly PARTNER_SET_MAX_AGE_S = 29 * 24 * 3600;
  static readonly PARTNER_SET_MAX_AHEAD_S = 24 * 3600;
  // ssf/owed_signals.ts — the most received signals one receiver of a realm
  // keeps waiting to be decided on; one more is not accepted.
  static readonly OWED_SIGNALS_MAX = 10000;
  // ssf/ssf.ts — how often what waits is decided again.
  static readonly OWED_SIGNALS_EVERY_MS = 60 * 1000;
  // ssf/ssf_transmitters.ts: how long a forgotten relationship's stream
  // marker is kept, far longer than a node can be behind (#1590)
  static readonly STREAM_MARKER_KEEP_MS = 24 * 3600 * 1000;
}
export = SsfProperties;

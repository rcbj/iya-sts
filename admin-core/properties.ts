// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// ---------------------------------------------------------------------------
// THE FIXED BOUNDS OF THIS DIRECTORY (2026-12-13).
//
// One leaf class, static fields, requiring nothing. A require of it moves
// no route and closes no cycle (rules 1 and 3e). It has no function, so
// it has no Entering/Leaving pair: one would be a debug line nothing calls.
//
// A field here is a number the source used to spell at the use. It is not
// a setting — those stay rows of `common/config.js`, read where they are
// used — and not an error code — those stay the one table in
// `common/error_codes.js`. `0`, `1`, `-1` and a numeric radix stay at the
// use. So does a literal a source scan requires to appear as characters
// in a particular file (`'#token='` in `admin_actions.ts`,
// `tests/asvs_response_rules.js`), and so does a table that is already
// the one copy of its fact: the action-name lists (the views require
// them from the actions, one way, and the refusal sentences are built
// from them), `dual_control.ts`'s `HELD`, `create_forms.ts`'s fields and
// `policy_kinds.ts`'s rows.
//
// The module that already published a name keeps publishing it, assigned
// from here, so a reader of `admin_views` or `admin_actions` is unchanged.
// `admin-ui/web_kit.ts` cannot require this file (a browser bundle
// requires only `web_*.ts`); it keeps its own copy of the two page sizes
// and `tests/console_web_bundle.js` holds the copies equal.
// ---------------------------------------------------------------------------

/**
 * The fixed bounds `admin-core/` uses. Not settings, and not error codes.
 */
class AdminCoreProperties {
  // The shortest statement of how a person's identity was verified
  // (#1504). The refusal in `admin_actions.ts` reads this.
  static readonly MIN_EVIDENCE_LENGTH = 8;

  // Rows per page when a list's query names none. Argued in
  // `admin_views.ts` beside the alias.
  static readonly DEFAULT_PER_PAGE = 50;

  // A person's authentication lists (#1844).
  static readonly USER_EVENTS_PER_PAGE = 10;

  // Open verifications the verifier request tab lists (#587).
  static readonly VERIFICATIONS_SHOWN = 25;

  // How many times `mcpGatewayRules()` writes before it gives up.
  static readonly MCP_RULES_ATTEMPTS = 8;

  // How long one such act keeps the others of its application waiting, and
  // how long one waits, in milliseconds. The one that waited is refused.
  static readonly MCP_RULES_TURN_MS = 15000;

  // Every list on `/admin/delegation`. Argued in `admin_views.ts`.
  static readonly DELEGATION_PER_PAGE = 10;

  // The most rows of a list a page draws.
  static readonly MAX_ROWS = 300;

  // A list whose row is itself a table.
  static readonly DEFAULT_BLOCKS_PER_PAGE = 5;

  // Each table on a person's Sessions & tokens tab.
  static readonly DEFAULT_ACTIVITY_PER_PAGE = 10;

  // Newest sign-on sessions Monitoring → Metrics draws (#820).
  static readonly METRICS_SESSION_ROWS = 100;

  // A pasted certificate bundle `inspectView()` will parse (#2080).
  static readonly INSPECT_MAX_CHARS = 262144;

  static readonly INSPECT_MAX_CERTIFICATES = 64;

  // Parsed certificate facts kept for `/admin/pki` (#352). The cache
  // description states the same bound as 4,096.
  static readonly CERTIFICATE_FACTS_LIMIT = 4096;

  // A policy export document, its chain and one selection (#1713).
  static readonly POLICY_EXPORT_MAX_BYTES = 2 * 1024 * 1024;

  static readonly POLICY_EXPORT_MAX_CHAIN = 6;

  static readonly POLICY_EXPORT_MAX_SELECTION = 256;

  // The dual-control expiry job (#2166): how often, how long a finished
  // request is kept, and how many pending requests one realm holds.
  static readonly DUAL_CONTROL_JOB_EVERY_MS = 60000;

  static readonly DUAL_CONTROL_RETENTION_S = 7 * 86400;

  static readonly DUAL_CONTROL_MAX_PENDING = 200;
  // How long a decision may take before the job calls it abandoned, seconds.
  static readonly DUAL_CONTROL_ABANDONED_S = 900;
  // The longest from taking a request's claim to starting its act, seconds.
  static readonly DUAL_CONTROL_START_WITHIN_S = 60;
  // How long an approval waits for its act's answer before it answers that
  // the act is still running (mgmt-api/admin_api.ts's replayHeld()), ms.
  static readonly DUAL_CONTROL_ANSWER_MS = 120000;
  // The longest the job leaves an approved act whose node is still alive,
  // before it ends it as may-still-be-running, seconds (a day).
  static readonly DUAL_CONTROL_RUNNING_MAX_S = 86400;
  // How often, and how many ms apart, a decision that came second reads what
  // the first one decided.
  static readonly DUAL_CONTROL_WINNER_READS = 10;
  static readonly DUAL_CONTROL_WINNER_READ_MS = 100;
}

export = AdminCoreProperties;

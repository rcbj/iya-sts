// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xacml_monitor.ts
//
// ---------------------------------------------------------------------------
// WHAT THIS SERVICE'S AUTHORIZATION IS ACTUALLY DOING, COUNTED.
//
// Every other page in this family answers a question about CONFIGURATION —
// which policies exist, what one of them says, what the PDP would decide about
// a subject you type in. None of them answers the question somebody has when
// authorization is misbehaving in production, which is *how many decisions are
// being made, by whom, and how many of them are refusals*.
//
// That question needs numbers nobody was keeping. `xacml_pdp.js` has no
// counters and must never grow any — it is a DOM-free library with no I/O,
// which is the claim `xacml-pep/`'s thirty-line `helpers.js` shim exists to
// CHECK, and a counter in the evaluator would also count in the wrong process
// the moment the remote PEP loaded its build-time copy of it. So the counting
// is here, at the PEPs, and this module is a LEAF (rule 3): it registers no
// route, it requires `config`, `realms`, `helpers`, the error-code registry,
// `persistence_replication` and the PEP register, and NOTHING requires it that
// it requires back. That is load-bearing rather than tidiness — see *Why this
// file may not require the console* below.
//
// ---------------------------------------------------------------------------
// A DECISION AND AN ENFORCEMENT ARE TWO DIFFERENT COUNTS AND THIS FILE KEEPS
// THEM APART. IT IS THE WHOLE REASON THE FILE IS SHAPED LIKE THIS.
//
// XACML has FOUR decisions — Permit, Deny, NotApplicable, Indeterminate — and a
// PEP has TWO outcomes, allowed and refused. They are not the same tally seen
// twice:
//
//   * A **deny-biased** PEP refuses a NotApplicable. A **permit-biased** one
//     allows it. So one repository, one request and one decision produce
//     opposite enforcement depending on which PEP asked — which is exactly the
//     case `tests/xacml_pep.js` pins over seven probes because it is the case
//     nobody writes a test for.
//   * **An undischargeable obligation turns a Permit into a refusal** (section
//     7.2). So "allowed" is not even "how many Permits": a PDP that said Permit
//     and a PEP that refused is the specification working, and it is the one
//     enforcement outcome that looks like a bug from the client side.
//
// A page that showed one number called "allows" would therefore be wrong for
// whichever of those two questions the reader had. Both are counted, side by
// side, and the page says which is which.
//
// ---------------------------------------------------------------------------
// FIVE THINGS ASK THE PDP IN THIS PROCESS, AND THREE OF THEM ENFORCE.
//
// The catalogue below is the whole list and it is DATA rather than prose,
// because `/admin/xacml/monitor` renders it and `GET
// /admin-api/xacml/monitor` publishes it: a fourth caller added without a
// row here would be decisions nobody could see, and the count on the page
// would be quietly short.
//
// A fourth row, `protected`, was the DEMONSTRATION PEP at `/xacml/protected`
// — the one whose bias was settable (`xacml.pepBias`) and the one that
// discharged obligations. It moved to the remote PEP container in #596
// (`GET /protected` there, `PEP_BIAS`), whose decisions, refusals and
// undischargeable obligations arrive on its heartbeat as the remote half.
//
//   `issuance`   `xacml_role_pep.ts`. Nine issuance sites ask it before this
//                service mints anything, through `common/issuance_gate.js`.
//   `access`     `xacml_access_pep.ts`. Every surface `common/access_gate.ts`
//                lists asks it through that gate.
//   `fga`        `fga_pep.ts` (#564). An RFC 9396 detail of an application
//                that enforces fine-grained authorization, asked through
//                `common/fga_gate.ts` at the authorization, PAR and token
//                endpoints, against that application's own policy.
//   `pdp`        `POST /xacml/pdp` — **NOT A PEP AND NOT COUNTED AS ONE.**
//                Somebody else's PEP asked this service a question and enforced
//                the answer in their own process. This service saw the
//                DECISION and never the enforcement, so that row carries the
//                four decisions and NO allowed/refused figure at all — an empty
//                cell rather than a zero, because zero would read as "it
//                refused nothing".
//
// ---------------------------------------------------------------------------
// A REMOTE PEP'S NUMBERS ARE ITS OWN AND ARE NEVER SILENTLY ADDED TO THESE.
//
// `ou=peps` already holds `xacmlPepDecisions`, `xacmlPepAllowed`,
// `xacmlPepRefused` and `xacmlPepUndischargeable` — reported by the PEP on its
// heartbeat, cumulative in ITS process. This service did not see one of those
// decisions; that is what a remote PEP IS.
//
// So the snapshot carries THREE totals rather than one: `here`, what this
// process decided and enforced; `remote`, what registered PEPs report; and
// `combined`, the sum — offered because it is the figure somebody wants for a
// deployment, and labelled on the page as arithmetic over two different kinds
// of evidence rather than as a measurement. A page that printed only the sum
// would be asserting that this service watched things it did not watch, and a
// PEP that restarts makes its own half go DOWN.
//
// ---------------------------------------------------------------------------
// THE COUNTERS ARE PER TRUST REALM, IN MEMORY, AND DIE WITH THE PROCESS.
// (Where minted state is persisted each process's row is written down too,
// `merge: 'own'`, so that several processes or nodes add up — see `merge()`.
// It is still per process: a restarted process starts its own row at zero.)
//
// Per realm because everything else in this family is: `ou=policies` is per
// realm, so a decision made under `/realm/acme` was made against acme's
// policies and adding it to the default realm's total would be counting two
// different services as one. `realms.map()` is the declaration, which is the
// rule `common/CLAUDE.md` states — **a store becomes per realm at its
// DECLARATION and nowhere else** — and `tests/realm_isolation.js` is the guard.
//
// In memory because these are OBSERVATIONS and this service persists nothing it
// observes. The audit log is already the durable record of a refusal
// (`xacml.issuance.refused`, `xacml.enforcement`), and a second durable copy
// with a different retention rule would be a second answer to "what happened".
// The page says the counters are since this process started, because a number
// with no epoch on it is a number somebody will misread.
//
// ---------------------------------------------------------------------------
// WHY THIS FILE MAY NOT REQUIRE THE CONSOLE, AND THE PAGE IS NOT HERE.
//
// `xacml_access_pep.ts` fills `common/access_gate.ts`'s decider, and that
// module is required from `common/` — early, and far above `admin-ui/admin.ts`
// at 18. If this file required `admin.js` in order to draw its own page, then
// the access PEP requiring this file would drag EVERY CONSOLE ROUTE into the
// express router at `access_gate.js`'s position (rule 1), ahead of `oauth2.js`
// and everything else. The symptom would not be an error: it would be
// `/admin/sts-metadata` reporting a different route order and a middleware
// applying to routes it was written to sit above. (Since #50's R1 requiring
// the console registers no route — `common/protocol_stack.ts` registers them
// at 18 — so that symptom is gone; loading the whole console and everything
// it requires, slot fills included, that early is not — and the console's
// requires reach `tls/tls_server.js`, which is JavaScript and DOES register
// its routes when required.)
//
// So this file counts and this file publishes a SNAPSHOT; the page that draws
// it is `/admin/xacml/monitor` in `xacml_admin.ts`, which already requires the
// console and is required at 23c where that is safe. Same split as
// `common/admin_stats.js` and the pages that render it.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `XacmlMonitor` takes the logger, the settings, the error-code
// registry, the realm registry, the replication reader, the PEP register, the
// catalogue, the counter store and the instant counting started through its
// constructor (`XacmlMonitorDeps`). The store is still declared at module
// scope, as `realms.map()`, because a store becomes per realm at its
// declaration; the catalogue is built once at load by
// `XacmlMonitor.catalogue()`, from the real logger and settings, because its
// `bias` members read the setting when they are called. The module still
// exports `PEPS`, and `record`, `snapshot` and `resetForTests` as FACADES
// forwarding to the instance the composition root builds and installs (#50's
// R2), for the unconverted modules that require it; a process without the
// root builds a default when this module loads. `XacmlMonitor` is exported
// for the root.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
// The error-code registry (a leaf). Tagged log lines only: an audit row per
// failed counter would be a second record on the path of every decision.
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
// WHAT OTHER PROCESSES DECIDED. A LIBRARY (rule 3) requiring only `config` and
// `realms`, which is what keeps this file's require list to leaves — the
// property the comment above snapshot() says makes it safe to require from
// anywhere. With one process it answers an empty array.
import replication = require('../persistence/persistence_replication');
import peps = require('./xacml_pep_registry');

type Json = Record<string, any>;

// One asker of the PDP, as the catalogue describes it.
interface PepDefinition {
  id: string;
  label: string;
  kind: string;
  where: string;
  module: string;
  guards: string;
  enforces: boolean;
  bias(): string | null;
  obligations: boolean;
}

// One asker's counters in this process.
interface CounterRow {
  decisions: number;
  allowed: number;
  refused: number;
  permit: number;
  deny: number;
  notApplicable: number;
  indeterminate: number;
  other: number;
  undischargeable: number;
  lastAt: string | null;
  lastDecision: string | null;
  lastAllowed: boolean | null;
  [field: string]: any;
}

// What an asker says about one decision.
interface Outcome {
  decision?: string;
  allowed?: boolean;
  undischargeable?: boolean;
}

// What the policy repository holds, as the caller hands it over.
interface PolicyCounts {
  total: number;
  enabled: number;
  root: any;
}

// The totals over a set of rows.
interface Totals {
  decisions: number;
  allowed: number;
  refused: number;
  unenforced: number;
  undischargeable: number;
}

// The parts of a `realms.map()` store this module uses.
interface CounterStore {
  has(id: string): boolean;
  get(id: string): CounterRow;
  set(id: string, row: CounterRow): unknown;
  clear(): void;
}

interface XacmlMonitorDeps {
  log: {
    debug(message: string): void;
    warn(message: string): void;
    error(message: string): void;
  };
  config: { value(key: string): any };
  errorCodes: { tag(code: string): string };
  realms: {
    currentId(): string;
    current(): { name?: string } | null | undefined;
  };
  replication: {
    remoteRows(handle: string, realmId?: string, key?: string): any[];
  };
  peps: { all(): Json[] };
  catalogue: PepDefinition[];
  counters: CounterStore;
  // When the counting started: stamped at require time.
  startedAt: string;
}

// The four decisions, spelled as `xacml_model.js` spells them, keyed the way a
// counter row holds them. Written here rather than imported so that this file
// requires nothing of the engine — it counts strings the engine handed to a
// PEP, and a decision value this table has not heard of lands in `other`
// rather than being dropped, which is what makes a new decision value VISIBLE
// instead of silently uncounted.
const DECISIONS: Record<string, string> = {
  Permit: 'permit', Deny: 'deny',
  NotApplicable: 'notApplicable',
  Indeterminate: 'indeterminate' };

/**
 * Counts, per trust realm, the decisions each asker of the PDP in this
 * process received and what it enforced, and reports them with the remote
 * PEPs' own counts for `/admin/xacml/monitor`.
 *
 * A decision and an enforcement are kept as two counts: a PEP's bias and
 * an undischargeable obligation make them differ.
 */
class XacmlMonitor {
  /**
   * The four external decisions, each mapped to the counter row field that
   * tallies it.
   */
  static readonly DECISIONS = DECISIONS;

  private readonly byId: Record<string, PepDefinition> = {};

  /**
   * Builds a monitor over the given dependencies, indexing the catalogue by
   * asker id.
   * @param deps - the logger, settings, realms, PEP register, catalogue,
   * counter store and start time
   */
  constructor(private readonly deps: XacmlMonitorDeps) {
    deps.log.debug("Entering XacmlMonitor.constructor().");
    const byId = this.byId;
    deps.catalogue.forEach(function (row) {
      byId[row.id] = row;
    });
    deps.log.debug("Leaving XacmlMonitor.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the dependencies built from the real modules, for the default
   * instance.
   * @returns the monitor's dependencies
   */
  static defaultDeps(): XacmlMonitorDeps {
    helpers.log.debug("Entering XacmlMonitor.defaultDeps().");
    helpers.log.debug("Leaving XacmlMonitor.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      realms: realms,
      replication: replication,
      peps: peps,
      catalogue: PEPS,
      counters: counters,
      startedAt: startedAt
    };
  }

  // -------------------------------------------------------------------------
  // THE CATALOGUE. Every asker of the PDP in this process, in the order the
  // page draws them.
  //
  // `enforces: false` is the one row that is not a PEP and it is the reason
  // this is a table with a flag rather than two lists: everything else about
  // the `/xacml/pdp` row — its decision counts, its last decision, its place on
  // the page — is identical to a PEP's, and two lists would have meant two
  // renderers that could disagree about how a decision is displayed.
  //
  // `bias` is a FUNCTION rather than a value because it was runtime-settable
  // and per realm while the demonstration PEP was here (`xacml.pepBias`,
  // #596): a value read at require time would have been the bias this
  // process started with. Every row left answers a constant.
  // -------------------------------------------------------------------------
  /**
   * Builds the catalogue of every asker of the PDP in this process, in the
   * order the page draws them; `enforces: false` marks the one row that is
   * not a PEP (`POST /xacml/pdp`).
   * @param log - the logger
   * @param _settings - the settings reader, consulted when a row's `bias()`
   * is called
   * @returns the catalogue rows
   */
  static catalogue(log: { debug(message: string): void },
                   _settings: { value(key: string): any }): PepDefinition[] {
    log.debug("Entering XacmlMonitor.catalogue().");
    const rows: PepDefinition[] = [
      { id: 'issuance',
        label: 'The issuance PEP',
        kind: 'embedded',
        where: 'common/issuance_gate.js, from nine issuance sites',
        module: 'xacml/xacml_role_pep.ts',
        guards: 'Everything this service MINTS: an access token, an ID ' +
                'token, a refresh token, a SAML 2.0 or 1.1 assertion, a ' +
                'WS-Federation or WS-Trust token, a Kerberos ticket, a ' +
                'verifiable credential, a sign-on session.',
        enforces: true,
        bias: function () {
          log.debug("Entering bias().");
          log.debug("Leaving bias().");
          return 'deny-biased (fixed)';
        },
        obligations: false },

      { id: 'access',
        label: 'The access PEP',
        kind: 'embedded',
        where: 'common/access_gate.ts, from five gated surfaces',
        module: 'xacml/xacml_access_pep.ts',
        guards: 'The admin console, the user portal, /scim/v2, the SPIRE ' +
                'Server API, and /admin-api in product mode.',
        enforces: true,
        bias: function () {
          log.debug("Entering bias().");
          log.debug("Leaving bias().");
          return 'deny-biased (fixed)';
        },
        obligations: false },

      // THE FINE-GRAINED AUTHORIZATION PEP (#564): an RFC 9396 detail of an
      // application that enforces FGA, decided by that application's own
      // policy at the authorization, PAR and token endpoints. It ENFORCES —
      // the detail is granted or refused in this process — so it carries
      // allowed and refused like the two PEPs above. Only decisions the PDP
      // reached are counted; a policy that cannot be resolved is audited
      // (`fga.decision`) and not counted, as no engine decided anything.
      // AN AUTHZEN EVALUATION DECIDED BY AN APPLICATION'S POLICY (#564, P4)
      // IS NOT COUNTED HERE but on the `authzen` row: this row counts what
      // this process ENFORCES, and that answer is enforced by the AuthZEN
      // caller in its own process — counting it here would add an allowed
      // or refused figure nobody here produced, and counting it on both rows
      // would count one decision twice.
      { id: 'fga',
        label: 'The fine-grained authorization PEP',
        kind: 'embedded',
        where: 'common/fga_gate.ts, from the authorization, PAR and token ' +
               'endpoints',
        module: 'xacml/fga_pep.ts',
        guards: 'Every RFC 9396 authorization detail whose type belongs to ' +
                'an application that enforces fine-grained authorization, ' +
                'decided against that application\'s own policy.',
        enforces: true,
        bias: function () {
          log.debug("Entering bias().");
          log.debug("Leaving bias().");
          return 'deny-biased (fixed)';
        },
        obligations: false },

      { id: 'pdp',
        label: 'The PDP endpoint',
        kind: 'endpoint',
        where: 'POST /xacml/pdp',
        module: 'xacml/xacml.ts',
        guards: 'NOTHING. Somebody else\'s Policy Enforcement Point asked ' +
                'this service a question and enforced the answer in their ' +
                'own process. This service saw the decision and never the ' +
                'enforcement.',
        enforces: false,
        bias: function () {
          log.debug("Entering bias().");
          log.debug("Leaving bias().");
          return null;
        },
        obligations: false },

      // THE AUTHZEN ENDPOINTS (#563): the PDP endpoint's case again, in
      // AuthZEN's shape. A decision is counted; the enforcement was the
      // caller's, so the allowed and refused cells stay empty. Since #564's
      // P4 an evaluation about an application that enforces fine-grained
      // authorization is decided by that application's policy and STILL
      // counted here, once: the row is the asker's, whichever policy
      // answered, and the `authzen.decision` audit row names the policy. An
      // evaluation whose policy could not be used reached no engine and is
      // not counted.
      { id: 'authzen',
        label: 'The AuthZEN endpoints',
        kind: 'endpoint',
        where: 'POST /access/v1/evaluation, POST /access/v1/evaluations',
        module: 'authzen/authzen.ts',
        guards: 'NOTHING. An AuthZEN Policy Enforcement Point asked a ' +
                'question and enforced the true or false it was told in ' +
                'its own process. Counted once per evaluation, a batch\'s ' +
                'one by one.',
        enforces: false,
        bias: function () {
          log.debug("Entering bias().");
          log.debug("Leaving bias().");
          return null;
        },
        obligations: false },

      // THE UMA PEP (#1168, #1193): one UMA 2.0 permission — a registered
      // resource and a scope — decided by the realm's uma-authorization
      // policy and the resource owner's own document. It ENFORCES — the
      // permission is put in an RPT or not, in this process — so it carries
      // allowed and refused. A resource server's fine-grained layer counts
      // on the `fga` row, as every FGA decision does.
      { id: 'uma',
        label: 'The UMA PEP',
        kind: 'embedded',
        where: 'POST /oauth2/token with the uma-ticket grant',
        module: 'uma/uma_pep.ts',
        guards: 'Every UMA 2.0 permission an RPT would carry: the realm\'s ' +
                'uma-authorization policy, then the resource owner\'s own ' +
                'document. Absence of an owner document is NotApplicable, ' +
                'which refuses.',
        enforces: true,
        bias: function () {
          log.debug("Entering bias().");
          log.debug("Leaving bias().");
          return 'deny-biased (fixed)';
        },
        obligations: true }
    ];
    log.debug("Leaving XacmlMonitor.catalogue().");
    return rows;
  }

  private emptyRow(): CounterRow {
    const { log } = this.deps;
    log.debug("Entering XacmlMonitor.emptyRow().");
    log.debug("Leaving XacmlMonitor.emptyRow().");
    return { decisions: 0, allowed: 0, refused: 0,
             permit: 0, deny: 0, notApplicable: 0, indeterminate: 0,
             other: 0,
             undischargeable: 0,
             lastAt: null, lastDecision: null, lastAllowed: null };
  }

  private rowFor(id: string): CounterRow {
    const { log, counters } = this.deps;
    log.debug("Entering XacmlMonitor.rowFor().");
    if (!counters.has(id)) {
      counters.set(id, this.emptyRow());
    }
    log.debug("Leaving XacmlMonitor.rowFor().");
    return counters.get(id);
  }

  // -------------------------------------------------------------------------
  // THE ONE CALL EVERY ASKER MAKES, AND IT IS PUT IN THE `allowed()`/
  // `refused()` FUNNEL RATHER THAN AT THE RETURN SITES.
  //
  // Each embedded PEP already has exactly two functions every one of its
  // answers passes through, which is what makes this two lines per module
  // instead of eleven — and, much more importantly, what makes a return path
  // added later counted BY CONSTRUCTION rather than by whoever adds it
  // remembering. That is the same argument `common/delegation.js`'s header
  // makes for its funnel, and the same one `crypto.js` makes about being the
  // one place this service signs.
  //
  // **IT MUST NEVER THROW INTO ITS CALLER.** Every call site is on the path of
  // an authorization decision — an issuance, a sign-in, a request to a gated
  // surface — and a counter that could fail one of those would be a monitoring
  // feature causing the outage it exists to show. So the body is wrapped and a
  // failure is logged and swallowed, which is the rule `admin_stats.js`'s
  // observers and `vc_claims.js`'s directory hooks already follow in the same
  // direction.
  // -------------------------------------------------------------------------
  /**
   * Counts one decision against an asker in the catalogue, in the current
   * realm.
   *
   * It never throws: a failure is logged and nothing is counted, and an id
   * not in the catalogue is logged and not counted.
   * @param id - the asker's catalogue id
   * @param outcome - the decision, whether the PEP allowed it and whether an
   * obligation could not be discharged
   */
  record(id: string, outcome?: Outcome | null): void {
    const { log, errorCodes, counters, catalogue } = this.deps;
    log.debug("Entering XacmlMonitor.record().");
    try {
      if (!this.byId[id]) {
        // A NAME THAT IS NOT IN THE CATALOGUE IS LOGGED AND NOT COUNTED. It
        // would otherwise appear as a row on a page whose whole claim is that
        // it lists every asker of the PDP in this process, and a row nothing
        // describes is worse than a missing one.
        log.warn(errorCodes.tag('STS-XACML-0063') +
                 'xacml: a decision was recorded against "' + id + '", ' +
                 'which is not one of ' +
                 'the ' + catalogue.length + ' askers xacml_monitor.js ' +
                 'knows about. It is NOT counted — /admin/xacml/monitor ' +
                 'claims to list every one of them, and a row with no ' +
                 'description would break that claim rather than extend ' +
                 'it. Add it to PEPS.');
        log.debug("Leaving XacmlMonitor.record().");
        return;
      }
      // -----------------------------------------------------------------
      // EVERYTHING IS READ BEFORE ANYTHING IS WRITTEN, AND THAT ORDER IS A
      // FIX RATHER THAN A STYLE.
      //
      // The first version incremented `decisions` and THEN read the outcome.
      // A caller whose object threw on a property access — which is exactly
      // what `tests/xacml_monitor.js` provokes, and what a getter, a Proxy or
      // a half-built object does in real life — left the row with the
      // decision counted and no bucket, no allowed and no refused. The row's
      // own arithmetic then no longer reconciled: `allowed + refused +
      // unenforced` was one short of `decisions`, permanently, with nothing
      // to say why.
      //
      // That is the very discrepancy the `unenforced` figure was added to
      // remove, reintroduced by the error path. So the reads happen first and
      // the writes are all-or-nothing: a throw now records NOTHING, which is
      // the only other honest option — half a count is worse than no count,
      // because it is indistinguishable from a real decision.
      // -----------------------------------------------------------------
      const said: Outcome = outcome || {};
      const decision = String(said.decision || '');
      const enforces = this.byId[id].enforces;
      const wasAllowed = enforces ? !!said.allowed : null;
      const wasUndischargeable = !!said.undischargeable;
      const bucket = DECISIONS[decision] || 'other';

      const row = this.rowFor(id);
      row.decisions += 1;
      row[bucket] += 1;
      // `allowed` is only counted where the asker ENFORCES. For the PDP
      // endpoint it is absent rather than false, and the difference is the
      // point: an undefined enforcement is "this service never saw one", and
      // `false` would have been "it refused".
      if (enforces) {
        if (wasAllowed) {
          row.allowed += 1;
        } else {
          row.refused += 1;
        }
        row.lastAllowed = wasAllowed;
      }
      if (wasUndischargeable) {
        row.undischargeable += 1;
      }
      row.lastAt = new Date().toISOString();
      row.lastDecision = decision || null;
      // -----------------------------------------------------------------
      // AND THE ROW IS SET BACK, WHICH IS WHAT JOURNALS IT (2026-09-15, #46).
      //
      // `rowFor()` hands back the live object and the lines above change it
      // in place, which a `realms.map()` cannot see: only `set()` and
      // `delete()` tell the persistence journal a key moved. So the row in
      // `sts_minted` held whatever the FIRST decision of the process wrote
      // through `rowFor()`'s `set()`, and never moved again. On one node
      // nothing reads that row. With two, each node's `merge()` adds its own
      // live tally to the OTHER node's frozen one, and the two pages disagree
      // about one service: the suite's `cluster` mode read the issuance PEP
      // at 126 on node A and 142 on node B across a page load that decided
      // nothing, and 21 then 17 in a run of that job alone — the number went
      // DOWN, which no late-arriving decision can explain.
      // `oauth2_monitor.js` always set its row back; this file did not.
      //
      // The store is declared `observation: true`, so this does not make the
      // access PEP's every console read a request the barrier holds; a
      // request that wrote anything else is held and the row commits with
      // it.
      // -----------------------------------------------------------------
      counters.set(id, row);
    } catch (error) {
      // SWALLOWED, and the comment is the reason rather than an apology: this
      // is on the path of every issuance and every gated request in the
      // service.
      log.error(errorCodes.tag('STS-XACML-0062') +
                'xacml: a decision counter threw and was ignored; the ' +
                'decision itself is unaffected: ' + error.message);
    }
    log.debug("Leaving XacmlMonitor.record().");
  }

  // -------------------------------------------------------------------------
  // THE SNAPSHOT. What `/admin/xacml/monitor` draws and `GET
  // /admin-api/xacml/monitor` answers, out of ONE call so the page and the
  // JSON cannot disagree — the rule every view in this console follows.
  //
  // `policies` comes through an argument rather than by requiring
  // `xacml_store.ts` here. Not to avoid a cycle (there is none) but because
  // this file is required by the access PEP, which is reached from `common/`:
  // keeping its require list to modules that register no route is what makes
  // it obviously safe to require from anywhere, and the caller already holds
  // the store.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // THIS PROCESS'S COUNTS FOR ONE ENFORCEMENT POINT, PLUS EVERY OTHER
  // PROCESS'S.
  //
  // `counters` is declared `merge: 'own'`: a decision count is an INCREMENT,
  // so two processes writing one row would make the page alternate between
  // their tallies while looking entirely plausible. Each writes its own and
  // the fan-in is here, in the one function that reports any of it.
  //
  // **THE `last*` FIELDS TAKE THE LATEST RATHER THAN A SUM**, which is the one
  // place a blind sum would be nonsense: "the last decision" across two
  // processes is whichever happened most recently, not both of them added
  // together. That distinction is why this is a function and not a loop over
  // Object.keys.
  // -------------------------------------------------------------------------
  private merge(id: string): CounterRow {
    const { log, counters, replication } = this.deps;
    log.debug("Entering XacmlMonitor.merge().");
    const mine = counters.has(id) ? counters.get(id) : this.emptyRow();
    const theirs = replication.remoteRows('xacml_monitor.counters',
                                          undefined, id);
    if (!theirs.length) {
      log.debug("Leaving XacmlMonitor.merge().");
      return mine;
    }
    const out: CounterRow = Object.assign(this.emptyRow(), mine);
    theirs.forEach(function (row) {
      if (!row) {
        return;
      }
      Object.keys(out).forEach(function (field) {
        if (typeof out[field] === 'number' &&
            typeof row[field] === 'number' &&
            field.indexOf('last') !== 0) {
          out[field] += row[field];
        }
      });
      if (Number(row.lastAt || 0) > Number(out.lastAt || 0)) {
        out.lastAt = row.lastAt;
        out.lastDecision = row.lastDecision;
        out.lastAllowed = row.lastAllowed;
      }
    });
    log.debug("Leaving XacmlMonitor.merge().");
    return out;
  }

  /**
   * Reports every asker's counts in this realm, merged with other nodes' rows,
   * beside the registered remote PEPs' reported counts and the totals.
   * @param policies - the repository's policy counts, drawn with the numbers
   * @returns the monitor page's document: rows, remote rows, totals, the
   * time counting started and the realm
   */
  snapshot(policies?: PolicyCounts | null): Json {
    const self = this;
    const { log, config, errorCodes, realms, peps, catalogue,
            startedAt } = this.deps;
    log.debug('Entering XacmlMonitor.snapshot().');
    const held = policies || { total: 0, enabled: 0, root: null };

    const rows = catalogue.map(function (definition) {
      const counted = self.merge(definition.id);
      return {
        id: definition.id,
        label: definition.label,
        kind: definition.kind,
        where: definition.where,
        module: definition.module,
        guards: definition.guards,
        enforces: definition.enforces,
        bias: definition.bias(),
        dischargesObligations: definition.obligations,
        decisions: counted.decisions,
        // ABSENT rather than zero where nothing enforced. See record().
        allowed: definition.enforces ? counted.allowed : null,
        refused: definition.enforces ? counted.refused : null,
        permit: counted.permit,
        deny: counted.deny,
        notApplicable: counted.notApplicable,
        indeterminate: counted.indeterminate,
        other: counted.other,
        undischargeable: counted.undischargeable,
        lastAt: counted.lastAt,
        lastDecision: counted.lastDecision,
        lastAllowed: counted.lastAllowed
      };
    });

    // The remote half, out of the register. `all()` already computes
    // `current` and `stale` per row against `syncToken()` and
    // `xacml.pepStaleAfterS`, so nothing about staleness is worked out twice.
    let remoteRows: Json[] = [];
    try {
      remoteRows = peps.all();
    } catch (error) {
      // A REGISTER THAT CANNOT BE READ MUST NOT TAKE THE PAGE DOWN. The
      // embedded half of this snapshot is this process's own memory and is
      // always answerable; the remote half needs the directory, and a build
      // with no `ldap_server.js` has none.
      log.warn(errorCodes.tag('STS-XACML-0064') +
               'xacml: the remote PEP register could not be read for the ' +
               'monitor, so only the embedded half is reported: ' +
               error.message);
      remoteRows = [];
    }
    const remote = remoteRows.map(function (row) {
      return {
        id: row.name,
        label: row.name,
        kind: 'remote',
        where: row.notifyUrl || 'pulls only — no notify URL',
        module: 'another process',
        guards: row.resource || 'not reported',
        enforces: true,
        bias: row.bias || null,
        // ITS OWN COUNTS, in its own process, reported on a heartbeat. Named
        // the same as the embedded rows' so the page has one renderer, and the
        // page says on every remote row where the numbers came from.
        decisions: Number(row.decisions || 0),
        allowed: Number(row.allowed || 0),
        refused: Number(row.refused || 0),
        undischargeable: Number(row.undischargeable || 0),
        // A REMOTE PEP DOES NOT REPORT THE FOUR DECISIONS and these are null
        // rather than zero. It reports what it ENFORCED; the breakdown by PDP
        // decision is a thing only the process that evaluated knows, and this
        // service did not evaluate.
        permit: null, deny: null, notApplicable: null, indeterminate: null,
        other: null,
        lastAt: row.lastSeen || null,
        lastDecision: null,
        lastAllowed: null,
        // The remote-only facts, which have no embedded equivalent.
        remote: {
          authenticated: !!row.authenticated,
          certificateSubject: row.certificateSubject || '',
          current: !!row.current,
          stale: !!row.stale,
          enabled: row.enabled !== false,
          registeredAt: row.registeredAt || null,
          lastSeen: row.lastSeen || null,
          syncToken: row.syncToken || '',
          policyCount: row.policyCount === undefined ? null
            : Number(row.policyCount),
          version: row.version || '',
          lastNotify: row.lastNotify || ''
        }
      };
    });

    const here = this.totalOf(rows);
    const there = this.totalOf(remote);
    const json = {
      // THE GLOBAL SECTION. What the page's tiles are drawn from.
      policies: { total: held.total, enabled: held.enabled, root: held.root },
      peps: {
        embedded: rows.filter(function (row) {
          return row.kind === 'embedded';
        }).length,
        remote: remote.length,
        // The PDP endpoint is deliberately NOT in this figure. It is not a
        // PEP, and counting it would make "how many enforcement points are
        // there" answer one too many on a service with none.
        total: rows.filter(function (row) {
          return row.kind === 'embedded';
        }).length + remote.length
      },
      decisions: {
        here: here,
        remote: there,
        // ARITHMETIC OVER TWO KINDS OF EVIDENCE, offered because it is the
        // figure a deployment wants and labelled on the page as exactly that.
        combined: { decisions: here.decisions + there.decisions,
                    allowed: here.allowed + there.allowed,
                    refused: here.refused + there.refused,
                    unenforced: here.unenforced + there.unenforced,
                    undischargeable: here.undischargeable +
                                     there.undischargeable }
      },
      // WHEN THESE NUMBERS START FROM. A count with no epoch is a count
      // somebody will read as all-time.
      since: startedAt,
      enabled: config.value('xacml.enabled') !== false,
      remotePepsEnabled: config.value('xacml.remotePeps') !== false,
      realm: { id: realms.currentId(),
               name: realms.current() ? realms.current().name : '' },
      rows: rows,
      remoteRows: remote
    };
    log.debug('Leaving XacmlMonitor.snapshot(). ' + rows.length +
              ' local asker(s), ' + remote.length + ' remote PEP(s).');
    return json;
  }

  // -------------------------------------------------------------------------
  // THE TOTALS OVER A SET OF ROWS, AND THE FOURTH FIGURE THAT MAKES THEM ADD
  // UP.
  //
  // `allowed` and `refused` skip a row that does not enforce, which is the
  // whole reason those members are null rather than 0 there: `Number(null)` is
  // 0 and would have quietly added the PDP endpoint's non-existent refusals to
  // the refusal total.
  //
  // **BUT THEN `allowed + refused` IS LESS THAN `decisions`, AND A READER WHO
  // NOTICES THAT IS OWED AN ANSWER RATHER THAN A FOOTNOTE.** The gap is real
  // and it is exactly the decisions `POST /xacml/pdp` produced for somebody
  // else's PEP: this service evaluated them and never saw what was done with
  // them. So it is COUNTED, as `unenforced`, and the page draws it — which
  // turns "4 decisions, 1 allowed, 2 refused" from an arithmetic error a reader
  // has to resolve into three numbers and the one that explains them.
  //
  // The first draft left it out and the discrepancy showed up the first time
  // the page was driven with real traffic on it. A total that does not add up
  // is the kind of thing that makes somebody distrust every other number
  // beside it.
  // -------------------------------------------------------------------------
  private totalOf(rows: Json[]): Totals {
    const { log } = this.deps;
    log.debug("Entering XacmlMonitor.totalOf().");
    const out: Totals = { decisions: 0, allowed: 0, refused: 0,
                          unenforced: 0, undischargeable: 0 };
    rows.forEach(function (row) {
      const decisions = Number(row.decisions || 0);
      out.decisions += decisions;
      if (row.allowed !== null && row.allowed !== undefined) {
        out.allowed += Number(row.allowed);
        out.refused += Number(row.refused);
      } else {
        // Every decision on a row that enforces nothing is an unenforced one.
        out.unenforced += decisions;
      }
      out.undischargeable += Number(row.undischargeable || 0);
    });
    log.debug("Leaving XacmlMonitor.totalOf().");
    return out;
  }

  // FOR THE TESTS, and named so that it cannot be mistaken for an operator
  // control. There is deliberately no button on the console that calls it: a
  // console that could zero its own monitoring would make every number on the
  // page a number somebody might have reset, and the audit log — which is the
  // durable record — cannot be reset either.
  // It clears THIS REALM'S counters and not every realm's, because that is
  // what `realms.map()`'s `clear()` means (`realmMap()` is the whole-map door)
  // — and it is the right scope: a test asserting a count runs inside the
  // realm it made the decisions in, and one that reached across realms would
  // be able to pass while the isolation was broken.
  /**
   * Clears the current realm's counters. For the tests only; no console
   * control calls it.
   */
  resetForTests(): void {
    const { log, counters } = this.deps;
    log.debug('Entering XacmlMonitor.resetForTests().');
    counters.clear();
    log.debug('Leaving XacmlMonitor.resetForTests().');
  }
}

// PER TRUST REALM. See the header: `ou=policies` is per realm, so a decision
// made under /realm/acme was made against acme's policies, and one total over
// both would be counting two logical services as one.
//
// `observation: true` (2026-09-15, #46): a decision counted is a tally of what
// a request did, so journalling it does not make a read a WRITING request that
// the cluster barrier would hold — see `record()` and `cluster_barrier.js`.
//
// `independent` (#1590 P2): every token issued writes the one `issuance` row
// of its realm, so counted in the request's unit it tied every issuance in
// flight to every other, and one that failed rolled back the rest.
const counters = realms.map({ persist: 'xacml_monitor.counters',
                              merge: 'own', observation: true,
                              independent: 'a decision counted was made, ' +
                                'whatever became of the request' });

// WHEN THE COUNTING STARTED. Declared here, above its one reader, because a
// module-level `const` used by a function defined above it is legal and reads
// like a bug — and this one is stamped at require time, which is the fact the
// page reports. (Since #50 its one reader is the instance, which is handed
// it by `XacmlMonitor.defaultDeps()`.)
const startedAt = new Date().toISOString();

// THE CATALOGUE, built once at load — see `XacmlMonitor.catalogue()`.
/**
 * The catalogue of every asker of the PDP in this process, built once at
 * load.
 */
const PEPS = XacmlMonitor.catalogue(helpers.log, config);

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<XacmlMonitor>(
  'xacml/xacml_monitor',
  () => new XacmlMonitor(XacmlMonitor.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Counts what this service's XACML authorization is doing: decisions and
 * enforcement outcomes per asker of the PDP, per trust realm.
 *
 * A leaf: it registers no route. The functions forward to the instance the
 * composition root installs.
 * @namespace
 */
export = {
  XacmlMonitor: XacmlMonitor,
  installInstance: (instance: XacmlMonitor): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  PEPS: PEPS,
  record: slot.forward('record'),
  snapshot: slot.forward('snapshot'),
  resetForTests: slot.forward('resetForTests')
};

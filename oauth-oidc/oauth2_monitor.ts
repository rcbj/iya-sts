// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oauth2_monitor.ts
//
// ---------------------------------------------------------------------------
// WHAT THE AUTHORIZATION SERVER IS DOING, COUNTED PER CLIENT (2026-09-13).
//
// The counters behind `/admin/oauth2/monitor` and its `/admin-api` operation.
// The page is the OAuth 2.0 / OpenID Connect family's monitoring page, and it
// is drawn in SECTIONS so that one family has one page however many of its
// mechanisms come to be counted; RFC 9126's pushed authorization requests are
// the first section, because they are the first mechanism here whose life
// happens across two endpoints and a browser — pushed at one, read at another,
// spent at a third moment — which is exactly the story nothing else on the
// console tells. RFC 9470's step-up is the second (2026-09-13), for the same
// kind of story told across a resource server, the authorization endpoint and
// the sign-in screen.
//
// It is `gnap/gnap_monitor.ts`'s shape, deliberately, and for its reasons:
//
//   * **a LEAF** — it requires helpers, error_codes, realms and the replication
//     reader, none of which requires it back, so `par.ts` and `oauth2.ts` can
//     call it on every request and the console can read it without either
//     dragging the other's routes forward (rule 1);
//   * **one call per event, and it NEVER throws into its caller** — every call
//     site is on the path of an authorization request, and a counter that
//     could fail one would be monitoring causing the outage it exists to show;
//   * **per realm, `merge: 'own'`** — a count is an INCREMENT, so each process
//     writes its own row and `merge()` folds in the others' rows when it is
//     READ, which keeps dispatch mode from under-reporting.
//
// EVENTS ARE A CLOSED VOCABULARY, and an unknown event is logged and not
// counted — a page whose columns are the vocabulary cannot show a count nobody
// described. `section` on each event says which section of the page draws it.
//
// **WHAT IS NOT COUNTED IS A SECRET OR A REQUEST.** A row is keyed by client_id
// and carries numbers and RFC 6749 error words; a request_uri, a parameter and
// a credential never reach this module — the live request_uris are listed by
// `par.ts`, which holds them anyway, and only while they live.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `OAuth2Monitor` takes the logger, the error-code table, the counter
// store and the replication reader through its constructor. The store is
// still declared at module scope, as `realms.map()`, because a store becomes
// per realm at its declaration. The module still exports `SECTIONS`,
// `EVENTS`, `record`, `snapshot`, `emptyRow` and `reset` for the modules that
// require it by those names — the functions, since R2, FACADES over the
// instance the composition root builds and installs; a process without the
// root builds a default one at load.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import replication = require('../persistence/persistence_replication');

// One client's counters: a number per event counter, plus these.
interface CounterRow {
  lastAt: string | null;
  lastEvent: string | null;
  errors: Record<string, number>;
  // Each event's counter, a number; `any` so a reader can add them.
  [counter: string]: any;
}

// What a caller may say about an event.
interface EventDetail {
  error?: unknown;
}

// The parts of a `realms.map()` store this module uses.
interface CounterStore {
  has(id: string): boolean;
  get(id: string): CounterRow;
  set(id: string, row: CounterRow): unknown;
  forEach(fn: (row: CounterRow, id: string) => void): void;
  clear(): void;
}

interface OAuth2MonitorDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  counters: CounterStore;
  replication: {
    remoteRows(handle: string, realmId: string | undefined,
               key: string): any[];
    remoteKeys(handle: string): string[] | null | undefined;
  };
}

// The sections of the page, in the order it draws them.
const SECTIONS = [
  { id: 'par', title: 'Pushed authorization requests (RFC 9126)' },
  // RFC 9470 (2026-09-13) — the second section, and the first whose events
  // happen at a RESOURCE server as well as at the authorization endpoint: a
  // challenge is counted against the client_id of the token it refused.
  { id: 'stepup', title: 'Step-up authentication (RFC 9470)' }
];

// event -> [counter, label, section]. The page draws these labels.
const EVENTS: Record<string, [string, string, string]> = {
  'par.pushed': ['pushed', 'authorization requests pushed (201)', 'par'],
  'par.refused': ['pushRefused', 'pushes refused', 'par'],
  'par.request_object': ['pushedObjects', 'pushes carrying a request object',
                         'par'],
  'par.dpop_bound': ['dpopBound', 'pushes bound to a DPoP key', 'par'],
  'par.redirect_relaxed': ['redirectRelaxed', 'unregistered redirect_uris ' +
                           'accepted under section 2.4', 'par'],
  'par.resolved': ['resolved', 'request_uris read at the authorization ' +
                   'endpoint', 'par'],
  'par.resolve_refused': ['resolveRefused', 'request_uris refused at the ' +
                          'authorization endpoint', 'par'],
  'par.spent': ['spent', 'request_uris spent by an authorization response',
                'par'],
  'par.expired': ['expired', 'request_uris that expired unspent', 'par'],
  'par.deleted': ['deleted', 'request_uris deleted by an administrator',
                  'par'],
  'par.required_refused': ['requiredRefused', 'plain authorization requests ' +
                           'refused because PAR is required', 'par'],
  // Each authorization-endpoint event is ONE PASS, not one flow: a request
  // sent to sign in again is counted `stepup.reauth_*` on the way out and
  // `stepup.met_after_sign_in` (or `stepup.unmet`) on the way back.
  'stepup.met_by_session': ['stepUpMetBySession', 'requirements met by the ' +
                            'session already open', 'stepup'],
  'stepup.sign_in': ['stepUpSignIn', 'sent to sign in with a requirement ' +
                     'and no session', 'stepup'],
  'stepup.reauth_max_age': ['stepUpReauthMaxAge', 'sent to sign in again ' +
                            'because max_age had elapsed', 'stepup'],
  'stepup.reauth_acr': ['stepUpReauthAcr', 'sent to sign in again because ' +
                        'the session did not meet acr_values', 'stepup'],
  'stepup.met_after_sign_in': ['stepUpMetAfterSignIn', 'requirements met by ' +
                               'the sign-in the person was sent to',
                               'stepup'],
  'stepup.unmet': ['stepUpUnmet', 'refused unmet_authentication_requirements',
                   'stepup'],
  'stepup.login_required': ['stepUpLoginRequired', 'refused login_required ' +
                            'under prompt=none', 'stepup'],
  'stepup.challenged': ['stepUpChallenged',
                        'insufficient_user_authentication ' +
                        'challenges sent by a resource server', 'stepup']
};

// The largest number of distinct error words one row keeps before it folds
// the rest into "(other)". The word comes from this service, but a table keyed
// by any value is a table somebody eventually grows.
import OauthOidcProperties = require('./properties');
const MAX_KEYS = OauthOidcProperties.MAX_KEYS;

// `independent` (#1590 P2): a client's requests all write its one row, so
// counted in the request's unit one that failed rolled back the others.
const counters = realms.map({ persist: 'oauth2_monitor.counters',
                              merge: 'own',
                              independent: 'a count is of what was asked, ' +
                                'whatever became of the request' });

const startedAt = new Date().toISOString();

/**
 * Per-client counters of what the authorization server did, per realm, behind
 * `/admin/oauth2/monitor`.
 */
class OAuth2Monitor {
  /**
   * The sections of the monitoring page, in the order it draws them.
   */
  static readonly SECTIONS = SECTIONS;
  /**
   * The closed vocabulary of events: each maps to its counter, its label and
   * its page section.
   */
  static readonly EVENTS = EVENTS;

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, error codes, the per-realm counter store and the
   *   replication reader
   */
  constructor(private readonly deps: OAuth2MonitorDeps) {
    deps.log.debug("Entering OAuth2Monitor.constructor().");
    deps.log.debug("Leaving OAuth2Monitor.constructor().");
  }

  // What the composition root passes: the deps the module built its
  // own instance from before R2, from the same imports.
  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): OAuth2MonitorDeps {
    helpers.log.debug("Entering OAuth2Monitor.defaultDeps().");
    helpers.log.debug("Leaving OAuth2Monitor.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      counters: counters,
      replication: replication
    };
  }

  /**
   * Returns a counter row with every event's counter at zero.
   *
   * @returns the empty row
   */
  emptyRow(): CounterRow {
    const { log } = this.deps;
    log.debug("Entering OAuth2Monitor.emptyRow().");
    const row: CounterRow = { lastAt: null, lastEvent: null, errors: {} };
    Object.keys(EVENTS).forEach(function (event) {
      row[EVENTS[event][0]] = 0;
    });
    log.debug("Leaving OAuth2Monitor.emptyRow().");
    return row;
  }

  // `detail.error` counts the OAuth error a refusal returned, which is the
  // column a client developer reads first.
  /**
   * Counts one event against a client. An unknown event is logged and not
   * counted, and nothing here throws into the caller.
   *
   * @param clientId - the client the event is about
   * @param event - an event name from `EVENTS`
   * @param detail - `error`, the OAuth error word a refusal returned
   */
  record(clientId: unknown, event: string, detail?: EventDetail): void {
    const { log, errorCodes, counters } = this.deps;
    log.debug("Entering OAuth2Monitor.record(). event=" + event);
    try {
      if (!EVENTS[event]) {
        log.warn(errorCodes.tag('STS-OAUTH-0427') + 'oauth2: the event "' +
                 event + '" is not in oauth2_monitor.ts\'s vocabulary and ' +
                 'was not counted. Add it to EVENTS.');
        log.debug("Leaving OAuth2Monitor.record(). Not in the vocabulary.");
        return;
      }
      const id = String(clientId || '(no client_id)').slice(0, 200);
      const said = detail || {};
      const row = counters.has(id) ? counters.get(id) : this.emptyRow();
      row[EVENTS[event][0]] = (row[EVENTS[event][0]] || 0) + 1;
      if (said.error) {
        const word = String(said.error).slice(0, 60);
        if (row.errors[word] === undefined &&
            Object.keys(row.errors).length >= MAX_KEYS) {
          row.errors['(other)'] = (row.errors['(other)'] || 0) + 1;
        } else {
          row.errors[word] = (row.errors[word] || 0) + 1;
        }
      }
      row.lastAt = new Date().toISOString();
      row.lastEvent = event;
      // Re-set, because the persistence journal sees a set and not an edit.
      counters.set(id, row);
    } catch (error) {
      log.debug("Caught in OAuth2Monitor.record(): " +
                ((error && error.message) || error));
      // SWALLOWED, for the header's reason: this is on the path of every
      // authorization request that uses PAR.
      log.error(errorCodes.tag('STS-OAUTH-0427') + 'oauth2: a counter threw ' +
                'and was ignored; the request itself is unaffected: ' +
                ((error && error.message) || error));
    }
    log.debug("Leaving OAuth2Monitor.record().");
  }

  // This process's row plus every other process's (merge: 'own').
  private merge(id: string): CounterRow {
    const { log, counters, replication } = this.deps;
    log.debug("Entering OAuth2Monitor.merge().");
    const mine = counters.has(id) ? counters.get(id) : this.emptyRow();
    const theirs = replication.remoteRows('oauth2_monitor.counters',
                                          undefined, id);
    if (!theirs.length) {
      log.debug("Leaving OAuth2Monitor.merge(). This process alone.");
      return mine;
    }
    const out = JSON.parse(JSON.stringify(mine));
    theirs.forEach(function (row) {
      if (!row) {
        return;
      }
      Object.keys(EVENTS).forEach(function (event) {
        const field = EVENTS[event][0];
        if (typeof row[field] === 'number') {
          out[field] = (out[field] || 0) + row[field];
        }
      });
      Object.keys(row.errors || {}).forEach(function (key) {
        out.errors[key] = (out.errors[key] || 0) + row.errors[key];
      });
      if (row.lastAt && (!out.lastAt || row.lastAt > out.lastAt)) {
        out.lastAt = row.lastAt;
        out.lastEvent = row.lastEvent;
      }
    });
    log.debug("Leaving OAuth2Monitor.merge().");
    return out;
  }

  // Every client_id with a row, in this process or another.
  private identifiers(): string[] {
    const { log, counters, replication } = this.deps;
    log.debug("Entering OAuth2Monitor.identifiers().");
    const out: string[] = [];
    counters.forEach(function (row, id) {
      out.push(id);
    });
    (replication.remoteKeys('oauth2_monitor.counters') || []).forEach(
      function (key) {
        if (key && out.indexOf(key) < 0) {
          out.push(key);
        }
      });
    log.debug("Leaving OAuth2Monitor.identifiers().");
    return out.sort();
  }

  // Every row merged, and the totals across them.
  /**
   * Returns every client's row, merged across processes, and the totals.
   *
   * @returns `{ startedAt, sections, events, rows, totals }`
   */
  snapshot(): any {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering OAuth2Monitor.snapshot().");
    const rows: Record<string, CounterRow> = {};
    const totals = self.emptyRow();
    self.identifiers().forEach(function (id) {
      const row = self.merge(id);
      rows[id] = row;
      Object.keys(EVENTS).forEach(function (event) {
        const field = EVENTS[event][0];
        totals[field] += row[field] || 0;
      });
      Object.keys(row.errors || {}).forEach(function (key) {
        totals.errors[key] = (totals.errors[key] || 0) + row.errors[key];
      });
      if (row.lastAt && (!totals.lastAt || row.lastAt > totals.lastAt)) {
        totals.lastAt = row.lastAt;
        totals.lastEvent = row.lastEvent;
      }
    });
    log.debug("Leaving OAuth2Monitor.snapshot(). " +
              Object.keys(rows).length + " row(s).");
    return {
      startedAt: startedAt,
      sections: SECTIONS.slice(),
      events: Object.keys(EVENTS).map(function (event) {
        return { event: event, counter: EVENTS[event][0],
                 label: EVENTS[event][1], section: EVENTS[event][2] };
      }),
      rows: rows,
      totals: totals
    };
  }

  // Forget this realm's counts — for a test. The console deliberately has no
  // Reset (`oauth2_monitor_console.ts` says why), so nothing else calls this.
  /**
   * Forgets this realm's counts. For tests; the console has no Reset.
   */
  reset(): void {
    const { log, counters } = this.deps;
    log.debug("Entering OAuth2Monitor.reset().");
    counters.clear();
    log.debug("Leaving OAuth2Monitor.reset().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<OAuth2Monitor>(
  'oauth-oidc/oauth2_monitor',
  () => new OAuth2Monitor(OAuth2Monitor.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Per-client counters of the OAuth 2.0 authorization server's activity.
 *
 * A leaf that never throws into its caller. The composition root builds the
 * instance; each function here forwards to it.
 *
 * @namespace
 */
export = {
  OAuth2Monitor: OAuth2Monitor,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: OAuth2Monitor): void => slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  SECTIONS: OAuth2Monitor.SECTIONS,
  EVENTS: OAuth2Monitor.EVENTS,
  record: slot.forward('record'),
  snapshot: slot.forward('snapshot'),
  emptyRow: slot.forward('emptyRow'),
  reset: slot.forward('reset')
};

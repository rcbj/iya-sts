// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: attention.ts
//
// ---------------------------------------------------------------------------
// SOMETHING WAITS FOR A PERSON, SAID WHERE THEY ARE (#3322).
//
// Nobody keeps a portal page open and reloads it. So whatever puts something
// before a person calls `ask()`, and the portal they have open says so and
// draws the page again; `settled()` is called when it no longer waits.
//
// IT IS A SHARED SIGNAL. `ssf.askAttention()` sends this service's own
// `attention` event about the person on the PORTAL'S stream and on no other,
// the portal's receiver checks it as it checks every other, and keeps the
// newest of each kind for each person here. An open tab collects it with the
// announcements (`GET /account-api/announcements`), one read per kind, so the
// cost does not grow with the people or with what waits.
//
// THE MAIL IS THE CALLER'S. It is for somebody who has no tab open, it names
// what waits, and each kind has a template of its own.
//
// IT IS NEVER THE ACT. What waits is stored and is on its page whether or not
// anybody could be told, so nothing here throws and nothing waits for it.
//
// A KIND IS A ROW of `KINDS`, with its sentence in the `portal` catalogs. An
// event names a kind and never an address or a sentence.
//
// A library. It registers no route.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import AgentStore = require('./agent_store');

type Json = any;

/** How long a tab can still find one. */
const KEEP_MS = 60 * 60 * 1000;

/** How far back a sweep looks, in hours. */
const SWEPT_HOURS = 48;

/** Where the portal shows each kind, below `/portal`. */
const KINDS: { [kind: string]: string } = {
  'agent-approval': '/agent-approvals',
  'agent-notice': '/agent-notifications',
  'agent-sponsorship': '/agent-sponsorships',
  'sign-in-request': '/ciba',
  'shared-access': '/shared'
};

const STATES = ['waiting', 'settled'];

interface AttentionRow {
  /** The SET's `jti`, which a tab shows once. */
  id: string;
  sub: string;
  kind: string;
  state: string;
  at: number;
}

const ROWS = {
  persist: 'attention.newest',
  indexBy: function (row: AttentionRow): string[] {
    return [AgentStore.hourOf(row.at)];
  },
  mergeRow: function (mine: AttentionRow, theirs: AttentionRow): AttentionRow {
    return theirs && theirs.at > mine.at ? theirs : mine;
  },
  expiresAt: function (row: AttentionRow): number {
    return row.at + KEEP_MS;
  }
};

const sharedRows = AgentStore.shared<AttentionRow>(ROWS);

interface AttentionDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  now(): number;
  store: AgentStore<AttentionRow>;
  subjectForName(name: string): string;
  ssf(): Json;
}

/**
 * Tells people, in the portal they have open, that something waits for them.
 */
class Attention {
  static readonly KINDS = KINDS;

  static readonly STATES = STATES;

  static readonly KEEP_MS = KEEP_MS;

  /** The store's options, for a test. */
  static readonly ROWS = ROWS;

  /**
   * @param deps - the store, the clock and what sends the signal
   */
  constructor(private readonly deps: AttentionDeps) {
    deps.log.debug("Entering Attention.constructor().");
    deps.log.debug("Leaving Attention.constructor().");
  }

  /**
   * The real modules, the transmitter behind a loader.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): AttentionDeps {
    helpers.log.debug("Entering Attention.defaultDeps().");
    helpers.log.debug("Leaving Attention.defaultDeps().");
    return { log: helpers.log, errorCodes: errorCodes,
             now: () => Date.now(), store: sharedRows,
             subjectForName: helpers.subjectForName,
             ssf: () => require('../ssf/ssf') };
  }

  private static keyOf(sub: string, kind: string): string {
    helpers.log.debug("Entering Attention.keyOf().");
    helpers.log.debug("Leaving Attention.keyOf().");
    return JSON.stringify([sub, kind]);
  }

  /**
   * Something waits for each of these people.
   *
   * @param people - usernames of the ambient realm
   * @param kind - one of `KINDS`
   */
  ask(people: string[], kind: string): void {
    const { log } = this.deps;
    log.debug("Entering Attention.ask(). " + kind);
    this.tell(people, kind, 'waiting');
    log.debug("Leaving Attention.ask().");
  }

  /**
   * It was answered, so a list that shows it is drawn again.
   *
   * @param people - usernames of the ambient realm
   * @param kind - one of `KINDS`
   */
  settled(people: string[], kind: string): void {
    const { log } = this.deps;
    log.debug("Entering Attention.settled(). " + kind);
    this.tell(people, kind, 'settled');
    log.debug("Leaving Attention.settled().");
  }

  // One signal for each person. Nobody waits for it.
  private tell(people: string[], kind: string, state: string): void {
    const { log } = this.deps;
    log.debug("Entering Attention.tell(). " + people.length);
    const failed = (e: unknown): void => {
      log.debug("Caught in Attention.tell(): " +
                ((e && (e as Error).message) || e));
      log.warn(this.deps.errorCodes.tag('STS-SSF-0176') + 'ssf: a person ' +
               'could not be told in the portal that something of the kind ' +
               '"' + kind + '" is ' + state + ': ' +
               ((e && (e as Error).message) || e));
    };
    people.forEach((name) => {
      try {
        const sub = String(this.deps.subjectForName(name) || '');
        if (sub) {
          Promise.resolve(this.deps.ssf().askAttention({ sub: sub, kind: kind,
            state: state })).catch(failed);
        }
      } catch (e) {
        failed(e);
      }
    });
    log.debug("Leaving Attention.tell().");
  }

  /**
   * Keeps what the portal's receiver took in and checked.
   *
   * @param seen - the SET's id, whom it is about, its kind and state
   * @returns whether it was kept
   */
  keep(seen: { id: string, sub: string, kind: string,
               state: string }): boolean {
    const { log, store, now } = this.deps;
    log.debug("Entering Attention.keep(). " + seen.kind);
    const known = !!seen.sub && !!seen.id && STATES.indexOf(seen.state) >= 0 &&
      Object.prototype.hasOwnProperty.call(KINDS, seen.kind);
    if (known) {
      store.put(Attention.keyOf(seen.sub, seen.kind), { id: seen.id,
        sub: seen.sub, kind: seen.kind, state: seen.state, at: now() });
    }
    log.debug("Leaving Attention.keep(). " + known);
    return known;
  }

  /**
   * What a person's tab has to say: whatever still waits, and what was
   * answered since the tab first asked. A tab shows an id once.
   *
   * @param sub - the person's subject
   * @param since - the `now` its first ask was answered with, or 0
   * @returns `{ id, at, kind, state, path }` of each, the oldest first
   */
  of(sub: string, since: number): Json[] {
    const { log, store, now } = this.deps;
    log.debug("Entering Attention.of().");
    const out = Object.keys(KINDS).map(function (kind) {
      return store.get(Attention.keyOf(sub, kind));
    }).filter(function (row): row is AttentionRow {
      return !!row && row.at + KEEP_MS > now() &&
        (row.state === 'waiting' || (since > 0 && row.at > since));
    }).sort((a, b) => a.at - b.at).map((row) => ({ id: row.id,
      at: new Date(row.at).toISOString(), kind: row.kind, state: row.state,
      path: KINDS[row.kind] }));
    log.debug("Leaving Attention.of(). " + out.length);
    return out;
  }

  /**
   * Removes what no tab can find any more.
   *
   * @returns how many
   */
  sweep(): number {
    const { log, store, now } = this.deps;
    log.debug("Entering Attention.sweep().");
    let gone = 0;
    // The hours that ended before the oldest one kept. A row a longer outage
    // left behind is never answered, and the next signal replaces it.
    for (let back = 2; back <= SWEPT_HOURS; back += 1) {
      store.keys(AgentStore.hourOf(now() - back * KEEP_MS))
        .forEach(function (key) {
          store.remove(key);
          gone += 1;
        });
    }
    log.debug("Leaving Attention.sweep(). " + gone);
    return gone;
  }
}

const attention = new Attention(Attention.defaultDeps());

export = {
  Attention: Attention,
  KINDS: KINDS,
  ask: (people: string[], kind: string): void => attention.ask(people, kind),
  settled: (people: string[], kind: string): void =>
    attention.settled(people, kind),
  keep: (seen: Json): boolean => attention.keep(seen),
  of: (sub: string, since: number): Json[] => attention.of(sub, since),
  sweep: (): number => attention.sweep()
};

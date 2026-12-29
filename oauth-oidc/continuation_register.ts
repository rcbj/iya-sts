// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: continuation_register.ts
//
// ---------------------------------------------------------------------------
// WHAT AN IDENTITY PROVIDER REMEMBERS OF A CONTINUATION CHAIN (#3513,
// draft-mcguinness-oauth-id-continuation-assertion-02 sections 4 to 6).
//
// A CHAIN is the authorization its first exchange established: the person,
// the sign-in, the first actor, what ends it, and the limits that were set
// then. None of it changes afterwards but its end. A HOP is one ID-JAG that
// was issued in it, with the hop it came from. Three rules:
//
//   * A HOP IS FOUND BY THE HASH OF ITS HANDLE. The handle is in the ID-JAG
//     and nowhere here, so a copy of this register continues nothing.
//   * AN END IS FINAL. Two nodes' copies of a row are merged with the end
//     over anything else, so a node that had not heard brings nothing back.
//   * A HOP IS AS GOOD AS THE HOPS ABOVE IT. Nothing is written on the
//     descendants of a revoked hop: each use walks to the root.
//
// The counts are the store's where the processes share one, spent in one
// statement, so two nodes cannot both take the last hop of a chain.
//
// A library: it registers no route and judges no request.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import realms = require('../common/realms');
import stsCrypto = require('../common/crypto');
import counters = require('../cluster/cluster_counters');
import cellLocator = require('../common/cell_locator');
import OauthOidcProperties = require('./properties');

type Json = any;

interface Actor {
  iss: string;
  sub: string;
}

/** The authorization a first exchange established. */
interface Chain {
  id: string;
  profileId: string;
  // The server the first ID-JAG was for, whose record permits the chain.
  audience: string;
  username: string;
  sub: string;
  root: Actor;
  client: string;
  // What the sign-in was: auth_time, acr and amr, each where it is known.
  signIn: Json;
  // `{ kind: 'session', sid }`, or `{ kind: 'grant', claims }`; `origins`,
  // the clients it descends from, where there are any (#3426).
  anchor: Json;
  /** The agent the work began with and the delegation it had, or null. */
  agent: { agentId: string, relationshipId: string, clientId: string } | null;
  // Who may continue, and to what, as it was set then.
  permits: Json;
  // What the limits of section 6.3 are counted under.
  budget: string;
  createdAt: number;
  expiresAt: number;
  ended: string;
}

/** One ID-JAG issued in a chain. */
interface Hop {
  id: string;
  chain: string;
  parent: string;
  audience: string;
  actor: Actor;
  client: string;
  jti: string;
  createdAt: number;
  expiresAt: number;
  revoked: boolean;
}

const { log } = helpers;

const BUDGET = 'oauth2.identityContinuation';

// Hot paths, both: every row a flush or an apply touches. No debug pair.
const endWins = function (mine: Json, theirs: Json): Json {
  return mine.ended ? mine : (theirs.ended ? theirs : mine);
};
const revokedWins = function (mine: Json, theirs: Json): Json {
  return mine.revoked ? mine : (theirs.revoked ? theirs : mine);
};

const chains = realms.map({ persist: 'oauth2.continuationChains',
  mergeRow: endWins, mergeOnApply: true,
  expiresAt: realms.expiryField('expiresAt', 1) });
const hops = realms.map({ persist: 'oauth2.continuationHops',
  mergeRow: revokedWins, mergeOnApply: true,
  expiresAt: realms.expiryField('expiresAt', 1) });
// The counts of a process that shares no store.
const counted = realms.map({});

/**
 * The chains and hops of the ambient realm.
 */
class ContinuationRegister {
  /** The scheduler job that removes what has expired. */
  static readonly PURGE_JOB = 'oauth2.identity-continuation-purge';

  /**
   * A new handle: 256 random bits, from which nothing can be read. In a
   * service of several cells it ends with this cell's tag, by which the token
   * endpoint finds the cell that has the chain (`common/cell_locator.ts`).
   *
   * @returns the handle
   */
  static handle(): string {
    log.debug("Entering ContinuationRegister.handle().");
    log.debug("Leaving ContinuationRegister.handle().");
    return cellLocator.stamp(
      stsCrypto.randomToken(OauthOidcProperties.CONTINUATION_BITS));
  }

  private static key(handle: string): string {
    log.debug("Entering ContinuationRegister.key().");
    log.debug("Leaving ContinuationRegister.key().");
    return stsCrypto.sha256Base64Url(handle);
  }

  /**
   * Writes a chain.
   *
   * @param chain - the chain, without its id
   * @returns the chain
   */
  static open(chain: Omit<Chain, 'id' | 'ended'>): Chain {
    log.debug("Entering ContinuationRegister.open().");
    const row: Chain = Object.assign({ id: stsCrypto.randomUuid(),
                                       ended: '' }, chain);
    chains.set(row.id, row);
    log.debug("Leaving ContinuationRegister.open().");
    return row;
  }

  /**
   * Writes the hop of one ID-JAG, before that ID-JAG is signed.
   *
   * @param handle - its handle
   * @param chain - its chain
   * @param parent - the hop it came from, or null for the first
   * @param about - `audience`, `actor`, `client` and `jti`
   * @returns the hop
   */
  static add(handle: string, chain: Chain, parent: Hop | null,
      about: Pick<Hop, 'audience' | 'actor' | 'client' | 'jti'>): Hop {
    log.debug("Entering ContinuationRegister.add().");
    const row: Hop = { id: ContinuationRegister.key(handle), chain: chain.id,
      parent: parent ? parent.id : '', audience: about.audience,
      actor: { iss: about.actor.iss, sub: about.actor.sub },
      client: about.client, jti: about.jti, createdAt: Date.now(),
      expiresAt: chain.expiresAt, revoked: false };
    hops.set(row.id, row);
    log.debug("Leaving ContinuationRegister.add().");
    return row;
  }

  /**
   * The hop a handle names, with its chain and the hops above it.
   *
   * @param handle - the handle
   * @returns the chain and the path, the hop itself first and the root last,
   *   or null where the handle or any part of the path is not known
   */
  static find(handle: string): { chain: Chain, path: Hop[] } | null {
    log.debug("Entering ContinuationRegister.find().");
    const path: Hop[] = [];
    let at: Hop | null = hops.getOrThrow(ContinuationRegister.key(handle)) ||
      null;
    while (at && path.length <= OauthOidcProperties.CONTINUATION_HOPS_MAX) {
      path.push(at);
      at = at.parent ? hops.getOrThrow(at.parent) || null : null;
    }
    const last = path[path.length - 1];
    const chain = last && !last.parent
      ? chains.getOrThrow(last.chain) as Chain : null;
    log.debug("Leaving ContinuationRegister.find(). " + !!chain);
    return chain ? { chain: chain, path: path } : null;
  }

  /**
   * Who acted along a path, the latest first, one entry for a run of hops by
   * one actor.
   *
   * @param path - `find()`'s
   * @returns the actors
   */
  static lineage(path: Hop[]): Actor[] {
    log.debug("Entering ContinuationRegister.lineage().");
    const out: Actor[] = [];
    path.forEach(function (hop: Hop): void {
      const last = out[out.length - 1];
      if (!last || last.iss !== hop.actor.iss || last.sub !== hop.actor.sub) {
        out.push({ iss: hop.actor.iss, sub: hop.actor.sub });
      }
    });
    log.debug("Leaving ContinuationRegister.lineage(). " + out.length);
    return out;
  }

  /**
   * Ends a chain, for good.
   *
   * @param id - the chain
   * @param why - the word kept with it
   * @returns whether there was one that had not ended
   */
  static end(id: string, why: string): boolean {
    log.debug("Entering ContinuationRegister.end(). " + why);
    const row = chains.getOrThrow(id) as Chain;
    const live = !!row && !row.ended;
    if (live) {
      chains.set(id, Object.assign({}, row, { ended: why }));
    }
    log.debug("Leaving ContinuationRegister.end(). " + live);
    return live;
  }

  /**
   * Revokes one hop, and with it every hop that came from it.
   *
   * @param id - the hop, by the id `list()` shows
   * @returns whether there was one that was not revoked
   */
  static revoke(id: string): boolean {
    log.debug("Entering ContinuationRegister.revoke().");
    const row = hops.getOrThrow(id) as Hop;
    const live = !!row && !row.revoked;
    if (live) {
      hops.set(id, Object.assign({}, row, { revoked: true }));
    }
    log.debug("Leaving ContinuationRegister.revoke(). " + live);
    return live;
  }

  /**
   * Takes one from a limit, in the store every process shares.
   *
   * @param what - which limit: hops, children or rate
   * @param key - what it is counted for
   * @param limit - the most there may be
   * @param period - 0, or the number of the window
   * @param expiresAt - when the count may be forgotten, in milliseconds
   * @returns a promise of `ok`, `why` (`over` or `store`) and `undo()`
   */
  static async take(what: string, key: string, limit: number, period: number,
      expiresAt: number): Promise<{ ok: boolean, why: string,
        undo: () => Promise<void> }> {
    log.debug("Entering ContinuationRegister.take(). " + what);
    const scope = BUDGET + '.' + what;
    const spend = { scope: scope, key: key, period: period, amount: 0,
      count: 1, limitAmount: null, limitCount: limit,
      expiresAtMs: expiresAt };
    let ok = false;
    let why = 'over';
    let undo = async function (): Promise<void> {
      log.debug("Entering undo().");
      log.debug("Leaving undo().");
    };
    if (counters.sharesBudgets()) {
      const spent = await counters.spendBudget(spend);
      ok = spent.ok === true;
      why = ok ? '' : String(spent.reason);
      if (ok) {
        undo = async function (): Promise<void> {
          log.debug("Entering undo(). Shared.");
          await counters.refundBudget(spend);
          log.debug("Leaving undo().");
        };
      }
    } else {
      const name = [scope, key, period].join(' ');
      const now = Number((counted.get(name) || {}).count || 0);
      ok = now < limit;
      why = ok ? '' : why;
      if (ok) {
        counted.set(name, { count: now + 1, expiresAt: expiresAt });
        undo = async function (): Promise<void> {
          log.debug("Entering undo().");
          const held = counted.get(name);
          if (held) {
            counted.set(name, { count: Math.max(0, held.count - 1),
                                expiresAt: held.expiresAt });
          }
          log.debug("Leaving undo().");
        };
      }
    }
    log.debug("Leaving ContinuationRegister.take(). " + ok);
    return { ok: ok, why: why, undo: undo };
  }

  /**
   * One page of the chains, for an administrator. No handle is in it.
   *
   * @param after - where the page before said this one starts, or ''
   * @returns the chains, each with its hops, and where the next page starts
   */
  static list(after: string):
      { rows: Array<Chain & { hops: Hop[] }>, next: string } {
    log.debug("Entering ContinuationRegister.list().");
    const page = chains.pageFrom(after);
    const ids = new Set(page.rows.map((one: Json) => String(one.key)));
    const under = new Map<string, Hop[]>();
    hops.forEach(function (hop: Hop): void {
      if (ids.has(hop.chain)) {
        under.set(hop.chain, (under.get(hop.chain) || []).concat([hop]));
      }
    });
    log.debug("Leaving ContinuationRegister.list(). " + page.rows.length);
    return { next: page.next, rows: page.rows.map(function (one: Json) {
      return Object.assign({}, one.value, {
        hops: (under.get(String(one.key)) || []).sort(function (a, b) {
          return a.createdAt - b.createdAt;
        }) });
    }) };
  }

  /**
   * Removes what has expired from the ambient realm.
   *
   * @returns how many rows
   */
  static purge(): number {
    log.debug("Entering ContinuationRegister.purge().");
    const now = Date.now();
    let gone = 0;
    [chains, hops, counted].forEach(function (store: Json): void {
      const old: string[] = [];
      store.forEach(function (row: Json, key: string): void {
        if (row && Number(row.expiresAt) <= now) {
          old.push(key);
        }
      });
      old.forEach(function (key): void {
        store.delete(key);
      });
      gone += old.length;
    });
    log.debug("Leaving ContinuationRegister.purge(). " + gone);
    return gone;
  }
}

export = ContinuationRegister;

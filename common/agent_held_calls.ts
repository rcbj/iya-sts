// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_held_calls.ts
//
// ---------------------------------------------------------------------------
// A CALL THAT WAITS FOR A PERSON, AND IS SENT AGAIN (#3328).
//
// The approval is `agent_approvals.ts`'s, whole: who is asked and told, what
// they see, the one spend across the cluster. What is added is how a caller
// that names no transaction finds its request again.
//
// THE CALL IS THE KEY, NOT THE STATE. `callOf()` is a digest of the agent,
// the delegation, the session, the token's scopes and audiences, the
// operation, the resource and the exact arguments. A request is looked up by
// it alone. The state a caller was given (`requestState` of MCP) is compared
// with what is kept for that request, which is a hash. So whoever only holds
// a state has the answer a wrong one gets.
//
// ONE REQUEST FOR ONE CALL. A caller that repeats with a wrong state, or
// with none, is told of the request that waits, and given another state for
// it. It makes no second one and nobody is told twice. A new request is made
// only by a call WITHOUT a state, and only when the last one was used. One
// that was denied, was withdrawn or ran out is refused until its row is gone
// (`AgentApprovals.RETAIN_MS`), so an agent cannot ask until somebody is
// tired of it.
//
// AT ANOTHER NODE. The transaction's id is the call and a number, so two
// nodes that ask at once ask for one id, and `agent_approvals.ts`'s claim
// lets one of them. Before anything is asked for or refused on a request
// that is not here, this node reads what the others wrote. Where it cannot,
// nothing is decided.
//
// Nothing here permits a call: `ok` says that an approval was spent on it,
// and the door asks its policies again.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
import approvals = require('./agent_approvals');

type Json = any;

const { log } = helpers;

const AgentApprovals: Json = approvals.constructor;

// What a state starts with, so that a tool's own is not taken for one.
const PREFIX = 'sts-hold.';

const STATE = /^sts-hold\.[A-Za-z0-9_-]{20,128}$/;

const GONE = 'No request waits for this call.';

const UNKNOWN = 'Whether a request waits for this call could not be read.';

/** What becomes of a call. */
interface Settled {
  /** An approval was spent on it. */
  ok: boolean;
  /** The state to send it again with, while a person is asked. */
  state?: string;
  /** What was approved, as the approval names it. */
  transaction?: Json;
  /** Why it is refused: its code, and whether that may be known later. */
  code?: string;
  unknown?: boolean;
}

interface HeldDeps {
  approvals: Json;
  catchUp(): Promise<boolean>;
  now(): number;
}

/**
 * The calls that wait for a person.
 */
class AgentHeldCalls {
  static readonly PREFIX = PREFIX;

  static readonly CODE_GONE = 'STS-AGENT-0920';

  static readonly CODE_UNKNOWN = 'STS-AGENT-0921';

  /**
   * @param deps - the approvals, how to hear of the other nodes, the clock
   */
  constructor(private readonly deps: HeldDeps) {
    log.debug("Entering AgentHeldCalls.constructor().");
    log.debug("Leaving AgentHeldCalls.constructor().");
  }

  /**
   * The real dependencies.
   *
   * @returns the dependencies
   */
  static defaultDeps(): HeldDeps {
    log.debug("Entering AgentHeldCalls.defaultDeps().");
    log.debug("Leaving AgentHeldCalls.defaultDeps().");
    return {
      approvals: approvals,
      catchUp: AgentHeldCalls.catchUp,
      now: function (): number {
        return Date.now();
      }
    };
  }

  // Reads what the other nodes wrote. False where that was not possible.
  private static async catchUp(): Promise<boolean> {
    log.debug("Entering AgentHeldCalls.catchUp().");
    let heard = true;
    try {
      const store = require('../persistence/persistence');
      if (store.clusterStore()) {
        const state = await store.syncNow();
        // A process that coordinates with nobody has nothing to hear.
        heard = !state || state.caughtUp !== false ||
          state.coordinating === false;
      }
    } catch (e) {
      log.debug("Caught in AgentHeldCalls.catchUp(): " +
                ((e && (e as Error).message) || e));
      heard = false;
    }
    log.debug("Leaving AgentHeldCalls.catchUp(). " + heard);
    return heard;
  }

  // One refusal.
  private static refuse(code: string, why: string, unknown?: boolean):
      Settled {
    log.debug("Entering AgentHeldCalls.refuse(). " + code + ' ' + why);
    log.debug("Leaving AgentHeldCalls.refuse().");
    return { ok: false, code: code, unknown: unknown === true };
  }

  /**
   * What tells a call from every other.
   *
   * @param asked - the agent, the delegation, the session, the scopes, the
   *   audiences and the transaction without its id
   * @param exact - the arguments as canonical JSON. A person is shown text,
   *   where the number 5 and the string "5" are the same
   * @returns the digest, or '' where something is missing
   */
  callOf(asked: Json, exact: string): string {
    log.debug("Entering AgentHeldCalls.callOf().");
    const hash = this.deps.approvals.transactionHash(Object.assign({}, asked,
      { transaction: Object.assign({}, asked.transaction,
                                   { transaction_id: 'call' }) }));
    const out = hash ? stsCrypto.digest('sha256',
      JSON.stringify(['agent-call', 1, hash, exact]), 'base64url') : '';
    log.debug("Leaving AgentHeldCalls.callOf(). " + !!out);
    return out;
  }

  // Whether a request can still let its call through.
  private live(row: Json): boolean {
    log.debug("Entering AgentHeldCalls.live().");
    const yes = !!row && row.expiresAt > this.deps.now() &&
      (row.state === 'pending' || row.state === 'approved');
    log.debug("Leaving AgentHeldCalls.live(). " + yes);
    return yes;
  }

  // A state to hand out, and what is kept of it.
  private issue(): { state: string, kept: string } {
    log.debug("Entering AgentHeldCalls.issue().");
    const state = PREFIX + stsCrypto.digest('sha256', stsCrypto.randomUuid() +
      stsCrypto.randomUuid(), 'base64url');
    log.debug("Leaving AgentHeldCalls.issue().");
    // The time first, so that the newest sort last.
    return { state: state, kept: this.deps.now().toString(36)
      .padStart(10, '0') + '.' + AgentHeldCalls.hashOf(state) };
  }

  private static hashOf(state: string): string {
    log.debug("Entering AgentHeldCalls.hashOf().");
    log.debug("Leaving AgentHeldCalls.hashOf().");
    return stsCrypto.digest('sha256', state, 'base64url');
  }

  // Whether a state is one this request's caller was given.
  private static given(row: Json, state: string): boolean {
    log.debug("Entering AgentHeldCalls.given().");
    const hash = state ? AgentHeldCalls.hashOf(state) : '';
    const yes = !!hash && (row.tickets || []).some(function (one: string) {
      return one.slice(one.indexOf('.') + 1) === hash;
    });
    log.debug("Leaving AgentHeldCalls.given(). " + yes);
    return yes;
  }

  /**
   * Asks a person about a call, or spends what they approved.
   *
   * @param asked - what `AgentApprovals.settle()` is asked, its transaction
   *   without an id
   * @param exact - the call's arguments as canonical JSON
   * @param sent - the state the call came with, or ''. One that is not ours
   *   counts as none
   * @returns a promise of what becomes of the call. It does not reject
   */
  async settle(asked: Json, exact: string, sent: string): Promise<Settled> {
    log.debug("Entering AgentHeldCalls.settle().");
    let out: Settled;
    try {
      out = await this.settled(asked, exact, STATE.test(sent) ? sent : '');
    } catch (e) {
      log.debug("Caught in AgentHeldCalls.settle(): " +
                ((e && (e as Error).message) || e));
      out = AgentHeldCalls.refuse(AgentHeldCalls.CODE_UNKNOWN, UNKNOWN, true);
    }
    log.debug("Leaving AgentHeldCalls.settle(). " + out.ok);
    return out;
  }

  private async settled(asked: Json, exact: string, sent: string):
      Promise<Settled> {
    log.debug("Entering AgentHeldCalls.settled().");
    const register = this.deps.approvals;
    const call = this.callOf(asked, exact);
    if (!call) {
      log.debug("Leaving AgentHeldCalls.settled(). Incomplete.");
      return AgentHeldCalls.refuse(AgentApprovals.CODE_NO_TRANSACTION,
                                   'something of the call is missing');
    }
    let row = register.forCall(call);
    if (!this.live(row)) {
      if (!await this.deps.catchUp()) {
        log.debug("Leaving AgentHeldCalls.settled(). The others not heard.");
        return AgentHeldCalls.refuse(AgentHeldCalls.CODE_UNKNOWN, UNKNOWN,
                                     true);
      }
      row = register.forCall(call);
    }
    const kept = !!row && row.expiresAt + AgentApprovals.RETAIN_MS >
      this.deps.now();
    const used = kept && row.state === 'spent';
    const out = this.live(row)
      ? await this.again(row, asked, sent)
      // What it was asked about is over. Only a call that is a new one, and
      // says so by naming no state, is asked about anew.
      : (sent || (kept && !used)
        ? AgentHeldCalls.refuse(!kept ? AgentHeldCalls.CODE_GONE
          : (used ? AgentApprovals.CODE_SPENT
            : (row.state === 'pending' || row.state === 'expired'
              ? AgentApprovals.CODE_EXPIRED : AgentApprovals.CODE_DENIED)),
        GONE)
        : await this.first(call, kept ? row : null, asked));
    log.debug("Leaving AgentHeldCalls.settled(). " + out.ok);
    return out;
  }

  // A call whose request is there: it waits, or it was approved.
  private async again(row: Json, asked: Json, sent: string):
      Promise<Settled> {
    log.debug("Entering AgentHeldCalls.again().");
    const register = this.deps.approvals;
    const given = AgentHeldCalls.given(row, sent);
    let out: Settled;
    if (row.state === 'approved' && !given) {
      out = this.another(row);
    } else {
      // While it is pending this puts it to the group behind the person,
      // once their part of the time is over.
      out = this.read(await register.settle(AgentHeldCalls.about(asked,
        row.transaction)), row.transaction, given ? sent : '');
      if (out.state === '') {
        out = this.another(row);
      }
    }
    log.debug("Leaving AgentHeldCalls.again(). " + out.ok);
    return out;
  }

  // The question with its transaction, which `refusal` is told as well.
  private static about(asked: Json, transaction: Json): Json {
    log.debug("Entering AgentHeldCalls.about().");
    log.debug("Leaving AgentHeldCalls.about().");
    return Object.assign({}, asked, {
      transaction: Object.assign({}, transaction),
      refusal: function (): Json {
        return asked.refusal(transaction);
      } });
  }

  // Another state for a request that is there.
  private another(row: Json): Settled {
    log.debug("Entering AgentHeldCalls.another().");
    const next = this.issue();
    this.deps.approvals.addTicket(row.key, next.kept);
    log.debug("Leaving AgentHeldCalls.another().");
    return { ok: false, state: next.state };
  }

  // A call nobody was asked about yet. `last` is the request that was used.
  private async first(call: string, last: Json, asked: Json):
      Promise<Settled> {
    log.debug("Entering AgentHeldCalls.first().");
    const next = this.issue();
    const number = last ? Number(String(last.transaction.transaction_id)
      .split('.').pop()) + 1 : 1;
    const transaction = Object.assign({}, asked.transaction,
      { transaction_id: 'call-' + call.slice(0, 22) + '.' + number });
    const out = this.read(await this.deps.approvals.settle(Object.assign(
      AgentHeldCalls.about(asked, transaction),
      { call: call, ticket: next.kept })), transaction, next.state);
    log.debug("Leaving AgentHeldCalls.first(). " + number);
    return out;
  }

  // What `AgentApprovals.settle()` answered.
  private read(settled: Json, transaction: Json, state: string): Settled {
    log.debug("Entering AgentHeldCalls.read().");
    const code = String(errorCodes.codeOf(settled) || '');
    let out: Settled;
    if (settled && settled.ok === true) {
      out = { ok: true, transaction: transaction };
    } else if (code === AgentApprovals.CODE_PENDING) {
      out = { ok: false, state: state };
    } else {
      out = AgentHeldCalls.refuse(code || AgentHeldCalls.CODE_UNKNOWN, '',
        !code || code === AgentApprovals.CODE_UNCONFIRMED);
    }
    log.debug("Leaving AgentHeldCalls.read(). " + out.ok);
    return out;
  }
}

const shared = new AgentHeldCalls(AgentHeldCalls.defaultDeps());

/**
 * Calls that wait for a person's approval (#3328).
 *
 * @namespace
 */
export = {
  AgentHeldCalls: AgentHeldCalls,
  settle: (asked: Json, exact: string, sent: string): Promise<Settled> =>
    shared.settle(asked, exact, sent)
};

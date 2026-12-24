// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_approvals.ts
//
// ---------------------------------------------------------------------------
// WHAT WAITS IN ANOTHER CELL FOR A PERSON HOMED IN THIS ONE (#3259).
//
// A transaction an agent asks a person to approve is a row of the cell the
// agent asked in, and the approval is spent there by one claim. The person's
// portal is at home. So home asks and the row stays: no cell copies it, and
// there is one place where it is answered.
//
// HOME ASKS WHEN THE PERSON OPENS THE LIST, every other cell at once, with one
// short limit for all of them (`agent-approvals-waiting`). Nothing asks at
// any other time. A cell that did not answer is said on the page, which never
// says that nothing waits when it does not know.
//
// THE CELL THAT HOLDS THE ROWS DECIDES. That the person is homed in the cell
// that asks is read from the routing index, and who they are from their UUID;
// whether they are an approver from its own rows, with `cell_people.ts` for
// what only home knows; whether the rows may leave from the transfer policy
// (purpose `agent-approval`), for this person. Where they may not leave, home
// is told how many there are. The person may then open that cell's own page
// through home, as every request to another cell is relayed, unless the realm
// refuses to serve them from there at all.
//
// AN ANSWER GOES TO THE CELL THAT HOLDS THE ROW (`agent-approval-answer`),
// which asks its own policy, measures the age of the sign-in by its own clock
// against its own setting, and claims the answer as it does for its own
// people. Of two answers one counts. IT IS SENT ONCE. Where no reply came the
// outcome is not known: that is what the person is told, the list is read
// again, and nothing here sends it a second time.
//
// A TAG STANDS FOR A CELL on the page. It is keyed over the realm and the
// person as well, so one that was seen by somebody else, or in another realm,
// names nothing.
//
// A NOTICE goes through the person's home (`tell()`): their address and their
// language are there. It is queued (`cell_deliveries.ts`), so a home that is
// down gets it later.
//
// A LIBRARY with no route. `common/protocol_stack.ts` has it register its
// operations (`install()`). In a service of one cell nothing here is asked.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import cells = require('./cells');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import HttpStatus = require('./http_status');
import CommonProperties = require('./properties');

const log = bunyan.createLogger({ name: 'sts-cell-approvals' });

type Json = any;

// The inter-cell operations, and what the transfer policy is told they are
// for.
const WAITING_OP = 'agent-approvals-waiting';
const ANSWER_OP = 'agent-approval-answer';
const NOTICE_OP = 'agent-approval-notice';
const PURPOSE = 'agent-approval';

const UNHEARD = 'STS-CELL-0222';
const WITHHELD = 'STS-CELL-0223';
const UNKNOWN = 'STS-CELL-0224';
const UNSENT = 'STS-CELL-0225';
const NO_CELL = 'STS-CELL-0226';
const NOT_HOME = 'STS-CELL-0227';
const UNTOLD = 'STS-CELL-0228';
const GEOFENCE = 'STS-CELL-0183';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// What another cell may answer an answer with.
const STATUSES: number[] = [HttpStatus.BAD_REQUEST, HttpStatus.FORBIDDEN,
                            HttpStatus.SERVICE_UNAVAILABLE];
const SAID: Record<string, [string, string]> = {
  [UNKNOWN]: ['portalAgents.approvals.notKnown', 'The region that holds ' +
    'this request did not say whether your answer was recorded. The list ' +
    'below is read again. Answer again only if the request is still there.'],
  [UNSENT]: ['portalAgents.approvals.notSent', 'The region that holds this ' +
    'request could not be reached, so nothing was recorded. Try again later.'],
  [NO_CELL]: ['portalAgents.approvals.noSuch',
              'No such request waits for you.'],
  [UNHEARD]: ['portalAgents.approvals.regionSilent', 'That region did not ' +
    'answer, so something may be waiting for you there. Try again later.'],
  [GEOFENCE]: ['portalAgents.approvals.regionRefuses', 'This realm does not ' +
    'let you open or answer that region\'s requests from here.']
};

/** The signed-in person, as home knows them. */
interface Asker {
  // `urn:uuid:<entryUUID>` and the login name.
  subject: string;
  username: string;
  clientId: string;
  // Every other party of their token, and whether it was delegated.
  parties: Json[];
  delegated: boolean;
}

/** What a cell holds for a person, or why home cannot say. */
interface Held {
  cell: string;
  tag: string;
  answer: Json;
}

interface CellApprovalsDeps {
  isMulti(): boolean;
  here(): string;
  peers(): string[];
  currentRealm(): string;
  inRealm<T>(realmId: string, fn: () => T): T;
  homesOf(realmId: string, asked: { kind: string, value: string }[]):
    Promise<string[]>;
  call(cellId: string, op: string, body: Json, opts?: Json): Promise<Json>;
  deliver(cellId: string, op: string, body: Json): unknown;
  release(realmId: string, asking: string, subject: string):
    { allowed: boolean, why: string };
  serve(realmId: string, asking: string, subject: string):
    { allowed: boolean, why: string };
  digest(text: string): string;
  now(): number;
  // The people of another cell, and who a subject is in this realm.
  people(): Json;
  // Applies what this cell's other processes and nodes have committed, and
  // says whether that was done.
  synced(): Promise<boolean>;
  person(value: string): Json;
  // The portal's own reading and answering of what is held here.
  portal(): Json;
  // Whether a row here names them, before anybody is asked who they are.
  any(subject: string, username: string): boolean;
  describe(who: Json): Json;
  durably<T>(name: string, fn: () => Promise<T>): Promise<T>;
  nameOf(agentId: string): string;
  mail(): Json;
  text(username: string, key: string): string;
}

/**
 * Lists and answers, for a person homed here, what other cells hold for them,
 * and does the same for the people of other cells.
 */
class CellApprovals {
  // What was last logged of a cell, so that a state is logged when it
  // changes and not at each question.
  private readonly states = new Map<string, string>();

  /**
   * @param deps - the cells, the channel, the policy and the registers
   */
  constructor(private readonly deps: CellApprovalsDeps) {
    log.debug("Entering CellApprovals.constructor().");
    log.debug("Leaving CellApprovals.constructor().");
  }

  /**
   * The real ones, each required when it is first asked.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): CellApprovalsDeps {
    log.debug("Entering CellApprovals.defaultDeps().");
    const transfer = (realmId: string, asking: string, subject: string): Json =>
      ({ realm: realmId, homeCell: cells.id(), servingCell: asking,
         purpose: PURPOSE, subject: subject });
    log.debug("Leaving CellApprovals.defaultDeps().");
    return {
      isMulti: () => cells.isMulti(),
      here: () => cells.id(),
      peers: () => cells.peers().map((one) => String(one.id)),
      currentRealm: () => String(realms.currentId() || ''),
      inRealm: (realmId, fn) => realms.run(realms.get(realmId), fn),
      homesOf: (realmId, asked) =>
        require('./cell_routing').homesOf(realmId, asked),
      call: (cellId, op, body, opts) =>
        require('./cell_channel').call(cellId, op, body, opts),
      deliver: (cellId, op, body) =>
        require('./cell_deliveries').deliver(cellId, op, body),
      release: (realmId, asking, subject) => require('./cell_transfer')
        .releaseDecision(transfer(realmId, asking, subject)),
      serve: (realmId, asking, subject) => require('./cell_transfer')
        .serveDecision(transfer(realmId, asking, subject)),
      digest: (text) => String(require('./keystore')
        .keyedDigest('agent-approval-cell', text) || ''),
      now: () => Date.now(),
      people: (): Json => require('./cell_people'),
      synced: async () => {
        const store = require('../persistence/persistence');
        const state = store.clusterStore() ? await store.syncNow() : null;
        // A process that coordinates with nobody has nothing to hear.
        return !state || state.caughtUp !== false ||
          state.coordinating === false;
      },
      person: (value) => require('./agents').person(value),
      portal: (): Json => require('../portal/portal_agent_approvals'),
      any: (subject, username) =>
        require('./agent_approvals').anyFor(username) ||
        require('./agent_standing').anyFor(subject),
      describe: (who) => require('./agent_administration').describe(who),
      durably: (name, fn) =>
        require('../persistence/write_scope').durably(name, fn),
      nameOf: (agentId) => require('./agent_approvers').nameOf(agentId),
      mail: (): Json => require('./mail'),
      text: (username, key) => require('./page_locale').forPage({
        application: 'sts-user-portal', username: username }).text(key)
    };
  }

  /**
   * Registers the operations other cells ask.
   */
  install(): void {
    log.debug("Entering CellApprovals.install().");
    const self = this;
    const channel = require('./cell_channel');
    const peer = (ctx: Json): string => String((ctx && ctx.peer) || '');
    channel.registerOp(WAITING_OP, function (body: Json, ctx: Json) {
      return self.opWaiting(body, peer(ctx));
    });
    channel.registerOp(ANSWER_OP, function (body: Json, ctx: Json) {
      return self.opAnswer(body, peer(ctx));
    });
    channel.registerOp(NOTICE_OP, function (body: Json, ctx: Json) {
      return self.opNotice(body, peer(ctx));
    });
    log.debug("Leaving CellApprovals.install().");
  }

  // -------------------------------------------------------------------------
  // AT HOME.
  // -------------------------------------------------------------------------

  // The opaque name of a cell for one person of one realm, or '' without a
  // key to make it with.
  private tagOf(subject: string, cellId: string): string {
    log.debug("Entering CellApprovals.tagOf().");
    log.debug("Leaving CellApprovals.tagOf().");
    return this.deps.digest(JSON.stringify([this.deps.currentRealm(),
      subject.toLowerCase(), cellId]))
      .slice(0, CommonProperties.CELL_APPROVALS_TAG);
  }

  // The cell a tag stands for, for this person and realm, or ''.
  private cellOf(subject: string, tag: string): string {
    log.debug("Entering CellApprovals.cellOf().");
    const found = tag && this.deps.isMulti()
      ? this.deps.peers().filter((one) => this.tagOf(subject, one) === tag)[0]
      : '';
    log.debug("Leaving CellApprovals.cellOf(). " + !!found);
    return found || '';
  }

  // Logs what a cell is now, where that is not what it was.
  private stateIs(key: string, state: string, write: () => void): void {
    log.debug("Entering CellApprovals.stateIs().");
    if ((this.states.get(key) || '') !== state) {
      if (state) {
        this.states.set(key, state);
      } else {
        this.states.delete(key);
      }
      write();
    }
    log.debug("Leaving CellApprovals.stateIs().");
  }

  private questionOf(who: Asker): Json {
    log.debug("Entering CellApprovals.questionOf().");
    log.debug("Leaving CellApprovals.questionOf().");
    return { realm: this.deps.currentRealm(), subject: who.subject,
             username: who.username, clientId: who.clientId,
             parties: who.parties, delegated: who.delegated };
  }

  // One cell's answer; null where there was none in time.
  private async ask(cellId: string, body: Json, limit: AbortSignal):
      Promise<Json> {
    log.debug("Entering CellApprovals.ask(). " + cellId);
    let out: Json = null;
    let why = '';
    try {
      // The signal ends the call. The race ends the wait where what the call
      // does before it dials takes too long.
      const got = await Promise.race([
        this.deps.call(cellId, WAITING_OP, body, { signal: limit }),
        new Promise((_resolve, reject) => {
          limit.addEventListener('abort', () =>
            reject(new Error('it did not answer in time')));
        })]);
      const read = got && typeof got === 'object' && (got.withheld === true ||
        (Array.isArray(got.rows) && Array.isArray(got.standing)));
      out = read ? got : null;
      why = read ? '' : (got && got.unanswered
        ? 'it could not say (' + String(got.unanswered) + ')'
        : 'its answer is not one to the question');
    } catch (e) {
      log.debug("Caught in CellApprovals.ask(): " +
                ((e && (e as Error).message) || e));
      why = String((e && (e as Error).message) || e);
    }
    this.stateIs('silent ' + cellId, why ? 'silent' : '', function () {
      if (why) {
        log.warn(errorCodes.tag(UNHEARD) + 'cells: cell "' + cellId +
                 '" did not say which approvals wait there for a person ' +
                 'homed here (' + why + '). The page says that something ' +
                 'may be missing. This is logged again when it changes.');
      } else {
        log.info('cells: cell "' + cellId + '" says again which approvals ' +
                 'wait there.');
      }
    });
    log.debug("Leaving CellApprovals.ask(). " + !!out);
    return out;
  }

  /**
   * What the other cells hold for a person, asked of all of them at once.
   *
   * @param who - the person, from their own verified token
   * @returns a promise of `{ rows, standing, standingTotal, elsewhere }`:
   *   each row with the `region` it is answered in, and in `elsewhere` one
   *   entry for each cell whose rows are not all here, with the reason
   */
  async waiting(who: Asker): Promise<Json> {
    log.debug("Entering CellApprovals.waiting().");
    const out: Json = { rows: [], standing: [], standingTotal: 0,
                        elsewhere: [] };
    const peers = this.deps.isMulti() ? this.deps.peers() : [];
    if (!peers.length) {
      log.debug("Leaving CellApprovals.waiting(). One cell.");
      return out;
    }
    const question = this.questionOf(who);
    const limit = AbortSignal.timeout(
      CommonProperties.CELL_APPROVALS_ANSWER_MS);
    const named = !!who.subject;
    const all: Held[] = await Promise.all(peers.map(async (cell) => {
      const tag = named ? this.tagOf(who.subject, cell) : '';
      return { cell: cell, tag: tag,
               answer: tag ? await this.ask(cell, question, limit) : null };
    }));
    all.forEach(function (one) {
      const got = one.answer;
      const missing = function (reason: string, waiting: number,
                                standing: number, view: boolean): void {
        out.elsewhere.push({ region: one.tag, reason: reason,
          waiting: waiting, standing: standing, view: view });
      };
      if (!got) {
        missing('silent', 0, 0, false);
      } else if (got.withheld === true) {
        missing('withheld', Number(got.waiting) || 0,
                Number(got.standingTotal) || 0, got.view === true);
      } else {
        const mark = (row: Json): Json =>
          Object.assign({}, row, { region: one.tag });
        const rows = got.rows.slice(0, CommonProperties.CELL_APPROVALS_ROWS);
        const standing = got.standing.slice(0,
          CommonProperties.CELL_APPROVALS_STANDING);
        const more = Math.max(0, (Number(got.total) || 0) - rows.length);
        const others = Math.max(0,
          (Number(got.standingTotal) || 0) - standing.length);
        out.rows.push(...rows.map(mark));
        out.standing.push(...standing.map(mark));
        out.standingTotal += standing.length + others;
        if (more || others) {
          missing('more', more, others, true);
        }
      }
    });
    log.debug("Leaving CellApprovals.waiting(). " + out.rows.length);
    return out;
  }

  // What the page is refused with: the code, and the sentence as a message.
  private refusal(code: string, status: number): Json {
    log.debug("Entering CellApprovals.refusal(). " + code);
    log.debug("Leaving CellApprovals.refusal().");
    return { ok: false, code: code, status: status, errors: [SAID[code][1]],
             messages: [{ key: SAID[code][0] }] };
  }

  /**
   * One page of what a single cell holds, as that cell draws it.
   *
   * @param who - the person
   * @param tag - which cell
   * @param page - the page, from 1
   * @returns a promise of `{ ok: true, view }` or a refusal
   */
  async view(who: Asker, tag: string, page: number): Promise<Json> {
    log.debug("Entering CellApprovals.view().");
    const cell = this.cellOf(who.subject, tag);
    if (!cell) {
      log.debug("Leaving CellApprovals.view(). No such cell.");
      return this.refusal(NO_CELL, HttpStatus.BAD_REQUEST);
    }
    const got = await this.ask(cell, Object.assign(this.questionOf(who),
      { view: true, page: page }), AbortSignal.timeout(
      CommonProperties.CELL_APPROVALS_ANSWER_MS));
    if (!got || got.withheld === true) {
      log.debug("Leaving CellApprovals.view(). Not shown.");
      return got ? this.refusal(GEOFENCE, HttpStatus.FORBIDDEN)
        : this.refusal(UNHEARD, HttpStatus.SERVICE_UNAVAILABLE);
    }
    const mark = (row: Json): Json => Object.assign({}, row, { region: tag });
    log.debug("Leaving CellApprovals.view().");
    return { ok: true, view: { kind: 'tasks', region: tag,
      rows: got.rows.map(mark), paging: got.paging,
      standing: got.standing.map(mark),
      standingTotal: Number(got.standingTotal) || 0 } };
  }

  /**
   * Sends a person's answer to the cell that holds the row. It is sent once,
   * whatever becomes of it.
   *
   * @param who - the person
   * @param tag - which cell
   * @param asked - `action`, `id`, `endSession`, `repeat`, `amr`, and
   *   `signIn` as `{ at, classes }`
   * @returns a promise of the outcome, as the portal answers it
   */
  async answer(who: Asker, tag: string, asked: Json): Promise<Json> {
    log.debug("Entering CellApprovals.answer(). " + asked.action);
    const cell = this.cellOf(who.subject, tag);
    if (!cell) {
      log.debug("Leaving CellApprovals.answer(). No such cell.");
      return this.refusal(NO_CELL, HttpStatus.BAD_REQUEST);
    }
    let got: Json = null;
    let why = 'its answer is not one';
    let unsent = false;
    // The request's own operation is not run again after this either.
    this.deps.people().acted();
    try {
      got = await this.deps.call(cell, ANSWER_OP,
        Object.assign(this.questionOf(who), { asked: asked }),
        { once: true });
    } catch (e) {
      log.debug("Caught in CellApprovals.answer(): " +
                ((e && (e as Error).message) || e));
      why = String((e && (e as Error).message) || e);
      unsent = !!e && (e as Json).notSent === true;
    }
    const out = CellApprovals.outcomeOf(got);
    if (!out) {
      const code = unsent ? UNSENT : UNKNOWN;
      log.warn(errorCodes.tag(code) + 'cells: ' + (unsent
        ? 'a person\'s answer to an agent\'s transaction could not be sent ' +
          'to cell "' + cell + '", so nothing was recorded'
        : 'cell "' + cell + '" was sent a person\'s answer to an agent\'s ' +
          'transaction and did not say what became of it. It is not sent ' +
          'again') + ' (' + why + ').');
      log.debug("Leaving CellApprovals.answer(). " + code);
      return this.refusal(code, HttpStatus.SERVICE_UNAVAILABLE);
    }
    log.debug("Leaving CellApprovals.answer(). " + out.ok);
    return out;
  }

  // Another cell's outcome, or null where it is none.
  private static outcomeOf(got: Json): Json {
    log.debug("Entering CellApprovals.outcomeOf().");
    let out: Json = null;
    if (got && got.ok === true &&
        ['approved', 'denied', 'revoked'].indexOf(got.did) >= 0) {
      const given = got.standing;
      out = Object.assign({ ok: true, did: got.did },
        typeof got.sessionEnded === 'boolean'
          ? { sessionEnded: got.sessionEnded } : {},
        given && Number.isFinite(given.maxRuns) &&
        Number.isFinite(Date.parse(given.endsAt))
          ? { standing: { maxRuns: given.maxRuns, endsAt: given.endsAt } }
          : {});
    } else if (got && got.ok === false && errorCodes.isKnown(got.code) &&
               STATUSES.indexOf(got.status) >= 0 &&
               Array.isArray(got.errors)) {
      const step = got.stepUp;
      out = Object.assign({ ok: false, code: got.code, status: got.status,
        errors: got.errors.map(String) },
      Array.isArray(got.messages) ? { messages: got.messages } : {},
      step && typeof step === 'object' ? { stepUp: {
        acrValues: String(step.acrValues || ''), prompt: 'login',
        maxAge: Number(step.maxAge) || 0 } } : {});
    }
    log.debug("Leaving CellApprovals.outcomeOf(). " + !!out);
    return out;
  }

  // -------------------------------------------------------------------------
  // AT THE CELL THAT HOLDS THE ROWS.
  // -------------------------------------------------------------------------

  // The subject and the realm of a question, which has to come from the
  // person's home.
  private async checked(body: Json, peer: string):
      Promise<{ realm: string, subject: string }> {
    log.debug("Entering CellApprovals.checked(). from " + peer);
    const realm = String((body && body.realm) || '');
    const uuid = String((body && body.subject) || '').toLowerCase()
      .replace(/^urn:uuid:/, '');
    if (!UUID.test(uuid) || !realms.get(realm)) {
      log.debug("Leaving CellApprovals.checked(). Not a question.");
      throw new Error('not a person of a realm');
    }
    const homes = await this.deps.homesOf(realm,
                                          [{ kind: 'uuid', value: uuid }]);
    if (homes[0] !== peer) {
      log.warn(errorCodes.tag(NOT_HOME) + 'cells: cell "' + peer + '" asked ' +
               'about the approvals of somebody who is not homed there, and ' +
               'was refused.');
      log.debug("Leaving CellApprovals.checked(). Not their home.");
      throw new Error('that person is not homed in the asking cell');
    }
    log.debug("Leaving CellApprovals.checked().");
    return { realm: realm, subject: 'urn:uuid:' + uuid };
  }

  // Whether what this process holds has everything that was committed in this
  // cell before now. A request is written by the process the agent asked, and
  // the listener of the cells may be another's.
  private async upToDate(): Promise<boolean> {
    log.debug("Entering CellApprovals.upToDate().");
    let out = false;
    try {
      out = await this.deps.synced();
    } catch (e) {
      log.debug("Caught in CellApprovals.upToDate(): " +
                ((e && (e as Error).message) || e));
    }
    log.debug("Leaving CellApprovals.upToDate(). " + out);
    return out;
  }

  // Who asks, as this cell's own policy is told: the login name is the one
  // their UUID has, and never the one that was sent.
  private callerOf(subject: string, body: Json): Json {
    log.debug("Entering CellApprovals.callerOf().");
    const found = this.deps.person(subject);
    const name = found && found.kind === 'person'
      ? String(found.username || '') : '';
    log.debug("Leaving CellApprovals.callerOf(). " + !!name);
    return { username: name, who: this.deps.describe({ name: name,
      kind: 'person', sub: subject, clientId: String(body.clientId || ''),
      parties: Array.isArray(body.parties) ? body.parties : [],
      delegated: body.delegated === true, standing: ['person'],
      door: 'portal' }) };
  }

  // Whether what is held here may be shown to this person from that cell:
  // `release`, `relay`, or '' for neither.
  private mayShow(realm: string, peer: string, subject: string): string {
    log.debug("Entering CellApprovals.mayShow().");
    const released = this.deps.release(realm, peer, subject);
    const out = released.allowed === true ? 'release'
      : (this.deps.serve(realm, peer, subject).allowed === true
        ? 'relay' : '');
    this.stateIs('withheld ' + realm + '\n' + peer,
                 out === 'release' ? '' : released.why, function () {
        if (out !== 'release') {
          log.info(errorCodes.tag(WITHHELD) + 'cells: the approvals that ' +
                   'wait here for people homed in cell "' + peer + '" are ' +
                   'NOT released to it, which is told only how many there ' +
                   'are: ' + released.why);
        }
      });
    log.debug("Leaving CellApprovals.mayShow(). " + out);
    return out;
  }

  /**
   * Answers another cell's `agent-approvals-waiting`, for a person homed
   * there.
   *
   * @param body - the realm, the person and their token's other parties, and
   *   `view` with `page` for one page the person opens here
   * @param peer - the asking cell
   * @returns a promise of `{ rows, total, standing, standingTotal }`, with
   *   `paging` for a view; `{ withheld, waiting, standingTotal, view }`; or
   *   `{ unanswered }` where it cannot be said
   * @throws an Error for what is no question, and from another cell than home
   */
  async opWaiting(body: Json, peer: string): Promise<Json> {
    log.debug("Entering CellApprovals.opWaiting(). from " + peer);
    const { realm, subject } = await this.checked(body, peer);
    if (!(await this.upToDate())) {
      log.debug("Leaving CellApprovals.opWaiting(). Behind.");
      return { unanswered: UNHEARD };
    }
    const people = this.deps.people();
    const none = { rows: [], total: 0, standing: [], standingTotal: 0,
                   paging: { page: 1, pages: 1, total: 0 } };
    const out = await this.deps.inRealm(realm, () => people.run(async () => {
      // The name is only a hint here: with nothing under either, nobody has
      // to be asked who this is.
      if (!this.deps.any(subject, String(body.username || ''))) {
        return none;
      }
      let held: Json = null;
      let caller: Json = null;
      try {
        await people.prepare({ people: [subject] });
        held = await people.again(() => {
          caller = this.callerOf(subject, body);
          return caller.username
            ? this.deps.portal().held(caller.username) : null;
        });
      } catch (e) {
        log.debug("Caught in CellApprovals.opWaiting(): " +
                  ((e && (e as Error).message) || e));
        if (!people.unanswered()) {
          throw e;
        }
      }
      if (people.unanswered()) {
        return { unanswered: people.unanswered() };
      }
      const waiting = held ? held.rows.length : 0;
      const standingTotal = held ? held.standing.length : 0;
      if (!waiting && !standingTotal) {
        return none;
      }
      const refusal = this.deps.portal().mayList(caller.who);
      if (refusal) {
        return { unanswered: errorCodes.codeOf(refusal) || UNHEARD };
      }
      const shown = this.mayShow(realm, peer, subject);
      if (!shown || (shown === 'relay' && body.view !== true)) {
        return { withheld: true, waiting: waiting,
                 standingTotal: standingTotal, view: shown === 'relay' };
      }
      return this.drawn(held, body);
    }));
    log.debug("Leaving CellApprovals.opWaiting().");
    return out;
  }

  // What is held, as the portal draws it, within the bounds.
  private async drawn(held: Json, body: Json): Promise<Json> {
    log.debug("Entering CellApprovals.drawn().");
    const portal = this.deps.portal();
    const paging = portal.pagingOf(held.rows.length, body.page);
    const rows = body.view === true
      ? held.rows.slice((paging.page - 1) * paging.per,
                        paging.page * paging.per)
      : held.rows.slice(0, CommonProperties.CELL_APPROVALS_ROWS);
    const out = await this.deps.people().again(() => ({
      rows: rows.map((row: Json) => portal.task(row)),
      standing: held.standing.slice(0,
        CommonProperties.CELL_APPROVALS_STANDING).map((row: Json) =>
        portal.standingRow(row)) }));
    log.debug("Leaving CellApprovals.drawn().");
    return Object.assign(out, { total: held.rows.length, paging: paging,
                                standingTotal: held.standing.length });
  }

  // The sign-in as this cell's policy is told it: its age is measured here,
  // against this cell's setting. A time to come proves nothing.
  private signInOf(said: Json): Json {
    log.debug("Entering CellApprovals.signInOf().");
    const at = said ? said.at : null;
    const age = Number.isFinite(at)
      ? Math.floor(this.deps.now() / 1000) - at : null;
    log.debug("Leaving CellApprovals.signInOf().");
    return { age: age !== null && age >= -CommonProperties
      .CELL_APPROVALS_SKEW_S ? Math.max(0, age) : null,
    limit: this.deps.portal().signInLimit(),
    classes: said && Array.isArray(said.classes) &&
      said.classes.indexOf('phr') >= 0 ? ['phr'] : [] };
  }

  /**
   * Carries out an answer another cell sends for a person homed there. This
   * cell's own policy decides, as for its own people.
   *
   * @param body - the question's members, and `asked`
   * @param peer - the asking cell
   * @returns a promise of the outcome
   * @throws an Error for what is no question, and from another cell than home
   */
  async opAnswer(body: Json, peer: string): Promise<Json> {
    log.debug("Entering CellApprovals.opAnswer(). from " + peer);
    const { realm, subject } = await this.checked(body, peer);
    const asked = body.asked || {};
    if (['approve', 'deny', 'revoke'].indexOf(asked.action) < 0) {
      log.debug("Leaving CellApprovals.opAnswer(). Not an answer.");
      throw new Error('not an answer to an approval');
    }
    if (!(await this.upToDate())) {
      log.debug("Leaving CellApprovals.opAnswer(). Behind.");
      return this.refusal(UNSENT, HttpStatus.SERVICE_UNAVAILABLE);
    }
    const people = this.deps.people();
    const portal = this.deps.portal();
    const out = await this.deps.inRealm(realm, () => people.run(async () => {
      let caller: Json = null;
      try {
        await people.prepare({ people: [subject] });
        await people.again(() => {
          caller = this.callerOf(subject, body);
          return caller.username ? portal.held(caller.username) : null;
        });
      } catch (e) {
        log.debug("Caught in CellApprovals.opAnswer(): " +
                  ((e && (e as Error).message) || e));
        if (!people.unanswered()) {
          throw e;
        }
      }
      if (people.unanswered()) {
        return { ok: false, code: people.unanswered(),
                 status: HttpStatus.SERVICE_UNAVAILABLE,
                 errors: [people.SENTENCE] };
      }
      if (!caller || !caller.username) {
        return this.refusal(NO_CELL, HttpStatus.BAD_REQUEST);
      }
      if (!this.mayShow(realm, peer, subject)) {
        return this.refusal(GEOFENCE, HttpStatus.FORBIDDEN);
      }
      // The other cell is answered once this one's store holds it.
      return this.deps.durably(ANSWER_OP, () => portal.decided({
        username: caller.username, who: caller.who,
        action: asked.action, id: String(asked.id || ''),
        endSession: asked.endSession === true,
        repeat: asked.repeat || null,
        amr: (Array.isArray(asked.amr) ? asked.amr : []).map(String),
        signIn: this.signInOf(asked.signIn) }));
    }));
    log.debug("Leaving CellApprovals.opAnswer(). " + out.ok);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE NOTICE.
  // -------------------------------------------------------------------------
  /**
   * Tells people that a request waits: those homed here by `send`, and the
   * others through their home. It never rejects: the list has the request
   * whether anybody was told of it or not.
   *
   * @param row - the request: `id` and `agents`
   * @param names - the people, by login name
   * @param send - tells one of this cell's own
   */
  async tell(row: Json, names: string[], send: (name: string) => void):
      Promise<void> {
    log.debug("Entering CellApprovals.tell(). " + names.length);
    if (!this.deps.isMulti() || !names.length) {
      names.forEach((name) => send(name));
      log.debug("Leaving CellApprovals.tell(). Here.");
      return;
    }
    const realm = this.deps.currentRealm();
    let homes: string[] = [];
    try {
      homes = await this.deps.homesOf(realm, names.map((name) =>
        ({ kind: 'name', value: name })));
    } catch (e) {
      log.debug("Caught in CellApprovals.tell(): " +
                ((e && (e as Error).message) || e));
      log.warn(errorCodes.tag(UNTOLD) + 'cells: where the approvers of an ' +
               'agent\'s transaction are homed could not be read (' +
               ((e && (e as Error).message) || e) + '). Those homed in ' +
               'another cell are not told of it. It is on their list.');
    }
    names.forEach((name, i) => {
      const home = homes[i] || '';
      if (!home || home === this.deps.here()) {
        send(name);
        return;
      }
      try {
        const found = this.deps.person(name);
        const subject = String((found && found.subject) || '');
        // Which agents ask is part of what the transfer policy decides.
        this.deps.deliver(home, NOTICE_OP, Object.assign({ realm: realm,
          subject: subject, id: String(row.id) },
        this.deps.release(realm, home, subject).allowed === true
          ? { agents: row.agents.map(String) } : {}));
      } catch (e) {
        log.warn(errorCodes.tag(UNTOLD) + 'cells: an approver homed in cell ' +
                 '"' + home + '" is not told of an agent\'s transaction (' +
                 ((e && (e as Error).message) || e) + '). It is on their ' +
                 'list.');
      }
    });
    log.debug("Leaving CellApprovals.tell().");
  }

  /**
   * Tells a person homed here of a request another cell holds.
   *
   * @param body - `{ realm, subject, id, agents }`; no `agents` where the
   *   other cell may not say which
   * @param peer - the cell that holds it
   * @returns `{ told }`
   * @throws an Error for what is no notice
   */
  opNotice(body: Json, peer: string): Json {
    log.debug("Entering CellApprovals.opNotice(). from " + peer);
    const realm = String((body && body.realm) || '');
    const uuid = String((body && body.subject) || '').toLowerCase()
      .replace(/^urn:uuid:/, '');
    const id = String((body && body.id) || '');
    if (!UUID.test(uuid) || !UUID.test(id) || !realms.get(realm)) {
      log.debug("Leaving CellApprovals.opNotice(). Not a notice.");
      throw new Error('not a notice of an approval');
    }
    const agents = (Array.isArray(body.agents) ? body.agents : [])
      .map(String).slice(0, CommonProperties.CELL_APPROVALS_ROWS);
    const told = this.deps.inRealm(realm, () => {
      const found = this.deps.person('urn:uuid:' + uuid);
      const name = found && found.kind === 'person'
        ? String(found.username || '') : '';
      if (name) {
        this.deps.mail().send({ username: name,
          template: 'agent-approval-waiting',
          values: { user: name, agents: agents.map((one: string) =>
            this.deps.nameOf(one) || one).join(' > ') ||
            this.deps.text(name, 'portalAgents.approvals.agentsWithheld') },
          dedupKey: 'agent-approval:' + id, via: 'agent-approval',
          actor: '' });
      }
      return !!name;
    });
    log.debug("Leaving CellApprovals.opNotice(). " + told);
    return { told: told };
  }
}

const instance = new CellApprovals(CellApprovals.defaultDeps());

/**
 * What waits in another cell for a person homed in this one (#3259).
 *
 * @namespace
 */
export = Object.assign(instance, {
  CellApprovals: CellApprovals,
  WAITING_OP: WAITING_OP,
  ANSWER_OP: ANSWER_OP,
  NOTICE_OP: NOTICE_OP
});

// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: remote_intents.js
//
// ===========================================================================
// WHAT THIS SERVICE SET OUT TO CHANGE AT ANOTHER PARTY, AND HAS NOT RECORDED
// THE END OF (ASVS 5.0.0 2.3.3, #1590).
//
// rcbj, 2026-12-16: "Our local database transaction shouldn't have a remote
// call wrapped up in it." So a call that CHANGES something at a partner — a
// client registered (RFC 7591), a Shared Signals stream made, replaced or
// deleted — is made between two units (`write_scope.checkpoint()`), and the
// row kept here is what survives in between:
//
//   1. the INTENT is written and committed: the kind, the target, and what
//      is needed to find the thing again;
//   2. the call is made, with no unit and no store transaction open;
//   3. what came back that undoes it (a client's id and its registration
//      token, a stream's id) is added to the row and committed, so a process
//      that stops here leaves a row that can be acted on;
//   4. the result is settled in a second unit, and the row is deleted IN
//      THAT UNIT, so the two commit together or not at all. A row left in
//      the store therefore always means the result was NOT recorded here,
//      and recovery may undo it (#2919's review: a row that outlived a
//      committed settle let a GNAP grant adopted here, and since moved on,
//      be handed back to the cell that minted it as a stale copy).
//
// WHAT RECOVERS. A settle that fails is compensated at once, by the process
// that made the call. A process that stopped leaves the row, and the cluster
// job `persistence.remote-compensate` (the scheduler runs it on one node)
// finds it past `LEASE_MS`. Both run the KIND's one `recover()`, which first
// asks whether the result stands here after all — the process may have
// stopped between the second commit and the row's removal — and only then
// undoes it.
//
// ONCE ACROSS NODES. Every act on one target holds one claim
// (`cluster/cluster_claims.js`) for its whole length, and so does the job for
// each row. The row's own age is checked beside it: another process's row is
// left alone until `LEASE_MS` after it was written, so a replica that has not
// heard of its removal yet does not undo what stands. A settle that would
// start within `MARGIN_MS` of the claim's end is refused and compensated,
// because the claim may be somebody else's by the time it commits.
//
// A COMPENSATION THAT FAILS is tried `MAX_ATTEMPTS` times, further apart each
// time, and then given up: STS-STORE-0213 in the log and on a
// `persistence.remote-compensation` audit row that names the target and what
// is left there, for a person to remove. One that cannot succeed (the partner
// returned no way to delete what it made, or whether the call arrived is not
// known and cannot be asked) is given up at once, the same way.
//
// WHAT NOTHING CAN CLOSE: a process that stops after the partner acted and
// before step 3 commits. The row is then an intent with no handle, and the
// kind's `recover()` finds the thing by looking (a stream, by the reference
// this service put in its description) or says that it cannot (a client).
//
// A SETTLE WHOSE COMMIT IS IN DOUBT (#1590 P5) is compensated like any
// other that failed, and that is right: its unit is rolled back, memory is
// put back and its keys noted again, so the next flush writes the rolled-back
// state over whatever the in-doubt COMMIT left. The store converges to "not
// done", and the partner's copy is undone to match.
//
// A KNOWN LIMIT: a settle that starts just inside `MARGIN_MS` and whose
// commit takes longer than the margin can meet another node's
// `recoverDue()`, which has taken the expired claim and undoes the act at the
// partner while the settle commits here. Recovery does not re-check the
// settle's fence; the window is a commit slower than `MARGIN_MS` (60 s).
//
// IN MEMORY MODE the rows live as long as the process, as everything does, so
// only the first half applies.
//
// A secret in a row is sealed by its KIND, with the seal the module that owns
// it already uses. Requires the realms and the audit log, so it is a module
// of its own: `write_scope.js` may require neither.
// ===========================================================================

const bunyan = require('bunyan');
const config = require('../common/config');
const realms = require('../common/realms');
const errorCodes = require('../common/error_codes');
const HttpStatus = require('../common/http_status');
const stsCrypto = require('../common/crypto');
const clusterClaims = require('../cluster/cluster_claims');
const writeScope = require('./write_scope');
const PersistenceProperties = require('./properties');

const log = bunyan.createLogger({ name: 'sts-remote-intents' });
config.registerLogger(log);

const JOB = 'persistence.remote-compensate';
const CLAIM_SCOPE = 'persistence.remote-intent';
const LEASE_MS = PersistenceProperties.REMOTE_INTENT_LEASE_MS;
const MARGIN_MS = PersistenceProperties.REMOTE_INTENT_MARGIN_MS;
const EVERY_MS = PersistenceProperties.REMOTE_INTENT_EVERY_MS;
const MAX_ATTEMPTS = PersistenceProperties.REMOTE_INTENT_ATTEMPTS;
const BACKOFF_MS = PersistenceProperties.REMOTE_INTENT_BACKOFF_MS;
const BACKOFF_MAX_MS = PersistenceProperties.REMOTE_INTENT_BACKOFF_MAX_MS;

// Per realm and persisted: the row's id -> the row.
const intents = realms.map({ persist: 'persistence.remoteIntents' });

/**
 * One call being made or recovered.
 * @typedef {{ id: string, kind: string, target: string, at: number,
 *   state: string, attempts: number, nextAt: number, data: any,
 *   secret: string, lastError: string }} Intent
 */

/**
 * What a kind knows. `recover` answers one of `{ done: what }`,
 * `{ retry: why }` and `{ abandon: why }`; `lane` (the kind by default) is
 * shared by kinds that act on one thing; `seal`/`open` are its secret's.
 * @typedef {{ lane?: string, title: string,
 *   recover: (row: Intent, secret: string) => Promise<any>,
 *   seal?: (text: string) => { ok: boolean, value: string },
 *   open?: (text: string) => string }} Kind
 */

/** @type {Map<string, Kind>} */
const kinds = new Map();

/**
 * Declares a kind of remote act, once, from the module that makes it.
 * @param name - the kind, as the row and the audit log name it
 * @param {Kind} kind - what it knows
 */
function define(name, kind) {
  log.debug("Entering define(). " + name);
  kinds.set(String(name), kind);
  log.debug("Leaving define().");
}

// What an outbound answer that is not a success says about whether the call
// arrived, from `federation_http.ts`'s `kind`: these never left this process.
const UNSENT = ['outbound-off', 'url', 'ca-file', 'internal', 'unresolved',
                'metadata', 'public-ip', 'unlisted', 'build', 'in-unit'];

/**
 * Whether a call that did not succeed may have been acted on: a timeout, a
 * broken connection or a gateway's 502 and 504 may, an answer of the
 * partner's own and a call never made may not.
 * @param answer - `{ status, kind }`
 * @returns {string} `refused`, `unsent` or `unknown`
 */
function outcomeOf(answer) {
  log.debug("Entering outcomeOf().");
  const a = answer || {};
  const status = Number(a.status) || 0;
  let out = 'refused';
  if (!status) {
    out = UNSENT.indexOf(String(a.kind || '')) >= 0 ? 'unsent' : 'unknown';
  } else if (status === HttpStatus.BAD_GATEWAY ||
             status === HttpStatus.GATEWAY_TIMEOUT ||
             status < HttpStatus.MULTIPLE_CHOICES) {
    // A 2xx here is an answer whose content could not be used.
    out = 'unknown';
  }
  log.debug("Leaving outcomeOf(). " + out);
  return out;
}

// The claim's value: one act at a time per lane and target.
function laneOf(kindName, target) {
  log.debug("Entering laneOf().");
  const kind = kinds.get(kindName);
  log.debug("Leaving laneOf().");
  return ((kind && kind.lane) || kindName) + '\n' + target;
}

function claim(kindName, target) {
  log.debug("Entering claim(). " + kindName);
  log.debug("Leaving claim().");
  return clusterClaims.claim({ scope: CLAIM_SCOPE,
                               value: laneOf(kindName, target),
                               ttlMs: LEASE_MS });
}

// The row, written as no operation's: it must stand whatever the request
// that led to it does next.
function put(row) {
  log.debug("Entering put(). " + row.state);
  writeScope.exit(function () {
    intents.set(row.id, Object.assign({}, row));
  });
  log.debug("Leaving put().");
}

function drop(row) {
  log.debug("Entering drop().");
  writeScope.exit(function () {
    intents.delete(row.id);
  });
  log.debug("Leaving drop().");
}

// The audit row an operator finds an undone or an abandoned act by.
function audited(row, outcome, code, what) {
  log.debug("Entering audited(). " + outcome);
  /** @type {any} */
  const event = {
    action: 'persistence.remote-compensation', category: 'service',
    outcome: outcome, protocol: 'persistence', channel: 'internal',
    target: row.target,
    summary: ((kinds.get(row.kind) || { title: row.kind }).title) + ' (' +
             row.target + '): ' + what,
    detail: { kind: row.kind, attempts: row.attempts, what: what }
  };
  if (code) {
    event.errorCode = code;
  }
  require('../common/audit').audit(event);
  log.debug("Leaving audited().");
}

/**
 * Recovers one row with its kind's `recover()`: gone when it is done, kept
 * for a later attempt, or given up with an audit row. The caller holds its
 * claim. Never rejects.
 * @param {Intent} row - the row, changed in place
 * @returns {Promise<string>} `done`, `retry` or `abandoned`
 */
async function recover(row) {
  log.debug("Entering recover(). " + row.kind);
  const kind = kinds.get(row.kind);
  row.attempts = (Number(row.attempts) || 0) + 1;
  let answer;
  try {
    if (!kind) {
      answer = { retry: 'nothing in this process knows this kind of act' };
    } else {
      const secret = row.secret && kind.open ? kind.open(row.secret)
        : row.secret;
      answer = await writeScope.exit(function () {
        return kind.recover(Object.assign({}, row), secret || '');
      });
    }
  } catch (e) {
    log.debug("Caught in recover(): " + ((e && e.message) || e));
    answer = { retry: String((e && e.message) || e) };
  }
  if (answer && answer.done) {
    drop(row);
    audited(row, 'success', '', String(answer.done));
    log.info('persistence: a remote act that was not recorded here was ' +
             'settled: ' + row.kind + ' (' + row.target + '), ' +
             answer.done + '.');
    log.debug("Leaving recover(). Done.");
    return 'done';
  }
  const why = String((answer && (answer.abandon || answer.retry)) ||
                     'it gave no answer');
  if ((answer && answer.abandon) || row.attempts >= MAX_ATTEMPTS) {
    drop(row);
    audited(row, 'error', 'STS-STORE-0213', why);
    log.error(errorCodes.tag('STS-STORE-0213') + 'persistence: what this ' +
              'service did at another party could not be undone, and is ' +
              'given up after ' + row.attempts + ' attempt(s): ' + row.kind +
              ' (' + row.target + '): ' + why + '.');
    log.debug("Leaving recover(). Abandoned.");
    return 'abandoned';
  }
  row.lastError = why;
  row.nextAt = Date.now() + Math.min(BACKOFF_MAX_MS,
    BACKOFF_MS * Math.pow(2, row.attempts - 1));
  put(row);
  log.warn(errorCodes.tag('STS-STORE-0214') + 'persistence: undoing a ' +
           'remote act failed and is tried again: ' + row.kind + ' (' +
           row.target + '), attempt ' + row.attempts + ' of ' +
           MAX_ATTEMPTS + ': ' + why + '.');
  log.debug("Leaving recover(). Again later.");
  return 'retry';
}

// Whether a row is nobody's: one whose compensation already failed once, or
// one whose process has had longer than its claim.
function orphaned(row, now) {
  log.debug("Entering orphaned().");
  log.debug("Leaving orphaned().");
  return row.attempts > 0 || now - row.at >= LEASE_MS;
}

// The rows of one lane left by an act before this one, recovered before it
// is made: two of them would otherwise undo each other. The caller holds the
// claim.
async function settleOlder(kindName, target, except) {
  log.debug("Entering settleOlder().");
  const lane = laneOf(kindName, target);
  const now = Date.now();
  const older = [];
  intents.forEach(function (row) {
    if (row && row.id !== except && laneOf(row.kind, row.target) === lane &&
        orphaned(row, now)) {
      older.push(Object.assign({}, row));
    }
  });
  let left = 0;
  for (const row of older) {
    if (await recover(row) === 'retry') {
      left += 1;
    }
  }
  log.debug("Leaving settleOlder(). " + left + " left.");
  return left;
}

/**
 * Makes one remote act between two units.
 *
 * `call(id)` makes it and answers `{ outcome, … }`: `done`, with `data` and
 * `secret` (what undoes it); `refused` or `unsent`, nothing to undo; or
 * `unknown`, the call may have arrived. `settle(answer)` records it and
 * answers what this resolves with; it must THROW when it could not.
 *
 * @param {{ kind: string, target: string, data?: any, secret?: string,
 *   call: (id: string) => Promise<any>, settle: (answer: any) => any }} act
 * @returns {Promise<any>} `{ ok: true, value }`, or `{ ok: false, busy, why }`
 *   when another act on the target is being made or whether one is cannot be
 *   asked, and nothing was sent. Rejects as `settle` does, once the act has
 *   been undone or its undoing is owed.
 */
async function perform(act) {
  log.debug("Entering perform(). " + act.kind);
  /** @type {any} */
  const kind = kinds.get(act.kind) || {};
  const held = await claim(act.kind, act.target);
  if (!held.ok) {
    log.debug("Leaving perform(). " + held.reason);
    return { ok: false, busy: held.reason === 'used',
             why: held.reason === 'used' ? 'another request is already ' +
               'making a change there' : String(held.why || '') };
  }
  const sealed = function (text) {
    log.debug("Entering sealed().");
    const out = text && kind.seal ? kind.seal(String(text)) : null;
    log.debug("Leaving sealed().");
    return out ? (out.ok ? out.value : '') : String(text || '');
  };
  /** @type {Intent} */
  const row = { id: stsCrypto.randomBytes(12).toString('base64url'),
                kind: act.kind, target: String(act.target),
                at: Date.now(), state: 'intended', attempts: 0, nextAt: 0,
                data: act.data || {}, secret: sealed(act.secret),
                lastError: '' };
  let recovered = '';
  try {
    const value = await writeScope.checkpoint(act.kind, {
      intend: function () {
        intents.set(row.id, Object.assign({}, row));
      },
      call: async function () {
        const left = await settleOlder(act.kind, row.target, row.id);
        if (left && kind.lane) {
          return { outcome: 'unsent', why: 'an earlier change there is ' +
                   'still being undone' };
        }
        let answer;
        try {
          answer = await act.call(row.id);
        } catch (e) {
          log.debug("Caught in perform(): " + ((e && e.message) || e));
          answer = { outcome: 'unknown', why: String((e && e.message) || e) };
        }
        if (answer.outcome === 'done') {
          row.state = 'answered';
          row.data = Object.assign({}, row.data, answer.data || {});
          row.secret = answer.secret ? sealed(answer.secret) : row.secret;
          try {
            await writeScope.durably(act.kind + ': answer', function () {
              intents.set(row.id, Object.assign({}, row));
            });
          } catch (e) {
            // The row goes on as no operation's write, which the store takes
            // when it can; the settle below fails for the same reason and
            // compensates from memory.
            log.debug("Caught in perform(): " + ((e && e.message) || e));
            put(row);
          }
        } else if (answer.outcome === 'unknown') {
          row.state = 'unknown';
          recovered = await recover(row);
        }
        return answer;
      },
      settle: async function (answer) {
        if (answer.outcome === 'done' &&
            Date.now() - row.at > LEASE_MS - MARGIN_MS) {
          throw Object.assign(new Error('the partner answered after this ' +
            'request\'s claim on the change was about to end'),
            { errorCode: 'STS-STORE-0215' });
        }
        const value = await act.settle(answer);
        // In the settle's own unit (step 4): a rollback puts the row back.
        // Not when the call's own recovery has kept it for the job: an
        // answer that never came, whose undoing is still owed.
        if (!recovered) {
          intents.delete(row.id);
        }
        return value;
      },
      compensate: async function (answer, error) {
        log.debug("perform(): settling failed: " +
                  ((error && error.message) || error));
        if (answer.outcome === 'done') {
          recovered = await recover(row);
        }
      }
    });
    if (!recovered) {
      // The second unit removed the row with its result; this is the same
      // removal where there was no unit to make it in.
      drop(row);
    }
    log.debug("Leaving perform(). " + act.kind);
    return { ok: true, value: value };
  } catch (e) {
    log.debug("Caught in perform(): " + ((e && e.message) || e));
    if (!recovered) {
      drop(row);
    }
    log.debug("Leaving perform(). Failed.");
    throw e;
  } finally {
    await clusterClaims.release(held.handle);
  }
}

/**
 * Recovers every row of every realm whose process is past its lease or whose
 * compensation is due again; the scheduler job's body.
 * @returns {Promise<any>} how many were settled, kept and abandoned
 */
async function recoverDue() {
  log.debug("Entering recoverDue().");
  const total = { done: 0, retry: 0, abandoned: 0, busy: 0 };
  for (const realm of realms.list()) {
    await realms.run(realm, async function () {
      const now = Date.now();
      const due = [];
      intents.forEach(function (row) {
        if (row && orphaned(row, now) && now >= (Number(row.nextAt) || 0)) {
          due.push(row.id);
        }
      });
      for (const id of due) {
        const seen = intents.get(id);
        const held = seen ? await claim(seen.kind, seen.target) : null;
        if (!held || !held.ok) {
          total.busy += 1;
          continue;
        }
        // Read again under the claim: whoever held it may have settled it.
        const row = intents.get(id);
        if (row && orphaned(row, Date.now())) {
          total[await recover(Object.assign({}, row))] += 1;
        }
        await clusterClaims.release(held.handle);
      }
    });
  }
  log.debug("Leaving recoverDue(). " + JSON.stringify(total));
  return total;
}

/**
 * Drops the rows of one target whose owner is gone: a relationship deleted
 * here has nothing to settle. What a kind could still undo is undone first
 * by the caller.
 * @param lane - the lane, or the kind with no lane of its own
 * @param target - the target
 */
function forget(lane, target) {
  log.debug("Entering forget().");
  const gone = [];
  intents.forEach(function (row) {
    if (row && laneOf(row.kind, row.target) === lane + '\n' + target) {
      gone.push(row.id);
    }
  });
  gone.forEach(function (id) {
    intents.delete(id);
  });
  log.debug("Leaving forget(). " + gone.length);
}

/**
 * Registers the scheduler job, once.
 */
function install() {
  log.debug("Entering install().");
  const scheduler = require('../cluster/scheduler');
  if (!scheduler.job(JOB)) {
    scheduler.register({
      id: JOB,
      title: 'Unrecorded changes at other parties',
      describe: 'Finds what this service set out to change at a partner (a ' +
                'client registration, a Shared Signals stream) and never ' +
                'recorded the result of, because a process stopped or a ' +
                'commit failed, and undoes it there.',
      owner: 'persistence/remote_intents.js',
      everyMs: function () {
        return EVERY_MS;
      },
      manual: true,
      run: function () {
        return recoverDue();
      }
    });
  }
  log.debug("Leaving install().");
}

/**
 * The rows of the ambient realm, without their secrets.
 * @returns {any[]} copies
 */
function list() {
  log.debug("Entering list().");
  const out = [];
  intents.forEach(function (row) {
    if (row) {
      out.push(Object.assign({}, row, { secret: row.secret ? 'held' : '' }));
    }
  });
  log.debug("Leaving list(). " + out.length);
  return out;
}

module.exports = {
  JOB: JOB,
  LEASE_MS: LEASE_MS,
  MAX_ATTEMPTS: MAX_ATTEMPTS,
  define: define,
  outcomeOf: outcomeOf,
  perform: perform,
  recoverDue: recoverDue,
  forget: forget,
  install: install,
  list: list
};

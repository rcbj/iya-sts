// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_settle.js
//
// ===========================================================================
// A STANDING APPROVAL IS SPENT WHERE EVERY APPROVAL IS (#3028, section 13).
//
// The real `AgentApprovals.settle()` and `answer()` over the real register of
// standing approvals and the real claims, at two nodes whose rows this file
// copies. `agent_standing.js` is the register by itself.
//
//   A  given with an approval, and only with one the policy allows
//   B  a run is issued with nobody asked, once for a transaction
//   C  what is outside asks the person about that one transaction
//   D  a hold spends no run and no transaction
//   E  the last run at two nodes at once: one is issued, the other asks
//   F  a withdrawn approval takes what it gave with it
//   G  a counter nobody can ask issues nothing
// ===========================================================================

delete process.env.CONFIG_FILE;

const errorCodes = require('../common/error_codes');
const approvals = require('../common/agent_approvals');
const standing = require('../common/agent_standing');
const kit = require('./tools/agent_standing_kit');

const log = require('bunyan').createLogger({ name: 'agent_standing_settle',
  level: process.env.LOG_LEVEL || 'info' });

const Approvals = approvals.constructor;
const Standing = standing.constructor;
const AGENT = 'urn:uuid:88888888-8888-4888-8888-888888888888';
const PENDING = 'STS-AGENT-0492';

let worlds = 0;
let ids = 0;

function world() {
  log.debug('Entering world().');
  worlds += 1;
  const w = { rel: 'rel-settle-' + worlds + '-' + Date.now(), mails: 0,
    audits: [], held: null, counters: null,
    policy: kit.CHOOSING };
  const audit = function () {
    return { record: function (row) {
      w.audits.push(row);
    } };
  };
  w.node = function (from) {
    log.debug('Entering node().');
    const kept = Standing.localStore();
    const rows = Approvals.localStore();
    if (from) {
      from.kept.all().forEach(function (row) {
        kept.put(row.id, JSON.parse(JSON.stringify(row)));
      });
    }
    const engine = new Standing(Object.assign(kit.deps(w), { store: kept,
      audit: audit }, w.counters ? { counters: w.counters } : {}));
    const book = new Approvals({ store: rows, audit: audit,
      approvers: {
        agents: function () {
          return ['urn:uuid:one'];
        },
        nameOf: function () {
          return '';
        },
        of: function () {
          return { person: 'alice', group: '' };
        },
        available: function () {
          return true;
        }
      },
      ended: function () {
        return null;
      },
      covers: function () {
        return true;
      },
      kindOf: function () {
        return w.kind || 'ciba';
      },
      mail: function () {
        return { send: function () {
          w.mails += 1;
        } };
      },
      schemas: function () {
        return require('./tools/agent_schemas_open');
      },
      standing: function () {
        return engine;
      }
    });
    log.debug('Leaving node().');
    return { kept: kept, engine: engine, book: book };
  };
  w.asking = function (id, over) {
    log.debug('Entering asking().');
    const o = over || {};
    log.debug('Leaving asking().');
    return Object.assign({ agentId: AGENT, relationshipId: w.rel,
      sessionId: 'session-1', scopes: ['crm'],
      audiences: ['https://crm.example'], approval: 'ciba',
      subject: 'uid=alice', risk: 'LOW', hostId: 'host-1',
      refusal: function () {
        return w.held;
      } }, o, { transaction: Object.assign({ transaction_id: id,
      actions: ['export'], identifier: 'https://crm.example/contacts',
      details: { format: 'csv' } }, o.transaction || {}) });
  };
  // One transaction approved, and let repeat.
  w.given = async function (node, schedule) {
    log.debug('Entering given().');
    ids += 1;
    const id = 'first-' + ids;
    await node.book.settle(w.asking(id));
    const row = node.book.waitingFor('alice').filter(function (one) {
      return one.transactionId === id;
    })[0];
    const said = await node.book.answer(row.id, 'alice', true,
      { standing: schedule || {} });
    log.debug('Leaving given().');
    return { said: said, id: id, approval: row.id };
  };
  log.debug('Leaving world().');
  return w;
}

function next() {
  log.debug('Entering next().');
  ids += 1;
  log.debug('Leaving next().');
  return 'run-' + ids;
}

async function given(t) {
  log.debug('Entering given().');
  const w = world();
  const node = w.node();
  w.policy = null;
  const off = await w.given(node);
  t.check(errorCodes.codeOf(off.said) === 'STS-AGENT-0201' &&
    node.book.waitingFor('alice')[0].state === 'pending',
  'A. refused with no policy, and the request still waits',
  JSON.stringify(off.said));
  t.equal(node.kept.size(), 0, 'A. and nothing was given');
  w.policy = kit.CHOOSING;
  const plain = await node.book.answer(off.approval, 'alice', true, {});
  t.check(plain.ok === true && node.kept.size() === 0,
    'A. an ordinary approval gives none');
  const good = await w.given(node, { days: 7, runs: 3 });
  t.check(good.said.ok === true && good.said.standing.maxRuns === 3 &&
    good.said.standing.chosenBy === 'alice' && node.kept.size() === 1,
  'A. approved and let repeat, it is there', JSON.stringify(good.said));
  log.debug('Leaving given().');
}

async function whoGave(t) {
  log.debug('Entering whoGave().');
  const w = world();
  const node = w.node();
  const first = await w.given(node, { runs: 4 });
  // Who gave it, where the door knew who signed in, and not only a name.
  const ran = async function (subject) {
    node.kept.change(first.said.standing.id, function (copy) {
      copy.signedInAs = subject;
    });
    const each = next();
    const got = await node.book.settle(w.asking(each));
    t.check(got.ok === true, 'B. a run', JSON.stringify(got));
    return node.book.transactionRow(w.rel, each).answeredSubject;
  };
  const giver = 'urn:uuid:00000000-0000-4000-8000-000000000097';
  t.equal(await ran(giver), giver,
    'B. a run\'s row keeps who gave the standing approval');
  t.equal(await ran(undefined), '',
    'B. and names nobody where only a name is known');
  log.debug('Leaving whoGave().');
}

async function repeating(t) {
  log.debug('Entering repeating().');
  const w = world();
  const node = w.node();
  const first = await w.given(node, { runs: 4 });
  t.equal((await node.book.settle(w.asking(first.id))).ok, true,
    'B. the approved one is issued');
  const mails = w.mails;
  const id = next();
  const many = await Promise.all([1, 2, 3, 4].map(function () {
    return node.book.settle(w.asking(id));
  }));
  const won = many.filter(function (one) {
    return one.ok === true;
  });
  t.check(won.length === 1 && won[0].run === 2 && won[0].standingId ===
    first.said.standing.id, 'B. a run is issued once, asked four times',
  JSON.stringify(many));
  t.equal(errorCodes.codeOf(await node.book.settle(w.asking(id))),
    'STS-AGENT-0495', 'B. and is then spent');
  t.equal(w.mails, mails, 'B. nobody was asked');
  const row = w.audits.filter(function (one) {
    return one.action === 'agent.approval.spent';
  }).pop();
  t.check(row.detail.standingId === first.said.standing.id &&
    row.detail.answeredBy === 'alice', 'B. the log names the standing ' +
    'approval and who gave it', JSON.stringify(row));

  const other = next();
  t.equal(errorCodes.codeOf(await node.book.settle(w.asking(other,
    { transaction: { details: { format: 'xls' } } }))), PENDING,
  'C. another detail asks the person');
  t.check(w.mails === mails + 1 && node.book.waitingFor('alice')
    .some(function (one) {
      return one.transactionId === other;
    }), 'C. about that one transaction');
  t.equal(errorCodes.codeOf(await node.book.settle(w.asking(next(),
    { transaction: { actions: ['delete'] } }))), PENDING,
  'C. and so does another operation');

  w.held = errorCodes.mark({ ok: false, errors: ['Held.'] },
    'STS-AGENT-0223');
  const later = next();
  t.equal(errorCodes.codeOf(await node.book.settle(w.asking(later))),
    'STS-AGENT-0223', 'D. a held agent is refused');
  let calls = 0;
  t.equal(errorCodes.codeOf(await node.book.settle(w.asking(later,
    { refusal: function () {
      calls += 1;
      return calls === 1 ? null : w.held;
    } }))), 'STS-AGENT-0223', 'D. and one held while it is spent');
  w.held = null;
  const lifted = await node.book.settle(w.asking(later));
  t.check(lifted.ok === true && lifted.run === 4, 'D. the transaction is ' +
    'there when the hold is lifted', JSON.stringify(lifted));
  log.debug('Leaving repeating().');
}

// One given as ciba covers nothing where webauthn is asked for.
async function stronger(t) {
  log.debug('Entering stronger().');
  const w = world();
  const node = w.node();
  await w.given(node, { runs: 5 });
  const asked = next();
  t.equal(errorCodes.codeOf(await node.book.settle(w.asking(asked,
    { approval: 'webauthn' }))), PENDING,
  'H. a delegation that asks for webauthn now asks the person');
  // It is changed after the request was read.
  w.kind = 'webauthn';
  const late = next();
  t.equal(errorCodes.codeOf(await node.book.settle(w.asking(late))),
    'STS-AGENT-0745', 'H. also where it changed during the request');
  w.kind = 'ciba';
  t.equal((await node.book.settle(w.asking(late))).ok, true,
    'H. and that transaction was not spent by it');
  log.debug('Leaving stronger().');
}

async function nodes(t) {
  log.debug('Entering nodes().');
  const w = world();
  const here = w.node();
  await w.given(here, { runs: 2 });
  const there = w.node(here);
  const both = await Promise.all([here.book.settle(w.asking(next())),
                                  there.book.settle(w.asking(next()))]);
  t.check(both.filter(function (one) {
    return one.ok === true;
  }).length === 1 && both.filter(function (one) {
    return errorCodes.codeOf(one) === PENDING;
  }).length === 1, 'E. the last run at both nodes: one is issued, and the ' +
    'other asks the person', JSON.stringify(both));
  log.debug('Leaving nodes().');
}

async function withdrawn(t) {
  log.debug('Entering withdrawn().');
  const w = world();
  const node = w.node();
  const first = await w.given(node);
  t.equal((await node.book.answer(first.approval, 'alice', false, {})).state,
    'cancelled', 'F. the approval is withdrawn');
  t.equal(node.engine.get(first.said.standing.id).state, 'revoked',
    'F. and so is what it gave');
  t.equal(errorCodes.codeOf(await node.book.settle(w.asking(next()))),
    PENDING, 'F. the next one asks');

  const cut = world();
  const good = cut.node();
  await cut.given(good);
  cut.counters = { advance: function () {
    return Promise.resolve({ ok: false, reason: 'store' });
  } };
  const lost = cut.node(good);
  const id = next();
  t.equal(errorCodes.codeOf(await lost.book.settle(cut.asking(id))),
    'STS-AGENT-0496', 'G. no counter: nothing is issued');
  t.equal((await good.book.settle(cut.asking(id))).ok, true,
    'G. and the transaction is not spent');
  log.debug('Leaving withdrawn().');
}

async function run(t) {
  log.debug('Entering run().');
  await given(t);
  await repeating(t);
  await whoGave(t);
  await nodes(t);
  await stronger(t);
  await withdrawn(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_standing_settle',
  describe: 'a run of a standing approval is spent by the claim every ' +
            'approval is, at any node (#3028)',
  run: run
};

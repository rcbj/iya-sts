// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_transaction_once.js
//
// ===========================================================================
// ONE TRANSACTION OF AN AGENT IS ONE IN THE WHOLE REALM (#3282).
//
// Two cells, each with its own requests and standing approvals, over one
// claim store and one counter store that both share.
//
//   A  asked for in both cells at once: one asks the person, the other says
//      where it was asked for and what to do, and spends nothing: the first
//      cell finishes. Also after it was used
//   B  the same id with other contents is a mismatch in either cell
//   C  the shared store away: refused as unavailable, nobody is asked and
//      nothing is issued, and it works once the store is back
//   D  a standing approval in each cell, used at once: one token, one run
//   E  what is refused after its claim gives the transaction back
//   F  the claims and the runs are in the tier the cells share, a person's
//      answer is not
// ===========================================================================

delete process.env.CONFIG_FILE;

const errorCodes = require('../common/error_codes');
const approvals = require('../common/agent_approvals');
const standing = require('../common/agent_standing');
const claims = require('../cluster/cluster_claims');
const tiers = require('../persistence/tiers');
const kit = require('./tools/agent_standing_kit');

const log = require('bunyan').createLogger({ name: 'agent_transaction_once',
  level: process.env.LOG_LEVEL || 'info' });

const Approvals = approvals.constructor;
const Standing = standing.constructor;
const AGENT = 'urn:uuid:99999999-9999-4999-8999-999999999999';
const PENDING = 'STS-AGENT-0492';
const MISMATCH = 'STS-AGENT-0491';
const UNAVAILABLE = 'STS-AGENT-0496';
const ELSEWHERE = 'STS-AGENT-0585';

const codeOf = errorCodes.codeOf;
let ids = 0;

// What the cells share: one insert wins, and the holder is on the row.
function sharedStore() {
  log.debug('Entering sharedStore().');
  const rows = new Map();
  const highest = new Map();
  const out = { away: false, rows: rows, runs: 0 };
  const turn = function () {
    return new Promise(function (resolve) {
      setImmediate(resolve);
    });
  };
  out.claims = {
    digestOf: claims.digestOf,
    claim: async function (o) {
      await turn();
      if (out.away) {
        return { ok: false, reason: 'store' };
      }
      const key = o.scope + ' ' + claims.digestOf(o.scope, o.value);
      if (rows.has(key)) {
        return { ok: false, reason: 'used', existing: rows.get(key) };
      }
      rows.set(key, { origin: o.origin || 'some process' });
      return { ok: true, handle: key };
    },
    release: async function (handle) {
      await turn();
      return rows.delete(handle);
    }
  };
  out.counters = { advance: async function (o) {
    await turn();
    if (out.away) {
      return { ok: false, reason: 'store' };
    }
    const now = highest.get(o.key) || 0;
    if (o.value <= now) {
      return { ok: false, reason: 'behind', highest: now };
    }
    highest.set(o.key, o.value);
    out.runs += 1;
    return { ok: true, highest: o.value };
  } };
  log.debug('Leaving sharedStore().');
  return out;
}

function cell(name, shared) {
  log.debug('Entering cell().');
  const w = { policy: kit.CHOOSING, mails: 0, held: null };
  const audit = function () {
    return { record: function () {} };
  };
  const rows = Approvals.localStore();
  const engine = new Standing(Object.assign(kit.deps(w), {
    store: Standing.localStore(), audit: audit, counters: shared.counters }));
  const book = new Approvals({ store: rows, audit: audit,
    claims: shared.claims,
    here: function () {
      return name;
    },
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
    // No delegation is registered, so the kind is said here. '' is not
    // an approval, and answer() would leave the request pending (#3282).
    kindOf: function () {
      return 'ciba';
    },
    // This test has no directory. An unreadable schema refuses before
    // the claim, which is a different question from one transaction
    // being one in the realm.
    schemas: function () {
      return {
        check: async function () {
          return { ok: true, used: {
            request: { version: 1, digest: 'd' },
            issued: { version: 1, digest: 'd' },
            pending: { version: 1, digest: 'd' } },
            unchecked: [], warned: false };
        },
        used: function () {}
      };
    },
    mail: function () {
      return { send: function () {
        w.mails += 1;
      } };
    },
    standing: function () {
      return engine;
    }
  });
  const asking = function (id, details) {
    log.debug('Entering asking().');
    log.debug('Leaving asking().');
    return { agentId: AGENT, relationshipId: 'rel-once',
      sessionId: 'session-1', scopes: ['crm'],
      audiences: ['https://crm.example'], approval: 'ciba',
      subject: 'uid=alice', risk: 'LOW', hostId: 'host-1',
      refusal: function () {
        return w.held;
      },
      transaction: { transaction_id: id, actions: ['export'],
        identifier: 'https://crm.example/contacts',
        details: details || { format: 'csv' } } };
  };
  log.debug('Leaving cell().');
  return { w: w, rows: rows, book: book, engine: engine,
    settle: function (id, details) {
      return book.settle(asking(id, details));
    },
    approve: async function (id, facts) {
      const row = book.waitingFor('alice').filter(function (one) {
        return one.transactionId === id;
      })[0];
      return book.answer(row.id, 'alice', true, facts || {});
    } };
}

function next() {
  log.debug('Entering next().');
  ids += 1;
  log.debug('Leaving next().');
  return 'once-' + ids;
}

async function asked(t) {
  log.debug('Entering asked().');
  const shared = sharedStore();
  const a = cell('cella', shared);
  const b = cell('cellb', shared);
  const id = next();
  const both = await Promise.all([a.settle(id), b.settle(id)]);
  t.check(both.map(codeOf).sort().join() === [PENDING, ELSEWHERE].join() &&
    a.w.mails + b.w.mails === 1 && a.rows.size() + b.rows.size() === 1,
  'A. asked for in two cells at once: one request, one message',
  JSON.stringify(both));
  const holder = codeOf(both[0]) === PENDING ? a : b;
  const other = holder === a ? b : a;
  t.equal((await holder.approve(id)).ok, true, 'A. it is approved');
  const claimed = JSON.stringify(Array.from(shared.rows));
  const here = await other.settle(id);
  t.check(codeOf(here) === ELSEWHERE &&
    /again where it was first asked for, or start a new/.test(here.errors[0]),
  'A. approved there it is refused here, with what to do',
  JSON.stringify(here));
  const different = await other.settle(id, { format: 'pdf' });
  t.check(codeOf(different) === MISMATCH &&
    /first asked for/.test(different.errors[0]) &&
    JSON.stringify(Array.from(shared.rows)) === claimed &&
    holder.book.waitingFor('alice')[0].state === 'approved',
  'A. and neither refusal used or changed anything',
  JSON.stringify(different));
  const spends = await Promise.all([holder.settle(id), other.settle(id),
                                    holder.settle(id)]);
  t.equal(spends.filter(function (one) {
    return one.ok === true;
  }).length, 1, 'A. the first cell finishes it, once');
  const after = await other.settle(id);
  t.check(codeOf(after) === ELSEWHERE && after.error === 'invalid_request' &&
    other.rows.size() === 0, 'A. and afterwards not in the other cell',
  JSON.stringify(after));

  for (const [where, who] of [['other', other], ['same', holder]]) {
    t.equal(codeOf(await who.settle(id, { format: 'xls' })), MISMATCH,
      'B. other contents under that id, in the ' + where + ' cell');
  }
  log.debug('Leaving asked().');
}

async function away(t) {
  log.debug('Entering away().');
  const shared = sharedStore();
  const a = cell('cella', shared);
  const id = next();
  shared.away = true;
  const refused = await a.settle(id);
  t.check(codeOf(refused) === UNAVAILABLE &&
    refused.error === 'temporarily_unavailable' && a.rows.size() === 0 &&
    a.w.mails === 0, 'C. nobody is asked while the claim cannot be made',
  JSON.stringify(refused));
  shared.away = false;
  t.equal(codeOf(await a.settle(id)), PENDING, 'C. and then the person is');
  await a.approve(id, { standing: { days: 7, runs: 3 } });
  shared.away = true;
  const run = next();
  const said = [codeOf(await a.settle(id)), codeOf(await a.settle(run))];
  t.check(said[0] === UNAVAILABLE && said[1] === UNAVAILABLE &&
    a.rows.size() === 1, 'C. an approval is not used, nor a standing one',
  JSON.stringify(said));
  shared.away = false;
  t.check((await a.settle(id)).ok === true &&
    (await a.settle(run)).run === 2, 'C. and nothing of either was used up');
  log.debug('Leaving away().');
}

async function repeated(t) {
  log.debug('Entering repeated().');
  const shared = sharedStore();
  const a = cell('cella', shared);
  const b = cell('cellb', shared);
  for (const one of [a, b]) {
    const first = next();
    await one.settle(first);
    await one.approve(first, { standing: { days: 7, runs: 3 } });
  }
  const id = next();
  const before = shared.runs;
  const both = await Promise.all([a.settle(id), b.settle(id), a.settle(id)]);
  t.check(both.filter(function (one) {
    return one.ok === true;
  }).length === 1 && shared.runs === before + 1,
  'D. a standing approval in each cell: one token and one run',
  JSON.stringify(both));
  t.check(codeOf(await a.settle(id)) !== '' &&
    codeOf(await b.settle(id)) !== '' &&
    a.book.waitingFor('alice').concat(b.book.waitingFor('alice'))
      .every(function (one) {
        return one.transactionId !== id;
      }), 'D. it is used, and no person is asked about it');

  const held = next();
  let calls = 0;
  const stopped = errorCodes.mark({ ok: false, errors: ['Held.'] },
    'STS-AGENT-0223');
  const refusal = await a.book.settle({ agentId: AGENT,
    relationshipId: 'rel-once', sessionId: 'session-1', scopes: ['crm'],
    audiences: ['https://crm.example'], approval: 'ciba',
    subject: 'uid=alice', risk: 'LOW', hostId: 'host-1',
    refusal: function () {
      calls += 1;
      return calls === 1 ? null : stopped;
    },
    transaction: { transaction_id: held, actions: ['export'],
      identifier: 'https://crm.example/contacts',
      details: { format: 'csv' } } });
  t.check(codeOf(refusal) === 'STS-AGENT-0223' &&
    (await b.settle(held)).ok === true,
  'E. refused after the claim, it can be used in the other cell',
  JSON.stringify(refusal));
  log.debug('Leaving repeated().');
}

async function run(t) {
  log.debug('Entering run().');
  await asked(t);
  await away(t);
  await repeated(t);
  t.equal([tiers.claimTierOf(Approvals.ASK_SCOPE),
           tiers.claimTierOf(Approvals.SPEND_SCOPE),
           tiers.claimTierOf(Approvals.ANSWER_SCOPE),
           tiers.counterTierOf(Standing.COUNTER)].join(' '),
  'global global cell global', 'F. the tier of each');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_transaction_once',
  describe: 'a transaction of an agent is asked for and used once in all ' +
            'the cells of a realm (#3282)',
  run: run
};

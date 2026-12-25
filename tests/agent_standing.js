// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing.js
//
// ===========================================================================
// THE STANDING APPROVAL OF AN ACTION THAT REPEATS (#3028, section 13).
//
// The register, with rows and a clock of its own. The policies, the engine
// and the run counter are the real ones (`tools/agent_standing_kit.js`).
//
//   A  the policies decide whether there is one, and bound its schedule
//   B  the activity is what is hashed: no session and no transaction id, and
//      every other field. Each detail is fixed, a ceiling, or free
//   C  the approved transaction is run 1; the last run proceeds and the next
//      does not, however many ask at once and at whichever node
//   D  what ends one: its day, its runs, a new error class, the risk level
//   E  revoking stops a node that has not heard, and stays
//   F  a restored one keeps its runs and the errors it met
//   G  an administrator only shortens, where the policy lets them
//   H  a hold finds a person's approvals on a host, and ends none
//   I  two nodes' rows merge to the tighter one
//   J  the audit row, the views and the clean-up
// ===========================================================================

delete process.env.CONFIG_FILE;

const errorCodes = require('../common/error_codes');
const standing = require('../common/agent_standing');
const kit = require('./tools/agent_standing_kit');

const log = require('bunyan').createLogger({ name: 'agent_standing',
  level: process.env.LOG_LEVEL || 'info' });

const Standing = standing.constructor;
const DAY = 24 * 60 * 60 * 1000;
const AGENT = 'urn:uuid:77777777-7777-4777-8777-777777777777';
const ALICE = 'uid=stand-alice,ou=users,dc=example,dc=com';

function world(policy) {
  log.debug('Entering world().');
  const w = { now: Date.parse('2026-01-01T00:00:00Z'), rows: [],
              risk: 'LOW',
              policy: Object.assign({}, kit.CHOOSING, policy || {}) };
  w.deps = Object.assign(kit.deps(w), {
    now: function () {
      return w.now;
    },
    audit: function () {
      return { record: function (row) {
        w.rows.push(row);
      } };
    }
  });
  w.store = Standing.localStore();
  w.engine = new Standing(Object.assign({ store: w.store }, w.deps));
  // Another node: rows of its own, and the same counters.
  w.node = function () {
    log.debug('Entering node().');
    const store = Standing.localStore();
    w.store.all().forEach(function (row) {
      store.put(row.id, JSON.parse(JSON.stringify(row)));
    });
    log.debug('Leaving node().');
    return { store: store,
             engine: new Standing(Object.assign({ store: store }, w.deps)) };
  };
  log.debug('Leaving world().');
  return w;
}

function asking(over) {
  log.debug('Entering asking().');
  const o = over || {};
  log.debug('Leaving asking().');
  return Object.assign({ id: 'approval-1', agentId: AGENT,
    relationshipId: 'rel-1', sessionId: 'session-1', scopes: ['pay', 'read'],
    audiences: ['https://bank.example'], subject: ALICE, hostId: 'host-1',
    risk: 'LOW', approval: 'ciba', given: 'ciba' }, o, {
    transaction: Object.assign({ transaction_id: 'one',
    actions: ['pay'], identifier: 'https://bank.example/accounts/1',
    payee: 'Contractor', amount: '400.00', currency: 'USD' },
  o.transaction || {}) });
}

// Another transaction, by its number.
let runs = 0;
function another(over) {
  log.debug('Entering another().');
  runs += 1;
  const o = over || {};
  log.debug('Leaving another().');
  return asking(Object.assign({}, o, { transaction: Object.assign(
    { transaction_id: 'run-' + runs }, o.transaction || {}) }));
}

// An action that is no payment.
function exporting(details, over) {
  log.debug('Entering exporting().');
  const out = another(over);
  out.transaction = Object.assign({
    transaction_id: out.transaction.transaction_id, actions: ['export'],
    identifier: 'https://crm.example/contacts' },
  details ? { details: details } : {}, (over || {}).transaction || {});
  log.debug('Leaving exporting().');
  return out;
}

function give(w, schedule) {
  log.debug('Entering give().');
  const request = asking();
  const terms = w.engine.terms(request, schedule);
  log.debug('Leaving give().');
  return terms.ok ? w.engine.grant(request, terms, 'stand-alice') : terms;
}

async function takes(engine, id, times) {
  log.debug('Entering takes().');
  const all = await Promise.all(Array.from({ length: times }, function () {
    return engine.take(id);
  }));
  log.debug('Leaving takes().');
  return all.filter(function (one) {
    return one.ok === true;
  }).map(function (one) {
    return one.run;
  });
}

// A Permit is worth what it says beside it.
function advised(t) {
  log.debug('Entering advised().');
  const w = world();
  // Changes the advice of the rule that permits.
  const saying = function (change) {
    log.debug('Entering saying().');
    w.policy = function (model) {
      const rule = model.rules[model.rules.length - 1];
      rule.advice = change(rule.advice);
      return model;
    };
    log.debug('Leaving saying().');
  };
  const value = function (days, runs) {
    log.debug('Entering value().');
    log.debug('Leaving value().');
    return function (advice) {
      // Text, so that the engine evaluates what is no whole number.
      [days, runs].forEach(function (said, n) {
        Object.assign(advice[0].assignments[n].expression,
          { type: 'http://www.w3.org/2001/XMLSchema#string',
            lexical: said, value: said });
      });
      return advice;
    };
  };
  saying(value('30', '9'));
  t.check((w.engine.offer(asking()) || {}).runs === 9,
    'A. the limits are what the Permit says',
  JSON.stringify(w.engine.offer(asking())));
  [['nothing', function () {
    return [];
  }], ['no number', value('30', 'many')], ['no days', value('', '9')],
   ['a part of one', value('30', '1.5')], ['zero', value('0', '9')],
   ['more days than there may be', value('367', '9')],
   ['more runs than there may be', value('30', '1001')]]
    .forEach(function (one) {
      saying(one[1]);
      t.check(w.engine.offer(asking()) === null &&
        errorCodes.codeOf(w.engine.terms(asking(), {})) ===
          'STS-AGENT-0201',
      'A. a Permit that says ' + one[0] + ' offers nothing');
    });
  // What the realm's policy says does not stand in for a refusal.
  w.realm = function (model) {
    model.rules[model.rules.length - 1].advice =
      require('../xacml/xacml_templates').build('agent-approval',
        kit.CHOOSING, { name: 'x' }).policy.rules.slice(-1)[0].advice;
    return model;
  };
  w.policy = Object.assign({}, kit.CHOOSING);
  t.check(!!w.engine.offer(asking()), 'A. both permit, and one is offered');
  w.policy = null;
  t.equal(w.engine.offer(asking()), null,
    'A. the realm\'s Permit alone offers nothing, limits or not');
  log.debug('Leaving advised().');
}

function policyCases(t) {
  log.debug('Entering policyCases().');
  const w = world();
  const code = function (schedule) {
    log.debug('Entering code().');
    log.debug('Leaving code().');
    return errorCodes.codeOf(w.engine.terms(asking(), schedule));
  };
  const plain = give(w);
  t.check(plain.maxRuns === 100 && plain.endsAt ===
    new Date(w.now + 90 * DAY).toISOString() && plain.runs === 1 &&
    plain.chosenBy === 'stand-alice', 'A. a schedule left out is 90 days ' +
    'and 100 runs', JSON.stringify(plain));
  t.equal(code({ days: 91 }), 'STS-AGENT-0204', 'A. 91 days are refused');
  t.equal(code({ runs: 101 }), 'STS-AGENT-0204', 'A. and 101 runs');
  [0, -1, 1.5, '30', Infinity, {}].forEach(function (days) {
    t.equal(code({ days: days }), 'STS-AGENT-0205',
      'A. ' + JSON.stringify(days) + ' days are no schedule');
  });
  t.check(w.engine.terms(asking(), { days: 30, runs: 4 }).days === 30,
    'A. a shorter one is taken');
  w.policy.personChooses = 'no';
  t.equal(code({ days: 30 }), 'STS-AGENT-0506',
    'A. nobody chooses where the policy does not let them');
  t.equal(w.engine.terms(asking(), {}).ok, true,
    'A. who may still give one with the policy\'s own limits');
  const kept = w.policy;
  w.policy = null;
  t.equal(code({}), 'STS-AGENT-0201', 'A. no policy: none is given');
  t.equal(w.engine.offer(asking()), null, 'A. and none is offered');
  w.policy = kept;
  t.check(JSON.stringify(w.engine.offer(asking())) ===
    JSON.stringify({ days: 90, runs: 100, choose: false }),
  'A. only the policy put back, one is', JSON.stringify(
    w.engine.offer(asking())));
  w.realm = { deniedOperations: 'pay' };
  t.equal(w.engine.offer(asking()), null,
    'A. the realm\'s own policy has to permit it too');
  w.realm = null;
  w.unreadable = true;
  t.equal(w.engine.offer(asking()), null,
    'A. nor is one offered while a register cannot be read');
  w.unreadable = false;
  t.equal(errorCodes.codeOf(new Standing({ store: Standing.localStore() })
    .terms(asking(), {})), 'STS-AGENT-0201',
  'A. and so is every realm that changed nothing');
  advised(t);
  const full = world();
  for (let i = 0; i < Standing.ACTIVE_CAP; i += 1) {
    give(full);
  }
  t.equal(errorCodes.codeOf(give(full)), 'STS-AGENT-0507',
    'A. a delegation has so many and no more');
  log.debug('Leaving policyCases().');
}

async function activityCases(t) {
  log.debug('Entering activityCases().');
  const w = world();
  const id = give(w).id;
  t.equal(await w.engine.covering(asking()), '',
    'B. the transaction that was approved is not a run again');
  t.equal(await w.engine.covering(another({ sessionId: 'another' })), id,
    'B. another payment in another session is covered');
  t.equal(await w.engine.covering(another({ scopes: ['read', 'pay'],
    transaction: { amount: '399.99' } })), id, 'B. and a smaller one');
  const others = { payee: { transaction: { payee: 'Contractor.' } },
    amount: { transaction: { amount: '400.00000001' } },
    'long amount': { transaction: { amount: '1000' } },
    currency: { transaction: { currency: 'EUR' } },
    operation: { transaction: { actions: ['refund'] } },
    resource: { transaction: { identifier: 'https://bank.example/a/2' } },
    'detail beside it': { transaction: { details: { note: 'x' } } },
    scopes: { scopes: ['pay'] }, 'more scopes': { scopes: ['pay', 'read',
      'admin'] },
    audience: { audiences: ['https://other.example'] },
    delegation: { relationshipId: 'rel-2' },
    agent: { agentId: AGENT.replace(/7$/, '8') } };
  for (const name of Object.keys(others)) {
    t.equal(await w.engine.covering(another(others[name])), '',
      'B. another ' + name + ' is not');
  }
  w.risk = '';
  t.equal(await w.engine.covering(another()), '',
    'B. nor is one at a risk nobody knows');
  w.risk = 'LOW';
  t.equal(await w.engine.covering(another({ approval: 'webauthn' })), '',
    'B. nor one that asks for a stronger approval');
  const held = w.store.get(id);
  for (const given of [undefined, '', 'a word']) {
    w.store.put(id, Object.assign({}, held, { given: given }));
    t.equal(await w.engine.covering(another()), '',
      'B. nor does one given as ' + given + ' cover any');
  }
  w.store.put(id, held);
  // Made of a request that does not say what it was given as.
  const silent = world();
  const unsaid = asking({ given: '' });
  silent.engine.grant(unsaid, silent.engine.terms(unsaid), 'stand-alice');
  t.equal(await silent.engine.covering(another()), '',
    'B. nor one made of an approval that does not say what it was given as');
  t.equal(await w.engine.covering(another()), id, 'B. which ended nothing');
  w.policy = null;
  t.equal(await w.engine.covering(another()), '',
    'B. nor is anything once the policy is gone');
  t.equal((await w.engine.take(id)).ok, false,
    'B. which gives no run either');
  log.debug('Leaving activityCases().');
}

async function limitCases(t) {
  log.debug('Entering limitCases().');
  const w = world();
  const first = exporting({ format: 'csv', rows: '500', note: 'weekly' });
  const make = function (limits, request) {
    log.debug('Entering make().');
    const terms = w.engine.terms(request || first, { limits: limits });
    log.debug('Leaving make().');
    return terms.ok ? w.engine.grant(request || first, terms, 'stand-alice')
      : errorCodes.codeOf(terms);
  };
  const covers = async function (details, over) {
    log.debug('Entering covers().');
    const id = await w.engine.covering(exporting(details, over));
    log.debug('Leaving covers().');
    return id;
  };
  const row = make(['up-to:rows', 'any:note']);
  t.equal(JSON.stringify(row.limits), JSON.stringify([
    { name: 'format', value: 'csv', limit: 'exact' },
    { name: 'note', value: 'weekly', limit: 'any' },
    { name: 'rows', value: '500', limit: 'up-to' }]),
  'B. a detail nobody spoke of is fixed at its value');
  t.equal(await covers({ format: 'csv', rows: '500', note: 'x' }), row.id,
    'B. an export inside every limit is covered');
  t.equal(await covers({ format: 'csv', rows: '20' }), row.id,
    'B. a smaller one, and without the free detail');
  const outside = [{ format: 'xls', rows: '5' }, { rows: '5' },
    { format: 'csv', rows: '501' }, { format: 'csv' },
    { format: 'csv', rows: 'all' }, { format: 'csv', rows: '1e2' },
    { format: 'csv', rows: '5', to: 'x' }, undefined];
  for (const details of outside) {
    t.equal(await covers(details), '',
      'B. ' + JSON.stringify(details) + ' is outside');
  }
  t.equal(await covers({ format: 'csv', rows: '5' }, { transaction:
    { payee: 'P', amount: '1', currency: 'EUR' } }), '',
  'B. and so is one that has become a payment');
  [['up-to:format'], ['any:nothing'], ['most:rows'], ['rows'],
   ['any:rows', 'exact:rows'], ['any:constructor'], [7]]
    .forEach(function (limits) {
      t.equal(make(limits), 'STS-AGENT-0508',
        'B. ' + JSON.stringify(limits) + ' is no limit');
    });
  ['payee', 'amount', 'currency'].forEach(function (name) {
    t.equal(make(['any:' + name], asking()), 'STS-AGENT-0508',
      'B. a payment\'s ' + name + ' is never free');
  });
  t.equal(make('exact:amount', asking()).limits[0].limit, 'exact',
    'B. its amount can be fixed');
  log.debug('Leaving limitCases().');
}

async function runCases(t) {
  log.debug('Entering runCases().');
  const w = world();
  const id = give(w, { runs: 10 }).id;
  const there = w.node();
  const got = (await takes(w.engine, id, 9))
    .concat(await takes(there.engine, id, 9)).sort(function (a, b) {
      return a - b;
    });
  t.check(got.length === 9 && got[0] === 2 && got[8] === 10 &&
    new Set(got).size === 9, 'C. 18 at two nodes: runs 2 to 10, each once',
  got.length + ': ' + got[0] + ' to ' + got[got.length - 1]);
  t.equal(await w.engine.covering(another()) === id &&
    (await w.engine.take(id)).ok, false,
  'C. the 11th payment is not covered');
  const low = world();
  const other = give(low, { runs: 10 }).id;
  low.policy.maxRuns = '3';
  t.equal((await takes(low.engine, other, 6)).length, 2,
    'C. a policy made tighter since holds');
  low.policy.maxRuns = '100';
  t.equal((await takes(low.engine, other, 1)).join(), '4',
    'C. and what it refused used up no run');
  log.debug('Leaving runCases().');
}

async function endCases(t) {
  log.debug('Entering endCases().');
  let w = world();
  let id = give(w, { days: 7 }).id;
  w.now += 7 * DAY - 1;
  t.equal(await w.engine.covering(another()), id, 'D. good on its last day');
  w.now += 1;
  t.equal(await w.engine.covering(another()), '', 'D. and not after it');
  t.equal(w.engine.get(id).reason, 'date', 'D. which is what it says');
  w = world();
  id = give(w).id;
  w.policy.maxDays = '2';
  w.now += 2 * DAY;
  t.equal(await w.engine.covering(another()), '',
    'D. nor after a day the policy allows no more');

  w = world();
  id = give(w).id;
  w.risk = 'MEDIUM';
  t.equal(await w.engine.covering(another()), id,
    'D. MEDIUM does not end it');
  w.risk = 'HIGH';
  t.equal(await w.engine.covering(another()), '', 'D. HIGH covers nothing');
  w.risk = 'LOW';
  t.check(w.engine.get(id).state === 'ended' &&
    w.engine.get(id).reason === 'risk' &&
    await w.engine.covering(another()) === '',
  'D. and ends it for the next one too', JSON.stringify(w.engine.get(id)));
  w = world({ endAtRisk: 'MEDIUM' });
  give(w);
  w.risk = 'MEDIUM';
  t.equal(await w.engine.covering(another()), '',
    'D. a policy can end it at MEDIUM');
  w.risk = 'LOW';
  t.equal(await w.engine.covering(another()), '', 'D. for good');

  w = world();
  id = give(w).id;
  t.equal(await w.engine.noteError('rel-2', 'STS-AGENT-0106'), 0,
    'D. another delegation\'s error is not its own');
  for (const code of ['0492', '0493', '0495', '0496', '0223']) {
    t.equal(await w.engine.noteError('rel-1', 'STS-AGENT-' + code), 0,
      'D. nor is ' + code + ', a question or a hold, an error');
  }
  t.equal(await w.engine.noteError('rel-1', ''), 0,
    'D. nor is an error with no class');
  t.equal(await w.engine.noteError('rel-1', 'STS-AGENT-0106'), 1,
    'D. the first new error class ends it');
  t.check(w.engine.get(id).reason === 'error' &&
    w.rows.some(function (row) {
      return row.action === 'agent.standing.ended' &&
        row.errorCode === 'STS-AGENT-0210';
    }), 'D. and the audit log says so');
  w = world({ endOnNewError: 'no' });
  give(w);
  t.equal(await w.engine.noteError('rel-1', 'STS-AGENT-0106'), 0,
    'D. unless the policy says that it does not');
  log.debug('Leaving endCases().');
}

async function revokeCases(t) {
  log.debug('Entering revokeCases().');
  const w = world();
  const id = give(w).id;
  const there = w.node();
  const said = await w.engine.revoke(id, 'the-admin');
  t.check(said.ok === true && said.standing.state === 'revoked',
    'E. it is revoked', JSON.stringify(said));
  t.equal(await w.engine.covering(another()), '', 'E. and covers nothing');
  t.equal(await there.engine.covering(another()), id,
    'E. (another node has not heard)');
  t.equal((await there.engine.take(id)).ok, false,
    'E. and is given no run');
  t.equal(errorCodes.codeOf(await w.engine.revoke(id, 'x')),
    'STS-AGENT-0212', 'E. twice is refused');
  t.equal(errorCodes.codeOf(await w.engine.revoke('nothing', 'x')),
    'STS-AGENT-0206', 'E. and so is one that is not there');
  t.equal(errorCodes.codeOf(w.engine.restore(id, 'x')), 'STS-AGENT-0212',
    'E. it is not restored');
  const down = world();
  const other = give(down).id;
  const cut = new Standing(Object.assign({}, down.deps, { store: down.store,
    counters: { advance: function () {
      return Promise.resolve({ ok: false, reason: 'store' });
    } } }));
  t.equal((await cut.take(other, asking())).reason, 'store',
    'E. a counter nobody can ask gives no run');
  t.check(errorCodes.codeOf(await cut.revoke(other, 'x')) ===
    'STS-AGENT-0213' && cut.get(other).state === 'revoked',
  'E. a revocation it could not tell every node says so, and holds here');
  log.debug('Leaving revokeCases().');
}

async function restoreCases(t) {
  log.debug('Entering restoreCases().');
  const w = world();
  const id = give(w, { runs: 5 }).id;
  await takes(w.engine, id, 2);
  t.equal(errorCodes.codeOf(w.engine.restore(id, 'x')), 'STS-AGENT-0208',
    'F. a live one is not restored');
  const there = w.node();
  await w.engine.noteError('rel-1', 'STS-AGENT-0106');
  const kept = w.policy;
  w.policy = null;
  t.equal(errorCodes.codeOf(w.engine.restore(id, 'x')), 'STS-AGENT-0201',
    'F. nor is one that no policy lets repeat');
  w.policy = kept;
  const back = w.engine.restore(id, 'the-admin');
  t.check(back.ok === true && back.standing.state === 'active' &&
    back.standing.runs === 3, 'F. one that ended on an error is',
  JSON.stringify(back));
  t.equal(await w.engine.noteError('rel-1', 'STS-AGENT-0106'), 0,
    'F. that class does not end it again');
  const risky = world();
  const again = give(risky).id;
  await risky.engine.noteError('rel-1', 'STS-AGENT-0106');
  risky.engine.restore(again, 'the-admin');
  risky.risk = 'MEDIUM';
  t.equal(await risky.engine.noteError('rel-1', 'STS-AGENT-0106'), 0,
    'F. nor at a MEDIUM risk');
  risky.risk = 'HIGH';
  t.check(await risky.engine.noteError('rel-1', 'STS-AGENT-0106') === 1 &&
    risky.engine.get(again).reason === 'risk',
  'F. but a run refused with it at a HIGH risk does, for the risk',
  JSON.stringify(risky.engine.get(again)));
  t.equal((await there.engine.take(id)).ok, false,
    'F. a node that heard of neither takes no run');
  t.equal((await takes(w.engine, id, 9)).join(), '4,5',
    'F. it has the runs it had left');
  t.equal(errorCodes.codeOf(w.engine.restore(id, 'x')), 'STS-AGENT-0208',
    'F. and none is given back when they are used up');
  log.debug('Leaving restoreCases().');
}

function shortenCases(t) {
  log.debug('Entering shortenCases().');
  const w = world();
  const id = give(w, { days: 30, runs: 10 }).id;
  const code = function (schedule) {
    log.debug('Entering code().');
    log.debug('Leaving code().');
    return errorCodes.codeOf(w.engine.shorten(id, schedule, 'the-admin'));
  };
  t.equal(code({ days: 31 }), 'STS-AGENT-0214',
    'G. longer than the person approved is refused');
  t.equal(code({ runs: 11 }), 'STS-AGENT-0214', 'G. and more runs');
  const done = w.engine.shorten(id, { days: 7 }, 'the-admin');
  t.check(done.ok && done.standing.maxRuns === 10 && done.standing.endsAt ===
    new Date(w.now + 7 * DAY).toISOString(), 'G. shorter is done, and the ' +
    'rest stays', JSON.stringify(done));
  w.policy.administratorChooses = 'no';
  t.equal(code({ days: 6 }), 'STS-AGENT-0506',
    'G. not where the policy lets no administrator choose');
  log.debug('Leaving shortenCases().');
}

async function holdCases(t) {
  log.debug('Entering holdCases().');
  const w = world();
  const id = give(w).id;
  t.equal(w.engine.forPersonOnHost(ALICE, 'HOST-1').join(), id,
    'H. the approvals of a person on the host the agent asked from');
  t.equal(w.engine.forPersonOnHost(ALICE.toUpperCase().replace(',', ' , '),
    'host-1').join(), id, 'H. however the person is spelled');
  t.equal(w.engine.forPersonOnHost(ALICE, 'host-2').length, 0,
    'H. and not on another host');
  w.engine.ran(id, another({ hostId: 'host-2' }));
  t.equal(w.engine.forPersonOnHost(ALICE, 'host-2').join(), id,
    'H. until it ran there');
  t.equal(w.engine.forPersonOnHost('uid=other,ou=users,dc=example,dc=com',
    'host-1').length + w.engine.forPersonOnHost('', 'host-1').length +
    w.engine.forPersonOnHost(ALICE, '').length, 0,
  'H. nobody else\'s, and none for no person and no host');
  t.equal(w.engine.get(id).state, 'active', 'H. asking ends none');
  const Holds = require('../common/agent_holds').constructor;
  const holds = new Holds({ holds: Holds.localStore(), person: String,
    standing: w.engine.forPersonOnHost.bind(w.engine), notify: function () {
    log.debug('Nobody is told here.');
  } });
  const placed = await holds.place({ userId: ALICE, hostId: 'host-1',
    hosts: [{ id: 'host-1' }], standingApprovalIds: ['forged'] }, 'root');
  t.check(placed.ok && placed.hold.standingApprovalIds.join() === id &&
    w.engine.get(id).state === 'active', 'H. a hold names it, and does not ' +
    'end it', JSON.stringify(placed));
  await w.engine.revoke(id, 'x');
  t.equal(w.engine.forPersonOnHost(ALICE, 'host-1').length, 0,
    'H. a revoked one is not among them');
  log.debug('Leaving holdCases().');
}

// Approvals of a delegation another one took the place of.
async function goneCases(t) {
  log.debug('Entering goneCases().');
  const w = world();
  const Delegations = require('../common/agent_delegations').AgentDelegations;
  const rows = {};
  let away = false;
  const register = new Delegations({ list: () => Object.values(rows),
    write: (row) => {
      rows[row.id] = row;
    }, delete: (id) => {
      delete rows[id];
    }, read: (id) => {
      if (away) {
        throw new Error('the store is away');
      }
      return rows[id] || null;
    } });
  // The fallback of a process with no directory.
  const credentials = require('../common/credentials');
  const installed = credentials.directoryInstalled;
  const local = new Delegations();
  let asked = register;
  w.deps.gone = (id) => asked.isGone(id);
  const engine = new Standing(Object.assign({ store: w.store }, w.deps));
  const id = give(w).id;
  rows['rel-1'] = { id: 'rel-1' };
  await engine.sweep();
  t.equal(w.store.get(id).state, 'active',
    'K. the approval of a delegation that is there stays');
  delete rows['rel-1'];
  away = true;
  await engine.sweep();
  t.equal(w.store.get(id).state, 'active',
    'K. nor does a register that cannot be read end one');
  away = false;
  asked = local;
  credentials.directoryInstalled = () => null;
  try {
    await engine.sweep();
  } finally {
    credentials.directoryInstalled = installed;
  }
  t.equal(w.store.get(id).state, 'active',
    'K. nor one that holds this process\'s delegations only');
  asked = register;
  await engine.sweep();
  const row = w.store.get(id);
  t.equal(row.state + ' ' + row.reason, 'ended delegation',
    'K. it ends once its delegation is gone from the realm\'s register');
  log.debug('Leaving goneCases().');
}

async function mergeCases(t) {
  log.debug('Entering mergeCases().');
  const w = world();
  const id = give(w).id;
  const merge = Standing.STANDING_ROWS.mergeRow;
  const row = w.store.get(id);
  const later = Object.assign({}, row, { revision: 5, taken: 9 });
  const revoked = Object.assign({}, row, { state: 'revoked', revision: 1,
    taken: 12, maxRuns: 20, endsAt: row.endsAt - DAY });
  const both = [merge(later, revoked), merge(revoked, later)];
  t.equal(JSON.stringify(both[0]), JSON.stringify(both[1]),
    'I. either way round it is one row');
  t.check(both[0].state === 'revoked' && both[0].taken === 12 &&
    both[0].maxRuns === 20 && both[0].endsAt === row.endsAt - DAY,
  'I. revoked wins, with the most runs taken and the tightest limits',
  JSON.stringify(both[0]));
  t.equal(merge(Object.assign({}, row, { state: 'ended', reason: 'error',
    revision: 1 }), Object.assign({}, row, { revision: 2 })).state, 'active',
  'I. a later restoration wins over the end before it');

  t.check(w.rows.length > 0 && w.rows.every(function (one) {
    return one.target === AGENT && one.detail.standingId;
  }), 'J. every change has an audit row');
  t.equal(w.engine.listFor('STAND-alice').length, 1,
    'J. the person who gave it sees it, once');
  t.equal(w.engine.listFor('other').length, 0, 'J. and another does not');
  w.now += 90 * DAY;
  t.equal(await w.engine.sweep(), 0, 'J. an ended one stays a day');
  t.equal(w.store.get(id).reason, 'date', 'J. written down as ended');
  w.now += DAY;
  t.equal(await w.engine.sweep(), 1, 'J. and is then deleted');
  log.debug('Leaving mergeCases().');
}

async function run(t) {
  log.debug('Entering run().');
  policyCases(t);
  await activityCases(t);
  await limitCases(t);
  await runCases(t);
  await endCases(t);
  await revokeCases(t);
  await restoreCases(t);
  shortenCases(t);
  await holdCases(t);
  await mergeCases(t);
  await goneCases(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_standing',
  describe: 'the standing approval of an action that repeats: its policy, ' +
            'its limits, its runs and what ends it (#3028)',
  run: run
};

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/transactions-vectors.js
//
// ---------------------------------------------------------------------------
// THE TRANSACTION REGISTRY, AS NODE ANSWERS IT (#444, #2447): the vectors
// `rust/crates/sts-transactions/tests/transactions_vectors.rs` reads, run by
// `crypto-vectors.js` (`transactions-node.json`) in a child of its own.
//
//   scenarios   a list of steps each, over a fresh registry on its own map:
//               an identifier created, asked about, revoked, presented and
//               settled, a setting changed, time passed, a sweep run. What
//               was answered, and every audit row the step left, as the
//               audit log itself stored it.
//   jobs        the four jobs as they are registered.
//
// An identifier, a handle, a redemption and their hashes are random, so each
// is recorded by a name: `{id:one}`, `{handle:one}`, `{redemption:one}`,
// `{idHash:one}`, `{handleHash:one}`. The registry, the settings, the audit
// log and the budget are the real ones; the session a token was issued in is
// replaced, and the clock, which moves only when a step says so. A builder
// is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');

const START = Date.parse('2026-12-01T12:00:00.000Z');
const PROBE = 'postTransactionsProbe';
const NAVIGATION = 'postTransactionsProbeNavigation';
const DAY = 86400;

const RealDate = Date;
let now = START;
class SteppedDate extends RealDate {
  constructor(...args) {
    if (args.length) {
      super(...args);
    } else {
      super(now);
    }
  }

  static now() {
    return now;
  }
}

function caller(who, more) {
  return Object.assign({ sub: 'urn:uuid:' + who, realm: 'default',
                         clientId: 'sts-user-portal',
                         scopes: ['account:manage'], jti: 'jti-' + who },
                       more || {});
}

const ALICE = caller('alice');
const MALLORY = caller('mallory');
const MACHINE = caller('machine', { jti: 'bare', program: true });
const NOBODY = { sub: '', realm: '', clientId: '', scopes: [], jti: '',
                 sid: '' };

function create(name, who, body, more) {
  return Object.assign({ act: 'create', name: name, document: 'account',
                         caller: who, scopes: ['account:manage'],
                         body: body || { operation: PROBE, type: 'api' } },
                       more || {});
}
function present(id, who, more) {
  return Object.assign({ act: 'enforce', document: 'account',
                         operation: PROBE, method: 'POST', caller: who,
                         id: id, ends: 200 }, more || {});
}
const one = '{id:one}';
function status(name, who) {
  return { act: 'status', caller: who,
           body: { statusHandle: '{handle:' + name + '}' } };
}
function revoke(name, who) {
  return { act: 'revoke', caller: who,
           body: { statusHandle: '{handle:' + name + '}' } };
}
function pass(seconds) {
  return { act: 'pass', seconds: seconds };
}
function set(key, value) {
  return { act: 'set', key: key, value: value };
}
function sweep(which) {
  return { act: 'sweep', which: which };
}

function times(n, make) {
  return Array.from({ length: n }, function (unused, i) {
    return make(i);
  });
}

const SCENARIOS = {
  'used once': [
    create('one', ALICE), status('one', ALICE), present(one, ALICE),
    status('one', ALICE), present(one, ALICE), pass(2), present(one, ALICE),
    pass(1), present(one, ALICE), revoke('one', ALICE)],
  'how it ended': [201, 204, 302, 400, 409, 500, 503, 'closed'].map(
    function (ends, i) {
      return [create('n' + i, ALICE),
              present('{id:n' + i + '}', ALICE, { ends: ends }),
              status('n' + i, ALICE)];
    }).flat(),
  'a failure with its own code': [
    create('one', ALICE),
    present(one, ALICE, { ends: 400, mark: 'STS-API-0009' })],
  'who may not be given one': [
    create('a', null), create('b', NOBODY),
    create('c', ALICE, { operation: 'getIndex', type: 'api' }),
    create('d', ALICE, { operation: PROBE, type: 'navigation' }),
    create('e', ALICE, { operation: PROBE }), create('f', ALICE, {}),
    create('g', ALICE, { operation: 'postAdminTransactionsProbe',
                         type: 'api' }),
    create('h', caller('alice', { scopes: [] })),
    create('i', ALICE, null, { scopes: ['account:manage', 'other'] }),
    create('j', caller('alice', { jti: 'bare' })),
    create('k', caller('alice', { jti: '' })),
    create('l', caller('a'.repeat(300))),
    create('m', caller('alice', { clientId: 'c'.repeat(129) })),
    create('n', ALICE, { operation: PROBE, type: 'api',
                         resource: 'r'.repeat(257) }),
    create('o', caller('alice', { realm: 'nosuch' }))],
  'the lifetimes': [undefined, 1, 59.9, 60, 61.7, 600, 3600, 99999].map(
    function (ttl, i) {
      return create('n' + i, ALICE, Object.assign(
        { operation: PROBE, type: 'api' },
        ttl === undefined ? {} : { ttlSeconds: ttl }));
    }),
  'a program': [
    create('one', MACHINE), status('one', MACHINE),
    present(one, caller('machine', { jti: 'bare' })),
    present(one, caller('machine', { jti: 'later', program: true })),
    present(one, MACHINE),
    create('two', caller('machine', { jti: 'bare-' + 'j'.repeat(130),
                                      program: true }))],
  'a cookie': [
    create('one', { sub: 'urn:iya:sts:arrival', realm: 'default',
                    clientId: '', scopes: [], jti: '', sid: 'browser-a' },
           { operation: 'signInWithPassword', type: 'api' },
           { document: 'authn', scopes: [] }),
    present(one, { sub: 'urn:iya:sts:arrival', realm: 'default',
                   clientId: '', scopes: [], jti: '', sid: 'browser-b' },
            { document: 'authn', operation: 'signInWithPassword' }),
    present(one, NOBODY, { document: 'authn',
                           operation: 'signInWithPassword' }),
    present(one, { sub: 'urn:iya:sts:arrival', realm: 'default',
                   clientId: '', scopes: [], jti: '', sid: 'browser-a' },
            { document: 'authn', operation: 'signInWithPassword' })],
  'somebody else\'s': [
    create('one', ALICE), present(one, MALLORY),
    present(one, caller('alice', { jti: 'jti-later' })),
    present(one, caller('alice', { clientId: 'other' })),
    present(one, caller('alice', { realm: 'nosuch' })),
    present(one, ALICE, { operation: 'changePassword' }),
    present(one, ALICE, { operation: NAVIGATION }),
    status('one', MALLORY), revoke('one', MALLORY),
    status('one', null), revoke('one', null), status('one', NOBODY),
    present(one, ALICE)],
  'what is presented': [
    present('', ALICE), present('   ', ALICE), present('short', ALICE),
    present('a'.repeat(43), ALICE), present('a'.repeat(44), ALICE),
    present('+'.repeat(43), ALICE), present('', null),
    present('a'.repeat(43), null), present('a'.repeat(43), NOBODY),
    present('', ALICE, { method: 'GET' }),
    present('', ALICE, { method: 'HEAD' }),
    present('', ALICE, { method: 'OPTIONS' }),
    present('', ALICE, { operation: 'getIndex' }),
    present('', ALICE, { document: 'nosuch' }),
    { act: 'status', caller: ALICE, body: {} },
    { act: 'status', caller: ALICE, body: { statusHandle: 'x' } },
    { act: 'status', caller: ALICE,
      body: { statusHandle: 'a'.repeat(43) } },
    { act: 'revoke', caller: ALICE, body: {} },
    { act: 'revoke', caller: ALICE,
      body: { statusHandle: 'a'.repeat(43) } }],
  'how hard': [
    set('transactions.enforce', 'warn'), present('', ALICE),
    present('', null), present('short', ALICE),
    present('a'.repeat(43), ALICE), present('a'.repeat(43), null),
    present('', ALICE, { method: 'GET' }),
    create('one', ALICE), present(one, ALICE), present(one, ALICE),
    set('transactions.enforce', 'off'), present('', ALICE),
    present('short', ALICE), present(one, ALICE),
    present('', ALICE, { method: 'GET' }),
    set('transactions.enforce', 'on'), present('', ALICE)],
  'an end by time': [
    create('one', ALICE), create('two', ALICE), pass(599), sweep('expire'),
    status('one', ALICE), pass(1), present(one, ALICE),
    status('one', ALICE), sweep('expire'), sweep('expire'),
    present(one, ALICE), status('one', ALICE), revoke('one', ALICE)],
  'taken back': [
    create('one', ALICE), revoke('one', ALICE), revoke('one', ALICE),
    present(one, ALICE), status('one', ALICE)],
  'swept': [
    create('used', ALICE), present('{id:used}', ALICE),
    create('late', ALICE), create('back', ALICE), revoke('back', ALICE),
    create('held', ALICE), present('{id:held}', ALICE, { ends: '' }),
    pass(601), sweep('expire'), sweep('purgeBodies'), pass(119),
    sweep('retirePending'), pass(181), sweep('retirePending'),
    status('held', ALICE), pass(DAY - 902), sweep('purgeBodies'), pass(1),
    sweep('purgeBodies'), pass(DAY), sweep('purgeBodies'),
    present('{id:used}', ALICE), present('{id:late}', ALICE),
    present('{id:held}', ALICE), present('{id:back}', MALLORY),
    status('used', ALICE), revoke('used', ALICE), pass(366 * DAY - DAY - 1),
    sweep('purgeTombstones'), pass(DAY + 2), sweep('purgeTombstones'),
    present('{id:used}', ALICE)],
  'settled late': [
    create('one', ALICE), present(one, ALICE, { ends: '' }), pass(901),
    sweep('retirePending'), { act: 'settle', ends: 200 },
    status('one', ALICE)],
  'the budget': [
    set('transactions.createsPerSubject', 3)].concat(times(4, function (i) {
    return create('n' + i, ALICE);
  }), [create('other', MALLORY), pass(30), create('still', ALICE), pass(31),
       create('again', ALICE), set('transactions.createsPerSubject', 0)],
  times(5, function (i) {
    return create('m' + i, ALICE);
  }))
};

function service(ROOT) {
  const at = function (...parts) {
    return require(path.join(ROOT, ...parts));
  };
  return { Transactions: at('common', 'transactions').Transactions,
           audit: at('common', 'audit'), config: at('common', 'config'),
           crypto: at('common', 'crypto'),
           errorCodes: at('common', 'error_codes') };
}

function drained() {
  return new Promise(function (resolve) {
    setImmediate(function () {
      setImmediate(resolve);
    });
  });
}

// One scenario: a registry of its own, and what each step came to.
async function played(s, steps) {
  const names = [];
  // The longest first, so that no name is written into another.
  const named = function (value) {
    let text = JSON.stringify(value === undefined ? null : value);
    names.forEach(function (pair) {
      text = text.split(pair[0]).join(pair[1]);
    });
    return JSON.parse(text);
  };
  const real = function (text) {
    let out = String(text);
    names.forEach(function (pair) {
      out = out.split(pair[1]).join(pair[0]);
    });
    return out;
  };
  const know = function (secret, kind, name) {
    names.push([secret, '{' + kind + ':' + name + '}']);
    names.push([s.crypto.digest('sha256', secret, 'base64url'),
                '{' + kind + 'Hash:' + name + '}']);
  };
  const reg = new s.Transactions(Object.assign({},
    s.Transactions.defaultDeps(), {
      persistence: function () {
        return { clusterStore: function () {
          return null;
        } };
      },
      stats: function () {
        return { sessionIdOfJti: function (jti) {
          return !jti || /^bare/.test(jti) ? '' : 'sid-' + jti;
        } };
      }
    }));
  const out = [];
  let open = null;
  let seen = s.audit.list().length;
  const settle = async function (res, ends) {
    if (ends === 'closed') {
      res.heard.close();
    } else {
      res.statusCode = ends;
      res.writableFinished = true;
      res.heard.finish();
      res.heard.close();
    }
    await drained();
  };
  for (const step of steps) {
    let answer = null;
    if (step.act === 'pass') {
      now += step.seconds * 1000;
    } else if (step.act === 'set') {
      s.config.setOverride(step.key, step.value);
    } else if (step.act === 'sweep') {
      answer = await reg[{ expire: 'expireNow', purgeBodies: 'purgeBodiesNow',
                           purgeTombstones: 'purgeTombstonesNow',
                           retirePending: 'retirePending' }[step.which]](
        // What its job hands it; the others take nothing.
        s.config.value('transactions.pendingRetireS'));
      answer = typeof answer === 'number' ? answer : null;
    } else if (step.act === 'settle') {
      await settle(open, step.ends);
    } else if (step.act === 'enforce') {
      const id = real(step.id);
      const res = { statusCode: 200, headers: {}, locals: {}, heard: {} };
      res.once = function (event, act) {
        res.heard[event] = act;
      };
      res.set = function (name, value) {
        res.headers[name.toLowerCase()] = value;
        return res;
      };
      answer = {};
      answer.allowed = await reg.enforce({
        document: step.document, operationId: step.operation,
        method: step.method, res: res, caller: step.caller,
        req: { headers: id ? { 'iya-transaction-id': id } : {},
               socket: { remoteAddress: '192.0.2.9' } },
        refuse: function (r, status, code, errors, extra) {
          answer.status = status;
          answer.code = code;
          answer.errors = errors;
          answer.error = extra && extra.error;
        }
      });
      const redemption = res.headers['iya-redemption-id'];
      if (redemption) {
        names.push([redemption, '{redemption:' +
                    named(step.id).replace(/.*:|\}/g, '') + '}']);
      }
      answer.redemptionId = redemption || null;
      if (answer.allowed && step.mark) {
        s.errorCodes.mark(res, step.mark);
      }
      open = res;
      if (redemption && step.ends) {
        await settle(res, step.ends);
      }
    } else {
      const body = JSON.parse(real(JSON.stringify(step.body)));
      answer = await reg[step.act === 'status' ? 'statusOf' : step.act]({
        document: step.document, req: { headers: {}, socket: {} },
        caller: step.caller, body: body, requiredScopes: step.scopes });
      if (step.act === 'create' && answer.ok) {
        know(answer.body.transactionId, 'id', step.name);
        know(answer.body.statusHandle, 'handle', step.name);
      }
    }
    await drained();
    const rows = s.audit.list();
    const fresh = rows.slice(0, rows.length - seen).reverse();
    seen = rows.length;
    out.push({ step: step, answer: named(answer),
               audit: named(fresh.map(function (row) {
                 return { action: row.action, outcome: row.outcome,
                          errorCode: row.errorCode, actor: row.actor,
                          target: row.target, channel: row.channel,
                          detail: row.detail, summary: row.summary };
               }).filter(function (row) {
                 return /^transaction\./.test(row.action);
               })) });
  }
  return out;
}

async function build(ROOT) {
  const s = service(ROOT);
  global.Date = SteppedDate;
  try {
    const scenarios = [];
    for (const name of Object.keys(SCENARIOS)) {
      now = START;
      ['transactions.createsPerSubject', 'transactions.enforce'].forEach(
        function (key) {
          s.config.clearOverride(key);
        });
      s.config.setOverride('transactions.enforce', 'on');
      // The budget's windows are the process's: each scenario begins in one
      // nobody has counted in.
      now += scenarios.length * 7 * DAY * 100 * 1000;
      const start = now;
      scenarios.push({ name: name, start: start,
                       steps: await played(s, SCENARIOS[name]) });
    }
    const jobs = [];
    new s.Transactions(Object.assign({}, s.Transactions.defaultDeps(), {
      scheduler: function () {
        return { job: function () {
          return null;
        }, register: function (job) {
          jobs.push({ id: job.id, title: job.title, describe: job.describe,
                      owner: job.owner,
                      everyMs: job.everyMs(), off: job.off() });
          return true;
        } };
      }
    })).registerJobs();
    return { scenarios: scenarios, jobs: jobs };
  } finally {
    global.Date = RealDate;
  }
}

module.exports = { build: build };

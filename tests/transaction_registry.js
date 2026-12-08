// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/transaction_registry.js
//
// The installation-wide registry on its in-process map (#2447). Each
// instance's store has no redeemTransaction, so the map is the registry
// and the suite's database is not touched. A worker with that same store
// fails closed and does not consult the map.

const log = require('bunyan').createLogger({
  name: 'transaction_registry',
  level: process.env.LOG_LEVEL || 'info' });

const crypto = require('crypto');
const Transactions = require('../common/transactions').Transactions;

const PROBE = 'postTransactionsProbe';

function memoryDeps(overrides, closed) {
  log.debug("Entering memoryDeps().");
  const values = Object.assign({
    'transactions.maxLive': 100000,
    'transactions.maxTombstones': 5000000,
    'transactions.bodyRetentionS': 86400,
    'transactions.tombstoneRetentionS': 31622400,
    'transactions.maxTtlS': 3600,
    'transactions.defaultTtlS': 600,
    'transactions.createsPerSubject': 60,
    'transactions.createWindowS': 60
  }, overrides || {});
  log.debug("Leaving memoryDeps().");
  return {
    log: log,
    scheduler: function () {
      return {
        register: function () {
          return false;
        }
      };
    },
    config: function () {
      return {
        value: function (key) {
          return values[key];
        }
      };
    },
    audit: function () {
      return {
        record: function () {
          return undefined;
        }
      };
    },
    errorCodes: function () {
      return {
        mark: function () {
          return undefined;
        },
        tag: function (code) {
          return code + ' ';
        }
      };
    },
    websecurity: function () {
      return {
        subjectActShared: function () {
          return { ok: true };
        }
      };
    },
    // hash() asks crypto.js for sha256Base64Url. Node's crypto, which
    // draw() uses for randomBytes, has no such method, so the stub adds it.
    crypto: function () {
      return {
        randomBytes: function (n) {
          return crypto.randomBytes(n);
        },
        sha256Base64Url: function (bytes) {
          return crypto.createHash('sha256')
            .update(Buffer.from(bytes || [])).digest('base64url');
        }
      };
    },
    realms: function () {
      return {
        current: function () {
          return null;
        },
        currentId: function () {
          return 'default';
        },
        bind: function (realm, fn) {
          return fn;
        }
      };
    },
    persistence: function () {
      return {
        clusterStore: function () {
          return null;
        }
      };
    },
    workerInThread: function () {
      return !!closed;
    },
    stats: function () {
      return {
        sessionIdOfJti: function (jti) {
          return jti ? ('sid-' + String(jti)) : '';
        }
      };
    }
  };
}

function caller(sub, jti) {
  log.debug("Entering caller().");
  log.debug("Leaving caller().");
  return {
    sub: sub, realm: 'default', clientId: 'sts-user-portal',
    scopes: ['account:manage'],
    jti: jti === undefined ? ('jti-' + sub) : jti
  };
}

function request(header) {
  log.debug("Entering request().");
  const headers = {};
  if (header) {
    headers['iya-transaction-id'] = header;
  }
  log.debug("Leaving request().");
  return {
    socket: { remoteAddress: '192.0.2.9' },
    headers: headers
  };
}

function response() {
  log.debug("Entering response().");
  const listeners = {};
  const res = {
    statusCode: 200,
    headers: {},
    once: function (event, fn) {
      listeners[event] = fn;
    },
    set: function (name, value) {
      res.headers[String(name)] = String(value);
      return res;
    },
    finish: function () {
      const fn = listeners.finish;
      if (fn) {
        fn();
      }
    }
  };
  log.debug("Leaving response().");
  return res;
}

function capture() {
  log.debug("Entering capture().");
  const box = { status: 0, code: '', errors: [], extra: {} };
  log.debug("Leaving capture().");
  return box;
}

function refuseOf(box) {
  log.debug("Entering refuseOf().");
  log.debug("Leaving refuseOf().");
  return function (res, status, code, errors, extra) {
    box.status = status;
    box.code = code;
    box.errors = errors || [];
    box.extra = extra || {};
  };
}

function flush() {
  log.debug("Entering flush().");
  log.debug("Leaving flush().");
  return new Promise(function (resolve) {
    setImmediate(function () {
      setImmediate(resolve);
    });
  });
}

function createInput(sub) {
  log.debug("Entering createInput().");
  log.debug("Leaving createInput().");
  return {
    document: 'account', caller: caller(sub),
    body: { operation: PROBE, type: 'api' },
    req: request()
  };
}

function enforceInput(sub, header, res, box, method, jti, operationId) {
  log.debug("Entering enforceInput().");
  log.debug("Leaving enforceInput().");
  return {
    document: 'account', operationId: operationId || PROBE,
    method: method || 'POST', req: request(header), res: res,
    caller: caller(sub, jti), refuse: refuseOf(box)
  };
}

function issuedRow(reg, sub) {
  log.debug("Entering issuedRow().");
  let found = null;
  reg.rows.forEach(function (row) {
    if (row.subject === sub && row.redemption === 'ISSUED') {
      found = row;
    }
  });
  log.debug("Leaving issuedRow().");
  return found;
}

async function redeem(reg, sub, id, res, box) {
  log.debug("Entering redeem().");
  const won = await reg.enforce(enforceInput(sub, id, res, box));
  log.debug("Leaving redeem().");
  return won;
}

async function run(t) {
  log.debug("Entering run().");
  const reg = new Transactions(memoryDeps());
  const api = reg.declaration('account', PROBE);
  const nav = reg.declaration('account',
    'postTransactionsProbeNavigation');
  t.check(!!(api && api.type === 'api'),
    '0a. the api probe is the one account declaration',
    JSON.stringify(api));
  t.check(!!(nav && nav.type === 'navigation'),
    '0b. the navigation probe is declared too',
    JSON.stringify(nav));
  t.equal(reg.declaration('account', 'getMe'), null,
    '0c. an existing account operation is not protected');
  t.equal(reg.declaration('account', 'postTransactions'), null,
    '0d. create itself is not protected');
  t.equal(reg.declaration('management', PROBE), null,
    '0e. the account probe id is not a management declaration');
  const adminProbe = reg.declaration('management',
    'postAdminTransactionsProbe');
  const adminNav = reg.declaration('management',
    'postAdminTransactionsProbeNavigation');
  t.check(!!(adminProbe && adminProbe.type === 'api' &&
      adminProbe.bind.indexOf('session') >= 0 &&
      adminProbe.bind.indexOf('operation') >= 0),
    '0e2. management declares its api probe, bound to the session and ' +
      'the operation', JSON.stringify(adminProbe));
  t.check(!!(adminNav && adminNav.type === 'navigation'),
    '0e3. management declares its navigation probe',
    JSON.stringify(adminNav));
  t.equal(reg.declaration('management', 'postAdminTransactions'), null,
    '0e4. management create is not protected');
  const reportProbe = reg.declaration('report',
    'postReportTransactionsProbe');
  t.check(!!(reportProbe && reportProbe.type === 'api' &&
      reportProbe.bind.indexOf('session') >= 0 &&
      reportProbe.bind.indexOf('operation') >= 0),
    '0e5. report declares its api probe, bound the same way',
    JSON.stringify(reportProbe));
  t.equal(reg.declaration('report', 'getIndex'), null,
    '0e6. an existing report operation is not protected');
  const authnNav = reg.declaration('authn',
    'postAuthnTransactionsProbeNavigation');
  t.check(!!(authnNav && authnNav.type === 'navigation' &&
      authnNav.bind.indexOf('session') >= 0 &&
      authnNav.bind.indexOf('operation') >= 0),
    '0e7. authn declares its navigation probe, bound the same way',
    JSON.stringify(authnNav));
  t.equal(reg.declaration('authn', 'signInWithPassword'), null,
    '0e8. a sign-in act is not protected');
  t.equal(reg.declaration('console', 'getConsoleOperations'), null,
    '0e9. the console document declares nothing');
  const gnapProbe = reg.declaration('gnap', 'postGnapTransactionsProbe');
  t.check(!!(gnapProbe && gnapProbe.type === 'api' &&
      gnapProbe.bind.indexOf('session') >= 0 &&
      gnapProbe.bind.indexOf('operation') >= 0),
    '0e10. gnap declares its api probe, bound to the session and the ' +
      'operation', JSON.stringify(gnapProbe));
  t.equal(reg.declaration('gnap', 'enterUserCode'), null,
    '0e11. spending a user code is not protected');
  t.equal(reg.declaration('gnap', 'postGnapTransactions'), null,
    '0e12. gnap create is not protected');
  t.check(!!(api && api.bind && api.bind.indexOf('session') >= 0),
    '0f. the api probe binds the sign-on session',
    JSON.stringify(api && api.bind));
  t.check(!!(nav && nav.bind && nav.bind.indexOf('session') >= 0),
    '0g. the navigation probe binds it too',
    JSON.stringify(nav && nav.bind));
  t.check(!!(api && api.bind && api.bind.indexOf('operation') >= 0),
    '0h. the api probe binds its operation',
    JSON.stringify(api && api.bind));
  t.check(!!(nav && nav.bind && nav.bind.indexOf('operation') >= 0),
    '0i. the navigation probe binds its operation',
    JSON.stringify(nav && nav.bind));

  const sub = 'urn:uuid:txn-redeem';
  const made = await reg.create(createInput(sub));
  t.equal(made.ok, true, '1a. create issues an identifier');
  const id = made.ok ? made.body.transactionId : '';
  const handle = made.ok ? made.body.statusHandle : '';
  t.check(/^[A-Za-z0-9_-]{43}$/.test(id),
    '1b. the identifier is 43 unpadded base64url characters', id);
  t.check(/^[A-Za-z0-9_-]{43}$/.test(handle),
    '1c. the status handle is the same shape, and not the identifier',
    handle + ' vs ' + id);
  t.check(id !== handle, '1d. the two secrets differ', id);

  const res = response();
  const first = capture();
  t.equal(await redeem(reg, sub, id, res, first), true,
    '1e. the first redeem wins');
  t.check(String(res.headers['Iya-Redemption-ID'] || '').length > 0,
    '1f. and sets Iya-Redemption-ID',
    JSON.stringify(res.headers));
  const replay = capture();
  t.equal(await redeem(reg, sub, id, response(), replay), false,
    '1g. a second redeem does not run the handler');
  t.equal(replay.status, 409, '1h. the loser is 409',
    String(replay.status));
  t.equal(replay.code, 'STS-TXN-0010',
    '1i. coded STS-TXN-0010, the same answer as a concurrent loser');
  t.equal(replay.extra.error, 'transaction_replay',
    '1j. the class is transaction_replay');
  res.statusCode = 200;
  res.finish();
  await flush();
  const view = await reg.statusOf({
    caller: caller(sub), body: { statusHandle: handle }
  });
  t.equal(view.ok, true, '1k. status answers the handle');
  t.equal(view.body && view.body.redemption, 'REDEEMED',
    '1l. the redemption stays REDEEMED');
  t.equal(view.body && view.body.outcome, 'COMPLETED',
    '1m. a 2xx finish settles COMPLETED');
  t.equal(view.body && view.body.redemptionId,
    res.headers['Iya-Redemption-ID'],
    '1n. the status names that redemption id');

  const safeSub = 'urn:uuid:txn-safe';
  const safe = await reg.create(createInput(safeSub));
  const safeId = safe.body.transactionId;
  const safeBox = capture();
  t.equal(await reg.enforce(enforceInput(safeSub, safeId, response(),
    safeBox, 'GET')), false, '2a. GET does not redeem');
  t.equal(safeBox.status, 405, '2b. GET is 405');
  t.equal(safeBox.code, 'STS-TXN-0015', '2c. coded STS-TXN-0015');
  t.equal(await redeem(reg, safeSub, safeId, response(), capture()),
    true, '2d. the same identifier still redeems on POST');

  const revSub = 'urn:uuid:txn-revoke';
  const rev = await reg.create(createInput(revSub));
  const revoked = await reg.revoke({
    caller: caller(revSub),
    body: { statusHandle: rev.body.statusHandle }
  });
  t.equal(revoked.ok, true, '3a. revoke acknowledges an issued identifier');
  const after = capture();
  t.equal(await redeem(reg, revSub, rev.body.transactionId, response(),
    after), false, '3b. a revoked identifier does not redeem');
  t.equal(after.status, 400, '3c. revoke-then-redeem is 400');
  t.equal(after.code, 'STS-TXN-0011', '3d. coded STS-TXN-0011');
  t.equal(after.extra.error, 'transaction_revoked',
    '3e. the class is transaction_revoked');

  const unknown = await reg.statusOf({
    caller: caller(sub),
    body: { statusHandle: crypto.randomBytes(32).toString('base64url') }
  });
  t.equal(unknown.ok, false, '4a. an unknown handle is not a view');
  t.equal(unknown.status, 404, '4b. and is 404');
  t.equal(unknown.code, 'STS-TXN-0017', '4c. coded STS-TXN-0017');

  const exp = new Transactions(memoryDeps());
  const expSub = 'urn:uuid:txn-expire';
  const issued = await exp.create(createInput(expSub));
  const realNow = Date.now;
  let expired = -1;
  try {
    Date.now = function () {
      return realNow() + 700000;
    };
    expired = await exp.expireNow();
  } finally {
    Date.now = realNow;
  }
  t.check(expired >= 1, '5a. the sweep expires an issued row past its life',
    String(expired));
  const late = capture();
  t.equal(await exp.enforce(enforceInput(expSub, issued.body.transactionId,
    response(), late)), false, '5b. an expired identifier does not redeem');
  t.equal(late.code, 'STS-TXN-0009', '5c. coded STS-TXN-0009');
  t.equal(late.extra.error, 'transaction_expired',
    '5d. the class is transaction_expired');

  const tomb = new Transactions(memoryDeps({
    'transactions.bodyRetentionS': 0
  }));
  const tombSub = 'urn:uuid:txn-tomb';
  const kept = await tomb.create(createInput(tombSub));
  const done = response();
  t.equal(await redeem(tomb, tombSub, kept.body.transactionId, done,
    capture()), true, '6a. a row can be redeemed before its body is purged');
  done.finish();
  await flush();
  const purged = await tomb.purgeBodiesNow();
  t.check(purged >= 1, '6b. a finished body past retention becomes a tombstone',
    String(purged));
  const stone = capture();
  t.equal(await redeem(tomb, tombSub, kept.body.transactionId, response(),
    stone), false, '6c. the tombstone does not redeem');
  t.equal(stone.status, 409, '6d. a later redeem is still a replay');
  t.equal(stone.code, 'STS-TXN-0010', '6e. coded STS-TXN-0010');

  const capped = new Transactions(memoryDeps({
    'transactions.maxLive': 1
  }));
  const capSub = 'urn:uuid:txn-cap';
  const one = await capped.create(createInput(capSub));
  const two = await capped.create(createInput(capSub + '-2'));
  t.equal(one.ok, true, '7a. one live identifier is within a cap of 1');
  t.equal(two.ok, false, '7b. the next create is refused');
  t.equal(two.status, 503, '7c. the live cap is 503');
  t.equal(two.code, 'STS-TXN-0002', '7d. coded STS-TXN-0002');

  const pending = new Transactions(memoryDeps());
  const pendSub = 'urn:uuid:txn-pending';
  const open = await pending.create(createInput(pendSub));
  t.equal(await redeem(pending, pendSub, open.body.transactionId,
    response(), capture()), true,
    '8a. a redeem with no finish stays pending');
  t.equal(await pending.retirePending(120), 0,
    '8b. a pending row younger than 120 seconds stays');
  let retired = -1;
  try {
    Date.now = function () {
      return realNow() + 130000;
    };
    retired = await pending.retirePending(120);
  } finally {
    Date.now = realNow;
  }
  t.equal(retired, 1, '8c. retirePending moves that row once it is old');
  const left = await pending.statusOf({
    caller: caller(pendSub),
    body: { statusHandle: open.body.statusHandle }
  });
  t.equal(left.body && left.body.redemption, 'REDEEMED',
    '8d. the redemption stays REDEEMED');
  t.equal(left.body && left.body.outcome, 'UNKNOWN',
    '8e. the outcome becomes UNKNOWN');

  reg.resetForTests();
  const gone = await reg.statusOf({
    caller: caller(sub), body: { statusHandle: handle }
  });
  t.equal(gone.status, 404,
    '9. resetForTests drops the map, and status is unknown');

  const closed = new Transactions(memoryDeps(null, true));
  const denied = capture();
  const dummy = crypto.randomBytes(32).toString('base64url');
  t.equal(await closed.enforce(enforceInput('urn:uuid:txn-closed', dummy,
    response(), denied)), false,
    '10a. a worker with no redeem method does not redeem');
  t.equal(denied.status, 503, '10b. fail closed is 503');
  t.equal(denied.code, 'STS-TXN-0014', '10c. coded STS-TXN-0014');
  t.equal(denied.extra.error, 'transaction_unavailable',
    '10d. the class is transaction_unavailable');

  const boundSub = 'urn:uuid:txn-session';
  const bound = await reg.create(createInput(boundSub));
  t.equal(bound.ok, true, '11a. create for the session check issues one');
  const wrong = capture();
  t.equal(await reg.enforce(enforceInput(boundSub,
    bound.body.transactionId, response(), wrong, 'POST',
    'jti-not-this-session')), false,
    '11b. a token from another sign-on session does not redeem');
  t.equal(wrong.status, 403, '11c. the other session is 403');
  t.equal(wrong.code, 'STS-TXN-0012', '11d. coded STS-TXN-0012');
  t.equal(wrong.extra.error, 'transaction_context',
    '11e. the class is transaction_context');
  t.equal(await redeem(reg, boundSub, bound.body.transactionId,
    response(), capture()), true,
    '11f. the session that received the identifier still redeems it');
  const bare = await reg.create({
    document: 'account', caller: caller(boundSub, ''),
    body: { operation: PROBE, type: 'api' },
    req: request()
  });
  t.equal(bare.ok, false,
    '11g. create with no sign-on session writes nothing');
  t.equal(bare.status, 403, '11h. that create is 403');
  t.equal(bare.code, 'STS-TXN-0004', '11i. coded STS-TXN-0004');

  const opSub = 'urn:uuid:txn-operation';
  const forOp = await reg.create(createInput(opSub));
  t.equal(forOp.ok, true, '12a. create for the operation check issues one');
  const otherKind = capture();
  t.equal(await reg.enforce(enforceInput(opSub, forOp.body.transactionId,
    response(), otherKind, 'POST', undefined,
    'postTransactionsProbeNavigation')), false,
    '12b. the navigation probe does not redeem an api identifier');
  t.equal(otherKind.status, 403, '12c. the other operation is 403');
  t.equal(otherKind.code, 'STS-TXN-0013',
    '12d. a different kind is STS-TXN-0013');
  t.equal(otherKind.extra.error, 'transaction_type',
    '12e. the class is transaction_type');
  const row = issuedRow(reg, opSub);
  t.equal(row && row.redemption, 'ISSUED',
    '12f. that refusal leaves the identifier issued');
  const savedOp = row.operation;
  row.operation = 'postTransactionsProbeNavigation';
  const otherOp = capture();
  t.equal(await redeem(reg, opSub, forOp.body.transactionId,
    response(), otherOp), false,
    '12g. the same kind on another operation does not redeem');
  t.equal(otherOp.status, 403, '12h. that operation is 403');
  t.equal(otherOp.code, 'STS-TXN-0012', '12i. coded STS-TXN-0012');
  t.equal(otherOp.extra.error, 'transaction_context',
    '12j. the class is transaction_context');
  t.equal(row.redemption, 'ISSUED',
    '12k. the identifier is still issued');
  row.operation = savedOp;
  t.equal(await redeem(reg, opSub, forOp.body.transactionId,
    response(), capture()), true,
    '12l. the operation it was created for still redeems it');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'transaction_registry',
  describe: 'a transaction identifier is redeemed once on the in-process ' +
    'map, a second redeem is a replay, and a worker with no registry ' +
    'fails closed (#2447)',
  run: run
};

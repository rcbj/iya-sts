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
//
// #2482 adds: the live cap is a realm's and counts only live rows (13), a
// connection that closes before its response finishes settles UNKNOWN and
// one that finishes first settles once (14), an unknown identifier is
// audited as `transaction.unknown` (15), the tombstone sweep keeps the
// newest `transactions.maxTombstones` (16), and the retire job is
// registered (17). The same registry against real SQL, with concurrent
// redeems, is tests/transaction_registry_sql.js.

const log = require('bunyan').createLogger({
  name: 'transaction_registry',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const crypto = require('../common/crypto');
const Transactions = require('../common/transactions').Transactions;

const PROBE = 'postTransactionsProbe';
// Every audit row any registry in this file recorded, newest last.
const AUDITED = [];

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
        record: function (event) {
          AUDITED.push(event);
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
    // The registry's own crypto.js, which has both randomBytes (draw())
    // and sha256Base64Url (hash()). #2465 stubbed the second over Node's
    // crypto, which this file no longer requires (#2482).
    crypto: function () {
      return crypto;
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

function caller(sub, jti, realm) {
  log.debug("Entering caller().");
  log.debug("Leaving caller().");
  return {
    sub: sub, realm: realm || 'default', clientId: 'sts-user-portal',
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
    statusCode: HttpStatus.OK,
    headers: {},
    once: function (event, fn) {
      listeners[event] = fn;
    },
    set: function (name, value) {
      res.headers[String(name)] = String(value);
      return res;
    },
    finish: function () {
      res.writableFinished = true;
      const fn = listeners.finish;
      if (fn) {
        fn();
      }
      // Node emits `close` after `finish` on a response as well.
      const after = listeners.close;
      if (after) {
        after();
      }
    },
    // A connection that went away before the response finished.
    close: function () {
      const fn = listeners.close;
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

function createInput(sub, realm) {
  log.debug("Entering createInput().");
  log.debug("Leaving createInput().");
  return {
    document: 'account', caller: caller(sub, undefined, realm),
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
  const signIn = reg.declaration('authn', 'signInWithPassword');
  t.check(!!(signIn && signIn.type === 'api'),
    '0e8. a sign-in act is marked (#2491)', JSON.stringify(signIn));
  t.equal(reg.declaration('console', 'getConsoleOperations'), null,
    '0e9. the console document declares nothing');
  const gnapProbe = reg.declaration('gnap', 'postGnapTransactionsProbe');
  t.check(!!(gnapProbe && gnapProbe.type === 'api' &&
      gnapProbe.bind.indexOf('session') >= 0 &&
      gnapProbe.bind.indexOf('operation') >= 0),
    '0e10. gnap declares its api probe, bound to the session and the ' +
      'operation', JSON.stringify(gnapProbe));
  const userCode = reg.declaration('gnap', 'enterUserCode');
  t.check(!!(userCode && userCode.type === 'api'),
    '0e11. spending a user code is marked (#2491)',
    JSON.stringify(userCode));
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
  t.equal(replay.status, HttpStatus.CONFLICT, '1h. the loser is 409',
    String(replay.status));
  t.equal(replay.code, 'STS-TXN-0010',
    '1i. coded STS-TXN-0010, the same answer as a concurrent loser');
  t.equal(replay.extra.error, 'transaction_replay',
    '1j. the class is transaction_replay');
  res.statusCode = HttpStatus.OK;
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
  t.equal(safeBox.status, HttpStatus.METHOD_NOT_ALLOWED, '2b. GET is 405');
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
  t.equal(after.status, HttpStatus.BAD_REQUEST,
          '3c. revoke-then-redeem is 400');
  t.equal(after.code, 'STS-TXN-0011', '3d. coded STS-TXN-0011');
  t.equal(after.extra.error, 'transaction_revoked',
    '3e. the class is transaction_revoked');

  const unknown = await reg.statusOf({
    caller: caller(sub),
    body: { statusHandle: crypto.randomBytes(32).toString('base64url') }
  });
  t.equal(unknown.ok, false, '4a. an unknown handle is not a view');
  t.equal(unknown.status, HttpStatus.NOT_FOUND, '4b. and is 404');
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
  t.equal(stone.status, HttpStatus.CONFLICT,
          '6d. a later redeem is still a replay');
  t.equal(stone.code, 'STS-TXN-0010', '6e. coded STS-TXN-0010');

  const capped = new Transactions(memoryDeps({
    'transactions.maxLive': 1
  }));
  const capSub = 'urn:uuid:txn-cap';
  const one = await capped.create(createInput(capSub));
  const two = await capped.create(createInput(capSub + '-2'));
  t.equal(one.ok, true, '7a. one live identifier is within a cap of 1');
  t.equal(two.ok, false, '7b. the next create is refused');
  t.equal(two.status, HttpStatus.SERVICE_UNAVAILABLE,
          '7c. the live cap is 503');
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
  t.equal(gone.status, HttpStatus.NOT_FOUND,
    '9. resetForTests drops the map, and status is unknown');

  const closed = new Transactions(memoryDeps(null, true));
  const denied = capture();
  const dummy = crypto.randomBytes(32).toString('base64url');
  t.equal(await closed.enforce(enforceInput('urn:uuid:txn-closed', dummy,
    response(), denied)), false,
    '10a. a worker with no redeem method does not redeem');
  t.equal(denied.status, HttpStatus.SERVICE_UNAVAILABLE,
          '10b. fail closed is 503');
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
  t.equal(wrong.status, HttpStatus.FORBIDDEN, '11c. the other session is 403');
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
  t.equal(bare.status, HttpStatus.FORBIDDEN, '11h. that create is 403');
  t.equal(bare.code, 'STS-TXN-0004', '11i. coded STS-TXN-0004');

  const opSub = 'urn:uuid:txn-operation';
  const forOp = await reg.create(createInput(opSub));
  t.equal(forOp.ok, true, '12a. create for the operation check issues one');
  const otherKind = capture();
  t.equal(await reg.enforce(enforceInput(opSub, forOp.body.transactionId,
    response(), otherKind, 'POST', undefined,
    'postTransactionsProbeNavigation')), false,
    '12b. the navigation probe does not redeem an api identifier');
  t.equal(otherKind.status, HttpStatus.FORBIDDEN,
          '12c. the other operation is 403');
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
  t.equal(otherOp.status, HttpStatus.FORBIDDEN, '12h. that operation is 403');
  t.equal(otherOp.code, 'STS-TXN-0012', '12i. coded STS-TXN-0012');
  t.equal(otherOp.extra.error, 'transaction_context',
    '12j. the class is transaction_context');
  t.equal(row.redemption, 'ISSUED',
    '12k. the identifier is still issued');
  row.operation = savedOp;
  t.equal(await redeem(reg, opSub, forOp.body.transactionId,
    response(), capture()), true,
    '12l. the operation it was created for still redeems it');
  await checkTheRealmCap(t);
  await checkTheClose(t);
  await checkTheUnknownAction(t);
  await checkTheTombstoneTrim(t);
  checkTheJobs(t);
  await checkTheCookieSession(t);
  await checkTheEnforcement(t);
  await checkTheCookieRace(t);
  await checkTheMarkedOperation(t);
  await checkTheIssuingRealm(t);
  await checkTheProgramToken(t);
  await checkTheActingRealm(t);
  await checkTheSessionsHandle(t);
  await checkTheMemorySweeps(t);
  log.debug("Leaving run().");
}

// 24. AN IDENTIFIER IS GOOD IN THE REALM IT WAS MADE FOR: a service
// administrator's one token acts in every realm.
async function checkTheActingRealm(t) {
  log.debug("Entering checkTheActingRealm().");
  const deps = memoryDeps();
  const realms = deps.realms();
  let acting = 'acme';
  realms.currentId = function () {
    return acting;
  };
  deps.realms = function () {
    return realms;
  };
  const reg = new Transactions(deps);
  const sub = 'urn:uuid:txn-acting';
  const made = await reg.create(createInput(sub));
  acting = 'beta';
  const box = capture();
  t.equal(await redeem(reg, sub, made.body.transactionId, response(), box),
    false, '24a. one made in a realm does not redeem in another');
  t.equal(box.code, 'STS-TXN-0012', '24b. a context refusal');
  acting = 'acme';
  const seen = await reg.statusOf({ caller: caller(sub),
    body: { statusHandle: made.body.statusHandle } });
  t.equal(seen.body && seen.body.operation, PROBE,
    '24c. the status names the operation as the caller did');
  t.equal(await redeem(reg, sub, made.body.transactionId, response(),
    capture()), true, '24d. and it redeems where it was made');
  log.debug("Leaving checkTheActingRealm().");
}

// 25. A STATUS HANDLE IS ITS BROWSER'S: before sign-in every browser has the
// one arrival subject.
async function checkTheSessionsHandle(t) {
  log.debug("Entering checkTheSessionsHandle().");
  const reg = new Transactions(memoryDeps());
  const sub = 'urn:iya:sts:arrival';
  const made = await reg.create({
    document: 'authn', caller: cookieCaller(sub, 'sid-one'),
    body: { operation: 'postAuthnTransactionsProbe', type: 'api' },
    req: request()
  });
  const body = { statusHandle: made.body.statusHandle };
  const read = await reg.statusOf({ caller: cookieCaller(sub, 'sid-two'),
                                    body: body });
  t.equal(read.ok, false, '25a. another browser cannot read it');
  const revoked = await reg.revoke({ caller: cookieCaller(sub, 'sid-two'),
                                     body: body });
  t.equal(revoked.ok, false, '25b. or revoke it');
  const own = await reg.revoke({ caller: cookieCaller(sub, 'sid-one'),
                                 body: body });
  t.equal(own.ok, true, '25c. its own browser can');
  log.debug("Leaving checkTheSessionsHandle().");
}

// 26. THE REGISTRY IN MEMORY IS SWEPT, so it does not grow for ever.
async function checkTheMemorySweeps(t) {
  log.debug("Entering checkTheMemorySweeps().");
  const specs = {};
  const deps = memoryDeps();
  deps.scheduler = function () {
    return {
      job: function (id) {
        return specs[id] || null;
      },
      register: function (spec) {
        specs[spec.id] = spec;
      }
    };
  };
  const reg = new Transactions(deps);
  reg.registerJobs();
  await reg.create(createInput('urn:uuid:txn-sweep'));
  const realNow = Date.now;
  let removed = null;
  try {
    const days = 24 * 3600 * 1000;
    const order = ['transactions.expire', 'transactions.purge-body',
                   'transactions.purge-tombstone'];
    for (let i = 0; i < order.length; i += 1) {
      Date.now = function () {
        return realNow() + (i + 1) * 400 * days;
      };
      t.equal(specs[order[i]].off(), '', '26a. ' + order[i] + ' is on');
      removed = await specs[order[i]].run();
    }
  } finally {
    Date.now = realNow;
  }
  t.equal(removed && removed.removed, 1,
    '26b. an identifier nobody used leaves in the end',
    JSON.stringify(removed));
  log.debug("Leaving checkTheMemorySweeps().");
}

// 13. THE LIVE CAP IS A REALM'S, AND A SETTLED ROW IS NOT LIVE (#2482).
async function checkTheRealmCap(t) {
  log.debug("Entering checkTheRealmCap().");
  const reg = new Transactions(memoryDeps({ 'transactions.maxLive': 2 }));
  const a1 = await reg.create(createInput('urn:uuid:cap-a1', 'acme'));
  const a2 = await reg.create(createInput('urn:uuid:cap-a2', 'acme'));
  const a3 = await reg.create(createInput('urn:uuid:cap-a3', 'acme'));
  t.check(a1.ok && a2.ok, '13a. two creates fill a realm cap of 2');
  t.equal(a3.status, HttpStatus.SERVICE_UNAVAILABLE,
          '13b. the third in that realm is 503');
  t.equal(a3.code, 'STS-TXN-0002', '13c. coded STS-TXN-0002');
  t.check(Number(a3.retryAfterS) > 0, '13d. with a Retry-After',
    String(a3.retryAfterS));
  const other = await reg.create(createInput('urn:uuid:cap-b1', 'beta'));
  t.equal(other.ok, true,
    '13e. another realm is not affected by the full one');
  // Redeem one and let it finish: a COMPLETED row is not live.
  const res = response();
  const won = await reg.enforce({
    document: 'account', operationId: PROBE, method: 'POST',
    req: request(a1.body.transactionId), res: res,
    caller: caller('urn:uuid:cap-a1', undefined, 'acme'),
    refuse: refuseOf(capture())
  });
  t.equal(won, true, '13f. one of the realm\'s identifiers redeems');
  const pendingFull = await reg.create(createInput('urn:uuid:cap-a4', 'acme'));
  t.equal(pendingFull.code, 'STS-TXN-0002',
    '13g. while it is pending it is still live');
  res.finish();
  await flush();
  const room = await reg.create(createInput('urn:uuid:cap-a5', 'acme'));
  t.equal(room.ok, true,
    '13h. once it settled COMPLETED the realm has room again, with no ' +
    'sweep run');
  // An expired issued row is not live either, before any sweep.
  const realNow = Date.now;
  let late = null;
  try {
    Date.now = function () {
      return realNow() + 700000;
    };
    late = await reg.create(createInput('urn:uuid:cap-a6', 'acme'));
  } finally {
    Date.now = realNow;
  }
  t.equal(late && late.ok, true,
    '13i. issued rows past their lifetime are not live, swept or not');
  log.debug("Leaving checkTheRealmCap().");
}

// 14. A CONNECTION THAT CLOSES FIRST SETTLES UNKNOWN; A FINISH SETTLES ONCE.
async function checkTheClose(t) {
  log.debug("Entering checkTheClose().");
  const reg = new Transactions(memoryDeps());
  const sub = 'urn:uuid:txn-abort';
  const made = await reg.create(createInput(sub));
  const res = response();
  t.equal(await redeem(reg, sub, made.body.transactionId, res, capture()),
    true, '14a. the redeem wins');
  const before = AUDITED.length;
  res.close();
  await flush();
  const view = await reg.statusOf({
    caller: caller(sub), body: { statusHandle: made.body.statusHandle }
  });
  t.equal(view.body && view.body.outcome, 'UNKNOWN',
    '14b. a connection closed before the response finished settles ' +
    'UNKNOWN, not PENDING');
  t.equal(view.body && view.body.redemption, 'REDEEMED',
    '14c. and the identifier stays used');
  const rows = AUDITED.slice(before);
  t.check(rows.some(function (row) {
    return row.action === 'transaction.retired' &&
      row.errorCode === 'STS-TXN-0026';
  }), '14d. audited as transaction.retired, STS-TXN-0026',
  JSON.stringify(rows));
  res.statusCode = HttpStatus.OK;
  res.finish();
  await flush();
  const still = await reg.statusOf({
    caller: caller(sub), body: { statusHandle: made.body.statusHandle }
  });
  t.equal(still.body && still.body.outcome, 'UNKNOWN',
    '14e. a later finish does not rewrite the outcome');
  const sub2 = 'urn:uuid:txn-finish-close';
  const made2 = await reg.create(createInput(sub2));
  const res2 = response();
  await redeem(reg, sub2, made2.body.transactionId, res2, capture());
  const mark = AUDITED.length;
  res2.statusCode = HttpStatus.NO_CONTENT;
  res2.finish();
  await flush();
  const view2 = await reg.statusOf({
    caller: caller(sub2), body: { statusHandle: made2.body.statusHandle }
  });
  t.equal(view2.body && view2.body.outcome, 'COMPLETED',
    '14f. a finish followed by its close settles COMPLETED');
  t.equal(AUDITED.slice(mark).filter(function (row) {
    return /^transaction\.(completed|failed|retired)$/.test(row.action);
  }).length, 1, '14g. and settles once');
  log.debug("Leaving checkTheClose().");
}

// 15. AN UNKNOWN IDENTIFIER IS ITS OWN AUDIT ACTION, NOT AN OUTAGE.
async function checkTheUnknownAction(t) {
  log.debug("Entering checkTheUnknownAction().");
  const reg = new Transactions(memoryDeps());
  const before = AUDITED.length;
  const box = capture();
  const id = crypto.randomBytes(32).toString('base64url');
  t.equal(await redeem(reg, 'urn:uuid:txn-nobody', id, response(), box),
    false, '15a. an identifier nobody issued does not redeem');
  t.equal(box.code, 'STS-TXN-0008', '15b. coded STS-TXN-0008');
  const rows = AUDITED.slice(before);
  t.check(rows.some(function (row) {
    return row.action === 'transaction.unknown' &&
      row.errorCode === 'STS-TXN-0008';
  }), '15c. audited as transaction.unknown', JSON.stringify(rows));
  t.check(!rows.some(function (row) {
    return row.action === 'transaction.unavailable';
  }), '15d. and not as transaction.unavailable', JSON.stringify(rows));
  log.debug("Leaving checkTheUnknownAction().");
}

// 16. THE TOMBSTONE SWEEP KEEPS THE NEWEST maxTombstones.
async function checkTheTombstoneTrim(t) {
  log.debug("Entering checkTheTombstoneTrim().");
  const reg = new Transactions(memoryDeps({
    'transactions.bodyRetentionS': 0, 'transactions.maxTombstones': 2
  }));
  const ids = [];
  for (let i = 0; i < 4; i++) {
    const sub = 'urn:uuid:txn-stone-' + i;
    const made = await reg.create(createInput(sub));
    const res = response();
    await redeem(reg, sub, made.body.transactionId, res, capture());
    res.finish();
    ids.push({ sub: sub, id: made.body.transactionId });
  }
  await flush();
  t.equal(await reg.purgeBodiesNow(), 4, '16a. four bodies become tombstones');
  // Distinct and recent: inside the retention, so only the cap deletes.
  let i = 0;
  const base = Date.now() - 10000;
  reg.rows.forEach(function (row) {
    row.tombstonedAt = base + 1000 * (i++);
  });
  t.equal(await reg.purgeTombstonesNow(), 2,
    '16b. the sweep deletes the two oldest beyond a cap of 2');
  const create = await reg.create(createInput('urn:uuid:txn-stone-new'));
  t.equal(create.ok, true,
    '16c. a full tombstone count never refuses a create');
  const old = capture();
  await redeem(reg, ids[0].sub, ids[0].id, response(), old);
  t.equal(old.code, 'STS-TXN-0008',
    '16d. a trimmed identifier is refused as unknown');
  const kept = capture();
  await redeem(reg, ids[3].sub, ids[3].id, response(), kept);
  t.equal(kept.code, 'STS-TXN-0010',
    '16e. a kept one is still refused as a replay');
  log.debug("Leaving checkTheTombstoneTrim().");
}

// 17. THE RETIRE JOB IS REGISTERED WITH THE OTHER THREE.
function checkTheJobs(t) {
  log.debug("Entering checkTheJobs().");
  const specs = {};
  const deps = memoryDeps();
  deps.scheduler = function () {
    return {
      job: function (id) {
        return specs[id] || null;
      },
      register: function (spec) {
        specs[spec.id] = spec;
      }
    };
  };
  const reg = new Transactions(deps);
  t.equal(reg.registerJobs(), true, '17a. the jobs register');
  t.equal(Object.keys(specs).sort().join(','),
    'transactions.expire,transactions.purge-body,' +
    'transactions.purge-tombstone,transactions.retire-pending',
    '17b. retire-pending is one of four');
  t.equal(specs['transactions.retire-pending'].everyMs(), 300000,
    '17c. it runs every five minutes');
  const tiers = require('../persistence/tiers');
  const global = tiers.GLOBAL_JOBS || [];
  t.check(global.indexOf('transactions.retire-pending') >= 0,
    '17d. and is a GLOBAL-tier job, like the other three');
  log.debug("Leaving checkTheJobs().");
}

// THE CALLER OF A COOKIE SURFACE (#2491): what the sign-in, sign-out and
// GNAP doors pass — the browser's session as `sid`, no token.
function cookieCaller(sub, sid) {
  log.debug("Entering cookieCaller().");
  log.debug("Leaving cookieCaller().");
  return { sub: sub, realm: 'default', clientId: '', scopes: [], jti: '',
           sid: sid };
}

function cookieInput(sub, sid, header, res, box, operationId) {
  log.debug("Entering cookieInput().");
  log.debug("Leaving cookieInput().");
  return {
    document: 'authn', operationId: operationId || 'postAuthnTransactionsProbe',
    method: 'POST', req: request(header), res: res,
    caller: cookieCaller(sub, sid), refuse: refuseOf(box)
  };
}

// 18. A COOKIE SURFACE'S IDENTIFIER IS BOUND TO THE COOKIE'S SESSION.
async function checkTheCookieSession(t) {
  log.debug("Entering checkTheCookieSession().");
  const charged = [];
  const deps = memoryDeps();
  deps.websecurity = function () {
    return {
      subjectActShared: function (kind, req, subject) {
        charged.push(subject);
        return { ok: true };
      }
    };
  };
  const reg = new Transactions(deps);
  const sub = 'urn:iya:sts:arrival';
  const made = await reg.create({
    document: 'authn', caller: cookieCaller(sub, 'sid-browser-a'),
    body: { operation: 'postAuthnTransactionsProbe', type: 'api' },
    req: request()
  });
  t.equal(made.ok, true, '18a. a cookie caller with a session may create');
  const row = issuedRow(reg, sub);
  t.equal(row && row.sessionId, 'sid-browser-a',
    '18b. the row is bound to the cookie\'s session, not a jti\'s');
  t.equal(charged[0], 'default|sid:sid-browser-a',
    '18c. the create budget is the session\'s, not the shared subject\'s');
  const other = capture();
  t.equal(await reg.enforce(cookieInput(sub, 'sid-browser-b',
    made.body.transactionId, response(), other)), false,
    '18d. another browser with the same subject cannot redeem it');
  t.equal(other.code, 'STS-TXN-0012', '18e. that is a context refusal');
  const res = response();
  t.equal(await reg.enforce(cookieInput(sub, 'sid-browser-a',
    made.body.transactionId, res, capture())), true,
    '18f. the browser that created it redeems it');
  res.finish();
  await flush();
  const again = capture();
  t.equal(await reg.enforce(cookieInput(sub, 'sid-browser-a',
    made.body.transactionId, response(), again)), false,
    '18g. and only once');
  t.equal(again.code, 'STS-TXN-0010', '18h. the second is a replay');
  const none = await reg.create({
    document: 'authn', caller: cookieCaller('', ''),
    body: { operation: 'postAuthnTransactionsProbe', type: 'api' },
    req: request()
  });
  t.equal(none.status, HttpStatus.FORBIDDEN,
    '18i. a browser with no session is refused before a row is stored');
  log.debug("Leaving checkTheCookieSession().");
}

// 19. transactions.enforce: on refuses a missing identifier, warn runs the
// operation and audits it, off asks nothing; a sent identifier is held to
// every rule under warn.
async function checkTheEnforcement(t) {
  log.debug("Entering checkTheEnforcement().");
  const sub = 'urn:uuid:txn-enforce';
  const on = new Transactions(memoryDeps({ 'transactions.enforce': 'on' }));
  const refused = capture();
  t.equal(await on.enforce(enforceInput(sub, '', response(), refused)),
    false, '19a. on: a marked call without an identifier is refused');
  t.equal(refused.code, 'STS-TXN-0007', '19b. coded STS-TXN-0007');
  const warn = new Transactions(memoryDeps({
    'transactions.enforce': 'warn' }));
  const before = AUDITED.length;
  t.equal(await warn.enforce(enforceInput(sub, '', response(), capture())),
    true, '19c. warn: it runs');
  const rows = AUDITED.slice(before);
  t.equal(rows.length === 1 && rows[0].action, 'transaction.missing',
    '19d. and is audited transaction.missing', JSON.stringify(rows));
  t.equal(rows[0] && rows[0].errorCode, 'STS-TXN-0027',
    '19e. coded STS-TXN-0027');
  t.equal(rows[0] && rows[0].detail && rows[0].detail.operation, PROBE,
    '19f. the row names the operation');
  const made = await warn.create(createInput(sub));
  const res = response();
  t.equal(await warn.enforce(enforceInput(sub, made.body.transactionId, res,
    capture())), true, '19g. warn: a sent identifier is redeemed');
  res.finish();
  await flush();
  const replay = capture();
  t.equal(await warn.enforce(enforceInput(sub, made.body.transactionId,
    response(), replay)), false, '19h. warn: its replay is refused');
  t.equal(replay.code, 'STS-TXN-0010', '19i. as a replay');
  const bad = capture();
  t.equal(await warn.enforce(enforceInput(sub, 'not-an-identifier',
    response(), bad)), false, '19j. warn: a malformed one is refused');
  const off = new Transactions(memoryDeps({ 'transactions.enforce': 'off' }));
  const offBefore = AUDITED.length;
  t.equal(await off.enforce(enforceInput(sub, '', response(), capture())),
    true, '19k. off: it runs');
  t.equal(AUDITED.length, offBefore, '19l. and nothing is audited');
  const odd = new Transactions(memoryDeps({
    'transactions.enforce': 'sometimes' }));
  t.equal(await odd.enforce(enforceInput(sub, '', response(), capture())),
    false, '19m. a value nobody chose is on');
  log.debug("Leaving checkTheEnforcement().");
}

// 20. A DOUBLE SUBMIT FROM ONE BROWSER: sixteen barrier-started presentations
// of one cookie-bound identifier, twenty rounds, one winner each.
async function checkTheCookieRace(t) {
  log.debug("Entering checkTheCookieRace().");
  const reg = new Transactions(memoryDeps({ 'transactions.enforce': 'warn' }));
  let rounds = 0;
  for (let round = 0; round < 20; round++) {
    const sid = 'sid-race-' + round;
    const sub = 'urn:uuid:txn-cookie-race-' + round;
    const made = await reg.create({
      document: 'authn', caller: cookieCaller(sub, sid),
      body: { operation: 'postAuthnTransactionsProbe', type: 'api' },
      req: request()
    });
    let release = null;
    const barrier = new Promise(function (resolve) {
      release = resolve;
    });
    const boxes = [];
    const racers = [];
    for (let i = 0; i < 16; i++) {
      const box = capture();
      boxes.push(box);
      racers.push(barrier.then(function () {
        return reg.enforce(cookieInput(sub, sid, made.body.transactionId,
          response(), box));
      }));
    }
    release();
    const won = await Promise.all(racers);
    const winners = won.filter(Boolean).length;
    const replays = boxes.filter(function (box) {
      return box.code === 'STS-TXN-0010';
    }).length;
    if (winners === 1 && replays === 15) {
      rounds++;
    }
  }
  t.equal(rounds, 20,
    '20. every round of a sixteen-way double submit has one winner');
  log.debug("Leaving checkTheCookieRace().");
}

// 21. A REAL MARKED OPERATION, NOT A PROBE: the account API's password
// change is declared, and redeems like the probe does.
async function checkTheMarkedOperation(t) {
  log.debug("Entering checkTheMarkedOperation().");
  const reg = new Transactions(memoryDeps({ 'transactions.enforce': 'on' }));
  t.check(!!reg.declaration('account', 'changePassword'),
    '21a. changePassword is marked');
  t.check(!!reg.declaration('authn', 'signOut'), '21b. signOut is marked');
  t.check(!!reg.declaration('gnap', 'answerApproval'),
    '21c. answerApproval is marked');
  t.check(!reg.declaration('account', 'getMe'), '21d. getMe is not');
  const sub = 'urn:uuid:txn-marked';
  const made = await reg.create({
    document: 'account', caller: caller(sub),
    body: { operation: 'changePassword', type: 'api' }, req: request()
  });
  t.equal(made.ok, true, '21e. an identifier for changePassword is issued');
  const probe = capture();
  t.equal(await reg.enforce(enforceInput(sub, made.body.transactionId,
    response(), probe)), false,
    '21f. it does not redeem the probe');
  const res = response();
  t.equal(await reg.enforce(enforceInput(sub, made.body.transactionId, res,
    capture(), 'POST', undefined, 'changePassword')), true,
    '21g. it redeems changePassword');
  res.finish();
  await flush();
  const replay = capture();
  t.equal(await reg.enforce(enforceInput(sub, made.body.transactionId,
    response(), replay, 'POST', undefined, 'changePassword')), false,
    '21h. a second changePassword with it is refused');
  t.equal(replay.code, 'STS-TXN-0010', '21i. as a replay');
  log.debug("Leaving checkTheMarkedOperation().");
}

// 22. THE SESSION IS LOOKED UP IN THE REALM THAT ISSUED THE TOKEN. A
// service administrator signed in through the default realm writes to a
// trust realm's management API with the default realm's token; the token
// register is per realm, and asked in the trust realm it holds nothing.
// Until this was fixed every marked console write in a trust realm was
// 403 STS-TXN-0004 "That operation cannot be started."
async function checkTheIssuingRealm(t) {
  log.debug("Entering checkTheIssuingRealm().");
  let ambient = 'trust';
  const deps = memoryDeps({ 'transactions.enforce': 'on' });
  deps.realms = function () {
    return {
      current: function () {
        return { id: ambient };
      },
      currentId: function () {
        return ambient;
      },
      bind: function (realm, fn) {
        return fn;
      },
      get: function (id) {
        return id ? { id: String(id) } : null;
      },
      run: function (realm, fn) {
        const was = ambient;
        ambient = realm.id;
        try {
          return fn();
        } finally {
          ambient = was;
        }
      }
    };
  };
  // Only the default realm's register holds the token.
  deps.stats = function () {
    return {
      sessionIdOfJti: function (jti) {
        return jti && ambient === 'default' ? ('sid-' + String(jti)) : '';
      }
    };
  };
  const reg = new Transactions(deps);
  const sub = 'urn:uuid:txn-issuing-realm';
  const op = 'regenerateApplicationClientSecret';
  const admin = {
    sub: sub, realm: 'default', clientId: 'sts-admin-console',
    scopes: ['admin:read', 'admin:write'], jti: 'jti-' + sub
  };
  const made = await reg.create({
    document: 'management', caller: admin,
    body: { operation: op, type: 'api' }, req: request(),
    requiredScopes: ['admin:write']
  });
  t.check(made.ok === true,
    '22a. a default-realm token in a trust realm gets an identifier',
    JSON.stringify(made));
  t.equal(ambient, 'trust', '22b. the ambient realm is restored');
  const res = response();
  const box = capture();
  const won = made.ok ? await reg.enforce({
    document: 'management', operationId: op, method: 'POST',
    req: request(made.body.transactionId), res: res, caller: admin,
    refuse: refuseOf(box)
  }) : false;
  t.check(won === true, '22c. and the marked write redeems it there',
    JSON.stringify(box));
  log.debug("Leaving checkTheIssuingRealm().");
}

// A PROGRAM'S TOKEN IS ITS OWN BINDING (#2761). A client-credentials token
// resolves to no sign-on session. A caller the door marks `program` is
// bound to its token's jti instead; a person's sessionless token is still
// refused, and another token of the same program cannot redeem it.
async function checkTheProgramToken(t) {
  log.debug("Entering checkTheProgramToken().");
  const deps = memoryDeps({ 'transactions.enforce': 'on' });
  deps.stats = function () {
    return {
      sessionIdOfJti: function (_jti) {
        return '';
      }
    };
  };
  const reg = new Transactions(deps);
  const op = 'addRoleMember';
  const program = function (jti, isProgram) {
    return {
      sub: 'sts-api-client', realm: 'default', clientId: 'sts-api-client',
      scopes: ['admin:read', 'admin:write'], jti: jti,
      program: isProgram
    };
  };
  const person = await reg.create({
    document: 'management', caller: program('jti-person', false),
    body: { operation: op, type: 'api' }, req: request(),
    requiredScopes: ['admin:write']
  });
  t.check(person.ok !== true && person.error === 'transaction_forbidden',
    '23a. a caller that is not a program, with no session, is still ' +
      'refused', JSON.stringify(person));
  const made = await reg.create({
    document: 'management', caller: program('jti-prog-1', true),
    body: { operation: op, type: 'api' }, req: request(),
    requiredScopes: ['admin:write']
  });
  t.check(made.ok === true,
    '23b. a program with no session gets an identifier',
    JSON.stringify(made));
  if (made.ok !== true) {
    log.debug("Leaving checkTheProgramToken(). No identifier.");
    return;
  }
  const otherBox = capture();
  const other = await reg.enforce({
    document: 'management', operationId: op, method: 'POST',
    req: request(made.body.transactionId), res: response(),
    caller: program('jti-prog-2', true), refuse: refuseOf(otherBox)
  });
  t.check(other === false,
    '23c. another token of the same program cannot redeem it',
    JSON.stringify(otherBox));
  const box = capture();
  const won = await reg.enforce({
    document: 'management', operationId: op, method: 'POST',
    req: request(made.body.transactionId), res: response(),
    caller: program('jti-prog-1', true), refuse: refuseOf(box)
  });
  t.check(won === true, '23d. the token that created it redeems it',
    JSON.stringify(box));
  const againBox = capture();
  const again = await reg.enforce({
    document: 'management', operationId: op, method: 'POST',
    req: request(made.body.transactionId), res: response(),
    caller: program('jti-prog-1', true), refuse: refuseOf(againBox)
  });
  t.check(again === false, '23e. and only once',
    JSON.stringify(againBox));
  log.debug("Leaving checkTheProgramToken().");
}

module.exports = {
  name: 'transaction_registry',
  describe: 'a transaction identifier is redeemed once on the in-process ' +
    'map, a second redeem is a replay, and a worker with no registry ' +
    'fails closed (#2447)',
  run: run
};

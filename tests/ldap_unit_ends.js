// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ldap_unit_ends.js
//
// ===========================================================================
// EVERY WAY AN LDAP OPERATION FINISHES ENDS ITS UNIT OF WORK, ONCE.
//
// `cluster_barrier.js`'s `answerAfterCommit()` opens one unit in
// `persistence/write_scope.js` for each operation. Asked here in the three
// places a handler runs:
//
//   A. the wrapper alone, with a handler that finishes in each way there is:
//      a result, a refusal through `next(err)`, a throw, a rejected promise,
//      and `next()` with no result;
//   B. `performOperation()`, which is what a request worker runs: its answer
//      is read off the error or the collected response;
//   C. a real ldapjs server and client: the socket makes a result of a
//      refusal itself, so the unit must not be ended twice, and a client
//      that leaves or abandons midway must not leave one open.
//
// `begun` against `committed` + `rolledBack` is what says ONCE; `open` is
// what says every one.
// ===========================================================================

delete process.env.CONFIG_FILE;

const ldap = require('ldapjs');
const ldapServer = require('../ldap/ldap_server');
const clusterBarrier = require('../cluster/cluster_barrier');
const writeScope = require('../persistence/write_scope');

const log = require('bunyan').createLogger({
  name: 'ldap_unit_ends',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = 'dc=example,dc=com';
const USERS = 'ou=users,' + BASE;
const ROUNDS = 5;

function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// The change in the unit counts across `work`.
async function counted(work) {
  log.debug("Entering counted().");
  const before = writeScope.unitStats();
  const value = await work();
  const after = writeScope.unitStats();
  log.debug("Leaving counted().");
  return { value: value,
           open: after.open - before.open,
           begun: after.begun - before.begun,
           committed: after.committed - before.committed,
           rolledBack: after.rolledBack - before.rolledBack };
}

// What every ending is checked for: none open, and each ended one way.
function checkEnded(t, what, seen, expected) {
  log.debug("Entering checkEnded(). " + what);
  const said = JSON.stringify({ open: seen.open, begun: seen.begun,
    committed: seen.committed, rolledBack: seen.rolledBack });
  t.check(seen.open === 0, what + ': no unit is left open', said);
  t.check(seen.begun === ROUNDS && seen[expected] === ROUNDS &&
          seen.committed + seen.rolledBack === ROUNDS,
          what + ': each of the ' + ROUNDS + ' units ended once, ' +
          (expected === 'committed' ? 'committed' : 'rolled back'), said);
  log.debug("Leaving checkEnded().");
}

function refusal(message) {
  log.debug("Entering refusal().");
  log.debug("Leaving refusal().");
  return new ldap.UnavailableError(message);
}

// One operation through the wrapper, with a response that is ldapjs's shape.
// Resolves with how it went.
function throughWrapper(handler) {
  log.debug("Entering throughWrapper().");
  const seen = { ends: 0, nexts: [], threw: '', rejected: '' };
  const res = { status: 0, end: function () {
    seen.ends += 1;
  } };
  let out;
  try {
    out = clusterBarrier.answerAfterCommit('search', handler, refusal)({},
      res, function (err) {
        seen.nexts.push(err ? err.code : 0);
      });
  } catch (e) {
    log.debug("Caught in throughWrapper(): " + ((e && e.message) || e));
    seen.threw = e.message;
  }
  log.debug("Leaving throughWrapper().");
  return Promise.resolve(out).then(function () {
    return seen;
  }, function (e) {
    log.debug("Caught in throughWrapper(): " + ((e && e.message) || e));
    seen.rejected = e.message;
    return seen;
  });
}

async function wrapperEndings(t) {
  log.debug("Entering wrapperEndings().");
  t.log.info('=== A. the wrapper, for each way a handler finishes ===');
  const refuseWith = function (Kind) {
    return function (req, res, next) {
      return next(new Kind('no'));
    };
  };
  const later = function (handler) {
    return function (req, res, next) {
      setImmediate(function () {
        handler(req, res, next);
      });
    };
  };
  const cases = [
    { what: 'a result', outcome: 'committed', ends: 1, nexts: [0],
      handler: function (req, res, next) {
        res.end();
        return next();
      } },
    { what: 'next() with no result', outcome: 'committed', ends: 0,
      nexts: [0], handler: function (req, res, next) {
        return next();
      } },
    { what: 'a refusal (50)', outcome: 'committed', ends: 0, nexts: [50],
      handler: refuseWith(ldap.InsufficientAccessRightsError) },
    { what: 'a refusal (50) on a later turn', outcome: 'committed', ends: 0,
      nexts: [50],
      handler: later(refuseWith(ldap.InsufficientAccessRightsError)) },
    { what: 'a failure (52)', outcome: 'rolledBack', ends: 0, nexts: [52],
      handler: refuseWith(ldap.UnavailableError) },
    { what: 'an error with no result code', outcome: 'rolledBack', ends: 0,
      nexts: [undefined], handler: refuseWith(Error) },
    { what: 'a throw', outcome: 'rolledBack', ends: 0, nexts: [],
      threw: 'broke', handler: function () {
        throw new Error('broke');
      } },
    { what: 'a rejected promise', outcome: 'rolledBack', ends: 0, nexts: [],
      rejected: 'broke', handler: function () {
        return Promise.reject(new Error('broke'));
      } }
  ];
  for (const one of cases) {
    const seen = await counted(async function () {
      const all = [];
      for (let i = 0; i < ROUNDS; i += 1) {
        all.push(await throughWrapper(one.handler));
      }
      await pause(20);
      return all;
    });
    checkEnded(t, 'A: ' + one.what, seen, one.outcome);
    t.check(seen.value.every(function (each) {
      return each.ends === one.ends &&
        JSON.stringify(each.nexts) === JSON.stringify(one.nexts) &&
        each.threw === (one.threw || '') &&
        each.rejected === (one.rejected || '');
    }), 'A: ' + one.what + ': and it is answered once, as the handler ' +
      'answered it', JSON.stringify(seen.value[0]));
  }

  // WHAT A REFUSED OPERATION WROTE is decided by the result code, as it is
  // for a handler that sent the result itself (rcbj's Q1 on #1590).
  for (const kind of [ldap.InvalidCredentialsError, ldap.BusyError]) {
    let effects = 0;
    await throughWrapper(function (req, res, next) {
      writeScope.afterCommit(function () {
        effects += 1;
      });
      return next(new kind('no'));
    });
    await pause(20);
    const code = new kind('').code;
    const kept = [1, 51, 52, 80].indexOf(code) < 0;
    t.check(effects === (kept ? 1 : 0), 'A: what waits for the commit of an ' +
            'operation refused with ' + code + (kept ? ' runs' : ' is dropped'),
            String(effects));
  }
  log.debug("Leaving wrapperEndings().");
}

async function workerEndings(t) {
  log.debug("Entering workerEndings().");
  t.log.info('=== B. performOperation(), as a request worker runs it ===');
  const cases = [
    { what: 'a search that answers', operation: 'search', ok: true,
      shape: { dn: BASE, scope: 0 } },
    { what: 'a refused search', operation: 'search',
      shape: { dn: 'ou=lue-nowhere,' + BASE, scope: 0 } },
    { what: 'a refused compare', operation: 'compare',
      shape: { dn: 'uid=lue-nobody,' + USERS, attribute: 'cn', value: 'x' } },
    { what: 'a refused bind', operation: 'bind',
      shape: { dn: 'uid=lue-nobody,' + USERS, credentials: 'invalid' } },
    { what: 'a refused add', operation: 'add',
      shape: { dn: 'cn=lue,ou=lue-nowhere,' + BASE, attributes: [
        { type: 'objectClass', values: ['top', 'applicationProcess'] },
        { type: 'cn', values: ['lue'] }] } },
    { what: 'a refused modify', operation: 'modify',
      shape: { dn: 'uid=lue-nobody,' + USERS, changes: [
        { operation: 'replace',
          modification: { type: 'cn', values: ['x'] } }] } },
    { what: 'a refused delete', operation: 'del',
      shape: { dn: 'uid=lue-nobody,' + USERS } },
    { what: 'a refused rename', operation: 'modifyDN',
      shape: { dn: 'uid=lue-nobody,' + USERS, newRdn: 'uid=lue-other',
               deleteOldRdn: true } }
  ];
  for (const one of cases) {
    const seen = await counted(async function () {
      const all = [];
      for (let i = 0; i < ROUNDS; i += 1) {
        all.push(await ldapServer.performOperation(one.operation, one.shape));
      }
      await pause(20);
      return all;
    });
    t.check(seen.value.every(function (answer) {
      return !!answer && answer.ok === !!one.ok;
    }), 'B: ' + one.what + ' answers as it says',
            JSON.stringify(seen.value[0]).slice(0, 200));
    checkEnded(t, 'B: ' + one.what, seen, 'committed');
  }
  log.debug("Leaving workerEndings().");
}

// One operation on a connection of its own; resolves with its result code.
function ask(port, dn, midway) {
  log.debug("Entering ask(). " + dn);
  log.debug("Leaving ask().");
  return new Promise(function (resolve) {
    const client = ldap.createClient({ url: 'ldap://127.0.0.1:' + port,
                                       timeout: 5000, reconnect: false });
    const done = function (code) {
      client.destroy();
      resolve(code);
    };
    client.on('error', function (e) {
      log.debug("Caught in ask(): " + ((e && e.message) || e));
      done(-1);
    });
    client.on('connect', function () {
      client.compare(dn, 'cn', 'x', function (err) {
        done(err ? err.code : 0);
      });
      if (midway) {
        setTimeout(function () {
          midway(client);
        }, 30);
      }
    });
  });
}

async function socketEndings(t) {
  log.debug("Entering socketEndings().");
  t.log.info('=== C. a real socket, and a client that leaves midway ===');
  const server = ldap.createServer({ log: log });
  const route = function (name, handler) {
    server.compare('cn=' + name, clusterBarrier.answerAfterCommit('compare',
      handler, refusal));
  };
  const slowly = function (finish) {
    return function (req, res, next) {
      setTimeout(function () {
        finish(res, next);
      }, 120);
    };
  };
  const answer = function (res, next) {
    res.end(true);
    return next();
  };
  const refuse = function (res, next) {
    return next(new ldap.InsufficientAccessRightsError('no'));
  };
  route('result', function (req, res, next) {
    return answer(res, next);
  });
  route('refused', function (req, res, next) {
    return refuse(res, next);
  });
  route('failed', function (req, res, next) {
    return next(new ldap.UnavailableError('no'));
  });
  route('thrown', function () {
    throw new Error('broke');
  });
  route('slow', slowly(answer));
  route('slowrefusal', slowly(refuse));
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  const leave = function (client) {
    client.destroy();
  };
  // An AbandonRequest (RFC 4511 section 4.11) for message 1, by hand: the
  // client library has no public way to send one.
  const abandon = function (client) {
    client._socket.write(Buffer.from([0x30, 0x06, 0x02, 0x01, 0x7f,
                                      0x50, 0x01, 0x01]));
  };
  const cases = [
    { what: 'a result', name: 'result', outcome: 'committed', code: 0 },
    { what: 'a refusal', name: 'refused', outcome: 'committed', code: 50 },
    { what: 'a failure', name: 'failed', outcome: 'rolledBack', code: 52 },
    { what: 'a throw', name: 'thrown', outcome: 'rolledBack', code: 1 },
    { what: 'a client gone before the result', name: 'slow',
      outcome: 'committed', midway: leave },
    { what: 'a client gone before the refusal', name: 'slowrefusal',
      outcome: 'committed', midway: leave },
    { what: 'an abandoned operation', name: 'slowrefusal',
      outcome: 'committed', midway: abandon }
  ];
  try {
    for (const one of cases) {
      const seen = await counted(async function () {
        const codes = await Promise.all(Array.from({ length: ROUNDS },
          function () {
            const asked = ask(port, 'cn=' + one.name, one.midway);
            return one.midway ? Promise.race([asked, pause(400)]) : asked;
          }));
        await pause(200);
        return codes;
      });
      checkEnded(t, 'C: ' + one.what, seen, one.outcome);
      if (!one.midway) {
        t.check(seen.value.every(function (code) {
          return code === one.code;
        }), 'C: ' + one.what + ': the client reads ' + one.code,
                JSON.stringify(seen.value));
      }
    }
  } finally {
    await new Promise(function (resolve) {
      server.close(resolve);
      setTimeout(resolve, 500);
    });
  }
  log.debug("Leaving socketEndings().");
}

async function run(t) {
  log.debug("Entering run().");
  t.check(writeScope.atomicUnits() === true,
          'an operation is a unit of work here (persistence.atomicUnits)');
  await wrapperEndings(t);
  await workerEndings(t);
  await socketEndings(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ldap_unit_ends',
  describe: 'every way an LDAP operation finishes ends its unit of work ' +
            'once: a result, a refusal, a throw, a rejected promise, and a ' +
            'client that leaves or abandons, through the wrapper, through ' +
            'performOperation() and over a socket',
  run: run
};

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ldap_connection_end_audit.js
//
// ===========================================================================
// THE END OF A BOUND LDAP CONNECTION IS ONE AUDIT ROW (#2603).
//
// A bound connection is LDAP's session (RFC 4511 section 4.2), and its end
// is recorded as a browser session's end is: `directory.unbind` when the
// client sent an UnbindRequest, `directory.disconnect` with `detail.reason`
// when it ended without one. `ldap/ldap_server.js`'s
// `recordConnectionEnd()` argues the design. Over the directory's own plain
// listener, started as `server.js` starts it, with a client that writes
// every request as BER:
//
//   1. a simple bind and an Unbind: ONE `directory.unbind` row (the close
//      that follows writes nothing), naming the DN, the person's key as the
//      actor, `simple`, plain LDAP, the port and how long it was bound;
//   2. a bind and the client closing without an Unbind: one
//      `directory.disconnect`, `client-closed`;
//   3. a bind and `dropConnectionsFor()` (a sign-out): one, `sign-out`;
//   4. an anonymous bind and an Unbind, and a connection never bound:
//      NOTHING — nobody's session;
//   5. a bind as A then as B on one connection: the row names B, and none
//      names A;
//   6. two connections bound as two people closing together: two rows,
//      each naming its own person;
//   7. the message size guard closing a bound connection: one
//      `directory.disconnect`, `message-too-large`, refused and coded
//      `STS-LDAP-0227`;
//   8. a bind decided in a request worker: the outcome carries the
//      mechanism, and `applyOperationResult()` stamps it on the socket the
//      front process holds.
//
// SASL EXTERNAL's mechanism is asserted in `ldap_sasl_external.js` (A1),
// where the certificates are.
//
// A child process, for `ldap_sasl_external.js`'s reason: the stack and the
// listeners are process state.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'STS_LDAP_CONNECTION_END_CHILD';
const END_ACTIONS = ['directory.unbind', 'directory.disconnect'];

const log = require('bunyan').createLogger({
  name: 'ldap_connection_end_audit',
  level: process.env.LOG_LEVEL || 'info' });

function recorder() {
  log.debug("Entering recorder().");
  const rows = [];
  log.debug("Leaving recorder().");
  return {
    rows: rows,
    check: function (ok, what, detail) {
      log.debug("Entering check().");
      rows.push({ ok: !!ok, what: what,
                  detail: detail === undefined ? ''
                    : String(detail).slice(0, 2000) });
      log.debug("Leaving check().");
      return !!ok;
    }
  };
}

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// ---------------------------------------------------------------------------
// THE CLIENT: one plain connection, requests written as BER, answers read
// with node-ldapjs's own Parser and matched by message id.
// ---------------------------------------------------------------------------
function connect(port) {
  log.debug("Entering connect(). " + port);
  const { Parser } = require(ROOT + '/node_modules/ldapjs/lib/messages');
  const socket = net.connect(port, '127.0.0.1');
  const parser = new Parser({ log: log });
  const waiting = {};
  let closed = null;
  let next = 1;
  let closedResolve = null;
  const whenClosed = new Promise(function (resolve) {
    closedResolve = resolve;
  });
  parser.on('message', function (message) {
    const done = waiting[message.messageId];
    delete waiting[message.messageId];
    if (done) {
      done({ status: message.status });
    }
  });
  parser.on('error', function (e) {
    log.debug("Caught in the client parser: " + ((e && e.message) || e));
  });
  socket.on('data', function (data) {
    parser.write(data);
  });
  socket.on('error', function (e) {
    log.debug("Caught on the client socket: " + ((e && e.message) || e));
  });
  socket.on('close', function () {
    closed = 'closed';
    Object.keys(waiting).forEach(function (id) {
      const done = waiting[id];
      delete waiting[id];
      done({ closed: closed });
    });
    closedResolve();
  });
  const conn = {
    // A request with an answer: its result.
    send: function (build) {
      log.debug("Entering send().");
      const id = next++;
      log.debug("Leaving send().");
      return new Promise(function (resolve) {
        if (closed) {
          resolve({ closed: closed });
          return;
        }
        waiting[id] = resolve;
        const timer = setTimeout(function () {
          if (waiting[id]) {
            delete waiting[id];
            resolve({ closed: 'timeout' });
          }
        }, 15000);
        timer.unref();
        socket.write(build(id));
      });
    },
    // RFC 4511 section 4.3: an UnbindRequest has no answer, and the server
    // closes the connection; resolved when it has.
    unbind: function () {
      log.debug("Entering unbind().");
      const id = next++;
      socket.write(Buffer.from([0x30, 0x05, 0x02, 0x01, id, 0x42, 0x00]));
      log.debug("Leaving unbind().");
      return whenClosed;
    },
    // Raw bytes, for the size guard.
    write: function (bytes) {
      log.debug("Entering write().");
      socket.write(bytes);
      log.debug("Leaving write().");
      return whenClosed;
    },
    // The client closing without an Unbind.
    close: function () {
      log.debug("Entering close().");
      socket.end();
      log.debug("Leaving close().");
      return whenClosed;
    },
    whenClosed: whenClosed
  };
  log.debug("Leaving connect().");
  return new Promise(function (resolve) {
    socket.once('connect', function () {
      resolve(conn);
    });
    socket.once('error', function () {
      resolve(conn);
    });
  });
}

// A simple bind (RFC 4511 section 4.2): [APPLICATION 0] { version, name,
// [0] password }.
function simpleBind(name, password) {
  log.debug("Entering simpleBind().");
  const { BerWriter } = require(ROOT + '/node_modules/@ldapjs/asn1');
  log.debug("Leaving simpleBind().");
  return function (id) {
    const ber = new BerWriter();
    ber.startSequence();
    ber.writeInt(id);
    ber.startSequence(0x60);
    ber.writeInt(3);
    ber.writeString(name || '');
    ber.writeString(password || '', 0x80);
    ber.endSequence();
    ber.endSequence();
    return ber.buffer;
  };
}

// ---------------------------------------------------------------------------
// THE CHILD
// ---------------------------------------------------------------------------
async function childBody() {
  log.debug("Entering childBody().");
  const t = recorder();
  require(ROOT + '/common/protocol_stack');
  const keystore = require(ROOT + '/common/keystore');
  const realms = require(ROOT + '/common/realms');
  const audit = require(ROOT + '/common/audit');
  const ldap = require(ROOT + '/ldap/ldap_server');

  await keystore.start();
  const people = ['lceadam', 'lcebeth', 'lcecaro', 'lcedan', 'lceeve',
                  'lcefay', 'lcegus'];
  const dn = {};
  people.forEach(function (name) {
    ldap.createUser(name, { invent: false });
    dn[name] = ldap.existingUserEntry(name).dn;
  });

  const ready = await ldap.listen().whenReady;
  const port = ready.port;
  t.check(!!port, 'precondition: plain LDAP is listening',
          JSON.stringify(ready));

  // Every end row written since `since`, oldest first.
  const endRows = function (since) {
    log.debug("Entering endRows().");
    const rows = realms.run(realms.DEFAULT_REALM, function () {
      return audit.list();
    }).filter(function (row) {
      return row && END_ACTIONS.indexOf(row.action) >= 0 &&
             Number(row.at) >= since;
    }).reverse();
    log.debug("Leaving endRows(). " + rows.length);
    return rows;
  };
  // Waits for `count` end rows since `since` and a moment more, so a
  // second row for the same connection would be there to be counted.
  const settled = async function (since, count) {
    log.debug("Entering settled().");
    for (let i = 0; i < 40 && endRows(since).length < count; i += 1) {
      await sleep(50);
    }
    await sleep(200);
    log.debug("Leaving settled().");
    return endRows(since);
  };
  const named = function (rows, who) {
    log.debug("Entering named().");
    log.debug("Leaving named().");
    return rows.filter(function (row) {
      return String(row.target || '').toLowerCase() ===
             dn[who].toLowerCase();
    });
  };
  const brief = function (rows) {
    log.debug("Entering brief().");
    log.debug("Leaving brief().");
    return JSON.stringify(rows.map(function (row) {
      return { action: row.action, actor: row.actor, target: row.target,
               outcome: row.outcome, errorCode: row.errorCode,
               summary: row.summary, detail: row.detail };
    }));
  };
  const bindAs = async function (who) {
    log.debug("Entering bindAs(). " + who);
    const conn = await connect(port);
    const answer = await conn.send(simpleBind(dn[who], 'any-password'));
    t.check(answer.status === 0, 'precondition: a simple bind as ' + who,
            JSON.stringify(answer));
    log.debug("Leaving bindAs().");
    return conn;
  };

  // 1. AN UNBIND -----------------------------------------------------------
  let since = Date.now();
  let conn = await bindAs('lceadam');
  await sleep(1100);
  await conn.unbind();
  let rows = await settled(since, 1);
  const one = rows[0] || {};
  const d1 = one.detail || {};
  t.check(rows.length === 1 && one.action === 'directory.unbind',
          '1. an Unbind writes exactly one directory.unbind row, and the ' +
          'close after it none', brief(rows));
  t.check(one.target === dn.lceadam && one.actorForm === dn.lceadam &&
          one.actor === 'lceadam' && one.category === 'directory' &&
          one.outcome === 'success' && one.protocol === 'LDAP',
          '1. it names the bound DN, the person\'s key as its actor, and ' +
          'plain LDAP', brief(rows));
  t.check(d1.reason === 'unbind' && d1.mechanism === 'simple' &&
          d1.secure === false && d1.port === port &&
          typeof d1.boundForMs === 'number' && d1.boundForMs >= 1000 &&
          /^\d{4}-/.test(String(d1.boundAt || '')) &&
          one.address === '127.0.0.1',
          '1. with the mechanism, the port, the peer and how long it was ' +
          'bound', brief(rows));
  t.check(/^an Unbind ended the LDAP connection bound as /.test(
    String(one.summary || '')) && /\(simple, bound \ds\)$/.test(
    String(one.summary || '')),
          '1. the summary says an Unbind ended it, and how it was bound',
          String(one.summary));

  // 2. THE CLIENT CLOSES ---------------------------------------------------
  since = Date.now();
  conn = await bindAs('lcebeth');
  await conn.close();
  rows = await settled(since, 1);
  t.check(rows.length === 1 && rows[0].action === 'directory.disconnect' &&
          rows[0].detail.reason === 'client-closed' &&
          rows[0].target === dn.lcebeth &&
          /closed by the client without an Unbind/.test(rows[0].summary),
          '2. a client closing without an Unbind writes one ' +
          'directory.disconnect, client-closed', brief(rows));

  // 3. A SIGN-OUT ----------------------------------------------------------
  since = Date.now();
  conn = await bindAs('lcecaro');
  await sleep(50);
  const dropped = ldap.dropConnectionsFor('lcecaro');
  await conn.whenClosed;
  rows = await settled(since, 1);
  t.check(dropped.length === 1 && rows.length === 1 &&
          rows[0].action === 'directory.disconnect' &&
          rows[0].detail.reason === 'sign-out' &&
          rows[0].actor === 'lcecaro' &&
          /closed by this service on a sign-out/.test(rows[0].summary),
          '3. a connection a sign-out drops writes one directory.disconnect, ' +
          'sign-out', brief(rows) + ' dropped=' + JSON.stringify(dropped));

  // 4. NOBODY'S CONNECTION -------------------------------------------------
  since = Date.now();
  conn = await connect(port);
  const anonymous = await conn.send(simpleBind('', ''));
  t.check(anonymous.status === 0, 'precondition: an anonymous bind',
          JSON.stringify(anonymous));
  await conn.unbind();
  conn = await connect(port);
  await conn.close();
  rows = await settled(since, 1);
  t.check(rows.length === 0,
          '4. an anonymous connection\'s Unbind and a never-bound ' +
          'connection\'s close write nothing', brief(rows));

  // 5. A RE-BIND -----------------------------------------------------------
  since = Date.now();
  conn = await bindAs('lcedan');
  const rebind = await conn.send(simpleBind(dn.lceeve, 'any-password'));
  t.check(rebind.status === 0, 'precondition: a re-bind as lceeve',
          JSON.stringify(rebind));
  await conn.close();
  rows = await settled(since, 1);
  t.check(rows.length === 1 && named(rows, 'lceeve').length === 1 &&
          named(rows, 'lcedan').length === 0 &&
          rows[0].actor === 'lceeve',
          '5. a connection bound as A and then as B ends as B\'s',
          brief(rows));

  // 6. TWO AT ONCE ---------------------------------------------------------
  since = Date.now();
  const both = await Promise.all([bindAs('lcefay'), bindAs('lcegus')]);
  await Promise.all([both[0].close(), both[1].close()]);
  rows = await settled(since, 2);
  t.check(rows.length === 2 && named(rows, 'lcefay').length === 1 &&
          named(rows, 'lcegus').length === 1 &&
          named(rows, 'lcefay')[0].actor === 'lcefay' &&
          named(rows, 'lcegus')[0].actor === 'lcegus',
          '6. two connections closing together write two rows, each ' +
          'naming its own person', brief(rows));

  // 7. THE MESSAGE SIZE GUARD ----------------------------------------------
  since = Date.now();
  conn = await bindAs('lceadam');
  // A SEQUENCE declaring 2 GiB, far over ldap.maxMessageBytes.
  await conn.write(Buffer.from([0x30, 0x84, 0x7f, 0xff, 0xff, 0xff]));
  rows = await settled(since, 1);
  t.check(rows.length === 1 && rows[0].action === 'directory.disconnect' &&
          rows[0].detail.reason === 'message-too-large' &&
          rows[0].outcome === 'refused' &&
          rows[0].errorCode === 'STS-LDAP-0227' &&
          rows[0].target === dn.lceadam,
          '7. the size guard closing a bound connection writes one ' +
          'directory.disconnect, message-too-large, coded STS-LDAP-0227',
          brief(rows));

  // 8. A BIND DECIDED IN A WORKER -----------------------------------------
  const outcome = await realms.run(realms.DEFAULT_REALM, function () {
    return ldap.performOperation('bind', { dn: dn.lcebeth, boundDn: '',
      channel: 'ldap', remoteAddress: '127.0.0.1',
      credentials: 'any-password' });
  });
  t.check(outcome && outcome.ok && outcome.mechanism === 'simple',
          '8. a bind a worker decides carries its mechanism back',
          JSON.stringify(outcome));
  const socket = {};
  let ended = false;
  ldap.applyOperationResult('bind', { connection: socket },
    { end: function () {
      ended = true;
    } }, function () {
      return undefined;
    }, outcome || {});
  t.check(ended && socket.stsBindMechanism === 'simple' &&
          socket.stsBoundAt > 0,
          '8. and the front process stamps it on the socket it holds',
          JSON.stringify({ ended: ended,
                           mechanism: socket.stsBindMechanism }));
  log.debug("Leaving childBody().");
  return t.rows;
}

function spawnChild() {
  log.debug("Entering spawnChild().");
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const out = path.join(os.tmpdir(), 'lcea-' + process.pid + '-' +
                        Date.now() + '.json');
  Object.assign(clean, { LCEA_OUT: out, LOG_LEVEL: 'fatal',
                         STS_LOG_LEVEL: 'fatal', STS_HOST: '127.0.0.1',
                         LDAP_PORT: '0', LDAPS_PORT: '0' });
  clean[CHILD_FLAG] = '1';
  const result = childProcess.spawnSync(process.execPath, [__filename], {
    cwd: ROOT, env: clean, encoding: 'utf8', timeout: 300000,
    maxBuffer: 64 * 1024 * 1024
  });
  let rows = null;
  try {
    rows = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in spawnChild(): " + ((e && e.message) || e));
    rows = null;
  }
  if (!rows) {
    log.debug("Leaving spawnChild(). No result.");
    return { error: 'the child produced no result (exit ' + result.status +
                    '): ' + String(result.stderr || '').slice(-1500) };
  }
  log.debug("Leaving spawnChild().");
  return { rows: rows };
}

function run(t) {
  log.debug("Entering run().");
  const got = spawnChild();
  if (t.check(!got.error, 'the child ran', got.error)) {
    got.rows.forEach(function (row) {
      t.check(row.ok, row.what, row.detail);
    });
  }
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG] === '1' && require.main === module) {
  childBody().then(function (rows) {
    fs.writeFileSync(process.env.LCEA_OUT, JSON.stringify(rows));
    process.exit(0);
  }, function (e) {
    process.stderr.write('child failed: ' + String((e && e.stack) || e) +
                         '\n');
    process.exit(1);
  });
}

module.exports = {
  name: 'ldap_connection_end_audit',
  describe: 'LDAP: the end of a bound connection is one audit row — ' +
            'directory.unbind for an Unbind, directory.disconnect with its ' +
            'reason otherwise — naming the identity bound at the end (#2603)',
  run: run
};

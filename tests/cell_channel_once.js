// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_channel_once.js
//
// ===========================================================================
// WHAT ONE CELL ASKS ANOTHER TO DO IS HANDED OVER ONCE (#3259).
//
// A peer cell can have several addresses, and a call goes to the next one
// when the first cannot be reached. A node that was connected to may have
// done what it was asked, so with `once` nobody else is asked after that.
//
//   A. a node that takes the call and says nothing: no second node gets it,
//      and the error does not say that it was not sent
//   B. a node that cannot be connected to: the next one gets it
//   C. no node at all: the error says that it was not sent
//   D. a call without `once` still goes to the next node after either
//   E. a signal ends the wait
//   F. an operation first reads what its cell stored: once, for a bounded
//      time, and whether people stand is not said without it
//
// Two listeners on two loopback addresses stand for the peer's nodes. They
// verify nothing: what is asked is who was handed the call.
// ===========================================================================

const net = require('net');
const tls = require('tls');

const log = require('bunyan').createLogger({ name: 'cell_channel_once',
  level: process.env.LOG_LEVEL || 'info' });

const FIRST = '127.0.0.1';
const SECOND = '127.0.0.2';

function listening(server, port, host) {
  log.debug('Entering listening().');
  log.debug('Leaving listening().');
  return new Promise(function (resolve, reject) {
    server.once('error', reject);
    server.listen(port, host, function () {
      resolve(server.address().port);
    });
  });
}

// A node that counts what it is handed. One called `waits` says nothing; any
// other closes the connection.
function nodeOf(leaf, seen, name) {
  log.debug('Entering nodeOf(). ' + name);
  const server = tls.createServer({ key: leaf.keyPem,
    cert: [leaf.certPem].concat(leaf.chainPem).join('\n') },
  function (socket) {
    let text = '';
    socket.on('error', function (e) {
      log.debug('Caught in nodeOf(): ' + ((e && e.message) || e));
    });
    socket.on('data', function (chunk) {
      text += chunk;
      if (text.indexOf('{"n":1}') >= 0) {
        seen.push(name);
        text = '';
        if (name !== 'waits') {
          socket.destroy();
        }
      }
    });
  });
  log.debug('Leaving nodeOf().');
  return server;
}

async function reads(t) {
  log.debug('Entering reads().');
  const { CellChannel } = require('../common/cell_channel');
  const store = function (syncNow) {
    return { clusterStore: () => ({}), syncNow: syncNow };
  };
  const began = Date.now();
  const said = [];
  for (const one of [store(async () => ({ caughtUp: true })),
    store(async () => ({ caughtUp: false, coordinating: false })),
    { clusterStore: () => null },
    store(async () => ({ caughtUp: false, coordinating: true })),
    store(() => Promise.reject(new Error('no store'))),
    store(() => new Promise(function () {}))]) {
    said.push(await CellChannel.upToDate(one, 50));
  }
  t.equal(said.join(), 'true,true,true,false,false,false',
    'F. read, nobody to hear from, no shared store; behind, no store, late');
  t.check(Date.now() - began < 5000, 'F. and it does not wait for ever');

  // The refusal lives on the channel's read gate, not in the raw
  // handler. `registerOp({ reads: true })` wraps it, and that wrap
  // calls `CellChannel.upToDate`, which the export does not.
  const people = require('../common/cell_people');
  const kept = { upToDate: CellChannel.upToDate,
                 registerOp: CellChannel.prototype.registerOp };
  let handler = null;
  let error = null;
  CellChannel.prototype.registerOp = function (name, fn, opts) {
    kept.registerOp.call(this, name, fn, opts);
    if (name === people.STANDING_OP) {
      handler = this.ops.get(name);
    }
  };
  CellChannel.upToDate = async function () {
    return false;
  };
  try {
    people.install();
    await handler({ realm: 'default', people: [{ kind: 'name',
      value: 'somebody' }] }, { peer: 'cella' });
  } catch (e) {
    log.debug('Caught in reads(): ' + ((e && e.message) || e));
    error = e;
  } finally {
    CellChannel.prototype.registerOp = kept.registerOp;
    CellChannel.upToDate = kept.upToDate;
  }
  t.check(error && /not read what it stored/.test(error.message),
    'F. whether people stand is not said by a process that is behind',
    error && error.message);
  log.debug('Leaving reads().');
}

async function run(t) {
  log.debug('Entering run().');
  const cells = require('../common/cells');
  const { CellChannel } = require('../common/cell_channel');
  const pki = require('../common/pki');
  const keystore = require('../common/keystore');
  const kept = {};
  // One of several cells before the hierarchy is built, so that it has the
  // channel's Issuing CA.
  const stubs = { isMulti: () => true, id: () => 'a',
                  hostname: () => 'localhost', get: () => null };
  Object.keys(stubs).forEach(function (name) {
    kept[name] = cells[name];
    cells[name] = stubs[name];
  });
  await keystore.start();
  await pki.start({ realmIds: [] });
  await pki.ensureScope(pki.PROCESS_SCOPE);
  const channel = new CellChannel();
  const leaf = await channel.ensureLeaf();
  const seen = [];
  // A port nobody listens on, at an address of its own.
  const probe = net.createServer();
  const free = await listening(probe, 0, FIRST);
  await new Promise((resolve) => probe.close(resolve));
  const at = function (where, addresses) {
    log.debug('Entering at().');
    cells.get = () => ({ id: 'b', jurisdiction: 'ca', self: false,
                         url: 'https://localhost:' + where });
    channel.addressesOf = () => Promise.resolve(addresses);
    log.debug('Leaving at().');
  };
  const call = async function (opts) {
    log.debug('Entering call().');
    seen.length = 0;
    let error = null;
    try {
      await channel.call('b', 'test-once', { n: 1 }, opts);
    } catch (e) {
      log.debug('Caught in call(): ' + ((e && e.message) || e));
      error = e;
    }
    log.debug('Leaving call().');
    return error;
  };
  const config = require('../common/config');
  const value = config.value;
  try {
    config.value = function (key) {
      return key === 'cells.relayTimeoutMs' ? 1000
        : value.apply(config, arguments);
    };
    const waits = nodeOf(leaf, seen, 'waits');
    const slow = await listening(waits, 0, FIRST);
    const other = nodeOf(leaf, seen, 'second');
    await listening(other, slow, SECOND);
    at(slow, [FIRST, SECOND]);
    let error = await call({ once: true });
    t.check(error && seen.join() === 'waits' && !error.notSent,
      'A. a node that takes it and says nothing is the only one',
      seen.join() + ' ' + (error && error.message));
    error = await call();
    t.check(error && seen.join() === 'waits,second',
      'D. without `once` the next node is asked', seen.join() + ' ' +
      (error && error.message));
    error = await call({ once: true, signal: AbortSignal.abort() });
    t.check(error && seen.length === 0 && error.notSent === true,
      'E. a signal ends it', seen.join() + ' ' + (error && error.message));
    await new Promise((resolve) => waits.close(resolve));
    at(slow, [FIRST, SECOND]);
    error = await call({ once: true });
    t.check(error && seen.join() === 'second' && !error.notSent,
      'B. where the first cannot be connected to, the next is handed it',
      seen.join() + ' ' + (error && error.message));
    at(free, [FIRST]);
    error = await call({ once: true });
    t.check(error && seen.length === 0 && error.notSent === true,
      'C. with no node at all, the error says that it was not sent',
      error && error.message);
    other.close();
  } finally {
    config.value = value;
    Object.assign(cells, kept);
  }
  await reads(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'cell_channel_once',
  describe: 'a call that must not be repeated is handed to one node of the ' +
            'other cell (#3259)',
  run: run
};

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_outbox.js
//
// ===========================================================================
// WHAT AN OPERATION SENDS LEAVES ONLY ONCE THE OPERATION COMMITS (ASVS 5.0.0
// 2.3.3, #1590 P6), AND A ROLLED-BACK OPERATION IS RECORDED.
//
//   A  an outbound delivery (back-channel logout, CIBA, provider commands)
//      queued inside a unit is attempted after it commits, never before,
//      and never when it is rolled back; outside a unit at once
//   B  an outbound SCIM sweep asked for inside a unit runs after it commits
//   C  a SET a business operation raises is pushed after the commit, and an
//      operator's own send (`now`) is not held: held to in the source,
//      since a stream needs the whole stack
//   D  a unit that wrote and is rolled back writes ONE
//      `persistence.unit-rolled-back` audit row naming it; one that wrote
//      nothing writes none
//   E  CONCURRENCY: twenty units started together, half rolled back:
//      exactly the committed half's deliveries are attempted, once each
// ===========================================================================

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'unit_outbox',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function settle() {
  log.debug("Entering settle().");
  log.debug("Leaving settle().");
  return new Promise(function (resolve) {
    setImmediate(function () {
      setImmediate(resolve);
    });
  });
}

// A delivery queue with the transport replaced: `attempt()` is counted.
function countingQueue(OutboundDelivery, realms) {
  log.debug("Entering countingQueue().");
  const queue = Object.create(OutboundDelivery.prototype);
  queue.deps = { log: log, realms: realms };
  queue.attempted = [];
  queue.attempt = function (realmId, id) {
    queue.attempted.push(id);
    return Promise.resolve('sent');
  };
  log.debug("Leaving countingQueue().");
  return queue;
}

async function deliveries(t) {
  log.debug("Entering deliveries().");
  const scope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  const { OutboundDelivery } = require('../oauth-oidc/outbound_delivery');
  const queue = countingQueue(OutboundDelivery, realms);

  const aborted = scope.begin('A a sign-out that fails', null);
  scope.run(aborted, function () {
    queue.dispatch([{ id: 'a-1', state: 'pending' }]);
  });
  await settle();
  t.equal(queue.attempted.length, 0,
          'A. a delivery queued inside an open unit is not attempted yet');
  scope.end(aborted, 'abort', 'the test');
  await settle();
  t.equal(queue.attempted.length, 0,
          'A. nor after the unit is rolled back');

  const kept = scope.begin('A a sign-out', null);
  scope.run(kept, function () {
    queue.dispatch([{ id: 'a-2', state: 'pending' }]);
  });
  await settle();
  t.equal(queue.attempted.length, 0, 'A. held while the unit is open');
  scope.end(kept, 'commit');
  await settle();
  t.equal(queue.attempted.join(','), 'a-2',
          'A. and attempted once it commits');

  await queue.dispatch([{ id: 'a-3', state: 'pending' }]);
  t.equal(queue.attempted.join(','), 'a-2,a-3',
          'A. outside a unit it is attempted at once');
  log.debug("Leaving deliveries().");
}

async function scimSweep(t) {
  log.debug("Entering scimSweep().");
  const scope = require('../persistence/write_scope');
  const { ScimClients } = require('../scim/scim_client');
  const clients = Object.create(ScimClients.prototype);
  let swept = 0;
  clients.deps = { log: log };
  clients.delivery = {
    sweep: function () {
      swept += 1;
      return Promise.resolve({});
    }
  };
  const aborted = scope.begin('B a change to a person that fails', null);
  scope.run(aborted, function () {
    clients.deliverSoon();
  });
  scope.end(aborted, 'abort', 'the test');
  await settle();
  t.equal(swept, 0, 'B. a SCIM sweep asked for by a rolled-back unit never ' +
          'runs');
  const kept = scope.begin('B a change to a person', null);
  scope.run(kept, function () {
    clients.deliverSoon();
  });
  t.equal(swept, 0, 'B. nor while the unit is open');
  scope.end(kept, 'commit');
  await settle();
  t.equal(swept, 1, 'B. and runs once it commits');
  log.debug("Leaving scimSweep().");
}

function setPushes(t) {
  log.debug("Entering setPushes().");
  const src = fs.readFileSync(path.join(ROOT, 'ssf', 'ssf.ts'), 'utf8');
  const at = src.indexOf('private transmitNow(');
  const body = at >= 0 ? src.slice(at) : '';
  const guard = body.indexOf('writeScope.current()');
  const push = body.indexOf('return this.pushEntry(record, entry);');
  t.check(guard > 0 && push > guard &&
          body.slice(guard, push).indexOf('writeScope.afterCommit(') > 0,
          'C. transmitNow() pushes a SET after the commit when it is ' +
          'raised inside a unit, before its own push');
  const nows = (src.match(/now: true/g) || []).length;
  t.equal(nows, 5, 'C. and exactly the five operator sends (verification, ' +
          'a status change\'s announcement, the console\'s transmit, a CAEP ' +
          'event by hand, an announcement) push at once');
  t.equal((src.match(/now: !raised/g) || []).length, 1, 'C. and a RISC ' +
          'event by hand, unless another operation raised it');
  log.debug("Leaving setPushes().");
}

async function rolledBackRow(t) {
  log.debug("Entering rolledBackRow().");
  const scope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  const audit = require('../common/audit');
  const store = realms.map({ persist: 'test.p6.outbox' });
  const name = 'D an operation ' + Date.now();
  const rowsOf = function (what) {
    return audit.list().filter(function (row) {
      return row.action === 'persistence.unit-rolled-back' &&
        String(row.target) === what;
    });
  };
  const wrote = scope.begin(name, null);
  scope.run(wrote, function () {
    store.set('d-1', { v: 1 });
  });
  scope.end(wrote, 'abort', 'the test failed it');
  await settle();
  const rows = rowsOf(name);
  t.check(rows.length === 1 && rows[0].outcome === 'error' &&
          JSON.stringify(rows[0]).indexOf('the test failed it') >= 0,
          'D. a rolled-back unit that wrote records one ' +
          'persistence.unit-rolled-back row, with its reason',
          JSON.stringify(rows.map(function (row) {
            return { outcome: row.outcome, code: row.errorCode };
          })));
  const quiet = scope.begin(name + ' quiet', null);
  scope.end(quiet, 'abort', 'nothing written');
  await settle();
  t.equal(rowsOf(name + ' quiet').length, 0,
          'D. and one that wrote nothing records none');
  log.debug("Leaving rolledBackRow().");
}

async function raced(t) {
  log.debug("Entering raced().");
  const scope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  const { OutboundDelivery } = require('../oauth-oidc/outbound_delivery');
  const queue = countingQueue(OutboundDelivery, realms);
  const N = 20;
  let release = null;
  const gate = new Promise(function (resolve) {
    release = resolve;
  });
  const runs = [];
  for (let i = 0; i < N; i += 1) {
    runs.push((async function () {
      const u = scope.begin('E ' + i, null);
      await gate;
      await scope.run(u, async function () {
        queue.dispatch([{ id: 'e-' + i, state: 'pending' }]);
        await settle();
      });
      scope.end(u, i % 2 === 0 ? 'commit' : 'abort', 'the test');
    })());
  }
  release();
  await Promise.all(runs);
  await settle();
  const sent = queue.attempted.slice().sort();
  const wanted = [];
  for (let i = 0; i < N; i += 2) {
    wanted.push('e-' + i);
  }
  t.equal(sent.join(','), wanted.sort().join(','),
          'E. of twenty units raced, exactly the ten committed ones\' ' +
          'deliveries were attempted, once each');
  log.debug("Leaving raced().");
}

async function run(t) {
  log.debug("Entering run().");
  await deliveries(t);
  await scimSweep(t);
  setPushes(t);
  await rolledBackRow(t);
  await raced(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_outbox',
  describe: 'what an operation sends leaves only once it commits (#1590 ' +
            'P6): outbound deliveries, the SCIM sweep and SET pushes wait ' +
            'for the commit and never leave for a rollback, and a rolled-' +
            'back operation that wrote is recorded once in the audit log',
  run: run
};

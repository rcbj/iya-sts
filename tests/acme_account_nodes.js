// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: acme_account_nodes.js
//
// ===========================================================================
// WHAT TWO NODES CHANGE ON ONE ACME ACCOUNT ALL STANDS (#1590).
//
// An account's row is written by every order, by a key change, by a change of
// contacts and by a deactivation, so two nodes' copies of it are merged
// (`AcmeStore.mergeAccounts()`).
//
//   A  the merge: the same from either side, settled after one, a
//      deactivation final, the later key and contacts, both copies' orders
//      within the cap, and accounts written before the change
//   B  an order here, behind a deactivation, a key change or new contacts
//      at the other node, in the store and here
//   C  a deactivation here, when a node on an older build writes its own
//      whole copy over it
//   D  the index from a key to its account names the account's own key only
//   F  a deactivation that arrives while an operation here is open, which is
//      then rolled back
//   G  one account key or External Account Binding key, one account
//   E  CONCURRENCY: twenty accounts ordering here while the other node
//      deactivates every one
//
// What one process does while a request waits is `acme_protocol.js`'s; the
// same over HTTP at two nodes needs a database.
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'acme_account_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'acme.accounts';
const ASSERTIONS = 15;

function text(row) {
  log.debug("Entering text().");
  log.debug("Leaving text().");
  return JSON.stringify(Object.entries(row).sort());
}

function sectionA(t, merge) {
  log.debug("Entering sectionA().");
  const row = function (fields) {
    return Object.assign({ id: 'a', status: 'valid', contact: [], jwk: 'k1',
                           thumbprint: 't1', createdAt: '2026-01-01',
                           orderIds: ['o1', 'o2'] }, fields);
  };
  const copies = [row({}), row({ orderIds: ['o1', 'o2', 'o3'] }),
    row({ orderIds: ['o1', 'o2', 'o4'] }),
    row({ status: 'deactivated', deactivatedAt: '2026-02-01' }),
    row({ status: 'deactivated', deactivatedAt: '2026-02-02' }),
    // The clock of the node that made the second change is behind.
    row({ jwk: 'k2', thumbprint: 't2', keyGen: 1, rekeyedAt: '2026-03-02' }),
    row({ jwk: 'k3', thumbprint: 't3', keyGen: 2, rekeyedAt: '2026-03-01' }),
    row({ jwk: 'k4', thumbprint: 't4', keyGen: 1, rekeyedAt: '2026-03-02' }),
    row({ contact: ['mailto:a@x.test'], contactGen: 1 }),
    row({ contact: ['mailto:b@x.test'], contactGen: 1 }),
    row({ createdAt: '2026-01-02', termsOfServiceAgreed: true }),
    row({ jwk: 'k5', thumbprint: 't5', rekeyedAt: '2026-03-03' }),
    // One key, opened at two nodes in one millisecond with two binding keys.
    row({ eabKid: 'eab-x', entry: { kind: 'person', id: 'x' } }),
    row({ eabKid: 'eab-y', entry: { kind: 'person', id: 'y' } })];
  const bad = [];
  copies.forEach(function (a, i) {
    copies.forEach(function (b, j) {
      const ab = merge(a, b);
      const ended = a.status !== 'valid' || b.status !== 'valid';
      if (text(merge(b, a)) !== text(ab) || text(merge(ab, a)) !== text(ab) ||
          text(merge(b, ab)) !== text(ab) ||
          (ab.status === 'valid') === ended || ab === a || ab === b) {
        bad.push(i + '/' + j);
      }
    });
  });
  t.check(!bad.length, 'A. the merge is the same from either side, settled ' +
          'after one, and a deactivation is never undone', bad.join(' '));
  const keyed = merge(copies[5], copies[6]);
  const both = merge(copies[8], copies[6]);
  t.equal([keyed.thumbprint, keyed.jwk, both.thumbprint, both.contact[0]]
    .join(' '), 't3 k3 t3 mailto:a@x.test',
          'A. the key set last stands with its thumbprint, whatever the ' +
          'clocks say, beside another node\'s contacts');
  // Before this change a row counted no change.
  const old = merge(row({ contact: ['mailto:old@x.test'] }), copies[3]);
  t.check(old.status === 'deactivated' && old.thumbprint === 't1',
          'A. an account written before the change keeps its key, and its ' +
          'deactivation');
  const ids = function (from, to) {
    return Array.from({ length: to - from }, function (_, i) {
      return 'o' + (from + i);
    });
  };
  const full = merge(row({ orderIds: ids(0, 1000) }),
                     row({ orderIds: ids(1, 1001) })).orderIds;
  t.check(full.length === 1000 && full[0] === 'o1' && full[999] === 'o1000',
          'A. both copies\' orders, the oldest dropped at the cap',
          full.length + ' ' + full[0] + ' ' + full[999]);
  log.debug("Leaving sectionA().");
}

async function body(t, node) {
  log.debug("Entering body().");
  const store = require('../acme/acme_store');
  sectionA(t, store.mergeAccounts);
  let made = 0;
  const account = async function () {
    made += 1;
    const one = store.createAccount({ jwk: { n: made },
                                      thumbprint: 'thumb-' + made });
    await node.minted.flush();
    return one;
  };
  const order = function (one) {
    return store.createOrder(one, { expires: '2099-01-01T00:00:00Z' }).id;
  };
  // What the other node commits over the row as it is stored.
  const there = function (id, fields) {
    node.write(HANDLE, id, Object.assign(node.stored(HANDLE, id), fields));
  };

  // B.
  const ended = await account();
  there(ended.id, { status: 'deactivated', deactivatedAt: '2026-12-01' });
  const placed = order(ended);
  await node.minted.flush();
  const kept = node.stored(HANDLE, ended.id);
  t.equal([kept.status, kept.orderIds.join(), store.getAccount(ended.id)
    .status].join(' '), 'deactivated ' + placed + ' deactivated',
          'B. an order here does not undo a deactivation at the other node, ' +
          'in the store or here');
  const keyed = await account();
  there(keyed.id, { jwk: { n: 'new' }, thumbprint: 'thumb-new',
                    keyGen: 1, rekeyedAt: '2026-12-01' });
  order(keyed);
  await node.minted.flush();
  t.equal([node.stored(HANDLE, keyed.id).thumbprint,
           store.getAccount(keyed.id).jwk.n].join(' '), 'thumb-new new',
          'B. nor a key change');
  t.check(store.accountByThumbprint(keyed.thumbprint) === null,
          'D. and the replaced key finds no account, while the index still ' +
          'names one');
  const told = await account();
  there(told.id, { contact: ['mailto:n@x.test'], contactGen: 1 });
  order(told);
  await node.minted.flush();
  t.equal(node.stored(HANDLE, told.id).contact[0], 'mailto:n@x.test',
          'B. nor new contacts');

  // C. The older build's copy has none of it, and arrives whole.
  const here = await account();
  const before = node.stored(HANDLE, here.id);
  store.deactivateAccount(here);
  await node.minted.flush();
  node.write(HANDLE, here.id,
             Object.assign({}, before, { orderIds: ['theirs'] }));
  await node.arrives(HANDLE, here.id);
  const held = store.getAccount(here.id);
  t.equal(held.status + ' ' + held.orderIds.join(), 'deactivated theirs',
          'C. an older build\'s whole copy does not undo a deactivation ' +
          'here, and its order is kept');
  order(here);
  await node.minted.flush();
  t.equal(node.stored(HANDLE, here.id).status, 'deactivated',
          'C. and the next change here puts the deactivation back in the ' +
          'store');

  // D.
  const mine = await account();
  const next = store.rekeyAccount(mine, { n: 'k2' }, 'thumb-k2');
  t.check(store.accountByThumbprint('thumb-k2').id === mine.id &&
          store.accountByThumbprint(mine.thumbprint) === null &&
          next.thumbprint === 'thumb-k2' && mine.thumbprint !== 'thumb-k2',
          'D. a new key finds the account and the old one does not, and the ' +
          'copy a caller held is not edited');
  store.deactivateAccount(mine);
  t.equal([store.getAccount(mine.id).thumbprint, store.getAccount(mine.id)
    .status].join(' '), 'thumb-k2 deactivated',
          'D. a change made from a copy read before another keeps the other');

  // F.
  const scope = require('../persistence/write_scope');
  const rolled = await account();
  const unit = scope.begin('an order that fails', null);
  scope.run(unit, function () {
    order(rolled);
  });
  there(rolled.id, { status: 'deactivated', deactivatedAt: '2026-12-01' });
  await node.arrives(HANDLE, rolled.id);
  scope.end(unit, 'abort', 'the test');
  const undone = store.getAccount(rolled.id);
  t.equal(undone.status + ' ' + undone.orderIds.length, 'deactivated 0',
          'F. a deactivation that arrived stands when an operation here that ' +
          'had changed the account is rolled back, before any save');

  // G.
  const opened = store.createAccount({ jwk: { n: 'e' }, thumbprint: 'thumb-e',
                                       eabKid: 'eab-1' });
  const twin = store.createAccount({ jwk: { n: 'e' }, thumbprint: 'thumb-e',
                                     eabKid: 'eab-1' });
  store.rekeyAccount(twin, { n: 'e2' }, 'thumb-e2');
  t.check(opened.id === twin.id && store.accountOfEab('eab-1').thumbprint ===
            'thumb-e2' && store.accountOfEab('eab-2') === null &&
          store.accountOpenedBy('thumb-e').id === opened.id &&
          store.accountOpenedBy('thumb-e2') === null,
          'G. one account key opens one account at every node, found by that ' +
          'key or its binding whatever key it has now');

  // E.
  const many = [];
  for (let i = 0; i < 20; i += 1) {
    many.push(await account());
  }
  await Promise.all(many.map(async function (one, i) {
    await new Promise(function (resolve) { setTimeout(resolve, i % 5); });
    order(one);
    const flushed = i % 2 ? node.minted.flush() : null;
    there(one.id, { status: 'deactivated', deactivatedAt: '2026-12-01' });
    order(one);
    await flushed;
    await (i % 4 ? node.minted.flush() : node.arrives(HANDLE, one.id));
  }));
  await node.minted.flush();
  const lost = many.filter(function (one) {
    return node.stored(HANDLE, one.id).status !== 'deactivated' ||
           store.getAccount(one.id).status !== 'deactivated' ||
           store.getAccount(one.id).orderIds.length !== 2;
  });
  t.check(!lost.length, 'E. of twenty at once, no deactivation and no order ' +
          'is lost', lost.length + ' lost');
  log.debug("Leaving body().");
}

function run(t) {
  log.debug("Entering run().");
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug("Leaving run().");
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'acme_account_nodes',
  describe: 'what two nodes change on one ACME account all stands (#1590)',
  run: run
};

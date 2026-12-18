// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cluster_key_pki_agreement.js
//
// ===========================================================================
// SIGNING KEYS AND THE CERTIFICATE AUTHORITY, AGREED BETWEEN NODES
// (2026-09-14, #46 section 1).
//
// Issue #46's worst section, and each assertion below is one of its bullets:
//
//   * two nodes cold-starting against an empty store end with ONE key set,
//     and the one that lost adopts the winner rather than overwriting it;
//   * a realm's keys another node wrote — gained members, a rotation — reach a
//     node that did not write them;
//   * two nodes ensuring the Root and a branch at once build ONE of each;
//   * a revocation, or an issued serial, recorded on one node is not thrown
//     out of the store by another node's save of an older copy, a released
//     hold stays released, a CA tier is first writer wins;
//   * a CRL number only goes up across nodes whose clocks disagree;
//   * and, with the cluster off (#704), a key-set row another process
//     re-sealed under a new data key reaches this one before the old key
//     is destroyed.
//
// ---------------------------------------------------------------------------
// HOW TWO "NODES" LIVE IN ONE PROCESS. A node's state is module state —
// `keystore.js`'s maps, `pki.js`'s queue — so a node here is a FRESH INSTANCE
// of those modules, required with their cache entries removed and the
// originals put back, so nothing else in `tests/run.js`'s one process sees
// them. Both instances talk to ONE stub store that behaves like the postgres
// driver where it matters: `mergeKeys()` holds a per-row lock across the
// caller's decision, and a small delay inside it is what lets two writes be
// in flight together, which is the whole of the race.
//
// The claims under `pki.js`'s build are `cluster/cluster_claims.js`'s memory
// store, which is the same instance for both "nodes" — exactly as the
// postgres table is the same table for two containers.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');

const crypto = require('../common/crypto');
const sealedRows = require('./tools/sealed_rows');
const pkiMerge = require('../common/pki_merge');

const log = require('bunyan').createLogger({
  name: 'cluster_key_pki_agreement', level: process.env.LOG_LEVEL || 'info' });

const COMMON = path.join(__dirname, '..', 'common');

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// A fresh copy of each named module under `common/`, with the cached
// originals restored afterwards. Required in the order given, so a later name
// requiring an earlier one gets the fresh copy.
//
// AND THE PROCESS'S OWN ROLLBACK OF A CERTIFICATE AUTHORITY IS LEFT ALONE
// (2026-12-17). `pki.js` installs `writeScope.setApplier('p', undoPkiRow)`
// when it loads, so every fresh copy made here replaced the process's one
// with its own — which restores rows into the fresh copy's keystore. Every
// later file in the same process (`run.js` runs them in one) then rolled a
// unit back into a keystore nobody reads: `tests/unit_pki_atomicity.js`
// failed its checks 1, 3 and 6 after this file, and passed alone. A fresh
// node here never rolls a unit back, so its applier is not installed.
function freshNode(names) {
  log.debug("Entering freshNode().");
  const saved = {};
  const out = {};
  const writeScope = require('../persistence/write_scope');
  const setApplier = writeScope.setApplier;
  names.forEach(function (name) {
    const file = require.resolve(path.join(COMMON, name));
    saved[file] = require.cache[file];
    delete require.cache[file];
  });
  writeScope.setApplier = function (kind) {
    log.debug("Entering the held setApplier(). " + kind);
    log.debug("Leaving the held setApplier(). Not installed.");
  };
  try {
    names.forEach(function (name) {
      out[name] = require(path.join(COMMON, name));
    });
  } finally {
    writeScope.setApplier = setApplier;
  }
  Object.keys(saved).forEach(function (file) {
    if (saved[file]) {
      require.cache[file] = saved[file];
    } else {
      delete require.cache[file];
    }
  });
  log.debug("Leaving freshNode().");
  return out;
}

// THE STORE BOTH NODES SHARE. `mergeKeys()` serialises per row and waits
// `delayMs` holding the "lock", which is what a SELECT … FOR UPDATE does to a
// second transaction.
const STORES = [];

function sharedStore(delayMs) {
  log.debug("Entering sharedStore().");
  const rows = new Map();
  const locks = new Map();
  const adopted = [];
  log.debug("Leaving sharedStore().");
  const made = {
    rows: rows,
    adopted: adopted,
    loadKeys: function () {
      log.debug("Entering loadKeys().");
      log.debug("Leaving loadKeys().");
      return Promise.resolve(Array.from(rows.entries()).map(function (pair) {
        return { realm: pair[0], material: pair[1] };
      }));
    },
    saveKeys: function (realm, material) {
      log.debug("Entering saveKeys().");
      rows.set(realm, material);
      log.debug("Leaving saveKeys().");
      return Promise.resolve();
    },
    deleteKeys: function (realm) {
      log.debug("Entering deleteKeys().");
      rows.delete(realm);
      log.debug("Leaving deleteKeys().");
      return Promise.resolve();
    },
    loadKey: function (realm) {
      log.debug("Entering loadKey().");
      log.debug("Leaving loadKey().");
      return Promise.resolve(rows.has(realm) ? rows.get(realm) : null);
    },
    mergeKeys: function (realm, cipher, merge) {
      log.debug("Entering mergeKeys().");
      const ahead = locks.get(realm) || Promise.resolve();
      const run = ahead.then(function () {
        return sleep(delayMs);
      }).then(function () {
        const current = rows.has(realm) ? rows.get(realm) : null;
        const next = merge(current);
        if (!next || next === current) {
          return { written: false, inserted: false, material: current };
        }
        rows.set(realm, next);
        return { written: true, inserted: current === null, material: next };
      });
      locks.set(realm, run.then(function () { return null; }, function (e) {
        log.debug("Caught in mergeKeys(): " + ((e && e.message) || e));
        return null;
      }));
      log.debug("Leaving mergeKeys().");
      return run;
    },
    hierarchyAdopted: function (scopeId) {
      log.debug("Entering hierarchyAdopted().");
      adopted.push(scopeId);
      log.debug("Leaving hierarchyAdopted().");
    }
  };
  STORES.push(made);
  return made;
}

// Something shaped like a serialised key set, as far as the keystore's write
// path reads one: the certificate that names it, and its lazily made members.
function keySet(label, extra) {
  log.debug("Entering keySet().");
  log.debug("Leaving keySet().");
  return Object.assign({
    createdAt: Date.now(),
    privateKeyPem: 'private-' + label,
    certPem: 'cert-' + label,
    certB64: 'b64-' + label + '-' + nodeCrypto.randomBytes(4).toString('hex'),
    extraKeys: [],
    pqKeys: []
  }, extra || {});
}

function opened(kek, cipher) {
  log.debug("Entering opened().");
  log.debug("Leaving opened().");
  return JSON.parse(sealedRows.openRowIn(STORES, kek, cipher));
}

async function startNode(store, spies) {
  log.debug("Entering startNode().");
  const node = freshNode(['keystore']);
  const keystore = node.keystore;
  keystore.setStore(store);
  keystore.onAdopt(function (realmId) {
    spies.adopted.push(realmId);
  });
  keystore.setKeyPublisher(function (realmId, blob, options) {
    spies.published.push({ realm: realmId, certB64: blob.certB64,
                           confirmed: !!(options && options.confirmed) });
  });
  await keystore.start();
  log.debug("Leaving startNode().");
  return keystore;
}

async function offSection(t, kek) {
  log.debug("Entering offSection().");
  t.log.info('=== 0. cluster.mode=off keeps a single node\'s upsert ===');
  process.env.STS_CLUSTER_MODE = 'off';
  try {
    const store = sharedStore(5);
    const a = await startNode(store, { adopted: [], published: [] });
    const b = await startNode(store, { adopted: [], published: [] });
    t.equal(a.arbitrates(), false,
            'the store is not asked to arbitrate when the operator said this ' +
            'is one container');
    const setA = keySet('off-a');
    const setB = keySet('off-b');
    a.remember('probe', setA);
    b.remember('probe', setB);
    await Promise.all([a.settleAll(), b.settleAll()]);
    t.check(a.storedFor('probe').certB64 !== b.storedFor('probe').certB64,
            'THE CONTROL: two instances with the cluster off still hold two ' +
            'key sets, so what the sections below measure is the cluster ' +
            'path and not something that was always true');
    t.equal(opened(kek, store.rows.get('probe')).certB64, setB.certB64,
            'and the later upsert owns the row, as it always did');
    // BUT A CERTIFICATE AUTHORITY ROW IS MERGED HERE TOO (2026-09-28): the
    // processes of one container are its writers exactly as nodes are, and
    // an upsert lost an enrolled certificate's issued record in single-node
    // (`sts_scep_sscep`), so its renewal superseded nothing.
    t.check(a.mergesPkiRows() && b.mergesPkiRows(),
            'with the cluster off a certificate authority row is still merged');
    const future = new Date(Date.now() + 86400000).toISOString();
    const seed = { version: 2, scope: 'solo',
                   intermediate: { serialHex: '01', certificatePem: 'I1' },
                   issuing: { scep: { serialHex: '02', certificatePem: 'S1' } },
                   revoked: {}, crlNumbers: {}, issuedKeyPairs: [] };
    store.rows.set('pki:solo', sealedRows.sealRowIn(store, kek, 'solo',
    'pki-hierarchy', JSON.stringify(seed)));
    const c = await startNode(store, { adopted: [], published: [] });
    const d = await startNode(store, { adopted: [], published: [] });
    const rowC = JSON.parse(JSON.stringify(c.pkiFor('solo')));
    rowC.issuedKeyPairs.push({ serialHex: '7d', useCase: 'scep',
                               notAfter: future });
    const rowD = JSON.parse(JSON.stringify(d.pkiFor('solo')));
    rowD.issuedKeyPairs.push({ serialHex: 'e1', useCase: 'jose',
                               notAfter: future });
    c.attachPki('solo', rowC);
    d.attachPki('solo', rowD);
    await Promise.all([c.settleAll(), d.settleAll()]);
    const solo = opened(kek, store.rows.get('pki:solo'));
    t.check(['7d', 'e1'].every(function (serial) {
      return solo.issuedKeyPairs.some(function (one) {
        return one.serialHex === serial;
      });
    }), 'two processes of one container saving one CA row keep BOTH issued ' +
        'records', solo.issuedKeyPairs);
  } finally {
    process.env.STS_CLUSTER_MODE = 'active-active';
  }
  log.debug("Leaving offSection().");
}

// 0b. A RE-SEALED KEY-SET ROW REACHES THE OTHER PROCESS WITH THE CLUSTER OFF
// (#704). `keys.data-key-reencrypt` re-seals the rows the RUNNING process
// holds (`resealOwnRows()`) and writes them; until #704 a process where the
// store does not arbitrate never read a key row, so its copy stayed under the
// superseded data key and, once the pass destroyed that key, it could no
// longer open its signing keys. Here A is the process that runs the pass and
// B any other (a request worker, or the front when a worker ran it), and the
// last step is what B's purge of its plaintext would meet in service.
async function resealSection(t) {
  log.debug("Entering resealSection().");
  t.log.info('=== 0b. cluster.mode=off: a re-sealed key row reaches every ' +
             'process (#704) ===');
  process.env.STS_CLUSTER_MODE = 'off';
  const savedLead = process.env.STS_KEYS_DATA_KEY_ACTIVATION_LEAD_SECONDS;
  process.env.STS_KEYS_DATA_KEY_ACTIVATION_LEAD_SECONDS = '0';
  try {
    const store = sharedStore(1);
    const a = await startNode(store, { adopted: [], published: [] });
    const set = keySet('resealed');
    a.remember('reseal', set);
    await a.settleAll();
    const b = await startNode(store, { adopted: [], published: [] });
    t.check(!b.arbitrates() &&
            b.storedFor('reseal').certB64 === set.certB64,
            'B started after A and holds the same set, sealed as the row is');
    const before = store.rows.get('reseal');
    const oldDek = crypto.dekIdOf(before);
    const turned = a.rotateDeks({ reason: 'test' });
    t.check(turned.ok && turned.rotated.length >= 1,
            'A rotates its data keys', JSON.stringify(turned));
    await a.settleDeks();
    t.check(a.resealOwnRows() >= 1, 'A re-seals the key-set row it holds');
    await a.settleAll();
    const after = store.rows.get('reseal');
    t.check(after !== before && crypto.dekIdOf(after) !== oldDek,
            'and the row in the store now names the new data key');
    const applied = await b.applyStoredChange('reseal');
    t.check(applied && applied.resealed === true && !applied.adopted,
            'B, applying the change row, takes the re-sealed row: the same ' +
            'set, so nothing is adopted between sets',
            JSON.stringify(applied));
    t.equal(a.destroyDeks([oldDek]), 1,
            'the superseded key is destroyed, as the pass does at a count ' +
            'of zero');
    await a.settleAll();
    await b.refreshDekRows();
    b.purgeFor('reseal');
    const opened = b.storedFor('reseal');
    t.check(!!opened && opened.certB64 === set.certB64,
            'AND B STILL OPENS ITS SIGNING KEYS once its plaintext is purged ' +
            '— before #704 its copy was under the destroyed key, and every ' +
            'signature in that process threw until it restarted');
    // A DIFFERENT set is still not adopted with the cluster off: that is the
    // pool's key channel's to decide (offSection, above).
    a.remember('reseal', keySet('another'));
    await a.settleAll();
    const other = await b.applyStoredChange('reseal');
    t.check(!other.adopted && !other.resealed &&
            b.storedFor('reseal').certB64 === set.certB64,
            'a row holding ANOTHER set is not taken where the store does ' +
            'not arbitrate', JSON.stringify(other));
  } finally {
    process.env.STS_CLUSTER_MODE = 'active-active';
    if (savedLead === undefined) {
      delete process.env.STS_KEYS_DATA_KEY_ACTIVATION_LEAD_SECONDS;
    } else {
      process.env.STS_KEYS_DATA_KEY_ACTIVATION_LEAD_SECONDS = savedLead;
    }
  }
  log.debug("Leaving resealSection().");
}

async function keysSection(t, kek) {
  log.debug("Entering keysSection().");
  t.log.info('=== 1. a cold start of two nodes ends with ONE key set ===');
  const store = sharedStore(20);
  const spiesA = { adopted: [], published: [] };
  const spiesB = { adopted: [], published: [] };
  const a = await startNode(store, spiesA);
  const b = await startNode(store, spiesB);
  t.check(a !== b && a.arbitrates() && b.arbitrates(),
          'two keystore instances, both on a store that can arbitrate');

  const setA = keySet('a');
  const setB = keySet('b');
  // BOTH GENERATE BEFORE EITHER WRITE LANDS — the cold start.
  a.remember('probe', setA);
  b.remember('probe', setB);
  const outcomes = await Promise.all([a.settleAll(), b.settleAll()]);
  const stored = opened(kek, store.rows.get('probe'));
  t.equal(stored.certB64, setA.certB64,
          'THE FIRST WRITER\'S SET IS THE ROW — the second write did not ' +
          'overwrite it, which is what the old upsert did');
  t.equal(a.storedFor('probe').certB64, setA.certB64,
          'node A holds its own set');
  t.equal(b.storedFor('probe').certB64, setA.certB64,
          'AND NODE B, WHICH GENERATED A DIFFERENT ONE, NOW HOLDS A\'S — ' +
          'one JWKS for the cluster rather than one per node');
  t.check(spiesB.adopted.indexOf('probe') >= 0,
          'node B dropped the key set it had cached, or it would go on ' +
          'signing with the one it adopted away from', spiesB.adopted);
  t.check(spiesB.published.some(function (one) {
    return one.confirmed && one.certB64 === setA.certB64;
  }), 'and offered the winner to its own container marked CONFIRMED, so the ' +
      'request pool adopts it instead of arbitrating it away',
          spiesB.published);
  t.check(!spiesA.adopted.length,
          'node A adopted nothing: it won', spiesA.adopted);
  t.check((outcomes[1] || []).some(function (one) {
    return one && one.outcome === 'lost' && one.adopted;
  }), 'node B\'s write reports that it lost and adopted', outcomes[1]);

  t.log.info('=== 2. members made later JOIN the set on every node ===');
  const pq = [{ alg: 'ML-DSA-44', privateKey: 'cHE=',
                publicJwk: { kid: 'pq' } }];
  b.remember('probe', Object.assign({}, setA, { pqKeys: pq }));
  await b.settleAll();
  t.equal((opened(kek, store.rows.get('probe')).pqKeys || []).length, 1,
          'a member one node made for the SAME set is written into the row');
  const applied = await a.applyStoredChange('probe');
  t.check(applied.adopted && (a.storedFor('probe').pqKeys || []).length === 1,
          'and node A, applying the change row, holds it', applied);
  // A late, POORER offer — node A's cached set without the member — must not
  // take it back out.
  a.remember('probe', setA);
  await a.settleAll();
  t.equal((opened(kek, store.rows.get('probe')).pqKeys || []).length, 1,
          'an offer lacking a member the row has does not remove it');
  t.equal((a.storedFor('probe').pqKeys || []).length, 1,
          'and the node that offered it keeps the richer set');

  t.log.info('=== 3. a rotation reaches the node that did not rotate ===');
  spiesB.adopted.length = 0;
  await b.applyStoredChange('probe');
  const rotated = await a.rotate('probe');
  t.equal(rotated.ok, true, 'node A rotates');
  t.check(!store.rows.has('probe'), 'the row is gone');
  const removal = await b.applyStoredChange('probe');
  t.check(removal.adopted && removal.removed && !b.storedFor('probe'),
          'NODE B DROPS THE ROTATED KEYS when the change reaches it, where ' +
          'applyKeysChange() used to log and keep them', removal);
  t.check(spiesB.adopted.indexOf('probe') >= 0,
          'and its cached key set with them');
  const next = keySet('after-rotation');
  b.remember('probe', next);
  await b.settleAll();
  await a.applyStoredChange('probe');
  t.equal(a.storedFor('probe').certB64, next.certB64,
          'the set the next node made is the one node A adopts');

  t.log.info('=== 4. a realm created on A and first used on B ===');
  a.remember('runtime', keySet('made-on-a'));
  await a.settleAll();
  b.remember('runtime', keySet('made-on-b'));
  await b.settleAll();
  t.equal(b.storedFor('runtime').certB64,
          a.storedFor('runtime').certB64,
          'B generated on first use, found A\'s set under the lock, and ' +
          'adopted it instead of overwriting A\'s row');

  t.log.info('=== 5. a write in flight is not adopted underneath ===');
  const inFlight = keySet('in-flight');
  b.remember('inflight', inFlight);
  // It waits for the write rather than answering `pending` (section 14 says
  // why), and what it then finds is the set it wrote: nothing is adopted
  // underneath this node's own change.
  const deferred = await b.applyStoredChange('inflight');
  t.check(!deferred.adopted &&
          b.storedFor('inflight').certB64 === inFlight.certB64,
          'applying a change while this node\'s own write is queued ' +
          'defers to that write, whose merge decides against the same row',
          deferred);
  await b.settleAll();
  log.debug("Leaving keysSection().");
}

// TWO NODES MINT ONE SET'S NEXT KEY AT ONCE (#1392). Every set is now made
// with a next key for each unit, wherever it is first made or a unit is
// added lazily, so two nodes can each write generation N+1 of the same set.
// `replaceKeySet()` installed and published each node's own next key before
// the store chose, and each node certified its own; the loser then adopted
// the winner's and left a certificate over a key nobody holds. The mint
// offers its generation through `keystore.proposeKeySet()` instead: the
// store chooses first, and only what it took is published. The control
// shows the old door publishing both.
function withNext(base, kid) {
  log.debug("Entering withNext().");
  log.debug("Leaving withNext().");
  return Object.assign({}, base, {
    generations: { generation: 1, rotated: {}, parentCerts: [],
                   standby: [{ unit: 'jose:RS256', role: 'next', kid: kid,
                               kind: 'rsa', alg: 'RS256',
                               privateKeyPem: 'private-' + kid,
                               createdAt: Date.now() }] } });
}

function nextKidIn(blob) {
  log.debug("Entering nextKidIn().");
  const one = ((blob && blob.generations && blob.generations.standby) || [])
    .filter(function (row) {
      return row.role === 'next';
    })[0];
  log.debug("Leaving nextKidIn().");
  return one ? one.kid : null;
}

async function mintRaceSection(t, kek) {
  log.debug("Entering mintRaceSection().");
  t.log.info('=== 5c. two nodes mint one set\'s next key at once ' +
             '(#1392) ===');
  const race = async function (realm, offer) {
    const store = sharedStore(5);
    const spiesA = { adopted: [], published: [] };
    const spiesB = { adopted: [], published: [] };
    const a = await startNode(store, spiesA);
    const base = keySet('mint-' + realm);
    a.remember(realm, base);
    await a.settleAll();
    const b = await startNode(store, spiesB);
    await b.applyStoredChange(realm);
    const publishedA = [];
    const publishedB = [];
    a.setKeyPublisher(function (realmId, blob) {
      publishedA.push(nextKidIn(blob));
    });
    b.setKeyPublisher(function (realmId, blob) {
      publishedB.push(nextKidIn(blob));
    });
    const answers = await Promise.all([
      offer(a, realm, withNext(base, 'next-a')),
      offer(b, realm, withNext(base, 'next-b'))]);
    await Promise.all([a.settleAll(), b.settleAll()]);
    const row = opened(kek, store.rows.get(realm));
    return { a: a, b: b, answers: answers, row: row,
             heldA: nextKidIn(a.sharedBlobFor(realm)),
             heldB: nextKidIn(b.sharedBlobFor(realm)),
             publishedA: publishedA, publishedB: publishedB };
  };
  // THE CONTROL: the old door publishes each node's own next key.
  const old = await race('mint-old', function (node, realm, blob) {
    return Promise.resolve(node.replaceKeySet(realm, blob, 'a next key'));
  });
  t.check(old.publishedA.indexOf('next-a') >= 0 &&
          old.publishedB.indexOf('next-b') >= 0,
          'THE CONTROL: through replaceKeySet() each node publishes a next ' +
          'key of its own before the store has chosen',
          JSON.stringify({ a: old.publishedA, b: old.publishedB }));
  const agreed = await race('mint-agreed', function (node, realm, blob) {
    return node.proposeKeySet(realm, blob, 'a next key');
  });
  const won = agreed.answers.filter(function (one) {
    return one && one.ok;
  });
  const lost = agreed.answers.filter(function (one) {
    return one && !one.ok && one.reason === 'lost' && one.adopted;
  });
  t.check(won.length === 1 && lost.length === 1,
          'two nodes offering generation 1 of one set at once: one is ' +
          'taken, the other loses and adopts', JSON.stringify(agreed.answers));
  const winner = agreed.answers[0].ok ? 'next-a' : 'next-b';
  const loser = winner === 'next-a' ? 'next-b' : 'next-a';
  t.check(nextKidIn(agreed.row) === winner && agreed.heldA === winner &&
          agreed.heldB === winner,
          'the row and both nodes hold the winner\'s next key',
          JSON.stringify({ row: nextKidIn(agreed.row), a: agreed.heldA,
                           b: agreed.heldB }));
  t.check(agreed.publishedA.concat(agreed.publishedB).indexOf(loser) < 0,
          'AND THE LOSER\'S NEXT KEY WAS NEVER PUBLISHED, by either node: ' +
          'so nothing certified it either (helpers.js certifies only what ' +
          'proposeKeySet() took)',
          JSON.stringify({ a: agreed.publishedA, b: agreed.publishedB }));
  log.debug("Leaving mintRaceSection().");
}

// A REVOKED SIGNER WITHDRAWN ON ONE NODE IS WITHDRAWN ON EVERY NODE (#1392,
// rcbj's D4). A keyCompromise revoke ends a retired key's grace in a new
// generation (`helpers.endRetiredGrace()`), offered through
// `proposeKeySet()`. The node that did not see it adopts it from the row, and
// a node still holding the older generation cannot offer the key back.
function withRetired(base, generation, until, reason) {
  log.debug("Entering withRetired().");
  log.debug("Leaving withRetired().");
  return Object.assign({}, base, {
    generations: { generation: generation, rotated: {}, parentCerts: [],
                   standby: [{ unit: 'jose:RS256', role: 'retired',
                               kid: 'retired-1', kind: 'rsa', alg: 'RS256',
                               privateKeyPem: 'private-retired-1',
                               createdAt: Date.now() - 1000,
                               retiredAt: Date.now() - 1000,
                               retiredUntil: until, reason: reason }] } });
}

async function withdrawalSection(t, kek) {
  log.debug("Entering withdrawalSection().");
  t.log.info('=== 5g. a revoked signer withdrawn on one node is withdrawn ' +
             'on both (#1392, D4) ===');
  const realm = 'withdrawn';
  const store = sharedStore(5);
  const a = await startNode(store, { adopted: [], published: [] });
  const base = keySet('withdrawn');
  const later = Date.now() + 30 * 86400000;
  const graced = withRetired(base, 1, later, 'revoked');
  a.remember(realm, graced);
  await a.settleAll();
  const b = await startNode(store, { adopted: [], published: [] });
  await b.applyStoredChange(realm);
  const retiredIn = function (blob) {
    log.debug("Entering retiredIn().");
    const one = ((blob && blob.generations && blob.generations.standby) ||
                 []).filter(function (row) {
      return row.kid === 'retired-1';
    })[0];
    log.debug("Leaving retiredIn().");
    return one || null;
  };
  const now = Date.now();
  const taken = await a.proposeKeySet(realm,
    withRetired(base, 2, now, 'compromised'), 'the grace of retired-1 ended');
  const applied = await b.applyStoredChange(realm);
  const heldB = retiredIn(b.sharedBlobFor(realm));
  t.check(taken && taken.ok && applied && heldB &&
          Number(heldB.retiredUntil) <= now &&
          heldB.reason === 'compromised',
          'node B, which did not withdraw the key, holds it withdrawn once ' +
          'the change reaches it',
          JSON.stringify({ taken: taken, held: heldB }));
  // Node B offering what it held BEFORE (generation 1, still in grace) as
  // its own generation 2 loses to the row and adopts the withdrawal.
  const stale = await b.proposeKeySet(realm,
    withRetired(base, 2, later, 'revoked'), 'a stale offer');
  const row = retiredIn(opened(kek, store.rows.get(realm)));
  t.check(stale && !stale.ok && row && Number(row.retiredUntil) <= now &&
          Number(retiredIn(b.sharedBlobFor(realm)).retiredUntil) <= now,
          'and a node offering its older view of the same generation does ' +
          'not publish the withdrawn key again',
          JSON.stringify({ stale: stale, row: row }));
  log.debug("Leaving withdrawalSection().");
}

// TWO REQUEST WORKERS OF ONE NODE MINT ONE SET'S NEXT KEY AT ONCE (#1392's
// review). With `cluster.mode=off` no store arbitrates, and each worker's
// `replaceKeySet()` published its own next key marked confirmed, which the
// front process adopted whichever came second. Now a worker asks the front
// process first (`keystore.proposeKeySet()` through its proposer), and the
// front takes the first offer (`arbitrateProposal()`) and refuses a
// confirmed publish that would roll its set back (`rollsBack()`). Three
// keystores: one front, two workers whose proposer is the front.
async function workerMintSection(t, _kek) {
  log.debug("Entering workerMintSection().");
  t.log.info('=== 5d. two workers of one node mint one set\'s next key ' +
             '(#1392) ===');
  const before = process.env.STS_CLUSTER_MODE;
  process.env.STS_CLUSTER_MODE = 'off';
  try {
    const store = sharedStore(5);
    const front = await startNode(store, { adopted: [], published: [] });
    const workers = [];
    for (let i = 0; i < 2; i++) {
      workers.push(await startNode(store, { adopted: [], published: [] }));
    }
    t.check(!front.arbitrates() && !workers[0].arbitrates(),
            'precondition: no store arbitrates (cluster.mode=off)');
    const realm = 'worker-mint';
    const base = keySet('worker-mint');
    [front].concat(workers).forEach(function (one) {
      one.adoptShared(realm, base);
    });
    // THE CONTROL: the old door, each worker's own next key confirmed.
    const controlA = workers[0].replaceKeySet(realm,
      withNext(base, 'old-a'), 'a next key');
    const controlB = workers[1].replaceKeySet(realm,
      withNext(base, 'old-b'), 'a next key');
    t.check(controlA.ok && controlB.ok &&
            nextKidIn(workers[0].sharedBlobFor(realm)) !==
              nextKidIn(workers[1].sharedBlobFor(realm)),
            'THE CONTROL: through replaceKeySet() each worker installs a ' +
            'next key of its own',
            JSON.stringify([controlA, controlB]));
    [front].concat(workers).forEach(function (one) {
      one.adoptShared(realm, base);
    });
    const offered = [];
    workers.forEach(function (one) {
      one.setKeyProposer(function (realmId, blob) {
        offered.push(nextKidIn(blob));
        return Promise.resolve(front.arbitrateProposal(realmId, blob));
      });
    });
    const answers = await Promise.all([
      workers[0].proposeKeySet(realm, withNext(base, 'next-a'), 'a next key'),
      workers[1].proposeKeySet(realm, withNext(base, 'next-b'), 'a next key')
    ]);
    const won = answers.filter(function (one) {
      return one && one.ok;
    });
    const lost = answers.filter(function (one) {
      return one && !one.ok && one.reason === 'lost' && one.adopted;
    });
    t.check(offered.length === 2 && won.length === 1 && lost.length === 1,
            'both offers reach the front process; one is taken and the ' +
            'other loses and adopts', JSON.stringify({ offered: offered,
                                                       answers: answers }));
    const winner = answers[0].ok ? 'next-a' : 'next-b';
    const loser = winner === 'next-a' ? 'next-b' : 'next-a';
    t.check(nextKidIn(front.sharedBlobFor(realm)) === winner &&
            nextKidIn(workers[0].sharedBlobFor(realm)) === winner &&
            nextKidIn(workers[1].sharedBlobFor(realm)) === winner,
            'the front and both workers hold the winner\'s next key, and no ' +
            'process holds ' + loser);
    // NEVER BACKWARDS: a confirmed publish from an older copy (the base,
    // or a rival of the held generation) is refused by the front process.
    const held = front.sharedBlobFor(realm);
    t.check(front.rollsBack(held, base) &&
            front.rollsBack(held, withNext(base, loser)) &&
            !front.rollsBack(held, held) &&
            !front.rollsBack(held, Object.assign({}, withNext(base, 'two'), {
              generations: Object.assign({},
                withNext(base, 'two').generations, { generation: 2 }) })),
            'a lower or rival confirmed generation is refused by the front; ' +
            'the held set and a higher one are not');
    // A DECISION THAT ARRIVES AFTER THE WORKER STOPPED WAITING (#1392's
    // review). The front had taken the set and told every other worker; the
    // one that offered it hears only this answer, and dropping it left that
    // worker on a set no other process held.
    const settleKeysDecision =
      require('../common/request_worker').settleKeysDecision;
    const later = Object.assign({}, withNext(base, 'late'), {
      generations: Object.assign({}, withNext(base, 'late').generations,
        { generation: 2 }) });
    const lateWorker = await startNode(store, { adopted: [], published: [] });
    lateWorker.adoptShared(realm, held);
    const lateAnswer = settleKeysDecision(new Map(), {
      id: 41, realm: realm, won: true, blob: later, why: '' }, lateWorker);
    t.check(lateAnswer === 'adopted' &&
            nextKidIn(lateWorker.sharedBlobFor(realm)) === 'late',
            'a late decision is adopted by the worker that stopped waiting',
            JSON.stringify({ answer: lateAnswer,
                             held: nextKidIn(lateWorker.sharedBlobFor(realm))
                           }));
    const stale = settleKeysDecision(new Map(), {
      id: 42, realm: realm, won: false, blob: held, why: '' }, lateWorker);
    t.check(stale === 'ignored' &&
            nextKidIn(lateWorker.sharedBlobFor(realm)) === 'late',
            'a late decision older than the set the worker holds now ' +
            'changes nothing', stale);
    let settledWith = null;
    const waiting = new Map();
    waiting.set(43, function (answer) {
      settledWith = answer;
    });
    const onTime = settleKeysDecision(waiting, {
      id: 43, realm: realm, won: true, blob: later, why: '' }, lateWorker);
    t.check(onTime === 'settled' && settledWith && settledWith.id === 43 &&
            waiting.size === 0,
            'a decision for an offer still waiting settles that offer', onTime);
  } finally {
    process.env.STS_CLUSTER_MODE = before;
  }
  log.debug("Leaving workerMintSection().");
}

// THE MARK NAMING THE KEY A REVOCATION ROTATES SURVIVES A MERGE (#1392's
// review). `markRotation()` adds `rotates` to an entry already on the list,
// on one node; the other node's copy of that entry lacks it. Kept only when
// both copies carried one date, the mark was lost to an unmarked copy with
// an earlier date, and the key it names would have been certified again.
function rotationMarkSection(t) {
  log.debug("Entering rotationMarkSection().");
  t.log.info('=== 5f. a rotation mark survives the revocation merge ' +
             '(#1392) ===');
  const entry = function (at, mark) {
    const one = { serialHex: '0a1b', reason: 'keyCompromise', revokedAt: at };
    if (mark) {
      one.rotates = mark;
    }
    return one;
  };
  const listOf = function (one) {
    return { revoked: { jose: one ? [one] : [] } };
  };
  const mergedEntry = function (base, mine, theirs) {
    const merged = pkiMerge.merge(listOf(base), listOf(mine), listOf(theirs));
    return ((merged.row.revoked && merged.row.revoked.jose) || [])[0] || null;
  };
  const early = '2026-12-17T10:00:00.000Z';
  const late = '2026-12-17T10:00:05.000Z';
  const cases = [
    ['the same date, the mark on mine',
     mergedEntry(entry(early), entry(early, 'kid-r'), entry(early))],
    ['the same date, the mark on theirs',
     mergedEntry(entry(early), entry(early), entry(early, 'kid-r'))],
    ['the mark on the later copy, mine',
     mergedEntry(null, entry(late, 'kid-r'), entry(early))],
    ['the mark on the later copy, theirs',
     mergedEntry(null, entry(early), entry(late, 'kid-r'))]
  ];
  cases.forEach(function (one) {
    t.check(one[1] && one[1].rotates === 'kid-r' &&
            one[1].revokedAt === early,
            'the merge keeps the rotation mark and the earlier date: ' +
            one[0], JSON.stringify(one[1]));
  });
  const neither = mergedEntry(null, entry(late), entry(early));
  t.check(neither && !neither.rotates && neither.revokedAt === early,
          'and invents no mark where neither copy had one',
          JSON.stringify(neither));
  log.debug("Leaving rotationMarkSection().");
}

// A PROPOSED GENERATION IS WRITTEN AFTER THE DATA-KEY ROWS (#391; #1392's
// review). `proposeKeySet()` merged the row directly, so a row another node
// had sealed under a data key not held here yet failed the proposal rather
// than being read again. Through `writeAfterDeks()` the failure is retried
// once after the data-key rows are read.
async function proposeDekSection(t, _kek) {
  log.debug("Entering proposeDekSection().");
  t.log.info('=== 5e. a proposal waits for the data-key rows (#391) ===');
  const store = sharedStore(1);
  const merge = store.mergeKeys;
  let calls = 0;
  store.mergeKeys = function (realm, cipher, fn) {
    calls += 1;
    if (calls === 1) {
      return Promise.reject(new Error('the data encryption key dek-x it ' +
                                      'names is not held here'));
    }
    return merge(realm, cipher, fn);
  };
  const node = await startNode(store, { adopted: [], published: [] });
  t.check(node.arbitrates(), 'precondition: the store arbitrates');
  const base = keySet('propose-dek');
  node.remember('propose-dek', base);
  await node.settleAll();
  calls = 0;
  const answer = await node.proposeKeySet('propose-dek',
    withNext(base, 'dek-next'), 'a next key');
  t.check(answer.ok && calls === 2 &&
          nextKidIn(node.sharedBlobFor('propose-dek')) === 'dek-next',
          'a merge refused for a data key not held yet is read again and ' +
          'retried once, and the generation is taken',
          JSON.stringify({ answer: answer, calls: calls }));
  log.debug("Leaving proposeDekSection().");
}

// A generation minted from a set that already lost must not become the row.
// Single-node does not merge (`cluster.mode=off`); the request pool adopts a
// confirmed publish, and `replaceKeySet()` marks every generation confirmed.
// The pool refuses that publish by the same `supersedes()` rule this section
// holds the store to. `sts_saml_interop_pysaml2` failed when the losing set's
// generation 1 replaced the certificate the peer had already fetched.
async function lineageSection(t, kek) {
  log.debug("Entering lineageSection().");
  t.log.info('=== 5b. a generation of a set that lost does not win ===');
  const probe = freshNode(['keystore']).keystore;
  const held = { certB64: 'cert-a', generations: { generation: 0 } };
  const same = { certB64: 'cert-a',
                 generations: { generation: 1, parentCerts: ['cert-a'] } };
  const child = { certB64: 'cert-b',
                  generations: { generation: 1, parentCerts: ['cert-a'] } };
  const retired = { certB64: 'cert-b',
                    generations: { generation: 1,
                                   standby: [{ certB64: 'cert-a' }] } };
  const stranger = { certB64: 'cert-b',
                     generations: { generation: 1, parentCerts: ['cert-b'] } };
  t.check(probe.supersedes(same, held),
          'a later generation of the same birth certificate supersedes it');
  t.check(probe.supersedes(child, held),
          'a later generation that names the held certificate as a parent ' +
          'supersedes it');
  t.check(probe.supersedes(retired, held),
          'a promotion that left the held certificate on standby supersedes ' +
          'it');
  t.check(!probe.supersedes(stranger, held),
          'a later generation of another set does not supersede the one held');
  t.check(probe.strangerGeneration(held, stranger),
          'that generation is a stranger');
  t.check(!probe.strangerGeneration(held, same) &&
          !probe.strangerGeneration(null, stranger),
          'the same set, and a first publish, are not strangers');

  const store = sharedStore(80);
  const a = await startNode(store, { adopted: [], published: [] });
  const b = await startNode(store, { adopted: [], published: [] });
  const setA = keySet('line-a');
  const setB = keySet('line-b');
  a.remember('lineage', setA);
  await a.settleAll();
  b.remember('lineage', setB);
  await sleep(20);
  const bumped = keySet('line-b-next', {
    certPem: setB.certPem,
    certB64: setB.certB64,
    generations: { generation: 1, parentCerts: [setB.certB64], standby: [] }
  });
  const replaced = b.replaceKeySet('lineage', bumped,
    'a next key minted from the set this process generated');
  t.equal(replaced.ok, true,
          'the losing process accepts a higher generation of its own set');
  await Promise.all([a.settleAll(), b.settleAll()]);
  const stored = opened(kek, store.rows.get('lineage'));
  t.equal(stored.certB64, setA.certB64,
          'THE ROW STAYS THE FIRST WRITER\'S SET — generation 1 of the set ' +
          'that lost does not replace it');
  t.equal(a.generationOf(stored), 0,
          'and the row\'s generation is still the first writer\'s');
  t.equal(b.storedFor('lineage').certB64, setA.certB64,
          'the process that minted the stranger generation holds the winner');

  const gen1 = keySet('line-a-next', {
    certPem: setA.certPem,
    certB64: setA.certB64,
    generations: { generation: 1, parentCerts: [setA.certB64], standby: [] }
  });
  const minted = a.replaceKeySet('lineage', gen1, 'a next key of the winner');
  t.equal(minted.ok, true,
          'a later generation of the winning set is accepted');
  await a.settleAll();
  const afterMint = opened(kek, store.rows.get('lineage'));
  t.equal(afterMint.certB64, setA.certB64,
          'a next-key mint keeps the birth certificate');
  t.equal(a.generationOf(afterMint), 1, 'and the generation is the new one');

  const gen2 = keySet('line-a-rotated', {
    generations: { generation: 2, parentCerts: [setA.certB64], standby: [] }
  });
  const rotated = a.replaceKeySet('lineage', gen2,
    'a promotion of the winning set');
  t.equal(rotated.ok, true,
          'a rotation that names the held certificate wins');
  await a.settleAll();
  const afterRotate = opened(kek, store.rows.get('lineage'));
  t.equal(afterRotate.certB64, gen2.certB64, 'the rotated certificate is the ' +
          'row');
  t.equal(a.generationOf(afterRotate), 2, 'at generation 2');

  const pool = fs.readFileSync(path.join(COMMON, 'request_pool.js'), 'utf8');
  const strangerAt = pool.indexOf('keystore.strangerGeneration(');
  const confirmedAt = pool.indexOf('published.confirmed || newer');
  t.check(strangerAt >= 0 && confirmedAt > strangerAt,
          'receivePublishedKeys refuses a stranger generation before a ' +
          'confirmed publish is adopted');

  // A CONFIRMED OFFER KEEPS WHAT THE SET HAS GAINED (2026-11-05): a worker
  // that read the row before the groups were written, adopted whole, took them
  // from every process (sts_signer_groups, single-node).
  const rows = [{ group: 'tokens', slot: 's1', alg: 'RS256', kind: 'classical',
                  publicJwk: { kid: 'sts-g-tokens-1' } }];
  const bare = keySet('groups-set');
  const grown = Object.assign({}, bare, { signerGroups: rows });
  const filled = a.withHeldMembers(bare, grown);
  t.equal(JSON.stringify(filled.signerGroups), JSON.stringify(rows),
          'a confirmed offer of the same set keeps the held signer groups');
  t.equal(bare.signerGroups, undefined, 'and the offer itself is not changed');
  t.check(a.withHeldMembers(grown, bare) === grown,
          'an offer that lacks nothing is adopted as it came');
  const otherSet = keySet('groups-other');
  t.check(a.withHeldMembers(otherSet, grown) === otherSet,
          'another set takes nothing from the held one');
  t.check(pool.indexOf('keystore.withHeldMembers(published.blob, heldBlob)') > 0,
          'receivePublishedKeys fills a confirmed offer before adopting it');

  store.rows.set('joined', sealedRows.sealRowIn(store, kek, 'joined',
    'signing-keys', JSON.stringify(grown)));
  const next = await startNode(store, { adopted: [], published: [] });
  next.replaceKeySet('joined', Object.assign({}, bare, {
    generations: { generation: 1, parentCerts: [bare.certB64], standby: [] }
  }), 'a next key minted from a view without the groups');
  await next.settleAll();
  const row = opened(kek, store.rows.get('joined'));
  t.equal(next.generationOf(row), 1, 'the next-key mint wins the row');
  t.equal(JSON.stringify(row.signerGroups), JSON.stringify(rows),
          'and the row keeps the signer groups it held');
  log.debug("Leaving lineageSection().");
}

async function mergeSection(t, kek) {
  log.debug("Entering mergeSection().");
  t.log.info('=== 6. two nodes saving one CA row keep both changes ===');
  const store = sharedStore(20);
  const seed = {
    version: 2, scope: 'acme',
    intermediate: { serialHex: '01', certificatePem: 'I1' },
    issuing: { jose: { serialHex: '02', certificatePem: 'J1' } },
    revoked: { jose: [{ serialHex: 'aa', reason: 'certificateHold',
                        revokedAt: '2026-09-01T00:00:00.000Z' }] },
    crlNumbers: { jose: 4 },
    issuedKeyPairs: []
  };
  store.rows.set('pki:acme', sealedRows.sealRowIn(store, kek, 'acme',
    'pki-hierarchy', JSON.stringify(seed)));
  const spies = { adopted: [], published: [] };
  const a = await startNode(store, spies);
  const b = await startNode(store, { adopted: [], published: [] });

  const rowA = JSON.parse(JSON.stringify(a.pkiFor('acme')));
  rowA.revoked.jose.push({ serialHex: 'bb', reason: 'keyCompromise',
                           revokedAt: '2026-09-14T10:00:00.000Z' });
  rowA.crlNumbers.jose = 5;
  const future = new Date(Date.now() + 86400000).toISOString();
  const rowB = JSON.parse(JSON.stringify(b.pkiFor('acme')));
  rowB.issuedKeyPairs.push({ serialHex: 'cc', useCase: 'jose',
                             notAfter: future });
  rowB.crlNumbers.jose = 5;
  a.attachPki('acme', rowA);
  b.attachPki('acme', rowB);
  await Promise.all([a.settleAll(), b.settleAll()]);
  let row = opened(kek, store.rows.get('pki:acme'));
  t.check(row.revoked.jose.some(function (one) {
    return one.serialHex === 'bb';
  }), 'A\'S REVOCATION SURVIVED B\'S SAVE of a copy that did not have it — ' +
      'the security finding of #46 section 1', row.revoked);
  t.check(row.issuedKeyPairs.some(function (one) {
    return one.serialHex === 'cc';
  }), 'and B\'s issued serial survived A\'s save', row.issuedKeyPairs);
  t.equal(row.crlNumbers.jose, 6,
          'two changes from one base move the register\'s CRL number twice');
  t.check(b.pkiFor('acme').revoked.jose.some(function (one) {
    return one.serialHex === 'bb';
  }), 'the node whose write merged holds the merged row, not its own');

  t.log.info('=== 7. a stale copy cannot un-revoke, a release stays ===');
  await a.applyStoredChange('pki:acme');
  const stale = JSON.parse(JSON.stringify(seed));
  stale.objects = [{ id: 'o1' }];
  // Node B saves a copy built from the ORIGINAL seed — no `bb`, no `cc`.
  const bBase = await b.applyStoredChange('pki:acme');
  t.check(!bBase.adopted, 'node B is current with the store', bBase);
  const released = JSON.parse(JSON.stringify(a.pkiFor('acme')));
  released.revoked.jose = released.revoked.jose.filter(function (one) {
    return one.serialHex !== 'aa';
  });
  a.attachPki('acme', released);
  b.attachPki('acme', Object.assign(JSON.parse(JSON.stringify(
    b.pkiFor('acme'))), { objects: [{ id: 'o1' }] }));
  await Promise.all([a.settleAll(), b.settleAll()]);
  row = opened(kek, store.rows.get('pki:acme'));
  t.check(!row.revoked.jose.some(function (one) {
    return one.serialHex === 'aa';
  }), 'A RELEASED HOLD STAYS RELEASED when another node saves a copy that ' +
      'still has it unchanged', row.revoked.jose);
  t.check(row.revoked.jose.some(function (one) {
    return one.serialHex === 'bb';
  }) && (row.objects || []).length === 1,
          'and everything else both made is there');
  const noRevocations = JSON.parse(JSON.stringify(row));
  noRevocations.revoked = {};
  const merged = pkiMerge.merge(row, noRevocations, row);
  t.check(merged.row.revoked.jose && merged.row.revoked.jose.some(
    function (one) { return one.serialHex === 'bb'; }),
          'a writer that DROPPED a permanent revocation does not remove it ' +
          '— only a certificateHold can be released');

  t.log.info('=== 8. a CA tier is first writer wins, and says so ===');
  const rootA = JSON.parse(JSON.stringify(a.pkiFor('acme')));
  rootA.intermediate = { serialHex: '0a', certificatePem: 'I-A' };
  const rootB = JSON.parse(JSON.stringify(b.pkiFor('acme')));
  rootB.intermediate = { serialHex: '0b', certificatePem: 'I-B' };
  rootB.certs = { 'jose:RS256': { serialHex: '77', useCase: 'jose',
                                  notAfter: future } };
  await b.applyStoredChange('pki:acme');
  a.attachPki('acme', rootA);
  b.attachPki('acme', rootB);
  const tiers = await Promise.all([a.pkiSettled('acme'), b.pkiSettled('acme')]);
  row = opened(kek, store.rows.get('pki:acme'));
  t.equal(row.intermediate.certificatePem, 'I-A',
          'the Intermediate committed first is the one kept');
  t.check((tiers[1].lost || []).indexOf('intermediate') >= 0,
          'the node whose Intermediate was not kept is told', tiers[1]);
  t.equal(b.pkiFor('acme').intermediate.certificatePem, 'I-A',
          'and holds the one that was');
  t.check(store.adopted.indexOf('acme') >= 0,
          'and the listener reconcile hook was called for the merged row');

  const slotBase = { certs: { s: { serialHex: '10', useCase: 'tls' } } };
  const slot = pkiMerge.merge(slotBase,
    { certs: { s: { serialHex: '11', useCase: 'tls', notAfter: future } } },
    { certs: { s: { serialHex: '12', useCase: 'tls', notAfter: future } } });
  t.check(slot.row.certs.s.serialHex === '12' &&
          slot.row.issuedKeyPairs.some(function (one) {
            return one.serialHex === '11';
          }),
          'a certificate slot both nodes filled keeps the first, and the ' +
          'displaced certificate\'s serial is kept in the issued register ' +
          'so OCSP does not answer `unknown` about it', slot.row);
  const sshBase = {
    sshUserCa: { fingerprint: 'old' },
    sshIssued: [{ serialHex: '10', notAfter: future }]
  };
  const sshMerge = pkiMerge.merge(sshBase, {
    sshUserCa: { fingerprint: 'mine' },
    sshIssued: [
      { serialHex: 'aa', notAfter: future, revokedAt: '2026-01-02T00:00:00Z' },
      { serialHex: 'ee', notAfter: '2000-01-01T00:00:00Z' }
    ]
  }, {
    sshUserCa: { fingerprint: 'theirs' },
    sshIssued: [
      { serialHex: 'aa', notAfter: future, revokedAt: '2026-01-03T00:00:00Z' },
      { serialHex: 'bb', notAfter: future }
    ]
  });
  t.equal(sshMerge.row.sshUserCa.fingerprint, 'theirs',
          'the SSH user CA is first writer wins');
  t.check(sshMerge.row.sshIssued.some(function (one) {
    return one.serialHex === 'aa' &&
      one.revokedAt === '2026-01-02T00:00:00Z';
  }) && sshMerge.row.sshIssued.some(function (one) {
    return one.serialHex === 'bb';
  }) && !sshMerge.row.sshIssued.some(function (one) {
    return one.serialHex === 'ee';
  }), 'SSH serials union, the earliest revocation survives, and expired ' +
      'certificates are pruned', sshMerge.row.sshIssued);
  log.debug("Leaving mergeSection().");
}

async function buildSection(t) {
  log.debug("Entering buildSection().");
  t.log.info('=== 9. two nodes ensuring the Root and a branch build one ===');
  const store = sharedStore(5);
  const nodeA = freshNode(['keystore', 'pki']);
  const nodeB = freshNode(['keystore', 'pki']);
  [nodeA, nodeB].forEach(function (node) {
    node.keystore.setStore(store);
  });
  await nodeA.keystore.start();
  await nodeB.keystore.start();
  const built = await Promise.all([
    nodeA.pki.ensureRoot({ keyAlg: 'ec-p256' }),
    nodeB.pki.ensureRoot({ keyAlg: 'ec-p256' })
  ]);
  t.check(built[0].ok && built[1].ok, 'both answer ok', built);
  t.check(!!built[0].existing !== !!built[1].existing,
          'EXACTLY ONE BUILT: the other waited on the build claim and took ' +
          'the Root from the store', built.map(function (one) {
            return one.existing;
          }));
  t.check(!built.some(function (one) { return one.adoptedFromCluster; }),
          'AND NEITHER BUILT ONE TO THROW AWAY: the waiting node took the ' +
          'build claim\'s result, not a merge that discarded its own Root',
          built.map(function (one) { return !!one.adoptedFromCluster; }));
  const rootA = nodeA.pki.serviceRoot();
  const rootB = nodeB.pki.serviceRoot();
  t.check(rootA && rootB && rootA.certificatePem === rootB.certificatePem,
          'ONE ROOT FOR THE CLUSTER — every node\'s Intermediates chain to it');

  const branches = await Promise.all([
    nodeA.pki.ensureScope('*process', { keyAlg: 'ec-p256' }),
    nodeB.pki.ensureScope('*process', { keyAlg: 'ec-p256' })
  ]);
  t.check(branches[0].ok && branches[1].ok, 'both branches answer ok',
          branches);
  const interA = nodeA.pki.rawRowFor('*process').intermediate;
  const interB = nodeB.pki.rawRowFor('*process').intermediate;
  t.check(interA && interB && interA.serialHex === interB.serialHex,
          'and one process Intermediate, not one per node',
          [interA && interA.serialHex, interB && interB.serialHex]);

  // 9b. ONE CONTAINER'S PROCESSES TOO (2026-10-02). With cluster.mode=off
  // the row is still merged (section 0), and two processes ensuring a new
  // realm's branch at once each built one: the merge kept the first, and the
  // second had already issued from its own (sts_webauthn_attestation, the
  // user portal's key pair). They take the build claim now, as nodes do.
  t.log.info('=== 9b. two processes of one container build ONE branch ===');
  process.env.STS_CLUSTER_MODE = 'off';
  try {
    const procA = freshNode(['keystore', 'pki']);
    const procB = freshNode(['keystore', 'pki']);
    [procA, procB].forEach(function (node) {
      node.keystore.setStore(store);
    });
    await procA.keystore.start();
    await procB.keystore.start();
    t.check(!procA.keystore.arbitrates() && procA.keystore.mergesPkiRows(),
            'precondition: one container — the store does not arbitrate key ' +
            'sets and does merge a certificate authority row');
    await procA.pki.ensureRoot({ keyAlg: 'ec-p256' });
    await procB.pki.ensureRoot({ keyAlg: 'ec-p256' });
    const solo = await Promise.all([
      procA.pki.ensureScope('solo-realm', { keyAlg: 'ec-p256' }),
      procB.pki.ensureScope('solo-realm', { keyAlg: 'ec-p256' })
    ]);
    t.check(solo[0].ok && solo[1].ok, 'both processes answer ok', solo);
    t.check(!!solo[0].existing !== !!solo[1].existing,
            'EXACTLY ONE PROCESS BUILT the realm\'s branch; the other waited ' +
            'on the build claim and took it from the store',
            solo.map(function (one) { return !!one.existing; }));
    const soloA = procA.pki.rawRowFor('solo-realm').intermediate;
    const soloB = procB.pki.rawRowFor('solo-realm').intermediate;
    t.check(soloA && soloB && soloA.serialHex === soloB.serialHex,
            'and both hold the SAME Intermediate, so nothing either issues ' +
            'is under an authority the other threw away',
            [soloA && soloA.serialHex, soloB && soloB.serialHex]);
  } finally {
    process.env.STS_CLUSTER_MODE = 'active-active';
  }

  t.log.info('=== 10. a node that starts later reads, and builds nothing ===');
  const nodeC = freshNode(['keystore', 'pki']);
  nodeC.keystore.setStore(store);
  await nodeC.keystore.start();
  const late = await nodeC.pki.ensureRoot({ keyAlg: 'ec-p256' });
  t.check(late.ok && late.existing &&
          nodeC.pki.serviceRoot().certificatePem === rootA.certificatePem,
          'the Root read back from the store at start is the one it keeps');
  log.debug("Leaving buildSection().");
}

async function crlSection(t) {
  log.debug("Entering crlSection().");
  t.log.info('=== 11. a CRL number only goes up across skewed clocks ===');
  const persistence = require('../persistence/persistence');
  const revocation = require('../common/pki_revocation');
  const counters = new Map();
  let failing = false;
  const fake = {
    claimOnce: function () {
      log.debug("Entering claimOnce().");
      log.debug("Leaving claimOnce().");
      return Promise.resolve({ claimed: true });
    },
    advanceCounter: function (scope, realm, key, value) {
      log.debug("Entering advanceCounter().");
      if (failing) {
        log.debug("Leaving advanceCounter(). Failing.");
        return Promise.reject(new Error('the store is gone'));
      }
      const id = scope + ' ' + realm + ' ' + key;
      const had = counters.has(id);
      const current = counters.get(id) || 0;
      if (!had || current < value) {
        counters.set(id, value);
        log.debug("Leaving advanceCounter(). Advanced.");
        return Promise.resolve({ advanced: true, highest: value });
      }
      log.debug("Leaving advanceCounter(). Behind.");
      return Promise.resolve({ advanced: false, highest: current });
    }
  };
  const original = persistence.clusterStore;
  persistence.clusterStore = function () {
    log.debug("Entering the stubbed clusterStore().");
    log.debug("Leaving the stubbed clusterStore().");
    return fake;
  };
  try {
    const ahead = await revocation.agreedCrlNumber('acme', 'jose', 9000);
    // THE SECOND NODE'S CLOCK IS BEHIND: its candidate is lower.
    const behind = await revocation.agreedCrlNumber('acme', 'jose', 7000);
    t.equal(ahead, 9000, 'the first node signs with its clock-based number');
    t.check(behind > ahead,
            'A NODE WHOSE CLOCK IS BEHIND STILL SIGNS A HIGHER NUMBER — it ' +
            'stepped past the one the other node used', [ahead, behind]);
    const same = await revocation.agreedCrlNumber('acme', 'jose', behind);
    t.check(same > behind,
            'and two signings with one candidate get two numbers',
            [behind, same]);
    failing = true;
    const refused = await revocation.agreedCrlNumber('acme', 'jose', 99999);
    t.equal(refused, null,
            'a store that cannot be asked gives NO number, and buildCrl() ' +
            'signs nothing rather than a number another node may have used');
  } finally {
    persistence.clusterStore = original;
  }
  const alone = await revocation.agreedCrlNumber('acme', 'jose', 1234);
  t.equal(alone, 1234,
          'with no shared store the clock-based number is used as before');

  t.log.info('=== 12. a high-bit serial is its own bytes, not the pool ===');
  // Found by the live two-node revocation probe for this file: the CRL
  // entry for `d02d2cf246925247` carried node's whole 8 KB buffer pool.
  Buffer.from('allocate from the pool so it is not empty');
  const bytes = Buffer.from(revocation.serialBytes('d02d2cf246925247'));
  t.equal(bytes.toString('hex'), '00d02d2cf246925247',
          'the DER INTEGER of a serial with its high bit set is the serial ' +
          'with ONE leading zero byte — and nothing of whatever else shared ' +
          'the allocation pool');
  log.debug("Leaving crlSection().");
}

// A CERTIFICATE'S REVOCATION SURVIVES A STORE THAT REFUSED IT (rcbj,
// 2026-11-06: "we can't have lost revoked certificates"). `revoke()` answers
// at once and the row is written behind it, so each link is asserted with a
// store that really refuses: the write's failure is reported (which is what
// `persistence.commitThrough()` turns into the request's 503,
// `tests/answer_after_commit.js` F), nothing has reached the store, the retry
// lands it, a process started afterwards reads it from the store alone, and a
// node holding a copy from before it cannot write it away.
async function revocationDurabilitySection(t) {
  log.debug("Entering revocationDurabilitySection().");
  t.log.info('=== 12b. a revocation the store refused is not lost ===');
  const REALM = 'revocation-durability';
  const FIRST = '7e57ab1e01';
  const SECOND = '7e57ab1e02';
  const THIRD = '7e57ab1e03';
  const store = sharedStore(1);
  const merge = store.mergeKeys;
  const save = store.saveKeys;
  let refusing = false;
  const refused = function () {
    log.debug("Entering refused().");
    log.debug("Leaving refused().");
    return Promise.reject(new Error('the key table refused on purpose'));
  };
  store.mergeKeys = function (realm, cipher, decide) {
    log.debug("Entering the refusing mergeKeys().");
    log.debug("Leaving the refusing mergeKeys().");
    return refusing ? refused() : merge(realm, cipher, decide);
  };
  store.saveKeys = function (realm, material) {
    log.debug("Entering the refusing saveKeys().");
    log.debug("Leaving the refusing saveKeys().");
    return refusing ? refused() : save(realm, material);
  };
  const started = async function () {
    log.debug("Entering started().");
    const node = freshNode(['keystore', 'pki', 'pki_revocation']);
    node.keystore.setStore(store);
    await node.keystore.start();
    log.debug("Leaving started().");
    return node;
  };
  const a = await started();
  const built = await a.pki.buildChain(REALM, { keyAlg: 'ec-p256' });
  t.check(built.ok, 'the certificate authority is built', built.errors);
  await a.keystore.settleAll();
  // A NODE THAT READ THE STORE BEFORE ANY REVOCATION: its copy is stale.
  const stale = await started();

  refusing = true;
  const answered = a.pki_revocation.revoke(REALM, 'jose', {
    serialHex: FIRST, reason: 'keyCompromise' });
  t.check(answered.ok && !!a.pki_revocation.isRevoked(REALM, 'jose', FIRST),
          'this process holds the revocation at once', answered);
  const outcomes = await a.keystore.settleAll();
  t.check((outcomes || []).some(function (one) {
    return one && one.ok === false && one.error;
  }), 'A WRITE THE STORE REFUSED IS REPORTED, which is what a request waiting ' +
      'on the commit is answered 503 for', outcomes);
  t.check(a.keystore.failing() === true,
          'and the keystore says a failed row is waiting');
  const before = await started();
  t.check(!before.pki_revocation.isRevoked(REALM, 'jose', FIRST),
          'the store really does not hold it yet, so what follows proves ' +
          'something');
  a.pki_revocation.revoke(REALM, 'jose', { serialHex: SECOND,
                                           reason: 'keyCompromise' });
  await a.keystore.settleAll();

  refusing = false;
  a.keystore.retryFailed();
  await a.keystore.settleAll();
  t.check(a.keystore.failing() === false,
          'the retry lands, with nobody revoking anything again');
  const after = await started();
  t.check(!!after.pki_revocation.isRevoked(REALM, 'jose', FIRST) &&
          !!after.pki_revocation.isRevoked(REALM, 'jose', SECOND),
          'A PROCESS STARTED AFTERWARDS READS BOTH FROM THE STORE, the second ' +
          'made while the first was still failing');

  stale.pki_revocation.revoke(REALM, 'jose', { serialHex: THIRD,
                                               reason: 'keyCompromise' });
  await stale.keystore.settleAll();
  const last = await started();
  t.check(!!last.pki_revocation.isRevoked(REALM, 'jose', FIRST) &&
          !!last.pki_revocation.isRevoked(REALM, 'jose', SECOND) &&
          !!last.pki_revocation.isRevoked(REALM, 'jose', THIRD),
          'AND A NODE WRITING FROM A COPY OLDER THAN THEM DOES NOT WRITE THEM ' +
          'AWAY: the store ends up holding all three');
  log.debug("Leaving revocationDurabilitySection().");
}

async function spiffeSection(t) {
  log.debug("Entering spiffeSection().");
  t.log.info('=== 13. two nodes establish ONE SPIFFE JWT authority ===');
  const keystore = require('../common/keystore');
  const persistence = require('../persistence/persistence');
  const spiffeCa = require('../spiffe/spiffe_ca');
  const claims = require('../cluster/cluster_claims');
  // THE STORE, as far as this protocol reads it: what is COMMITTED, what a
  // sync has made visible, and what each node has made and not yet flushed.
  const committed = [];
  let visible = [];
  const local = { a: null, b: null };
  let makes = 0;
  const rows = new Map();
  const fakeStore = {
    claimOnce: function (scope, realm, key, opts) {
      log.debug("Entering claimOnce().");
      const id = scope + ' ' + realm + ' ' + key;
      if (rows.has(id)) {
        log.debug("Leaving claimOnce(). Held.");
        return Promise.resolve({ claimed: false, existing: null });
      }
      rows.set(id, opts.reservation);
      log.debug("Leaving claimOnce(). Claimed.");
      return Promise.resolve({ claimed: true });
    },
    releaseClaim: function (scope, realm, key, reservation) {
      log.debug("Entering releaseClaim().");
      const id = scope + ' ' + realm + ' ' + key;
      const mine = rows.get(id) === reservation;
      if (mine) {
        rows.delete(id);
      }
      log.debug("Leaving releaseClaim().");
      return Promise.resolve(mine);
    },
    purgeClaims: function () {
      log.debug("Entering purgeClaims().");
      log.debug("Leaving purgeClaims().");
      return Promise.resolve(0);
    }
  };
  const saved = { arbitrates: keystore.arbitrates,
                  clusterStore: persistence.clusterStore,
                  syncNow: persistence.syncNow,
                  flushMinted: persistence.flushMinted };
  keystore.arbitrates = function () {
    log.debug("Entering the stubbed arbitrates().");
    log.debug("Leaving the stubbed arbitrates().");
    return true;
  };
  persistence.clusterStore = function () {
    log.debug("Entering the stubbed clusterStore().");
    log.debug("Leaving the stubbed clusterStore().");
    return fakeStore;
  };
  persistence.syncNow = function () {
    log.debug("Entering the stubbed syncNow().");
    visible = committed.slice();
    log.debug("Leaving the stubbed syncNow().");
    return Promise.resolve({ caughtUp: true });
  };
  persistence.flushMinted = function () {
    log.debug("Entering the stubbed flushMinted().");
    ['a', 'b'].forEach(function (name) {
      if (local[name] && committed.indexOf(local[name]) < 0) {
        committed.push(local[name]);
      }
    });
    log.debug("Leaving the stubbed flushMinted().");
    return Promise.resolve(null);
  };
  function node(name) {
    log.debug("Entering node().");
    log.debug("Leaving node().");
    return {
      holds: function () {
        log.debug("Entering holds().");
        log.debug("Leaving holds().");
        return local[name] || visible[0] || null;
      },
      present: function () {
        log.debug("Entering present().");
        log.debug("Leaving present().");
        return !!(local[name] || visible.length);
      },
      make: async function () {
        log.debug("Entering make().");
        makes += 1;
        await sleep(40);
        local[name] = 'authority-made-on-' + name;
        log.debug("Leaving make().");
      }
    };
  }
  const a = node('a');
  const b = node('b');
  try {
    const both = await Promise.allSettled([
      spiffeCa.establishOnce('probe', 'jwt', a.present, a.make),
      spiffeCa.establishOnce('probe', 'jwt', b.present, b.make)
    ]);
    t.check(both.every(function (one) { return one.status === 'fulfilled'; }),
            'both nodes\' establishments settle', both);
    t.equal(makes, 1,
            'ONE AUTHORITY WAS MADE: the node that found the claim held ' +
            'waited for the other\'s commit instead of generating its own, ' +
            'which is the JWT-SVID a second node would have refused');
    t.check(a.holds() && a.holds() === b.holds() && committed.length === 1,
            'and both nodes hold the one that was committed',
            [a.holds(), b.holds(), committed]);
    makes = 0;
    committed.length = 0;
    visible = [];
    local.a = null;
    local.b = null;
    keystore.arbitrates = function () {
      log.debug("Entering the stubbed arbitrates().");
      log.debug("Leaving the stubbed arbitrates().");
      return false;
    };
    await Promise.all([
      spiffeCa.establishOnce('probe2', 'jwt', a.present, a.make),
      spiffeCa.establishOnce('probe2', 'jwt', b.present, b.make)
    ]);
    t.equal(makes, 2,
            'THE CONTROL: where the store does not arbitrate each node makes ' +
            'its own, as it always did — so the count above is the claim');
  } finally {
    keystore.arbitrates = saved.arbitrates;
    persistence.clusterStore = saved.clusterStore;
    persistence.syncNow = saved.syncNow;
    persistence.flushMinted = saved.flushMinted;
    claims.reset();
  }
  log.debug("Leaving spiffeSection().");
}

// ---------------------------------------------------------------------------
// A CERTIFICATE THE ROW PUBLISHES IS NOT ON THE ROW'S OWN CRL (2026-09-22).
//
// The two rules this file already holds can contradict one another: a TIER is
// first writer wins, and a REVOCATION is never lost. A node that rebuilt a
// branch — superseding the Intermediate it replaced — and then did NOT get its
// new tier into the row leaves the union carrying a revocation of the
// certificate the row STILL PUBLISHES. `sts_pki_distribution_points` found
// exactly that in `cluster` mode: *lists CN=sts Intermediate CA … as REVOKED,
// and this service is publishing that certificate right now*, on both the http
// and the ldap distribution point.
//
// The invariant is the narrow one — whatever the row publishes as a live tier
// is not revoked BY THAT ROW — so this asserts both halves: the revocation of
// the LIVE tier is dropped, and a revocation of anything else is untouched,
// because RFC 5280 makes those permanent.
// ---------------------------------------------------------------------------
async function publishedNotRevokedSection(t, kek) {
  log.debug("Entering publishedNotRevokedSection().");
  t.log.info('=== 6b. a live tier is never on its own row\'s CRL ===');
  const store = sharedStore(20);
  const seed = {
    version: 2, scope: 'acme',
    root: { serialHex: 'r1', certificatePem: 'R1' },
    intermediate: { serialHex: '01', certificatePem: 'I1' },
    issuing: { jose: { serialHex: '02', certificatePem: 'J1' } },
    revoked: {},
    crlNumbers: { root: 1 },
    issuedKeyPairs: []
  };
  store.rows.set('pki:acme', sealedRows.sealRowIn(store, kek, 'acme',
    'pki-hierarchy', JSON.stringify(seed)));
  const a = await startNode(store, { adopted: [], published: [] });

  // A REBUILD THAT SUPERSEDED THE INTERMEDIATE AND DID NOT REPLACE IT — the
  // state a lost tier write leaves behind: the revocation is in the row and
  // the certificate it names is still the live Intermediate.
  const row = JSON.parse(JSON.stringify(a.pkiFor('acme')));
  row.revoked = row.revoked || {};
  row.revoked.root = [
    { serialHex: '01', reason: 'superseded',
      revokedAt: '2026-09-22T21:00:00.000Z' },
    // And one that must SURVIVE: a leaf this authority really did revoke.
    { serialHex: 'de', reason: 'keyCompromise',
      revokedAt: '2026-09-22T21:00:01.000Z' }
  ];
  a.attachPki('acme', row);
  await a.settleAll();

  const stored = opened(kek, store.rows.get('pki:acme'));
  const listed = (stored.revoked && stored.revoked.root) || [];
  t.check(!listed.some(function (one) {
    return String(one.serialHex).toLowerCase() === '01';
  }), 'THE LIVE INTERMEDIATE IS NOT ON THE ROOT\'S LIST — a row may not ' +
      'publish a certificate its own CRL calls revoked, which is what ' +
      'sts_pki_distribution_points found in cluster mode',
      JSON.stringify(listed.map(function (one) {
        return one.serialHex;
      })));
  t.check(listed.some(function (one) {
    return String(one.serialHex).toLowerCase() === 'de';
  }), 'and a revocation of anything that is NOT a live tier is untouched — ' +
      'RFC 5280 makes those permanent',
      JSON.stringify(listed.map(function (one) {
        return one.serialHex;
      })));
  t.check(stored.intermediate && stored.intermediate.serialHex === '01',
          'the tier the row publishes is unchanged by the drop');
  log.debug("Leaving publishedNotRevokedSection().");
}

// ---------------------------------------------------------------------------
// 6c. A MERGE THIS NODE DID NOT ADOPT MUST NOT BECOME ITS BASE (2026-09-23).
//
// `sts_pki_distribution_points` in single-node and cluster mode, three runs:
// the Root's CRL listed a realm's Intermediate as superseded and that realm
// went on publishing it. The realm was the SECOND of an enrollment job's, so
// `realms.create()`'s watcher built a branch in one process and was still
// saving certificates under it when another process's `/pki/build` replaced
// it. The first process's running write merged correctly and kept the new
// tier; it did not ADOPT the merged row, because it had attached again while
// that write ran — but it advanced its base to the merged row anyway. Its
// waiting write, built from the copy with the OLD tier, then found the row
// "unchanged underneath" and was written verbatim over the rebuild. The
// Root's revocation is in another row, so it stayed.
// ---------------------------------------------------------------------------
async function unadoptedMergeSection(t, kek) {
  log.debug("Entering unadoptedMergeSection().");
  t.log.info('=== 6c. a merge not adopted does not become the base ===');
  const store = sharedStore(20);
  const seed = {
    version: 2, scope: 'acme',
    intermediate: { serialHex: '01', certificatePem: 'I1' },
    issuing: { jose: { serialHex: '02', certificatePem: 'J1' } },
    revoked: {},
    crlNumbers: {},
    issuedKeyPairs: []
  };
  store.rows.set('pki:acme', sealedRows.sealRowIn(store, kek, 'acme',
    'pki-hierarchy', JSON.stringify(seed)));
  const a = await startNode(store, { adopted: [], published: [] });
  const b = await startNode(store, { adopted: [], published: [] });

  // B REBUILDS: a new Intermediate and Issuing CA, committed first.
  const rebuilt = JSON.parse(JSON.stringify(b.pkiFor('acme')));
  rebuilt.intermediate = { serialHex: '0b', certificatePem: 'I2' };
  rebuilt.issuing = { jose: { serialHex: '0c', certificatePem: 'J2' } };
  b.attachPki('acme', rebuilt);
  await b.settleAll();

  // A, NOT YET TOLD, saves twice from its old copy: the second attach lands
  // while the first write is inside the row's lock.
  const future = new Date(Date.now() + 86400000).toISOString();
  const first = JSON.parse(JSON.stringify(a.pkiFor('acme')));
  first.certs = { 'jose:RS256': { serialHex: '71', useCase: 'jose',
                                  notAfter: future } };
  a.attachPki('acme', first);
  // INSIDE the lock, not before it: an attach before the first write starts
  // is coalesced into it (`queueWrite()`), and there is then only one write.
  await sleep(5);
  const second = JSON.parse(JSON.stringify(first));
  second.certs['jose:ES256'] = { serialHex: '72', useCase: 'jose',
                                 notAfter: future };
  a.attachPki('acme', second);
  await a.settleAll();

  const row = opened(kek, store.rows.get('pki:acme'));
  t.equal(row.intermediate && row.intermediate.certificatePem, 'I2',
          'THE REBUILT INTERMEDIATE IS STILL THE ROW\'S after the other ' +
          'node\'s second save from a copy that predates it');
  t.equal(row.issuing && row.issuing.jose &&
          row.issuing.jose.certificatePem, 'J2',
          'and so is the rebuilt Issuing CA');
  log.debug("Leaving unadoptedMergeSection().");
}

// ---------------------------------------------------------------------------
// 6d. A CERTIFICATE FROM THE BRANCH A REBUILD REPLACED IS REPORTED, NOT KEPT
// QUIETLY (2026-09-24).
//
// `sts_pki_distribution_points` in cluster mode: *CN=XML signing (RS256) …
// with no authority found*. One process certified a new realm's XML key from
// its first branch and committed; another process's `POST …/pki/build`,
// whose copy never recorded that slot, rebuilt the branch and wrote after it.
// A tier and a certificate are different members, so each side won the one it
// changed — the rebuilt Issuing CA and the slot signed by the one it replaced
// — and the row published a certificate from an authority nothing publishes.
// `pki_merge.js`'s orphanedSlots() names such a slot; the keystore hands the
// list to `pki.js` in the process whose write made the row.
// ---------------------------------------------------------------------------
async function orphanedSlotSection(t, kek) {
  log.debug("Entering orphanedSlotSection().");
  t.log.info('=== 6d. a slot from a replaced Issuing CA is reported ===');
  const store = sharedStore(20);
  const seed = {
    version: 2, scope: 'acme',
    intermediate: { serialHex: '01', certificatePem: 'I1' },
    issuing: { xml: { serialHex: '02', certificatePem: 'X1' } },
    revoked: {},
    crlNumbers: {},
    issuedKeyPairs: []
  };
  store.rows.set('pki:acme', sealedRows.sealRowIn(store, kek, 'acme',
    'pki-hierarchy', JSON.stringify(seed)));
  const a = await startNode(store, { adopted: [], published: [] });
  const b = await startNode(store, { adopted: [], published: [] });
  const told = [];
  a.onOrphanedCertificates(function (scopeId, slots) {
    told.push({ scope: scopeId, slots: slots });
  });

  // B CERTIFIES the XML key from the first branch, and commits first.
  const future = new Date(Date.now() + 86400000).toISOString();
  const certified = JSON.parse(JSON.stringify(b.pkiFor('acme')));
  certified.certs = { 'xml:RS256': { serialHex: '71', useCase: 'xml',
                                     chainPem: ['X1', 'I1'],
                                     notAfter: future } };
  b.attachPki('acme', certified);
  await b.settleAll();

  // A REBUILDS from its copy, which never recorded that slot.
  const rebuilt = JSON.parse(JSON.stringify(a.pkiFor('acme')));
  rebuilt.intermediate = { serialHex: '0b', certificatePem: 'I2' };
  rebuilt.issuing = { xml: { serialHex: '0c', certificatePem: 'X2' } };
  a.attachPki('acme', rebuilt);
  const outcome = await a.pkiSettled('acme');

  const row = opened(kek, store.rows.get('pki:acme'));
  t.equal(row.issuing.xml.certificatePem, 'X2',
          'the rebuilt Issuing CA is the row\'s', outcome);
  t.check(told.length === 1 && told[0].scope === 'acme' &&
          told[0].slots.length === 1 && told[0].slots[0] === 'xml:RS256',
          'THE SLOT SIGNED BY THE REPLACED ISSUING CA IS REPORTED to the ' +
          'process whose write merged the row, which is what lets pki.js ' +
          'certify it again from the live one', told);
  t.check(!pkiMerge.orphanedSlots({
    issuing: { xml: { certificatePem: 'X2' } },
    certs: { 'xml:RS256': { useCase: 'xml', chainPem: ['X2', 'I2'] },
             'jose:RS256': { useCase: 'jose', chainPem: ['J1', 'I1'] } }
  }).length, 'and a slot signed by the live Issuing CA, or under a use case ' +
             'the row holds no Issuing CA for, is not');
  log.debug("Leaving orphanedSlotSection().");
}

// AN APPLY THAT MEETS A WRITE OF ITS OWN WAITS FOR IT (2026-09-28). The
// cluster barrier awaits this applier before a request is served, and it
// answered `pending` at once while this node's own write of the row was out
// — so the node served its copy without the other node's change until its
// write landed. CI's cluster job: an xml key pinned on one node, the other
// serving `/saml2/metadata` without it (`sts_pinned_signer`, runs
// 36382542145 and 36394938951). The check is made THE MOMENT the apply
// resolves, which is when the barrier lets the request through.
async function applyWaitsSection(t, kek) {
  log.debug("Entering applyWaitsSection().");
  t.log.info('=== 14. an apply meeting a write of its own in flight waits ' +
             'for it ===');
  const store = sharedStore(60);
  const seed = {
    version: 2, scope: 'pinrace',
    intermediate: { serialHex: '01', certificatePem: 'I1' },
    issuing: { xml: { serialHex: '02', certificatePem: 'X1' } },
    revoked: { xml: [] },
    crlNumbers: { xml: 1 },
    issuedKeyPairs: []
  };
  store.rows.set('pki:pinrace', sealedRows.sealRowIn(store, kek, 'pinrace',
    'pki-hierarchy', JSON.stringify(seed)));
  const a = await startNode(store, { adopted: [], published: [] });
  const b = await startNode(store, { adopted: [], published: [] });
  // Node A's change commits: the one node B must see.
  const rowA = JSON.parse(JSON.stringify(a.pkiFor('pinrace')));
  rowA.revoked.xml.push({ serialHex: 'ee', reason: 'keyCompromise',
                          revokedAt: '2026-09-28T12:00:00.000Z' });
  a.attachPki('pinrace', rowA);
  await a.settleAll();
  // Node B's own write of the same row goes out and is held by the lock.
  const future = new Date(Date.now() + 86400000).toISOString();
  const rowB = JSON.parse(JSON.stringify(b.pkiFor('pinrace')));
  rowB.issuedKeyPairs.push({ serialHex: 'ff', useCase: 'xml',
                             notAfter: future });
  b.attachPki('pinrace', rowB);
  // A's change row reaches B now, while B's write is out.
  const answer = await b.applyStoredChange('pki:pinrace');
  const held = b.pkiFor('pinrace');
  t.check(held.revoked.xml.some(function (one) {
    return one.serialHex === 'ee';
  }), 'WHEN THE APPLY RESOLVES, node B already holds node A\'s change — it ' +
      'waited for its own write, which merged A\'s row, rather than ' +
      'answering pending with its own copy', { answer: answer,
                                              revoked: held.revoked });
  t.check(held.issuedKeyPairs.some(function (one) {
    return one.serialHex === 'ff';
  }), 'and its own change is kept', held.issuedKeyPairs);
  await b.settleAll();
  log.debug("Leaving applyWaitsSection().");
}

// A BROADCAST COPY DOES NOT REPLACE A NEWER STORED ROW (2026-09-28). In one
// container a process publishes its certificate-authority row over IPC when
// it saves it, and `adoptPki()` replaced what every other process held with
// that copy — built before a change another process had since merged into the
// stored row. So the change vanished from memory everywhere: the xml pin in
// `sts_pinned_signer` (single-node, 01991121's run; CI's cluster job), wiped
// by a post-quantum certification another worker published 30 ms later.
// Where the store merges the row, the broadcast is a nudge to read it.
async function broadcastNudgeSection(t, kek) {
  log.debug("Entering broadcastNudgeSection().");
  t.log.info('=== 15. a broadcast copy does not replace a newer stored ' +
             'row ===');
  const store = sharedStore(5);
  const seed = {
    version: 2, scope: 'nudge',
    intermediate: { serialHex: '01', certificatePem: 'I1' },
    issuing: { xml: { serialHex: '02', certificatePem: 'X1' } },
    revoked: { xml: [] },
    crlNumbers: { xml: 1 },
    issuedKeyPairs: []
  };
  store.rows.set('pki:nudge', sealedRows.sealRowIn(store, kek, 'nudge',
    'pki-hierarchy', JSON.stringify(seed)));
  const a = await startNode(store, { adopted: [], published: [] });
  const b = await startNode(store, { adopted: [], published: [] });
  // A's change commits and B adopts the stored row carrying it.
  const rowA = JSON.parse(JSON.stringify(a.pkiFor('nudge')));
  rowA.revoked.xml.push({ serialHex: 'd1', reason: 'keyCompromise',
                          revokedAt: '2026-09-28T13:06:22.000Z' });
  a.attachPki('nudge', rowA);
  await a.settleAll();
  await b.applyStoredChange('pki:nudge');
  t.check(b.pkiFor('nudge').revoked.xml.some(function (one) {
    return one.serialHex === 'd1';
  }), 'node B holds node A\'s change from the stored row');
  // Then a third process's copy, made before that change, is broadcast.
  const future = new Date(Date.now() + 86400000).toISOString();
  const older = JSON.parse(JSON.stringify(seed));
  older.issuedKeyPairs.push({ serialHex: 'c1', useCase: 'xml',
                              notAfter: future });
  const answer = b.adoptPki('nudge', older);
  await sleep(50);
  t.check(answer === true && b.pkiFor('nudge').revoked.xml.some(
    function (one) {
      return one.serialHex === 'd1';
    }), 'A BROADCAST COPY MADE BEFORE A MERGED CHANGE DOES NOT WIPE IT: ' +
        'where the store merges the row, the broadcast is read as a nudge ' +
        'to read the stored row', b.pkiFor('nudge').revoked);
  log.debug("Leaving broadcastNudgeSection().");
}

async function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-cluster-keys-'));
  const kekFile = path.join(dir, 'kek');
  const kek = nodeCrypto.randomBytes(32).toString('base64');
  fs.writeFileSync(kekFile, kek, { mode: 0o600 });
  const saved = {
    STS_KEYS_SOURCE: process.env.STS_KEYS_SOURCE,
    STS_KEYS_KEK_PROVIDER: process.env.STS_KEYS_KEK_PROVIDER,
    STS_KEYS_KEK_FILE: process.env.STS_KEYS_KEK_FILE,
    STS_CLUSTER_MODE: process.env.STS_CLUSTER_MODE,
    STS_PERSISTENCE_MODE: process.env.STS_PERSISTENCE_MODE,
    STS_SECRETS_ALLOW_LOCAL_SECRETS:
      process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS
  };
  // The environment layer and not `setOverride()`: all of these are
  // restart-only rows, which `tests/keystore.js` argues. The cluster mode is
  // what `keystore.arbitrates()` asks — `off` keeps a single node's upsert —
  // and it resolves only on a postgres store; no store is opened for it.
  //
  // mode() DOES NOT READ THAT SETTING, ONCE A FILE HAS GATED (#1381).
  // `persistence.start()` calls `cluster.gate()`, and with the cluster off —
  // development, or the ldif store `appconfig_persistence.js` opens — the
  // resolution is `off` and `mode()` answers it for the rest of the process.
  // This file then sets `STS_CLUSTER_MODE` and `arbitrates()` still says no,
  // so every section that requires a cluster fails, starting at "two keystore
  // instances, both on a store that can arbitrate", and a later read of a
  // key set that was never agreed throws on `certB64`. Run alone, nothing
  // has gated, `mode()` reads the setting, and the file passes. The same
  // shape as `tests/keystore.js` forgetting keys another file already built.
  //
  // The gate below is that earlier file, so the failure happens when this
  // file runs alone too. It runs only when this process is not already a
  // member: an off gate starts no heartbeat, and `reset()` then drops the
  // resolution that gate stored. A process that already holds a driver and
  // a node id is left as it is — `reset()` would drop that membership.
  // `reset()` also clears the variable a worker inherits its mode from,
  // which `resolve()` prefers to the setting; it is put back in the
  // finally, and stays unset while the sections run.
  const cluster = require('../cluster/cluster');
  const wasEnabled = cluster.enabled();
  const savedInternal = {
    STS_CLUSTER_INTERNAL_MODE: process.env.STS_CLUSTER_INTERNAL_MODE,
    STS_CLUSTER_INTERNAL_NODE_ID: process.env.STS_CLUSTER_INTERNAL_NODE_ID,
    STS_CLUSTER_INTERNAL_SERVICE_TOKEN:
      process.env.STS_CLUSTER_INTERNAL_SERVICE_TOKEN
  };
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  process.env.STS_CLUSTER_MODE = 'active-active';
  process.env.STS_PERSISTENCE_MODE = 'postgres';
  let dropped = false;
  try {
    if (!wasEnabled) {
      delete process.env.STS_CLUSTER_INTERNAL_MODE;
      process.env.STS_CLUSTER_MODE = 'off';
      await cluster.gate(null);
      process.env.STS_CLUSTER_MODE = 'active-active';
      cluster.reset();
      dropped = true;
    }
    t.equal(cluster.mode(), 'active-active',
            'the mode arbitrates() reads is the setting this file set, ' +
            'including where a gate had remembered off');
    await offSection(t, kek);
    await resealSection(t);
    await keysSection(t, kek);
    await lineageSection(t, kek);
    await mintRaceSection(t, kek);
    await withdrawalSection(t, kek);
    await workerMintSection(t, kek);
    await proposeDekSection(t, kek);
    rotationMarkSection(t);
    await mergeSection(t, kek);
    await publishedNotRevokedSection(t, kek);
    await unadoptedMergeSection(t, kek);
    await orphanedSlotSection(t, kek);
    await applyWaitsSection(t, kek);
    await broadcastNudgeSection(t, kek);
    await buildSection(t);
    await crlSection(t);
    await revocationDurabilitySection(t);
    await spiffeSection(t);
  } finally {
    // A gate that threw never reached reset(); drop its resolution too, and
    // only where this file gated. A process that was already a member keeps
    // the driver, the heartbeat and the resolution it had.
    if (!wasEnabled && !dropped) {
      try {
        cluster.reset();
      } catch (e) {
        // The section already failed. A throw here would replace that
        // failure with one about the reset.
        log.debug("Caught in run(): " + ((e && e.message) || e));
      }
    }
    Object.keys(savedInternal).forEach(function (name) {
      if (savedInternal[name] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = savedInternal[name];
      }
    });
    Object.keys(saved).forEach(function (name) {
      if (saved[name] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = saved[name];
      }
    });
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch (e) {
      log.debug("Caught in run(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'cluster_key_pki_agreement',
  describe: 'issue #46 section 1: one key set, one Root and one branch for ' +
            'the cluster, no revocation lost to another node\'s save, and ' +
            'CRL numbers that only go up',
  run: run
};

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_independent_writes.js
//
// ===========================================================================
// WHAT AN OPERATION SPENT STAYS SPENT WHEN IT IS ROLLED BACK (ASVS 5.0.0
// 2.3.3, #1590 P2).
//
// A unit's abort puts back every key it wrote (P1). A value the operation
// SPENT — a DPoP jti, a nonce, a replay-cache entry, a rate-limit count, a
// revocation — must not come back with it: a credential replayed into a
// request that is then made to fail would have a second go. Such a store
// says so at its declaration (`realms.map({ persist, independent })`), and
// a count on a person's entry is a declared attribute.
//
// A. THE MECHANISM, against a store of this file's own:
//      A1  a write of an independent store inside a unit survives the
//          unit's abort, while a write of an ordinary store beside it goes
//          back;
//      A2  the independent write took no owner, no frame and no stamp
//          (`writerFor()` is 0), and is counted;
//      A3  two units writing ONE key of an independent store do not depend
//          on each other: the first's abort takes nothing of the second's
//          with it, and neither waits;
//      A4  a declaration without a reason (`independent: true`) is refused
//          and the store's writes are undone as before (STS-STORE-0198);
//      A5  CONCURRENCY: forty units started together each try to spend one
//          jti in a check-and-record, every one aborts after it; exactly
//          one spent it and it stays spent.
//
// B. THE REAL ONE: a DPoP proof verified inside a unit that then aborts is
//    still refused as a replay (RFC 9449 section 11.1), and the ordinary
//    write the unit made beside it is gone.
//
// C. THE DIRECTORY: `restoreLocal()` with the declared attributes keeps a
//    person's emailed-factor failure count at its live value and puts the
//    rest of the entry back; with none it puts everything back.
//
// D. THE INVENTORY, held both ways: the stores declared independent are
//    exactly the list below (a new one has to be argued here), the
//    attributes are exactly `stsMailFactorFailures`, and the modules that
//    are independent BY CONSTRUCTION — the claims, the counters, the used
//    assertions and the transactions register — never reach the write
//    scope, so nothing they record enters a unit.
// ===========================================================================

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const log = require('bunyan').createLogger({
  name: 'unit_independent_writes', level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Every store whose writes survive an abort, with the class of what it
// holds. Adding one means arguing it in its declaration and here.
const INDEPENDENT_STORES = {
  'dpop.seenJtis': 'replay set',
  'dpop.issuedNonces': 'issued nonce',
  'vc_issuer.vciNonces': 'issued nonce',
  'acme.usedNonces': 'replay set',
  'gnap.replay': 'replay set',
  'gnap.biscuitRevocations': 'revocation',
  'krb5.replayCache': 'replay set',
  'yubiotp.nonces': 'replay set',
  'scim.digestNonces': 'issued nonce',
  'scim.digestCounts': 'replay set',
  'scim.hobaSeen': 'replay set',
  'oauth2_bcp.transactions': 'replay set',
  'security.rateLimitBuckets': 'attempt count',
  // One row many requests write at once (`tests/unit_shared_counters.js`).
  'xacml_monitor.counters': 'attempt count',
  'oauth2_monitor.counters': 'attempt count',
  'admin_stats.nums': 'attempt count',
  'audit.nums': 'attempt count',
  'caep.register': 'record of what was signed',
  'delegation.acts': 'record of what was made',
  'passkey_report.changes': 'attempt count',
  'federation.unmapped': 'record of what was asked',
  'admin_stats.accountCounts': 'attempt count',
  'admin_stats.agentCounts': 'attempt count',
  'admin_stats.agentHostCounts': 'attempt count',
  'admin_stats.artifacts': 'record of what was made',
  'vc_issuer.lastCredentialRequest': 'record of what was asked',
  'gnap_monitor.counters': 'attempt count',
  'enrollment_monitor.acme': 'attempt count',
  'enrollment_monitor.est': 'attempt count',
  'enrollment_monitor.scep': 'attempt count',
  'pki.door.counts': 'attempt count',
  'admin_stats.revokedJtis': 'revocation',
  'admin_stats.revokedArtifacts': 'revocation',
  'admin_stats.revokedAssertionIds': 'revocation',
  'access_token_status.invalid': 'revocation'
};
const INDEPENDENT_ATTRIBUTES = ['stsmailfactorfailures'];
// Independent by construction: a statement on the store, or this process's
// plain map, and never a write the scope sees.
//
// NOT independent, deliberately: `oauth2.authzCodes` and its courtesy record
// `oauth2.redeemedCodes` (a code's single use is its removal, which a failed
// redemption puts back, so the client's retry redeems it once: rcbj's Q2),
// `gnap.spend` (a failed operation spent nothing of a grant's budget) and
// `oauth2.authorizationRevocations` (the consequence of an administrator's
// change, which rolls back with that change).
const BY_CONSTRUCTION = [
  'cluster/cluster_claims.js',
  'cluster/cluster_counters.js',
  'common/used_assertions.js',
  'common/transactions.ts'
];

function b64u(buf) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(buf).toString('base64')
    .replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

// A DPoP proof (RFC 9449 section 4.2) signed with a fresh P-256 key.
function proofFor(htm, htu) {
  log.debug("Entering proofFor().");
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const header = { typ: 'dpop+jwt', alg: 'ES256',
                   jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } };
  const claims = { jti: crypto.randomUUID(), htm: htm, htu: htu,
                   iat: Math.floor(Date.now() / 1000) };
  const input = b64u(JSON.stringify(header)) + '.' +
    b64u(JSON.stringify(claims));
  const signature = crypto.sign('sha256', Buffer.from(input),
    { key: pair.privateKey, dsaEncoding: 'ieee-p1363' });
  log.debug("Leaving proofFor().");
  return input + '.' + b64u(signature);
}

function nextTurn() {
  log.debug("Entering nextTurn().");
  log.debug("Leaving nextTurn().");
  return new Promise(function (resolve) {
    setImmediate(resolve);
  });
}

async function theMechanism(t) {
  log.debug("Entering theMechanism().");
  const scope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  require('../persistence/persistence');
  const spent = realms.map({ persist: 'test.p2.spent',
    independent: 'a value of this test is spent when it is written' });
  const ordinary = realms.map({ persist: 'test.p2.ordinary' });
  const bare = realms.map({ persist: 'test.p2.bare', independent: true });
  const handle = 'test.p2.spent';
  const demandOf = function (key) {
    return handle + '\u0000' + realms.currentId() + '\u0000' + key;
  };

  // A1, A2.
  const before = scope.unitStats().independentWrites;
  const a1 = scope.begin('A1', null);
  scope.run(a1, function () {
    spent.set('jti-1', 1);
    ordinary.set('row-1', 'written');
    t.check(scope.writerFor('m', demandOf('jti-1')) === 0 &&
            scope.writerFor('m', 'test.p2.ordinary\u0000' +
              realms.currentId() + '\u0000row-1') === a1.id,
            'A2. an independent store stamps 0; an ordinary one the unit');
  });
  t.check(scope.owner('m', demandOf('jti-1')) === 0,
          'A2. the independent write took no owner');
  t.check(scope.unitStats().independentWrites - before === 1,
          'A2. and is counted', String(scope.unitStats().independentWrites));
  const a1End = scope.end(a1, 'abort', 'aborted');
  t.check(a1End.state === 'rolledBack' && spent.get('jti-1') === 1 &&
          !ordinary.has('row-1'),
          'A1. the abort keeps the spent value and undoes the ordinary row',
          JSON.stringify([a1End.state, spent.get('jti-1'),
                          ordinary.get('row-1')]));

  // A3.
  const first = scope.begin('A3 first', null);
  const second = scope.begin('A3 second', null);
  scope.run(first, function () {
    spent.set('shared', 'first');
  });
  scope.run(second, function () {
    spent.set('shared', 'second');
    ordinary.set('row-3', 'second');
  });
  t.check(!scope.waiting(second) && !scope.waiting(first),
          'A3. two units on one independent key depend on nothing');
  scope.end(first, 'abort', 'aborted');
  const secondEnd = scope.end(second, 'commit');
  t.check(secondEnd.state === 'committed' &&
          ordinary.get('row-3') === 'second' &&
          spent.get('shared') === 'second',
          'A3. the first\'s abort takes nothing of the second\'s with it',
          JSON.stringify([secondEnd.state, spent.get('shared')]));

  // A4.
  const a4 = scope.begin('A4', null);
  scope.run(a4, function () {
    bare.set('k', 'v');
  });
  scope.end(a4, 'abort', 'aborted');
  t.check(!bare.has('k') &&
          !Object.prototype.hasOwnProperty.call(
            scope.independentDeclared().stores, 'test.p2.bare'),
          'A4. `independent: true` with no reason is refused, and the ' +
          'write is undone');

  // A5. Forty units at once, each a check-and-record of one jti, each
  // aborting after its own ordinary write; the turn between the check and
  // the abort is where another unit runs.
  const results = await Promise.all(Array.from({ length: 40 },
    function (_, i) {
      return scope.unit('A5 ' + i, async function () {
        await nextTurn();
        const fresh = !spent.has('jti-race');
        if (fresh) {
          spent.set('jti-race', i);
        }
        ordinary.set('row-race-' + i, i);
        await nextTurn();
        throw Object.assign(new Error('A5 aborts'), { fresh: fresh });
      }).then(function () {
        return 'committed';
      }, function (e) {
        return e && e.fresh ? 'spent' : 'refused';
      });
    }));
  const spentBy = results.filter(function (r) {
    return r === 'spent';
  }).length;
  const leftOver = Array.from({ length: 40 }, function (_, i) {
    return ordinary.has('row-race-' + i);
  }).filter(Boolean).length;
  t.check(spentBy === 1 && spent.has('jti-race') && leftOver === 0,
          'A5. of forty concurrent units exactly one spent the jti; it ' +
          'stays spent after all forty aborted, and none of their ' +
          'ordinary rows is left',
          JSON.stringify({ spentBy: spentBy, leftOver: leftOver }));
  log.debug("Leaving theMechanism().");
}

async function theRealOne(t) {
  log.debug("Entering theRealOne().");
  const scope = require('../persistence/write_scope');
  const realms = require('../common/realms');
  const dpop = require('../oauth-oidc/dpop');
  const ordinary = realms.map({ persist: 'test.p2.beside-dpop' });
  const htu = 'https://sts.example/oauth2/token';
  const proof = proofFor('POST', htu);
  let first = null;
  const outcome = await scope.unit('B a token request', async function () {
    first = dpop.verifyProof(proof, { htm: 'POST', htu: htu });
    ordinary.set('issued', 'a token');
    await nextTurn();
    throw new Error('B: a later step fails');
  }).then(function () {
    return 'committed';
  }, function () {
    return 'rolledBack';
  });
  const again = dpop.verifyProof(proof, { htm: 'POST', htu: htu });
  t.check(first && first.ok === true && outcome === 'rolledBack' &&
          !ordinary.has('issued'),
          'B. the proof was accepted, and the operation was rolled back',
          JSON.stringify([first && (first.ok || first.description),
                          outcome]));
  t.check(again && again.ok === false && again.errorCode === 'STS-OAUTH-0110',
          'B. the same proof presented again is a replay (RFC 9449 11.1)',
          JSON.stringify(again));
  log.debug("Leaving theRealOne().");
}

function theDirectory(t) {
  log.debug("Entering theDirectory().");
  const ldap = require('../ldap/ldap_server');
  const scope = require('../persistence/write_scope');
  require('../common/mail_factor');
  const made = ldap.createUser('p2-failures', { invent: false });
  const key = made && made.dn ? ldap.normalizeDn(made.dn) : '';
  const at = key ? { key: key, entry: ldap.entries.realmMap('default').get(key) } : null;
  if (!at || !at.entry) {
    t.check(false, 'C. the test person exists', JSON.stringify(made));
    log.debug("Leaving theDirectory(). No entry.");
    return;
  }
  const image = JSON.parse(JSON.stringify(at.entry));
  const live = ldap.entries.realmMap('default').get(at.key);
  live.attributes.title = ['changed by the unit'];
  live.attributes.stsmailfactorfailures = ['7'];
  const kept = ldap.directoryHooks.restoreLocal('default', at.key, JSON.stringify(image),
    scope.independentAttributes());
  const after = ldap.entries.realmMap('default').get(at.key).attributes;
  t.check(kept === true &&
          JSON.stringify(after.stsmailfactorfailures) === '["7"]' &&
          JSON.stringify(after.title) === JSON.stringify(image.attributes
            .title),
          'C. a restore keeps the failure count and puts the rest back',
          JSON.stringify({ kept: kept, failures: after.stsmailfactorfailures,
                           title: after.title }));
  const plain = JSON.parse(JSON.stringify(image));
  ldap.entries.realmMap('default').get(at.key).attributes.title = ['again'];
  const none = ldap.directoryHooks.restoreLocal('default', at.key, JSON.stringify(plain),
    new Set());
  const back = ldap.entries.realmMap('default').get(at.key).attributes;
  t.check(none === false &&
          back.stsmailfactorfailures === plain.attributes
            .stsmailfactorfailures &&
          JSON.stringify(back.title) === JSON.stringify(plain.attributes
            .title),
          'C. with nothing to keep, the whole image goes back',
          JSON.stringify(back.stsmailfactorfailures));
  log.debug("Leaving theDirectory().");
}

function theInventory(t) {
  log.debug("Entering theInventory().");
  require('../common/protocol_stack');
  const realms = require('../common/realms');
  const scope = require('../persistence/write_scope');
  const declared = {};
  realms.handles().forEach(function (row) {
    if (row.independent && !/^test\./.test(row.handle)) {
      declared[row.handle] = row.independent;
    }
  });
  const want = Object.keys(INDEPENDENT_STORES).sort();
  const got = Object.keys(declared).sort();
  t.check(JSON.stringify(got) === JSON.stringify(want),
          'D. the stores declared independent are exactly the inventory',
          JSON.stringify({
            missing: want.filter(function (h) {
              return got.indexOf(h) < 0;
            }),
            unargued: got.filter(function (h) {
              return want.indexOf(h) < 0;
            }) }));
  const attrs = Object.keys(scope.independentDeclared().attributes).sort();
  t.check(JSON.stringify(attrs) === JSON.stringify(INDEPENDENT_ATTRIBUTES),
          'D. the attributes declared independent are exactly the inventory',
          JSON.stringify(attrs));
  BY_CONSTRUCTION.forEach(function (file) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    t.check(!/write_scope|writeScope/.test(text),
            'D. ' + file + ' never reaches the write scope, so nothing it ' +
            'records enters a unit');
  });
  log.debug("Leaving theInventory().");
}

async function run(t) {
  log.debug("Entering run().");
  // THE COMPOSITION ROOT FIRST: a module the sections below require
  // installs a default instance of what the root installs (vc_claims), and
  // the root then refuses to install its own. The whole stack is loaded
  // before anything else, as the service loads it.
  require('../common/protocol_stack');
  await theMechanism(t);
  await theRealOne(t);
  theDirectory(t);
  theInventory(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_independent_writes',
  describe: 'what an operation spent stays spent when it is rolled back ' +
            '(#1590 P2): independent stores and attributes, a DPoP replay ' +
            'after an abort, forty concurrent spends, and the inventory',
  run: run
};

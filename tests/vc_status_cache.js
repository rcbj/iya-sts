// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/vc_status_cache.js
//
// ===========================================================================
// A FETCHED STATUS LIST IS KEPT FOR WHAT IT WAS VERIFIED AGAINST
// (2026-12-22).
//
// A foreign issuer's status list is verified with the key that verified the
// credential, once, and then cached. The cache's key was the form and the
// URI, so the verdict reached under one issuer's key answered for another
// issuer's credential, another realm's and, for a Bitstring list, another
// status purpose; and one issuer's credential naming another's list made that
// list "unusable" for its owner for thirty seconds.
//
//   A  one issuer's list does not answer for another issuer's credential
//   B  and a failure under the other's key does not refuse the owner's
//   C  nor does one realm's answer serve another realm
//   D  a list fetched for one purpose does not answer for the other
//   E  what may be shared still is: the same issuer, realm and purpose
//      fetch once
//   F  a CWT list, whose key its own chain names, is kept per set of anchors
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'vc_status_cache',
  level: process.env.LOG_LEVEL || 'info' });

const HttpStatus = require('../common/http_status');
const realms = require('../common/realms');
const stsCrypto = require('../common/crypto');
const codec = require('../oid4vc/vc_status_codec');
const statusModule = require('../oid4vc/vc_status');

const REALM = 'vc-status-cache';
const LIST = 'https://issuer.example/list/';
const BITS = 131072;

function pairOf() {
  log.debug("Entering pairOf().");
  log.debug("Leaving pairOf().");
  return nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

async function run(t) {
  log.debug("Entering run().");
  const alice = pairOf();
  const bob = pairOf();
  const made = realms.get(REALM) ? { ok: true } :
    realms.create({ id: REALM, name: REALM });
  t.check(made.ok, 'a realm of this run\'s own',
          (made.errors || []).join(' '));
  let fetches = 0;
  // Every list at these addresses is ALICE's, whoever asks.
  const status = new statusModule.VcStatus(Object.assign(
    statusModule.VcStatus.defaultDeps(), {
      fetchPublished: async function (uri) {
        fetches += 1;
        const now = Math.floor(Date.now() / 1000);
        const claims = /bitstring/.test(uri) ? {
          vc: { credentialSubject: { type: 'BitstringStatusList',
            statusPurpose: 'revocation',
            encodedList: codec.encodedList(Buffer.alloc(BITS / 8)) } }
        } : { sub: uri, iat: now, ttl: 600, status_list: codec.tslJson(
          { bits: 1, bytes: Buffer.alloc(16) }) };
        return { ok: true, status: HttpStatus.OK, contentType: '',
                 body: Buffer.from(stsCrypto.signJws(claims, alice.privateKey,
                   { algorithm: 'ES256', header: { alg: 'ES256',
                     typ: 'statuslist+jwt' } })) };
      }
    }));
  const ask = function (path, who, realmId) {
    return realms.run(realms.get(realmId || realms.DEFAULT_ID), function () {
      return status.checkPresented({ own: false, format: 'dc+sd-jwt',
        key: who.publicKey, algs: ['ES256'],
        claims: { status: { status_list: { idx: 1, uri: LIST + path } } } });
    });
  };
  const purpose = function (path, which) {
    return status.checkPresented({ own: false, format: 'jwt_vc_json',
      key: alice.publicKey, algs: ['ES256'], claims: {}, credentialStatus: [
        { type: 'BitstringStatusListEntry', statusPurpose: which,
          statusListIndex: '1', statusListCredential: LIST + path }] });
  };
  const verdict = function (answer) {
    return (answer.ok ? 'ok' : 'refused') + ' ' + answer.detail;
  };

  try {
    const own = await ask('a', alice);
    t.check(own.ok, 'the issuer\'s own list is accepted', verdict(own));
    const borrowed = await ask('a', bob);
    t.check(!borrowed.ok, 'A. and does not answer for a credential another ' +
            'issuer signed', verdict(borrowed));

    const spoiled = await ask('b', bob);
    const owner = await ask('b', alice);
    t.check(!spoiled.ok && owner.ok, 'B. another issuer\'s credential ' +
            'naming a list does not make it unusable for its owner',
            verdict(spoiled) + ' / ' + verdict(owner));

    await ask('c', alice);
    const before = fetches;
    const there = await ask('c', alice, REALM);
    t.check(there.ok && fetches === before + 1, 'C. another realm fetches ' +
            'and verifies for itself', String(fetches - before));

    const revocation = await purpose('bitstring', 'revocation');
    const suspension = await purpose('bitstring', 'suspension');
    t.check(revocation.ok, 'a revocation list answers a revocation entry',
            verdict(revocation));
    t.check(!suspension.ok, 'D. and not a suspension entry',
            verdict(suspension));

    await ask('e', alice);
    const once = fetches;
    const again = await ask('e', alice);
    t.check(again.ok && fetches === once, 'E. the same issuer\'s list in ' +
            'the same realm is fetched once', String(fetches - once));

    const asked = [];
    const cwt = function (anchors) {
      return status.checkPresented({ own: false, format: 'mso_mdoc',
        claims: {}, coseReference: { idx: 1, uri: LIST + 'cwt' },
        cwtAnchorsPem: anchors, cwtKeyFor: async function () {
          asked.push(anchors);
          throw new Error('not under these anchors');
        } });
    };
    await cwt('one');
    await cwt('one');
    await cwt('two');
    t.equal(asked.join(), 'one,two', 'F. a CWT list\'s verdict is kept per ' +
            'set of anchors');
  } finally {
    statusModule.forgetFetched();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'vc_status_cache',
  describe: 'a fetched status list answers only for the issuer, realm and ' +
            'purpose it was verified for',
  run: run
};

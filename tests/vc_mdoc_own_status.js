// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/vc_mdoc_own_status.js — THIS REALM'S OWN mdoc HAS ITS STATUS LOOKED
// UP, NOT FETCHED (#2716).
//
// `vc_status.ts` says a credential this realm signed is looked up in the
// realm's own entries, never fetched. An mdoc was the exception nobody
// meant: its MSO is signed by a document signer's certificate, so the
// Verifier took it for a foreign credential and fetched its Status List
// Token from this realm's own public URL. The first wallet to present this
// realm's mdoc over the wire (`tests/protocol/sts_oid4vp_mdoc_pq.js`) was
// refused with SELF_SIGNED_CERT_IN_CHAIN: the service did not trust its own
// listener's certificate. Nothing in process had caught it, because every
// in-process presentation of an own mdoc (`vc_mdoc_pq.js`,
// `vc_mdoc_issue.js`) called `vc_mdoc.ts`'s `verify()`, which leaves the
// status to the Verifier.
//
// Here the whole door: `buildVpRequest()` and `verifyAnswer()`, the
// presentation made by `tests/protocol/mdoc_wallet_kit.js`, the mdoc issued
// with a real status index. The issuer's host (`sts.test`) answers nobody,
// so a fetch would fail; the checks:
//
//   1. an ML-DSA-65 mdoc and an ES256 one this realm issued are accepted,
//      their status read from the entries ("index N is VALID");
//   2. the same index set INVALID, the presentation refused for that
//      reason, not for a list that could not be fetched;
//   3. `checkPresented()` with `ownCose` and a reference to a path this
//      realm does not publish, refused as not this realm's list; and,
//      the control, without `ownCose` the same reference is fetched and
//      "could not be used".
// ===========================================================================

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const helpers = require('../common/helpers');
const authority = require('../oid4vc/mdoc_authority');
const issue = require('../oid4vc/vc_mdoc_issue');
const vcStatus = require('../oid4vc/vc_status');
const verifier = require('../oid4vc/vc_verifier');
const vpConfig = require('../oid4vc/vc_verifier_config');
const W = require('./protocol/mdoc_wallet_kit');

const log = require('bunyan').createLogger({ name: 'vc_mdoc_own_status',
  level: process.env.LOG_LEVEL || 'info' });

const HOST = 'sts.test';
const ISSUER = 'https://' + HOST;
const TOUCHED = ['global.publicBaseUrl', 'keys.postQuantumSigning',
                 'oid4vp.requireStatusReference'];

function fakeReq() {
  log.debug("Entering fakeReq().");
  log.debug("Leaving fakeReq().");
  return { protocol: 'https', headers: { host: HOST }, query: {},
           get: function get(name) {
             log.debug("Entering get().");
             log.debug("Leaving get().");
             return String(name).toLowerCase() === 'host' ? HOST : '';
           } };
}

function statusCheckOf(verified) {
  log.debug("Entering statusCheckOf().");
  const out = ((verified && verified.checks) || []).filter(function (c) {
    return c.name === 'Credential status';
  })[0] || null;
  log.debug("Leaving statusCheckOf().");
  return out;
}

function failures(verified) {
  log.debug("Entering failures().");
  const out = JSON.stringify(((verified && verified.checks) || [])
    .filter(function (c) {
      return !c.ok;
    })).slice(0, 600);
  log.debug("Leaving failures().");
  return out;
}

// An mdoc this realm issues in `name`, with a real status index, for a
// device key of the kit's.
async function issueOwn(name, key) {
  log.debug("Entering issueOwn(). " + name);
  const pair = name === 'ES256'
    ? await authority.ensure(helpers.stsKeysFor(), ISSUER)
    : await authority.ensure(helpers.stsKeysFor(), ISSUER, name);
  const now = Date.now();
  const allocated = await vcStatus.allocate({ base: ISSUER,
    format: 'mso_mdoc', configId: 'IdentityCredentialMdoc',
    expiresAt: now + 86400000 });
  const built = await issue.issue({
    holderJwk: key.jwk,
    elements: issue.elementsOf({ given_name: 'Erika',
                                 family_name: 'Mustermann' },
                               now - 60000, now + 86400000),
    doctype: String(config.value('oid4vci.mdocDoctype')),
    namespace: String(config.value('oid4vci.mdocNamespace')),
    validFromMs: now - 60000, validUntilMs: now + 86400000,
    signedMs: now - 60000,
    dsKey: pair.dsKey, dsDer: pair.dsDer, dsAlg: pair.alg,
    coseAlg: W.COSE_ALG[name],
    status: { idx: Number(allocated.key),
              uri: vcStatus.tslMdocUri(ISSUER, pair.alg) } });
  log.debug("Leaving issueOwn().");
  return { key: allocated.key, credential: built.credential };
}

// The Verifier's whole door for one presentation.
async function presented(credential, key) {
  log.debug("Entering presented().");
  const record = verifier.buildVpRequest(fakeReq(),
    { format: 'mso_mdoc', responseMode: 'direct_post' });
  const query = record.request.dcql_query.credentials[0];
  const wanted = query.claims.map(function (c) {
    return c.path;
  });
  const transcript = W.sessionTranscript(record.clientId, record.nonce, null,
                                         record.request.response_uri);
  const out = await verifier.verifyAnswer(record, JSON.stringify(
    { [query.id]: [W.deviceResponse(credential, key, transcript, wanted)] }),
    { aud: record.clientId, kid: '' });
  log.debug("Leaving presented().");
  return out.verified;
}

async function body(t) {
  log.debug("Entering body().");
  config.setOverride('global.publicBaseUrl', ISSUER);
  config.setOverride('keys.postQuantumSigning', true);
  config.setOverride('oid4vp.requireStatusReference', 'all');
  vpConfig.setRequested(['given_name', 'family_name']);

  t.log.info('=== 1. this realm\'s own mdoc, its status looked up ===');
  const held = {};
  for (const name of ['ML-DSA-65', 'ES256']) {
    const key = W.deviceKey(name);
    const own = await issueOwn(name, key);
    held[name] = { key: key, own: own };
    const v = await presented(own.credential, key);
    const status = statusCheckOf(v);
    t.check(v && v.ok && status && status.ok &&
            /index \d+ is VALID/.test(status.detail) &&
            !/could not be used/.test(status.detail),
            '1 ' + name + '. accepted, its status read from this realm\'s ' +
            'entries rather than fetched from ' + HOST,
            failures(v) + ' ' + JSON.stringify(status));
  }

  t.log.info('=== 2. the same index revoked ===');
  const revoked = held['ML-DSA-65'];
  t.check(vcStatus.setStatus(revoked.own.key, vcStatus.INVALID,
                             'vc_mdoc_own_status'),
          '2a. (the control: the index is set INVALID)');
  const v = await presented(revoked.own.credential, revoked.key);
  const status = statusCheckOf(v);
  t.check(v && !v.ok && status && !status.ok &&
          /is INVALID/.test(status.detail),
          '2b. the presentation is refused because the entry says INVALID',
          failures(v));

  t.log.info('=== 3. the reference, and the control ===');
  const elsewhere = await vcStatus.checkPresented({ own: false,
    format: 'mso_mdoc', policy: 'all', ownCose: true,
    coseReference: { idx: Number(held.ES256.own.key),
                     uri: ISSUER + '/somewhere/else' } });
  t.check(!elsewhere.ok && /not one this realm publishes/.test(
            elsewhere.detail),
          '3a. ownCose with a path this realm does not publish is refused',
          JSON.stringify(elsewhere));
  const fetched = await vcStatus.checkPresented({ own: false,
    format: 'mso_mdoc', policy: 'all',
    coseReference: { idx: Number(held.ES256.own.key),
                     uri: vcStatus.tslMdocUri(ISSUER) },
    cwtKeyFor: function cwtKeyFor() {
      log.debug("Entering cwtKeyFor().");
      log.debug("Leaving cwtKeyFor(). Never reached.");
      throw new Error('not reached');
    } });
  t.check(!fetched.ok && /could not be used/.test(fetched.detail),
          '3b. the control: without ownCose the reference is fetched, and ' +
          HOST + ' answers nobody', JSON.stringify(fetched));
  log.debug("Leaving body().");
}

async function run(t) {
  log.debug("Entering run().");
  try {
    await body(t);
  } finally {
    TOUCHED.forEach(function (key) {
      config.clearOverride(key);
    });
    vpConfig.resetRequested();
    vcStatus.forgetFetched();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'vc_mdoc_own_status',
  describe: 'this realm\'s own mdoc has its status looked up in its ' +
            'entries, not fetched from its own public URL (#2716): ' +
            'accepted in ML-DSA-65 and ES256, refused once its index is ' +
            'INVALID, a foreign path refused, and the fetch kept for a ' +
            'foreign mdoc',
  run: run
};

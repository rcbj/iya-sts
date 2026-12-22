// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';

// ===========================================================================
// tests/mdoc_authority_held.js — A LOST mdoc CLAIM FINDS THE PAIR A SIBLING
// MADE (CI run #532).
//
// `GET /oid4vci/mdoc-iaca` timed out for every input of
// tests/protocol/sts_route_inputs.js in the cluster, cells and MariaDB
// modes, and the service logged STS-PKI-0288 "did not arrive within
// 15000ms" on both nodes. Every request that lost the mint claim waited for
// a pair it could never see: `MdocAuthority.pairFrom()` read the
// certificates from the keystore but the document signer's private key
// through the kid of the REQUEST'S OWN key set's row, and only the process
// that minted has that row. So each loser waited out the whole bound and
// then minted a second authority.
//
// This file stands in for the store-backed service without one: the
// keystore's held-row readers answer the pair a "sibling" minted, and the
// cluster claim answers `used` as it does to every loser. What it holds:
//
//   1. a key set with no mdoc rows of its own, whose claim is lost, gets
//      the sibling's IACA and document signer promptly, and mints nothing;
//   2. concurrent first requests in one process ask the claim ONCE and
//      share one authority;
//   3. a post-quantum pair minted by a process whose view of the set LAGS
//      the held one (the single-node and mariadb runs of
//      tests/protocol/sts_oid4vp_mdoc_pq.js) is still offered to the
//      siblings: joined to the held blob, at its generation, as an
//      enrichment the front process takes.
// ===========================================================================

delete process.env.CONFIG_FILE;

const keystore = require('../common/keystore');
const claims = require('../cluster/cluster_claims');
const mdocAuthority = require('../oid4vc/mdoc_authority');

const log = require('bunyan').createLogger({ name: 'mdoc_authority_held',
  level: process.env.LOG_LEVEL || 'info' });

const ISSUER = 'https://sts.test';
const REALM = 'mdoc-held';
// Far below the authority's 15 s wait and the route-input probe's 8 s
// request timeout: the pair is already held, so finding it is one read.
const PROMPT_MS = 2000;

function fresh() {
  log.debug("Entering fresh().");
  log.debug("Leaving fresh().");
  return new mdocAuthority.MdocAuthority(
    mdocAuthority.MdocAuthority.defaultDeps());
}

// The keystore and claim doors the authority reaches, replaced for the
// duration of `fn` and always put back.
async function withStubs(stubs, fn) {
  log.debug("Entering withStubs().");
  const saved = {
    held: keystore.credentialSignersHeldFor,
    priv: keystore.credentialSignerPrivateFor,
    remember: keystore.remember,
    publish: keystore.publishShared,
    join: keystore.joinCredentialSigners,
    claim: claims.claim
  };
  keystore.credentialSignersHeldFor = stubs.held;
  keystore.credentialSignerPrivateFor = stubs.priv;
  keystore.remember = stubs.remember;
  keystore.publishShared = stubs.publish;
  keystore.joinCredentialSigners = stubs.join || saved.join;
  claims.claim = stubs.claim;
  try {
    const out = await fn();
    log.debug("Leaving withStubs().");
    return out;
  } finally {
    keystore.credentialSignersHeldFor = saved.held;
    keystore.credentialSignerPrivateFor = saved.priv;
    keystore.remember = saved.remember;
    keystore.publishShared = saved.publish;
    keystore.joinCredentialSigners = saved.join;
    claims.claim = saved.claim;
  }
}

async function lostClaimFindsSibling(t) {
  log.debug("Entering lostClaimFindsSibling().");
  // The sibling: a key set with no realm mints without a claim and keeps
  // both rows on itself, private halves included.
  const sibling = { credentialSigners: [] };
  const made = await fresh().ensure(sibling, ISSUER);
  const rows = sibling.credentialSigners;
  let claimsAsked = 0;
  let written = 0;
  const stubs = {
    // What the store or the shared blob answers in another process:
    // public halves and certificates, no private key on the row.
    held: function (realmId) {
      if (realmId !== REALM) {
        return null;
      }
      return rows.map(function (one) {
        return { group: one.group, slot: one.slot, alg: one.alg,
                 kind: one.kind, pairedSlot: null,
                 publicJwk: one.publicJwk, certPem: one.certPem };
      });
    },
    priv: function (realmId, kid) {
      const row = rows.filter(function (one) {
        return realmId === REALM && one.publicJwk.kid === kid;
      })[0];
      return row ? row.privateKey : null;
    },
    remember: function () {
      written = written + 1;
    },
    publish: function () {
      written = written + 1;
      return true;
    },
    join: function () {
      written = written + 1;
      return true;
    },
    claim: async function () {
      claimsAsked = claimsAsked + 1;
      return { ok: false, reason: 'used' };
    }
  };
  // This process's view of the realm: the same realm, no mdoc rows.
  const here = { realm: REALM, kid: 'sts-test', credentialSigners: [] };
  const started = Date.now();
  const got = await withStubs(stubs, function () {
    return fresh().ensure(here, ISSUER);
  });
  const took = Date.now() - started;
  t.check(got && got.iacaPem === made.iacaPem &&
          got.dsPem === made.dsPem,
          '1a. a lost claim answers the IACA and document signer the ' +
          'sibling minted');
  t.check(took < PROMPT_MS,
          '1b. and answers promptly, not after the mint wait',
          took + 'ms');
  t.check(written === 0 && here.credentialSigners.length === 0,
          '1c. nothing is minted or written in this process',
          written + ' write(s)');
  t.check(!!got && !!got.dsKey && got.dsKid === made.dsKid,
          '1d. the document signer\'s private key is the sibling\'s',
          got ? got.dsKid : 'none');
  log.debug("Leaving lostClaimFindsSibling(). " + claimsAsked +
            " claim(s).");
}

async function concurrentShareOneMint(t) {
  log.debug("Entering concurrentShareOneMint().");
  let claimsAsked = 0;
  const stubs = {
    held: function () {
      return null;
    },
    priv: function () {
      return null;
    },
    remember: function () {
      return undefined;
    },
    publish: function () {
      return true;
    },
    claim: async function () {
      claimsAsked = claimsAsked + 1;
      return claimsAsked === 1 ? { ok: true, reason: '' }
                               : { ok: false, reason: 'used' };
    }
  };
  const keys = { realm: REALM + '-2', kid: 'sts-test',
                 credentialSigners: [] };
  const authority = fresh();
  const started = Date.now();
  const all = await withStubs(stubs, function () {
    const asks = [];
    for (let i = 0; i < 8; i++) {
      asks.push(authority.ensure(keys, ISSUER));
    }
    return Promise.all(asks);
  });
  const took = Date.now() - started;
  const distinct = new Set(all.map(function (one) {
    return one.iacaPem;
  }));
  t.check(claimsAsked === 1,
          '2a. eight concurrent first requests ask the claim once',
          claimsAsked + ' claim(s)');
  t.check(distinct.size === 1,
          '2b. and all eight answer one authority', distinct.size + '');
  t.check(took < PROMPT_MS, '2c. promptly', took + 'ms');
  log.debug("Leaving concurrentShareOneMint().");
}

async function laggingViewStillShares(t) {
  log.debug("Entering laggingViewStillShares().");
  const realms = require('../common/realms');
  const helpers = require('../common/helpers');
  const realm = REALM + '-3';
  realms.create({ id: realm, name: 'mdoc lagging view' });
  const savedClaim = claims.claim;
  claims.claim = async function () {
    return { ok: true, reason: '' };
  };
  let made = null;
  try {
    made = await fresh().ensure(helpers.stsKeysFor.of(realm), ISSUER,
                                'ML-DSA-65');
  } finally {
    claims.claim = savedClaim;
  }
  // THIS PROCESS'S VIEW: the set as it was, at generation 0, carrying the
  // pair just minted. THE HELD COPY: a sibling's generation 1 of the same
  // set, from before the pair. A whole-set offer of the view is refused.
  const live = helpers.stsKeysFor.of(realm);
  const slots = ['mdoc-iaca-pq', 'mdoc-ds-ml-dsa-65'];
  const held = JSON.parse(JSON.stringify(keystore.serialise(live)));
  held.generations = Object.assign({}, held.generations || {},
                                   { generation:
                                     keystore.generationOf(held) + 1 });
  held.credentialSigners = (held.credentialSigners || [])
    .filter(function (one) {
      return slots.indexOf(one.slot) < 0;
    });
  keystore.adoptShared(realm, held);
  const offers = [];
  keystore.setKeyPublisher(function (id, blob) {
    if (id === realm) {
      offers.push(blob);
    }
  });
  let joined = false;
  try {
    joined = keystore.joinCredentialSigners(realm, live, slots);
  } finally {
    keystore.setKeyPublisher(null);
  }
  const last = offers[offers.length - 1] || null;
  const offered = ((last && last.credentialSigners) || [])
    .map(function (one) {
      return one.slot;
    });
  t.check(!!made && joined && offered.indexOf(slots[0]) >= 0 &&
          offered.indexOf(slots[1]) >= 0,
          '3a. the ML-DSA-87 IACA and the ML-DSA-65 document signer of a ' +
          'lagging view are still offered to the siblings',
          JSON.stringify(offered));
  t.check(!!last && last.certB64 === held.certB64 &&
          keystore.generationOf(last) === keystore.generationOf(held) &&
          keystore.enriches(last, held),
          '3b. on the held set, at its generation: an enrichment the front ' +
          'process takes', last ? keystore.generationOf(last) + '' : 'none');
  const shared = (keystore.credentialSignersHeldFor(realm) || [])
    .filter(function (one) {
      return one.slot === slots[0];
    })[0];
  t.check(!!shared && !!made && shared.certPem === made.iacaPem,
          '3c. and the IACA is what this process now holds for the realm');
  log.debug("Leaving laggingViewStillShares().");
}

async function run(t) {
  log.debug("Entering run().");
  await lostClaimFindsSibling(t);
  await concurrentShareOneMint(t);
  await laggingViewStillShares(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'mdoc_authority_held',
  describe: 'a lost mdoc mint claim finds the pair a sibling made, ' +
            'promptly, and concurrent requests share one mint (CI #532)',
  run: run
};

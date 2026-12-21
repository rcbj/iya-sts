// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: revoked_jti_expiry.js
//
// ===========================================================================
// A REVOKED JTI IS KEPT UNTIL ITS TOKEN WOULD HAVE EXPIRED, AND THE REGISTER
// IS BOUNDED (#345, 2026-09-29).
//
// `common/admin_stats.js`'s `revokedJtis` held `true` per jti, and the hourly
// purge could date a revocation only through the token register's record —
// which that register's 5,000 cap forgets long before most tokens expire. So
// a revocation whose record had gone was kept for ever. It now carries the
// token's `exp`, the purge drops it at `exp` plus the clock skew, and
// `oauth2.maxRevokedJtis` bounds it at insert.
//
//   A. a revoked, unexpired token is refused (`isRevoked()`), before and
//      after a purge;
//   B. once its `exp` has passed, the purge drops the revocation although no
//      record of the token exists — and keeps one nobody dated;
//   C. at the cap the EXPIRED revocations are dropped, at most once a
//      minute per realm; an unexpired one is NEVER forgotten (ASVS 5.0.0
//      8.3.2, rcbj on #2372) — the register grows past the cap instead,
//      logged STS-OAUTH-1024 — and a mass revocation walks the register at
//      most once, not once per revocation.
//
// WHY IN PROCESS: the purge's clock and the cap are what is asserted, and
// neither can be reached over HTTP without waiting an hour or revoking a
// hundred thousand tokens. Each section runs in a realm of its own, so the
// revocations other files in this run leave in the default realm cannot
// decide the order the cap chooses.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const config = require('../common/config');
const realms = require('../common/realms');
const stats = require('../common/admin_stats');

const log = require('bunyan').createLogger({ name: 'revoked_jti_expiry',
  level: process.env.LOG_LEVEL || 'info' });

function nowSec() {
  log.debug("Entering nowSec().");
  log.debug("Leaving nowSec().");
  return Math.floor(Date.now() / 1000);
}

// Create a realm, hand it to `fn` inside it, and remove it however that
// goes — `realm_isolation.js`'s `withRealm()`. Awaited, because the purge
// answers a promise since #704 and the realm must outlive it.
async function inRealm(t, id, fn) {
  log.debug("Entering inRealm().");
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving inRealm().");
    return undefined;
  }
  try {
    log.debug("Leaving inRealm().");
    return await realms.run(made.realm, fn);
  } finally {
    realms.remove(id);
  }
}

function withSetting(key, value, fn) {
  log.debug("Entering withSetting().");
  config.setOverride(key, String(value));
  try {
    log.debug("Leaving withSetting().");
    return fn();
  } finally {
    config.clearOverride(key);
  }
}

async function sectionAB(t) {
  log.debug("Entering sectionAB().");
  t.log.info('A/B. refused while unexpired, dropped once expired');
  await inRealm(t, 'rj-expiry', async function () {
    const skewS = Number(config.value('oauth2.clockSkewS'));
    const now = nowSec();
    t.equal(stats.revoke('rj-live', 'this test', {}, now + 3600), true,
            'a token is newly revoked');
    t.equal(stats.revoke('rj-short', 'this test', {}, now + 60), true,
            'and a second, which expires in a minute');
    stats.revoke('rj-undated', 'this test');
    t.check(stats.isRevoked('rj-live') && stats.isRevoked('rj-short'),
            'a revoked, unexpired token is refused');
    // A purge now drops nothing: neither token has expired.
    const early = await stats.purgeExpiredTokens(Date.now());
    t.check(stats.isRevoked('rj-live') && stats.isRevoked('rj-short') &&
            stats.isRevoked('rj-undated'),
            'and a purge before either expires keeps all three',
            JSON.stringify(early));
    // Two minutes on, plus the skew: rj-short's token is past exp + skew.
    const later = await stats.purgeExpiredTokens((now + 120 + skewS) * 1000);
    t.check(!stats.isRevoked('rj-short'),
            'once its exp and the clock skew have passed, the purge drops ' +
            'the revocation — with no record of the token in the register, ' +
            'which is the case that was kept for ever before #345',
            JSON.stringify(later));
    t.check(stats.isRevoked('rj-live'),
            'and still refuses the token that has not expired');
    t.check(stats.isRevoked('rj-undated'),
            'and keeps a revocation nobody dated');
    // A later door that knows the exp dates an undated revocation.
    stats.revoke('rj-undated', 'this test, again', {}, now + 30);
    await stats.purgeExpiredTokens((now + 120 + skewS) * 1000);
    t.check(!stats.isRevoked('rj-undated'),
            'a revocation re-stated WITH an exp is dated by it and dropped');
    // An exp of 0 or garbage is "not stated", never "expired in 1970".
    stats.revoke('rj-garbage', 'this test', {}, 'not a number');
    await stats.purgeExpiredTokens((now + 120 + skewS) * 1000);
    t.check(stats.isRevoked('rj-garbage'),
            'an exp that is not a number is read as not stated, and kept');
  });
  log.debug("Leaving sectionAB().");
}

function sectionC(t) {
  log.debug("Entering sectionC().");
  t.log.info('C. the cap never forgets an unexpired revocation');
  inRealm(t, 'rj-cap', function () {
    const now = nowSec();
    t.equal(stats.revokedCount(), 0, 'a new realm starts with none');
    withSetting('oauth2.maxRevokedJtis', 4, function () {
      stats.revoke('c-300', 'this test', {}, now + 300);
      stats.revoke('c-100', 'this test', {}, now + 100);
      stats.revoke('c-undated', 'this test');
      stats.revoke('c-500', 'this test', {}, now + 500);
      t.equal(stats.revokedCount(), 4, 'four revocations fill the cap');
      const walks = stats.revocationReclaims();
      stats.revoke('c-900', 'this test', {}, now + 900);
      t.equal(stats.revokedCount(), 5,
              'a fifth unexpired revocation grows the register past the cap');
      t.check(stats.isRevoked('c-100') && stats.isRevoked('c-300') &&
              stats.isRevoked('c-500') && stats.isRevoked('c-undated') &&
              stats.isRevoked('c-900'),
              'nothing is forgotten — not the one expiring soonest, not the ' +
              'undated one');
      t.equal(stats.revocationReclaims(), walks + 1,
              'the first insert at the cap looked for expired revocations ' +
              'once');
      for (let i = 0; i < 1000; i++) {
        stats.revoke('c-mass-' + i, 'this test', {}, now + 600);
      }
      t.equal(stats.revokedCount(), 1005,
              'a mass revocation of a thousand at the cap keeps every one');
      t.check(stats.isRevoked('c-100') && stats.isRevoked('c-mass-0'),
              'the earliest revocation is still revoked after the mass one');
      t.equal(stats.revocationReclaims(), walks + 1,
              'and the thousand inserts walked the register no more: once ' +
              'a minute per realm, not once per revocation');
      stats.revoke('c-900', 'this test, again', {}, now + 900);
      t.equal(stats.revokedCount(), 1005,
              'revoking a jti already revoked is not an insert');
    });
  });
  // An EXPIRED revocation is what the cap drops, and only that.
  inRealm(t, 'rj-cap-exp', function () {
    const now = nowSec();
    withSetting('oauth2.maxRevokedJtis', 3, function () {
      stats.revoke('e-old', 'this test', {}, now - 3600);
      stats.revoke('e-400', 'this test', {}, now + 400);
      stats.revoke('e-undated', 'this test');
      t.equal(stats.revokedCount(), 3, 'one expired and two live fill it');
      stats.revoke('e-new', 'this test', {}, now + 50);
      t.check(!stats.isRevoked('e-old') && stats.isRevoked('e-new') &&
              stats.isRevoked('e-400') && stats.isRevoked('e-undated'),
              'at the cap the expired revocation is dropped and every ' +
              'unexpired one is kept');
      t.equal(stats.revokedCount(), 3, 'which made room for the new one');
    });
  });
  log.debug("Leaving sectionC().");
}

async function run(t) {
  log.debug("Entering run().");
  await sectionAB(t);
  await sectionC(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'revoked_jti_expiry',
  describe: 'a revoked jti carries its token\'s exp, is refused until then, ' +
            'is dropped by the purge after it with or without its record, ' +
            'and oauth2.maxRevokedJtis drops only expired revocations, ' +
            'never an unexpired one',
  run: run
};

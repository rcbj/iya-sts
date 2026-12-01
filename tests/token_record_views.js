// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: token_record_views.js
//
// ===========================================================================
// A TOKEN RECORD REACHES A VIEW THROUGH AN ALLOW-LIST READ FROM THE MODEL
// (#2392's follow-up on #2387; ASVS 5.0.0 8.3.2, #2321).
//
// The token register keeps members no answer may carry — `roles`, `groups`
// and `claimsAt` (#2372), `authorizationDetails`, `detailsUnknown`, `acr` and
// `amr` (#2321) — and every Management API answer is held to its model, so
// one leaking into `/admin-api/users` or `/admin-api/tokens` is a 500.
// `admin_stats.viewOfTokenRecord()` copies only what the model names. Held:
//
//   1. in a compiled tree the lists ARE the model's (`source: 'model'`), and
//      the fallback lists equal them, so the two cannot drift;
//   2. a record carrying every member the register keeps, and one it might
//      gain tomorrow, is copied with the model's members only;
//   3. a JWT recorded through `recordJwt()` with roles, groups, details,
//      `acr` and `amr` reaches `issuedList()` and `holdingsOf()` without them.
//
// MUTATION RECORD: the view returning the whole record turns 2b, 2c, 2d, 3b
// and 3c red; the holding view reading the issued list turns 2d red.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'token_record_views', level: process.env.LOG_LEVEL || 'info' });

// What the register keeps for matching and re-deciding, and one more a
// later change might add: none may reach a view.
const INTERNAL = ['roles', 'groups', 'rolesUnknown', 'groupsUnknown',
  'claimsAt', 'authorizationDetails', 'detailsUnknown', 'detailTypes',
  'acr', 'amr',
  'someFutureInternalMember'];

function sorted(list) {
  log.debug("Entering sorted().");
  log.debug("Leaving sorted().");
  return list.slice().sort().join(',');
}

function lists(t, stats) {
  log.debug("Entering lists().");
  t.log.info('=== 1. the lists are the model\'s ===');
  const allowed = stats.tokenViewAllowed();
  t.equal(allowed.source, 'model', '1a. in a compiled tree the members are ' +
          'read from the Management API\'s model');
  t.equal(sorted(stats.TOKEN_VIEW_FALLBACK.issued), sorted(allowed.issued),
          '1b. the issued fallback list equals IssuedRecord\'s members');
  t.equal(sorted(stats.TOKEN_VIEW_FALLBACK.holding), sorted(allowed.holding),
          '1c. the holding fallback list equals the members of ' +
          'UserDetail.tokensWithNoSession\'s item');
  t.check(INTERNAL.every(function (name) {
    return allowed.issued.indexOf(name) < 0 &&
      allowed.holding.indexOf(name) < 0;
  }), '1d. no internal member is in either model');
  log.debug("Leaving lists().");
}

function copies(t, stats) {
  log.debug("Entering copies().");
  t.log.info('=== 2. a record is copied with the model\'s members only ===');
  const record = { jti: 'j1', kind: 'access_token', key: 'j1', sub: 's',
                   username: 'alice', client_id: 'web', scope: 'openid',
                   exp: 9, iat: 1, revocable: true, sessionId: 'sid' };
  INTERNAL.forEach(function (name) {
    record[name] = name === 'amr' ? ['pwd'] : 'x';
  });
  const issued = stats.viewOfTokenRecord(record, 'issued');
  const holding = stats.viewOfTokenRecord(record, 'holding');
  t.check(issued.jti === 'j1' && issued.client_id === 'web' &&
          holding.jti === 'j1' && holding.sessionId === 'sid' &&
          holding.key === 'j1',
          '2a. the members the model names are copied',
          JSON.stringify({ issued: issued, holding: holding }));
  t.check(INTERNAL.every(function (name) {
    return !(name in issued);
  }), '2b. the issued view carries no internal member',
          JSON.stringify(Object.keys(issued)));
  t.check(INTERNAL.every(function (name) {
    return !(name in holding);
  }), '2c. the holding view carries no internal member',
          JSON.stringify(Object.keys(holding)));
  t.check(Object.keys(holding).every(function (name) {
    return stats.tokenViewAllowed().holding.indexOf(name) >= 0;
  }) && !('identifier' in stats.viewOfTokenRecord({ identifier: 'i' },
                                                   'holding')),
          '2d. the holding view is held to its own model, not the issued ' +
          'one');
  log.debug("Leaving copies().");
}

function lists_of_the_register(t, stats) {
  log.debug("Entering lists_of_the_register().");
  t.log.info('=== 3. the register\'s two lists ===');
  const jti = 'tr-views-' + require('crypto').randomBytes(6).toString('hex');
  const now = Math.floor(Date.now() / 1000);
  stats.recordJwt({ jti: jti, typ: 'Bearer', sub: 'urn:uuid:trv',
                    username: 'tr-views-alice', client_id: 'tr-views-client',
                    scope: 'openid', iat: now, exp: now + 600,
                    roles: ['viewer'], groups: ['staff'], acr: 'mfa',
                    amr: ['pwd', 'otp'],
                    authorization_details: [{ type: 'payment' }] },
                  'header.payload.signature', { grant: 'password' });
  const row = stats.issuedList().filter(function (one) {
    return one.jti === jti;
  })[0];
  t.check(!!row, '3a. the recorded token is in the issued list');
  t.check(!!row && INTERNAL.every(function (name) {
    return !(name in row);
  }), '3b. its row carries none of the register\'s internal members',
          JSON.stringify(row && Object.keys(row)));
  let held = null;
  stats.holdingsOf(['tr-views-alice']).forEach(function (value) {
    (value.tokens || []).forEach(function (one) {
      if (one.jti === jti) {
        held = one;
      }
    });
  });
  t.check(!!held && INTERNAL.every(function (name) {
    return !(name in held);
  }), '3c. nor does the person\'s holding of it',
          JSON.stringify(held && Object.keys(held)));
  log.debug("Leaving lists_of_the_register().");
}

module.exports = {
  name: 'token_record_views',
  describe: 'a token record reaches a view through an allow-list read from ' +
            'the Management API\'s model',
  run: function (t) {
    log.debug("Entering run().");
    const stats = require('../common/admin_stats');
    lists(t, stats);
    copies(t, stats);
    lists_of_the_register(t, stats);
    log.debug("Leaving run().");
  }
};

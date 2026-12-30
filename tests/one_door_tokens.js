// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: one_door_tokens.js
//
// ===========================================================================
// A TOKEN GOOD AT ONE DOOR IS REFUSED AT EVERY OTHER (#3625; #3028).
//
// A Transaction Token and a KAIF delegation grant are signed with the realm's
// own key and name a person and this issuer, so each door that reads a token
// has to look at what kind it is.
//
//   A. Each verifies only for the caller that asked for its kind, and never
//      for one that asked for the other's.
//   B. The kind is read in any case and with its media-type prefix.
//   C. Neither is a client's credential or an authorization grant.
// ===========================================================================

const assertionGrant = require('../oauth-oidc/assertion_grant');
const bcp = require('../oauth-oidc/oauth2_bcp');
const clientAuth = require('../oauth-oidc/client_auth');
const helpers = require('../common/helpers');

const log = require('bunyan').createLogger({
  name: 'one_door_tokens', level: process.env.LOG_LEVEL || 'info' });

const KINDS = [
  { typ: 'txntoken+jwt', option: 'transactionToken',
    name: 'Transaction Token' },
  { typ: 'kaif-grant+jwt', option: 'kaifGrant',
    name: 'KAIF delegation grant' }];

async function signed(typ) {
  log.debug('Entering signed().');
  const now = Math.floor(Date.now() / 1000);
  const out = await helpers.signJwtAsOffLoop({ iss: 'https://sts.example',
    sub: 'one-door-client', aud: 'https://sts.example', iat: now,
    exp: now + 60, jti: 'one-door-' + typ }, 'RS256', undefined,
  { header: { typ: typ } });
  log.debug('Leaving signed().');
  return out;
}

function reads(verify, token, opts) {
  log.debug('Entering reads().');
  try {
    const claims = verify(token, opts);
    log.debug('Leaving reads(). Read.');
    return !!claims;
  } catch (e) {
    log.debug('Caught in reads(): ' + e.message);
    return false;
  }
}

async function verifiers(t) {
  log.debug('Entering verifiers().');
  const plain = await signed('JWT');
  for (const [name, verify, base] of [
    ['verifyOwnJws', helpers.verifyOwnJws, {}],
    ['verifyOwnCompactJws', helpers.verifyOwnCompactJws,
      { algorithms: ['RS256'] }]]) {
    t.equal(reads(verify, plain, Object.assign({}, base)), true,
            'A. ' + name + ' reads an ordinary token');
    for (const kind of KINDS) {
      const token = await signed(kind.typ);
      t.equal(reads(verify, token, Object.assign({}, base)), false,
              'A. ' + name + ' refuses a ' + kind.name);
      for (const asked of KINDS) {
        const opts = Object.assign({ [asked.option]: true }, base);
        t.equal(reads(verify, token, opts), asked === kind,
                'A. ' + name + ' for a caller that reads a ' + asked.name +
                ', given a ' + kind.name);
        t.equal(reads(verify, plain, opts), false,
                'A. and that caller is given no ordinary token');
      }
    }
  }
  log.debug('Leaving verifiers().');
}

async function spellings(t) {
  log.debug('Entering spellings().');
  for (const kind of KINDS) {
    for (const typ of [kind.typ, kind.typ.toUpperCase(),
      'application/' + kind.typ]) {
      t.equal(helpers.oneDoorName(await signed(typ)), kind.name,
              'B. ' + typ);
    }
  }
  for (const typ of ['JWT', 'at+jwt', 'constructor', '__proto__']) {
    t.equal(helpers.oneDoorName(await signed(typ)), '', 'B. not ' + typ);
  }
  t.equal(helpers.oneDoorName('not a token'), '', 'B. nor what is no JWT');
  log.debug('Leaving spellings().');
}

async function credentials(t) {
  log.debug('Entering credentials().');
  for (const kind of KINDS) {
    const token = await signed(kind.typ);
    const seats = {
      'a client assertion': await clientAuth.verify({
        assertion: token, assertionType: clientAuth.ASSERTION_TYPE,
        clientId: 'one-door-client', method: 'private_key_jwt' }),
      'a client\'s authentication': await bcp.checkClientAuthentication({
        assertion: token }),
      'an authorization grant': await assertionGrant.verify({
        assertion: token })
    };
    for (const seat of Object.keys(seats)) {
      t.check(seats[seat].ok === false &&
        seats[seat].errorCode === 'STS-AGENT-0657' &&
        seats[seat].description.indexOf(kind.name) > 0,
      'C. a ' + kind.name + ' is not ' + seat,
      JSON.stringify(seats[seat]).slice(0, 300));
    }
  }
  log.debug('Leaving credentials().');
}

async function run(t) {
  log.debug('Entering run().');
  await verifiers(t);
  await spellings(t);
  await credentials(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'one_door_tokens',
  describe: 'a Transaction Token and a KAIF grant are refused at every ' +
    'door but their own',
  run: run
};

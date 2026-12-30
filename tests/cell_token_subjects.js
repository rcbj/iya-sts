// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_token_subjects.js
//
// ---------------------------------------------------------------------------
// WHERE A TOKEN EXCHANGE IS ANSWERED IN A SERVICE DEPLOYED AS CELLS (#3513).
// In process, with the cell map and the relay STUBBED, so what is asserted is
// the decision and not a second cell answering:
//
//   1. An ID Token or an access token is placed by its `jti`, as it was.
//   2. A continuation assertion is placed by the handle in it: its `jti` is
//      the other authorization server's and says nothing here.
//   3. A SAML 2.0 assertion is placed by its ID, which is stamped where it
//      is minted.
//   4. A new handle carries this cell's tag, and in single-cell mode none.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'cell_token_subjects',
  level: process.env.LOG_LEVEL || 'info' });

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const TYPE = 'urn:ietf:params:oauth:token-type:';

function jwt(claims) {
  log.debug('Entering jwt().');
  log.debug('Leaving jwt().');
  return [{ alg: 'ES256' }, claims].map(function (one) {
    return Buffer.from(JSON.stringify(one)).toString('base64url');
  }).join('.') + '.c2ln';
}

async function run(t) {
  log.debug('Entering run().');
  const cells = require('../common/cells');
  const placement = require('../common/cell_placement');
  const locator = require('../common/cell_locator');
  const helpers = require('../common/helpers');
  const Register = require('../oauth-oidc/continuation_register');
  const { OAuth2Server } = require('../oauth-oidc/oauth2');
  const saved = { isMulti: cells.isMulti, id: cells.id, all: cells.all,
                  relay: placement.relayIfElsewhere };
  let multi = true;
  const asked = [];
  const place = async function (body) {
    log.debug('Entering place().');
    asked.length = 0;
    const server = Object.assign(Object.create(OAuth2Server.prototype), {
      deps: { log: helpers.log, parseBody: helpers.parseBody,
              refreshTokenCrypto: { isEncrypted: function () {
                return false;
              } } } });
    await server.placeBackChannel({ baseUrl: '/oauth2/token', path: '/',
                 body: Object.assign({ grant_type: EXCHANGE }, body) }, {});
    log.debug('Leaving place().');
    return asked.join();
  };
  try {
    cells.isMulti = function () {
      return multi;
    };
    cells.id = function () {
      return 'usw2';
    };
    cells.all = function () {
      return [{ id: 'usw2' }, { id: 'cac1' }];
    };
    placement.relayIfElsewhere = function (req, res, value) {
      asked.push(value);
      return false;
    };
    const token = jwt({ jti: 'mine', identity_continuation_handle: 'h' });
    t.equal(await place({ subject_token: token,
      subject_token_type: TYPE + 'id_token' }), 'mine',
    '1. an ID Token is placed by its jti');
    t.equal(await place({ subject_token: token }), 'mine',
            '1. and so is a token that does not say its type');
    t.equal(await place({ subject_token: token,
      subject_token_type: TYPE + 'identity-continuation' }), 'h',
    '2. a continuation assertion is placed by its handle');
    t.equal(await place({ subject_token: jwt({ jti: 'theirs' }),
      subject_token_type: TYPE + 'identity-continuation' }), '',
    '2. and one with no handle is answered here');
    const xml = '<a:Assertion xmlns:a="urn:oasis:names:tc:SAML:2.0:' +
      'assertion" ID="_one"/>';
    t.equal(await place({ subject_token: Buffer.from(xml)
      .toString('base64url'), subject_token_type: TYPE + 'saml2' }), '_one',
    '3. a SAML assertion is placed by its ID');
    t.equal(await place({ subject_token: 'not xml',
      subject_token_type: TYPE + 'saml2' }), '',
    '3. and what is none is answered here');
    const tag = locator.tagOf('usw2');
    const handle = Register.handle();
    t.ok(tag && handle.slice(-tag.length) === tag,
         '4. a handle carries the tag of the cell that made it');
    multi = false;
    t.ok(Register.handle().slice(-tag.length) !== tag &&
      Register.handle().length === handle.length - tag.length,
    '4. and none in single-cell mode');
  } finally {
    cells.isMulti = saved.isMulti;
    cells.id = saved.id;
    cells.all = saved.all;
    placement.relayIfElsewhere = saved.relay;
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'cell_token_subjects',
  describe: 'A token exchange is answered in the cell that holds what its ' +
    'subject token rests on (#3513)',
  run: run
};

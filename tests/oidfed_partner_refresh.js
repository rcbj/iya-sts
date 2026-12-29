// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oidfed_partner_refresh.js
//
// ===========================================================================
// A PARTNER'S REFRESH TOKEN WHERE THE PARTNER WAS FOUND THROUGH A FEDERATION
// (#134, #930), in process over stub dependencies: the relationship holds no
// token address of its own, so the refresh is sent where the partner's Trust
// Chain says now, as this service was named at the sign-in; a partner that
// does not resolve is asked again later and the session is kept.
// ===========================================================================

require('../ldap/ldap_server');
const HttpStatus = require('../common/http_status');
const FederationSp = require('../federation/federation_sp').FederationSp;

const log = require('bunyan').createLogger({ name: 'oidfed_partner_refresh',
  level: process.env.LOG_LEVEL || 'info' });

const TOKEN = 'https://op.opr.test/token';

async function run(t) {
  log.debug("Entering run().");
  const seen = { asked: [], from: [], ended: 0 };
  let resolves = true;
  const record = { fedId: 'opr', fedPeer: 'https://op.opr.test',
                   fedTrustAnchor: 'https://ta.opr.test',
                   fedRefreshTokens: 'TRUE' };
  const deps = Object.assign(FederationSp.defaultDeps(), {
    authn: { sessionById: function (id) {
      return { id: id, username: 'opr' };
    } },
    federation: Object.assign({}, FederationSp.defaultDeps().federation, {
      get: function () { return record; },
      refreshesTokens: function () { return true; },
      isUsable: function () { return true; },
      openPartnerToken: function () { return 'the-refresh-token'; },
      sealPartnerToken: function (v) { return { ok: true, value: v }; },
      clientSecretOf: function () { return ''; },
      refreshAfterSeconds: function () { return 0; }
    }),
    oidfedRp: function () {
      return {
        isFederated: function () { return true; },
        clientAssertion: function () { return Promise.resolve('signed'); },
        effectiveRecord: function (req) {
          seen.from.push(req.protocol + '://' + req.get('host'));
          return Promise.resolve(resolves
            ? { ok: true, record: Object.assign({}, record, {
              fedTokenUrl: TOKEN, fedTokenAuth: 'private_key_jwt',
              fedClientId: 'https://us.opr.test' }) }
            : { ok: false, code: 'STS-FED-0148', why: 'not resolved' });
        }
      };
    },
    fedHttp: Object.assign({}, FederationSp.defaultDeps().fedHttp, {
      fetchJson: function (rec, field, options) {
        seen.asked.push({ url: String(rec[field] || ''),
                          form: options.form });
        return Promise.resolve({ ok: true, status: HttpStatus.OK, json: {
          access_token: 'next', token_type: 'Bearer', expires_in: 60 } });
      }
    })
  });
  const sp = new FederationSp(deps);
  sp.endForRefresh = function () {
    seen.ended += 1;
    return 'ended';
  };
  const entry = { fedId: 'opr', sessionId: 'opr-' + process.pid,
                  token: 'sealed', iss: 'https://op.opr.test', sub: 's',
                  endpoints: null, refreshes: 0,
                  at: { proto: 'https', host: 'us.opr.test' } };
  const done = await sp.refreshOne(entry);
  t.check(seen.asked.length === 1 && seen.asked[0].url === TOKEN &&
          seen.asked[0].form.client_assertion === 'signed' &&
          seen.from[0] === 'https://us.opr.test' && seen.ended === 0,
          '1. the refresh is sent to the address the Trust Chain gives, ' +
          'asked for as the sign-in was', JSON.stringify([done, seen]));
  resolves = false;
  const later = await sp.refreshOne(entry);
  t.check(later === 'retried' && seen.asked.length === 1 &&
          seen.ended === 0,
          '2. a partner that does not resolve is tried again later, and the ' +
          'session goes on', JSON.stringify([later, seen]));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'oidfed_partner_refresh',
  describe: 'a refresh at a partner found through a federation goes where ' +
            'its Trust Chain says',
  run: run
};

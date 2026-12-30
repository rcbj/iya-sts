// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/hardware_token_report_evidence.js
//
// ---------------------------------------------------------------------------
// AN ADMINISTRATOR WHO REPORTS A HARDWARE TOKEN LOST SAYS HOW THE REPORT WAS
// VERIFIED, in product, as for the other acts that take a factor off
// somebody (#1504). And which of a person's own acts that let somebody act
// for them ask for a recent sign-in.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({
  name: 'hardware_token_report_evidence',
  level: process.env.LOG_LEVEL || 'info' });

module.exports = {
  name: 'hardware_token_report_evidence',
  describe: 'a hardware token is reported lost with a statement of how the ' +
    'report was verified, in product',
  run: async function (t) {
    log.debug("Entering run().");
    require('../common/protocol_stack');
    const config = require('../common/config');
    const HttpStatus = require('../common/http_status');
    const adminApi = require('../mgmt-api/admin_api');
    const row = adminApi.ROUTES.filter(function (one) {
      return one.route === '/admin-api/hardware-tokens/:action';
    })[0];
    const act = function (mode, body) {
      log.debug("Entering act().");
      config.setOverride('global.mode', mode);
      log.debug("Leaving act().");
      return new Promise(function (resolve, reject) {
        const res = { locals: { apiCaller: { name: 'hre-admin', roles: [] } },
          statusCode: HttpStatus.OK, headersSent: false,
          status: function (code) {
            res.statusCode = code;
            return res;
          },
          set: function () { return res; },
          setHeader: function () { return res; },
          type: function () { return res; },
          json: function (sent) { return res.send(sent); },
          send: function (sent) {
            resolve({ status: res.statusCode, text: typeof sent === 'string'
              ? sent : JSON.stringify(sent) });
            return res;
          },
          end: function (sent) { return res.send(sent || ''); } };
        try {
          row.handler({ params: { action: 'lost' }, method: 'POST',
            headers: { 'content-type': 'application/json' }, query: {},
            body: JSON.stringify(body), originalUrl: '/x', socket: {},
            get: function () { return ''; } }, res);
        } catch (e) {
          reject(e);
        }
      }).finally(function () {
        config.clearOverride('global.mode');
      });
    };
    const KEY = 'example-keys/hre-nobody';
    for (const evidence of [undefined, '', 'short']) {
      const got = await act('product', { key: KEY, evidence: evidence });
      t.check(got.status === HttpStatus.BAD_REQUEST &&
              /evidence/.test(got.text),
              '1. product: refused with ' + JSON.stringify(evidence),
              got.status + ' ' + got.text.slice(0, 200));
    }
    const said = await act('product', { key: KEY,
      evidence: 'Called back on the number on file' });
    t.check(said.status === HttpStatus.NOT_FOUND,
            '1. product: with it, the register answers',
            said.status + ' ' + said.text.slice(0, 200));
    const open = await act('development', { key: KEY });
    t.check(open.status === HttpStatus.NOT_FOUND,
            '1. development: not asked', String(open.status));

    const ctx = { BASE: '/account-api', PORTAL: '/portal' };
    const agents = require('../portal/portal_agent_delegations')
      .accountOperations(ctx);
    const named = function (rows, id) {
      return rows.filter(function (one) {
        return one.operationId === id;
      })[0] || {};
    };
    const own = named(agents, 'actOnOwnAgentDelegation');
    t.check(named(agents, 'grantOwnAgentDelegation').recentAuth === true &&
            own.recentAuthFor({ action: 'resume' }) === true &&
            own.recentAuthFor({ action: 'suspend' }) === false &&
            own.recentAuthFor({ action: 'revoke' }) === false,
            '2. a grant and a resume ask for a recent sign-in; a ' +
            'suspension and a revocation do not');
    const delegate = named(require('../portal/portal_delegate')
      .accountOperations(ctx), 'setDelegate');
    t.check(delegate.recentAuthFor({ action: 'set' }) === true &&
            delegate.recentAuthFor({ action: 'clear' }) === false,
            '2. so does naming who may act for you, and clearing it does not');

    log.debug("Leaving run().");
  }
};

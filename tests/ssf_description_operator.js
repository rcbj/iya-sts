// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/ssf_description_operator.js
//
// ---------------------------------------------------------------------------
// `GET /ssf` DESCRIBES THE SURFACE; ITS STREAMS ARE THE OPERATOR'S. The page
// asks for no credential, so in product it names no stream and no allowed
// host, and the console's report (`/admin/ssf`) has both in every mode.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({
  name: 'ssf_description_operator', level: process.env.LOG_LEVEL || 'info' });

module.exports = {
  name: 'ssf_description_operator',
  describe: 'GET /ssf names streams and allowed hosts in development only; ' +
    'the console has them in every mode',
  run: async function (t) {
    log.debug("Entering run().");
    require('../common/protocol_stack');
    const config = require('../common/config');
    const ssf = require('../ssf/ssf');
    const streams = require('../ssf/ssf_streams');
    streams.createStream({ delivery: { method: streams.DELIVERY_POLL } },
      { issuer: 'https://sts.sdo.test', principal: 'sdo',
        audience: 'https://receiver.sdo.test' });
    config.setOverride('ssf.pushAllowedHosts', 'receiver.sdo.test');
    const described = function (mode) {
      config.setOverride('global.mode', mode);
      try {
        return ssf.description({ headers: { host: 'sts.sdo.test' },
          protocol: 'https', socket: {}, get: function () {
            return 'sts.sdo.test';
          } });
      } finally {
        config.clearOverride('global.mode');
      }
    };
    const product = described('product');
    t.check(product.streams.length === 0 &&
            product.push.allowedHosts.length === 0 && !!product.metadataUrl,
            'product: /ssf describes the surface and names no stream');
    config.setOverride('global.mode', 'product');
    let report = null;
    try {
      report = ssf.consoleReport({ headers: { host: 'sts.sdo.test' },
        protocol: 'https', socket: {}, get: function () {
          return 'sts.sdo.test';
        } });
    } finally {
      config.clearOverride('global.mode');
    }
    t.check(report.streams.length > 0 && report.push.allowedHosts.length === 1,
            'product: the console\'s own report has both');
    t.check(described('development').streams.length > 0,
            'development: it lists them');
    config.clearOverride('ssf.pushAllowedHosts');
    log.debug("Leaving run().");
  }
};

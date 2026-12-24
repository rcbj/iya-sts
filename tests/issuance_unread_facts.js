// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/issuance_unread_facts.js
//
// ---------------------------------------------------------------------------
// A FACT THAT CANNOT BE READ IS NOT A FACT THAT IS ABSENT.
//
// `issuance_gate.check()` gathers what its decision rests on. In product a
// reader that throws refuses the issuance (`STS-XACML-0363`); in development
// it goes on, as every other policy fault does (`failsOpenOnPolicyFault()`).
//
//   1. the risk, the registered device, the application's protocols and the
//      registration status, each in both modes;
//   2. with every reader answering, the same question is allowed in both;
//   3. the passkey profile and the dynamic-role switch, which are read by
//      the policy point and not the gate.
//
// IN PROCESS: no request can make a reader throw.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'issuance_unread_facts',
  level: process.env.LOG_LEVEL || 'info' });

module.exports = {
  name: 'issuance_unread_facts',
  describe: 'the issuance gate refuses in product when a fact it rests on ' +
    'cannot be read',
  run: async function (t) {
    const config = require('../common/config');
    require('../common/app');
    const gate = require('../common/issuance_gate');
    const errorCodes = require('../common/error_codes');
    const pep = require('../xacml/xacml_role_pep');
    const eligibility = require('../xacml/role_eligibility');

    const inMode = function (m, fn) {
      log.debug("Entering inMode(). " + m);
      config.setOverride('global.mode', m);
      try {
        log.debug("Leaving inMode().");
        return fn();
      } finally {
        config.clearOverride('global.mode');
      }
    };
    const planted = function () {
      throw new Error('planted');
    };
    // One export replaced while `fn` runs.
    const withFault = function (module, name, fn) {
      log.debug("Entering withFault(). " + name);
      const real = module[name];
      module[name] = planted;
      try {
        log.debug("Leaving withFault().");
        return fn();
      } finally {
        module[name] = real;
      }
    };
    const asked = {
      kind: gate.ISSUANCE.ACCESS_TOKEN, application: 'iuf-app',
      subject: { kind: 'user', name: 'iuf-person', authenticated: true },
      session: { events: [{ registeredDevice: { id: 'iuf-device' } }] }
    };
    gate.setDecider(function () {
      return { allowed: true, decision: 'Permit', roles: [], required: [] };
    });
    try {
      const clean = { development: null, product: null };
      Object.keys(clean).forEach(function (m) {
        clean[m] = inMode(m, function () {
          return gate.check(asked);
        });
        t.check(clean[m].allowed === true,
                '2. ' + m + ': with every fact read, it is issued',
                JSON.stringify(clean[m]));
      });
      [['the risk', require('../risk/risk_engine'), 'factsForIssuance'],
       ['the registered device', require('../common/device_recognition'),
        'current'],
       ['the application\'s protocols', require('../common/applications'),
        'declaredFamiliesFor'],
       ['the registration status', require('../common/registration_gate'),
        'blocks']].forEach(function (one) {
        const product = inMode('product', function () {
          return withFault(one[1], one[2], function () {
            return gate.check(asked);
          });
        });
        const development = inMode('development', function () {
          return withFault(one[1], one[2], function () {
            return gate.check(asked);
          });
        });
        const code = errorCodes.codeOf(product);
        t.check(product.allowed === false &&
                (code === 'STS-XACML-0363' ||
                 (one[2] === 'blocks' && product.disabled === true)),
                '1. product: ' + one[0] + ' that cannot be read refuses',
                code + ' ' + JSON.stringify(product));
        t.check(development.allowed === true,
                '1. development: ' + one[0] + ' that cannot be read does ' +
                'not', JSON.stringify(development));
      });

      const policy = require('../common/passkey_policy');
      const point = pep.XacmlRolePep ? new pep.XacmlRolePep(
        pep.XacmlRolePep.defaultDeps()) : null;
      config.setOverride('authn.deviceBoundSessions', true);
      const bound = ['product', 'development'].map(function (m) {
        return inMode(m, function () {
          return withFault(policy, 'selectionFor', function () {
            return point.deviceBoundRequiredOf('iuf-app');
          });
        });
      });
      config.clearOverride('authn.deviceBoundSessions');
      t.check(bound[0] === true && bound[1] === false,
              '3. a passkey profile that cannot be read requires a ' +
              'device-bound session in product, and not in development',
              JSON.stringify(bound));
      const applications = require('../common/applications');
      const selected = ['product', 'development'].map(function (m) {
        return inMode(m, function () {
          return withFault(applications, 'settingFor', function () {
            return eligibility.selectionOn('iuf-app');
          });
        });
      });
      t.check(selected[0] === true && selected[1] === false,
              '3. dynamic roles are taken as on in product when the switch ' +
              'cannot be read, and as off in development',
              JSON.stringify(selected));
    } finally {
      gate.setDecider(pep.decide);
    }
  }
};

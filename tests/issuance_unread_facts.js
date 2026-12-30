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
    log.debug("Entering run().");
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
      log.debug("Entering planted().");
      log.debug("Leaving planted(). Throws.");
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

      // A sign-in's risk the door asked for and could not have.
      const doored = Object.assign({}, asked, { risk: { unread: true } });
      const heard = ['product', 'development'].map(function (m) {
        return inMode(m, function () {
          return gate.check(doored);
        });
      });
      t.check(heard[0].allowed === false &&
              errorCodes.codeOf(heard[0]) === 'STS-XACML-0363' &&
              heard[1].allowed === true,
              '1. a sign-in whose risk its door could not read is refused in ' +
              'product and not in development', JSON.stringify(heard));

      // The realm's own state, and the entry a Kerberos service is.
      const ticket = Object.assign({}, asked, {
        kind: gate.ISSUANCE.KERBEROS_TICKET, application: 'HTTP/iuf.example' });
      [['whether the realm is being removed', require('../common/realms'),
        'retiringRefusal', asked],
       ['the application a Kerberos service is',
        require('../common/applications'), 'get', ticket]]
        .forEach(function (one) {
          const answers = ['product', 'development'].map(function (m) {
            return inMode(m, function () {
              return withFault(one[1], one[2], function () {
                return gate.check(one[3]);
              });
            });
          });
          t.check(answers[0].allowed === false &&
                  errorCodes.codeOf(answers[0]) === 'STS-XACML-0363' &&
                  answers[1].allowed === true,
                  '1. ' + one[0] + ' that cannot be read refuses in ' +
                  'product and not in development',
                  JSON.stringify(answers));
        });

      // One line a minute for each code, and a count of the rest.
      const interval = require('../common/log_interval');
      const at = Date.now();
      const lines = [0, 1, 2, 60 * 1000, 60 * 1000 + 1].map(function (ms) {
        return interval.due('iuf-one', at + ms);
      });
      t.check(lines[0] === '' && lines[1] === null && lines[2] === null &&
              /2 more/.test(String(lines[3])) && lines[4] === null &&
              interval.due('iuf-two', at + 1) === '',
              '4. a fault that repeats is logged once a minute with the ' +
              'count of the others, each code by itself',
              JSON.stringify(lines));

      const policy = require('../common/passkey_policy');
      const point = pep.XacmlRolePep ? new pep.XacmlRolePep(
        pep.XacmlRolePep.defaultDeps()) : null;
      config.setOverride('authn.deviceBoundSessions', true);
      let bound;
      try {
        bound = ['product', 'development'].map(function (m) {
          return inMode(m, function () {
            return withFault(policy, 'selectionFor', function () {
              return point.deviceBoundRequiredOf('iuf-app');
            });
          });
        });
      } finally {
        config.clearOverride('authn.deviceBoundSessions');
      }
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
      const carried = ['product', 'development'].map(function (m) {
        return inMode(m, function () {
          return withFault(applications, 'settingFor', function () {
            return eligibility.carriesFor('iuf-app');
          });
        });
      });
      t.check(carried[0] === false && carried[1] === false,
              '3. a stored choice of a dynamic role is carried in neither ' +
              'mode when the switch cannot be read', JSON.stringify(carried));
    } finally {
      gate.setDecider(pep.decide);
    }
  }
};

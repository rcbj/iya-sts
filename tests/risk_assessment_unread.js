// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/risk_assessment_unread.js
//
// ---------------------------------------------------------------------------
// A SIGN-IN'S RISK THAT COULD NOT BE READ IS SAID TO BE SO.
//
//   A. a dataset or the history that throws: `assess()` answers
//      `{ unread: true }`, and `riskOf()` and `factsOf()` carry it, which is
//      what the issuance gate refuses on (`issuance_unread_facts.js`);
//   B. an assessment that was made and could not be RECORDED is answered with
//      its score;
//   C. nobody to assess, and `risk.assessSignIns` off, are still "no facts".
//
// IN PROCESS, over a stand-in store: no request can make a store throw.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'risk_assessment_unread',
  level: process.env.LOG_LEVEL || 'info' });

module.exports = {
  name: 'risk_assessment_unread',
  describe: 'a sign-in whose risk could not be read is not one with no risk',
  run: async function (t) {
    log.debug("Entering run().");
    require('../common/protocol_stack');
    const config = require('../common/config');
    const { RiskEngine } = require('../risk/risk_engine');
    const real = RiskEngine.defaultDeps();
    const throwing = function (target, name) {
      return new Proxy(target, { get: function (from, key) {
        if (key === name) {
          return async function () {
            throw new Error('planted: ' + name);
          };
        }
        const value = from[key];
        return typeof value === 'function' ? value.bind(from) : value;
      } });
    };
    const engineWith = function (over) {
      return new RiskEngine(Object.assign({}, real, over));
    };
    const asked = { realm: 'default', subject: 'urn:uuid:rau',
      username: 'rau', sessionId: '', door: 'rau', clientId: '',
      context: { address: '192.0.2.77', credential: { kind: 'password' } },
      userAgent: 'rau' };
    const blind = engineWith({ datasets: throwing(real.datasets, 'lookup') });
    const unread = await blind.assess(asked);
    t.equal(JSON.stringify(unread), '{"unread":true}',
            'A. a lookup that throws is unread');
    t.equal(JSON.stringify(RiskEngine.riskOf(unread)), '{"unread":true}',
            'A. ... riskOf() carries it');
    t.equal(JSON.stringify(blind.factsOf(RiskEngine.riskOf(unread), ['pwd'],
              '1')), '{"unread":true}', 'A. ... and factsOf()');
    const deaf = engineWith({ store: throwing(real.store,
                                              'recordAssessment') });
    const made = await deaf.assess(asked);
    t.check(!!made && !made.unread && !!made.level &&
            Array.isArray(made.alerts),
            'B. one that could not be recorded keeps its level',
            JSON.stringify(made && made.level));
    t.check(!!RiskEngine.riskOf(made).level, 'B. ... for the policy');
    t.equal(await blind.assess(Object.assign({}, asked, { subject: '' })),
            null, 'C. nobody to assess is no facts');
    config.setOverride('risk.assessSignIns', 'false');
    try {
      t.equal(await blind.assess(asked), null,
              'C. and so is the engine turned off');
      t.equal(blind.factsOf({ unread: true }, [], ''), null,
              'C. ... whatever was read before');
    } finally {
      config.clearOverride('risk.assessSignIns');
    }

    // D. A person's standing the store could not give is unread for the
    // decision it was read for, and not one still held.
    const mute = engineWith({ store: throwing(real.store, 'subjectOf') });
    const about = { realm: 'default',
                    subject: { kind: 'user', name: 'rau-d' } };
    t.equal(JSON.stringify(await mute.loadStanding('default', 'rau-d',
              'urn:uuid:rau-d')), '{"unread":true}', 'D. it is unread');
    t.equal(JSON.stringify(mute.factsForIssuance(about)), '{"unread":true}',
            'D. ... to the issuance gate');
    // ... and each read that fails keeps it so.
    let clock = Date.now();
    const slow = engineWith({ store: throwing(real.store, 'subjectOf'),
      now: function () {
        return clock;
      } });
    await slow.loadStanding('default', 'rau-e', 'urn:uuid:rau-e');
    clock += 29000;
    await slow.loadStanding('default', 'rau-e', 'urn:uuid:rau-e');
    clock += 29000;
    t.equal(JSON.stringify(slow.factsForIssuance({ realm: 'default',
              subject: { kind: 'user', name: 'rau-e' } })), '{"unread":true}',
            'D. ... which a read that fails again renews');
    const back = engineWith({ store: Object.assign(Object.create(real.store),
      { subjectOf: async function () {
        return null;
      } }) });
    t.equal(await back.loadStanding('default', 'rau-d', 'urn:uuid:rau-d'),
            null, 'D. a person the store has none for has none');
    t.equal(back.factsForIssuance(about), null,
            'D. ... and the unread one is gone');

    // E. The KDC's own question.
    const authn = require('../authn/authn');
    const { Krb5PersonKeys } = require('../kerberos/krb5_person_keys');
    const personKeys = new Krb5PersonKeys(Krb5PersonKeys.defaultDeps());
    const principals = require('../kerberos/krb5_principals');
    const assessSignIn = authn.assessSignIn;
    const ask = async function (mode, answer) {
      config.setOverride('global.mode', mode);
      authn.assessSignIn = answer;
      try {
        return await personKeys.decideSignIn('rau', {});
      } finally {
        authn.assessSignIn = assessSignIn;
        config.clearOverride('global.mode');
      }
    };
    const unreadOne = async function () {
      return { unread: true };
    };
    const thrown = async function () {
      throw new Error('planted: assessSignIn');
    };
    for (const one of [['unread', unreadOne], ['thrown', thrown]]) {
      const refused = await ask('product', one[1]);
      t.check(!!refused && refused.refused === true &&
              refused.errorCode === 'STS-XACML-0363' &&
              refused.eText === 'authentication failed',
              'E. product: a Kerberos sign-in, ' + one[0] + ', is refused',
              JSON.stringify(refused));
      t.equal(await ask('development', one[1]), null,
              'E. development: ... and is let by');
    }
    // Its caller, where the question itself fails. The source is put back by
    // the module that installs it.
    const planted = {};
    ['personKeys', 'serviceKeys'].forEach(function (name) {
      planted[name] = function () {
        return null;
      };
    });
    planted.decideSignIn = async function () {
      throw new Error('planted: decideSignIn');
    };
    principals.setKeySource(planted);
    try {
      for (const mode of ['product', 'development']) {
        config.setOverride('global.mode', mode);
        const got = await principals.decideSignIn(['rau'], undefined, {});
        t.check(mode === 'product'
          ? !!got && got.errorCode === 'STS-XACML-0363' : got === null,
                'E. ' + mode + ': a question that threw is judged by the mode',
                JSON.stringify(got));
      }
    } finally {
      config.clearOverride('global.mode');
      personKeys.installSlots();
    }
    t.equal(await ask('product', async function () {
      return null;
    }), null, 'E. with nothing assessed the ticket is issued');
    log.debug("Leaving run().");
  }
};

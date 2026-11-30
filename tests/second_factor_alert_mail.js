// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: second_factor_alert_mail.js
//
// ===========================================================================
// ASVS 5.0.0 6.3.5, rcbj 2026-11-30: "send an alert for new countries or a
// new Tor exit. Also, notify on a failed second factor." In process.
//
//   A. The kinds told at any level: a new country and a Tor exit, and not
//      the reputation or deny lists.
//   B. The level: at the default line (MEDIUM) a LOW or UNSCORED sign-in
//      from a new country or a Tor exit is told, with only those kinds; a
//      LOW one showing only a new device or the reputation list is not; an
//      assessment with no `alertsAnyLevel` (made before it existed) is
//      told as before; a live session's re-assessment never is.
//   C. A refused second factor through the real channel and its outbox:
//      the first mails the person with when, the factor, advice that names
//      the password only where the first step was one, and the sign-ins
//      link; the next in `mail.secondFactorAlertWindowS` does not, whatever
//      the factor; a send the channel refused holds the window too (no
//      outbox row, so no second refusal); nothing without a transport or
//      with `mail.signInAlerts` off.
//   D. The sign-in service's door, in product: a second-factor step is
//      handed to the mail uses with its factor and whether its first step
//      was a password; a passwordless step, an emailed FIRST factor and a
//      decoy are not; nothing at all in development, where no first factor
//      was checked; a use that throws does not reach the caller.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'second_factor_alert_mail',
  level: process.env.LOG_LEVEL || 'info' });

function realmId(stem) {
  log.debug('Entering realmId().');
  log.debug('Leaving realmId().');
  return stem + '-' + nodeCrypto.randomBytes(3).toString('hex');
}

function withRealm(t, overrides, fn) {
  log.debug('Entering withRealm().');
  const realms = require('../common/realms');
  const id = realmId('second-factor-alert');
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename,
                               overrides: overrides || {} });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug('Leaving withRealm(). Not created.');
    return Promise.resolve();
  }
  log.debug('Leaving withRealm().');
  return Promise.resolve(realms.run(made.realm, function () {
    return fn(made.realm);
  })).finally(function () {
    realms.remove(id);
  });
}

// A directory of people for the channel's slot.
function stubDirectory(people) {
  log.debug('Entering stubDirectory().');
  log.debug('Leaving stubDirectory().');
  return {
    personEntry: function (u) {
      return people[u] ? { dn: 'uid=' + u,
                           attributes: Object.assign({}, people[u]) } : null;
    },
    personByMail: function () {
      return '';
    },
    writeMailFlag: function () {
      return true;
    }
  };
}

// A transport factory that keeps what it is handed.
function stubTransports() {
  log.debug('Entering stubTransports().');
  const sent = [];
  log.debug('Leaving stubTransports().');
  return {
    sent: sent,
    build: function () {
      return Promise.resolve({
        name: 'stub',
        send: function (message) {
          sent.push(message);
          return Promise.resolve({ providerId: 'p' + sent.length });
        },
        close: function () {
          return undefined;
        }
      });
    }
  };
}

// The real channel over stub transports, and the uses over it.
function channel(available) {
  log.debug('Entering channel().');
  const mailModule = require('../common/mail');
  const usesModule = require('../common/mail_uses');
  const transports = stubTransports();
  const m = new mailModule.Mail(Object.assign(mailModule.Mail.defaultDeps(),
                                              { transports: transports }));
  const u = new usesModule.MailUses(Object.assign(
    usesModule.MailUses.defaultDeps(), {
      mail: {
        send: m.send.bind(m),
        available: function () {
          return available === false ? false : m.available();
        },
        queuedWithin: m.queuedWithin.bind(m)
      }
    }));
  log.debug('Leaving channel().');
  return { m: m, u: u, transports: transports };
}

function settle() {
  log.debug('Entering settle().');
  log.debug('Leaving settle().');
  return new Promise(function (resolve) {
    setTimeout(resolve, 30);
  });
}

function rowsOf(m, template) {
  log.debug('Entering rowsOf().');
  log.debug('Leaving rowsOf().');
  return m.list().filter(function (r) {
    return r.template === template;
  });
}

function anyLevel(t) {
  log.debug('Entering anyLevel().');
  const { RiskEngine } = require('../risk/risk_engine');
  const of = RiskEngine.anyLevelKindsOf;
  t.equal(of([{ signal: 'tor-exit' }], false).join(','), 'anonymiser',
          'A1. a Tor exit is told at any level, as an anonymiser');
  t.equal(of([{ signal: 'new-device' }], true).join(','), 'new-country',
          'A2. a new country is told at any level; a new device is not');
  t.equal(of([{ signal: 'reputation' }, { signal: 'operator-deny' }],
             false).length, 0,
          'A3. the reputation and deny lists wait for the level line');
  log.debug('Leaving anyLevel().');
}

async function levels(t) {
  log.debug('Entering levels().');
  const { RiskEngine } = require('../risk/risk_engine');
  const told = [];
  const engine = new RiskEngine(Object.assign(RiskEngine.defaultDeps(), {
    lazy: function (name) {
      if (/mail_uses$/.test(name)) {
        return { signInAlert: function (who, facts) {
          told.push({ who: who, facts: facts });
          return { ok: true };
        } };
      }
      return require(name);
    }
  }));
  const base = { id: 'a1', at: Date.now(), phase: 'user', country: 'NZ',
                 credentialKind: 'password' };
  await withRealm(t, {}, async function () {
    t.check(engine.signedIn(Object.assign({}, base,
              { level: 'LOW', alerts: ['new-device', 'new-country'],
                alertsAnyLevel: ['new-country'] }), 'ann') &&
            told.length === 1 &&
            told[0].facts.kinds.join(',') === 'new-country',
            'B1. a LOW sign-in from a new country is told at the default ' +
            'line, with that kind alone', JSON.stringify(told));
    t.check(engine.signedIn(Object.assign({}, base,
              { level: 'UNSCORED', alerts: ['anonymiser'],
                alertsAnyLevel: ['anonymiser'] }), 'ann') &&
            told.length === 2 &&
            told[1].facts.kinds.join(',') === 'anonymiser',
            'B2. an UNSCORED sign-in from a Tor exit is told');
    t.check(!engine.signedIn(Object.assign({}, base,
              { level: 'LOW', alerts: ['anonymiser'],
                alertsAnyLevel: [] }), 'ann') && told.length === 2,
            'B3. a LOW sign-in on the reputation list alone is not told');
    t.check(!engine.signedIn(Object.assign({}, base,
              { level: 'LOW', alerts: ['new-country'] }), 'ann') &&
            told.length === 2,
            'B4. an assessment made before alertsAnyLevel is told as it ' +
            'was');
    t.check(engine.signedIn(Object.assign({}, base,
              { level: 'MEDIUM', alerts: ['new-device', 'new-country'],
                alertsAnyLevel: ['new-country'] }), 'ann') &&
            told.length === 3 &&
            told[2].facts.kinds.join(',') === 'new-device,new-country',
            'B5. at the line every kind is told');
    t.check(!engine.signedIn(Object.assign({}, base,
              { level: 'LOW', phase: 'session', alerts: ['new-country'],
                alertsAnyLevel: ['new-country'] }), 'ann') &&
            told.length === 3,
            'B6. a live session re-assessed is never told');
  });
  log.debug('Leaving levels().');
}

async function secondFactor(t) {
  log.debug('Entering secondFactor().');
  const mailModule = require('../common/mail');
  const original = mailModule.directory();
  mailModule.setDirectory(stubDirectory({
    ann: { mail: ['ann@example.com'] }
  }));
  try {
    await withRealm(t, {}, async function () {
      const { m, u, transports } = channel();
      const first = u.secondFactorRefused('ann', { method: 'totp',
                                                   firstFactor: 'password' });
      await settle();
      const text = String((transports.sent[0] || {}).text || '');
      t.check(first.ok &&
              rowsOf(m, 'second-factor-refused').length === 1 &&
              /second step \(an authenticator app\) was refused/.test(text) &&
              /somebody may know your password/.test(text) &&
              /\/portal\/sign-ins/.test(text) && /ann/.test(text),
              'C1. a refused second factor mails the person: when, which ' +
              'factor, the password advice, the sign-ins link', text);
      const second = u.secondFactorRefused('ann', { method: 'webauthn' });
      const third = u.secondFactorRefused('ann', { method: 'email' });
      t.check(!second.ok && !third.ok &&
              second.skipped === 'told in the window' &&
              rowsOf(m, 'second-factor-refused').length === 1,
              'C2. another refusal in the window, of any factor, mails ' +
              'nothing', JSON.stringify([second, third]));
    });
    await withRealm(t, {}, async function () {
      const { u, transports } = channel();
      u.secondFactorRefused('ann', { method: 'email',
                                     firstFactor: 'other' });
      await settle();
      const text = String((transports.sent[0] || {}).text || '');
      t.check(/\(an emailed code or link\) was refused/.test(text) &&
              !/password/.test(text) &&
              /what you use for your first sign-in step/.test(text),
              'C3. an emailed code is named as one, and a first step that ' +
              'was not a password is not called one', text);
    });
    await withRealm(t, {}, async function () {
      // A send the channel refuses (nobody holds an address) writes no
      // outbox row; the window still holds.
      const { m, u } = channel();
      const sends = [];
      const realSend = u.deps.mail.send;
      u.deps.mail.send = function (req) {
        sends.push(req);
        return realSend(req);
      };
      const first = u.secondFactorRefused('nobody', { method: 'totp' });
      const again = u.secondFactorRefused('nobody', { method: 'totp' });
      t.check(!first.ok && Array.isArray(first.refused) &&
              first.refused.length === 1 && sends.length === 1 &&
              again.skipped === 'refused in the window' &&
              m.list().length === 0,
              'C3b. a refused send holds the window: one refusal, not one ' +
              'per attempt', JSON.stringify([first, again]));
    });
    await withRealm(t, {}, async function () {
      const { m, u } = channel(false);
      const answer = u.secondFactorRefused('ann', { method: 'totp' });
      t.check(!answer.ok && m.list().length === 0,
              'C4. nothing is sent without a transport');
    });
    await withRealm(t, { 'mail.signInAlerts': false }, async function () {
      const { m, u } = channel();
      const answer = u.secondFactorRefused('ann', { method: 'totp' });
      t.check(!answer.ok && m.list().length === 0,
              'C5. nothing is sent with mail.signInAlerts off');
    });
  } finally {
    mailModule.setDirectory(original);
  }
  log.debug('Leaving secondFactor().');
}

function door(t) {
  log.debug('Entering door().');
  require('../common/app');
  const authn = require('../authn/authn');
  const uses = require('../common/mail_uses');
  const mode = require('../common/mode');
  const original = uses.secondFactorRefused;
  const verifies = mode.verifiesCredentials;
  const told = [];
  uses.secondFactorRefused = function (who, facts) {
    told.push({ who: who, method: facts && facts.method,
                first: facts && facts.firstFactor });
    return { ok: true };
  };
  try {
    mode.verifiesCredentials = function () {
      return false;
    };
    authn.noteSecondFactorRefused({ username: 'ann' }, 'totp');
    t.check(told.length === 0,
            'D0. in development, where no first factor was checked, ' +
            'nobody is mailed');
    mode.verifiesCredentials = function () {
      return true;
    };
    authn.noteSecondFactorRefused({ username: 'ann' }, 'totp');
    authn.noteSecondFactorRefused({ username: 'ann', firstAmr: ['pop'] },
                                  'password');
    t.check(told.length === 2 && told[0].who === 'ann' &&
            told[0].method === 'totp' && told[0].first === 'password' &&
            told[1].method === 'password' && told[1].first === 'other',
            'D1. a refused second factor is handed to the mail uses, with ' +
            'whether its first step was a password', JSON.stringify(told));
    told.length = 0;
    authn.noteSecondFactorRefused({ username: 'ann' }, 'totp');
    authn.noteSecondFactorRefused({ username: 'ann', passwordless: true },
                                  'webauthn');
    authn.noteSecondFactorRefused({ username: 'ann', primary: true },
                                  'email');
    authn.noteSecondFactorRefused({ username: 'ann', decoy: true },
                                  'email');
    authn.noteSecondFactorRefused({}, 'totp');
    t.check(told.length === 1,
            'D2. a first factor, a decoy and a step naming nobody are not');
    uses.secondFactorRefused = function () {
      throw new Error('the mail channel broke');
    };
    let threw = false;
    try {
      authn.noteSecondFactorRefused({ username: 'ann' }, 'totp');
    } catch (e) {
      log.debug('Caught in door(): ' + ((e && e.message) || e));
      threw = true;
    }
    t.check(!threw, 'D3. a use that throws does not reach the sign-in');
  } finally {
    uses.secondFactorRefused = original;
    mode.verifiesCredentials = verifies;
  }
  log.debug('Leaving door().');
}

module.exports = {
  name: 'second_factor_alert_mail',
  describe: 'A new country or a Tor exit is mailed at any level, and a ' +
            'refused second factor is mailed at most once in its window ' +
            '(ASVS 5.0.0 6.3.5)',
  run: async function (t) {
    log.debug('Entering run().');
    anyLevel(t);
    await levels(t);
    await secondFactor(t);
    door(t);
    log.debug('Leaving run().');
  }
};

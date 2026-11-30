// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mail_transport_resolution.js
//
// ===========================================================================
// MAIL IS ON WHEN A TRANSPORT IS CONFIGURED (rcbj, 2026-11-30).
//
// `mail.transport` `default` resolved to `off` in product whatever was
// configured, so an operator had to name the transport as well as configure
// it. It now resolves to the one transport whose settings are configured
// (`common/mail.ts`, `configuredTransports()` and `resolveTransport()`),
// and `off` when none is or more than one is. What is held here, each in a
// trust realm of its own:
//
//   1. product, `default`, nothing configured: off, basis `none`, and a
//      message refused STS-MAIL-0001 as before.
//   2. product, `default`, each transport's own settings: that transport,
//      basis `configured`, naming the settings — smtp by host and by preset,
//      ses by region and by configuration set, acs by endpoint and by
//      connection-string provider, gmail by key provider; the region the
//      `aws-ses-smtp` preset reads is the preset's, not SES's; and
//      mail.gmailSender alone configures nothing.
//   3. two configured: off, basis `ambiguous`, both candidates and their
//      settings named, STS-MAIL-0248 logged ONCE however often it is asked.
//   4. an explicit mail.transport keeps its meaning: `off` with a relay
//      configured is off, `smtp` is smtp, basis `named`.
//   5. development is unchanged: `default` captures whatever is configured.
//   6. status() carries `resolved` for Monitoring → Mail and its API answer.
//   7. the start: a transport `default` found configured that cannot be
//      built does not stop a product service and logs STS-MAIL-0249; the
//      same transport NAMED still stops it (STS-MAIL-0002).
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({
  name: 'mail_transport_resolution',
  level: process.env.LOG_LEVEL || 'info' });

// A realm id that no other run of this file uses at the same moment.
function realmId(stem) {
  log.debug('Entering realmId().');
  log.debug('Leaving realmId().');
  return stem + '-' + nodeCrypto.randomBytes(3).toString('hex');
}

function withRealm(t, realms, stem, overrides, fn) {
  log.debug('Entering withRealm(). ' + stem);
  const id = realmId(stem);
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

// The service's logger with its warn and error lines recorded, so a test
// can count the coded lines the channel writes.
function recordingLog() {
  log.debug('Entering recordingLog().');
  const helpers = require('../common/helpers');
  const lines = [];
  const out = Object.create(helpers.log);
  out.warn = function (message) {
    lines.push(String(message));
    return helpers.log.warn.apply(helpers.log, arguments);
  };
  out.error = function (message) {
    lines.push(String(message));
    return helpers.log.error.apply(helpers.log, arguments);
  };
  out.lines = lines;
  log.debug('Leaving recordingLog().');
  return out;
}

// A transport factory that builds nothing real and sends nothing.
function stubTransports() {
  log.debug('Entering stubTransports().');
  log.debug('Leaving stubTransports().');
  return {
    build: function (cfg) {
      return Promise.resolve({
        name: cfg.transport,
        send: function () {
          return Promise.resolve({ providerId: 'p' });
        },
        close: function () {
          return undefined;
        }
      });
    }
  };
}

function makeMail(overrides) {
  log.debug('Entering makeMail().');
  const mailModule = require('../common/mail');
  const deps = Object.assign(mailModule.Mail.defaultDeps(), overrides || {});
  log.debug('Leaving makeMail().');
  return new mailModule.Mail(deps);
}

const PRODUCT = { 'global.mode': 'product' };

function product(extra) {
  log.debug('Entering product().');
  log.debug('Leaving product().');
  return Object.assign({}, PRODUCT, extra || {});
}

async function nothingConfigured(t, realms) {
  log.debug('Entering nothingConfigured().');
  const mailModule = require('../common/mail');
  const original = mailModule.directory();
  mailModule.setDirectory({
    personEntry: function (u) {
      return u === 'gus' ? { dn: 'uid=gus',
        attributes: { mail: ['gus@example.com'] } } : null;
    },
    personByMail: function () {
      return '';
    },
    groupEntry: function () {
      return null;
    },
    writeMailFlag: function () {
      return true;
    }
  });
  try {
    await withRealm(t, realms, 'mail-none', product(), async function () {
      const m = makeMail({ transports: stubTransports() });
      const r = m.resolveTransport();
      t.check(r.transport === 'off' && r.basis === 'none' &&
              r.settings.length === 0 && r.candidates.length === 0,
              '1a. product, default, nothing configured: off, basis none',
              JSON.stringify(r));
      t.check(!m.available(), '1b. and no transport is available');
      const sent = m.send({ username: 'gus', template: 'test-message' });
      t.check(!sent.ok && sent.refused[0].code === 'STS-MAIL-0001',
              '1c. a message is refused STS-MAIL-0001, as before',
              JSON.stringify(sent));
    });
  } finally {
    mailModule.setDirectory(original);
  }
  log.debug('Leaving nothingConfigured().');
}

async function eachTransport(t, realms) {
  log.debug('Entering eachTransport().');
  const cases = [
    ['2a', { 'mail.smtpHost': 'relay.example' }, 'smtp',
     ['mail.smtpHost']],
    ['2b', { 'mail.smtpPreset': 'google-workspace-relay' }, 'smtp',
     ['mail.smtpPreset']],
    ['2c', { 'mail.smtpPreset': 'aws-ses-smtp',
             'mail.sesRegion': 'eu-west-1' }, 'smtp', ['mail.smtpPreset']],
    ['2d', { 'mail.sesRegion': 'eu-west-1' }, 'ses', ['mail.sesRegion']],
    ['2e', { 'mail.sesConfigurationSet': 'idp' }, 'ses',
     ['mail.sesConfigurationSet']],
    ['2f', { 'mail.acsEndpoint': 'https://r.communication.azure.com' },
     'acs', ['mail.acsEndpoint']],
    ['2g', { 'mail.acsAuth': 'connection-string',
             'mail.acsConnectionStringProvider': 'vault' }, 'acs',
     ['mail.acsConnectionStringProvider']],
    ['2h', { 'mail.gmailKeyProvider': 'vault' }, 'gmail',
     ['mail.gmailKeyProvider']],
    ['2i', { 'mail.gmailSender': 'idp@example.com' }, 'off', []]
  ];
  for (const one of cases) {
    await withRealm(t, realms, 'mail-' + one[0], product(one[1]),
                    async function () {
      const m = makeMail({ transports: stubTransports() });
      const r = m.resolveTransport();
      t.check(r.transport === one[2] &&
              r.basis === (one[2] === 'off' ? 'none' : 'configured') &&
              JSON.stringify(r.settings) === JSON.stringify(one[3]) &&
              m.effectiveTransport() === one[2],
              one[0] + '. product, default, ' + Object.keys(one[1])
                .join(' and ') + ': ' + one[2], JSON.stringify(r));
    });
  }
  log.debug('Leaving eachTransport().');
}

async function ambiguous(t, realms) {
  log.debug('Entering ambiguous().');
  await withRealm(t, realms, 'mail-two',
                  product({ 'mail.smtpHost': 'relay.example',
                            'mail.gmailKeyProvider': 'vault' }),
                  async function () {
    const recorder = recordingLog();
    const m = makeMail({ transports: stubTransports(), log: recorder });
    const r = m.resolveTransport();
    t.check(r.transport === 'off' && r.basis === 'ambiguous' &&
            JSON.stringify(r.candidates) === '["smtp","gmail"]' &&
            JSON.stringify(r.settings) ===
              '["mail.smtpHost","mail.gmailKeyProvider"]',
            '3a. two configured: off, ambiguous, both named',
            JSON.stringify(r));
    m.resolveTransport();
    m.available();
    m.effectiveTransport();
    const coded = recorder.lines.filter(function (line) {
      return line.indexOf('STS-MAIL-0248') >= 0;
    });
    t.equal(coded.length, 1,
            '3b. STS-MAIL-0248 is logged once, however often it is asked');
  });
  log.debug('Leaving ambiguous().');
}

async function named(t, realms) {
  log.debug('Entering named().');
  await withRealm(t, realms, 'mail-named-off',
                  product({ 'mail.transport': 'off',
                            'mail.smtpHost': 'relay.example' }),
                  async function () {
    const r = makeMail({ transports: stubTransports() }).resolveTransport();
    t.check(r.transport === 'off' && r.basis === 'named',
            '4a. mail.transport off with a relay configured stays off',
            JSON.stringify(r));
  });
  await withRealm(t, realms, 'mail-named-smtp',
                  product({ 'mail.transport': 'smtp',
                            'mail.gmailKeyProvider': 'vault' }),
                  async function () {
    const r = makeMail({ transports: stubTransports() }).resolveTransport();
    t.check(r.transport === 'smtp' && r.basis === 'named',
            '4b. a named smtp is smtp, whatever else is configured',
            JSON.stringify(r));
  });
  log.debug('Leaving named().');
}

async function development(t, realms) {
  log.debug('Entering development().');
  await withRealm(t, realms, 'mail-dev',
                  { 'mail.smtpHost': 'relay.example' }, async function () {
    const r = makeMail({ transports: stubTransports() }).resolveTransport();
    t.check(r.transport === 'capture' && r.basis === 'development',
            '5a. development\'s default captures with a relay configured',
            JSON.stringify(r));
  });
  log.debug('Leaving development().');
}

async function status(t, realms) {
  log.debug('Entering status().');
  await withRealm(t, realms, 'mail-status',
                  product({ 'mail.sesRegion': 'eu-west-1' }),
                  async function () {
    const s = makeMail({ transports: stubTransports() }).status();
    t.check(s.transport === 'ses' && s.setting === 'default' &&
            s.resolved && s.resolved.basis === 'configured' &&
            JSON.stringify(s.resolved.settings) === '["mail.sesRegion"]' &&
            Array.isArray(s.resolved.candidates),
            '6a. status() reports the transport and why',
            JSON.stringify(s.resolved));
  });
  log.debug('Leaving status().');
}

async function startup(t, realms) {
  log.debug('Entering startup().');
  // ACS with a connection string and no store to read it from cannot be
  // built, whether or not its SDK is installed (STS-MAIL-0004 or 0005).
  const unbuildable = { 'mail.acsAuth': 'connection-string',
                        'mail.acsEndpoint':
                          'https://r.communication.azure.com' };
  await withRealm(t, realms, 'mail-start-default', product(unbuildable),
                  async function (realm) {
    const recorder = recordingLog();
    const m = makeMail({ log: recorder });
    t.equal(m.effectiveTransport(), 'acs',
            '7a. the configured acs is the transport');
    const problem = await m.startupProblem();
    t.check(!/STS-MAIL-0002/.test(problem) &&
            problem.indexOf(realm.id) < 0,
            '7b. a configured transport that cannot be built does not ' +
            'stop the start', problem);
    t.check(recorder.lines.some(function (line) {
      return line.indexOf('STS-MAIL-0249') >= 0 &&
             line.indexOf(realm.id) >= 0;
    }), '7c. it is logged STS-MAIL-0249, naming the realm',
            recorder.lines.join('\n'));
  });
  await withRealm(t, realms, 'mail-start-named',
                  product(Object.assign({ 'mail.transport': 'acs' },
                                        unbuildable)),
                  async function (realm) {
    const problem = await makeMail({}).startupProblem();
    t.check(/STS-MAIL-0002/.test(problem) && problem.indexOf(realm.id) >= 0,
            '7d. the same transport NAMED still stops the start ' +
            '(STS-MAIL-0002)', problem);
  });
  log.debug('Leaving startup().');
}

module.exports = {
  name: 'mail_transport_resolution',
  describe: 'mail.transport default in product: the transport whose ' +
            'settings are configured, off for none or more than one, and ' +
            'the start not stopped by one nobody named',
  run: async function (t) {
    log.debug('Entering run().');
    const realms = require('../common/realms');
    await nothingConfigured(t, realms);
    await eachTransport(t, realms);
    await ambiguous(t, realms);
    await named(t, realms);
    await development(t, realms);
    await status(t, realms);
    await startup(t, realms);
    log.debug('Leaving run().');
  }
};

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/outbound_every_call.js
//
// EVERY OUTBOUND CALL ASKS `security.outboundAllowedHosts` (#2481, rcbj,
// 2026-12-08). Until then nine dialers dialled whatever an administrator had
// configured without asking the list. For each, in product mode:
//
//   * a host the list does not name is refused under the dialer's own code,
//     and nothing reaches the listener;
//   * the same host once the list names it is dialled, at the address the
//     check answered (the pin), even though that address is private and
//     `security.blockPrivateAddresses` is on — an administrator configured
//     it (`vetHost()`'s `internalAllowed`).
//
// The dialers: a federation relationship's back channel (`fetchJson()`),
// `requestConfigured()`, the outbound SCIM client, the XACML PEP nudge (and
// its `urlVerdict()`), the audit export's host screen, the SMTP relay, the
// ICAP scanner, a Vault secret destination, and an attribute source's
// database. Then (M) the 1.1.x marker still reads an empty list as any host
// for them, and (Z) barrier-started callers in two realms whose lists differ
// are each answered from their own realm's list.
//
// The listener is a plain TCP server on the address `localhost` resolves to:
// it counts connections and answers nothing, so a dial is seen whatever the
// protocol, and every listed dial then fails in its own way afterwards. The
// settings and realms are put back however a check goes.

const path = require('path');
const net = require('net');
const dns = require('dns');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');

const log = require('bunyan').createLogger({
  name: 'test-outbound-every-call',
  level: process.env.STS_LOG_LEVEL || process.env.LOG_LEVEL || 'info'
});

// A TCP listener that counts connections and closes each one at once.
function counter(address) {
  log.debug("Entering counter(). " + address);
  return new Promise(function (resolve, reject) {
    const seen = { count: 0 };
    const server = net.createServer(function (socket) {
      seen.count += 1;
      socket.destroy();
    });
    server.on('error', reject);
    server.listen(0, address, function () {
      log.debug("Leaving counter().");
      resolve({ server: server, seen: seen, port: server.address().port });
    });
  });
}

// Waits a moment for a connection that may still be on its way.
function settle() {
  log.debug("Entering settle().");
  log.debug("Leaving settle().");
  return new Promise(function (resolve) {
    setTimeout(resolve, 150);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const config = require(ROOT + '/common/config');
  const realms = require(ROOT + '/common/realms');
  const errorCodes = require(ROOT + '/common/error_codes');
  const fed = require(ROOT + '/federation/federation_http');
  const where = await dns.promises.lookup('localhost');
  const listener = await counter(where.address);
  const host = 'localhost';
  const port = listener.port;
  const seen = listener.seen;
  const touched = ['global.mode', 'security.outboundAllowedHosts',
    'security.blockPrivateAddresses', 'security.outboundEmptyMeansAny',
    'xacml.pepNotify', 'malwareScan.enabled', 'malwareScan.url',
    'malwareScan.allowCleartext', 'malwareScan.timeoutMs',
    'auditExport.allowPrivateDestinations'];
  const made = [];
  // One dialer, both ways round: refused unlisted, dialled once listed.
  const both = async function (label, code, attempt, judge) {
    log.debug("Entering both(). " + label);
    config.setOverride('security.outboundAllowedHosts', 'unrelated.example');
    let before = seen.count;
    const refused = await attempt();
    await settle();
    t.check(judge.refused(refused) && seen.count === before,
            label + ': a host the list does not name is refused (' + code +
            ') and nothing is dialled', JSON.stringify(refused).slice(0, 400));
    config.setOverride('security.outboundAllowedHosts', host);
    before = seen.count;
    const dialled = await attempt();
    await settle();
    t.check(seen.count > before && judge.dialled(dialled),
            label + ': once the list names it, it is dialled at the address ' +
            'the check answered', JSON.stringify(dialled).slice(0, 400));
    log.debug("Leaving both().");
  };
  const caught = async function (fn) {
    log.debug("Entering caught().");
    try {
      const value = await fn();
      log.debug("Leaving caught(). Returned.");
      return { value: value, code: '', why: '' };
    } catch (e) {
      log.debug("Caught in caught(): " + ((e && e.message) || e));
      return { value: null, code: errorCodes.codeOf(e),
               why: String((e && e.message) || e) };
    }
  };
  const fromList = function (r) {
    return /outboundAllowedHosts/.test(JSON.stringify(r));
  };
  try {
    config.setOverride('global.mode', 'product');
    config.setOverride('security.blockPrivateAddresses', true);
    const url = 'https://' + host + ':' + port;

    // ------------------------------------------------------------- A
    const fedHttp = new fed.FederationHttp(fed.FederationHttp.defaultDeps());
    const record = { fedId: 'every-call', fedTokenUrl: url + '/token' };
    await both('A. a relationship\'s back channel (fetchJson)',
      'STS-FED-0255', function () {
        return fedHttp.fetchJson(record, 'fedTokenUrl');
      }, {
        refused: function (r) {
          return !r.ok && r.errorCode === 'STS-FED-0255' && fromList(r);
        },
        dialled: function (r) {
          return !r.ok && r.errorCode !== 'STS-FED-0255';
        }
      });

    // ------------------------------------------------------------- B
    await both('B. requestConfigured()', 'the caller\'s', function () {
      return fedHttp.requestConfigured(url + '/api');
    }, {
      refused: function (r) {
        return !r.ok && fromList(r);
      },
      dialled: function (r) {
        return !r.ok && !fromList(r);
      }
    });

    // ------------------------------------------------------------- C
    const scim = require(ROOT + '/scim/scim_client');
    const clients = new scim.ScimClients(scim.ScimClients.defaultDeps());
    await both('C. the outbound SCIM client', 'STS-SCIMC-0036', function () {
      return clients.exchange(url + '/scim/v2/Users', 'GET', {}, null, {});
    }, {
      refused: function (r) {
        return !r.ok && r.code === 'STS-SCIMC-0036' && fromList(r);
      },
      dialled: function (r) {
        return !r.ok && r.code !== 'STS-SCIMC-0036';
      }
    });

    // ------------------------------------------------------------- D
    const pepHttp = require(ROOT + '/xacml/xacml_pep_http');
    const notifier = new pepHttp.PepNotifier(Object.assign(
      pepHttp.PepNotifier.defaultDeps(), {
        signNudge: function () {
          return Promise.resolve('a.b.c');
        }
      }));
    config.setOverride('xacml.pepNotify', true);
    await both('D. the XACML PEP nudge', 'STS-XACML-0066', function () {
      return notifier.nudge(url + '/notify', 'pdp', { pep: 'pep-1' });
    }, {
      refused: function (r) {
        return !r.ok && fromList(r);
      },
      dialled: function (r) {
        return !r.ok && !fromList(r);
      }
    });
    config.setOverride('security.outboundAllowedHosts', 'unrelated.example');
    t.check(/outboundAllowedHosts/.test(
      notifier.urlVerdict(url + '/notify').why),
            'D3. the console row says why without dialling (urlVerdict)');
    config.setOverride('security.outboundAllowedHosts', host);
    t.equal(notifier.urlVerdict(url + '/notify').why, '',
            'D4. and says nothing once the list names the host');

    // ------------------------------------------------------------- E
    const AuditExport = require(ROOT + '/common/audit_export').AuditExport;
    const exporter = new AuditExport(AuditExport.defaultDeps());
    config.setOverride('auditExport.allowPrivateDestinations', true);
    config.setOverride('security.outboundAllowedHosts', 'unrelated.example');
    const screenedOut = await exporter.screenHost(host, true);
    t.check(!screenedOut.ok && screenedOut.code === 'STS-AUDIT-0005' &&
            fromList(screenedOut),
            'E1. an audit export host the list does not name is refused ' +
            '(STS-AUDIT-0005)', JSON.stringify(screenedOut));
    config.setOverride('security.outboundAllowedHosts', host);
    const screenedIn = await exporter.screenHost(host, true);
    t.check(screenedIn.ok && (screenedIn.addresses || [])
      .indexOf(where.address) >= 0,
            'E2. and passes once the list names it',
            JSON.stringify(screenedIn));

    // ------------------------------------------------------------- F
    const tm = require(ROOT + '/common/mail_transports');
    let built = null;
    const transports = new tm.MailTransports(Object.assign(
      tm.MailTransports.defaultDeps(), {
        load: function (name) {
          if (name === 'nodemailer') {
            return {
              createTransport: function (options) {
                built = options;
                return { sendMail: function () {
                  return Promise.reject(new Error('not sent'));
                } };
              }
            };
          }
          return require(name);
        }
      }));
    const relay = { transport: 'smtp', smtpHost: host, smtpPort: port,
                    smtpTls: 'starttls', smtpAuth: 'none', timeoutMs: 2000 };
    config.setOverride('security.outboundAllowedHosts', 'unrelated.example');
    const relayOut = await caught(function () {
      return transports.build(relay);
    });
    t.check(relayOut.code === 'STS-MAIL-0250' && built === null &&
            /outboundAllowedHosts/.test(relayOut.why),
            'F1. an SMTP relay the list does not name is refused ' +
            '(STS-MAIL-0250) and no transport is built',
            JSON.stringify(relayOut));
    config.setOverride('security.outboundAllowedHosts', host);
    const relayIn = await caught(function () {
      return transports.build(relay);
    });
    t.check(!relayIn.code && built && built.host === where.address &&
            built.tls && built.tls.servername === host,
            'F2. once listed the transport dials the checked address and ' +
            'still checks the certificate against the name',
            JSON.stringify({ code: relayIn.code, host: built && built.host,
                             servername: built && built.tls &&
                               built.tls.servername }));

    // ------------------------------------------------------------- G
    const MalwareScan = require(ROOT + '/common/malware_scan');
    config.setOverride('malwareScan.enabled', true);
    config.setOverride('malwareScan.allowCleartext', true);
    config.setOverride('malwareScan.timeoutMs', 1000);
    config.setOverride('malwareScan.url',
                       'icap://' + host + ':' + port + '/avscan');
    await both('G. the ICAP malware scanner', 'STS-CORE-0187', function () {
      return MalwareScan.scan(Buffer.from('a file'));
    }, {
      refused: function (r) {
        return !r.clean && fromList(r);
      },
      dialled: function (r) {
        return !r.clean && !fromList(r);
      }
    });

    // ------------------------------------------------------------- H
    const secrets = require(ROOT + '/common/secrets');
    const destination = { provider: 'vault', payload: 'password',
      label: 'every-call', endpoint: url, mount: 'secret',
      secretName: 'svc/every-call', credential: 'hvs.token',
      value: { username: 'svc', password: 'pw-every-call' } };
    await both('H. a Vault secret destination', 'STS-SECDEST-0019',
      function () {
        return caught(function () {
          return secrets.pushSecret(destination);
        });
      }, {
        refused: function (r) {
          return r.code === 'STS-SECDEST-0019' &&
                 /outboundAllowedHosts/.test(r.why);
        },
        dialled: function (r) {
          return !!r.code && r.code !== 'STS-SECDEST-0019';
        }
      });

    // ------------------------------------------------------------- I
    const Drivers = require(ROOT +
                           '/attribute-sources/attribute_source_drivers');
    let connection = null;
    const drivers = new Drivers(Object.assign(Drivers.defaultDeps(), {
      load: function (name) {
        if (name === 'knex') {
          return function (options) {
            connection = options.connection;
            return {
              select: function () {
                throw new Error('not read');
              },
              destroy: function () {
                return Promise.resolve();
              }
            };
          };
        }
        return {};
      },
      readSecret: function () {
        return Promise.resolve(null);
      }
    }));
    const source = { id: 'every-call', dialect: 'postgres', host: host,
      port: port, database: 'd', user: 'u', table: 't', keyColumn: 'k',
      columns: { c: 'c' } };
    config.setOverride('security.outboundAllowedHosts', 'unrelated.example');
    const sourceOut = await caught(function () {
      return drivers.lookup('', source, 'x');
    });
    t.check(sourceOut.code === 'STS-ATTR-0016' && connection === null &&
            /outboundAllowedHosts/.test(sourceOut.why),
            'I1. an attribute source the list does not name is refused ' +
            '(STS-ATTR-0016) and no pool is built', JSON.stringify(sourceOut));
    config.setOverride('security.outboundAllowedHosts', host);
    const sourceIn = await caught(function () {
      return drivers.lookup('', source, 'x');
    });
    t.check(sourceIn.code !== 'STS-ATTR-0016' && connection &&
            connection.host === where.address &&
            connection.ssl.servername === host,
            'I2. once listed the pool dials the checked address and still ' +
            'checks the certificate against the name',
            JSON.stringify({ code: sourceIn.code,
                             host: connection && connection.host }));

    // ------------------------------------------------------------- M
    // The 1.1.x marker (#2481's first half): an EMPTY list is any host
    // name for every one of these too.
    config.setOverride('security.outboundAllowedHosts', '');
    config.setOverride('security.outboundEmptyMeansAny', true);
    const loose = await fedHttp.vetHost(host, { internalAllowed: true });
    t.check(loose.ok && loose.address === where.address,
            'M1. with the marker an empty list still dials a configured ' +
            'host, pinned', JSON.stringify(loose));
    config.setOverride('security.outboundEmptyMeansAny', false);
    const strict = await fedHttp.vetHost(host, { internalAllowed: true });
    t.check(!strict.ok && fromList(strict),
            'M2. without it an empty list refuses the configured host',
            JSON.stringify(strict));

    // ------------------------------------------------------------- Z
    // Barrier-started callers in two realms whose lists differ, many
    // rounds, each answered from its own realm's list.
    config.clearOverride('security.outboundAllowedHosts');
    const realmA = realms.create({ id: 'oec-a', name: 'oec-a' });
    const realmB = realms.create({ id: 'oec-b', name: 'oec-b' });
    if (!realmA.ok || !realmB.ok) {
      t.bad('could not create the two realms',
            (realmA.errors || []).concat(realmB.errors || []).join(' '));
      log.debug("Leaving run(). No realms.");
      return;
    }
    made.push('oec-a', 'oec-b');
    realms.setOverride('oec-a', 'security.outboundAllowedHosts', host);
    realms.setOverride('oec-b', 'security.outboundAllowedHosts',
                       'unrelated.example');
    let wrong = 0;
    let asked = 0;
    for (let round = 0; round < 8; round++) {
      let open = null;
      const gate = new Promise(function (resolve) {
        open = resolve;
      });
      const racers = [];
      for (let i = 0; i < 16; i++) {
        const inA = i % 2 === 0;
        const realm = inA ? realmA.realm : realmB.realm;
        racers.push(gate.then(function () {
          return realms.run(realm, function () {
            return fedHttp.vetHost(host, { internalAllowed: true });
          });
        }).then(function (answer) {
          asked += 1;
          if (answer.ok !== inA) {
            wrong += 1;
          }
        }));
      }
      open();
      await Promise.all(racers);
    }
    t.equal(wrong, 0, 'Z1. ' + asked + ' parallel callers in two realms, ' +
            'each answered from its own realm\'s list');
  } finally {
    made.forEach(function (id) {
      realms.remove(id);
    });
    touched.forEach(function (key) {
      config.clearOverride(key);
    });
    listener.server.close();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'outbound_every_call',
  describe: 'every outbound call asks security.outboundAllowedHosts: nine ' +
            'dialers refused unlisted and dialled, pinned, once listed',
  run: run
};

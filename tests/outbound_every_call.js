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
//   * the same host once the list names it — and, since #2587, admits the
//     loopback address it resolves to — is dialled, at the address the
//     check answered (the pin). An administrator configured it, and it is
//     judged like any other address.
//
// The dialers: a federation relationship's back channel (`fetchJson()`),
// `requestConfigured()`, the outbound SCIM client, the XACML PEP nudge (and
// its `urlVerdict()`), the audit export's host screen, the SMTP relay, the
// ICAP scanner, a Vault secret destination, and an attribute source's
// database. Then (J) a cloud provider SDK's agent and its provider's own
// domains, (K) the ECS task metadata address, (L) a peer cell's addresses,
// (M) the 1.1.x marker still reading an empty list as any host for them,
// and (Z) barrier-started callers in two realms whose lists differ, each
// answered from its own realm's list.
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
    'security.outboundEmptyMeansAny',
    'xacml.pepNotify', 'malwareScan.enabled', 'malwareScan.url',
    'malwareScan.allowCleartext', 'malwareScan.timeoutMs',
    'auditExport.allowPrivateDestinations'];
  const made = [];
  // The list that names the host and admits the loopback address it
  // resolves to: in product the list judges every internal address, an
  // administrator's included (#2587).
  const listed = host + ',loopback';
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
    config.setOverride('security.outboundAllowedHosts', listed);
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
    config.setOverride('security.outboundAllowedHosts', listed);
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
    config.setOverride('security.outboundAllowedHosts', listed);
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
    config.setOverride('security.outboundAllowedHosts', listed);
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
    config.setOverride('security.outboundAllowedHosts', listed);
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

    // ------------------------------------------------------------- J
    // A cloud provider SDK's connection (`common/cloud_agent.ts`): an
    // unlisted endpoint override refused and nothing dialled, the
    // provider's own domain dialled without an entry, another provider's
    // domain refused, a metadata address refused even under the provider's
    // own suffix. The names are answered by a stubbed resolver at the
    // listener's address, and the SDKs' own options carry the agents.
    const CloudAgent = require(ROOT + '/common/cloud_agent');
    CloudAgent.reset();
    const names = {
      'localstack.test': where.address,
      'kms.us-east-1.amazonaws.com': where.address,
      'gmail.googleapis.com': where.address,
      'tenant.vault.azure.net': where.address,
      'evil.amazonaws.com': '169.254.169.254'
    };
    const realLookup = dns.lookup;
    dns.lookup = function (name, options, callback) {
      const done = typeof options === 'function' ? options : callback;
      const all = options && typeof options === 'object' && options.all;
      if (!Object.prototype.hasOwnProperty.call(names, name)) {
        return realLookup.apply(dns, arguments);
      }
      const address = names[name];
      const family = net.isIP(address);
      setImmediate(function () {
        if (all) {
          done(null, [{ address: address, family: family }]);
        } else {
          done(null, address, family);
        }
      });
      return undefined;
    };
    const http = require('http');
    const through = function (provider, name) {
      log.debug("Entering through(). " + provider + " " + name);
      log.debug("Leaving through().");
      return new Promise(function (resolve) {
        const request = http.get({ host: name, port: port, path: '/',
          agent: CloudAgent.forProvider(provider).http, timeout: 2000 },
        function (res) {
          res.resume();
          resolve({ code: '', why: 'answered ' + res.statusCode });
        });
        request.on('timeout', function () {
          request.destroy(new Error('timed out'));
        });
        request.on('error', function (e) {
          resolve({ code: errorCodes.codeOf(e),
                    why: String((e && e.message) || e) });
        });
      });
    };
    const cloud = async function (label, provider, name, expectDial) {
      log.debug("Entering cloud(). " + label);
      const before = seen.count;
      const out = await through(provider, name);
      await settle();
      const dialled = seen.count > before;
      t.check(expectDial ? dialled && out.code !== 'STS-CORE-0188' :
              !dialled && out.code === 'STS-CORE-0188', label,
              JSON.stringify(out));
      log.debug("Leaving cloud().");
    };
    try {
      config.setOverride('security.outboundAllowedHosts', 'unrelated.example');
      await cloud('J1. an AWS client\'s endpoint override the list does not ' +
                  'name is refused (STS-CORE-0188) and nothing is dialled',
                  'aws', 'localstack.test', false);
      config.setOverride('security.outboundAllowedHosts',
                         'localstack.test,loopback');
      await cloud('J2. and dialled, pinned, once the list names it', 'aws',
                  'localstack.test', true);
      // A list naming no host, only the loopback the stand-in resolver
      // answers (#2587).
      config.setOverride('security.outboundAllowedHosts', 'loopback');
      config.setOverride('security.outboundEmptyMeansAny', false);
      await cloud('J3. an AWS client reaches .amazonaws.com with a list ' +
                  'naming no host', 'aws', 'kms.us-east-1.amazonaws.com',
                  true);
      await cloud('J4. a Google client reaches .googleapis.com with a ' +
                  'list naming no host', 'gcp', 'gmail.googleapis.com', true);
      await cloud('J5. an Azure client reaches its vault with a list ' +
                  'naming no host',
                  'azure', 'tenant.vault.azure.net', true);
      await cloud('J6. an Azure client may not reach .amazonaws.com, a ' +
                  'provider it was not configured for', 'azure',
                  'kms.us-east-1.amazonaws.com', false);
      await cloud('J7. nor a Google client an Azure vault', 'gcp',
                  'tenant.vault.azure.net', false);
      await cloud('J8. a name under the provider\'s own suffix that ' +
                  'resolves to a metadata address is refused in product',
                  'aws', 'evil.amazonaws.com', false);
      await cloud('J9. and so is the metadata address itself, whatever the ' +
                  'list says', 'aws', '169.254.169.254', false);
    } finally {
      dns.lookup = realLookup;
    }
    const limits = secrets.sdkLimits;
    const awsOptions = limits.aws({ region: 'us-east-1' });
    const azureOptions = limits.azure();
    t.check(awsOptions.requestHandler.httpsAgent ===
              CloudAgent.forProvider('aws').https &&
            awsOptions.requestHandler.httpAgent ===
              CloudAgent.forProvider('aws').http &&
            azureOptions.agent === CloudAgent.forProvider('azure').https,
            'J10. the AWS clients\' request handler and the Azure clients\' ' +
            'pipeline are given their provider\'s agents');
    const captured = {};
    const sdkTransports = new tm.MailTransports(Object.assign(
      tm.MailTransports.defaultDeps(), {
        load: function (name) {
          if (name === '@aws-sdk/client-sesv2') {
            return { SESv2Client: function (options) {
              captured.ses = options;
            } };
          }
          if (name === '@azure/communication-email') {
            return { EmailClient: function (connection, options) {
              captured.acs = options;
            } };
          }
          return require(name);
        },
        readSecret: function () {
          return Promise.resolve('endpoint=https://x.communication.azure.com' +
                                 '/;accesskey=a2V5');
        }
      }));
    await caught(function () {
      return sdkTransports.build({ transport: 'ses', sesRegion: 'us-east-1',
                                   timeoutMs: 2000 });
    });
    await caught(function () {
      return sdkTransports.build({ transport: 'acs',
                                   acsAuth: 'connection-string',
                                   timeoutMs: 2000 });
    });
    t.check(!!captured.ses && captured.ses.requestHandler.httpsAgent ===
              CloudAgent.forProvider('aws').https &&
            !!captured.acs &&
              captured.acs.agent === CloudAgent.forProvider('azure').https,
            'J11. the SES and Communication Services mail clients are given ' +
            'their provider\'s agents', JSON.stringify({
              ses: !!captured.ses, acs: !!captured.acs }));

    // ------------------------------------------------------------- K
    // The ECS task metadata endpoint: the agent's own address, and nothing
    // else link-local.
    const CloudMetadata = require(ROOT + '/common/cloud_metadata');
    const ecs = [
      ['http://169.254.170.2/v4/abc', true],
      ['http://127.0.0.1:9', true],
      ['http://169.254.169.254/latest', false],
      ['http://169.254.170.23/', false],
      ['http://169.254.1.1/', false],
      ['http://[fe80::1]/', false],
      ['http://[fd00:ec2::254]/', false],
      ['http://metadata.google.internal/', false],
      ['http://ecs.example/', false],
      ['https://169.254.170.2/v4/abc', false]
    ];
    const ecsWrong = ecs.filter(function (one) {
      return CloudMetadata.ecsTaskEndpoint(one[0]).ok !== one[1];
    });
    t.check(ecsWrong.length === 0,
            'K1. only the ECS agent\'s address, or an address that is not ' +
            'link-local, over http and by address, is a task metadata ' +
            'endpoint', JSON.stringify(ecsWrong));
    const SpiffeTargets = require(ROOT + '/cluster/spiffe_targets');
    const task = await caught(function () {
      return SpiffeTargets.readTask('http://169.254.169.254');
    });
    t.check(/STS-CORE-0189/.test(task.why),
            'K2. the SPIFFE target reconcile does not read a task metadata ' +
            'address that is not the agent\'s', JSON.stringify(task));
    const ProcessMemory = require(ROOT + '/common/process_memory');
    const savedEcs = process.env.ECS_CONTAINER_METADATA_URI_V4;
    process.env.ECS_CONTAINER_METADATA_URI_V4 = 'http://169.254.169.254';
    let limit = 0;
    try {
      limit = ProcessMemory.ecsTaskLimit();
    } finally {
      if (savedEcs === undefined) {
        delete process.env.ECS_CONTAINER_METADATA_URI_V4;
      } else {
        process.env.ECS_CONTAINER_METADATA_URI_V4 = savedEcs;
      }
    }
    t.check(limit === null, 'K3. nor does the memory limit\'s read',
            String(limit));

    // ------------------------------------------------------------- L
    // A peer cell, in product: not at a metadata address, never by a name
    // that did not resolve here.
    const CellChannel = require(ROOT + '/common/cell_channel').CellChannel;
    t.check(CellChannel.peerAddressProblem('cell-b', [where.address]) ===
              '' &&
            /metadata/.test(CellChannel.peerAddressProblem('cell-b',
              ['10.0.0.5', '169.254.169.254'])) &&
            /metadata/.test(CellChannel.peerAddressProblem(
              'metadata.google.internal', ['10.0.0.6'])) &&
            /could not be resolved/.test(CellChannel.peerAddressProblem(
              'cell-b', ['cell-b'])),
            'L1. a peer cell resolved to a metadata address, named as one, ' +
            'or unresolved is not dialled in product; one resolved to an ' +
            'ordinary address is');

    // ------------------------------------------------------------- M
    // The 1.1.x marker (#2481's first half): an EMPTY list is any host
    // name for every one of these too.
    config.setOverride('security.outboundAllowedHosts', '');
    config.setOverride('security.outboundEmptyMeansAny', true);
    const loose = await fedHttp.vetHost(host);
    t.check(loose.ok && loose.address === where.address,
            'M1. with the marker an empty list still dials a configured ' +
            'host, pinned', JSON.stringify(loose));
    config.setOverride('security.outboundEmptyMeansAny', false);
    const strict = await fedHttp.vetHost(host);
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
    realms.setOverride('oec-a', 'security.outboundAllowedHosts', listed);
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
            return fedHttp.vetHost(host);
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

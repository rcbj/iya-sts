// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: outbound_calls.js
//
// ===========================================================================
// EVERY OUTBOUND CALL SITE, AND WHY IT MAY BE WHERE IT IS (ASVS 5.0.0 2.3.3,
// #1590). rcbj, 2026-12-16: "Our local database transaction shouldn't have a
// remote call wrapped up in it. Path to hell."
//
//   A. THE INVENTORY. Every source file that loads something a connection can
//      be opened with (node's transports, a cloud SDK, a mailer, an LDAP, SQL
//      or gRPC client, `fetch`), and every file that calls one of the
//      service's own outbound funnels with how many times it does, each with
//      the reason it is safe. A file nobody listed fails, and so does a
//      listed one that no longer does it, and a call added to a listed file.
//      The reason says which of these a site is:
//        read      it asks another party something and leaves nothing there
//                  that a rollback here would have to take back; it may run
//                  inside a request's unit, which is in memory and holds no
//                  store transaction
//        after     a write, sent once its operation has committed
//        outside   a write, sent with the operation committed before it and
//                  opened again after it (`writeScope.outside()`)
//        recorded  a write made between two units and undone there when it
//                  cannot be recorded here (`persistence/remote_intents.js`)
//        own       another process of this service, or its store
//        none      it opens no connection outwards
//   B. THE RULE, at run time: each funnel a WRITE goes through refuses it
//      while a unit is open, before anything is dialled, and a read passes.
//   C. No remote call runs inside a store transaction: no persistence driver
//      loads or calls anything in A but the database's own client, and the
//      one caller-supplied function that runs under a row lock
//      (`mergeKeys()`) is called synchronously, so it can wait for nothing.
//
// Browser code (`web_*.ts`) is not the service's and is left out.
// ===========================================================================

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'outbound_calls',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Directories that are not the service's own source.
const NOT_OURS = ['tests', 'docs', 'sdk', 'rust', 'companion', 'xacml-pep',
                  'deploy', 'node-ldapjs', 'models', 'types', 'icap-clamav',
                  'openbao', 'postgres', 'env', 'utilities', 'node_modules',
                  'apidocs', 'coverage', 'infra', 'embedded'];

// --- A: what opens a connection --------------------------------------------

const AWS = '@aws-sdk/client-';

const TRANSPORTS = {
  'admin-ui/node_health_admin.ts': ['fetch', 'read: this task\'s own ' +
    'metadata, for the node health page'],
  'attribute-sources/attribute_source_drivers.ts': ['mysql2 pg', 'read: an ' +
    'operator\'s SQL database, on a connection that is never this ' +
    'service\'s store\'s, with no unit\'s rows in it'],
  'cluster/spiffe_targets.js': [AWS + 'ecs ' + AWS +
    'elastic-load-balancing-v2 http', 'after: this node\'s own registration ' +
    'at its load balancer, made by a starting or stopping process and no ' +
    'request; the metadata read is a read'],
  'common/audit_export.ts': ['dgram http https net tls', 'after: the export ' +
    'job sends rows that are in the log already; the console\'s test ' +
    'message is sent outside'],
  'common/breached_passwords.ts': ['fetch', 'none: `fetch` is the function ' +
    'it is given, the funnel below'],
  'common/cell_attributes.ts': ['fetch', 'own: a person\'s attributes from ' +
    'their home cell, over the cell channel'],
  // rcbj's Q5 (#1590, 2026-12-17): "Undo the write in another cell". The
  // two operations that WRITE at another cell for an operation here — GNAP's
  // grant pull (`gnap/gnap_cells.ts`, `gnap-surrender-grant`) and PAR's
  // hand-over (`oauth-oidc/par.ts`, `adopt-pushed-request`) — are remote
  // acts made between two units (`persistence/remote_intents.js`), undone
  // there when they are not recorded here (`gnap-return-grant`,
  // `drop-pushed-request`).
  'common/cell_channel.ts': ['https', 'own: another cell of this service, ' +
    'whose handler commits a unit of its own before it answers; GNAP\'s ' +
    'grant pull and PAR\'s hand-over are made between two units and undone ' +
    'there when not recorded here (see above)'],
  'common/cloud_agent.ts': ['http https', 'none: the agents the cloud SDKs ' +
    'below connect through, which vet the host'],
  'common/commit_announcer.ts': ['http', 'own: this node\'s processes ' +
    'telling each other about a commit that has happened'],
  'common/crypto_impl/crypto_inventory.js': [AWS + 'ecs ' + AWS +
    'elastic-load-balancing-v2 ' + AWS + 'kms ' + AWS + 'secrets-manager ' +
    '@azure/identity @azure/keyvault-keys @azure/keyvault-secrets ' +
    '@google-cloud/compute @google-cloud/kms @google-cloud/secret-manager ' +
    '@grpc/grpc-js nodemailer', 'none: it names them, as the cryptography ' +
    'each uses'],
  'common/crypto_impl/door_kek.js': [AWS + 'kms @azure/keyvault-keys ' +
    '@google-cloud/kms', 'read: a data key wrapped or unwrapped by a key ' +
    'service, which stores nothing'],
  'common/healthcheck_probe.js': ['http https', 'own: a probe of this ' +
    'container\'s own listeners, in a process of its own'],
  'common/mail_transports.ts': [AWS + 'sesv2 @azure/communication-email ' +
    '@azure/identity nodemailer', 'after: a message is queued in its ' +
    'operation and sent by `mail.ts`\'s attempt()'],
  'common/malware_scan.ts': ['net tls', 'read: a verdict on an uploaded ' +
    'file, asked of the scanner'],
  'common/oidc_rp.ts': ['http https', 'own: this process\'s own ' +
    'authorization server, over loopback, whose handler is an operation of ' +
    'its own'],
  'common/outbound_limits.ts': ['http https', 'none: it wraps node\'s ' +
    'request functions with limits'],
  'common/outbound_tls.ts': ['https net tls', 'none: TLS options; its one ' +
    'socket is never connected'],
  'common/process_memory.ts': ['child_process fetch', 'own: a measurement ' +
    'of child processes of this one'],
  'common/request_pool.js': ['http', 'own: a request handed to a worker of ' +
    'this process'],
  'common/request_worker.ts': ['http', 'none: a listener'],
  'common/revocation_status.js': ['http https ldapjs', 'read: a CRL or an ' +
    'OCSP answer about a certificate'],
  'common/secrets.js': [AWS + 'secrets-manager @azure/identity ' +
    '@azure/keyvault-secrets @google-cloud/secret-manager https',
    'read: a secret, or a key wrapped, at start and from a job; the one ' +
    'write, pushSecret(), is sent outside (below)'],
  'common/version.js': ['child_process', 'none: git, on a checkout'],
  'debugger/debugger_api_process.ts': ['child_process', 'own: the embedded ' +
    'debugger\'s process'],
  'debugger/debugger_server.ts': ['http https', 'own: a request handed to ' +
    'the embedded debugger\'s process; its routes open no unit'],
  'federation/federation_http.ts': ['http https', 'read: the funnel; a ' +
    'write through it is refused inside a unit (B), so each caller below ' +
    'says what its call is'],
  'gnap/gnap_http.ts': ['http https', 'after: the push finish (below)'],
  'kerberos/krb5_kdc.js': ['dgram', 'none: a listener'],
  'ldap/ldap_server.js': ['ldapjs', 'none: a server'],
  'mgmt-api/admin_api_explorer.js': ['fetch', 'none: it runs in a browser'],
  'oauth-oidc/protected_resource_metadata.ts': ['http https', 'read: a ' +
    'resource\'s RFC 9728 metadata'],
  'oauth-oidc/request_object.ts': ['http https', 'read: a request object at ' +
    'a registered request_uri'],
  'oidfed/trust_chain.ts': ['fetch', 'none: `fetch` is the function it is ' +
    'given, the funnel below'],
  'persistence/knex_store.js': ['knex mysql2 pg', 'own: the store'],
  'persistence/sql_dialect.js': ['knex mysql2 pg', 'own: the store'],
  'pki/pki_service.ts': ['http', 'none: a listener'],
  'risk/risk_install.ts': ['https', 'read: a dataset, by a command line ' +
    'tool'],
  'saml/sp_metadata.ts': ['http https', 'read: a service provider\'s ' +
    'metadata'],
  'scim/scim_client.ts': ['http https ldapjs', 'after: a provisioning ' +
    'change is queued in its operation and sent by the delivery job; a ' +
    'lookup is a read; `ldapjs` parses a filter'],
  'server.js': ['http', 'none: the listeners'],
  'spiffe/spiffe_attestor_aws_iid.ts': [AWS + 'auto-scaling ' + AWS +
    'ec2 ' + AWS + 'eks ' + AWS + 'iam ' + AWS + 'organizations ' +
    '@aws-sdk/credential-providers', 'read: what the cloud says of a node'],
  'spiffe/spiffe_attestor_azure_imds.ts': ['@azure/arm-compute ' +
    '@azure/arm-resourcegraph @azure/identity', 'read: what the cloud says ' +
    'of a node'],
  'spiffe/spiffe_attestor_gcp_iit.ts': ['@google-cloud/compute', 'read: ' +
    'what the cloud says of a node'],
  'spiffe/spiffe_grpc.ts': ['@grpc/grpc-js', 'none: a server'],
  'spiffe/spiffe_sigstore.ts': ['fetch', 'none: `fetch` is the function it ' +
    'is given, the funnel below'],
  'spiffe/spiffe_sigstore_tuf.ts': ['fetch', 'none: `fetch` is the function ' +
    'it is given, the funnel below'],
  'spiffe/workload_agent.ts': ['@grpc/grpc-js https', 'own: the agent, a ' +
    'process of its own, calling this service'],
  'ssf/ssf_http.ts': ['http https', 'after: a Security Event Token pushed ' +
    '(below); the poll is of this service itself'],
  'tls/alert_close.ts': ['net', 'none: it reads an accepted socket'],
  'tls/tls_server.js': ['http tls', 'none: an accepted socket, and node\'s ' +
    'own header limit read off http (#3235)'],
  'xacml/xacml_pep_http.ts': ['http https', 'after: a change nudge to a ' +
    'PEP (below)']
};

// --- A: who calls a funnel -------------------------------------------------

const FUNNELS = {
  'authzen/authzen_access_request.ts': [{ deliverJson: 1 }, 'after: a ' +
    'decision\'s callback, once the decision has committed, and by its job'],
  'authzen/authzen_external_pdp.ts': [{ requestConfigured: 1 }, 'read: a ' +
    'decision asked of another PDP'],
  'common/audit_export.ts': [{ offerEvent: 2 }, 'after: the export job; ' +
    'and the console\'s test message, sent outside'],
  'common/breached_passwords.ts': [{ fetchPublished: 1 }, 'read: the range ' +
    'a password\'s digest falls in'],
  'common/dns_over_https.ts': [{ fetchPublished: 1 }, 'read: a TXT record'],
  'common/csp_reports.ts': [{ requestConfigured: 1 }, 'after: a violation ' +
    'report passed on'],
  'common/profile_photo.ts': [{ fetchPublished: 1 }, 'read: a picture'],
  'common/public_suffix.ts': [{ fetchPublished: 1 }, 'read: the public ' +
    'suffix list'],
  'common/secret_destinations.ts': [{ pushSecret: 1 }, 'outside: a secret ' +
    'written to an operator\'s secret store BEFORE the password it is ' +
    'changes here, which is the order #221 asks for'],
  'federation/federation_sp.ts': [{ fetchPublished: 10, fetchJson: 13,
    fetchDiscovery: 1 }, 'read: metadata, keys, tokens and claims; and ' +
    'recorded: a registration (RFC 7591) and its deletion (RFC 7592)'],
  'gnap/gnap_grants.ts': [{ pushFinish: 1 }, 'after: the push finish'],
  'gnap/gnap_ownership.ts': [{ fetchPublished: 2 }, 'read: a client ' +
    'instance\'s own documents'],
  'oauth-oidc/claims_providers.ts': [{ requestConfigured: 5 }, 'read: ' +
    'metadata, keys, a token and claims'],
  'oauth-oidc/client_id_metadata.ts': [{ fetchPublished: 2 }, 'read: a ' +
    'client\'s metadata document and its logo'],
  'oauth-oidc/client_jwks.js': [{ fetchPublished: 1 }, 'read: a client\'s ' +
    'keys'],
  'oauth-oidc/domain_authorized_issuer.ts': [{ fetchPublished: 1 }, 'read: ' +
    'a domain\'s issuer policy'],
  'oauth-oidc/federated_issuer.ts': [{ fetchPublished: 1 }, 'read: a trust ' +
    'mark\'s status, a POST that says it only asks'],
  'oauth-oidc/issuer_metadata.ts': [{ fetchPublished: 1 }, 'read: the ' +
    'metadata a registered agent platform\'s issuer publishes'],
  'oauth-oidc/outbound_delivery.ts': [{ deliverJson: 1, deliverForm: 1 },
    'after: a queued delivery (back-channel logout, CIBA ping, a provider ' +
    'command), attempted once its operation has committed'],
  'oauth-oidc/pairwise_subjects.ts': [{ fetchPublished: 1 }, 'read: a ' +
    'sector identifier document'],
  'oauth-oidc/provider_commands.ts': [{ streamEvents: 1 }, 'after: a ' +
    'tenant command, once the run\'s row has committed'],
  'oid4vc/siop.ts': [{ fetchPublished: 1 }, 'read: a wallet\'s metadata'],
  'oidfed/entity_collection.ts': [{ fetchPublished: 1 }, 'read: a ' +
    'collection'],
  'oidfed/oidfed.ts': [{ fetchPublished: 1 }, 'read: an entity statement'],
  'oidfed/oidfed_registration.ts': [{ fetchPublished: 2 }, 'read: a ' +
    'client\'s keys'],
  'oidfed/oidfed_rp.ts': [{ fetchPublished: 1 }, 'read: an entity ' +
    'statement'],
  'risk/risk_datasets.ts': [{ fetchPublished: 3 }, 'read: a dataset, by ' +
    'its job'],
  'spiffe/spiffe_attestor_azure_imds.ts': [{ requestConfigured: 2 },
    'read: metadata and keys'],
  'spiffe/spiffe_attestor_gcp_iit.ts': [{ requestConfigured: 1 }, 'read: ' +
    'keys'],
  'spiffe/spiffe_attestor_http_challenge.ts': [{ fetchHttpChallenge: 1 },
    'read: a nonce the node serves'],
  'spiffe/spiffe_attestor_k8s_psat.ts': [{ requestConfigured: 1 }, 'read: ' +
    'a TokenReview, a pod, a node'],
  'spiffe/spiffe_sigstore.ts': [{ requestConfigured: 1 }, 'read: a ' +
    'signature'],
  'spiffe/spiffe_sigstore_tuf.ts': [{ requestConfigured: 1 }, 'read: a ' +
    'trust root'],
  'spiffe/spiffe_workload_attestor_docker.ts': [{ requestLocalSocket: 1 },
    'read: a container, over a local socket'],
  'spiffe/spiffe_workload_attestor_k8s.ts': [{ requestConfigured: 3 },
    'read: a pod'],
  'ssf/ssf.ts': [{ pushSetWithRetries: 1 }, 'after: transmitNow() waits ' +
    'for the commit; and outside, for an operator\'s own send, whose answer ' +
    'reports the delivery'],
  'ssf/ssf_http.ts': [{ pushSet: 1 }, 'after: pushSetWithRetries() itself'],
  'ssf/ssf_transmitters.ts': [{ fetchPublished: 3 }, 'recorded: a stream ' +
    'created, changed or deleted at a partner; outside: a subject, a ' +
    'verification, a poll; read: metadata and a token'],
  'xacml/xacml_admin.ts': [{ nudge: 1 }, 'outside: an operator\'s sync, ' +
    'whose answer says whether it arrived'],
  'xacml/xacml_pep_http.ts': [{ nudge: 1 }, 'after: a policy change told to ' +
    'the PEPs once it has committed']
};

const LOADS = new RegExp('(?:require\\(|import\\(|from )\\s*[\'"](?:node:)?' +
  '(http|https|http2|net|tls|dgram|child_process|ldapjs|knex)[\'"]', 'g');
const NAMED = new RegExp('[\'"](nodemailer|@grpc\\/grpc-js|pg|mysql2|' +
  '@aws-sdk\\/[\\w-]+|@google-cloud\\/[\\w-]+|@azure\\/[\\w-]+)' +
  '(?:\\/[\\w-]+)*[\'"]', 'g');
const CALLS = new RegExp('\\.(' + ['fetchPublished', 'requestConfigured',
  'deliverForm', 'deliverJson', 'streamEvents', 'fetchJson',
  'fetchDiscovery', 'fetchHttpChallenge', 'requestLocalSocket', 'pushSet',
  'pushSetWithRetries', 'pushFinish', 'nudge', 'pushSecret',
  'offerEvent'].join('|') + ')\\(', 'g');
// Modules most files load for a parser, a type or a listener's options.
const OPENERS = ['net', 'tls', 'http2'];

// The service's source files, as `{ name: text }` with comment lines gone.
// A `.ts` wins over the `.js` an image build compiled beside it.
function sources() {
  log.debug("Entering sources().");
  const out = {};
  const walk = function (dir) {
    fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })
      .forEach(function (one) {
        const name = dir ? dir + '/' + one.name : one.name;
        if (one.isDirectory()) {
          if (NOT_OURS.indexOf(one.name) < 0 && one.name[0] !== '.') {
            walk(name);
          }
          return;
        }
        if (!/\.(js|ts)$/.test(name) || /\.d\.ts$/.test(name) ||
            /(^|\/)web_[a-z0-9_]*\.(ts|js)$/.test(name) ||
            /(-spa|\.bundle|\.config)\.js$/.test(name) ||
            (/\.js$/.test(name) &&
             fs.existsSync(path.join(ROOT, name.replace(/js$/, 'ts'))))) {
          return;
        }
        out[name] = fs.readFileSync(path.join(ROOT, name), 'utf8')
          .split('\n').filter(function (line) {
            return !/^\s*(\/\/|\/\*|\*)/.test(line);
          }).join('\n');
      });
  };
  walk('');
  log.debug("Leaving sources(). " + Object.keys(out).length);
  return out;
}

// What one file's text loads that can open a connection, as one sorted
// string.
function transportsIn(text) {
  log.debug("Entering transportsIn().");
  const found = new Set();
  Array.from(text.matchAll(LOADS)).forEach(function (m) {
    if (OPENERS.indexOf(m[1]) < 0 || new RegExp('\\b' + m[1] +
        '\\w*\\.(connect|createConnection|Socket|TLSSocket)\\b').test(text)) {
      found.add(m[1]);
    }
  });
  Array.from(text.matchAll(NAMED)).forEach(function (m) {
    found.add(m[1]);
  });
  if (/(^|[^.\w'])fetch\(/m.test(text)) {
    found.add('fetch');
  }
  log.debug("Leaving transportsIn().");
  return Array.from(found).sort().join(' ');
}

// How many times one file's text calls each funnel: strings and debug lines
// name them too, and are not calls.
function callsIn(text) {
  log.debug("Entering callsIn().");
  const out = {};
  const code = text.replace(/log\.debug\([\s\S]*?\);/g, '')
    .replace(/(['"])(?:(?!\1)[^\\\n]|\\.)*\1/g, '\'\'');
  Array.from(code.matchAll(CALLS)).forEach(function (m) {
    out[m[1]] = (out[m[1]] || 0) + 1;
  });
  log.debug("Leaving callsIn().");
  return out;
}

// One table against what the source says.
function inventory(t, label, listed, found) {
  log.debug("Entering inventory(). " + label);
  const unlisted = Object.keys(found).filter(function (name) {
    return !listed[name];
  });
  const vanished = Object.keys(listed).filter(function (name) {
    return !found[name];
  });
  const changed = Object.keys(found).filter(function (name) {
    return listed[name] &&
      JSON.stringify(listed[name][0]) !== JSON.stringify(found[name]);
  }).map(function (name) {
    return name + ': ' + JSON.stringify(found[name]);
  });
  t.equal(unlisted.map(function (name) {
    return name + ' (' + JSON.stringify(found[name]) + ')';
  }).join(', '), '', 'A. no ' + label + ' is missing from this file: add it ' +
          'with the reason it is safe');
  t.equal(vanished.join(', '), '', 'A. no listed ' + label + ' is gone from ' +
          'the source');
  t.equal(changed.join(', '), '', 'A. and each does what was listed, no ' +
          'more');
  t.check(Object.keys(listed).every(function (name) {
    return /^(read|after|outside|recorded|own|none): \S/
      .test(listed[name][1]);
  }), 'A. each with one of the reasons');
  log.debug("Leaving inventory().");
}

// --- B ---------------------------------------------------------------------

async function refusals(t) {
  log.debug("Entering refusals().");
  const net = require('net');
  const writeScope = require('../persistence/write_scope');
  const config = require('../common/config');
  const fed = require('../federation/federation_http');
  const transport = require('../ssf/ssf_http');
  const gnapHttp = require('../gnap/gnap_http');
  const pep = require('../xacml/xacml_pep_http');
  const { AuditExport } = require('../common/audit_export');
  const secrets = require('../common/secrets');
  const { ScimClients } = require('../scim/scim_client');
  const settings = { 'federation.outbound': true,
                     'federation.outboundAllowHttp': true,
                     'federation.outboundAllowInternal': true,
                     'federation.outboundAllowedHosts': '127.0.0.1',
                     'gnap.pushFinishOutbound': true,
                     'ssf.pushOutbound': true, 'xacml.pepNotify': true };
  const set = Object.keys(settings).filter(function (key) {
    try {
      config.setOverride(key, settings[key]);
    } catch (e) {
      log.debug("Caught in refusals(): " + ((e && e.message) || e));
      return false;
    }
    return true;
  });
  let dialled = 0;
  const server = net.createServer(function (socket) {
    dialled += 1;
    socket.on('error', function (e) {
      log.debug("Caught in refusals(): " + ((e && e.message) || e));
    });
    socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n' +
               'Connection: close\r\n\r\n{}');
  });
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      resolve(null);
    });
  });
  const port = /** @type {any} */ (server.address()).port;
  const url = 'http://127.0.0.1:' + port + '/x';
  const record = { fedId: 'r', fedSignalsEndpoint: url };
  const attribute = fed.SENDABLE[0];
  const scim = Object.create(ScimClients.prototype);
  scim.deps = Object.assign({}, ScimClients.defaultDeps());
  const writes = {
    'fetchPublished() with POST': function () {
      return fed.fetchPublished(url, { method: 'POST', body: '{}' });
    },
    'fetchPublished() with DELETE': function () {
      return fed.fetchPublished(url, { method: 'DELETE' });
    },
    'requestConfigured() with PUT': function () {
      return fed.requestConfigured(url, { method: 'PUT', body: '{}' });
    },
    'deliverJson()': function () {
      return fed.deliverJson(Object.assign({}, record,
        { [attribute]: url }), attribute, {}, {});
    },
    'deliverForm()': function () {
      return fed.deliverForm(Object.assign({}, record,
        { [attribute]: url }), attribute, {}, {});
    },
    'streamEvents()': function () {
      return fed.streamEvents(Object.assign({}, record,
        { [attribute]: url }), attribute, {}, {});
    },
    'a Security Event Token': function () {
      return transport.pushSet(url, 'a.b.c', {});
    },
    'a GNAP push finish': function () {
      return gnapHttp.pushFinish(url, { hash: 'h', interact_ref: 'r' });
    },
    'a PEP nudge': function () {
      return pep.nudge(url);
    },
    'a SCIM write': function () {
      return scim.request({ baseUrl: url }, 'POST', '/Users', {});
    },
    'an audit event': function () {
      return new AuditExport(AuditExport.defaultDeps()).offerEvent(
        { id: 'd', type: 'http', url: url }, { id: 1 }, { socket: null });
    },
    'a secret pushed': function () {
      return secrets.pushSecret({ provider: 'vault', url: url })
        .then(function () {
          return { ok: true };
        }, function (e) {
          return { ok: false, why: e.message };
        });
    }
  };
  for (const name of Object.keys(writes)) {
    const unit = writeScope.begin(name, null);
    let answer = null;
    try {
      answer = await writeScope.run(unit, writes[name]);
    } catch (e) {
      log.debug("Caught in refusals(): " + ((e && e.message) || e));
      answer = { ok: true, why: 'it threw: ' + ((e && e.stack) || e) };
    }
    writeScope.end(unit, 'abort', 'the test');
    t.check(answer && answer.ok === false && dialled === 0 &&
            /an operation that has not committed/.test(String(answer.why)),
            'B. ' + name + ' is refused while a unit is open, and nothing ' +
            'is dialled', JSON.stringify(answer) + ' ' + dialled);
    dialled = 0;
  }
  const unit = writeScope.begin('a read', null);
  const read = await writeScope.run(unit, function () {
    return fed.fetchPublished(url, { accept: 'application/json' });
  });
  const asked = await writeScope.run(unit, function () {
    return fed.fetchPublished(url, { method: 'POST', body: '{}',
                                     exchange: 'a question' });
  });
  writeScope.end(unit, 'commit');
  const write = await fed.fetchPublished(url, { method: 'POST', body: '{}' });
  t.check(read.ok && asked.ok && write.ok && dialled === 3,
          'B. a read passes inside one, a question that says what it is ' +
          'passes, and the same write passes with none',
          JSON.stringify([read.why, asked.why, write.why, dialled]));
  server.close();
  set.forEach(function (key) {
    config.clearOverride(key);
  });
  log.debug("Leaving refusals().");
}

// Mail's funnel is a queue's attempt, which reads the row first; its guard is
// read in the source instead: before the transport is built or used.
function mailGuard(t, text) {
  log.debug("Entering mailGuard().");
  const at = text.indexOf('async attempt(');
  const body = at >= 0 ? text.slice(at) : '';
  const guard = body.indexOf('writeScope.insideUnit(');
  const thrown = body.indexOf('if (open) {');
  const send = body.search(/await [\w.]*\.send\(|\.send\(/);
  t.check(guard > 0 && thrown > guard && send > thrown, 'B. a mail message ' +
          'is refused while a unit is open, before its transport is used',
          JSON.stringify([guard, thrown, send]));
  log.debug("Leaving mailGuard().");
}

// --- C ---------------------------------------------------------------------

function storeTransactions(t, files) {
  log.debug("Entering storeTransactions().");
  const drivers = Object.keys(files).filter(function (name) {
    return /^persistence\//.test(name);
  });
  t.check(drivers.length > 5 && !drivers.some(function (name) {
    const loads = transportsIn(files[name]);
    return (loads && !/^knex mysql2 pg$/.test(loads)) ||
           Object.keys(callsIn(files[name])).length;
  }), 'C. nothing in persistence/ can make a remote call but to the store');
  const merges = [files['persistence/persistence_postgres.js'],
                  files['persistence/store_portable.js']].map(function (text) {
    return (String(text)
      .match(/(await |Promise\.resolve\()?merge\(current\)/) ||
            [''])[0];
  });
  t.equal(merges.join(), 'merge(current),merge(current)', 'C. what a key ' +
          'row is merged with under its lock is called, and not waited for');
  log.debug("Leaving storeTransactions().");
}

async function run(t) {
  log.debug("Entering run().");
  const files = sources();
  const transports = {};
  const calls = {};
  Object.keys(files).forEach(function (name) {
    const loads = transportsIn(files[name]);
    if (loads) {
      transports[name] = loads;
    }
    const made = callsIn(files[name]);
    if (Object.keys(made).length) {
      calls[name] = made;
    }
  });
  inventory(t, 'file that can open a connection', TRANSPORTS, transports);
  inventory(t, 'caller of an outbound funnel', FUNNELS, calls);
  mailGuard(t, files['common/mail.ts'] || files['common/mail.js']);
  storeTransactions(t, files);
  await refusals(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'outbound_calls',
  describe: 'every outbound call site is listed with why it is safe, an ' +
            'outbound write is refused while a unit is open, and none runs ' +
            'inside a store transaction (#1590)',
  run: run
};

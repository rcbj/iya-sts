// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/outbound_assigned_trust.js
//
// ===========================================================================
// AN ASSIGNED TRUST IS THE ONLY TRUST (2026-12-22).
//
// The kubelet, the Kubernetes API server and the external AuthZEN PDP are
// dialled with a CA of their own (`OutboundTls.assignedCa()`), through the
// federation family's dialler, whose own anchors apply when it is handed
// none. So an assignment that resolves to nothing must be a refusal and never
// "no CA": a bearer token went to a server the assignment does not vouch for.
//
//   A  assignedCa(): unassigned, usable, unusable, EMPTY, and node's store
//      said by its certificates
//   B  the k8s workload attestor and the k8s_psat node attestor dial nothing
//      over an assignment they cannot use, and give the dialler the assigned
//      certificates over one they can
//   C  so does the external PDP
//   D  unassigned, the k8s workload attestor's CA FILE is the only trust too:
//      missing or holding no certificate, nothing is dialled
//
// The registry is stubbed at `OutboundTls.truststores()`: what is under test
// is what each caller does with an answer.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'outbound_assigned_trust',
  level: process.env.LOG_LEVEL || 'info' });

const config = require('../common/config');
const HttpStatus = require('../common/http_status');
const OutboundTls = require('../common/outbound_tls');
const k8s = require('../spiffe/spiffe_workload_attestor_k8s');
const psat = require('../spiffe/spiffe_attestor_k8s_psat');
const externalPdp = require('../authzen/authzen_external_pdp');

const PEM = '-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----';
const SYSTEM = '-----BEGIN CERTIFICATE-----\nUw==\n-----END CERTIFICATE-----';

// What the registry answers: `caFor()`'s shape, or null for unassigned.
const RESOLUTIONS = {
  unassigned: null,
  usable: { ca: [PEM], names: ['cluster'], problems: [] },
  unusable: { ca: [], names: ['cluster'],
              problems: [{ code: 'STS-PKI-0301', why: 'it cannot be read' }] },
  empty: { ca: [], names: ['cluster'], problems: [] },
  system: { ca: undefined, names: ['system'], problems: [] }
};

function withResolution(name, fn) {
  log.debug("Entering withResolution(). " + name);
  const real = OutboundTls.truststores;
  const answer = RESOLUTIONS[name];
  OutboundTls.truststores = function () {
    return {
      namesFor: function () {
        return { assigned: !!answer, names: answer ? answer.names : [] };
      },
      caFor: function () {
        return answer;
      },
      Truststores: { systemPems: function () {
        return [SYSTEM];
      } }
    };
  };
  log.debug("Leaving withResolution().");
  return Promise.resolve().then(fn).finally(function () {
    OutboundTls.truststores = real;
  });
}

// A dialler that records what it was given and answers an empty pod list.
function dialler() {
  log.debug("Entering dialler().");
  const seen = [];
  log.debug("Leaving dialler().");
  return { seen: seen, requestConfigured: async function (url, options) {
    seen.push({ url: url, ca: options.ca });
    return { ok: true, status: HttpStatus.OK,
             body: Buffer.from('{"items":[]}') };
  } };
}

async function attempt(fn) {
  log.debug("Entering attempt().");
  try {
    await fn();
    log.debug("Leaving attempt(). Done.");
    return '';
  } catch (e) {
    log.debug("Caught in attempt(): " + ((e && e.message) || e));
    log.debug("Leaving attempt(). Refused.");
    return String((e && e.message) || e);
  }
}

const IN_CLUSTER = { KUBERNETES_SERVICE_HOST: '10.0.0.1',
                     KUBERNETES_SERVICE_PORT: '443' };

const DIALS = {
  'the kubelet': function (out) {
    const deps = k8s.K8sWorkloadAttestor.defaultDeps(function () {
      return { podUid: '', containerId: '' };
    });
    return new k8s.K8sWorkloadAttestor(Object.assign(deps,
      { outbound: out, env: {} })).podList();
  },
  'the API server, for a namespace': function (out) {
    const deps = k8s.K8sWorkloadAttestor.defaultDeps(function () {
      return { podUid: '', containerId: '' };
    });
    return new k8s.K8sWorkloadAttestor(Object.assign(deps,
      { outbound: out, env: IN_CLUSTER })).namespaceLabels('default');
  },
  'the API server, for a TokenReview': async function (out) {
    const attestor = new psat.K8sPsatAttestor(Object.assign(
      psat.K8sPsatAttestor.defaultDeps(), { outbound: out }));
    const reach = attestor.reach({ apiServer: 'https://k8s.example:6443' });
    await attestor.api(reach, 'POST', '/review', {});
  }
};

async function run(t) {
  log.debug("Entering run().");
  t.log.info('=== A. what an assignment resolves to ===');
  const said = {};
  for (const name of Object.keys(RESOLUTIONS)) {
    await withResolution(name, function () {
      said[name] = OutboundTls.assignedCa('outbound-k8s-api');
    });
  }
  t.equal(said.unassigned, null, 'A. an unassigned use case is the ' +
          'dialler\'s own setting\'s to decide');
  t.equal((said.usable || {}).ca, PEM, 'A. an assigned one is its ' +
          'certificates');
  t.check(!!(said.unusable || {}).problem, 'A. a truststore that cannot be ' +
          'used is a problem', JSON.stringify(said.unusable));
  t.check(!!(said.empty || {}).problem &&
          said.empty.problem.code === 'STS-PKI-0336',
          'A. and so is an assignment that holds no certificate',
          JSON.stringify(said.empty));
  t.equal((said.system || {}).ca, SYSTEM, 'A. node\'s store is said by its ' +
          'certificates, so that no other anchors stand in for it');

  t.log.info('=== B. the Kubernetes attestors ===');
  for (const what of Object.keys(DIALS)) {
    for (const name of ['unusable', 'empty']) {
      const out = dialler();
      const why = await withResolution(name, function () {
        return attempt(function () {
          return DIALS[what](out);
        });
      });
      t.check(why !== '' && out.seen.length === 0, 'B. ' + what + ' is not ' +
              'dialled over an ' + name + ' assignment',
              JSON.stringify([why, out.seen]));
    }
    for (const pair of [['usable', PEM], ['system', SYSTEM]]) {
      const out = dialler();
      await withResolution(pair[0], function () {
        return attempt(function () {
          return DIALS[what](out);
        });
      });
      t.check(out.seen.length === 1 && out.seen[0].ca === pair[1],
              'B. ' + what + ' is held to the ' + pair[0] + ' assignment',
              JSON.stringify(out.seen));
    }
  }

  t.log.info('=== C. the external PDP ===');
  const settings = { 'authzen.externalPdp': true,
    'authzen.externalPdpUrl': 'https://pdp.example/access',
    'authzen.externalPdpClientCertFile': '/c.pem',
    'authzen.externalPdpClientKeyFile': '/k.pem',
    'authzen.externalPdpCaFile': '', 'authzen.externalPdpTimeoutMs': 1000 };
  for (const row of [['empty', 0, undefined], ['system', 1, SYSTEM],
                     ['usable', 1, PEM]]) {
    const seen = [];
    const deps = Object.assign(externalPdp.AuthzenExternalPdp.defaultDeps(), {
      config: { value: function (key) {
        return settings[key];
      } },
      namedFileAllowed: function () {
        return true;
      },
      readFile: function (file) {
        return file === '/k.pem' ? '-----BEGIN PRIVATE KEY-----\nQQ==\n' +
          '-----END PRIVATE KEY-----' : PEM;
      },
      request: async function (_url, options) {
        seen.push(options.ca);
        return { ok: false, status: 0, why: 'the test' };
      }
    });
    await withResolution(String(row[0]), function () {
      return attempt(function () {
        return new externalPdp.AuthzenExternalPdp(deps).asked({});
      });
    });
    t.check(seen.length === row[1] && seen[0] === row[2],
            'C. over the ' + row[0] + ' assignment the PDP is ' +
            (row[1] ? 'held to it' : 'not dialled'), JSON.stringify(seen));
  }

  t.log.info('=== D. the CA files, with nothing assigned ===');
  const CONFIGURED = '/etc/test/kubelet-ca.crt';
  const SERVICE_ACCOUNT =
    '/var/run/secrets/kubernetes.io/serviceaccount/ca.crt';
  const fromFile = async function (files, method, setting) {
    log.debug("Entering fromFile(). " + method);
    const out = dialler();
    const attestor = new k8s.K8sWorkloadAttestor(Object.assign(
      k8s.K8sWorkloadAttestor.defaultDeps(function () {
        return { podUid: '', containerId: '' };
      }), { outbound: out, env: IN_CLUSTER }));
    attestor.readOptional = function (file) {
      return files[file] || '';
    };
    if (setting) {
      config.setOverride('spiffe.k8sKubeletCaFile', setting);
    }
    try {
      const why = await withResolution('unassigned', function () {
        return attempt(function () {
          return attestor[method]('default');
        });
      });
      log.debug("Leaving fromFile().");
      return { why: why, seen: out.seen };
    } finally {
      config.clearOverride('spiffe.k8sKubeletCaFile');
    }
  };
  const both = {};
  both[SERVICE_ACCOUNT] = PEM;
  const hollow = Object.assign({}, both);
  hollow[CONFIGURED] = 'no certificate here';
  const held = {};
  held[CONFIGURED] = PEM;
  for (const row of [
    ['a configured kubelet CA file that is missing', both, 'podList',
     CONFIGURED],
    ['a configured kubelet CA file with no certificate', hollow, 'podList',
     CONFIGURED],
    ['a missing service account CA, for the kubelet', {}, 'podList', ''],
    ['a missing service account CA, for the API server', {},
     'namespaceLabels', '']]) {
    const got = await fromFile(row[1], row[2], row[3]);
    t.check(got.why !== '' && got.seen.length === 0, 'D. ' + row[0] +
            ' refuses, and nothing is dialled', JSON.stringify(got));
  }
  for (const row of [
    ['the configured kubelet CA file', held, 'podList', CONFIGURED],
    ['the service account CA', both, 'podList', ''],
    ['the service account CA, for the API server', both, 'namespaceLabels',
     '']]) {
    const got = await fromFile(row[1], row[2], row[3]);
    t.check(got.seen.length === 1 && got.seen[0].ca === PEM, 'D. ' + row[0] +
            ' is what the server is held to', JSON.stringify(got));
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'outbound_assigned_trust',
  describe: 'an assigned trust that holds nothing refuses the connection ' +
            'rather than falling back to other anchors',
  run: run
};

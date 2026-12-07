// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mtls_direct_name.js
//
// ---------------------------------------------------------------------------
// A DIRECT NAME FOR MUTUAL TLS (#1342), IN PROCESS.
//
// The wire half is tests/protocol/sts_mtls_direct_name.js. What is held
// here is the decision the metadata and the write rule make, with no
// listener of their own:
//
//   1. an empty global.mtlsBaseUrl is stored, and a value that is not an
//      https origin, that names the pinned issuer, that is not in
//      tls.hostnames, or that no door can see, is refused (STS-TLS-0091)
//      and stores nothing;
//   2. global.edgeProxies with an empty base and no cert-requesting
//      listener omits the two certificate methods and bound tokens;
//      global.trustedProxies alone does not; a set base keeps them;
//   3. helpers.pinnedPublicUrl is the pinned issuer, path and fragment,
//      and takes no host from a caller;
//   4. a navigation token is offered only when the base is set and
//      certSignIn.handoff is on;
//   5. AuthZEN moves access_evaluation_endpoint onto the base only for
//      mutual TLS, and leaves policy_decision_point on the public name;
//   6. the base is a cluster agreement setting, and a handoff id is 43
//      characters or 43 plus a 12-character cell stamp.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'mtls_direct_name',
  level: process.env.LOG_LEVEL || 'info' });

const PUBLIC = 'https://idp.example.test';
const KEYS = ['global.mtlsBaseUrl', 'global.publicBaseUrl',
  'global.edgeProxies', 'global.trustedProxies',
  'tls.mainPortDisableOptionalClientCertificate', 'certSignIn.handoff',
  'authzen.callerAuthentication', 'oauth2.issuer'];

function listedHost(config) {
  log.debug('Entering listedHost().');
  const names = config.value('tls.hostnames');
  const list = (Array.isArray(names) ? names :
    String(names || '').split(',')).map(function (one) {
    return String(one || '').trim().toLowerCase();
  }).filter(Boolean);
  const host = list.filter(function (one) {
    return one !== 'idp.example.test';
  })[0] || '';
  log.debug('Leaving listedHost(). ' + host);
  return host;
}

function refused(config, value) {
  log.debug('Entering refused().');
  const answer = config.setOverride('global.mtlsBaseUrl', value);
  log.debug('Leaving refused().');
  return answer;
}

function writeRule(t, config) {
  log.debug('Entering writeRule().');
  config.clearOverride('global.publicBaseUrl');
  config.clearOverride('oauth2.issuer');
  const host = listedHost(config);
  t.check(!!host, 'tls.hostnames names a host the base can use', host);
  const good = 'https://' + host;
  let answer = refused(config, '');
  t.equal(answer.ok, true, 'an empty base is stored: ' +
    JSON.stringify(answer.errors));
  t.equal(config.value('global.mtlsBaseUrl'), '',
          'the empty base is what is stored');
  answer = refused(config, good);
  t.equal(answer.ok, false, 'a base with nothing pinned is refused: ' +
    JSON.stringify(answer.errors));
  t.equal(config.value('global.mtlsBaseUrl'), '',
          'a refused base stores nothing');
  config.setOverride('global.publicBaseUrl', PUBLIC);
  ['http://' + host, good + '/mtls', good + ':443',
   'https://user:pw@' + host, 'https://idp.example.test',
   'https://not-listed.example.test'].forEach(function (value) {
    answer = refused(config, value);
    t.equal(answer.ok, false, 'refused ' + value + ': ' +
      JSON.stringify(answer.errors));
    t.equal(String(config.value('global.mtlsBaseUrl') || ''), '',
            'still nothing stored after ' + value);
  });
  const door = config.setOverride(
    'tls.mainPortDisableOptionalClientCertificate', true);
  if (door.ok === true) {
    answer = refused(config, good);
    t.equal(answer.ok, false,
            'a base no door can see is refused: ' +
            JSON.stringify(answer.errors));
    config.clearOverride('tls.mainPortDisableOptionalClientCertificate');
  } else {
    t.check(true, 'the main-port certificate flag is not settable here: ' +
      JSON.stringify(door.errors));
  }
  answer = refused(config, good);
  t.equal(answer.ok, true, 'a listed host other than the issuer is ' +
    'stored: ' + JSON.stringify(answer.errors));
  t.equal(String(config.value('global.mtlsBaseUrl') || ''), good,
          'the stored base is that origin');
  log.debug('Leaving writeRule().');
  return good;
}

function advertisement(t, mtls, config, good) {
  log.debug('Entering advertisement().');
  config.clearOverride('global.mtlsBaseUrl');
  config.setOverride('global.edgeProxies', '203.0.113.0/24');
  t.equal(mtls.omitMutualTlsAdvertisement(), true,
          'an edge with no base omits mutual TLS');
  t.equal(mtls.keepAuthMethod('tls_client_auth'), false,
          'tls_client_auth leaves the list');
  t.equal(mtls.keepAuthMethod('self_signed_tls_client_auth'), false,
          'self_signed_tls_client_auth leaves the list');
  t.equal(mtls.keepAuthMethod('private_key_jwt'), true,
          'a method that is not a certificate method stays');
  t.equal(mtls.keepAuthMethod('xtls_client_auth'), true,
          'omission is membership, not a substring');
  t.equal(mtls.advertiseBoundTokens(), false,
          'bound tokens are not advertised behind that edge');
  mtls.resetOmissionNote();
  mtls.noteMutualTlsOmission();
  mtls.noteMutualTlsOmission();
  config.clearOverride('global.edgeProxies');
  config.setOverride('global.trustedProxies', '198.51.100.0/24');
  t.equal(mtls.omitMutualTlsAdvertisement(), false,
          'trustedProxies alone does not omit mutual TLS');
  config.clearOverride('global.trustedProxies');
  config.setOverride('global.mtlsBaseUrl', good);
  config.setOverride('global.edgeProxies', '203.0.113.0/24');
  t.equal(mtls.omitMutualTlsAdvertisement(), false,
          'a set base is advertised even when an edge is listed');
  t.equal(mtls.keepAuthMethod('tls_client_auth'), true,
          'the certificate method stays when the base is set');
  t.equal(mtls.advertiseBoundTokens(), true,
          'bound tokens are advertised when the base is set');
  log.debug('Leaving advertisement().');
}

function pin(t, helpers) {
  log.debug('Entering pin().');
  const url = helpers.pinnedPublicUrl('/authn/login', 'certxfer=a&h=b');
  t.equal(url, PUBLIC + '/authn/login#certxfer=a&h=b',
          'the pinned URL is the issuer, the path and the fragment');
  t.equal(helpers.pinnedPublicUrl('/.well-known/openid-configuration', ''),
          PUBLIC + '/.well-known/openid-configuration',
          'an empty fragment adds no hash');
  log.debug('Leaving pin().');
}

function navigation(t, config, good) {
  log.debug('Entering navigation().');
  require('../tls/certificate_handoff');
  const authn = require('../authn/authn');
  const keystore = require('../common/keystore');
  const nodeCrypto = require('crypto');
  // The running service mints this HMAC under the per-run key-encryption
  // key (common/request_pool.js). An in-process load has not started that
  // pool, so a process that holds no key is given one for this check and,
  // when the keystore had not already started, put back afterwards.
  const hadKey = keystore.sealed();
  const hadStarted = keystore.hasStarted();
  let installed = false;
  if (!hadKey) {
    installed = keystore.useEphemeralKek(nodeCrypto.randomBytes(32)
      .toString('hex')) === true;
    t.check(installed, 'a key-encryption key is held, so a navigation ' +
      'token can be minted');
  }
  config.setOverride('certSignIn.handoff', false);
  let offered = authn.certificateNavigation();
  t.equal(offered.navigationToken, undefined,
          'the base alone does not offer a navigation token');
  config.clearOverride('global.mtlsBaseUrl');
  config.setOverride('certSignIn.handoff', true);
  offered = authn.certificateNavigation();
  t.equal(offered.navigationToken, undefined,
          'the handoff alone does not offer a navigation token');
  config.setOverride('global.mtlsBaseUrl', good);
  offered = authn.certificateNavigation();
  t.equal(typeof offered.navigationToken, 'string',
          'both switches offer a navigation token');
  t.check(String(offered.navigationToken).indexOf('.') > 0,
          'the token is body and mac', offered.navigationToken);
  t.equal(offered.signInAction, good + '/tls/sign-in',
          'the sign-in action is the direct name');
  if (installed && !hadStarted) {
    keystore.reset();
  }
  log.debug('Leaving navigation().');
}

function authzenDocument(t, config, good) {
  log.debug('Entering authzenDocument().');
  const authzen = require('../authzen/authzen');
  const req = { headers: { host: 'localhost' } };
  const mtlsDoc = authzen.metadata(req);
  t.check(String(mtlsDoc.access_evaluation_endpoint)
    .indexOf(good + '/access/v1/evaluation') === 0,
          'mutual TLS evaluates on the direct base',
          mtlsDoc.access_evaluation_endpoint);
  t.check(String(mtlsDoc.policy_decision_point).indexOf(PUBLIC) === 0,
          'the decision point stays on the public name',
          mtlsDoc.policy_decision_point);
  ['bearer', 'mtls+bearer'].forEach(function (mode) {
    config.setOverride('authzen.callerAuthentication', mode);
    const doc = authzen.metadata(req);
    t.check(String(doc.access_evaluation_endpoint).indexOf(PUBLIC +
      '/access/v1/evaluation') === 0,
            mode + ' evaluates on the public name',
            doc.access_evaluation_endpoint);
    t.check(String(doc.policy_decision_point).indexOf(PUBLIC) === 0,
            mode + ' leaves the decision point public',
            doc.policy_decision_point);
  });
  log.debug('Leaving authzenDocument().');
}

function agreementAndIds(t) {
  log.debug('Entering agreementAndIds().');
  const cluster = require('../cluster/cluster');
  t.check(cluster.AGREEMENT_SETTINGS.indexOf('global.mtlsBaseUrl') >= 0,
          'the mutual-TLS base is a cluster agreement setting');
  t.check(cluster.AGREEMENT_SETTINGS.indexOf('global.publicBaseUrl') >= 0,
          'the public base stays on that list');
  const file = fs.existsSync(path.join(__dirname,
    '../tls/certificate_handoff.ts'))
    ? path.join(__dirname, '../tls/certificate_handoff.ts')
    : path.join(__dirname, '../tls/certificate_handoff.js');
  const src = fs.readFileSync(file, 'utf8');
  t.check(src.indexOf(
    '/^[A-Za-z0-9_-]{43}(?:[A-Za-z0-9_-]{12})?$/') >= 0,
          'a handoff id is 43 characters, or 43 plus a 12-character stamp');
  log.debug('Leaving agreementAndIds().');
}

async function run(t) {
  log.debug('Entering run().');
  const config = require('../common/config');
  const mtls = require('../oauth-oidc/mtls');
  const helpers = require('../common/helpers');
  try {
    const good = writeRule(t, config);
    advertisement(t, mtls, config, good);
    pin(t, helpers);
    navigation(t, config, good);
    authzenDocument(t, config, good);
    agreementAndIds(t);
  } finally {
    KEYS.forEach(function (key) {
      config.clearOverride(key);
    });
    log.debug('Leaving run().');
  }
}

module.exports = {
  name: 'mtls_direct_name',
  describe: 'A direct name for mutual TLS (#1342): the write rule, the ' +
            'fail-closed advertisement, the pinned redirect, the ' +
            'navigation token and the AuthZEN evaluation endpoint',
  run: run
};

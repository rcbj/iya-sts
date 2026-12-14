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
//
// AND #2478's FOLLOW-UPS:
//
//   7. the base is the service's: a realm override is refused at write
//      (STS-CORE-0015), one already stored is not restored or read, and a
//      realm administrator may not write it;
//   8. global.publicBaseUrl or oauth2.issuer cannot be unpinned, or pinned
//      to the direct host, while the base is set (STS-TLS-0100);
//   9. the aliases are built from the endpoint's path — with only
//      oauth2.issuer pinned too — and device authorization, CIBA and grant
//      management join them;
//  10. AuthZEN's batch and search endpoints move with the single one, for
//      mtls and mtls+bearer, and not for bearer;
//  11. pinnedPublicUrl reads the listener the path's application is
//      advertised on;
//  12. the handoff itself, over stand-ins for the session and the door: a
//      stamped id is found; a second continue leaves the first result;
//      the holder read leaves the row issued; a transfer is accepted only
//      by the browser the navigation token was minted for (a row with no
//      binding is refused, STS-TLS-0098); Flow A's resultFor needs the
//      cookie's session and the pending id; and parallel accepts of one
//      transfer, started together, are won by exactly one, round after
//      round;
//  13. the sign-in runtime keeps certcont, certxfer and h out of the
//      page query an act is built from;
//  14. an RFC 9440 header from a peer in global.edgeProxies is removed and
//      not adopted, and the edge view answers no certificate.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'mtls_direct_name',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const PUBLIC = 'https://idp.example.test';
// Cleared in this order: the base before the pins it is checked against.
const KEYS = ['global.mtlsBaseUrl', 'global.publicBaseUrl',
  'global.edgeProxies', 'global.trustedProxies',
  'tls.mainPortDisableOptionalClientCertificate', 'certSignIn.handoff',
  'authzen.callerAuthentication', 'authzen.batchEnabled',
  'authzen.searchEnabled', 'oauth2.deviceAuthorization', 'oauth2.ciba',
  'oauth2.issuer'];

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

// WITHOUT A KEY-ENCRYPTION KEY (develop run 48362528549). A development
// service with no request workers holds none, and `keystore.keyedDigest()`
// answers null there; the handoff minted no token and every protocol mode
// but cluster read sts_mtls_direct_name E3 as `'undefined' == 'string'`.
// The checks below ran under a KEK installed for them and could not see
// it. Run before `navigation()` installs one.
function navigationWithoutKek(t, config, good) {
  log.debug('Entering navigationWithoutKek().');
  const keystore = require('../common/keystore');
  const handoff = require('../tls/certificate_handoff');
  const authn = require('../authn/authn');
  if (keystore.sealed()) {
    // Another file in this process installed one; the state this asks
    // about cannot be made here without taking it away from that file.
    t.check(true, 'a key-encryption key is already held, so the keyless ' +
      'case is not asked in this process');
    log.debug('Leaving navigationWithoutKek(). A key is held.');
    return;
  }
  t.equal(keystore.keyedDigest('mtls-navigation', 'x'), null,
          'no key-encryption key: the keystore makes no digest');
  config.setOverride('global.mtlsBaseUrl', good);
  config.setOverride('certSignIn.handoff', true);
  const token = handoff.issueNavigationToken('keyless-arrival');
  t.check(String(token).indexOf('.') > 0,
          'a navigation token is still minted, under the process\'s key',
          token);
  t.equal(handoff.navigationLive(token), true, 'and it verifies');
  const arrival = handoff.navigationArrival(token);
  t.check(arrival.length > 20 && token.indexOf('keyless-arrival') < 0,
          'it carries a digest of the arrival session, not the id',
          arrival);
  t.check(handoff.navigationArrival(
    handoff.issueNavigationToken('keyless-other')) !== arrival,
          'another arrival session is another digest');
  t.equal(handoff.navigationArrival(token.slice(0, -2) + 'xx'), '',
          'a token whose mac does not verify carries no arrival');
  const bare = { headers: { host: 'idp.example.test' } };
  t.equal(authn.certificateNavigation(bare).navigationToken, undefined,
          'and a browser with no session is still offered none');
  t.equal(keystore.sealed(), false, 'and no key was installed to do it');
  config.clearOverride('certSignIn.handoff');
  log.debug('Leaving navigationWithoutKek().');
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
  // A shell request with no sign-on cookie: no arrival session to bind.
  const bare = { headers: { host: 'idp.example.test' } };
  config.setOverride('certSignIn.handoff', false);
  let offered = authn.certificateNavigation(bare);
  t.equal(offered.navigationToken, undefined,
          'the base alone does not offer a navigation token');
  config.clearOverride('global.mtlsBaseUrl');
  config.setOverride('certSignIn.handoff', true);
  offered = authn.certificateNavigation(bare);
  t.equal(offered.navigationToken, undefined,
          'the handoff alone does not offer a navigation token');
  config.setOverride('global.mtlsBaseUrl', good);
  offered = authn.certificateNavigation(bare);
  t.equal(offered.navigationToken, undefined,
          'both switches and no arrival session offer no token (#2478): ' +
          'nothing could bind the transfer it would start');
  const handoff = require('../tls/certificate_handoff');
  const token = handoff.issueNavigationToken('arrival-sid-one');
  t.check(String(token).indexOf('.') > 0,
          'a token minted for an arrival session is body and mac', token);
  t.equal(handoff.navigationLive(token), true, 'and it is live');
  const arrival = handoff.navigationArrival(token);
  t.check(arrival.length > 20 && token.indexOf('arrival-sid-one') < 0,
          'it carries a keyed digest of the arrival session, not the id',
          arrival);
  t.check(handoff.navigationArrival(
    handoff.issueNavigationToken('arrival-sid-two')) !== arrival,
          'another arrival session is another digest');
  t.equal(handoff.issueNavigationToken(''), '',
          'no arrival session, no token');
  t.equal(handoff.navigationArrival(token.slice(0, -2) + 'xx'), '',
          'a token whose mac does not verify carries no arrival');
  if (installed && !hadStarted) {
    keystore.reset();
  }
  log.debug('Leaving navigation().');
}

// The five decision endpoints AuthZEN advertises while batch and search
// are on.
const AUTHZEN_ENDPOINTS = ['access_evaluation_endpoint',
  'access_evaluations_endpoint', 'search_subject_endpoint',
  'search_resource_endpoint', 'search_action_endpoint'];

function authzenDocument(t, config, good) {
  log.debug('Entering authzenDocument().');
  const authzen = require('../authzen/authzen');
  const req = { headers: { host: 'localhost' } };
  config.setOverride('authzen.batchEnabled', true);
  config.setOverride('authzen.searchEnabled', true);
  ['', 'mtls', 'mtls+bearer', 'bearer'].forEach(function (mode) {
    if (mode) {
      config.setOverride('authzen.callerAuthentication', mode);
    } else {
      config.clearOverride('authzen.callerAuthentication');
    }
    const doc = authzen.metadata(req);
    const where = mode === 'bearer' ? PUBLIC : good;
    AUTHZEN_ENDPOINTS.forEach(function (name) {
      t.check(String(doc[name] || '').indexOf(where + '/access/v1/') === 0,
              (mode || 'the default') + ': ' + name + ' is on ' +
              (mode === 'bearer' ? 'the public name' : 'the direct base'),
              doc[name]);
    });
    t.check(String(doc.policy_decision_point).indexOf(PUBLIC) === 0,
            (mode || 'the default') + ' leaves the decision point public',
            doc.policy_decision_point);
  });
  log.debug('Leaving authzenDocument().');
}

// 7. THE BASE IS THE SERVICE'S (#2478).
function serviceOnly(t, config, good) {
  log.debug('Entering serviceOnly().');
  const realms = require('../common/realms');
  const scope = require('../admin-ui/admin_scope');
  t.equal(config.isPerProcess('global.mtlsBaseUrl'), true,
          'the base is a per-process row: no realm carries it');
  t.equal(scope.settingIsServiceOnly('global.mtlsBaseUrl'), true,
          'a realm administrator may not write it');
  t.check(scope.SERVICE_SETTING_KEYS.indexOf('global.mtlsBaseUrl') >= 0,
          'it is named beside global.publicBaseUrl');
  const id = 'm2478' + Date.now().toString(36);
  const made = realms.create({ id: id, name: 'mtls 2478' });
  t.equal(made.ok, true, 'a throwaway realm: ' + JSON.stringify(made.errors));
  try {
    const answer = realms.setOverride(id, 'global.mtlsBaseUrl', good);
    t.equal(answer.ok, false, 'a realm override of the base is refused: ' +
            JSON.stringify(answer.errors));
    t.equal(require('../common/error_codes').codeOf(answer),
            'STS-CORE-0015', 'with the per-process refusal');
    // AN OVERRIDE STORED BEFORE THIS CHANGE: written straight onto the
    // record, as a restore from an older develop build would find it.
    const record = realms.get(id);
    record.overrides['global.mtlsBaseUrl'] = 'https://stale.example.test';
    let read = '';
    realms.run(record, function () {
      read = String(config.value('global.mtlsBaseUrl') || '');
    });
    t.equal(read, String(config.processValue('global.mtlsBaseUrl') || ''),
            'a stored realm override is not read: the realm sees the ' +
            'service\'s value');
    t.check(read !== 'https://stale.example.test',
            'and never the stale value', read);
    delete record.overrides['global.mtlsBaseUrl'];
    // A WRITE POSTED THROUGH THE REALM'S PREFIX (2026-12-08): realmFor()
    // sends a per-process key to the process, so a service administrator
    // in the realm's console set it for every realm, answered 200. It is
    // refused there now, set and reset alike, and the process keeps its
    // value.
    const before = String(config.processValue('global.mtlsBaseUrl') || '');
    let set = null;
    let cleared = null;
    let code = '';
    let described = null;
    realms.run(record, function () {
      set = config.setOverride('global.mtlsBaseUrl', good);
      code = config.checkOverrideCode('global.mtlsBaseUrl', good);
      cleared = config.clearOverride('global.mtlsBaseUrl');
      described = config.describeKeys(['global.mtlsBaseUrl'])[0];
    });
    const codes = require('../common/error_codes');
    t.equal(set && set.ok, false, 'set inside a realm is refused: ' +
            JSON.stringify(set && set.errors));
    t.equal(code, 'STS-TLS-0102', 'as STS-TLS-0102');
    t.equal(cleared && cleared.ok, false, 'and so is a reset: ' +
            JSON.stringify(cleared && cleared.errors));
    t.equal(codes.codeOf(cleared), 'STS-TLS-0102', 'under the same code');
    t.equal(String(config.processValue('global.mtlsBaseUrl') || ''), before,
            'the service\'s value is unchanged');
    t.equal(described && described.editable, false,
            'and the realm\'s console draws it read-only');
  } finally {
    realms.remove(id);
  }
  log.debug('Leaving serviceOnly().');
}

// 8. THE PIN CANNOT BE PULLED FROM UNDER THE BASE (#2478).
function companionRule(t, config, good) {
  log.debug('Entering companionRule().');
  config.setOverride('global.publicBaseUrl', PUBLIC);
  t.equal(config.setOverride('global.mtlsBaseUrl', good).ok, true,
          'the base is set beside the public pin');
  let answer = config.setOverride('global.publicBaseUrl', '');
  t.equal(answer.ok, false, 'emptying the public pin is refused: ' +
          JSON.stringify(answer.errors));
  t.equal(config.checkOverrideCode('global.publicBaseUrl', ''),
          'STS-TLS-0100', 'as STS-TLS-0100');
  answer = config.setOverride('global.publicBaseUrl', good);
  t.equal(answer.ok, false, 'the public pin on the direct host is refused');
  answer = config.setOverride('oauth2.issuer', good + '/');
  t.equal(answer.ok, false, 'so is the issuer, while it is the only pin ' +
          'or not: ' + JSON.stringify(answer.errors));
  t.equal(String(config.value('global.publicBaseUrl')), PUBLIC,
          'nothing was stored');
  answer = config.setOverride('oauth2.issuer', PUBLIC);
  t.equal(answer.ok, true, 'an issuer on the public host is stored: ' +
          JSON.stringify(answer.errors));
  answer = config.setOverride('global.publicBaseUrl', '');
  t.equal(answer.ok, true, 'and with it pinned, the public base may be ' +
          'emptied: ' + JSON.stringify(answer.errors));
  config.setOverride('global.publicBaseUrl', PUBLIC);
  config.clearOverride('oauth2.issuer');
  log.debug('Leaving companionRule().');
}

// A request for discovery as the router would hand it.
function discoveryRequest(host) {
  log.debug('Entering discoveryRequest().');
  const headers = { host: host };
  log.debug('Leaving discoveryRequest().');
  return { headers: headers, protocol: 'https', secure: true, query: {},
           method: 'GET', url: '/.well-known/oauth-authorization-server',
           originalUrl: '/.well-known/oauth-authorization-server',
           path: '/.well-known/oauth-authorization-server',
           get: function (name) {
             return headers[String(name).toLowerCase()];
           },
           socket: { remoteAddress: '127.0.0.1' } };
}

// 9. THE ALIASES (#2478).
function aliases(t, config, good) {
  log.debug('Entering aliases().');
  const oauth2 = require('../oauth-oidc/oauth2');
  config.setOverride('oauth2.deviceAuthorization', true);
  let doc = oauth2.asMetadata(discoveryRequest('idp.example.test'));
  let named = doc.mtls_endpoint_aliases || {};
  ['token_endpoint', 'revocation_endpoint', 'introspection_endpoint',
   'device_authorization_endpoint', 'grant_management_endpoint'
  ].forEach(function (name) {
    t.check(String(named[name] || '').indexOf(good + '/') === 0,
            name + ' has its alias on the direct base', named[name]);
    t.equal(new URL(named[name] || 'x:/').pathname,
            new URL(doc[name] || 'x:/').pathname,
            name + '\'s alias is the same path');
  });
  t.check(String(doc.token_endpoint).indexOf(PUBLIC) === 0,
          'the canonical endpoint stays public', doc.token_endpoint);
  // ONLY oauth2.issuer PINNED: the endpoints are built on the request's
  // own base, and the alias still moves (#2478's silent no-op).
  config.setOverride('oauth2.issuer', PUBLIC);
  config.setOverride('global.publicBaseUrl', '');
  doc = oauth2.asMetadata(discoveryRequest('other.example.test'));
  named = doc.mtls_endpoint_aliases || {};
  t.check(String(named.token_endpoint || '').indexOf(good +
          '/oauth2/token') === 0,
          'with only the issuer pinned the token alias is still the ' +
          'direct base', named.token_endpoint);
  config.setOverride('global.publicBaseUrl', PUBLIC);
  config.clearOverride('oauth2.issuer');
  // With no base there is nothing to move the three new members to.
  config.clearOverride('global.mtlsBaseUrl');
  doc = oauth2.asMetadata(discoveryRequest('idp.example.test'));
  named = doc.mtls_endpoint_aliases || {};
  t.check(!('device_authorization_endpoint' in named) &&
          !('grant_management_endpoint' in named),
          'with every endpoint its own alias the document keeps the ' +
          'members it had', Object.keys(named).join(','));
  config.setOverride('global.mtlsBaseUrl', good);
  config.clearOverride('oauth2.deviceAuthorization');
  log.debug('Leaving aliases().');
}

// 11. THE ADVERTISED LISTENER'S BASE FIRST (#2478).
function listenerPin(t, helpers) {
  log.debug('Entering listenerPin().');
  const map = require('../common/listener_map');
  const was = map.advertisedBase;
  map.advertisedBase = function (app) {
    return app === 'authn' ? 'https://signin.example.test:8443' : '';
  };
  try {
    t.equal(helpers.pinnedPublicUrl('/authn/login', 'a=b'),
            'https://signin.example.test:8443/authn/login#a=b',
            'the sign-in screen is answered on its advertised listener');
    t.equal(helpers.pinnedPublicUrl('/.well-known/openid-configuration', ''),
            PUBLIC + '/.well-known/openid-configuration',
            'a path of an application on the main port keeps the main pin');
  } finally {
    map.advertisedBase = was;
  }
  log.debug('Leaving listenerPin().');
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

// A response that records what the door sent.
function fakeRes() {
  log.debug('Entering fakeRes().');
  const res = { statusCode: 0, body: null, location: '', headersSent: false,
                headers: {} };
  res.status = function (code) {
    res.statusCode = code;
    return res;
  };
  res.type = function () {
    return res;
  };
  res.set = function (name, value) {
    if (name && typeof name === 'object') {
      Object.assign(res.headers, name);
    } else {
      res.headers[name] = value;
    }
    return res;
  };
  res.send = function (body) {
    res.body = body;
    res.headersSent = true;
    return res;
  };
  res.redirect = function (code, where) {
    res.statusCode = code;
    res.location = where;
    res.headersSent = true;
  };
  log.debug('Leaving fakeRes().');
  return res;
}

// The handoff over an in-memory store and stand-ins for the session (a
// request's `sid`), the door and the pins.
function handoffUnder(store) {
  log.debug('Entering handoffUnder().');
  const M = require('../tls/certificate_handoff');
  const real = M.CertificateHandoff.defaultDeps();
  const helpers = Object.assign({}, real.helpers, {
    pinnedPublicUrl: function (path, fragment) {
      return PUBLIC + path + (fragment ? '#' + fragment : '');
    },
    urlOf: function (req, path) {
      return PUBLIC + path;
    }
  });
  const instance = new M.CertificateHandoff(Object.assign({}, real, {
    store: store, helpers: helpers,
    loadAuthn: function () {
      return {
        SESSION_COOKIE: 'sts_session',
        cookieSession: function (req) {
          return req && req.sid ? { id: req.sid } : null;
        },
        sessionCsrf: function (req) {
          return req && req.sid ? 'csrf-' + req.sid : '';
        },
        adoptDirectNameSession: function (req, res) {
          res.adopted = true;
          return true;
        },
        // Answers a moment AFTER it settles, as the real sign-in does when
        // it leaves through afterSignIn()'s callback (develop run
        // 48407862533, sts_mtls_direct_name F3), and says it took over.
        completeCertificateHandoff: async function (req, res) {
          setImmediate(function () {
            res.status(HttpStatus.OK).send('{"ok":true}');
          });
          return true;
        }
      };
    },
    loadTlsServer: function () {
      return {
        screenCertificateHolder: async function () {
          await new Promise(function (resolve) {
            setImmediate(resolve);
          });
          return { ok: true, username: 'holder-one', credentialId: 'c1',
                   amr: ['hwk'] };
        }
      };
    },
    config: Object.assign({}, real.config, {
      value: function (key) {
        return key === 'certSignIn.handoff' ? true : real.config.value(key);
      }
    })
  }));
  log.debug('Leaving handoffUnder().');
  return instance;
}

function memoryStore() {
  log.debug('Entering memoryStore().');
  const rows = new Map();
  log.debug('Leaving memoryStore().');
  return {
    rows: rows,
    get: function (id) {
      return rows.has(id) ? Object.assign({}, rows.get(id)) : undefined;
    },
    set: function (id, row) {
      rows.set(id, Object.assign({}, row));
    },
    delete: function (id) {
      rows.delete(id);
    }
  };
}

// A request on the public name from the browser holding `sid`.
// THE BODY AS THE SERVICE RECEIVES IT: text, which common/app.js leaves
// unparsed. The sign-in screen posts the continuation as JSON. An object
// here hid that the handlers read `req.body.continuation` off a string.
function publicReq(sid, h, body) {
  log.debug('Entering publicReq().');
  log.debug('Leaving publicReq().');
  return { sid: sid, method: 'POST', query: { h: h },
           body: JSON.stringify(body || {}),
           headers: { origin: PUBLIC, 'x-csrf-token': 'csrf-' + sid,
                      host: 'idp.example.test',
                      'content-type': 'application/json' } };
}

// The cross-host continue's form, as a browser and the protocol job post it.
function proofReq(h, proof) {
  log.debug('Entering proofReq().');
  log.debug('Leaving proofReq().');
  return { method: 'POST', query: { h: h },
           body: new URLSearchParams({ proof: proof }).toString(),
           headers: { 'content-type': 'application/x-www-form-urlencoded' },
           socket: {} };
}

// 12. THE HANDOFF ITSELF (#1342, #2478).
async function handoffs(t) {
  log.debug('Entering handoffs().');
  const keystore = require('../common/keystore');
  const nodeCrypto = require('crypto');
  const errorCodes = require('../common/error_codes');
  const hadStarted = keystore.hasStarted();
  let installed = false;
  if (!keystore.sealed()) {
    installed = keystore.useEphemeralKek(nodeCrypto.randomBytes(32)
      .toString('hex')) === true;
  }
  const store = memoryStore();
  const handoff = handoffUnder(store);
  const stamped = 'A'.repeat(43) + 'B'.repeat(12);
  try {
    // A STAMPED ID IS FOUND: a GET of a live cross-host row is the
    // missing-proof refusal, where an unknown id would be 0074.
    store.set(stamped, { pendingId: 'p1', sid: 'arrive', state: 'issued',
                         crossHost: true, kind: 'certcont',
                         proofHash: nodeCrypto.createHash('sha256')
                           .update('the-proof').digest('hex'),
                         expires: Date.now() + 60000, result: null });
    let res = fakeRes();
    await handoff.continueHandoff({ method: 'GET', query: { h: stamped },
                                    headers: {}, socket: {} }, res);
    t.equal(errorCodes.codeOf(res), 'STS-TLS-0093',
            'a 55-character stamped id names its row');
    res = fakeRes();
    await handoff.continueHandoff(proofReq(stamped, 'not-the-proof'), res);
    t.check(res.statusCode === HttpStatus.BAD_REQUEST &&
            errorCodes.codeOf(res) === 'STS-TLS-0093' &&
            store.get(stamped).state === 'issued',
            'a wrong proof, posted as a form, is refused and burns nothing');
    res = fakeRes();
    await handoff.continueHandoff(proofReq(stamped, 'the-proof'), res);
    t.equal(res.statusCode, HttpStatus.SEE_OTHER,
            'the proof and a certificate continue');
    const continued = String(res.location);
    t.check(String(res.location).indexOf(PUBLIC + '/authn/login') === 0 &&
            /#certcont=[^&]+&h=/.test(res.location),
            'to the pinned screen with certcont and h', res.location);
    const first = store.get(stamped);
    t.equal(first.state, 'presented', 'the row is presented');
    res = fakeRes();
    await handoff.continueHandoff(proofReq(stamped, 'the-proof'), res);
    t.equal(res.statusCode, HttpStatus.BAD_REQUEST,
            'a second continue is refused');
    t.equal(JSON.stringify(store.get(stamped).result),
            JSON.stringify(first.result),
            'and leaves the first result as it was');
    t.equal(store.get(stamped).continuationHash, first.continuationHash,
            'and the first continuation');

    // FLOW A's resultFor: the cookie's session and the pending id.
    t.equal(handoff.resultFor({ sid: 'stranger' }, 'p1', stamped, false),
            null, 'Flow A: another browser\'s session reads nothing');
    t.equal(handoff.resultFor({ sid: 'arrive' }, 'p2', stamped, false),
            null, 'Flow A: another pending sign-in reads nothing');
    const own = handoff.resultFor({ sid: 'arrive' }, 'p1', stamped, false);
    t.check(own && own.ok && own.username === 'holder-one',
            'Flow A: this browser and this sign-in read the holder',
            JSON.stringify(own));
    // FLOW A's accept: the sign-in answers after its promise settles, and
    // the door must not answer first (develop run 48407862533 F3: a 400
    // from the door, then ERR_HTTP_HEADERS_SENT from the sign-in).
    const certcont = new URLSearchParams(continued.replace(/^[^#]*#/, ''))
      .get('certcont');
    const late = fakeRes();
    await handoff.accept(publicReq('arrive', stamped,
                                   { continuation: certcont }), late);
    t.equal(late.headersSent, false,
            'Flow A: the door leaves the answer to a sign-in that took it');
    await new Promise(function (resolve) {
      setImmediate(resolve);
    });
    t.equal(late.statusCode, HttpStatus.OK,
            'and the sign-in\'s own answer is sent');

    // FLOW B: THE TRANSFER IS THE ARRIVAL BROWSER'S.
    const arrival = handoff.navigationArrival(
      handoff.issueNavigationToken('arrive'));
    t.check(!!arrival, 'a navigation token names the arrival browser');
    t.equal(handoff.beginDirectTransfer('direct-sid', 'holder-one', ''),
            null, 'a transfer bound to no browser is not minted');
    const minted = handoff.beginDirectTransfer('direct-sid', 'holder-one',
                                               arrival);
    const xfer = { continuation: minted.continuation };
    res = fakeRes();
    handoff.holderName(publicReq('arrive', minted.id, xfer), res);
    t.equal(res.statusCode, HttpStatus.OK,
            'the holder is named to its browser');
    t.equal(store.get(minted.id).state, 'issued',
            'and the read leaves the row issued');
    res = fakeRes();
    handoff.holderName(publicReq('attacker-victim', minted.id, xfer), res);
    t.equal(res.statusCode, HttpStatus.FORBIDDEN, 'and to no other browser');
    t.equal(errorCodes.codeOf(res), 'STS-TLS-0098', 'as STS-TLS-0098');
    res = fakeRes();
    await handoff.accept(publicReq('attacker-victim', minted.id, xfer), res);
    t.equal(res.statusCode, HttpStatus.FORBIDDEN,
            'a link sent to another browser is ' +
            'refused at the accept: the login CSRF');
    t.equal(errorCodes.codeOf(res), 'STS-TLS-0098', 'as STS-TLS-0098');
    t.equal(store.get(minted.id).state, 'issued',
            'and the refusal claims nothing');
    res = fakeRes();
    await handoff.accept(publicReq('direct-sid', minted.id, xfer), res);
    t.equal(res.statusCode, HttpStatus.FORBIDDEN,
            'the direct-name session cannot adopt itself');
    // AN UNBOUND ROW — written as a build before #2478 minted it — is
    // refused to every browser, its arrival session's included.
    const old = 'C'.repeat(43);
    store.set(old, Object.assign({}, store.get(minted.id), { arrival: '' }));
    res = fakeRes();
    await handoff.accept(publicReq('arrive', old, xfer), res);
    t.equal(res.statusCode, HttpStatus.FORBIDDEN,
            'a transfer minted unbound is refused');
    t.equal(errorCodes.codeOf(res), 'STS-TLS-0098', 'as STS-TLS-0098');
    res = fakeRes();
    await handoff.accept(publicReq('arrive', minted.id, xfer), res);
    t.equal(res.statusCode, HttpStatus.OK, 'its own browser accepts it');
    t.check(res.adopted === true, 'and is given the direct-name session');
    t.equal(store.get(minted.id).state, 'used', 'once');

    // ONE TRANSFER, MANY BROWSER TABS AT ONCE: exactly one wins, every
    // round. Started together on a barrier so each accept is in flight
    // before any finishes.
    const ROUNDS = 40;
    const CALLERS = 8;
    let clean = 0;
    for (let round = 0; round < ROUNDS; round += 1) {
      const one = handoff.beginDirectTransfer('direct-' + round,
                                              'holder-one', arrival);
      let open = null;
      const gate = new Promise(function (resolve) {
        open = resolve;
      });
      const answers = [];
      for (let i = 0; i < CALLERS; i += 1) {
        answers.push(gate.then(async function () {
          const r = fakeRes();
          await handoff.accept(publicReq('arrive', one.id,
            { continuation: one.continuation }), r);
          return r;
        }));
      }
      open();
      const done = await Promise.all(answers);
      const won = done.filter(function (r) {
        return r.statusCode === HttpStatus.OK;
      }).length;
      const lost = done.filter(function (r) {
        return r.statusCode === HttpStatus.BAD_REQUEST &&
          errorCodes.codeOf(r) === 'STS-TLS-0074';
      }).length;
      if (won === 1 && lost === CALLERS - 1 &&
          store.get(one.id).state === 'used') {
        clean += 1;
      }
    }
    t.equal(clean, ROUNDS, 'parallel accepts of one transfer: exactly one ' +
            'wins and the rest are STS-TLS-0074, in every round');
  } finally {
    if (installed && !hadStarted) {
      keystore.reset();
    }
  }
  log.debug('Leaving handoffs().');
}

// 13. THE RUNTIME KEEPS THE CONTINUATION OUT OF AN ACT (#1342).
function runtimeQuery(t) {
  log.debug('Entering runtimeQuery().');
  const AuthnSurface = require('../authn/web_authn');
  const replaced = [];
  const location = { pathname: '/authn/login',
                     search: '?authn=step1&certxfer=s1&h=h1',
                     hash: '#certcont=s2&h=h2&authn=step1',
                     href: PUBLIC + '/authn/login', origin: PUBLIC,
                     assign: function () {
                       return undefined;
                     } };
  const env = {
    location: location,
    history: { pushState: function () {
      return undefined;
    }, replaceState: function (state, title, next) {
      replaced.push(next);
    } },
    document: { title: '', body: { innerHTML: '' },
                documentElement: {
                  getAttribute: function (name) {
                    return name === 'data-sts-step-fragment' ? '1' : null;
                  },
                  setAttribute: function () {
                    return undefined;
                  }
                },
                addEventListener: function () {
                  return undefined;
                } },
    navigator: { languages: ['en'] },
    window: { setTimeout: setTimeout, clearTimeout: clearTimeout }
  };
  const surface = new AuthnSurface(env);
  const query = surface.pageQuery();
  t.check(!('certcont' in query) && !('certxfer' in query) &&
          !('h' in query), 'the page query an act is built from carries ' +
          'no certcont, certxfer or h', JSON.stringify(query));
  t.equal(query.authn, 'step1', 'and keeps the step');
  surface['keepCertificateReturn']();
  t.check(!/certcont|h=h2/.test(String(location.hash)),
          'the fragment loses them once saved', location.hash);
  t.check(replaced.length === 1 && !/certcont/.test(replaced[0]),
          'and the address is replaced without them', replaced.join(' '));
  log.debug('Leaving runtimeQuery().');
}

// 14. AN EDGE'S HEADER IS NOT A CERTIFICATE (#1342).
function edgeHeader(t) {
  log.debug('Entering edgeHeader().');
  const F = require('../common/forwarded_client_certificate');
  const real = F.ForwardedClientCertificate.defaultDeps();
  const recorded = [];
  const instance = new F.ForwardedClientCertificate(Object.assign({}, real, {
    clientAddress: Object.assign({}, real.clientAddress, {
      peerInEdgeProxies: function () {
        return true;
      },
      clientAddressOf: function () {
        return '203.0.113.9';
      }
    }),
    audit: Object.assign({}, real.audit, {
      failure: function (code) {
        recorded.push(code);
      },
      redactedPath: function (p) {
        return p;
      }
    })
  }));
  const socket = { remoteAddress: '203.0.113.9', authorized: true,
                   getPeerCertificate: function () {
                     return { raw: Buffer.from('edge') };
                   } };
  const req = { headers: { 'client-cert': ':AAAA:', 'client-cert-chain':
                           ':BBBB:' },
                socket: socket, connection: socket, url: '/oauth2/token',
                originalUrl: '/oauth2/token', secure: true };
  let passed = false;
  instance.middleware()(req, fakeRes(), function () {
    passed = true;
  });
  t.equal(passed, true, 'the request goes on');
  t.check(!('client-cert' in req.headers) &&
          !('client-cert-chain' in req.headers),
          'the injected Client-Cert headers are removed');
  t.equal(req.socket, socket, 'no forwarded certificate view is installed');
  t.check(recorded.indexOf('STS-TLS-0072') >= 0,
          'the removal is recorded', recorded.join(','));
  const view = F.emptyView(socket);
  const cert = view.getPeerCertificate();
  t.check(!cert || !cert.raw, 'the edge view answers no certificate');
  t.equal(view.authorized, false, 'and is not authorized');
  t.equal(view.remoteAddress, '203.0.113.9',
          'while the socket\'s address still reads through');
  log.debug('Leaving edgeHeader().');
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
    navigationWithoutKek(t, config, good);
    navigation(t, config, good);
    authzenDocument(t, config, good);
    agreementAndIds(t);
    serviceOnly(t, config, good);
    companionRule(t, config, good);
    aliases(t, config, good);
    listenerPin(t, helpers);
    await handoffs(t);
    runtimeQuery(t);
    edgeHeader(t);
  } finally {
    KEYS.forEach(function (key) {
      config.clearOverride(key);
    });
    log.debug('Leaving run().');
  }
}

module.exports = {
  name: 'mtls_direct_name',
  describe: 'A direct name for mutual TLS (#1342, #2478): the write ' +
            'rules, the service-only base, the fail-closed advertisement, ' +
            'the aliases, the pinned redirect, the bound navigation token ' +
            'and transfer, the handoff\'s single-use claim under ' +
            'concurrency, the runtime\'s query and the edge header',
  run: run
};

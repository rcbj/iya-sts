// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: saml_signing_fail_closed.js
//
// ===========================================================================
// A SIGNATURE THAT COULD NOT BE MADE IS A DOCUMENT THAT IS NOT SENT (#1865).
//
// Until #1865 seven XML signers caught a signing failure and sent the
// document UNSIGNED, in every mode. Each site is driven here with a signer
// that throws — `common/crypto.js` handed to the instance through its
// constructor's deps, the seam every class in `saml/` already has — in
// development AND in product, and each claim is that nothing unsigned
// leaves and the failure keeps its code:
//
//   A. the SAML 2.0 assertion builder throws STS-SAML-0023 (both doors), and
//      writes a `protocol.failure` row; `sign: false` is still the one way
//      to an unsigned assertion;
//   B. the SAML 1.1 assertion builder throws STS-SAML-0024 the same way;
//   C. SAML 2.0 Web Browser SSO: an assertion that cannot be signed sends a
//      Responder status and NO assertion where `saml2.signResponse` is off,
//      and the error page — nothing posted — where the Responder status
//      cannot be signed either; a Response that cannot be signed
//      (STS-SAML-0013) is the page too; the PEP proxy's Response is refused;
//   D. SAML 2.0 Single Logout: the LogoutResponse throws STS-SAML-0013 and
//      the /saml2/slo route draws the page; a LogoutRequest that cannot be
//      signed leaves its service provider with no link;
//   E. the metadata (STS-SAML-0014): the builders throw and every metadata
//      route — /saml2, /saml11, /wsfed — answers 500 with no document;
//   F. SOAP: the SAML 2.0 attribute authority and the SAML 1.1 responder
//      answer an unsigned Responder status carrying no assertion;
//   G. SAML 1.1 Browser/POST: the Response (STS-SAML-0033) and the
//      assertion are the page on the inter-site transfer service;
//   H. WS-Federation draws its page and WS-Trust its soap:Receiver fault,
//      under the builder's code;
//   I. `SigningFailure.guard()` passes every other error on untouched and
//      keeps a synchronous answer synchronous.
//
// WHY IN PROCESS: a signer that fails is a key that cannot sign, which no
// running service can be asked to have on demand, and each door is reached
// through the instance's own methods with a fake request and response.
// ===========================================================================

delete process.env.CONFIG_FILE;

const kit = require('./tools/saml_signing_kit');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({
  name: 'saml_signing_fail_closed',
  level: process.env.LOG_LEVEL || 'info' });

const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
const NS_SAMLP11 = 'urn:oasis:names:tc:SAML:1.0:protocol';
const B_POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
const RESPONDER2 = 'urn:oasis:names:tc:SAML:2.0:status:Responder';

// A copy of `common/crypto.js` whose XML signer throws, both doors.
function brokenCrypto(stsCrypto) {
  log.debug("Entering brokenCrypto().");
  const out = Object.assign({}, stsCrypto, {
    signXml: function () {
      throw new Error('the test broke the XML signer');
    },
    signXmlOffLoop: function () {
      return Promise.reject(new Error('the test broke the XML signer'));
    }
  });
  log.debug("Leaving brokenCrypto().");
  return out;
}

// What a promise or a call threw, or null.
async function thrown(fn) {
  log.debug("Entering thrown().");
  try {
    await fn();
  } catch (e) {
    log.debug("Caught in thrown(): " + ((e && e.message) || e));
    log.debug("Leaving thrown(). It threw.");
    return e;
  }
  log.debug("Leaving thrown(). Nothing.");
  return null;
}

// A stand-in for express that keeps each route's handler.
function fakeApp() {
  log.debug("Entering fakeApp().");
  const routes = {};
  const add = function (method) {
    return function (path, handler) {
      routes[method + ' ' + path] = handler;
    };
  };
  log.debug("Leaving fakeApp().");
  return { routes: routes, get: add('get'), post: add('post') };
}

// Whether a page carries a form that posts OFF this service: an auto-post to
// a relying party is the thing that must not happen. The language chooser on
// every page posts to a path of this service, so a bare `<form` is not it.
function postsAway(body) {
  log.debug("Entering postsAway().");
  log.debug("Leaving postsAway().");
  return /<form\b[^>]*action="https?:/i.test(String(body || ''));
}

// The SAMLResponse a POST-binding page carries, decoded, or ''.
function postedResponse(body) {
  log.debug("Entering postedResponse().");
  const m = /name="SAMLResponse" value="([^"]*)"/.exec(String(body || ''));
  log.debug("Leaving postedResponse().");
  return m ? Buffer.from(m[1], 'base64').toString('utf8') : '';
}

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const errorCodes = require('../common/error_codes');
  const audit = require('../common/audit');
  const stsCrypto = require('../common/crypto');
  require('../common/helpers');
  require('../ldap/ldap_server');
  const applications = require('../common/applications');
  const authn = require('../authn/authn');
  const saml2 = require('../saml/saml2');
  const saml11 = require('../saml/saml11');
  const saml2sso = require('../saml/saml2_sso');
  const saml11sso = require('../saml/saml11_sso');
  const wsfed = require('../ws-federation/wsfed');
  const wstrust = require('../ws-trust/wstrust');
  const SigningFailure = require('../saml/signing_failure');
  const broken = brokenCrypto(stsCrypto);

  const codeOf = function (res) {
    log.debug("Entering codeOf().");
    log.debug("Leaving codeOf().");
    return errorCodes.codeOf(res) || '';
  };
  const audited = function (code, since) {
    log.debug("Entering audited().");
    const rows = audit.list().filter(function (row) {
      return row.errorCode === code && row.action === 'protocol.failure' &&
             Number(row.at) >= since - 1000;
    });
    log.debug("Leaving audited(). " + rows.length);
    return rows.length > 0;
  };
  const modes = ['development', 'product'];

  // The instances under test, built with the broken signer.
  const brokenSaml2 = new saml2.Saml2Assertions(Object.assign({},
    saml2.Saml2Assertions.defaultDeps(), { stsCrypto: broken }));
  const brokenSaml11 = new saml11.Saml11Assertions(Object.assign({},
    saml11.Saml11Assertions.defaultDeps(), { stsCrypto: broken }));
  const brokenSaml2Facade = {
    buildSamlAssertion: brokenSaml2.buildSamlAssertion.bind(brokenSaml2),
    buildSamlAssertionAsync:
      brokenSaml2.buildSamlAssertionAsync.bind(brokenSaml2)
  };
  const ssoDeps = saml2sso.Saml2Sso.defaultDeps();
  // Both signatures broken: the assertion's and the Response's.
  const ssoBoth = new saml2sso.Saml2Sso(Object.assign({}, ssoDeps, {
    stsCrypto: broken,
    saml2: Object.assign({}, ssoDeps.saml2, brokenSaml2Facade) }));
  // Only the assertion's: the Response could still be signed.
  const ssoAssertion = new saml2sso.Saml2Sso(Object.assign({}, ssoDeps, {
    saml2: Object.assign({}, ssoDeps.saml2, brokenSaml2Facade) }));
  // Only the Response's: the assertion is signed by the real builder.
  const ssoResponse = new saml2sso.Saml2Sso(Object.assign({}, ssoDeps, {
    stsCrypto: broken }));

  const stamp = String(Date.now());
  const created = [];
  try {
    // -----------------------------------------------------------------------
    t.log.info('A. the SAML 2.0 assertion builder (STS-SAML-0023)');
    // -----------------------------------------------------------------------
    for (const m of modes) {
      const since = Date.now();
      const e1 = await thrown(function () {
        return kit.withSettings(config, { 'global.mode': m }, function () {
          return brokenSaml2.buildSamlAssertion('fc-alice', 'https://a.test',
                                                5);
        });
      });
      const f1 = SigningFailure.of(e1);
      t.check(!!f1 && f1.errorCode === 'STS-SAML-0023',
              m + ': an assertion that cannot be signed is THROWN, not ' +
              'returned unsigned (STS-SAML-0023)', String(e1));
      t.check(!!f1 && f1.message.indexOf('STS-') < 0,
              m + ': and its message names no code', String(e1));
      t.check(audited('STS-SAML-0023', since),
              m + ': and a protocol.failure row records it');
      const e2 = await thrown(function () {
        return kit.withSettings(config, { 'global.mode': m }, function () {
          return brokenSaml2.buildSamlAssertionAsync('fc-alice',
                                                     'https://a.test', 5);
        });
      });
      t.equal(SigningFailure.of(e2) && SigningFailure.of(e2).errorCode,
              'STS-SAML-0023', m + ': the async door rejects the same way');
    }
    const asked = brokenSaml2.buildSamlAssertion('fc-alice', 'https://a.test',
                                                 5, { sign: false });
    t.check(/<saml:Assertion\b/.test(asked) && !/Signature/.test(asked),
            'sign: false is still the one way to an unsigned assertion');

    // -----------------------------------------------------------------------
    t.log.info('B. the SAML 1.1 assertion builder (STS-SAML-0024)');
    // -----------------------------------------------------------------------
    for (const m of modes) {
      const since = Date.now();
      const e1 = await thrown(function () {
        return kit.withSettings(config, { 'global.mode': m }, function () {
          return brokenSaml11.buildSaml11Assertion({ subject: 'fc-alice',
            audience: 'https://a11.test' });
        });
      });
      t.equal(SigningFailure.of(e1) && SigningFailure.of(e1).errorCode,
              'STS-SAML-0024', m + ': a SAML 1.1 assertion that cannot be ' +
              'signed is thrown');
      t.check(audited('STS-SAML-0024', since),
              m + ': and a protocol.failure row records it');
      const e2 = await thrown(function () {
        return kit.withSettings(config, { 'global.mode': m }, function () {
          return brokenSaml11.buildSaml11AssertionAsync({
            subject: 'fc-alice', audience: 'https://a11.test' });
        });
      });
      t.equal(SigningFailure.of(e2) && SigningFailure.of(e2).errorCode,
              'STS-SAML-0024', m + ': the async door rejects the same way');
    }

    // -----------------------------------------------------------------------
    t.log.info('C. SAML 2.0 Web Browser SSO');
    // -----------------------------------------------------------------------
    const sp = 'https://fc-' + stamp + '.sp.test/saml';
    const made = applications.createApplication({
      identifier: sp, kind: 'saml2-service-provider', protocol: 'SAML 2.0',
      fields: { samlEntityId: sp } });
    t.check(made.ok, 'created the service provider',
            JSON.stringify(made.errors || ''));
    created.push(sp);
    const authnXml = '<samlp:AuthnRequest xmlns:samlp="' + NS_SAMLP + '" ' +
      'xmlns:saml="' + NS_SAML + '" ID="_fc1" Version="2.0" IssueInstant="' +
      new Date().toISOString() + '" AssertionConsumerServiceURL="' +
      'https://fc.sp.test/acs"><saml:Issuer>' + sp + '</saml:Issuer>' +
      '</samlp:AuthnRequest>';
    const jar = [];
    const session = authn.startSession({
      req: null,
      getHeader: function () {
        log.debug("Entering getHeader().");
        log.debug("Leaving getHeader().");
        return jar.slice();
      },
      setHeader: function (name, value) {
        log.debug("Entering setHeader().");
        jar.length = 0;
        [].concat(value).forEach(function (v) {
          jar.push(v);
        });
        log.debug("Leaving setHeader().");
      }
    }, 'fc-alice', [], '1', 'Test', {});
    const signIn = function (inst, settings) {
      log.debug("Entering signIn().");
      const res = kit.fakeRes();
      res.req = kit.fakeReq('GET', '/saml2/sso', {}, '');
      const ctx = {
        request: inst.readAuthnRequest(authnXml), session: session,
        spEntityId: sp, idpEntityId: 'https://idp.test/saml2/metadata',
        acsUrl: 'https://fc.sp.test/acs', binding: B_POST,
        relayState: 'rs-1'
      };
      log.debug("Leaving signIn().");
      return kit.withSettings(config, settings, function () {
        return inst.issueSignInResponse(res, ctx);
      }).then(function () {
        return res;
      });
    };
    for (const m of modes) {
      // The assertion cannot be signed, saml2.signResponse is off: the
      // Responder status, unsigned as every Response for this service
      // provider is, and NO assertion.
      const r1 = await signIn(ssoAssertion, { 'global.mode': m,
                                              'saml2.signResponse': false });
      const x1 = postedResponse(r1.body);
      t.check(x1.indexOf(RESPONDER2) >= 0 && !/Assertion\b/.test(x1),
              m + ': assertion not signable, Response unsigned by setting: ' +
              'a Responder status with NO assertion is posted',
              x1.slice(0, 300));
      t.equal(codeOf(r1), 'STS-SAML-0023', m + ': under STS-SAML-0023');
      // Both cannot be signed: the page, and nothing posted.
      const r2 = await signIn(ssoBoth, { 'global.mode': m,
                                         'saml2.signResponse': true });
      t.check(r2.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              !postedResponse(r2.body) && !postsAway(r2.body),
              m + ': neither signable: the error page, and NOTHING posted',
              r2.statusCode + ' ' + r2.body.slice(0, 200));
      t.equal(codeOf(r2), 'STS-SAML-0023', m + ': under STS-SAML-0023');
      // The Response alone cannot be signed (the assertion was): the page.
      const r3 = await signIn(ssoResponse, { 'global.mode': m,
                                             'saml2.signResponse': true });
      t.check(r3.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              !postedResponse(r3.body),
              m + ': the Response not signable: the page, NOTHING posted ' +
              '— not even the signed assertion inside an unsigned Response',
              r3.statusCode + ' ' + r3.body.slice(0, 200));
      t.equal(codeOf(r3), 'STS-SAML-0013', m + ': under STS-SAML-0013');
      t.check(!(session.saml2ServiceProviders || {})[sp],
              m + ': and the session records no sign-in to it');
    }
    const pep = await ssoBoth.pepProxyResponseAsync({ session: session,
      spEntityId: sp, acsUrl: 'https://fc.sp.test/acs' });
    t.check(pep && pep.ok === false && pep.policy === false && !pep.xml &&
            pep.errorCode === 'STS-SAML-0023',
            'the PEP proxy is REFUSED a Response, and given no XML',
            JSON.stringify(pep));
    const pepSync = ssoResponse.pepProxyResponse({ session: session,
      spEntityId: sp, acsUrl: 'https://fc.sp.test/acs' });
    t.check(pepSync && pepSync.ok === false && !pepSync.xml,
            'and its synchronous door the same', JSON.stringify(pepSync));

    // -----------------------------------------------------------------------
    t.log.info('D. SAML 2.0 Single Logout (STS-SAML-0013)');
    // -----------------------------------------------------------------------
    for (const m of modes) {
      const e1 = await thrown(function () {
        return kit.withSettings(config, { 'global.mode': m,
                                          'saml2.signResponse': true },
          function () {
            return ssoBoth.buildLogoutResponse('https://idp.test',
              'https://fc.sp.test/slo', '_lr1', 'urn:oasis:names:tc:SAML:' +
              '2.0:status:Success', '', sp);
          });
      });
      t.equal(SigningFailure.of(e1) && SigningFailure.of(e1).errorCode,
              'STS-SAML-0013', m + ': a LogoutResponse that cannot be ' +
              'signed is thrown');
      const e2 = await thrown(function () {
        return kit.withSettings(config, { 'global.mode': m,
                                          'saml2.signResponse': true },
          function () {
            return ssoBoth.buildLogoutRequest('https://idp.test',
              'https://fc.sp.test/slo', 'fc-alice', '', 'sid', sp);
          });
      });
      t.equal(SigningFailure.of(e2) && SigningFailure.of(e2).errorCode,
              'STS-SAML-0013', m + ': so is a LogoutRequest');
    }
    // The route: /saml2/slo's guard draws the page and posts nothing.
    const sloApp = fakeApp();
    const sloSso = new saml2sso.Saml2Sso(Object.assign({}, ssoDeps, {
      stsCrypto: broken }));
    sloSso.singleLogout = function () {
      log.debug("Entering the stand-in singleLogout().");
      log.debug("Leaving the stand-in singleLogout().");
      return sloSso.buildLogoutResponse('https://idp.test',
        'https://fc.sp.test/slo', '_lr2', 'urn:oasis:names:tc:SAML:2.0:' +
        'status:Success', '', sp);
    };
    sloSso.registerRoutes(sloApp);
    for (const m of modes) {
      const res = kit.fakeRes();
      res.req = kit.fakeReq('GET', '/saml2/slo', {}, '');
      await kit.withSettings(config, { 'global.mode': m,
                                       'saml2.signResponse': true },
        function () {
          return sloApp.routes['get /saml2/slo'](res.req, res);
        });
      t.check(res.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              !/name="SAMLResponse"/.test(res.body) && !postsAway(res.body) &&
              !/SAMLResponse=/.test(String(res.getHeader &&
                                           res.getHeader('Location') || '')),
              m + ': /saml2/slo draws the error page and sends no ' +
              'LogoutResponse', res.statusCode + ' ' + res.body.slice(0, 200));
      t.equal(codeOf(res), 'STS-SAML-0013', m + ': under STS-SAML-0013');
    }
    const targets = await kit.withSettings(config,
      { 'saml2.signResponse': true }, function () {
        return ssoBoth.logoutTargetsForAsync({ id: 'sid-fc',
          user: { username: 'fc-alice' },
          saml2ServiceProviders: { [sp]: { idpEntityId: 'https://idp.test',
                                           nameId: 'fc-alice' } } });
      });
    t.check(targets.length === 1 && targets[0].url === '' &&
            targets[0].notSigned === 'STS-SAML-0013',
            'a LogoutRequest that cannot be signed leaves its service ' +
            'provider named, with NO link', JSON.stringify(targets));
    const targetsSync = kit.withSettings(config,
      { 'saml2.signResponse': true }, function () {
        return ssoBoth.logoutTargetsFor({ id: 'sid-fc',
          user: { username: 'fc-alice' },
          saml2ServiceProviders: { [sp]: { idpEntityId: 'https://idp.test',
                                           nameId: 'fc-alice' } } });
      });
    t.check(targetsSync.length === 1 && targetsSync[0].url === '',
            'and the synchronous door the same', JSON.stringify(targetsSync));

    // -----------------------------------------------------------------------
    t.log.info('E. the metadata (STS-SAML-0014)');
    // -----------------------------------------------------------------------
    t.equal(SigningFailure.of(await thrown(function () {
      return ssoBoth.metadataFor('https://idp.test', '');
    })).errorCode, 'STS-SAML-0014', 'metadataFor() throws');
    t.equal(SigningFailure.of(await thrown(function () {
      return ssoBoth.metadataForAsync('https://idp.test', '');
    })).errorCode, 'STS-SAML-0014', 'metadataForAsync() rejects');
    const mdApp = fakeApp();
    ssoBoth.registerRoutes(mdApp);
    for (const m of modes) {
      const res = kit.fakeRes();
      res.req = kit.fakeReq('GET', '/saml2/metadata', {}, '');
      await kit.withSettings(config, { 'global.mode': m }, function () {
        return mdApp.routes['get /saml2/metadata'](res.req, res);
      });
      t.check(res.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              !/EntityDescriptor/.test(res.body),
              m + ': /saml2/metadata answers 500 and NO document',
              res.statusCode + ' ' + res.body.slice(0, 120));
      t.equal(codeOf(res), 'STS-SAML-0014', m + ': under STS-SAML-0014');
    }
    // /saml11/metadata and the WS-Federation views read the one document
    // through the module's facade, so the stand-in is the facade's method.
    const realMetadataAsync = saml2sso.metadataForAsync;
    const failing = function () {
      log.debug("Entering the stand-in metadataForAsync().");
      log.debug("Leaving the stand-in metadataForAsync().");
      return ssoBoth.metadataForAsync('https://idp.test', '');
    };
    saml2sso.metadataForAsync = failing;
    try {
      const md11 = fakeApp();
      new saml11sso.Saml11Sso(saml11sso.Saml11Sso.defaultDeps())
        .registerRoutes(md11);
      const res11 = kit.fakeRes();
      res11.req = kit.fakeReq('GET', '/saml11/metadata', {}, '');
      await md11.routes['get /saml11/metadata'](res11.req, res11);
      t.check(res11.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              !/EntityDescriptor/.test(res11.body) &&
              codeOf(res11) === 'STS-SAML-0014',
              '/saml11/metadata answers 500 and no document, STS-SAML-0014',
              res11.statusCode + ' ' + codeOf(res11));
      const fed = new wsfed.WsFederation(wsfed.WsFederation.defaultDeps());
      const resF = kit.fakeRes();
      resF.req = kit.fakeReq('GET', '/wsfed/metadata', {}, '');
      await fed.sendMetadata(resF.req, resF);
      t.check(resF.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              !/EntityDescriptor/.test(resF.body) &&
              codeOf(resF) === 'STS-SAML-0014',
              'the WS-Federation metadata answers 500 and no document',
              resF.statusCode + ' ' + codeOf(resF));
    } finally {
      saml2sso.metadataForAsync = realMetadataAsync;
    }

    // -----------------------------------------------------------------------
    t.log.info('F. SOAP: an unsigned Responder status, NO assertion');
    // -----------------------------------------------------------------------
    const aaApp = fakeApp();
    const aaSso = new saml2sso.Saml2Sso(Object.assign({}, ssoDeps, {
      stsCrypto: broken }));
    aaSso.attributeQuery = function () {
      log.debug("Entering the stand-in attributeQuery().");
      log.debug("Leaving the stand-in attributeQuery().");
      return aaSso.buildResponseAsync({ issuer: 'https://idp.test', sp: sp,
        destination: '', inResponseTo: '_aq1', status: 'urn:oasis:names:' +
        'tc:SAML:2.0:status:Success', assertion: '<saml:Assertion/>' });
    };
    aaSso.registerRoutes(aaApp);
    const query = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/' +
      'soap/envelope/"><soap:Body><samlp:AttributeQuery xmlns:samlp="' +
      NS_SAMLP + '" xmlns:saml="' + NS_SAML + '" ID="_aq1" Version="2.0">' +
      '<saml:Issuer>' + sp + '</saml:Issuer></samlp:AttributeQuery>' +
      '</soap:Body></soap:Envelope>';
    for (const m of modes) {
      const res = kit.fakeRes();
      res.req = kit.fakeReq('POST', '/saml2/aa', {}, '', query);
      await kit.withSettings(config, { 'global.mode': m,
                                       'saml2.signResponse': true },
        function () {
          return aaApp.routes['post /saml2/aa'](res.req, res);
        });
      t.check(res.body.indexOf(RESPONDER2) >= 0 &&
              /InResponseTo="_aq1"/.test(res.body) &&
              !/Assertion\b/.test(res.body) && !/Signature\b/.test(res.body),
              m + ': /saml2/aa answers an unsigned Responder status with ' +
              'no assertion', res.body.slice(0, 300));
      t.equal(codeOf(res), 'STS-SAML-0013', m + ': under STS-SAML-0013');
    }
    const respApp = fakeApp();
    const sso11 = new saml11sso.Saml11Sso(Object.assign({},
      saml11sso.Saml11Sso.defaultDeps(), { stsCrypto: broken }));
    sso11.respond = function () {
      log.debug("Entering the stand-in respond().");
      log.debug("Leaving the stand-in respond().");
      return sso11.buildResponse({ status: 'samlp:Success', rp: '',
                                   assertion: '<saml:Assertion/>',
                                   inResponseTo: '_rq1' });
    };
    sso11.registerRoutes(respApp);
    const request11 = '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.' +
      'org/soap/envelope/"><soap:Body><samlp:Request xmlns:samlp="' +
      NS_SAMLP11 + '" RequestID="_rq1" MajorVersion="1" MinorVersion="1"/>' +
      '</soap:Body></soap:Envelope>';
    for (const m of modes) {
      const res = kit.fakeRes();
      res.req = kit.fakeReq('POST', '/saml11/responder', {}, '', request11);
      await kit.withSettings(config, { 'global.mode': m,
                                       'saml11.signResponse': true },
        function () {
          return respApp.routes['post /saml11/responder'](res.req, res);
        });
      t.check(/Responder/.test(res.body) &&
              /InResponseTo="_rq1"/.test(res.body) &&
              !/Assertion\b/.test(res.body) && !/Signature\b/.test(res.body),
              m + ': /saml11/responder answers an unsigned Responder ' +
              'status with no assertion', res.body.slice(0, 300));
      t.equal(codeOf(res), 'STS-SAML-0033', m + ': under STS-SAML-0033');
    }

    // -----------------------------------------------------------------------
    t.log.info('G. SAML 1.1 Browser/POST: the page');
    // -----------------------------------------------------------------------
    for (const m of modes) {
      const e1 = await thrown(function () {
        return kit.withSettings(config, { 'global.mode': m,
                                          'saml11.signResponse': true },
          function () {
            return sso11.buildResponse({ status: 'samlp:Success', rp: '',
              recipient: 'https://fc11.test/acs',
              assertion: '<saml:Assertion/>' });
          });
      });
      t.equal(SigningFailure.of(e1) && SigningFailure.of(e1).errorCode,
              'STS-SAML-0033', m + ': a SAML 1.1 Response that cannot be ' +
              'signed is thrown');
    }
    const istApp = fakeApp();
    const ist = new saml11sso.Saml11Sso(Object.assign({},
      saml11sso.Saml11Sso.defaultDeps(), {
        stsCrypto: broken,
        buildSaml11AssertionAsync:
          brokenSaml11.buildSaml11AssertionAsync.bind(brokenSaml11) }));
    ist.interSiteTransfer = function (req, res) {
      log.debug("Entering the stand-in interSiteTransfer().");
      log.debug("Leaving the stand-in interSiteTransfer().");
      return ist.issueSignIn(res, req, { session: session, rpId: sp,
        providerId: sp, acsUrl: 'https://fc11.test/acs', profile: 'post',
        target: 'there', scopedId: '', requestedUris: [] });
    };
    ist.registerRoutes(istApp);
    for (const m of modes) {
      const res = kit.fakeRes();
      res.req = kit.fakeReq('GET', '/saml11/sso', {}, '');
      await kit.withSettings(config, { 'global.mode': m }, function () {
        return istApp.routes['get /saml11/sso'](res.req, res);
      });
      t.check(res.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              !postsAway(res.body) && !/SAMLResponse/.test(res.body),
              m + ': /saml11/sso draws the error page and posts nothing',
              res.statusCode + ' ' + res.body.slice(0, 200));
      t.equal(codeOf(res), 'STS-SAML-0024', m + ': under STS-SAML-0024');
    }

    // -----------------------------------------------------------------------
    t.log.info('H. WS-Federation and WS-Trust');
    // -----------------------------------------------------------------------
    const failure23 = SigningFailure.of(await thrown(function () {
      return brokenSaml2.buildSamlAssertion('fc-alice', 'urn:fc', 5);
    }));
    const fed = new wsfed.WsFederation(wsfed.WsFederation.defaultDeps());
    for (const m of modes) {
      const res = kit.fakeRes();
      res.req = kit.fakeReq('GET', '/wsfed', { wa: 'wsignin1.0',
                                              wtrealm: 'urn:fc' }, '');
      kit.withSettings(config, { 'global.mode': m }, function () {
        return fed.tokenNotSigned(res, 'urn:fc', failure23);
      });
      t.check(res.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              !/wresult/.test(res.body) && !postsAway(res.body),
              m + ': WS-Federation draws its page and posts no wresult',
              res.statusCode + ' ' + res.body.slice(0, 200));
      t.equal(codeOf(res), 'STS-SAML-0023', m + ': under STS-SAML-0023');
    }
    const other = new Error('not a signing failure');
    t.check(await thrown(function () {
      return fed.tokenNotSigned(kit.fakeRes(), 'urn:fc', other);
    }) === other, 'WS-Federation passes any other error on untouched');
    const trust = new wstrust.WsTrust(wstrust.WsTrust.defaultDeps());
    trust.handleRst = function () {
      log.debug("Entering the stand-in handleRst().");
      log.debug("Leaving the stand-in handleRst().");
      return brokenSaml2.buildSamlAssertion('fc-alice', 'urn:fc', 5);
    };
    for (const m of modes) {
      const res = kit.fakeRes();
      const req = kit.fakeReq('POST', '/sts', {}, '', '<x/>');
      req.headers['content-type'] = 'application/soap+xml';
      kit.withSettings(config, { 'global.mode': m }, function () {
        return trust.stsEndpointNow(req, res);
      });
      t.check(res.statusCode === HttpStatus.INTERNAL_SERVER_ERROR &&
              /Receiver|Server/.test(res.body) &&
              !/Assertion\b/.test(res.body),
              m + ': WS-Trust answers soap:Receiver and no token',
              res.statusCode + ' ' + res.body.slice(0, 200));
      t.equal(codeOf(res), 'STS-SAML-0023', m + ': under the builder\'s ' +
              'code, not the endpoint\'s catch-all');
    }

    // -----------------------------------------------------------------------
    t.log.info('I. the guard');
    // -----------------------------------------------------------------------
    let answered = 0;
    const answer = function () {
      log.debug("Entering answer().");
      answered++;
      log.debug("Leaving answer().");
      return 'answered';
    };
    t.equal(SigningFailure.guard(function () {
      return 'sync';
    }, answer)({}, kit.fakeRes()), 'sync',
            'a synchronous answer stays synchronous');
    t.equal(SigningFailure.guard(function () {
      throw failure23;
    }, answer)({}, kit.fakeRes()), 'answered',
            'a thrown signing failure is answered');
    t.equal(await SigningFailure.guard(function () {
      return Promise.reject(failure23);
    }, answer)({}, kit.fakeRes()), 'answered',
            'and a rejected one');
    t.check(await thrown(function () {
      return SigningFailure.guard(function () {
        return Promise.reject(other);
      }, answer)({}, kit.fakeRes());
    }) === other && answered === 2,
            'any other error goes on untouched and is not answered');
  } finally {
    created.forEach(function (id) {
      if (applications.get(id)) {
        applications.deleteApplication(id);
      }
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'saml_signing_fail_closed',
  describe: 'every XML signer that cannot sign sends NOTHING unsigned, in ' +
            'every mode, and the door answers in its own protocol (#1865)',
  run: run
};

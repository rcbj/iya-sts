// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/redirect_notice.js
//
// A PROTOCOL REDIRECT THAT LEAVES THIS SERVICE ASKS FIRST (ASVS 5.0.0
// 3.7.3, #2518). `security.protocolLeavingNotice` is off in development,
// so a suite that follows a 302 keeps following it. On, a browser document
// navigation to an address outside this service stops on a page that shows
// the address, with Continue and Cancel, and nothing is delivered until
// Continue. A client that sends no browser navigation headers, a same-origin
// hop and an iframe are sent on.

const fs = require('fs');
const path = require('path');

delete process.env.CONFIG_FILE;

const ROOT = path.join(__dirname, '..');
const log = require('bunyan').createLogger({ name: 'redirect_notice',
  level: process.env.LOG_LEVEL || 'info' });

const OUTSIDE = 'https://rp.example/cb?code=1&state=2#f';
const ESCAPED = 'https://rp.example/cb?code=1&amp;state=2#f';

function documentReq(headers) {
  log.debug("Entering documentReq().");
  const req = { headers: headers || {}, protocol: 'https' };
  req.get = function (name) {
    if (String(name).toLowerCase() === 'host') {
      return 'sts.example.test';
    }
    return '';
  };
  log.debug("Leaving documentReq().");
  return req;
}

function stubRes(req) {
  log.debug("Entering stubRes().");
  const res = { headers: {}, body: '', code: 0, req: req || null,
                headersSent: false };
  res.set = function (name, value) {
    res.headers[String(name).toLowerCase()] = value;
    return res;
  };
  res.status = function (code) {
    res.code = code;
    return res;
  };
  res.type = function () {
    return res;
  };
  res.send = function (body) {
    res.body = String(body);
    return res;
  };
  log.debug("Leaving stubRes().");
  return res;
}

function checkOff(t, RedirectNotice) {
  log.debug("Entering checkOff().");
  const req = documentReq({ 'sec-fetch-dest': 'document',
                            'sec-fetch-mode': 'navigate' });
  t.equal(RedirectNotice.holds(req, OUTSIDE), false,
          'A. development does not hold a browser document navigation');
  log.debug("Leaving checkOff().");
}

function checkHolds(t, RedirectNotice) {
  log.debug("Entering checkHolds().");
  const doc = { 'sec-fetch-dest': 'document',
                'sec-fetch-mode': 'navigate' };
  t.equal(RedirectNotice.holds(documentReq(doc), OUTSIDE), true,
          'B. an outside document navigation is held');
  t.equal(RedirectNotice.holds(documentReq({}), OUTSIDE), false,
          'B. a client with no Sec-Fetch headers is sent on');
  t.equal(RedirectNotice.holds(documentReq(doc),
                               'https://sts.example.test/authn/login'),
          false, 'B. an address on this service does not ask');
  t.equal(RedirectNotice.holds(documentReq(doc), '/authn/login'), false,
          'B. a relative path does not ask');
  t.equal(RedirectNotice.holds(documentReq({ 'sec-fetch-dest': 'iframe',
                                            'sec-fetch-mode': 'navigate' }),
                               OUTSIDE), false,
          'B. an iframe is not the person\'s navigation');
  t.equal(RedirectNotice.holds(documentReq({ 'sec-fetch-mode': 'navigate' }),
                               OUTSIDE), true,
          'B. navigate with no destination is a document navigation');
  t.equal(RedirectNotice.holds(documentReq({ 'sec-fetch-dest': 'image',
                                            'sec-fetch-mode': 'no-cors' }),
                               OUTSIDE), false,
          'B. an image is not held');
  t.equal(RedirectNotice.holds(documentReq(doc), '//rp.example/a'), true,
          'B. a protocol-relative address is outside');
  log.debug("Leaving checkHolds().");
}

function checkHref(t, RedirectNotice) {
  log.debug("Entering checkHref().");
  t.equal(RedirectNotice.continueHref(OUTSIDE), OUTSIDE,
          'C. Continue keeps the query and the fragment');
  t.equal(RedirectNotice.continueHref('javascript:alert(1)'), '',
          'C. javascript: is not a link');
  t.equal(RedirectNotice.continueHref('\njavascript:alert(1)'), '',
          'C. a leading control does not hide javascript:');
  t.equal(RedirectNotice.continueHref('java\tscript:alert(1)'), '',
          'C. an embedded tab does not hide javascript:');
  t.equal(RedirectNotice.continueHref('data:text/html,x'), '',
          'C. data: is not a link');
  t.equal(RedirectNotice.continueHref(
            'openid-credential-offer://?credential_offer=x')
            .indexOf('openid-credential-offer:') === 0, true,
          'C. a wallet scheme may be Continue');
  log.debug("Leaving checkHref().");
}

function checkSend(t, RedirectNotice) {
  log.debug("Entering checkSend().");
  const res = stubRes(documentReq({ 'sec-fetch-dest': 'document' }));
  t.equal(RedirectNotice.send(res, { url: OUTSIDE }), true,
          'D. the notice is sent');
  t.equal(res.code, 200, 'D. the notice answers 200');
  t.equal(res.headers['cache-control'], 'no-store', 'D. not stored');
  t.equal(res.headers['referrer-policy'], 'no-referrer', 'D. no referrer');
  t.check(res.headers['content-security-policy'].indexOf(
            "script-src 'none'") >= 0, 'D. no script is admitted');
  t.check(res.body.indexOf(ESCAPED) >= 0, 'D. the address is shown');
  t.check(res.body.indexOf('href="' + ESCAPED + '"') >= 0,
          'D. Continue is that address');
  t.check(res.body.indexOf('href="/"') >= 0, 'D. Cancel stays here');
  t.check(res.body.indexOf('<script') < 0, 'D. the page has no script');
  t.check(res.body.toLowerCase().indexOf('refresh') < 0,
          'D. the page does not refresh itself');
  const bad = stubRes(documentReq({ 'sec-fetch-dest': 'document' }));
  RedirectNotice.send(bad, { url: 'javascript:alert(1)' });
  t.check(bad.body.indexOf('href="javascript:') < 0 &&
          bad.body.indexOf('javascript:alert(1)') >= 0,
          'D. javascript: is text, and not a link');
  const tab = stubRes(documentReq({ 'sec-fetch-dest': 'document' }));
  RedirectNotice.send(tab, { url: 'java\tscript:alert(1)' });
  t.check(tab.body.indexOf('href="javascript:') < 0 &&
          tab.body.indexOf('href="java') < 0,
          'D. an embedded tab is not a link either');
  log.debug("Leaving checkSend().");
}

function checkRedirect(t, RedirectNotice) {
  log.debug("Entering checkRedirect().");
  const plain = stubRes(documentReq({}));
  t.equal(RedirectNotice.redirect(plain, 302, OUTSIDE), false,
          'E. a non-browser hop is not held');
  t.equal(plain.body, '', 'E. and nothing is sent in its place');
  const held = stubRes(documentReq({ 'sec-fetch-dest': 'document' }));
  t.equal(RedirectNotice.redirect(held, 303, OUTSIDE), true,
          'E. a document navigation is held instead of the 303');
  t.equal(held.code, 200, 'E. the notice replaces the hop');
  log.debug("Leaving checkRedirect().");
}

function checkForms(t) {
  log.debug("Entering checkForms().");
  const PageLocale = require(ROOT + '/common/page_locale');
  const translator = PageLocale.forPage({});
  const slip = '<p>kept</p>';
  const sent = [
    ['saml/saml2_sso', 'Saml2Sso', '/saml2/autopost.js',
     function (o, res, hold) {
       o.sendPostBinding(res, 'T', slip, translator, hold);
     }],
    ['saml/saml11_sso', 'Saml11Sso', '/saml11/autopost.js',
     function (o, res, hold) {
       o.sendPostProfile(res, 'T', slip, translator, hold);
     }],
    ['ws-federation/wsfed', 'WsFederation', '/wsfed/autopost.js',
     function (o, res, hold) {
       o.sendSignInResponse(res, slip, translator, hold);
     }]];
  sent.forEach(function (one) {
    const mod = require(ROOT + '/' + one[0]);
    const Cls = mod[one[1]];
    const instance = new Cls(Cls.defaultDeps());
    const held = stubRes(documentReq({ 'sec-fetch-dest': 'document' }));
    one[3](instance, held, true);
    const heldCsp = String(held.headers['content-security-policy'] || '');
    t.check(held.body.indexOf(one[2]) < 0 &&
            heldCsp.indexOf("script-src 'none'") >= 0 &&
            heldCsp.indexOf('nonce-') < 0 &&
            held.body.indexOf('kept') >= 0,
            'F. ' + one[1] + ' omits its autopost script while held',
            heldCsp);
    const open = stubRes(documentReq({}));
    one[3](instance, open, false);
    t.check(open.body.indexOf(one[2]) >= 0,
            'F. ' + one[1] + ' still posts itself when not held');
  });
  const oauth = require(ROOT + '/oauth-oidc/oauth2');
  const server = new oauth.OAuth2Server(oauth.OAuth2Server.defaultDeps());
  const formHeld = stubRes(documentReq({ 'sec-fetch-dest': 'document',
                                        'sec-fetch-mode': 'navigate' }));
  server.formPostResponse(formHeld, 'https://rp.example/cb', { code: 'c' });
  const formCsp = String(formHeld.headers['content-security-policy'] || '');
  t.check(formHeld.body.indexOf('/oauth2/autopost.js') < 0 &&
          formCsp.indexOf("script-src 'none'") >= 0 &&
          formHeld.body.indexOf('https://rp.example/cb') >= 0,
          'F. form_post omits its script while held', formCsp);
  const formOpen = stubRes(documentReq({}));
  server.formPostResponse(formOpen, 'https://rp.example/cb', { code: 'c' });
  t.check(formOpen.body.indexOf('/oauth2/autopost.js') >= 0,
          'F. form_post still posts itself when not held');
  log.debug("Leaving checkForms().");
}

function checkSources(t) {
  log.debug("Entering checkSources().");
  const files = ['oauth-oidc/oauth2.ts', 'saml/saml2_sso.ts',
                 'saml/saml11_sso.ts', 'ws-federation/wsfed.ts',
                 'federation/federation_sp.ts', 'federation/federation_slo.ts',
                 'launch/launch.ts'];
  files.forEach(function (rel) {
    const ts = path.join(ROOT, rel);
    const js = ts.replace(/\.ts$/, '.js');
    const text = fs.readFileSync(fs.existsSync(ts) ? ts : js, 'utf8');
    t.check(text.indexOf('RedirectNotice.holds') >= 0 ||
            text.indexOf('RedirectNotice.redirect') >= 0,
            'G. ' + rel + ' asks the notice');
  });
  log.debug("Leaving checkSources().");
}

function run(t) {
  log.debug("Entering run().");
  const config = require(ROOT + '/common/config');
  const RedirectNotice = require(ROOT + '/common/redirect_notice');
  try {
    checkOff(t, RedirectNotice);
    config.setOverride('security.protocolLeavingNotice', 'true');
    config.setOverride('global.publicBaseUrl', 'https://sts.example.test');
    checkHolds(t, RedirectNotice);
    checkHref(t, RedirectNotice);
    checkSend(t, RedirectNotice);
    checkRedirect(t, RedirectNotice);
    checkForms(t);
    checkSources(t);
  } finally {
    config.clearOverride('security.protocolLeavingNotice');
    config.clearOverride('global.publicBaseUrl');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'redirect_notice',
  describe: 'a protocol redirect that leaves this service asks first ' +
            '(ASVS 5.0.0 3.7.3)',
  run: run
};

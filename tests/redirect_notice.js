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
// hop and an iframe are sent on. #2588 added the OpenID4VP / SIOPv2
// verifier's completion page (J), UMA's claims redirect (K) and the
// portal's provider hops (L).

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const HttpStatus = require('../common/http_status');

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
  // A browser reads `/\host` as `//host`, and strips a tab or a newline
  // after the first slash.
  t.equal(RedirectNotice.holds(documentReq(doc), '/\\rp.example/a'), true,
          'B. a backslash after the first slash is outside');
  t.equal(RedirectNotice.holds(documentReq(doc), '/\t/rp.example/a'), true,
          'B. a tab between the slashes is outside');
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
  t.equal(RedirectNotice.redirect(plain, HttpStatus.FOUND, OUTSIDE), false,
          'E. a non-browser hop is not held');
  t.equal(plain.body, '', 'E. and nothing is sent in its place');
  const held = stubRes(documentReq({ 'sec-fetch-dest': 'document' }));
  t.equal(RedirectNotice.redirect(held, HttpStatus.SEE_OTHER, OUTSIDE), true,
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

// THE WIRING, OVER HTTP (#2518 follow-up): the real authorization
// endpoint, a client registered with an outside redirect URI, and a
// browser's document headers. An error is redirected to the client with
// nobody signed in in development, so redirectBack() is reached; the
// control is the same request without the headers, still the 302. In a
// realm in RFC 9700 mode a refusal is the click-wait error page, whose
// oauth2.errorPageAutoRedirectS refresh is dropped while the notice would
// hold, and kept while it is off.
async function checkEndpoints(t, config) {
  log.debug("Entering checkEndpoints().");
  const app = require(ROOT + '/common/app');
  const http = require('http');
  const server = http.createServer(app);
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const base = 'http://127.0.0.1:' + server.address().port;
  const browser = { 'sec-fetch-dest': 'document',
                    'sec-fetch-mode': 'navigate', accept: 'text/html' };
  const get = async function (pathAndQuery, headers) {
    const r = await fetch(base + pathAndQuery,
                          { headers: headers || {}, redirect: 'manual' });
    return { status: r.status, location: r.headers.get('location') || '',
             text: await r.text() };
  };
  const client = 'rn-' + process.pid;
  const back = 'https://rp.example/cb';
  let realm = '';
  try {
    config.setOverride('adminApi.authRequired', false);
    const made = await fetch(base + '/admin-api/applications/create', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ identifier: client, name: client,
        protocols: ['oauth2', 'oidc'],
        fields: { oauthClientId: [client], oauthRedirectUri: [back] } }) });
    t.check(made.status === HttpStatus.OK || made.status === HttpStatus.CREATED,
            'H. a client with an outside redirect URI: ' + made.status +
            ' ' + (await made.text()).slice(0, 200));
    const authorize = '/oauth2/authorize?client_id=' + client +
      '&redirect_uri=' + encodeURIComponent(back) +
      '&response_type=no-such-type&state=s1';
    let r = await get(authorize, browser);
    t.check(r.status === HttpStatus.OK && r.location === '' &&
            r.text.indexOf('rp.example') >= 0,
            'H. a browser\'s error redirect stops on the notice: ' +
            r.status + ' ' + r.location);
    r = await get(authorize, {});
    t.check(r.status === HttpStatus.FOUND && r.location.indexOf(back) === 0,
            'H. without a browser\'s headers it is still the 302: ' +
            r.status + ' ' + r.location);
    // A REALM IN RFC 9700 MODE (the process's switch is read at start):
    // a refusal fail() reports (an id_token_hint that is not a JWT) is
    // shown with nobody signed in rather than sent.
    const realms = require(ROOT + '/common/realms');
    realm = 'rn' + process.pid;
    t.equal(realms.create({ id: realm, name: realm,
      overrides: { 'oauth2.rfc9700': true } }).ok, true,
            'H. a realm in RFC 9700 mode');
    const rb = '/realm/' + realm;
    const inRealm = await fetch(base + rb + '/admin-api/applications/create', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ identifier: client, name: client,
        protocols: ['oauth2', 'oidc'],
        fields: { oauthClientId: [client], oauthRedirectUri: [back] } }) });
    t.check(inRealm.status === HttpStatus.OK || inRealm
      .status === HttpStatus.CREATED,
            'H. the client in that realm: ' + inRealm.status);
    realms.setOverride(realm, 'oauth2.errorPageAutoRedirectS', 5);
    const shown = rb + '/oauth2/authorize?client_id=' + client +
      '&redirect_uri=' + encodeURIComponent(back) +
      '&response_type=code&scope=openid&state=s2' +
      '&code_challenge=' + 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' +
      '&code_challenge_method=S256&id_token_hint=not-a-jwt';
    realms.setOverride(realm, 'security.protocolLeavingNotice', false);
    r = await get(shown, browser);
    t.check(r.status === HttpStatus.BAD_REQUEST && r.text
      .indexOf('http-equiv="refresh"') >= 0,
            'H. the click-wait error page refreshes as configured with the ' +
            'notice off: ' + r.status + ' ' + r.location);
    realms.setOverride(realm, 'security.protocolLeavingNotice', true);
    r = await get(shown, browser);
    t.check(r.status === HttpStatus.BAD_REQUEST && r.text
      .indexOf('rp.example') >= 0 &&
            r.text.indexOf('http-equiv="refresh"') < 0,
            'H. and does not refresh away while the notice would hold: ' +
            r.status);
    await checkVerifier(t, base, browser);
    await checkUma(t, base, browser, config);
  } finally {
    if (realm) {
      require(ROOT + '/common/realms').remove(realm);
    }
    config.clearOverride('adminApi.authRequired');
    await new Promise(function (resolve) {
      server.close(resolve);
    });
  }
  log.debug("Leaving checkEndpoints().");
}

// THE VERIFIER'S COMPLETION PAGE (#2588): a SIOPv2 verification started
// with `response_mode=form_post` and a completion page, answered through
// the browser. A refused answer is still sent on to that page (its
// verdict is the starter's to read), so an ID Token that is not one
// reaches the hop without a wallet. Outside and a browser's document
// headers: the notice. The same without the headers: the 303. A page on
// this service's own origin (`global.publicBaseUrl`): the 303 at once.
async function checkVerifier(t, base, browser) {
  log.debug("Entering checkVerifier().");
  const start = async function (completion) {
    const r = await fetch(base + '/admin-api/verifications/start', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ response_type: 'id_token',
                             response_mode: 'form_post',
                             mode: 'same-device',
                             redirect_uri: completion }) });
    const text = await r.text();
    let json = {};
    try {
      json = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in checkVerifier(): " + ((e && e.message) || e));
      // Reported by the check below, with the text.
      json = {};
    }
    t.check(r.status === HttpStatus.OK && typeof json.state === 'string',
            'J. a form_post verification naming ' + completion + ': ' +
            r.status + ' ' + text.slice(0, 200));
    return String(json.state || '');
  };
  const answer = async function (state, headers) {
    const r = await fetch(base + '/oid4vp/response', {
      method: 'POST', redirect: 'manual',
      headers: Object.assign({
        'content-type': 'application/x-www-form-urlencoded' }, headers),
      body: 'state=' + encodeURIComponent(state) + '&id_token=not-a-jwt' });
    return { status: r.status, location: r.headers.get('location') || '',
             text: await r.text() };
  };
  const done = 'https://rp.example/verified';
  const outside = await start(done);
  let r = await answer(outside, browser);
  t.check(r.status === HttpStatus.OK && r.location === '' &&
          r.text.indexOf('rp.example/verified') >= 0 &&
          r.text.indexOf('href="/"') >= 0,
          'J. the verifier\'s outside completion page stops on the notice, ' +
          'with Cancel at home: ' + r.status + ' ' + r.location);
  r = await answer(outside, {});
  t.check(r.status === HttpStatus.SEE_OTHER && r.location === done,
          'J. without a browser\'s headers it is still the 303: ' +
          r.status + ' ' + r.location);
  const own = 'https://sts.example.test/portal';
  const ownState = await start(own);
  r = await answer(ownState, browser);
  t.check(r.status === HttpStatus.SEE_OTHER && r.location === own,
          'J. a completion page on this service\'s own origin leaves at ' +
          'once: ' + r.status + ' ' + r.location);
  log.debug("Leaving checkVerifier().");
}

// UMA'S CLAIMS INTERACTION (#2588): the claims redirect URI is the
// client's. A ticket the realm does not hold is sent back as
// `not_authorized` with no sign-in, so the hop is reached without one.
async function checkUma(t, base, browser, config) {
  log.debug("Entering checkUma().");
  const client = 'rn-uma-' + process.pid;
  const back = 'https://rp.example/claims';
  config.setOverride('uma.enabled', true);
  try {
    const made = await fetch(base + '/admin-api/applications/create', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ identifier: client, name: client,
        protocols: ['oauth2'],
        fields: { oauthClientId: [client],
                  oauthClaimsRedirectUri: [back] } }) });
    t.check(made.status === HttpStatus.OK || made.status === HttpStatus.CREATED,
            'K. a client with an outside claims redirect URI: ' +
            made.status + ' ' + (await made.text()).slice(0, 200));
    const where = '/uma/claims?client_id=' + encodeURIComponent(client) +
      '&claims_redirect_uri=' + encodeURIComponent(back) +
      '&ticket=no-such-ticket&state=u1';
    let r = await fetch(base + where, { headers: browser,
                                        redirect: 'manual' });
    let text = await r.text();
    t.check(r.status === HttpStatus.OK && !r.headers.get('location') &&
            text.indexOf('rp.example/claims') >= 0,
            'K. UMA\'s claims redirect stops on the notice: ' + r.status);
    r = await fetch(base + where, { redirect: 'manual' });
    text = await r.text();
    t.check(r.status === HttpStatus.FOUND &&
            String(r.headers.get('location') || '').indexOf(back) === 0,
            'K. without a browser\'s headers it is still the 302: ' +
            r.status + ' ' + r.headers.get('location'));
  } finally {
    config.clearOverride('uma.enabled');
  }
  log.debug("Leaving checkUma().");
}

// THE PORTAL'S ANSWER (#2588): a connected account's or a claim source's
// provider, answered as `location`, asks when marked `leaving`, and goes
// when not, as GNAP's page does (I).
async function checkPortalAnswer(t) {
  log.debug("Entering checkPortalAnswer().");
  const PortalRuntime = require(ROOT + '/portal/web_portal_runtime');
  const seen = { assigned: [], asked: [] };
  const page = Object.create(PortalRuntime.prototype);
  page.env = {
    document: {
      getElementById: function () {
        return null;
      },
      createElement: function () {
        return {};
      }
    },
    window: {
      confirm: function (text) {
        seen.asked.push(text);
        return false;
      }
    },
    location: {
      href: 'https://sts.example.test/portal/connected-accounts',
      assign: function (url) {
        seen.assigned.push(url);
      }
    }
  };
  page.t = null;
  await page.answered(null, { status: HttpStatus.OK,
    json: { ok: true, location: OUTSIDE, leaving: true } });
  t.check(seen.assigned.length === 0 && seen.asked.length === 1 &&
          seen.asked[0].indexOf(OUTSIDE) >= 0,
          'L. the portal asks before a provider marked leaving',
          JSON.stringify(seen));
  await page.answered(null, { status: HttpStatus.OK,
    json: { ok: true, location: OUTSIDE } });
  t.equal(seen.assigned.join(), OUTSIDE,
          'L. an unmarked answer goes, as before');
  log.debug("Leaving checkPortalAnswer().");
}

// THE STATIC PAGE'S ANSWER (#2518 follow-up): GNAP's finish answered as
// JSON is followed by the page's script, so an answer marked `leaving`
// asks in the dialog and does not go.
async function checkSurfaceAnswer(t) {
  log.debug("Entering checkSurfaceAnswer().");
  const WebSurface = require(ROOT + '/common/web_surface');
  const seen = { assigned: [], asked: [] };
  const env = {
    document: {
      getElementById: function () {
        return null;
      },
      createElement: function () {
        return {};
      }
    },
    window: {
      confirm: function (text) {
        seen.asked.push(text);
        return false;
      }
    },
    location: {
      href: 'https://sts.example.test/gnap/interact/x',
      assign: function (url) {
        seen.assigned.push(url);
      }
    }
  };
  const page = Object.create(WebSurface.prototype);
  page.env = env;
  page.t = null;
  await page.answered(null, { status: HttpStatus.OK,
    json: { ok: true, next: 'redirect', location: OUTSIDE, leaving: true } });
  t.check(seen.assigned.length === 0 && seen.asked.length === 1 &&
          seen.asked[0].indexOf(OUTSIDE) >= 0,
          'I. an answer marked leaving asks, and Cancel stays',
          JSON.stringify(seen));
  await page.answered(null, { status: HttpStatus.OK,
    json: { ok: true, next: 'redirect', location: OUTSIDE } });
  t.equal(seen.assigned.join(), OUTSIDE,
          'I. an unmarked answer goes, as before');
  log.debug("Leaving checkSurfaceAnswer().");
}

function checkSources(t) {
  log.debug("Entering checkSources().");
  const files = ['oauth-oidc/oauth2.ts', 'saml/saml2_sso.ts',
                 'saml/saml11_sso.ts', 'ws-federation/wsfed.ts',
                 'federation/federation_sp.ts', 'federation/federation_slo.ts',
                 'launch/launch.ts', 'gnap/gnap_interact.ts',
                 'oid4vc/vc_verifier.ts', 'uma/uma_claims.ts',
                 'portal/portal_connected_accounts.ts',
                 'portal/portal_claim_sources.ts'];
  files.forEach(function (rel) {
    const ts = path.join(ROOT, rel);
    const js = ts.replace(/\.ts$/, '.js');
    const text = fs.readFileSync(fs.existsSync(ts) ? ts : js, 'utf8');
    t.check(text.indexOf('RedirectNotice.holds') >= 0 ||
            text.indexOf('RedirectNotice.redirect') >= 0 ||
            text.indexOf('RedirectNotice.leaves') >= 0,
            'G. ' + rel + ' asks the notice');
  });
  log.debug("Leaving checkSources().");
}

// The child's whole program, run by `node -e`: the WHOLE STACK, which
// checkEndpoints() serves, is loaded in a process of its own. In run.js's
// one process a stack required after another file had built a module's
// default instance throws "an instance is already installed", so a batch
// that put this file after such a file failed here (#2518 follow-up).
function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.RN_ROOT;
  const OUT = process.env.RN_OUT;
  const findings = [];
  const t = {
    check: function (ok, what, detail) {
      findings.push({ ok: !!ok, what: what,
                      detail: detail === undefined ? '' : String(detail) });
      return !!ok;
    },
    equal: function (got, want, what) {
      return t.check(got === want, what,
                     'expected ' + JSON.stringify(want) + ', got ' +
                     JSON.stringify(got));
    }
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    config.setOverride('security.protocolLeavingNotice', 'true');
    config.setOverride('global.publicBaseUrl', 'https://sts.example.test');
    await require(ROOT + '/tests/redirect_notice.js')
      .checkEndpoints(t, config);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

// Runs childMain() and reports each of its findings as a check here.
function inAChild(t) {
  log.debug("Entering inAChild().");
  const out = path.join(os.tmpdir(), 'redirect-notice-' + process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', RN_ROOT: ROOT,
                                  RN_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died before writing one, which the check below
    // reports with its exit status and stderr.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings),
               'H. the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

async function run(t) {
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
    inAChild(t);
    await checkSurfaceAnswer(t);
    await checkPortalAnswer(t);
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
  run: run,
  // For childMain(), which runs it with the whole stack in its own process.
  checkEndpoints: checkEndpoints
};

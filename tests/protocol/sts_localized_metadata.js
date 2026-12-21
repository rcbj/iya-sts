// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_localized_metadata.js
//
// ---------------------------------------------------------------------------
// LOCALISED SCOPE DESCRIPTIONS AND CLIENT METADATA (#1329), OVER THE WIRE.
//
// A development realm, and no listener of this job's: registration is
// open and a password is not checked. What the screens show is the VIEW,
// because the language chooser redraws the page it already holds and does
// not ask again.
//
//   * a registration's client_name#fr and logo_uri#fr are echoed and
//     stored canonically, and the sign-in view lists them; img-src names
//     the untagged logo's origin and the tagged one;
//   * a bad tag, an http tagged logo, an operator code in a tagged name,
//     and client_name#fr beside client_name#FR, are invalid_client_metadata
//     (STS-REG-0377) and the sentence quotes no code;
//   * an RFC 7592 update that names no tagged member clears that set;
//   * with consent on, the consent view's openid row carries the catalog
//     sentence and the French name, and that shell's img-src names both
//     origins.
//
// The grammar, the picker and which list a reader keeps are
// tests/localized_descriptions.js. OWNED HERE (local: true). No optIn:
// this job runs in the ordinary suite.
// ---------------------------------------------------------------------------

const assert = require('assert');
const K = require('./oauth_wire_kit').kit('localized metadata');
const authnSignin = require('./authn_signin');
const HttpStatus = require('../../common/http_status');
const log = K.log;

const FLOOR = 13;
const CODE = /STS-[A-Z]+-[0-9]{4}/;
const LOGO = 'https://cdn.example/logo.png';
const LOGO_FR = 'https://cdn.fr.example/logo.png';
const REDIRECT = 'https://rp.example/cb';

let D;

function cookieOf(jar) {
  log.debug("Entering cookieOf().");
  const cookie = Object.keys(jar || {}).map(function (name) {
    return name + '=' + jar[name];
  }).join('; ');
  log.debug("Leaving cookieOf().");
  return cookie;
}

function register(body) {
  log.debug("Entering register().");
  log.debug("Leaving register().");
  return K.send(K.rb(D) + '/oauth2/register', { json: body });
}

async function entryText(clientId) {
  log.debug("Entering entryText().");
  const answer = await K.send(K.rb(D) +
    '/admin-api/applications?application=' +
    encodeURIComponent(clientId));
  log.debug("Leaving entryText().");
  return JSON.stringify(answer.json || {});
}

function authorize(clientId) {
  log.debug("Entering authorize().");
  const url = K.rb(D) + '/oauth2/authorize?response_type=code&client_id=' +
    encodeURIComponent(clientId) + '&redirect_uri=' +
    encodeURIComponent(REDIRECT) + '&scope=openid';
  log.debug("Leaving authorize().");
  return url;
}

function tagged() {
  log.debug("Entering tagged().");
  log.debug("Leaving tagged().");
  return {
    redirect_uris: [REDIRECT],
    client_name: 'Shown',
    'client_name#fr': 'Nom francais',
    logo_uri: LOGO,
    'logo_uri#fr': LOGO_FR
  };
}

function hasRow(rows, tag, field, value) {
  log.debug("Entering hasRow().");
  const found = (rows || []).some(function (row) {
    return row && row.tag === tag && row[field] === value;
  });
  log.debug("Leaving hasRow().");
  return found;
}

async function test() {
  log.debug("Entering test().");
  D = await K.realm('locmeta');
  const registered = await register(tagged());
  const client = registered.json || {};
  K.check('registration echoes the tagged members', function () {
    assert.strictEqual(registered.status, HttpStatus.CREATED, K
      .shown(registered));
    assert.strictEqual(client['client_name#fr'], 'Nom francais');
    assert.strictEqual(client['logo_uri#fr'], LOGO_FR);
  });
  const stored = await entryText(client.client_id);
  K.check('the entry stores the canonical tagged values', function () {
    assert.ok(stored.indexOf('client_name fr Nom francais') >= 0,
              stored.slice(0, 600));
    assert.ok(stored.indexOf('logo_uri fr ' + LOGO_FR) >= 0,
              stored.slice(0, 600));
  });

  const browser = K.browser();
  const started = await browser.go(authorize(client.client_id));
  K.check('authorize sends the browser to sign in', function () {
    assert.ok(K.toSignIn(started), K.shown(started));
  });
  const shell = await browser.go(started.location);
  const policy = shell.headers.get('content-security-policy') || '';
  K.check('the sign-in shell names both logo origins', function () {
    assert.strictEqual(shell.status, HttpStatus.OK, K.shown(shell));
    assert.ok(policy.indexOf('https://cdn.example') >= 0, policy);
    assert.ok(policy.indexOf('https://cdn.fr.example') >= 0, policy);
  });
  const screen = await authnSignin.screen(K.rb(D), started.location,
    { cookie: cookieOf(browser.jar) });
  K.check('the sign-in view lists the French name and logo', function () {
    assert.strictEqual(screen.status, HttpStatus.OK, JSON.stringify(screen
      .json));
    const display = screen.view && screen.view.clientDisplay;
    assert.ok(display, JSON.stringify(screen.view).slice(0, 400));
    assert.ok(hasRow(display.names, 'fr', 'text', 'Nom francais'),
              JSON.stringify(display.names));
    assert.ok(hasRow(display.logos, 'fr', 'uri', LOGO_FR),
              JSON.stringify(display.logos));
  });

  const badTag = await K.coded(D, 'STS-REG-0377', function () {
    return register({ redirect_uris: [REDIRECT],
                      'client_name#!!!': 'Nope' });
  });
  K.check('a bad language tag is refused and the sentence carries no ' +
          'code', function () {
    assert.strictEqual(badTag.answer.status, HttpStatus.BAD_REQUEST, K
      .shown(badTag.answer));
    assert.strictEqual(badTag.answer.json.error, 'invalid_client_metadata');
    assert.ok(badTag.rose >= 1, String(badTag.rose));
    assert.ok(!CODE.test(badTag.answer.json.error_description || ''),
              badTag.answer.json.error_description);
  });
  const httpLogo = await K.coded(D, 'STS-REG-0377', function () {
    return register({ redirect_uris: [REDIRECT],
      'logo_uri#fr': 'http://cdn.fr.example/logo.png' });
  });
  K.check('an http tagged logo is refused the same way', function () {
    assert.strictEqual(httpLogo.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(httpLogo.answer));
    assert.strictEqual(httpLogo.answer.json.error,
                       'invalid_client_metadata');
    assert.ok(httpLogo.rose >= 1, String(httpLogo.rose));
    assert.ok(!CODE.test(httpLogo.answer.json.error_description || ''));
  });
  const codedName = await K.coded(D, 'STS-REG-0377', function () {
    return register({ redirect_uris: [REDIRECT],
      'client_name#de': 'see STS-OAUTH-0001' });
  });
  K.check('an operator code in a tagged name is not quoted', function () {
    assert.strictEqual(codedName.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(codedName.answer));
    const sentence = codedName.answer.json.error_description || '';
    assert.ok(codedName.rose >= 1, String(codedName.rose));
    assert.ok(!CODE.test(sentence), sentence);
    assert.ok(sentence.indexOf('STS-OAUTH-0001') < 0, sentence);
  });
  const duplicate = await K.coded(D, 'STS-REG-0377', function () {
    return register({ redirect_uris: [REDIRECT],
      'client_name#fr': 'Un', 'client_name#FR': 'Deux' });
  });
  K.check('client_name#fr and client_name#FR are one language', function () {
    assert.strictEqual(duplicate.answer.status, HttpStatus.BAD_REQUEST,
                       K.shown(duplicate.answer));
    assert.strictEqual(duplicate.answer.json.error,
                       'invalid_client_metadata');
    assert.ok(duplicate.rose >= 1, String(duplicate.rose));
    assert.ok(!CODE.test(duplicate.answer.json.error_description || ''));
  });

  const cleared = await K.send(K.rb(D) + '/oauth2/register/' +
    encodeURIComponent(client.client_id), {
    method: 'PUT',
    headers: { Authorization: 'Bearer ' +
               client.registration_access_token },
    json: { client_id: client.client_id, redirect_uris: [REDIRECT],
            client_name: 'Shown', logo_uri: LOGO }
  });
  const after = await entryText(client.client_id);
  K.check('an RFC 7592 update that names no tagged member clears them',
          function () {
    assert.strictEqual(cleared.status, HttpStatus.OK, K.shown(cleared));
    assert.ok(after.indexOf('Nom francais') < 0, after.slice(0, 800));
    assert.ok(after.indexOf('cdn.fr.example') < 0, after.slice(0, 800));
  });

  const again = await register(tagged());
  assert.strictEqual(again.status, HttpStatus.CREATED, K.shown(again));
  await K.set(D, 'oauth2.consentRequired', true);
  await K.person(D, 'locmeta-user', 'localized-job-Passw0rd!');
  const second = K.browser();
  const asked = await second.go(authorize(again.json.client_id));
  const signed = await K.signIn(D, second, asked, 'locmeta-user',
                                'localized-job-Passw0rd!');
  K.check('consent stops the sign-in', function () {
    assert.ok(signed.consent, K.shown(signed));
  });
  const opened = await authnSignin.consentPage(signed.consent,
    { cookie: cookieOf(second.jar) });
  K.check('the consent view carries the catalog sentence and the French ' +
          'name', function () {
    assert.strictEqual(opened.status, HttpStatus.OK,
                       JSON.stringify(opened.json).slice(0, 400));
    const scopes = (opened.view && opened.view.scopes) || [];
    const openid = scopes.filter(function (row) {
      return row.scope === 'openid';
    })[0];
    assert.ok(openid, JSON.stringify(opened.view).slice(0, 600));
    assert.ok(hasRow(openid.descriptions, 'en', 'text',
                     'sign you in and confirm who you are'),
              JSON.stringify(openid.descriptions));
    const names = opened.view.clientDisplay &&
      opened.view.clientDisplay.names;
    assert.ok(hasRow(names, 'fr', 'text', 'Nom francais'),
              JSON.stringify(names));
  });
  const consentShell = await second.go(signed.consent);
  const consentPolicy =
    consentShell.headers.get('content-security-policy') || '';
  K.check('the consent shell names both logo origins', function () {
    assert.strictEqual(consentShell.status, HttpStatus.OK, K
      .shown(consentShell));
    assert.ok(consentPolicy.indexOf('https://cdn.example') >= 0,
              consentPolicy);
    assert.ok(consentPolicy.indexOf('https://cdn.fr.example') >= 0,
              consentPolicy);
  });
  log.debug("Leaving test().");
}

K.main(test, FLOOR);

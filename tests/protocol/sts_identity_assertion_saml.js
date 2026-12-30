// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_identity_assertion_saml.js
//
// ===========================================================================
// A SAML SIGN-IN BECOMES A REFRESH TOKEN, AND THAT AN IDENTITY ASSERTION
// (#3513, ID-JAG section 4.5), OVER HTTP.
//
// One application is a SAML service provider and an OAuth client. The person
// signs in to it by SAML. Its client exchanges the assertion of that sign-in
// for a refresh token, and the refresh token for an ID-JAG, so that nobody is
// asked to sign in again. Another client's assertion, a changed one and one
// of a session that is over are worth nothing, and so is one issued to an
// application since deleted, whichever application has its entity ID now.
//
// The registration rule of ID-JAG section 8 is asked here too: a client that
// names the profile names the grants it consists of.
//
// `local: true`. The realm is removed only on a private probe.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const K = require('./oauth_wire_kit.js').kit('sts_identity_assertion_saml');
const S = require('./saml_wire_kit.js').samlKit(K);

const log = K.log;
const TYPE = 'urn:ietf:params:oauth:token-type:';
const GRANT = 'urn:ietf:params:oauth:grant-type:';
const EXCHANGE = GRANT + 'token-exchange';
const PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';
const ACS = 'https://sp.identity-assertion-saml.example/acs';
const AUDIENCE = 'https://apis-' + K.STAMP + '.example.com';
const MINE = 'ias-mine-' + K.STAMP;
const OTHER = 'ias-other-' + K.STAMP;
const NEXT = 'ias-next-' + K.STAMP;
const WHO = 'ias-person';
const secrets = {};
let D = null;

function application(identifier, entityId) {
  log.debug('Entering application(). ' + identifier);
  secrets[identifier] = 'Secret-' + K.rand(18);
  log.debug('Leaving application().');
  return K.ok(K.rb(D) + '/admin-api/applications/create', {
    identifier: identifier, name: identifier,
    protocols: ['saml2', 'oauth2', 'oidc'],
    fields: { samlEntityId: [entityId || 'urn:' + identifier],
      samlAssertionConsumerService: [ACS], oauthClientId: [identifier],
      oauthClientSecret: secrets[identifier], oauthConfidential: 'TRUE',
      oauthTokenEndpointAuthMethod: 'client_secret_post',
      oauthGrantType: [EXCHANGE, 'refresh_token'],
      oauthAllowedScope: ['openid', 'offline_access'],
      oauthIdentityAssertionAudience: [AUDIENCE] } },
  'created ' + identifier);
}

function exchange(client, form) {
  log.debug('Entering exchange(). ' + client);
  log.debug('Leaving exchange().');
  return K.send(K.rb(D) + '/oauth2/token', { form: Object.assign({
    grant_type: EXCHANGE, client_id: client,
    client_secret: secrets[client] }, form) });
}

function refresh(client, assertion) {
  log.debug('Entering refresh().');
  log.debug('Leaving refresh().');
  return exchange(client, { requested_token_type: TYPE + 'refresh_token',
    subject_token: Buffer.from(assertion).toString('base64url'),
    subject_token_type: TYPE + 'saml2', scope: 'openid offline_access' });
}

// The assertion element of the Response, with the namespaces the Response
// declared for it.
async function signIn(browser, client) {
  log.debug('Entering signIn(). ' + client);
  const built = S.authnRequestXml({ issuer: 'urn:' + client, acs: ACS });
  const f = await S.drive(D, browser, S.redirect(K.rb(D) + '/saml2/sso',
    built.xml), { username: WHO });
  assert.ok(f.response && f.response.codes[0] === 'Success',
    JSON.stringify(f.response || K.shown(f.final)));
  const xml = f.response.xml;
  const from = xml.indexOf('<saml:Assertion');
  const to = xml.indexOf('</saml:Assertion>');
  assert.ok(from > 0 && to > from, xml.slice(0, 400));
  log.debug('Leaving signIn().');
  return xml.slice(from, to + '</saml:Assertion>'.length);
}

async function exchanges() {
  log.debug('Entering exchanges().');
  const browser = K.browser();
  const assertion = await signIn(browser, MINE);
  const got = await refresh(MINE, assertion);
  K.check('1. the application\'s client is given a refresh token for the ' +
    'assertion, and nothing else', function () {
    assert.strictEqual(got.status, HttpStatus.OK, K.shown(got));
    assert.strictEqual(got.json.issued_token_type, TYPE + 'refresh_token');
    assert.strictEqual(got.json.token_type, 'N_A');
    assert.ok(got.json.access_token);
    assert.strictEqual(got.json.refresh_token, undefined);
    assert.strictEqual(got.json.id_token, undefined);
  });
  const jag = await exchange(MINE, { requested_token_type: TYPE + 'id-jag',
    subject_token: got.json.access_token,
    subject_token_type: TYPE + 'refresh_token', audience: AUDIENCE });
  K.check('1. and an identity assertion for that', function () {
    assert.strictEqual(jag.status, HttpStatus.OK, K.shown(jag));
    assert.strictEqual(jag.json.issued_token_type, TYPE + 'id-jag');
    const claims = K.decode(jag.json.access_token).payload;
    assert.ok(claims.aud === AUDIENCE && claims.client_id === MINE &&
      claims.sub && claims.auth_time, JSON.stringify(claims));
  });
  const direct = await exchange(MINE, {
    requested_token_type: TYPE + 'id-jag', audience: AUDIENCE,
    subject_token: Buffer.from(assertion).toString('base64url'),
    subject_token_type: TYPE + 'saml2' });
  K.check('1. the assertion is itself exchanged for one', function () {
    assert.strictEqual(direct.status, HttpStatus.OK, K.shown(direct));
  });
  const none = function (r) {
    log.debug('Entering none().');
    log.debug('Leaving none().');
    return r.status === HttpStatus.BAD_REQUEST && !r.json.access_token;
  };
  const theirs = await refresh(OTHER, assertion);
  K.check('2. another application\'s client is given none', function () {
    assert.ok(none(theirs), K.shown(theirs));
  });
  const changed = await refresh(MINE, assertion.split(WHO).join('root'));
  const moved = await refresh(MINE, assertion.replace(/ID="[^"]+"/,
    'ID="_changed"'));
  K.check('2. nor is one given for an assertion that was changed',
    function () {
      assert.ok(none(moved), K.shown(moved));
      assert.ok(assertion.indexOf(WHO) < 0 || none(changed),
        K.shown(changed));
    });
  await K.ok(K.rb(D) + '/admin-api/logout/global', { user: WHO },
             'signed the person out');
  const session = await exchange(MINE, {
    requested_token_type: TYPE + 'id-jag', audience: AUDIENCE,
    subject_token: got.json.access_token,
    subject_token_type: TYPE + 'refresh_token' });
  const late = await refresh(MINE, assertion);
  K.check('3. once the person has signed out, neither is worth anything',
    function () {
      assert.ok(none(late), K.shown(late));
      assert.ok(none(session), K.shown(session));
    });
  log.debug('Leaving exchanges().');
}

// An assertion ends with the application it was issued to, and a new
// application of the same name does not bring it back (#3426).
async function deletion() {
  log.debug('Entering deletion().');
  const old = await signIn(K.browser(), MINE);
  const before = await refresh(MINE, old);
  await K.ok(K.rb(D) + '/admin-api/applications/forget',
             { application: MINE }, 'deleted ' + MINE);
  await application(MINE);
  const after = await refresh(MINE, old);
  const again = await refresh(MINE, await signIn(K.browser(), MINE));
  K.check('5. an assertion issued before its application was deleted is ' +
    'worth nothing, and a new sign-in\'s is taken', function () {
    assert.strictEqual(before.status, HttpStatus.OK, K.shown(before));
    assert.ok(after.status === HttpStatus.BAD_REQUEST &&
      after.json.error === 'invalid_request' && !after.json.access_token &&
      /its entry deleted/.test(after.json.error_description),
    K.shown(after));
    assert.strictEqual(again.status, HttpStatus.OK, K.shown(again));
  });
  log.debug('Leaving deletion().');
}

// ANOTHER application given the entity ID of one that was deleted is not the
// one an earlier assertion was issued to (#3426).
async function succession() {
  log.debug('Entering succession().');
  const old = await signIn(K.browser(), MINE);
  const before = await refresh(MINE, old);
  await K.ok(K.rb(D) + '/admin-api/applications/forget',
             { application: MINE }, 'deleted ' + MINE);
  await application(NEXT, 'urn:' + MINE);
  const after = await refresh(NEXT, old);
  const direct = await exchange(NEXT, {
    requested_token_type: TYPE + 'id-jag', audience: AUDIENCE,
    subject_token: Buffer.from(old).toString('base64url'),
    subject_token_type: TYPE + 'saml2' });
  const again = await refresh(NEXT, await signIn(K.browser(), MINE));
  K.check('6. an assertion issued to an application since deleted is worth ' +
    'nothing to another that has its entity ID, and a new sign-in\'s is ' +
    'taken', function () {
    assert.strictEqual(before.status, HttpStatus.OK, K.shown(before));
    [after, direct].forEach(function (one) {
      assert.ok(one.status === HttpStatus.BAD_REQUEST &&
        one.json.error === 'invalid_request' && !one.json.access_token &&
        /its entry deleted/.test(one.json.error_description), K.shown(one));
    });
    assert.strictEqual(again.status, HttpStatus.OK, K.shown(again));
  });
  log.debug('Leaving succession().');
}

async function registration() {
  log.debug('Entering registration().');
  const register = function (grants) {
    log.debug('Entering register().');
    log.debug('Leaving register().');
    return K.send(K.rb(D) + '/oauth2/register', { json: {
      client_name: 'cross-domain ' + K.STAMP,
      redirect_uris: ['https://client-' + K.STAMP + '.example.com/callback'],
      token_endpoint_auth_method: 'client_secret_basic',
      grant_types: ['authorization_code'].concat(grants),
      response_types: ['code'],
      authorization_grant_profiles_supported: [PROFILE] } });
  };
  const wrong = await register([]);
  K.check('4. a client that names the ID-JAG profile and not its grants is ' +
    'not registered', function () {
    assert.ok(wrong.status === HttpStatus.BAD_REQUEST &&
      wrong.json.error === 'invalid_client_metadata', K.shown(wrong));
  });
  for (const one of ['jwt-bearer', 'jwt-dpop']) {
    const right = await register([EXCHANGE, GRANT + one]);
    K.check('4. one that names them is, with ' + one, function () {
      assert.strictEqual(right.status, HttpStatus.CREATED, K.shown(right));
    });
  }
  log.debug('Leaving registration().');
}

async function test() {
  log.debug('Entering test().');
  D = await K.realm('ias', 'development');
  await application(MINE);
  await application(OTHER);
  await K.person(D, WHO, 'Ias-Passw0rd!-' + K.rand(3));
  await exchanges();
  await deletion();
  await succession();
  await registration();
  log.debug('Leaving test().');
}

K.main(test, 11);

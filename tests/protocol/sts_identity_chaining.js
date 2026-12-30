// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_identity_chaining.js
//
// ===========================================================================
// IDENTITY CHAINING ACROSS DOMAINS (RFC 10092, #3513), OVER HTTP.
//
// Two realms stand for two domains that share no identity provider. A person
// signs in to an application of the first. A service that was sent the access
// token exchanges it at the first realm for a JWT authorization grant, and
// redeems that at the second, which registered the first as an assertion
// issuer and knows the person by their mail address.
//
// Then what must not work: a client that may not ask for that server, a scope
// the token lacks, a token somebody else holds, a revoked token, the grant
// used twice, at the wrong server or as an ID Token, and, with a key, the
// grant without the proof. The grant also lists the applications it came from,
// readable or encrypted (#3587).
//
// `local: true`. The realms are removed only on a private probe.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const K = require('./oauth_wire_kit.js').kit('sts_identity_chaining');

const log = K.log;
const TYPE = 'urn:ietf:params:oauth:token-type:';
const GRANT = 'urn:ietf:params:oauth:grant-type:';
const EXCHANGE = GRANT + 'token-exchange';
const CALLBACK = 'https://app-' + K.STAMP + '.example.com/callback';
const API = 'https://api-' + K.STAMP + '.example.com/';
const PORTAL = 'chain-portal-' + K.STAMP;
const SERVICE = 'chain-service-' + K.STAMP;
const STRANGER = 'chain-stranger-' + K.STAMP;
const REMOTE = 'chain-remote-' + K.STAMP;
const WHO = 'chain-person';
const PASSWORD = 'Chain-Passw0rd!-' + K.rand(3);
const MAIL = WHO + '@' + K.STAMP + '.example.com';
const secrets = {};
let A = null;
let B = null;
let there = '';

function client(realm, id, fields) {
  log.debug('Entering client(). ' + id);
  secrets[id] = 'Secret-' + K.rand(18);
  log.debug('Leaving client().');
  return K.app(realm, id, Object.assign({ oauthClientId: [id],
    oauthClientSecret: secrets[id], oauthConfidential: 'TRUE',
    oauthTokenEndpointAuthMethod: 'client_secret_post' }, fields));
}

function token(realm, id, form, key) {
  log.debug('Entering token(). ' + id);
  const url = K.rb(realm) + '/oauth2/token';
  log.debug('Leaving token().');
  return K.send(url, { form: Object.assign({ client_id: id,
    client_secret: secrets[id] }, form),
  headers: key ? { DPoP: K.dpop(key, 'POST', url) } : {} });
}

async function issuerOf(realm) {
  log.debug('Entering issuerOf(). ' + realm);
  const r = await K.send(K.rb(realm) +
    '/.well-known/oauth-authorization-server', {});
  log.debug('Leaving issuerOf().');
  return r.json;
}

// The access token the portal is given for the service.
async function signIn(scope) {
  log.debug('Entering signIn(). ' + scope);
  const pair = K.pkce();
  const browser = K.browser();
  const first = await browser.go(K.rb(A) + '/oauth2/authorize?' +
    new URLSearchParams({ response_type: 'code', client_id: PORTAL,
      redirect_uri: CALLBACK, scope: scope, state: 's', resource: API,
      code_challenge: pair.challenge, code_challenge_method: 'S256' }));
  const end = await K.signIn(A, browser, first, WHO, PASSWORD);
  const answer = K.answerAt(end, CALLBACK);
  assert.ok(answer && answer.get('code'), end.location + K.shown(end));
  const code = answer.get('code');
  const got = await token(A, PORTAL, { grant_type: 'authorization_code',
    code: code, redirect_uri: CALLBACK, code_verifier: pair.verifier });
  assert.strictEqual(got.status, HttpStatus.OK, K.shown(got));
  log.debug('Leaving signIn().');
  return got.json.access_token;
}

function chain(id, subject, extra, key) {
  log.debug('Entering chain(). ' + id);
  log.debug('Leaving chain().');
  return token(A, id, Object.assign({ grant_type: EXCHANGE,
    requested_token_type: TYPE + 'jwt', subject_token: subject,
    subject_token_type: TYPE + 'access_token', audience: there },
  extra || {}), key);
}

function redeem(assertion, grant, key) {
  log.debug('Entering redeem().');
  log.debug('Leaving redeem().');
  return token(B, REMOTE, { grant_type: GRANT + (grant || 'jwt-bearer'),
    assertion: assertion, scope: 'orders:read' }, key);
}

function refused(r, error) {
  log.debug('Entering refused(). ' + error);
  log.debug('Leaving refused().');
  assert.ok(r.status === HttpStatus.BAD_REQUEST && r.json &&
    r.json.error === error, K.shown(r));
}

async function world() {
  log.debug('Entering world().');
  A = await K.realm('chain-a', 'development');
  B = await K.realm('chain-b', 'development');
  const from = await issuerOf(A);
  there = (await issuerOf(B)).issuer;
  K.check('1. the metadata says that a jwt can be asked for', function () {
    assert.ok(from.identity_chaining_requested_token_types_supported
      .indexOf(TYPE + 'jwt') >= 0, JSON.stringify(
      from.identity_chaining_requested_token_types_supported));
  });
  await client(A, PORTAL, { oauthRedirectUri: [CALLBACK],
    oauthGrantType: ['authorization_code'], oauthResponseType: ['code'],
    oauthAllowedScope: ['openid', 'orders:read', 'orders:write'] });
  await client(A, SERVICE, { oauthGrantType: [EXCHANGE],
    oauthAudience: [API], oauthAllowedScope: ['openid', 'orders:read', 'orders:write'],
    oauthIdentityAssertionAudience: [there] });
  await client(A, STRANGER, { oauthGrantType: [EXCHANGE],
    oauthAllowedScope: ['openid', 'orders:read'],
    oauthIdentityAssertionAudience: [there] });
  const keys = await K.send(from.jwks_uri, {});
  await client(B, REMOTE, { oauthAssertionIssuer: [from.issuer],
    oauthJwks: JSON.stringify(keys.json),
    oauthGrantType: [GRANT + 'jwt-bearer', GRANT + 'jwt-dpop'],
    oauthAllowedScope: ['openid', 'orders:read'] });
  await K.ok(K.rb(A) + '/admin-api/authorization-servers/create', {
    id: 'default', label: 'The realm\'s own' }, 'the default server');
  await K.ok(K.rb(A) + '/admin-api/authorization-servers/set', {
    id: 'default', member: 'identity_assertion_targets',
    value: [{ issuer: there, audienceSubject: 'mail' }] }, 'the target');
  for (const realm of [A, B]) {
    await K.ok(K.rb(realm) + '/admin-api/users/create', { username: WHO,
      invent: false, password: PASSWORD, attributes: { givenName: 'Chain',
        sn: 'Person', cn: 'Chain Person', mail: MAIL } }, 'a person');
  }
  log.debug('Leaving world().');
}

async function works(subject) {
  log.debug('Entering works().');
  const got = await chain(SERVICE, subject, { scope: 'orders:read' });
  K.check('2. the service that was sent the token is given a grant',
    function () {
      assert.strictEqual(got.status, HttpStatus.OK, K.shown(got));
      assert.strictEqual(got.json.issued_token_type, TYPE + 'jwt');
      assert.strictEqual(got.json.token_type, 'N_A');
      const said = K.decode(got.json.access_token);
      assert.strictEqual(said.header.typ, 'authorization-grant+jwt');
      assert.ok(said.payload.aud === there && said.payload.sub === MAIL &&
        said.payload.scope === 'orders:read' && said.payload.jti &&
        said.payload.exp - said.payload.iat <= 300,
      JSON.stringify(said.payload));
    });
  const back = await redeem(got.json.access_token);
  K.check('2. and the other domain gives it an access token of its own ' +
    'person', function () {
    assert.strictEqual(back.status, HttpStatus.OK, K.shown(back));
    assert.strictEqual(K.decode(back.json.access_token).payload.iss, there);
    assert.strictEqual(back.json.refresh_token, undefined);
  });
  const again = await redeem(got.json.access_token);
  K.check('2. once', function () {
    refused(again, 'invalid_grant');
  });
  const named = await chain(SERVICE, subject, { audience: '',
    resource: there, scope: 'orders:read' });
  K.check('2. the other server may be named in resource instead',
    function () {
      assert.strictEqual(named.status, HttpStatus.OK, K.shown(named));
      const said = K.decode(named.json.access_token).payload;
      assert.ok(said.aud === there && said.resource === undefined,
        JSON.stringify(said));
    });
  log.debug('Leaving works().');
  return named.json.access_token;
}

async function bound(subject) {
  log.debug('Entering bound().');
  const key = K.keyPair('ES256');
  const got = await chain(SERVICE, subject, { scope: 'orders:read' }, key);
  K.check('3. with a proof, the grant names its key', function () {
    assert.ok(got.status === HttpStatus.OK && K.decode(
      got.json.access_token).payload.cnf.jkt === K.thumbprint(key.jwk),
    K.shown(got));
  });
  const bare = await redeem(got.json.access_token, 'jwt-dpop');
  const other = await redeem(got.json.access_token, 'jwt-dpop',
                             K.keyPair('ES256'));
  K.check('3. and is refused without that key', function () {
    assert.ok(bare.status >= HttpStatus.BAD_REQUEST &&
      !bare.json.access_token, K.shown(bare));
    assert.ok(other.status >= HttpStatus.BAD_REQUEST &&
      !other.json.access_token, K.shown(other));
  });
  const good = await redeem(got.json.access_token, 'jwt-dpop', key);
  K.check('3. and redeemed with it', function () {
    assert.strictEqual(good.status, HttpStatus.OK, K.shown(good));
  });
  log.debug('Leaving bound().');
}

// The applications a grant came from (#3426): readable by the other domain,
// or encrypted where one of them asks for it (#3587).
async function origins(subject) {
  log.debug('Entering origins().');
  const claimsNow = async function () {
    const got = await chain(SERVICE, subject, { scope: 'orders:read' });
    assert.strictEqual(got.status, HttpStatus.OK, K.shown(got));
    return { token: got.json.access_token,
             said: K.decode(got.json.access_token).payload };
  };
  const plain = await claimsNow();
  K.check('5. a grant lists the application its access token was issued to',
    function () {
      assert.ok(plain.said.sts_oc === undefined &&
        (plain.said.sts_origin_clients || []).some(function (one) {
          return one.client_id === PORTAL;
        }), JSON.stringify(plain.said));
    });
  await K.ok(K.rb(A) + '/admin-api/applications/set', { application: PORTAL,
    attribute: 'oauthSealOriginClients', value: 'TRUE' }, 'the option');
  const sealed = await claimsNow();
  K.check('5. and hides it from the other domain where that application ' +
    'asks', function () {
    assert.ok(sealed.said.sts_origin_clients === undefined &&
      String(sealed.said.sts_oc).split('.').length === 5 &&
      JSON.stringify(sealed.said).indexOf(PORTAL) < 0,
    JSON.stringify(sealed.said));
  });
  const back = await redeem(sealed.token);
  K.check('5. which redeems it as before', function () {
    assert.strictEqual(back.status, HttpStatus.OK, K.shown(back));
  });
  log.debug('Leaving origins().');
}

async function refusals(subject, spare) {
  log.debug('Entering refusals().');
  const wide = await chain(SERVICE, subject, { scope: 'orders:read orders:write' });
  K.check('4. never a scope the access token lacks', function () {
    refused(wide, 'invalid_scope');
  });
  const theirs = await chain(STRANGER, subject, { scope: 'orders:read' });
  K.check('4. nor for a client the token is not for', function () {
    refused(theirs, 'invalid_request');
  });
  const asIdToken = await token(A, SERVICE, { grant_type: EXCHANGE,
    requested_token_type: TYPE + 'jwt', subject_token: spare,
    subject_token_type: TYPE + 'id_token', audience: there });
  K.check('4. a grant is not an ID Token to exchange for another',
    function () {
      assert.ok(asIdToken.status === HttpStatus.BAD_REQUEST &&
        !asIdToken.json.access_token, K.shown(asIdToken));
    });
  const home = await token(A, SERVICE, { grant_type: GRANT + 'jwt-bearer',
    assertion: spare, scope: 'orders:read' });
  K.check('4. nor of any use at the server that issued it', function () {
    assert.ok(home.status >= HttpStatus.BAD_REQUEST &&
      !home.json.access_token, K.shown(home));
  });
  const revoked = await K.send(K.rb(A) + '/oauth2/revoke', { form: {
    token: subject, client_id: PORTAL, client_secret: secrets[PORTAL] } });
  assert.strictEqual(revoked.status, HttpStatus.OK, K.shown(revoked));
  const late = await chain(SERVICE, subject, { scope: 'orders:read' });
  K.check('4. and none is issued from a revoked token', function () {
    refused(late, 'invalid_request');
  });
  log.debug('Leaving refusals().');
}

async function test() {
  log.debug('Entering test().');
  await world();
  const subject = await signIn('openid orders:read');
  const spare = await works(subject);
  await bound(subject);
  await origins(subject);
  await refusals(subject, spare);
  log.debug('Leaving test().');
}

K.main(test, 16);

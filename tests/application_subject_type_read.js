// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: application_subject_type_read.js
//
// ===========================================================================
// HOW A STORED `oauthSubjectType` IS READ, AND WHAT FOLLOWS FROM A VALUE THAT
// IS NO SUBJECT TYPE.
//
//   R. the one reading (`applications.subjectTypeReading()`), by class:
//      nothing or white space is public, `public` in any case is public, the
//      other two as they are spelt, and anything else is not known — which is
//      never pairwise;
//   K. a client whose value is known is served at every issuing path, and is
//      told the `sub` its type says;
//   D. a client whose value is NOT known is issued nothing at any of them —
//      authorization (code, implicit, pushed), every grant, device and CIBA
//      requests, a CIBA push, UserInfo, the groups endpoint, GNAP, an
//      identity assertion — under STS-OAUTH-1133, which no answer carries;
//   N. a token that names the client itself and no person is issued by
//      client_credentials alone, with no ID Token and no refresh token, not
//      to an agent's client, and it opens nothing of the above;
//   C. a client corrected is served again, with the refresh token and the
//      access token it held;
//   I. with `oauth2.codeReplayIdempotent` on, a repeated redemption is not
//      answered with the tokens of the first, and a code first presented then
//      is not spent; both are answered once the client is corrected;
//   M. several values on one entry are judged by what they mean: those that
//      all mean public are public and not warned of; those that differ are not
//      known, are kept as they are by a write of something else, and are
//      corrected by one;
//   E. what ends access goes on: revocation, a replayed code's revocation, a
//      sign-out's Logout Token, every Shared Signals event but the three that
//      only announce access, and the commands that end something; and
//      introspection still answers;
//   F. an event withheld is recorded once per stream and value, again when a
//      corrected value comes back, and bounded;
//   O. a value under an attribute option is judged with the others:
//      beside nothing it is a second value, since the client was told public,
//      and a write of the application drops it;
//   W. the warning (STS-REG-0396) names the application once per value and
//      realm, again when a corrected value comes back, and is bounded.
//
// IN PROCESS, in a child with the whole stack on a loopback port: the values
// are written straight to the entry. GNAP and OpenID4VCI over HTTP are
// `application_subject_type_doors.js`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'application_subject_type_read',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.STR_ROOT;
  const OUT = process.env.STR_OUT;
  const http = require('http');
  const urls = require(ROOT_DIR + '/tests/protocol/url_match.js');
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const findings = [];
  const jar = {};
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  // Every line the service logs, for W.
  const lines = [];
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = function (chunk) {
    lines.push(String(chunk));
    return write.apply(null, arguments);
  };
  function warned(text) {
    return lines.join('').split('\n').filter(function (line) {
      return line.indexOf('STS-REG-0396') >= 0 && line.indexOf(text) >= 0;
    });
  }
  let port = 0;
  function request(method, urlPath, opts) {
    const o = opts || {};
    const body = o.form ? new URLSearchParams(o.form).toString() : '';
    return new Promise(function (resolve) {
      const headers = Object.assign({}, o.headers || {});
      const live = Object.keys(jar).filter(function (k) { return jar[k]; });
      if (live.length && o.cookies !== false) {
        headers.cookie = live.map(function (k) {
          return k + '=' + jar[k];
        }).join('; ');
      }
      if (method !== 'GET') {
        headers['content-type'] = 'application/x-www-form-urlencoded';
        headers['content-length'] = Buffer.byteLength(body);
      }
      const req = http.request({ host: '127.0.0.1', port: port, path: urlPath,
                                 method: method, headers: headers },
                               function (res) {
        let text = '';
        (res.headers['set-cookie'] || []).forEach(function (line) {
          const pair = line.split(';')[0];
          const eq = pair.indexOf('=');
          jar[pair.slice(0, eq)] = /Max-Age=0/.test(line) ? ''
            : pair.slice(eq + 1);
        });
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          let parsed = null;
          try {
            parsed = JSON.parse(text);
          } catch {
            // Not JSON: `text` is what is read.
            parsed = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, text: text,
                    json: parsed || {} });
        });
      });
      req.end(method === 'GET' ? undefined : body);
    });
  }
  function claimsOf(token) {
    return token ? JSON.parse(Buffer.from(String(token).split('.')[1],
                                          'base64url').toString('utf8')) : {};
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const screen = require(ROOT_DIR + '/tests/tools/authn_screen');
    const applications = require(ROOT_DIR + '/common/applications');
    const config = require(ROOT_DIR + '/common/config');
    const audit = require(ROOT_DIR + '/common/audit');
    const realms = require(ROOT_DIR + '/common/realms');
    const helpers = require(ROOT_DIR + '/common/helpers');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    const pairwise = require(ROOT_DIR + '/oauth-oidc/pairwise_subjects');

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    port = server.address().port;
    ['oauth2.deviceAuthorization', 'oauth2.ciba'].forEach(function (key) {
      config.setOverride(key, true);
    });
    config.setOverride('oauth2.consentRequired', false);

    const ALICE = 'str-alice';
    ldap.createUser(ALICE, { invent: false, attributes: {
      givenName: 'Alice', sn: 'Read', mail: 'alice@str.test' } });
    const publicSub = String(helpers.subjectForName(ALICE) || '');
    const SECRET = 'str-secret-0123456789abcdef0123456789';
    const redirectOf = function (id) {
      return 'https://' + id + '.example/cb';
    };
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
    const CIBA = 'urn:openid:params:grant-type:ciba';
    const makeRp = function (id, extra) {
      const made = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'],
        fields: Object.assign({ oauthClientId: id, oauthClientSecret: SECRET,
          oauthRedirectUri: [redirectOf(id)],
          oauthTokenEndpointAuthMethod: 'client_secret_basic',
          oauthGlobalConsent: ['openid', 'offline_access'] }, extra || {}) });
      note(made.ok !== false && applications.get(id), 'fixture: ' + id,
           JSON.stringify(made).slice(0, 300));
    };
    // A value written straight to the entry, and one under an option.
    const plant = function (id, value, optioned) {
      const directory = applications.directoryInstalled();
      const attributes = Object.assign({},
        directory.readApplication(id).attributes);
      Object.keys(attributes).forEach(function (key) {
        if (key.split(';')[0].toLowerCase() === 'oauthsubjecttype') {
          delete attributes[key];
        }
      });
      if (value !== null) {
        attributes.oauthSubjectType = [].concat(value);
      }
      if (optioned !== undefined) {
        attributes['oauthSubjectType;binary'] = [].concat(optioned);
      }
      directory.writeApplication(id, attributes);
    };
    const basic = function (id) {
      return { authorization: 'Basic ' + Buffer.from(id + ':' + SECRET)
        .toString('base64') };
    };
    const post = function (id, urlPath, form) {
      return request('POST', urlPath, { cookies: false, headers: basic(id),
                                        form: form });
    };
    const token = function (id, form) {
      return post(id, '/oauth2/token', form);
    };
    const authorize = async function (id, over) {
      const at = '/oauth2/authorize?' + new URLSearchParams(Object.assign({
        client_id: id, response_type: 'code', redirect_uri: redirectOf(id),
        scope: 'openid offline_access', state: 'st', nonce: 'n-1' },
        over || {})).toString();
      let r = await request('GET', at);
      const to = String(r.headers.location || '');
      if (/\/authn\/login/.test(to)) {
        const posted = await screen.submit({ port: port, jar: jar,
          at: to.replace(/^https?:\/\/[^/]+/, ''),
          fields: { action: 'login', username: ALICE,
                    password: 'anything' } });
        r = await request('GET', String(posted.headers.location || '')
          .replace(/^https?:\/\/[^/]+/, ''));
      }
      const loc = String(r.headers.location || '');
      const cut = loc.search(/[?#]/);
      return { status: r.status, location: loc,
               params: urls.isAt(loc, redirectOf(id)) && cut > 0
                 ? new URLSearchParams(loc.slice(cut + 1))
                 : new URLSearchParams('') };
    };
    const redeem = function (id, code) {
      return token(id, { grant_type: 'authorization_code', code: code,
                         redirect_uri: redirectOf(id) });
    };
    const tail = function (r) {
      return r.status + ' ' + String(r.text || r.location).slice(0, 260);
    };
    const coded = function () {
      return audit.list().filter(function (event) {
        return event.errorCode === 'STS-OAUTH-1133';
      }).length;
    };
    const settle = function () {
      return new Promise(function (r) { setTimeout(r, 40); });
    };

    // --- R. the reading --------------------------------------------------
    const CLASSES = [
      [undefined, 'public', true], [null, 'public', true],
      ['', 'public', true], [' \t ', 'public', true],
      ['public', 'public', true], [' public ', 'public', true],
      ['Public', 'public', true], ['PUBLIC', 'public', true],
      ['pairwise', 'pairwise', true], [' pairwise ', 'pairwise', true],
      ['ephemeral', 'ephemeral', true],
      ['pairwize', 'pairwize', false], ['Pairwise', 'Pairwise', false],
      ['EPHEMERAL', 'EPHEMERAL', false],
      ['public pairwise', 'public pairwise', false],
      ['constructor', 'constructor', false],
      // Several values: the first is what the client was told.
      [[], 'public', true], [['pairwise', ' pairwise'], 'pairwise', true],
      [['pairwise', 'public'], 'pairwise', false],
      [['public', 'pairwise'], 'public', false],
      // Judged by what they mean.
      [['public', 'Public'], 'public', true], [['', 'public'], 'public', true],
      [['PUBLIC', ' ', 'public'], 'public', true], [['', ' '], 'public', true],
      [['pairwise', ' '], 'pairwise', false],
      [['Public', '', 'pairwise'], 'public', false],
      [['pairwise', 'Pairwise'], 'pairwise', false]
    ];
    const misread = CLASSES.filter(function (one) {
      const got = applications.subjectTypeReading(one[0]);
      return got.type !== one[1] || got.known !== one[2];
    });
    note(misread.length === 0, 'R1. every class of stored value is read as ' +
         'it should be', JSON.stringify(misread));

    // --- K. known values are served -----------------------------------------
    const RP = 'str-rp';
    makeRp(RP, { oauthBackchannelLogoutUri: 'https://' + RP +
                 '.example/bc' });
    const stock = applications.clientConfigOf('str-nobody');
    note(stock.subject_type === 'public' && stock.subject_type_known === true,
         'K0. a client nobody registered is public', stock.subject_type);
    for (const value of [null, '', '  ', 'public', 'Public', ' PUBLIC ',
                         'pairwise', ' pairwise ', 'ephemeral']) {
      plant(RP, value);
      const at = await authorize(RP);
      const got = await redeem(RP, at.params.get('code'));
      const sub = String(claimsOf(got.json.id_token).sub || '');
      const info = await request('GET', '/oauth2/userinfo', { cookies: false,
        headers: { authorization: 'Bearer ' + got.json.access_token } });
      const type = applications.subjectTypeReading(value).type;
      note(got.status === HttpStatus.OK && sub && info.json.sub === sub &&
           (type === 'public') === (sub === publicSub),
           'K1. ' + JSON.stringify(value) + ' is served as ' + type,
           tail(at) + ' | ' + tail(got) + ' | ' + tail(info));
    }

    // --- D. a value that is not known ---------------------------------------
    // What the client holds from before.
    plant(RP, null);
    const fresh = async function () {
      return (await redeem(RP, (await authorize(RP)).params.get('code'))).json;
    };
    const held = await fresh();
    const ended = await fresh();
    const replayedCode = (await authorize(RP)).params.get('code');
    const replayed = (await redeem(RP, replayedCode)).json;
    const waiting = (await authorize(RP)).params.get('code');
    const device = (await post(RP, '/oauth2/device_authorization',
                               { scope: 'openid' })).json;
    note(held.refresh_token && ended.refresh_token && replayed.access_token &&
         waiting && device.device_code, 'D0. (a control: what was issued ' +
         'before)', JSON.stringify([Object.keys(held), !!waiting, device]));

    const refusedNow = function (label, r, status, error) {
      note(r.status === status && r.json.error === error &&
           !r.json.access_token && !/STS-[A-Z]/.test(r.text) &&
           r.text.indexOf(BAD) < 0 && /administrator/.test(r.text),
           'D. ' + label + ' is refused ' + status + ' ' + error +
           ', naming neither the value nor a code', tail(r));
    };
    const BAD = 'pairwize';
    plant(RP, BAD);
    const before = coded();
    for (const shape of [{}, { response_type: 'id_token' },
                         { response_type: 'code id_token token' },
                         { response_type: 'token' }]) {
      const at = await authorize(RP, shape);
      note(at.params.get('error') === 'unauthorized_client' &&
           at.params.get('state') === 'st' && !at.params.get('code') &&
           !at.params.get('id_token') && !at.params.get('access_token') &&
           !/STS-[A-Z]/.test(at.location) && at.location.indexOf(BAD) < 0,
           'D. an authorization request (' + (shape.response_type || 'code') +
           ') is answered unauthorized_client at its redirect URI',
           tail(at));
    }
    await settle();
    note(coded() > before, 'D. and STS-OAUTH-1133 is recorded',
         before + ' then ' + coded());
    const BAD_REQUEST = HttpStatus.BAD_REQUEST;
    const NO = 'unauthorized_client';
    refusedNow('a pushed authorization request', await post(RP, '/oauth2/par',
      { client_id: RP, response_type: 'code', scope: 'openid',
        redirect_uri: redirectOf(RP) }), BAD_REQUEST, NO);
    // Whether the issuance decision was reached, which the endpoint's own
    // question comes before: what asks behind it would refuse as well.
    const issuing = oauth2.OAuth2Server.prototype;
    const decides = issuing.checkIssuance;
    let decided = 0;
    issuing.checkIssuance = function () {
      decided += 1;
      return decides.apply(this, arguments);
    };
    refusedNow('a code issued before', await redeem(RP, waiting),
               BAD_REQUEST, NO);
    note(decided === 0, 'D. and is, before its issuance is decided', decided);
    refusedNow('a refresh', await token(RP, { grant_type: 'refresh_token',
      refresh_token: held.refresh_token }), BAD_REQUEST, NO);
    note(decided === 0, 'D. so is the refresh', decided);
    await token(RP, { grant_type: 'client_credentials' });
    note(decided > 0, 'D. (a control: one that is issued is decided)');
    issuing.checkIssuance = decides;
    refusedNow('the password grant', await token(RP, {
      grant_type: 'password', username: ALICE, password: 'anything',
      scope: 'openid' }), BAD_REQUEST, NO);
    refusedNow('a token exchange', await token(RP, { grant_type: EXCHANGE,
      subject_token: held.access_token, subject_token_type:
        'urn:ietf:params:oauth:token-type:access_token' }), BAD_REQUEST, NO);
    refusedNow('an assertion grant', await token(RP, {
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: held.id_token }), BAD_REQUEST, NO);
    refusedNow('a device code', await token(RP, { grant_type: DEVICE,
      device_code: device.device_code }), BAD_REQUEST, NO);
    refusedNow('a CIBA request id', await token(RP, { grant_type: CIBA,
      auth_req_id: 'any' }), BAD_REQUEST, NO);
    refusedNow('a device authorization request', await post(RP,
      '/oauth2/device_authorization', { scope: 'openid' }), BAD_REQUEST, NO);
    refusedNow('a CIBA authentication request', await post(RP,
      '/oauth2/bc-authorize', { scope: 'openid', login_hint: ALICE }),
      BAD_REQUEST, NO);
    const userinfo = function () {
      return request('GET', '/oauth2/userinfo', { cookies: false,
        headers: { authorization: 'Bearer ' + held.access_token } });
    };
    const info = await userinfo();
    refusedNow('UserInfo for a token issued before', info,
               HttpStatus.UNAUTHORIZED, 'invalid_token');
    refusedNow('the groups endpoint', await request('GET', '/oauth2/groups', {
      cookies: false, headers: { authorization: 'Bearer ' +
        held.access_token } }), HttpStatus.UNAUTHORIZED, 'invalid_token');

    // --- N. a token that names the client itself ---------------------------
    // Somebody has the client's name, whom the token must not be about.
    ldap.createUser(RP, { invent: false });
    const namesake = String(helpers.userFor(RP).sub || '');
    const own = await token(RP, { grant_type: 'client_credentials',
      scope: 'openid profile email',
      authorization_details: JSON.stringify([{ type: 'openid_credential',
        credential_configuration_id: 'IdentityCredential' }]) });
    const says = claimsOf(own.json.access_token);
    note(own.status === HttpStatus.OK && says.client_id === RP &&
         (says.sub === RP || says.sub === 'urn:sts:client:' + RP),
         'N1. client_credentials is answered, about the client', tail(own));
    note(!own.json.id_token && !own.json.refresh_token, 'N1. with no ID ' +
         'Token and no refresh token, though openid was asked for',
         Object.keys(own.json).join(' '));
    note(/^urn:uuid:/.test(namesake) &&
         ['username', 'name', 'email', 'preferred_username', 'act',
          'device_id', 'sid', 'auth_time', 'groups', 'roles', 'sts_agent']
           .every(function (name) { return says[name] === undefined; }) &&
         JSON.stringify([own.json, says]).indexOf(namesake) < 0,
         'N2. it says nothing of a person, one of the same name included',
         JSON.stringify(says));
    const theirData = require('crypto').createHash('sha256')
      .update(namesake + ':IdentityCredential').digest('base64url')
      .slice(0, 16);
    const mine = JSON.stringify(own.json.authorization_details);
    note(mine.indexOf('IdentityCredential:') > 0 &&
         mine.indexOf(theirData) < 0, 'N2. nor names that person\'s ' +
         'credential in its authorization details', mine);
    const bearer = { cookies: false, headers: { authorization: 'Bearer ' +
      own.json.access_token } };
    refusedNow('UserInfo on the client\'s own token', await request('GET',
      '/oauth2/userinfo', bearer), HttpStatus.UNAUTHORIZED, 'invalid_token');
    refusedNow('the groups endpoint on it', await request('GET',
      '/oauth2/groups', bearer), HttpStatus.UNAUTHORIZED, 'invalid_token');
    const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';
    refusedNow('an exchange of it', await token(RP, { grant_type: EXCHANGE,
      subject_token: own.json.access_token, subject_token_type: ACCESS }),
      BAD_REQUEST, NO);
    refusedNow('an exchange with it as the actor', await token(RP, {
      grant_type: EXCHANGE, subject_token: held.access_token,
      subject_token_type: ACCESS, actor_token: own.json.access_token,
      actor_token_type: ACCESS }), BAD_REQUEST, NO);
    makeRp('str-other');
    const theirs = (await redeem('str-other',
      (await authorize('str-other')).params.get('code'))).json;
    const asActor = await token('str-other', { grant_type: EXCHANGE,
      subject_token: theirs.access_token, subject_token_type: ACCESS,
      actor_token: own.json.access_token, actor_token_type: ACCESS });
    note(theirs.access_token && asActor.status === BAD_REQUEST &&
         !asActor.json.access_token, 'N3. nor is it another client\'s ' +
         'actor_token', tail(asActor));
    const asSubject = await token('str-other', { grant_type: EXCHANGE,
      subject_token: own.json.access_token, subject_token_type: ACCESS });
    const passed = JSON.stringify([asSubject.json,
      claimsOf(asSubject.json.access_token), claimsOf(asSubject.json.id_token)
    ]);
    note(passed.indexOf(namesake) < 0 && passed.indexOf(publicSub) < 0 &&
         claimsOf(asSubject.json.access_token).username === undefined,
         'N3. and exchanged by another client it is about no person still',
         passed);

    const thrown = async function (make) {
      try {
        const made = await make();
        return 'issued ' + JSON.stringify(made).slice(0, 80);
      } catch (e) {
        return String(errorCodes.codeOf(e) ||
                      errorCodes.codeOf(e.refusal || {}) || e.message);
      }
    };
    note(await thrown(function () {
      return oauth2.cibaPushTokens({ clientId: RP, username: ALICE,
        scope: 'openid', base: 'https://sts.test', approval: {} });
    }) === 'STS-OAUTH-1133', 'D. a CIBA push mints nothing');
    let looked = false;
    const push = { clientId: RP, username: ALICE, scope: 'openid',
                   base: 'https://sts.test', approval: {} };
    Object.defineProperty(push, 'agentApproval', { get: function () {
      looked = true;
      return null;
    } });
    await thrown(function () { return oauth2.cibaPushTokens(push); });
    note(!looked, 'D. and is refused before an approval it would spend is ' +
         'read');
    const direct = await thrown(function () {
      return oauth2.accessTokenAsync('https://sts.test', { client_id: RP,
        username: ALICE, scope: 'openid', grant: 'test' });
    });
    note(direct === 'STS-OAUTH-1133', 'D. nor does a mint with no request of ' +
         'its own', direct);
    note(await thrown(function () {
      return pairwise.subjectFor(RP, publicSub);
    }) === 'STS-OAUTH-1133', 'D. nor is a sub worked out for something new');

    for (const more of [{ relationshipId: 'r' }, { act: { sub: 'a' } },
                        { sts_agent: 'urn:uuid:a' }, { session_id: 's' },
                        { refresh_jti: 'j' }]) {
      const got = await thrown(function () {
        return oauth2.accessTokenAsync('https://sts.test', Object.assign({
          client_id: RP, user: { sub: RP, username: RP }, scope: '',
          grant: 'client_credentials' }, more));
      });
      note(got === 'STS-OAUTH-1133', 'N4. a client_credentials token with ' +
           Object.keys(more)[0] + ' is not the client\'s alone', got);
    }
    const agents = require(ROOT_DIR + '/common/agents');
    const askAgents = agents.agentForOauthClient;
    for (const answer of [{ ok: true, agentId: 'urn:uuid:an-agent' },
                          { ok: false }]) {
      agents.agentForOauthClient = function () { return answer; };
      refusedNow('client_credentials where the client is ' + (answer.ok
        ? 'an agent\'s' : 'one that cannot be asked about'),
        await token(RP, { grant_type: 'client_credentials' }), BAD_REQUEST,
        NO);
    }
    agents.agentForOauthClient = askAgents;

    const { GnapGrants } = require(ROOT_DIR + '/gnap/gnap_grants');
    const engine = new GnapGrants(GnapGrants.defaultDeps());
    const gnapAsks = function () {
      return engine.agentRefusal({ client: { identifier: RP } },
                                 applications.get(RP));
    };
    const gnap = gnapAsks() || {};
    note(gnap.errorCode === 'STS-OAUTH-1133' &&
         gnap.gnapError === 'request_denied', 'D. GNAP refuses it where a ' +
         'grant is made, released and rotated', JSON.stringify(gnap));

    const Targets = require(ROOT_DIR +
      '/oauth-oidc/identity_assertion_targets').IdentityAssertionTargets ||
      require(ROOT_DIR + '/oauth-oidc/identity_assertion_targets');
    makeRp('str-asker');
    const stated = function () {
      return Targets.subjectAt({ relyingParty: RP }, 'str-asker', publicSub);
    };
    note(stated() === '', 'D. an identity assertion states no sub for it',
         stated());

    // --- E. what ends access ------------------------------------------------
    const introspect = async function (value) {
      return (await post(RP, '/oauth2/introspect', { token: value })).json;
    };
    note((await introspect(held.access_token)).active === true,
         'E1. introspection still answers for a token issued before');
    await redeem(RP, replayedCode);
    note((await introspect(replayed.access_token)).active === false,
         'E2. a replayed code still revokes what it bought');
    const revoked = await post(RP, '/oauth2/revoke',
                               { token: ended.refresh_token });
    note(revoked.status === HttpStatus.OK &&
         (await introspect(ended.refresh_token)).active === false,
         'E3. a refresh token is revoked', tail(revoked));

    config.setOverride('ssf.enabled', 'true');
    config.setOverride('ssf.applicationStreamScope', 'all');
    const ssf = require(ROOT_DIR + '/ssf/ssf');
    const streams = require(ROOT_DIR + '/ssf/ssf_streams');
    const events = require(ROOT_DIR + '/ssf/ssf_events');
    const about = events.CAEP_EVENTS.concat(events.RISC_EVENTS)
      .map(function (row) { return row.uri; });
    const stream = streams.createStream({ delivery: {
      method: streams.DELIVERY_POLL }, events_requested: about },
      { issuer: 'https://sts.test', principal: RP }).stream;
    const transmit = function (uri) {
      return ssf.transmit(stream, { uri: uri,
        payload: events.EVENT_BY_URI[uri].generate({}),
        subject: { format: 'iss_sub', iss: 'https://sts.test',
                   sub: publicSub } });
    };
    const withheld = [];
    const mistold = [];
    for (const uri of about) {
      const sent = await transmit(uri);
      if (!sent.ok) {
        withheld.push(uri.split('/').pop());
      } else if (JSON.stringify((sent.claims || {}).sub_id || {})
        .indexOf(publicSub) < 0) {
        mistold.push(uri);
      }
    }
    note(about.length === 22 && withheld.sort().join(' ') ===
         'account-enabled session-established session-presented',
         'E4. of the ' + about.length + ' CAEP and RISC events, the three ' +
         'that only announce access are withheld and every other is sent',
         withheld.join(' '));
    note(!mistold.length, 'E4. under the sub the client was told',
         mistold.join(' '));

    const commands = require(ROOT_DIR + '/oauth-oidc/provider_commands');
    const told = {};
    ['suspend', 'archive', 'delete', 'invalidate', 'suspend_async',
     'activate', 'maintain', 'reactivate', 'restore', 'migrate', 'audit']
      .forEach(function (command) {
        told[command] = commands.subjectFor(RP, ALICE, command);
      });
    note(['suspend', 'archive', 'delete', 'invalidate', 'suspend_async']
      .every(function (one) { return told[one] === publicSub; }) &&
      ['activate', 'maintain', 'reactivate', 'restore', 'migrate', 'audit']
        .every(function (one) { return told[one] === ''; }),
         'E5. a command that ends something is sent, and no other',
         JSON.stringify(told));

    // --- C. corrected ------------------------------------------------------
    const fixed = applications.updateApplication(RP, {
      attribute: 'oauthSubjectType', mode: 'set', value: 'public' });
    note(fixed.ok !== false, 'C0. the value is corrected as the console does',
         JSON.stringify(fixed).slice(0, 200));
    const again = await userinfo();
    note(again.status === HttpStatus.OK && again.json.sub === publicSub,
         'C1. the access token held is answered at UserInfo', tail(again));
    const announced = await transmit(events.CAEP_PREFIX +
                                     'session-established');
    note(announced.ok, 'C1. and a session begun is announced again',
         JSON.stringify(announced).slice(0, 200));
    const refreshed = await token(RP, { grant_type: 'refresh_token',
                                        refresh_token: held.refresh_token });
    note(refreshed.status === HttpStatus.OK && refreshed.json.access_token,
         'C2. the refresh token that was refused was not spent',
         tail(refreshed));
    const pending = await token(RP, { grant_type: DEVICE,
                                      device_code: device.device_code });
    note(pending.json.error === 'authorization_pending', 'C3. nor was the ' +
         'device code', tail(pending));
    const anew = await fresh();
    note(claimsOf(anew.id_token).sub === publicSub &&
         gnapAsks() === null && stated() === publicSub,
         'C4. and every door is open again', JSON.stringify(anew).slice(0, 99));

    // --- I. redemption while a repeat is answered -------------------------
    config.setOverride('oauth2.codeReplayIdempotent', true);
    const repeated = (await authorize(RP)).params.get('code');
    const unspent = (await authorize(RP)).params.get('code');
    const first = await redeem(RP, repeated);
    plant(RP, BAD);
    refusedNow('a repeated redemption', await redeem(RP, repeated),
               BAD_REQUEST, NO);
    refusedNow('a first redemption', await redeem(RP, unspent),
               BAD_REQUEST, NO);
    plant(RP, 'public');
    const second = await redeem(RP, repeated);
    note(first.json.id_token && second.json.id_token === first.json.id_token,
         'I1. the repeat is answered as the first was once the client is ' +
         'corrected', tail(second));
    const late = await redeem(RP, unspent);
    note(late.status === HttpStatus.OK && late.json.id_token, 'I2. and the ' +
         'code that was refused was not spent', tail(late));
    config.clearOverride('oauth2.codeReplayIdempotent');

    // --- M. several values --------------------------------------------------
    const heldTypes = function () {
      const attributes = applications.directoryInstalled()
        .readApplication(RP).attributes;
      return JSON.stringify(attributes[Object.keys(attributes).filter(
        function (key) { return key.toLowerCase() === 'oauthsubjecttype'; })[0]
      ]);
    };
    for (const values of [['pairwise', 'public'], ['public', 'pairwise'],
                          ['pairwise', '']]) {
      plant(RP, values);
      const at = await authorize(RP);
      const toldPublic = pairwise.toldSubject(RP, publicSub) === publicSub;
      note(at.params.get('error') === NO &&
           toldPublic === (values[0] === 'public'),
           'M1. ' + JSON.stringify(values) + ' is issued nothing, and what ' +
           'ends access names the sub the first says', tail(at));
      applications.updateApplication(RP, { attribute: 'appName', mode: 'set',
        value: 'Renamed ' + values.join('-') });
      note(heldTypes() === JSON.stringify(values), 'M2. a write of another ' +
           'attribute keeps them all', heldTypes());
    }
    note(warned(' and ').length === 3, 'M3. each is named once, with every ' +
         'value it holds', warned(' and ').join('').slice(-600));
    applications.updateApplication(RP, { attribute: 'oauthSubjectType',
                                         mode: 'set', value: 'pairwise' });
    const one = await fresh();
    note(heldTypes() === '["pairwise"]' && one.id_token &&
         claimsOf(one.id_token).sub !== publicSub, 'M4. and one of them, ' +
         'set, is the correction', heldTypes());
    plant(RP, ['public', 'public']);
    note(applications.clientConfigOf(RP).subject_type_known === true &&
         (await fresh()).id_token, 'M5. one value held twice is one value');
    // M6: values that all mean public.
    const namedBefore = warned('').length;
    for (const values of [['public', 'Public'], ['', 'public']]) {
      plant(RP, values);
      const got = await redeem(RP, (await authorize(RP)).params.get('code'));
      note(claimsOf(got.json.id_token).sub === publicSub &&
           applications.clientConfigOf(RP).subject_type_known === true &&
           warned('').length === namedBefore, 'M6. ' + JSON.stringify(values) +
           ' is public, and is not warned of', tail(got));
      applications.updateApplication(RP, { attribute: 'appName', mode: 'set',
        value: 'Public ' + values.length });
      const after = applications.clientConfigOf(RP);
      note(after.subject_type === 'public' && after.subject_type_known === true,
           'M6. and is after a write of another attribute', heldTypes());
    }
    applications.updateApplication(RP, { attribute: 'oauthSubjectType',
                                         mode: 'set', value: 'public' });

    // --- O. a value under an attribute option ------------------------------
    // [the attribute's own, under `;binary`, the type, known].
    const OPTIONED = [
      [null, 'public', 'public', true], [null, 'pairwise', 'public', false],
      [null, 'ephemeral', 'public', false], [null, BAD, 'public', false],
      ['public', 'Public', 'public', true],
      ['public', 'pairwise', 'public', false],
      ['pairwise', 'pairwise', 'pairwise', true],
      ['pairwise', 'public', 'pairwise', false],
      ['pairwise', ['pairwise', BAD], 'pairwise', false]
    ];
    for (const one of OPTIONED) {
      const label = 'O1. ' + JSON.stringify(one[0]) + ' with ' +
        JSON.stringify(one[1]) + ' under an option ';
      plant(RP, one[0]);
      applications.clientConfigOf(RP);
      const lineCount = warned(RP).length;
      plant(RP, one[0], one[1]);
      const at = await authorize(RP);
      const read = applications.clientConfigOf(RP);
      const got = one[3] ? await redeem(RP, at.params.get('code')) : null;
      const sub = got ? String(claimsOf(got.json.id_token).sub || '') : '';
      note(read.subject_type === one[2] && read.subject_type_known === one[3] &&
           (one[3] ? sub && (sub === publicSub) === (one[2] === 'public')
             : at.params.get('error') === NO) &&
           (pairwise.toldSubject(RP, publicSub) === publicSub) ===
             (one[2] === 'public'),
           label + (one[3] ? 'is served as ' + one[2]
             : 'is issued nothing, and what ends access names the sub it ' +
               'was told'), tail(at) + ' ' + JSON.stringify(read.
             subject_type_held));
      note(warned(RP).length - lineCount === (one[3] ? 0 : 1) && (one[3] ||
           warned(RP).pop().indexOf('attribute option') > 0),
           label + (one[3] ? 'is not warned of' : 'is named once'),
           warned(RP).pop());
    }
    plant(RP, 'public', 'pairwise');
    applications.updateApplication(RP, { attribute: 'appName', mode: 'set',
                                         value: 'Optioned' });
    note(applications.clientConfigOf(RP).subject_type_known === true &&
         applications.clientConfigOf(RP).subject_type === 'public',
         'O2. a write of the application drops it, and leaves the value of ' +
         'the attribute', heldTypes());

    // --- E6. a sign-out, its client's value not known -----------------------
    plant(RP, BAD);
    const backchannel = require(ROOT_DIR + '/oauth-oidc/backchannel_logout');
    const queued = function () {
      return backchannel.list().filter(function (row) {
        return JSON.stringify(row).indexOf(RP) >= 0;
      });
    };
    const already = queued().length;
    const authn = require(ROOT_DIR + '/authn/authn');
    const live = authn.listSessions ? authn.listSessions().length : 0;
    const out = await request('GET', '/oauth2/logout?' + new URLSearchParams({
      id_token_hint: anew.id_token, client_id: RP }).toString());
    await settle();
    const rows = queued();
    note(out.status < HttpStatus.BAD_REQUEST && rows.length > already &&
         JSON.stringify(rows).indexOf(publicSub) >= 0,
         'E6. a sign-out queues its Logout Token, naming the sub the client ' +
         'was told', tail(out) + ' | ' + live + ' | ' +
         JSON.stringify(rows[0] || null));

    // --- W. the warning -----------------------------------------------------
    plant(RP, null);
    applications.clientConfigOf(RP);
    const started = warned(BAD).length;
    const namedAs = function (value) {
      plant(RP, value);
      for (let i = 0; i < 3; i++) {
        applications.clientConfigOf(RP);
      }
      return warned(BAD).length - started;
    };
    note(namedAs(BAD) === 1 && warned(BAD).pop().indexOf(RP) >= 0,
         'W1. one line names the application and the value, however often it ' +
         'is read', String(warned(BAD).pop()));
    note(namedAs('Nearly') === 1 && namedAs(BAD) === 1, 'W1. and none after ' +
         'another wrong value');
    note(namedAs('public') === 1 && namedAs(BAD) === 2, 'W1. corrected and ' +
         'broken again with the same value, it is named again',
         warned(BAD).length - started);
    plant(RP, 'Pairwise');
    applications.clientConfigOf(RP);
    applications.clientConfigOf(RP);
    note(warned('\\"Pairwise\\"').length === 1, 'W2. another value is named ' +
         'once too', warned('Pairwise').length);
    const made = realms.create({ id: 'str-realm', name: 'str-realm',
                                 description: 'Created by ' + __filename });
    realms.run(made.realm, function () {
      makeRp(RP);
      plant(RP, BAD);
      applications.clientConfigOf(RP);
      applications.clientConfigOf(RP);
    });
    note(warned(BAD).length === started + 3 &&
         warned('str-realm').length === 1,
         'W3. the same application of another realm is its own, and its ' +
         'realm is said', warned(BAD).join('').slice(-300));
    realms.remove('str-realm');
    const most = 1000;
    plant(RP, null);
    applications.clientConfigOf(RP);
    const wrong = function (value) {
      plant(RP, value);
      applications.clientConfigOf(RP);
    };
    const saidBefore = warned('').length;
    for (let i = 0; i < most + 5; i++) {
      wrong('x' + i);
    }
    const all = warned('').length;
    // The application of the removed realm is one of the bound's.
    note(all === saidBefore + most && warned('no more are named').length === 1,
         'W4. past the bound one last line says so, and none follows',
         all - saidBefore);
    wrong('public');
    wrong('x0');
    note(warned('').length === all + 1, 'W4. a correction makes room',
         warned('').length - all);

    // --- F. the record of an event withheld --------------------------------
    const recorded = [];
    const failure = audit.failure;
    audit.failure = function (code, row) {
      if (code === 'STS-OAUTH-1133') {
        recorded.push(row);
      }
      return failure.apply(audit, arguments);
    };
    const PRESENTED = events.CAEP_PREFIX + 'session-presented';
    const present = async function (value, on) {
      plant(RP, value);
      const report = await ssf.transmit(on || stream, { uri: PRESENTED,
        payload: events.EVENT_BY_URI[PRESENTED].generate({}),
        subject: { format: 'iss_sub', iss: 'https://sts.test',
                   sub: publicSub } });
      return report.ok === false && /oauthSubjectType/.test(report.why);
    };
    const times = [];
    for (let i = 0; i < 20; i++) {
      times.push(await present('often'));
    }
    note(times.every(Boolean) && recorded.length === 1, 'F1. of twenty ' +
         'events withheld one is recorded, and each is reported unsent',
         recorded.length);
    await present('another');
    await present(['pairwise', 'public']);
    await present(['pairwise', '']);
    note(recorded.length === 4, 'F2. another value, or other values, is ' +
         'recorded once too', recorded.length);
    const otherStream = streams.createStream({ delivery: {
      method: streams.DELIVERY_POLL }, events_requested: about },
      { issuer: 'https://sts.test', principal: RP }).stream;
    await present('often', otherStream);
    await present('often', otherStream);
    note(recorded.length === 5 && String(recorded[4].target) ===
         String(otherStream.stream_id), 'F3. and so is another stream',
         recorded.length);
    const corrected = await present('public');
    await present('often');
    await present('often');
    await present('often', otherStream);
    note(!corrected && recorded.length === 7, 'F5. corrected and broken ' +
         'again with the same value, each stream of the client is recorded ' +
         'once again', recorded.length);
    const bound = 1000;
    const recordedBefore = recorded.length;
    let unsent = 0;
    for (let i = 0; i < bound + 5; i++) {
      unsent += (await present('z' + i)) ? 1 : 0;
    }
    const last = lines.join('').split('\n').filter(function (line) {
      return line.indexOf('STS-OAUTH-1133') >= 0 &&
        line.indexOf('no more are recorded') >= 0;
    });
    // The two rows F5 left are within the bound too.
    note(unsent === bound + 5 && last.length === 1 &&
         recorded.length === recordedBefore + bound - 2,
         'F4. past the bound one line says so, and none is recorded',
         [unsent, recorded.length, last.length].join(' '));
    audit.failure = failure;

    server.close();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child process ran to the end', e && e.stack);
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const out = path.join(os.tmpdir(), 'str-' + process.pid + '-' + Date.now() +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'warn', STS_LOG_LEVEL: 'warn',
                                  STR_ROOT: ROOT, STR_OUT: out }),
      encoding: 'utf8', timeout: 240000, cwd: ROOT,
      maxBuffer: 64 * 1024 * 1024
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  if (!t.check(Array.isArray(findings),
               'the child process reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving run().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'application_subject_type_read',
  describe: 'a stored oauthSubjectType has one reading: a value that is no ' +
            'subject type is issued nothing until corrected ' +
            '(STS-OAUTH-1133), what ends access goes on, and one line ' +
            'names it (STS-REG-0396)',
  run: run
};

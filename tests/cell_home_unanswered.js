// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/cell_home_unanswered.js
//
// WHAT A CELL DOES FOR SOMEBODY HOMED ELSEWHERE WHILE THEIR HOME IS SILENT
// (#98 D6).
//
//   1. A browser's session issues nothing at the authorization endpoint while
//      home does not answer, is kept, and issues again once home does. A
//      sign-out still finds it. A person homed here is not affected.
//   2. With two people signed in to one browser, the hint that chooses the
//      one homed elsewhere is held to the same, and the other goes on.
//   3. The JWT and the SAML bearer grants ask home about their person, and
//      are refused while it is silent and where it says disabled.
//   4. One about a person homed elsewhere and not held here is served there,
//      encrypted or not, and is never the reason for a second entry here.
//   5. So is one presented to a token exchange, for its subject and its
//      actor.
//   6. A password issues nothing for somebody homed elsewhere until home
//      confirms them.
//   7. A routing index that cannot be read does not make a person held here
//      one of this cell's own.
//   8. A wallet is issued no credential, at once or later, and a WS-Trust
//      request no token about a delegated subject, until home confirms them.
//   9. A credential offer made with no subject is no reason for an entry here
//      of somebody homed elsewhere.
//  10. A SAML 2.0 or 1.1 query is answered about a person their home confirms.
//  11. A partner's sign-in is not decided while nobody can say where its
//      person is homed.
//  12. A permission ticket is worth no token to a requesting party until
//      their home confirms them, and is still good afterwards.
//
// Each refusal stands beside the same request answered. In a CHILD PROCESS
// serving the stack, with home's answers supplied.

const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'cell_home_unanswered',
  level: process.env.LOG_LEVEL || 'info' });

const MARK = 'CHU-FINDINGS ';

function child() {
  const ROOT = process.env.CHU_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  (async function () {
    const app = require(ROOT + '/common/app');
    require(ROOT + '/common/protocol_stack');
    const nodeCrypto = require('crypto');
    const applications = require(ROOT + '/common/applications');
    const authn = require(ROOT + '/authn/authn');
    const cells = require(ROOT + '/common/cells');
    const channel = require(ROOT + '/common/cell_channel');
    const cellSessions = require(ROOT + '/common/cell_sessions');
    const routing = require(ROOT + '/common/cell_routing');
    const config = require(ROOT + '/common/config');
    const directory = require(ROOT + '/ldap/ldap_server');
    const helpers = require(ROOT + '/common/helpers');
    const HttpStatus = require(ROOT + '/common/http_status');
    const LATER = HttpStatus.SERVICE_UNAVAILABLE;
    const jwe = require(ROOT + '/common/crypto');
    const signer = require(ROOT + '/tests/protocol/saml_xmldsig.js');
    // A request the peer relayed, as the cell channel marks it.
    let relayedFrom = '';
    const server = require('http').createServer(function (req, res) {
      if (relayedFrom) {
        req.stsCellRelay = { from: relayedFrom, client: '', reason: 'test' };
      }
      app(req, res);
    });
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const at = 'http://127.0.0.1:' + server.address().port;
    const TOKEN = at + '/oauth2/token';
    const G = 'urn:ietf:params:oauth:grant-type:';
    const CB = 'https://chu.example/cb';
    const pair = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                              { kid: 'chu-key', alg: 'RS256', use: 'sig' });
    const cert = jwe.selfSignedRsaCertificate({ commonName: 'chu issuer',
                                                bits: 3072 });
    const made = applications.createApplication({ identifier: 'chu-client',
      protocols: ['oauth2', 'oidc'], fields: { oauthClientId: 'chu-client',
        oauthTokenEndpointAuthMethod: 'none', oauthRedirectUri: [CB],
        oauthAllowedScope: ['openid'], oauthGlobalConsent: ['openid'],
        oauthGrantType: ['authorization_code', G + 'jwt-bearer',
                         G + 'saml2-bearer', G + 'token-exchange',
                         'password'],
        oauthJwks: JSON.stringify({ keys: [jwk] }),
        oauthAssertionIssuer: 'urn:chu-jwt',
        oauthSamlAssertionIssuer: 'urn:chu-saml',
        oauthSamlAssertionSigningCertificate: cert.certPem } });
    note(made && made.ok, 'precondition: chu-client',
         JSON.stringify(made).slice(0, 300));

    // Home, cell "b": what it is asked, and what it says.
    const ops = {};
    const registerOp = channel.registerOp;
    channel.registerOp = function (name, act) {
      ops[name] = act;
    };
    new cellSessions.CellSessions().install();
    channel.registerOp = registerOp;
    let says = 'active';
    let asked = [];
    channel.call = async function (cell, op, body) {
      asked.push(op + ' ' + body.uuid);
      if (says === 'down') {
        throw new Error('unreachable');
      }
      return { state: says };
    };
    let on = false;
    cells.isMulti = function () {
      return on;
    };
    const value = config.value;
    config.value = function (key) {
      return key === 'cells.subjectCheckS' ? 0
        : value.apply(config, arguments);
    };

    // A person, signed in in a browser whose cookies are `jar`.
    const signIn = async function (name, jar, away) {
      on = false;
      directory.createUser(name, { invent: false });
      const take = function (header, said) {
        [].concat(said).forEach(function (line) {
          const m = /^([^=;]+)=([^;]*)/.exec(String(line));
          if (m && /^set-cookie$/i.test(header)) {
            jar[m[1]] = m[2];
          }
        });
      };
      const res = { headersSent: false, append: take, set: take,
        setHeader: take, getHeader: function () { return undefined; },
        req: { headers: { cookie: Object.keys(jar).map(function (one) {
          return one + '=' + jar[one];
        }).join('; ') }, query: {}, get: function () { return ''; } } };
      res.req.res = res;
      const session = authn.startSession(res, name, ['pwd'], '1',
                                         'the test', { request: res.req });
      const uuid = String(helpers.subjectForName(name))
        .replace('urn:uuid:', '');
      on = true;
      if (away) {
        const entry = directory.existingUserEntry(name);
        await ops['adopt-session']({ realm: '', session: session,
          projection: { dn: String(entry.dn), name: name, uuid: uuid,
            home: 'b', attributes: Object.assign({}, entry.attributes) } },
                                   { peer: 'b' });
      }
      return { id: session.id, uuid: uuid, name: name };
    };
    const authorize = async function (state, jar, hint) {
      says = state;
      asked = [];
      const res = await fetch(at + '/oauth2/authorize?' + new URLSearchParams(
        Object.assign({ client_id: 'chu-client', response_type: 'code',
          redirect_uri: CB, scope: 'openid', state: 's', prompt: 'none',
          nonce: 'n', code_challenge_method: 'S256', code_challenge:
            'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' },
        hint ? { login_hint: hint } : {})), { redirect: 'manual',
        headers: { cookie: Object.keys(jar).map(function (one) {
          return one + '=' + jar[one];
        }).join('; ') } });
      res.headers.getSetCookie().forEach(function (line) {
        const m = /^([^=;]+)=([^;]*)/.exec(line);
        if (m) {
          jar[m[1]] = m[2];
        }
      });
      const to = String(res.headers.get('location') || '');
      const q = to.indexOf(CB) === 0 ? new URL(to).searchParams : null;
      return { code: !!(q && q.get('code')), error: String((q &&
        q.get('error')) || ''), asked: asked.slice(),
        text: res.status + ' ' + to.slice(0, 200) + ' ' + asked.join() };
    };

    // --- 1. One person in the browser.
    const jar = {};
    const away = await signIn('chu-away', jar, true);
    let r = await authorize('active', jar);
    note(r.code && r.asked.indexOf('subject-state ' + away.uuid) >= 0,
         '1. a session of a person homed elsewhere issues a code once home ' +
         'has confirmed them', r.text);
    r = await authorize('down', jar);
    note(!r.code && r.error && r.asked.length > 0,
         '1. and none while home does not answer', r.text);
    note(authn.sessionById(away.id), '1. which does not end the session');
    const presented = { headers: { cookie: 'sts_session=' + jar.sts_session },
      query: {}, get: function () { return ''; }, stsAwaitsHome: 'all' };
    note(!authn.sessionOf(presented) &&
         authn.sessionOf(presented, true, true),
         '1. nor hide it from a sign-out');
    r = await authorize('active', jar);
    note(r.code, '1. so it issues again when home answers', r.text);
    const jarHere = {};
    const here = await signIn('chu-here', jarHere, false);
    r = await authorize('down', jarHere);
    note(r.code && !r.asked.length, '1. a person homed here is not asked ' +
         'about and not held up', r.text);
    presented.headers.cookie = 'sts_session=' + jarHere.sts_session;
    note(authn.sessionOf(presented), '1. even where the confirmation of ' +
         'the request\'s sessions failed altogether', here.id);

    // The browser is pinned to the cell that holds the session, so another
    // cell relays it here.
    relayedFrom = 'c';
    r = await authorize('active', jar);
    note(r.code && r.asked.length > 0, '1. a request relayed here from ' +
         'another cell is confirmed too', r.text);
    r = await authorize('down', jar);
    note(!r.code && r.asked.length > 0, '1. and issued nothing while home ' +
         'does not answer', r.text);
    relayedFrom = '';
    // An entry copied from home whose record of it is gone.
    const forgotten = {};
    const lost = await signIn('chu-forgotten', forgotten, false);
    r = await authorize('active', forgotten);
    note(r.code, '1. so is somebody held here (the control)', r.text);
    directory.existingUserEntry(lost.name).origin = 'projection:b';
    r = await authorize('active', forgotten);
    note(!r.code, '1. a copy of an entry nobody here has a record of is ' +
         'not issued to', r.text);

    // --- 2. Two people in one browser.
    const both = {};
    const first = await signIn('chu-two-here', both, false);
    // Arriving once makes the browser's list of accounts around the first.
    await authorize('active', both);
    const second = await signIn('chu-two-away', both, true);
    r = await authorize('active', both, first.name);
    note(r.code, 'precondition: both are signed in to the one browser',
         r.text);
    r = await authorize('active', both, second.name);
    note(r.code, '2. of two people in one browser, the hint chooses the one ' +
         'homed elsewhere', r.text);
    r = await authorize('down', both, second.name);
    note(!r.code && r.asked.join().indexOf(second.uuid) >= 0,
         '2. who is issued nothing while home does not answer', r.text);
    r = await authorize('down', both, first.name);
    note(r.code, '2. and the other goes on', r.text);
    r = await authorize('disabled', both, second.name);
    note(!r.code && !authn.sessionById(second.id) &&
         authn.sessionById(first.id), '2. where home says disabled, only ' +
         'their session ends', r.text);

    // --- 3 and 4. The assertion grants.
    const b64u = function (o) {
      return Buffer.from(JSON.stringify(o)).toString('base64url');
    };
    const jwt = function (sub) {
      const now = Math.floor(Date.now() / 1000);
      const input = b64u({ alg: 'RS256', typ: 'JWT', kid: 'chu-key' }) + '.' +
        b64u({ iss: 'urn:chu-jwt', sub: sub, aud: TOKEN, iat: now,
               exp: now + 120, jti: nodeCrypto.randomUUID() });
      return input + '.' + nodeCrypto.sign('sha256', Buffer.from(input),
        pair.privateKey).toString('base64url');
    };
    const saml = function (sub) {
      return signer.b64u(signer.sign(signer.buildAssertion({
        issuer: 'urn:chu-saml', subject: sub, audience: TOKEN,
        recipient: TOKEN }), cert.privateKeyPem, cert.certPem, {}));
    };
    const grant = async function (state, type, assertion) {
      says = state;
      asked = [];
      const res = await fetch(TOKEN, { method: 'POST', headers: {
        'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: G + type, scope: 'openid',
          client_id: 'chu-client', assertion: assertion }).toString() });
      const text = await res.text();
      let json = {};
      try {
        json = JSON.parse(text);
      } catch (e) {
        // The finding shows the text.
        json = { unread: e.message };
      }
      return { issued: !!json.access_token, status: res.status,
               why: json.error_description, error: json.error, asked: asked.slice(),
               text: res.status + ' ' + text.slice(0, 250) };
    };
    const post = async function (state, form) {
      says = state;
      asked = [];
      const res = await fetch(TOKEN, { method: 'POST', headers: {
        'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(Object.assign({ client_id: 'chu-client',
          scope: 'openid' }, form)).toString() });
      const text = await res.text();
      const json = JSON.parse(text);
      return { issued: !!json.access_token, status: res.status,
               token: json.access_token, error: json.error,
               asked: asked.slice(),
               text: res.status + ' ' + text.slice(0, 250) };
    };
    const homes = {};
    // As `cell_routing.ts` answers: somebody homed here needs no index, and
    // one that cannot be read is an error only to a strict caller.
    let index = true;
    routing.homeOf = async function (realm, kind, who, strict) {
      if (!homes[who] && directory.existingUserEntry(who)) {
        return cells.id();
      }
      if (index) {
        return homes[who] || '';
      }
      if (strict) {
        throw new Error('no index');
      }
      return '';
    };
    const relays = [];
    channel.relay = async function (req, res, home, how) {
      relays.push(home + ' ' + how.reason);
      res.status(HttpStatus.OK).json({ relayed: home });
    };
    const isKnown = cells.get;
    cells.get = function (id) {
      return id === 'b' ? { id: 'b' } : isKnown.apply(cells, arguments);
    };
    const sealJwt = function (jws) {
      return jwe.encryptJweCompact(jws, { alg: 'RSA-OAEP-256', enc: 'A256GCM',
        cty: 'JWT', jwk: helpers.requestObjectKeysFor().rsa.publicJwk });
    };
    const sealSaml = function (assertion) {
      return signer.b64u(jwe.encryptElement(
        Buffer.from(assertion, 'base64url').toString('utf8'),
        helpers.STS.certPem, { keyTransport: 'rsa-oaep',
                               wrapper: 'saml:EncryptedAssertion' }));
    };
    for (const kind of [['jwt-bearer', jwt, sealJwt],
                        ['saml2-bearer', saml, sealSaml]]) {
      const label = kind[0] + ': ';
      const who = await signIn('chu-' + kind[0], {}, true);
      homes[who.name] = 'b';
      relays.length = 0;
      r = await grant('active', kind[0], kind[1](who.name));
      note(!r.issued && relays.length === 1, '3. ' + label + 'a person held ' +
           'here for another cell is served there', relays.join());
      // Where the index cannot say whose they are, this cell serves it.
      index = false;
      r = await grant('active', kind[0], kind[1](who.name));
      note(r.issued && r.asked.length === 1, '3. ' + label + 'a person ' +
           'homed elsewhere is confirmed there, and issued a token', r.text);
      const again = kind[1](who.name);
      r = await grant('down', kind[0], again);
      note(!r.issued && r.status === HttpStatus.SERVICE_UNAVAILABLE &&
           r.error === 'temporarily_unavailable', '3. ' + label +
           'and none while home does not answer', r.text);
      r = await grant('active', kind[0], again);
      note(r.issued, '3. ' + label + 'and that assertion is not spent by ' +
           'the refusal', r.text);
      r = await grant('disabled', kind[0], kind[1](who.name));
      note(!r.issued && r.status === HttpStatus.BAD_REQUEST &&
           r.error === 'invalid_grant', '3. ' + label + 'nor where home ' +
           'says disabled', r.text);
      note(!/disabled/i.test(String(r.why)), '3. ' + label + 'and whoever ' +
           'asked is not told what home said', r.why);
      const local = await signIn('chu-local-' + kind[0], {}, false);
      r = await grant('down', kind[0], kind[1](local.name));
      note(r.issued && !r.asked.length, '3. ' + label + 'a person homed ' +
           'here is not held up', r.text);

      r = await grant('active', kind[0], kind[1]('chu-who-' + kind[0]));
      note(!r.issued && r.status === LATER &&
           !directory.existingUserEntry('chu-who-' + kind[0]), '3. ' + label +
           'and one nobody can place is asked to come back, and is made no ' +
           'entry', r.text);
      index = true;

      const far = 'chu-far-' + kind[0];
      homes[far] = 'b';
      relays.length = 0;
      r = await grant('active', kind[0], kind[1](far));
      note(!r.issued && relays.length === 1 && relays[0].indexOf('b ') === 0,
           '4. ' + label + 'one about a person not held here is served by ' +
           'their home', relays.join() + ' ' + r.text);
      relays.length = 0;
      r = await grant('active', kind[0], kind[2](kind[1](far)));
      note(!r.issued && relays.length === 1, '4. ' + label + 'and so is ' +
           'one that is encrypted', relays.join() + ' ' + r.text);
      const hidden = kind[2](kind[1](who.name + '-kept'));
      await signIn(who.name + '-kept', {}, true);
      homes[who.name + '-kept'] = 'b';
      index = false;
      r = await grant('active', kind[0], hidden);
      index = true;
      note(r.issued && r.asked.length === 1, '4. ' + label + 'an encrypted ' +
           'one about a person held here is good once home confirms them',
           r.text);
      note(!directory.existingUserEntry(far), '4. ' + label +
           'and makes no entry of them here');
      relays.length = 0;
      r = await grant('active', kind[0], kind[1]('chu-new-' + kind[0]));
      note(r.issued && !relays.length, '4. ' + label + 'one about somebody ' +
           'no cell has is served here as before', r.text);
    }

    // --- 5. An assertion of another issuer, exchanged.
    const T = 'urn:ietf:params:oauth:token-type:';
    for (const kind of [['jwt', jwt], ['saml2', saml]]) {
      const label = '5. a ' + kind[0] + ' assertion exchanged: ';
      const exchanged = function (state, who, actor) {
        return post(state, Object.assign({ grant_type: G + 'token-exchange',
          subject_token: kind[1](who), subject_token_type: T + kind[0] },
          actor ? { actor_token: kind[1](actor),
                    actor_token_type: T + kind[0] } : {}));
      };
      const near = await signIn('chu-xnear-' + kind[0], {}, false);
      r = await exchanged('down', near.name);
      note(r.issued, label + 'about a person homed here (the control)',
           r.text);
      const held = await signIn('chu-xheld-' + kind[0], {}, true);
      homes[held.name] = 'b';
      relays.length = 0;
      r = await exchanged('active', held.name);
      note(!r.issued && relays.length === 1, label + 'it is served by the ' +
           'person\'s home', relays.join() + ' ' + r.text);
      index = false;
      r = await exchanged('active', held.name);
      note(r.issued && r.asked.length > 0, label + 'or here, once home ' +
           'confirms them', r.text);
      r = await exchanged('down', held.name);
      note(!r.issued && r.status === LATER && r.asked.length > 0, label +
           'and not while it does not answer', r.text);
      r = await exchanged('active', near.name, held.name);
      note(r.issued && r.asked.length > 0, label + 'an actor is confirmed ' +
           'as well', r.text);
      r = await exchanged('down', near.name, held.name);
      note(!r.issued && r.status === LATER, label + 'and does not act ' +
           'while their home does not answer', r.text);
      r = await exchanged('disabled', held.name);
      note(!r.issued && r.error === 'invalid_request', label + 'nor where it ' +
           'refuses', r.text);
      const nobody = 'chu-xwho-' + kind[0];
      r = await exchanged('active', nobody);
      note(!r.issued && r.status === LATER &&
           !directory.existingUserEntry(nobody), label + 'somebody nobody ' +
           'can place is made no entry', r.text);
      index = true;
    }

    // --- 6. A password.
    const signs = await signIn('chu-pass', {}, true);
    const password = function (state, who) {
      return post(state, { grant_type: 'password', username: who,
                           password: 'x' });
    };
    index = false;
    r = await password('down', 'chu-here');
    note(r.issued, '6. a password of a person homed here (the control)',
         r.text);
    r = await password('active', signs.name);
    note(r.issued && r.asked.length > 0, '6. one of a person homed ' +
         'elsewhere issues once home confirms them', r.text);
    r = await password('down', signs.name);
    note(!r.issued && r.status === LATER, '6. and not while it does not ' +
         'answer', r.text);
    index = true;

    // --- 7. The routing index itself, unreadable.
    const real = new routing.CellRouting();
    real.driver = function () {
      return { routeLookup: async function () {
        throw new Error('unreachable');
      } };
    };
    const found = [];
    for (const one of [['name', signs.name, true], ['uuid', signs.uuid, true],
                       ['name', signs.name, false], ['name', 'chu-here', true],
                       ['name', 'chu-lost', true],
                       ['name', 'chu-lost', false]]) {
      found.push(await real.homeOf('', one[0], one[1], one[2])
        .catch(function () {
          return 'unread';
        }));
    }
    note(found.join() === ['b', 'b', 'b', cells.id(), 'unread', ''].join(),
         '7. where the index cannot be read, a person held here is still ' +
         'known to be homed elsewhere', found.join());
    const oauth2 = require(ROOT + '/oauth-oidc/oauth2');
    const engine = oauth2.OAuth2Server
      ? new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps()) : null;
    const refusal = async function (who) {
      const said = await engine.assertedHomeRefusal(who);
      return said ? (said.unanswered ? 'later' : 'refused') : 'served';
    };
    says = 'active';
    const placed = [await refusal('chu-far-jwt-bearer'),
                    await refusal('chu-here'),
                    await refusal('chu-jwt-bearer-kept')];
    index = false;
    placed.push(await refusal('chu-lost'), await refusal('chu-here'));
    note(placed.join() === 'refused,served,served,later,served',
         '4. an assertion whose person could not be read before it was ' +
         'verified is refused here where they are homed elsewhere, and for ' +
         'now where the index cannot say', placed.join());

    // --- 8. A wallet's endpoints, and a delegated subject.
    index = true;
    const tokens = {};
    const wallet = async function (state, who, where, body) {
      if (!tokens[who]) {
        says = 'active';
        index = false;
        tokens[who] = (await password('active', who)).token;
        index = true;
      }
      says = state;
      asked = [];
      const res = await fetch(at + '/oid4vci/' + where, { method: 'POST',
        headers: { 'content-type': 'application/json',
                   authorization: 'Bearer ' + tokens[who] },
        body: JSON.stringify(body) });
      const text = await res.text();
      return { status: res.status, error: JSON.parse(text).error,
               asked: asked.length, text: res.status + ' ' + text
                 .slice(0, 250) };
    };
    for (const one of [
      ['credential', { credential_configuration_id: 'IdentityCredential' }],
      ['deferred_credential', { transaction_id: 'chu-none' }]]) {
      const label = '8. ' + one[0] + ': ';
      // One each: home's refusal ends what is held here of them.
      const them = await signIn('chu-' + one[0], {}, true);
      const near = await wallet('down', 'chu-here', one[0], one[1]);
      note(near.status === HttpStatus.BAD_REQUEST && !near.asked, label +
           'a person homed here is asked nothing of home (the control)',
           near.text);
      const good = await wallet('active', them.name, one[0], one[1]);
      note(good.status === near.status && good.error === near.error &&
           good.asked > 0, label + 'one homed elsewhere goes on once home ' +
           'confirms them', good.text);
      r = await wallet('down', them.name, one[0], one[1]);
      note(r.status === LATER && r.error === 'temporarily_unavailable',
           label + 'and not while it does not answer', r.text);
      r = await wallet('disabled', them.name, one[0], one[1]);
      note(r.status === HttpStatus.BAD_REQUEST &&
           r.error === 'credential_request_denied', label + 'nor where it ' +
           'refuses', r.text);
    }
    const rst = async function (state, whom, jwt, decoy) {
      says = state;
      asked = [];
      const res = await fetch(at + '/sts', { method: 'POST',
        headers: { 'content-type': 'application/soap+xml; charset=utf-8' },
        body: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-' +
          'envelope"><s:Header><o:Security xmlns:o="http://docs.oasis-open' +
          '.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">' +
          '<o:UsernameToken><o:Username>chu-here</o:Username><o:Password>x' +
          '</o:Password></o:UsernameToken></o:Security></s:Header><s:Body>' +
          '<t:RequestSecurityToken xmlns:t="http://docs.oasis-open.org/' +
          'ws-sx/ws-trust/200512"><t:RequestType>http://docs.oasis-open.org' +
          '/ws-sx/ws-trust/200512/Issue</t:RequestType><t14:ActAs ' +
          'xmlns:t14="http://docs.oasis-open.org/ws-sx/ws-trust/200802">' +
          (decoy ? '<x:NameID xmlns:x="urn:x">' + decoy + '</x:NameID>'
            : '') +
          (jwt ? '<o:BinarySecurityToken xmlns:o="http://docs.oasis-open' +
            '.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" ' +
            'ValueType="urn:ietf:params:oauth:token-type:jwt">' + jwt +
            '</o:BinarySecurityToken>'
            : '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:' +
            'assertion" ID="_chu" Version="2.0"><saml:Subject><saml:NameID>' +
            whom + '</saml:NameID></saml:Subject></saml:Assertion>') +
          '</t14:ActAs></t:RequestSecurityToken></s:Body></s:Envelope>' });
      const text = await res.text();
      return { status: res.status, asked: asked.length,
               home: /held in another part/.test(text),
               text: res.status + ' ' + text.slice(0, 400) };
    };
    index = false;
    const about = await signIn('chu-about', {}, true);
    const plain = await rst('down', 'chu-two-here');
    note(!plain.home && !plain.asked, '8. WS-Trust: a delegated subject ' +
         'homed here is asked nothing of home (the control)', plain.text);
    const served = await rst('active', about.name);
    note(served.status === plain.status && served.asked > 0 && !served.home,
         '8. WS-Trust: one held here for another cell goes on once home ' +
         'confirms them', served.text);
    const theirJwt = (await password('active', about.name)).token;
    r = await rst('active', '', theirJwt);
    note(r.status === HttpStatus.OK && r.asked > 0, '8. WS-Trust: so does ' +
         'one named by a JWT', r.text);
    r = await rst('down', '', theirJwt);
    note(r.status === LATER && r.home, '8. WS-Trust: and not while home ' +
         'does not answer', r.text);
    r = await rst('down', about.name);
    note(r.status === LATER && r.home, '8. WS-Trust: and not while it does ' +
         'not answer', r.text);
    r = await rst('disabled', about.name);
    note(r.status === HttpStatus.FORBIDDEN && r.home, '8. WS-Trust: nor ' +
         'where it refuses', r.text);
    // Whom the request says beside its assertion does not matter.
    const other = await signIn('chu-other', {}, true);
    r = await rst('down', other.name, '', 'chu-two-here');
    note(r.status === LATER && r.home && r.asked > 0, '8. WS-Trust: who is ' +
         'asked about is the assertion\'s person', r.text);
    r = await rst('down', 'chu-two-here', '', other.name);
    note(r.status === LATER && /Somebody this request/.test(r.text),
         '8. WS-Trust: ' +
         'and no token is issued about somebody nobody asked about', r.text);
    // A requester known by the certificate of the connection alone.
    const tls = require(ROOT + '/common/tls_client_certificates');
    const gate = [tls.checkSocket, tls.stillHeld];
    const certified = async function (state, name) {
      says = state;
      asked = [];
      tls.checkSocket = function () {
        return { ok: true, identity: { username: name, kind: 'person',
          issuedHere: true, serialHex: '01' } };
      };
      tls.stillHeld = function () {
        return true;
      };
      const presents = function (socket) {
        socket.authorized = true;
        socket.getPeerCertificate = function () {
          return {};
        };
      };
      server.on('connection', presents);
      try {
        // A connection of its own, which carries the certificate.
        const soap = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-' +
        'envelope"><s:Body><t:RequestSecurityToken xmlns:t="http://docs' +
        '.oasis-open.org/ws-sx/ws-trust/200512"><t:RequestType>http://' +
        'docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</t:RequestType>' +
        '</t:RequestSecurityToken></s:Body></s:Envelope>';
        const res = await new Promise(function (resolve, reject) {
          const asks = require('http').request(at + '/sts', { agent: false,
            method: 'POST', headers: { 'content-type':
              'application/soap+xml; charset=utf-8' } }, function (answer) {
            let text = '';
            answer.on('data', function (chunk) {
              text += chunk;
            }).on('end', function () {
              resolve({ status: answer.statusCode, text: text });
            });
          });
          asks.on('error', reject);
          asks.end(soap);
        });
        const text = res.text;
        return { status: res.status, asked: asked.length,
                 about: text.indexOf('>' + name + '<') > 0,
                 text: res.status + ' ' + text.slice(0, 600) };
      } finally {
        server.removeListener('connection', presents);
        tls.checkSocket = gate[0];
        tls.stillHeld = gate[1];
      }
    };
    r = await certified('active', other.name);
    note(r.status === HttpStatus.OK && r.about && r.asked > 0, '8. ' +
         'WS-Trust: a requester known by their certificate is issued a ' +
         'token once home confirms them', r.text);
    r = await certified('down', other.name);
    note(r.status === LATER && !r.about, '8. WS-Trust: and not while it ' +
         'does not answer', r.text);
    r = await certified('disabled', other.name);
    note(r.status === HttpStatus.FORBIDDEN && !r.about, '8. WS-Trust: nor ' +
         'where it refuses', r.text);
    // By a name of theirs that is not the one they sign in with.
    on = false;
    directory.createUser('chu-alias', { invent: false });
    const written = await directory.writePseudonyms('chu-alias', { op: 'add',
      value: 'chu-known-as' });
    const alias = await signIn('chu-alias', {}, true);
    note(String(helpers.subjectForName('chu-known-as')) ===
         'urn:uuid:' + alias.uuid, 'precondition: a pseudonym names them',
         JSON.stringify(written));
    note(await real.homeOf('', 'name', 'chu-known-as') === 'b' &&
         await real.homeOf('', 'name', 'chu-here') === cells.id(),
         '7. a pseudonym of somebody held here is homed where they are');
    r = await rst('active', 'chu-known-as');
    note(r.status === HttpStatus.OK && r.asked > 0, '8. WS-Trust: one ' +
         'named by a pseudonym goes on once home confirms them', r.text);
    r = await rst('down', 'chu-known-as');
    note(r.status === LATER && r.home, '8. WS-Trust: and not while it does ' +
         'not answer', r.text);
    r = await rst('down', 'chu-two-here', '', 'chu-known-as');
    note(r.status === LATER && /Somebody this request/.test(r.text),
         '8. WS-Trust: nor where nobody asked about them', r.text);
    // A Renew nobody signs is about whom its RenewTarget names.
    const renew = async function (state, whom) {
      says = state;
      asked = [];
      const res = await fetch(at + '/sts', { method: 'POST',
        headers: { 'content-type': 'application/soap+xml; charset=utf-8' },
        body: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-' +
          'envelope"><s:Body><t:RequestSecurityToken xmlns:t="http://docs' +
          '.oasis-open.org/ws-sx/ws-trust/200512"><t:RequestType>http://' +
          'docs.oasis-open.org/ws-sx/ws-trust/200512/Renew</t:RequestType>' +
          '<t:RenewTarget><saml:Assertion xmlns:saml="urn:oasis:names:tc:' +
          'SAML:2.0:assertion" ID="_chu" Version="2.0"><saml:Subject>' +
          '<saml:NameID>' + whom + '</saml:NameID></saml:Subject></saml:' +
          'Assertion></t:RenewTarget></t:RequestSecurityToken></s:Body>' +
          '</s:Envelope>' });
      const text = await res.text();
      return { status: res.status, asked: asked.length,
               about: text.indexOf('>' + whom + '<') > 0,
               text: res.status + ' ' + text.slice(0, 400) };
    };
    r = await renew('down', 'chu-two-here');
    note(r.status === HttpStatus.OK && r.about && !r.asked, '8. WS-Trust: a ' +
         'renewal about somebody homed here asks nothing of home (the ' +
         'control)', r.text);
    r = await renew('active', 'chu-alias');
    note(r.status === HttpStatus.OK && r.about && r.asked > 0, '8. WS-Trust: ' +
         'one about somebody held for another cell is made once home ' +
         'confirms them', r.text);
    r = await renew('down', 'chu-alias');
    note(r.status === LATER && !r.about, '8. WS-Trust: and not while it does ' +
         'not answer', r.text);
    r = await renew('disabled', 'chu-alias');
    note(r.status === HttpStatus.FORBIDDEN && !r.about, '8. WS-Trust: nor ' +
         'where it refuses', r.text);
    // An entry copied from another cell that nothing else is known of.
    const stray = directory.createUser('chu-stray', { invent: false });
    const strayed = directory.existingUserEntry('chu-stray');
    strayed.origin = 'projection of a person homed in cell b';
    r = await rst('active', 'chu-stray');
    note(stray && r.status === HttpStatus.FORBIDDEN && r.home, '8. WS-Trust: ' +
         'an entry copied from another cell is not homed here', r.text);
    r = await rst('active', 'chu-lost');
    note(r.status === LATER && r.home && !directory.existingUserEntry(
      'chu-lost'), '8. WS-Trust: somebody nobody can place now is asked to ' +
         'come back about', r.text);

    // What a policy enforcement point's route forwards of a caller.
    const Pep = require(ROOT + '/xacml/xacml_pep_proxy').PepProxy;
    const proxy = new Pep(Pep.defaultDeps());
    proxy.validate = function () {
      return { ok: true, proxy: { routes: [{ id: 'r', path: '/r',
        application: 'chu-client', mechanisms: ['oauth2'], identity: {
          mode: 'headers', headers: [{ claim: 'sub' }] } }] } };
    };
    proxy.resolveRoute = function () {
      return { resolved: { usable: true, why: '' } };
    };
    const caller = await signIn('chu-caller', {}, true);
    const callers = (await password('active', caller.name)).token;
    const forwards = async function (state) {
      says = state;
      asked = [];
      const got = await proxy.identity({ route: 'r', evidence: {
        kind: 'access_token', value: callers } }, 'chu-pep',
        { name: 'chu-pep', proxy: '{}' }, at);
      return { status: got.status, text: JSON.stringify(got).slice(0, 250) };
    };
    r = await forwards('active');
    note(r.status === HttpStatus.OK && asked.length, '8. a route forwards ' +
         'who a caller is once home confirms them', r.text);
    r = await forwards('down');
    note(r.status === LATER, '8. and not while it does not answer', r.text);
    r = await proxy.session({ sid: caller.id });
    note(r.status === LATER, '8. nor is their session said to be live',
         JSON.stringify(r).slice(0, 200));

    // --- 9.
    const offered = async function (who) {
      says = 'active';
      const said = await engine.grantedPerson({ username: who, sub: '' });
      return JSON.stringify(said).slice(0, 250) + (directory
        .existingUserEntry(who) ? ' HELD' : ' none');
    };
    index = true;
    r = await offered('chu-far-jwt-bearer');
    note(/none$/.test(r) && !/"ok":true/.test(r), '9. an offer naming only ' +
         'somebody homed elsewhere is refused, and makes no entry', r);
    index = false;
    r = await offered('chu-lost');
    note(/none$/.test(r) && /unanswered|temporarily|503/.test(r), '9. and ' +
         'waits where the index cannot say', r);
    r = await offered('chu-here');
    note(/HELD$/.test(r) && !/refus|503|unanswered":true/.test(r), '9. and ' +
         'one naming somebody homed here is good (the control)', r);
    // --- 10. A party's queries, authenticated as it is in product.
    const mode = require(ROOT + '/common/mode');
    const open = mode.opensTestControls;
    const soapCaller = require(ROOT + '/saml/request_signature');
    const calls = soapCaller.authenticateSoapCaller;
    require(ROOT + '/saml/saml2_sso').Saml2Sso.prototype
      .authenticateQueryCaller = function () {
        return { refuse: false };
      };
    const party = 'urn:chu:query';
    applications.createApplication({ identifier: party,
      protocols: ['saml2', 'saml11'], fields: { samlEntityId: [party] } });
    const query = async function (kind, nameId) {
      const now = 'IssueInstant="' + new Date().toISOString() + '"';
      const two = 'urn:oasis:names:tc:SAML:2.0:';
      const one = 'urn:oasis:names:tc:SAML:1.0:';
      const who = '<a:Subject xmlns:a="' + one + 'assertion">' +
        '<a:NameIdentifier>' + nameId + '</a:NameIdentifier></a:Subject>';
      const body = kind === 'saml2' ? '<p:AttributeQuery xmlns:p="' + two +
        'protocol" xmlns:a="' + two + 'assertion" ID="_q" Version="2.0" ' +
        now + '><a:Issuer>' + party + '</a:Issuer><a:Subject><a:NameID>' +
        nameId + '</a:NameID></a:Subject></p:AttributeQuery>'
        : '<p:Request xmlns:p="' + one + 'protocol" MajorVersion="1" ' +
          'MinorVersion="1" RequestID="_q" ' + now + '><p:' + kind +
          (kind === 'AttributeQuery' ? ' Resource="' + party + '"' : '') +
          '>' + who + '</p:' + kind + '></p:Request>';
      mode.opensTestControls = function () {
        return false;
      };
      soapCaller.authenticateSoapCaller = function () {
        return { refuse: false, via: 'test' };
      };
      try {
        const res = await fetch(at + (kind === 'saml2' ? '/saml2/aa'
          : '/saml11/responder/' + encodeURIComponent(party)), {
          method: 'POST', headers: { 'content-type': 'text/xml' },
          body: '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/' +
            'envelope/"><s:Body>' + body + '</s:Body></s:Envelope>' });
        return await res.text();
      } finally {
        mode.opensTestControls = open;
        soapCaller.authenticateSoapCaller = calls;
      }
    };
    // Signed in to the party, which knows them as `nameId`.
    const known = function (id, nameId) {
      const held = authn.sessionById(id);
      held.saml2ServiceProviders = { [party]: { acs: 'https://chu.example/a',
        idpEntityId: 'urn:x', at: Date.now(), nameId: nameId,
        nameIdFormat: '' } };
      held.saml11RelyingParties = { [party]: { nameId: nameId,
        at: Date.now() } };
      authn.noteSessionChanged(held);
    };
    for (const kind of ['saml2', 'AttributeQuery', 'AuthenticationQuery']) {
      const them = await signIn('chu-q-' + kind.toLowerCase(), {}, true);
      known(them.id, them.name);
      says = 'active';
      asked = [];
      r = await query(kind, them.name);
      note(/Success/.test(r) && /Assertion /.test(r) && asked.length,
           '10. ' + kind + ' is answered once home confirms its person',
           r.slice(0, 700));
      says = 'down';
      r = await query(kind, them.name);
      note(/Responder/.test(r) && !/Assertion /.test(r), '10. and ' + kind +
           ' not while it does not answer', r.slice(0, 700));
      says = 'disabled';
      r = await query(kind, them.name);
      note(!/Success/.test(r) && !/Assertion /.test(r), '10. nor ' + kind +
           ' where it refuses', r.slice(0, 700));
    }

    // --- 11. A partner's sign-in, where nobody can be placed.
    const Sp = require(ROOT + '/federation/federation_sp').FederationSp;
    const sp = new Sp(Sp.defaultDeps());
    index = true;
    const place = function () {
      return sp.homeOfSubject({ fedId: 'chu-fed',
        fedSubjectPolicy: 'any-existing' }, { subject: 'chu-lost', bag: {} },
                              { username: 'chu-lost' })
        .then(function (home) {
          return 'home ' + home;
        }, function () {
          return 'unread';
        });
    };
    r = [await place()];
    index = false;
    r.push(await place());
    note(r[1] === 'unread' && /^home/.test(r[0]), '11. a partner\'s ' +
         'subject is placed nowhere while the index cannot be read', r.join());

    // --- 12. A resource its owner shares with the requesting party.
    on = false;
    config.setOverride('uma.enabled', true);
    const UMA = 'urn:ietf:params:oauth:grant-type:uma-ticket';
    const basic = function (id) {
      return 'Basic ' + Buffer.from(id + ':chu-secret').toString('base64');
    };
    const confidential = function (id, fields) {
      applications.createApplication({ identifier: id, protocols: ['oauth2'],
        fields: Object.assign({ oauthClientId: id,
          oauthClientSecret: 'chu-secret',
          oauthTokenEndpointAuthMethod: 'client_secret_basic' }, fields) });
    };
    confidential('chu-rs', { appAllowedProtocol: ['oauth2', 'uma'],
      umaOwnsResources: 'TRUE', oauthGrantType: ['client_credentials'],
      oauthDelegatedPermission: 
        ['urn:sts:uma-protection-api:uma_protection'] });
    confidential('chu-asks', { oauthGrantType: [UMA] });
    const send = async function (to, headers, body) {
      const res = await fetch(at + to, { method: 'POST', headers: headers,
                                         body: body });
      const text = await res.text();
      let json = {};
      try {
        json = JSON.parse(text);
      } catch (e) {
        json = { unread: e.message };
      }
      return { status: res.status, json: json,
               text: res.status + ' ' + text.slice(0, 300) };
    };
    const pat = await send('/oauth2/token', { authorization: basic('chu-rs') },
      new URLSearchParams({ grant_type: 'client_credentials',
        scope: 'uma_protection', resource: at + '/uma' }));
    const protects = { authorization: 'Bearer ' + pat.json.access_token,
                       'content-type': 'application/json' };
    const thing = (await send('/uma/rreg', protects, JSON.stringify({
      name: 'chu-thing', resource_scopes: ['view'] }))).json._id;
    const umaStore = require(ROOT + '/uma/uma_store');
    const sharedWith = async function (name, away) {
      const them = await signIn(name, {}, away);
      on = false;
      const shared = require(ROOT + '/uma/uma_owner_policy').share('chu-rs', {
        resource: thing, scopes: ['view'], recipientKind: 'person',
        recipient: name });
      note(shared && shared.ok, 'precondition: shared with ' + name,
           pat.text + JSON.stringify(shared));
      return umaStore.issuePct({ requestingParty: 'urn:uuid:' + them.uuid,
        client: 'chu-asks', claims: {} }, 3600).value;
    };
    const ticket = async function () {
      on = false;
      return (await send('/uma/perm', protects, JSON.stringify({
        resource_id: thing, resource_scopes: ['view'] }))).json.ticket;
    };
    const redeem = async function (state, value, whose) {
      on = true;
      says = state;
      asked = [];
      return send('/oauth2/token', { authorization: basic('chu-asks') },
        new URLSearchParams(Object.assign({ grant_type: UMA,
          ticket: value }, typeof whose === 'string' ? { pct: whose }
          : whose)));
    };
    const nearPct = await sharedWith('chu-uma-here', false);
    r = await redeem('down', await ticket(), nearPct);
    note(r.status === HttpStatus.OK && !asked.length, '12. a requesting ' +
         'party homed here asks nothing of home (the control)', r.text);
    const farPct = await sharedWith('chu-uma', true);
    const once = await ticket();
    r = await redeem('down', once, farPct);
    note(r.status === LATER && r.json.error === 'temporarily_unavailable',
         '12. one held for another cell is issued nothing while home does ' +
         'not answer', r.text);
    r = await redeem('active', once, farPct);
    note(r.status === HttpStatus.OK && asked.length, '12. and the same ' +
         'ticket is good once home confirms them', r.text);
    // The same, where the ticket has them from the claims page.
    const named = await ticket();
    umaStore.saveTicket(Object.assign(umaStore.ticket(named), {
      requestingParty: 'urn:uuid:' + String(helpers.subjectForName('chu-uma'))
        .replace('urn:uuid:', '') }));
    r = await redeem('down', named, {});
    note(r.status === LATER, '12. nor is one the ticket itself names', r.text);
    r = await redeem('active', named, {});
    note(r.status === HttpStatus.OK && asked.length, '12. until home ' +
         'confirms them, with that ticket', r.text);
    // The same, where a pushed ID Token says who the party is.
    const now = Math.floor(Date.now() / 1000);
    const pushed = function () {
      return { claim_token: helpers.signJwt({ iss: oauth2.issuerOf(at),
        sub: helpers.subjectForName('chu-uma'), aud: 'chu-asks',
        azp: 'chu-asks', jti: helpers.randomId(8), iat: now,
        exp: now + 300 }, { kind: 'id_token' }), claim_token_format:
        'http://openid.net/specs/openid-connect-core-1_0.html#IDToken' };
    };
    r = await redeem('down', await ticket(), pushed());
    note(r.status === LATER && r.json.error === 'temporarily_unavailable',
         '12. nor is one a pushed ID Token names', r.text);
    r = await redeem('active', await ticket(), pushed());
    note(r.status === HttpStatus.OK && asked.length, '12. until home ' +
         'confirms them', r.text);
    r = await redeem('disabled', await ticket(), farPct);
    note(r.status === HttpStatus.BAD_REQUEST &&
         r.json.error === 'invalid_grant', '12. nor where home refuses ' +
         'them', r.text);
    on = false;
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    process.stdout.write('\n' + process.env.CHU_MARK +
                         JSON.stringify(findings) + '\n', function () {
      process.exit(0);
    });
  });
}

async function run(t) {
  log.debug("Entering run().");
  const ran = childProcess.spawnSync(process.execPath,
    ['-e', '(' + child.toString() + ')()'],
    { cwd: path.join(__dirname, '..'), encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      env: Object.assign({}, process.env, {
        CHU_ROOT: path.join(__dirname, '..'), CHU_MARK: MARK,
        STS_HTTPS: 'false', LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal' }) });
  const said = String(ran.stdout || '').split('\n').filter(function (line) {
    return line.indexOf(MARK) === 0;
  })[0];
  t.check(!!said, 'the child reported what it found',
          String(ran.stderr || '').slice(-1500));
  JSON.parse(said ? said.slice(MARK.length) : '[]').forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'cell_home_unanswered',
  describe: 'nothing is issued here for a person homed in another cell ' +
            'while that cell does not answer',
  run: run
};

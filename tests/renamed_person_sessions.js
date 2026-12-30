// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/renamed_person_sessions.js
//
// A SIGN-ON SESSION, AND WHAT IS READ FROM ONE, IS A PERSON'S AND NOT A
// NAME'S.
//
// A person signs in, is renamed, and somebody else is then given the name
// they signed in with.
//
//   1. Their session says the name they have now, wherever it is read, and a
//      SAML assertion and a code made from it are about them.
//   2. While the directory cannot be read it decides nothing, is kept, and a
//      sign-out still finds it.
//   3. UserInfo and introspection answer for the person, answer nothing from
//      a directory that cannot be read, and nothing of whoever has a deleted
//      person's name.
//   4. A GNAP request waits for the person it was queued for, and an
//      assertion of this realm's names the person it was issued about.
//   5. A policy enforcement point is told to ask again rather than told
//      something wrong, and what a route forwards is about the person its
//      evidence was issued for.
//   6. An assertion of the token service, which rests on no session, is its
//      person's and nobody else's; one that does not say whose it is, is not
//      taken; and none is issued while its person cannot be read.
//   7. A SAML 2.0 or 1.1 query is answered about the person of the session it
//      asks about, by the name they have now.
//
// In a CHILD PROCESS serving the stack on a loopback port.

const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'renamed_person_sessions',
  level: process.env.LOG_LEVEL || 'info' });

const MARK = 'RPS-FINDINGS ';

function child() {
  const ROOT = process.env.RPS_ROOT;
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  (async function () {
    const app = require(ROOT + '/common/app');
    require(ROOT + '/common/protocol_stack');
    const nodeCrypto = require('crypto');
    const zlib = require('zlib');
    const applications = require(ROOT + '/common/applications');
    const authn = require(ROOT + '/authn/authn');
    const directory = require(ROOT + '/ldap/ldap_server');
    const helpers = require(ROOT + '/common/helpers');
    const HttpStatus = require(ROOT + '/common/http_status');
    const LATER = HttpStatus.SERVICE_UNAVAILABLE;
    const server = require('http').createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const at = 'http://127.0.0.1:' + server.address().port;
    const CB = 'https://rps.example/cb';
    const SECRET = 'rps-confidential-secret-0123456789abcdef';
    const made = applications.createApplication({ identifier: 'rps-client',
      protocols: ['oauth2', 'oidc'], fields: { oauthClientId: 'rps-client',
        oauthClientSecret: SECRET,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthRedirectUri: [CB], oauthAllowedScope: ['openid', 'profile'],
        oauthGlobalConsent: ['openid', 'profile'],
        oauthGrantType: ['authorization_code', 'password'] } });
    note(made && made.ok, 'precondition: rps-client',
         JSON.stringify(made).slice(0, 300));
    directory.createUser('rps-operator', { invent: false });
    require(ROOT + '/admin-ui/admin_rbac').grant('rps-operator', 'write',
      { via: 'test', actor: 'test' });
    const operator = directory.objectFor('rps-operator').entry.dn;
    // Renamed, and the name given to somebody new.
    const renamed = function (was, now) {
      const r = directory.performOperation('modifyDN', {
        dn: directory.objectFor(was).entry.dn, boundDn: operator,
        channel: 'ldaps', newRdn: 'uid=' + now, newSuperior: '',
        deleteOldRdn: true });
      directory.createUser(was, { invent: false });
      note(r && r.ok !== false && helpers.subjectForName(now) &&
           helpers.subjectForName(was) !== helpers.subjectForName(now),
           'precondition: ' + was + ' is renamed, and the name reused',
           JSON.stringify(r).slice(0, 200));
    };
    const lookup = helpers.nameForSubjectOrThrow;
    const subjectLookup = helpers.subjectForNameOrThrow;
    const unreadable = async function (act) {
      helpers.nameForSubjectOrThrow = function () {
        throw new Error('the directory cannot be read');
      };
      helpers.subjectForNameOrThrow = helpers.nameForSubjectOrThrow;
      try {
        return await act();
      } finally {
        helpers.nameForSubjectOrThrow = lookup;
        helpers.subjectForNameOrThrow = subjectLookup;
      }
    };
    const signIn = function (name) {
      directory.createUser(name, { invent: false });
      const jar = {};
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
        req: { headers: {}, query: {}, get: function () { return ''; } } };
      res.req.res = res;
      const session = authn.startSession(res, name, ['pwd'], '1',
                                         'the test', { request: res.req });
      return { id: session.id, sub: helpers.subjectForName(name),
        cookie: Object.keys(jar).map(function (one) {
          return one + '=' + jar[one];
        }).join('; ') };
    };
    const send = async function (to, form, headers) {
      const res = await fetch(at + to, { method: form ? 'POST' : 'GET',
        redirect: 'manual', headers: Object.assign(form ? { 'content-type':
          'application/x-www-form-urlencoded' } : {}, headers),
        body: form ? new URLSearchParams(Object.assign({
          client_id: 'rps-client', client_secret: SECRET }, form))
          .toString() : undefined });
      const text = await res.text();
      let json = {};
      try {
        json = JSON.parse(text);
      } catch (e) {
        json = { unread: e.message };
      }
      return { status: res.status, json: json, body: text,
               to: String(res.headers.get('location') || ''),
               text: res.status + ' ' + text.slice(0, 250) };
    };

    // --- 1 and 2.
    const ann = signIn('rps-ann');
    const presented = function () {
      return { headers: { cookie: ann.cookie }, query: {},
               get: function () { return ''; } };
    };
    const nameId = async function () {
      const xml = '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:' +
        'SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:' +
        'assertion" ID="_rps' + nodeCrypto.randomUUID() + '" Version="2.0" ' +
        'IssueInstant="' + new Date().toISOString() + '" ' +
        'AssertionConsumerServiceURL="https://rps.example/acs">' +
        '<saml:Issuer>urn:rps:sp</saml:Issuer></samlp:AuthnRequest>';
      const got = await send('/saml2/sso?SAMLRequest=' + encodeURIComponent(
        zlib.deflateRawSync(Buffer.from(xml)).toString('base64')), null,
                             { cookie: ann.cookie });
      const m = /name="SAMLResponse" value="([^"]+)"/.exec(got.body);
      const said = m ? Buffer.from(m[1], 'base64').toString('utf8') : '';
      const name = /<saml:NameID[^>]*>([^<]*)</.exec(said);
      return name ? name[1] : 'none ' + got.status + ' ' + got.to;
    };
    const code = async function () {
      const got = await send('/oauth2/authorize?' + new URLSearchParams({
        client_id: 'rps-client', nonce: 'n', response_type: 'code',
        redirect_uri: CB, scope: 'openid', state: 's', prompt: 'none',
        code_challenge_method: 'S256', code_challenge:
          'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' }), null,
                             { cookie: ann.cookie });
      return new URL(got.to || CB).searchParams.get('code') || '';
    };
    let said = await nameId();
    note(said === 'rps-ann' && authn.sessionOf(presented()).user.username ===
         'rps-ann', '1. a session names its person (the control)', said);
    renamed('rps-ann', 'rps-anna');
    // Read by its id first, by nothing that honours a cookie.
    let held = authn.sessionById(ann.id);
    note(held.user.username === 'rps-anna' && held.user.sub === ann.sub,
         '1. renamed, a session read by its id names them as they are now',
         JSON.stringify(held.user));
    note(!/rps-ann(?!a)/.test(JSON.stringify(held.user)), '1. and nothing ' +
         'made from the old name is left on it', JSON.stringify(held.user));
    const ben = signIn('rps-ben');
    renamed('rps-ben', 'rps-benno');
    held = authn.sessionOf({ headers: { cookie: ben.cookie }, query: {},
      get: function () { return ''; } });
    note(held && held.user.username === 'rps-benno' && held.user.sub ===
         ben.sub, '1. and so does one a browser presents',
         JSON.stringify(held && held.user));
    said = await nameId();
    note(said === 'rps-anna', '1. a SAML assertion from it is about them and ' +
         'not whoever has the old name', said);
    note(await code(), '1. and a code is issued from it');
    await unreadable(async function () {
      note(!authn.sessionOf(presented()), '2. it decides nothing while the ' +
           'directory cannot be read');
      note(authn.sessionOf(presented(), true, true), '2. a sign-out finds ' +
           'it still');
      note(!(await code()), '2. and no code is issued from it');
      note(authn.sessionById(ann.id), '2. and it is kept');
    });
    note(await code(), '2. and is good again after');
    note(authn.sessionsHeldUnder('rps-anna', ann.sub).length === 1 &&
         !authn.sessionsHeldUnder('rps-ann', helpers.subjectForName('rps-ann'))
           .length, '2. it is counted as theirs, and not as the other\'s');

    // --- standing: this realm's own assertion, as a client that presents it
    // is told whose it is.
    const oauth2 = require(ROOT + '/oauth-oidc/oauth2').OAuth2Server;
    const engine = new oauth2(oauth2.defaultDeps());
    applications.createApplication({ identifier: 'rps-sp',
      protocols: ['oauth2', 'saml2'], fields: { oauthClientId: 'rps-sp',
        samlEntityId: ['urn:rps:own'] } });
    const issuer = require(ROOT + '/saml/saml2_sso').idpEntityId();
    const cleo = signIn('rps-cleo');
    const theirs = Buffer.from(await require(ROOT + '/saml/saml2')
      .buildSamlAssertionAsync('rps-cleo', 'urn:rps:own', 5,
        { sessionIndex: cleo.id, issuer: issuer }), 'utf8')
      .toString('base64url');
    const whose = function () {
      return require(ROOT + '/oauth-oidc/own_saml_subject').claims(theirs,
        'rps-sp', issuer, engine.samlSession.bind(engine)) || {};
    };
    note(whose().sub === cleo.sub && whose().username === 'rps-cleo',
         '1. this realm\'s own assertion is about its person (the control)',
         JSON.stringify(whose()));
    renamed('rps-cleo', 'rps-cleopatra');
    note(whose().sub === cleo.sub && whose().username === 'rps-cleopatra',
         '1. and still is once they are renamed', JSON.stringify(whose()));
    await unreadable(async function () {
      note(!whose().sub, '1. and nobody\'s while they cannot be read',
           JSON.stringify(whose()));
    });
    // --- standing ends.

    // --- 3.
    const token = async function (name) {
      directory.createUser(name, { invent: false });
      return (await send('/oauth2/token', { grant_type: 'password',
        username: name, password: 'x', scope: 'openid profile' })).json
        .access_token;
    };
    const info = function (t) {
      return send('/oauth2/userinfo', null, { authorization: 'Bearer ' + t });
    };
    const introspected = function (t) {
      return send('/oauth2/introspect', { token: t });
    };
    const cat = await token('rps-cat');
    const catSub = helpers.subjectForName('rps-cat');
    let r = await info(cat);
    note(r.status === HttpStatus.OK && r.json.sub === catSub,
         '3. UserInfo answers ' +
         'for the person (the control)', r.text);
    renamed('rps-cat', 'rps-cath');
    r = await info(cat);
    note(r.status === HttpStatus.OK && r.json.sub === catSub &&
         !/rps-cat(?!h)/.test(r.body), '3. renamed, it answers for them by ' +
         'their name now', r.text);
    r = await unreadable(function () { return info(cat); });
    note(r.status === LATER && r.json.error === 'temporarily_unavailable',
         '3. and nothing while the directory cannot be read', r.text);
    r = await introspected(cat);
    note(r.json.active === true && r.json.username === 'rps-cath', '3. ' +
         'introspection says they are active (the control)', r.text);
    directory.deletePerson(directory.objectFor('rps-cath').entry.dn);
    r = await introspected(cat);
    note(r.status === HttpStatus.OK && r.json.active === false &&
         r.json.username === undefined, '3. and that a deleted person\'s ' +
         'token is not', r.text);
    r = await info(cat);
    note(r.json.name === undefined && !/rps-cat/.test(r.body), '3. nor is ' +
         'UserInfo of it answered with whoever has their name', r.text);

    // --- 4. GNAP.
    const store = require(ROOT + '/gnap/gnap_store');
    const approval = require(ROOT + '/gnap/gnap_approval');
    const queued = async function (name) {
      const grant = store.newGrant({ state: 'pending',
        request: { tokens: [{ access: [{ type: 'photos' }] }],
                   multiple: false },
        client: { identifier: 'rps-app', display: { name: 'rps-app',
                                                    declared: [] } },
        grantEndpoint: at + '/gnap' });
      store.saveGrant(grant, 'made');
      return Object.assign({ grant: grant },
                           await approval.queue(grant, name, {}));
    };
    directory.createUser('rps-dee', { invent: false });
    const waits = await queued('rps-dee');
    note(waits.ok && approval.pendingFor('rps-dee').length === 1, '4. a GNAP ' +
         'request waits for its person (the control)',
         JSON.stringify(waits).slice(0, 200));
    renamed('rps-dee', 'rps-deedee');
    const id = waits.grant.ownerApproval.id;
    note(!approval.pendingFor('rps-dee').length &&
         !approval.find('rps-dee', id), '4. renamed, whoever has their old ' +
         'name is neither shown it nor able to answer it');
    note(approval.pendingFor('rps-deedee').length === 1 &&
         !!approval.find('rps-deedee', id), '4. and they are');
    const Subject = require(ROOT + '/gnap/gnap_subject').GnapSubject;
    const reader = new Subject(Subject.defaultDeps());
    const named = function (format, value) {
      return reader.resolveUser({ assertions: [{ format: format,
        value: value }] }, { clientNames: ['rps-app',
        'rps-client', 'rps-pair'] });
    };
    const saml = async function (name, sid) {
      return Buffer.from(await require(ROOT + '/saml/saml2')
        .buildSamlAssertionAsync(name, 'rps-app', 5, sid
          ? { sessionIndex: sid } : {}), 'utf8').toString('base64url');
    };
    const eva = signIn('rps-eva');
    const inSession = await saml('rps-eva', eva.id);
    const bare = await saml('rps-eva', '');
    const idToken = await require(ROOT + '/oauth-oidc/oauth2').idToken(at, {
      username: 'rps-eva', client_id: 'rps-client', grant: 'gnap' });
    for (const one of [['a SAML assertion', 'saml2', inSession],
                       ['an ID Token', 'id_token', idToken]]) {
      said = named(one[1], one[2]);
      note(said.ok && said.verified && said.username === 'rps-eva', '4. ' +
           one[0] + ' names its person (the control)',
           JSON.stringify(said).slice(0, 200));
    }
    said = named('saml2', bare);
    note(said.verified && said.username === 'rps-eva', '4. so does one of ' +
         'no session (the control)', JSON.stringify(said).slice(0, 200));
    said = await unreadable(function () {
      return named('saml2', bare);
    });
    note(!said.username && said.status === LATER, '4. and is asked for ' +
         'again while its name cannot be read',
         JSON.stringify(said).slice(0, 200));
    const left = signIn('rps-ivy');
    const signedOut = await saml('rps-ivy', left.id);
    note(named('saml2', signedOut).verified, '4. one of a session vouches ' +
         'for its person while they are signed in (the control)');
    authn.endSessionById(left.id, 'test');
    said = named('saml2', signedOut);
    note(said.ok && !said.verified, '4. and for nobody once they have ' +
         'signed out', JSON.stringify(said).slice(0, 200));
    renamed('rps-eva', 'rps-evan');
    for (const one of [['a SAML assertion', 'saml2', inSession],
                       ['an ID Token', 'id_token', idToken]]) {
      said = named(one[1], one[2]);
      note(said.ok && said.username === 'rps-evan', '4. ' + one[0] +
           ' names them once renamed, and not whoever has the old name',
           JSON.stringify(said).slice(0, 200));
      said = await unreadable(async function () {
        return named(one[1], one[2]);
      });
      note(!said.username && said.status === LATER, '4. and ' + one[0] +
           ' is asked for again while they cannot be read',
           JSON.stringify(said).slice(0, 200));
    }
    said = named('saml2', bare);
    note(!said.ok && !said.username, '4. a SAML assertion of no session is ' +
         'not about whoever has its person\'s old name',
         JSON.stringify(said).slice(0, 200));
    said = named('saml2', await saml('rps-nobody', ''));
    note(said.ok && !said.verified, '4. and one about nobody held here ' +
         'vouches for nobody', JSON.stringify(said).slice(0, 200));
    // A client told a subject of its own for each person.
    applications.createApplication({ identifier: 'rps-pair',
      protocols: ['oauth2', 'oidc'], fields: { oauthClientId: 'rps-pair',
        oauthRedirectUri: [CB], oauthSubjectType: 'pairwise' } });
    signIn('rps-flo');
    const own = await require(ROOT + '/oauth-oidc/oauth2').idToken(at, {
      username: 'rps-flo', client_id: 'rps-pair', grant: 'gnap' });
    const ownSub = JSON.parse(Buffer.from(own.split('.')[1], 'base64url')
      .toString()).sub;
    said = named('id_token', own);
    note(!/^urn:uuid:/.test(ownSub) && said.verified &&
         said.username === 'rps-flo', '4. an ID Token with a client\'s own ' +
         'subject names its person (the control)', ownSub + ' ' +
         JSON.stringify(said).slice(0, 200));
    renamed('rps-flo', 'rps-flora');
    said = named('id_token', own);
    note(said.verified && said.username === 'rps-flora', '4. and still does ' +
         'once they are renamed', JSON.stringify(said).slice(0, 200));
    const revocation = require(ROOT + '/gnap/gnap_revocation');
    const record = { jti: 'rps-none', username: 'rps-evan', sub: eva.sub,
                     exp: Math.floor(Date.now() / 1000) + 600 };
    said = await unreadable(async function () {
      return revocation.tokenProblem(record);
    });
    note(said && said.unread === true && !(revocation.tokenProblem(record) ||
         {}).unread, '4. a GNAP token whose owner cannot be read is not ' +
         'called ended', JSON.stringify(said));

    // --- 5.
    const pep = require(ROOT + '/xacml/xacml_pep_proxy').PepProxy;
    const proxy = new pep(pep.defaultDeps());
    const fay = await token('rps-fay');
    const door = async function (what, body) {
      const got = await proxy[what](body);
      return { status: got.status, body: got.body || {},
               text: JSON.stringify(got).slice(0, 250) };
    };
    r = await door('introspect', { token: fay });
    note(r.status === HttpStatus.OK && r.body.active === true, '5. a policy ' +
         'enforcement point is told of a token (the control)', r.text);
    r = await unreadable(function () {
      return door('introspect', { token: fay });
    });
    note(r.status === LATER, '5. and to ask again while its person cannot ' +
         'be read', r.text);
    r = await door('session', { sid: ann.id });
    note(r.status === HttpStatus.OK && r.body.live === true &&
         r.body.username === 'rps-anna', '5. a session is told under its ' +
         'person\'s name now', r.text);
    r = await unreadable(function () {
      return door('session', { sid: ann.id });
    });
    note(r.status === LATER, '5. and to ask again about it too', r.text);
    // What a route forwards of the caller its evidence names.
    const route = { id: 'r', application: 'rps-client', path: '/r',
      mechanisms: ['oauth2', 'saml2', 'basic'], identity: { mode: 'headers',
        headers: [{ claim: 'username' }, { claim: 'sub' }] } };
    applications.createApplication({ identifier: 'rps-route',
      protocols: ['oauth2', 'saml2'], fields: { oauthClientId: 'rps-route',
        samlEntityId: ['urn:rps:route'] } });
    proxy.validate = function () {
      return { ok: true, proxy: { routes: [route] } };
    };
    proxy.resolveRoute = function () {
      return { resolved: { usable: true, why: '' } };
    };
    const identity = async function (kind, value) {
      route.application = kind === 'access_token' ? 'rps-client'
        : 'rps-route';
      const got = await proxy.identity({ route: 'r', evidence: { kind: kind,
        value: value } }, 'rps-pep', { name: 'rps-pep', proxy: '{}' }, at);
      return { status: got.status, claims: (got.body || {}).claims || {},
               text: JSON.stringify(got).slice(0, 300) };
    };
    const issued = require(ROOT + '/oauth-oidc/oauth2').issuerOf(at);
    const evidence = async function (name, sid) {
      return Buffer.from(await require(ROOT + '/saml/saml2')
        .buildSamlAssertionAsync(name, 'urn:rps:route', 5, Object.assign({
          issuer: issued }, sid ? { sessionIndex: sid } : {})), 'utf8')
        .toString('base64');
    };
    const gil = signIn('rps-gil');
    const proofs = [['access_token', await token('rps-gil')],
                    ['saml_assertion', await evidence('rps-gil', gil.id)],
                    ['ticket', 'rps-ticket']];
    const stock = pep.defaultDeps();
    stock.tickets.set(stock.digest('rps-ticket'), { pep: 'rps-pep',
      username: 'rps-gil', sub: gil.sub, at: 1,
      exp: Math.floor(Date.now() / 1000) + 100 });
    const alone = await evidence('rps-gil', '');
    for (const one of proofs.concat([['saml_assertion', alone]])) {
      r = await identity(one[0], one[1]);
      note(r.claims.sub === gil.sub && r.claims.username === 'rps-gil',
           '5. a route is told who a ' + one[0] + ' is about (the control)',
           r.text);
    }
    renamed('rps-gil', 'rps-gilbert');
    for (const one of proofs) {
      r = await identity(one[0], one[1]);
      note(r.claims.sub === gil.sub && r.claims.username === 'rps-gilbert',
           '5. and by the name they have now, of a ' + one[0], r.text);
      r = await unreadable(function () {
        return identity(one[0], one[1]);
      });
      note(r.status === LATER, '5. and to ask again while they cannot be ' +
           'read, of a ' + one[0], r.text);
    }
    r = await unreadable(function () {
      return identity('saml_assertion', alone);
    });
    note(r.status === LATER, '5. an assertion of no session is asked for ' +
         'again while its name cannot be read', r.text);
    r = await identity('saml_assertion', alone);
    note(r.status === HttpStatus.FORBIDDEN,
         '5. an assertion of no session is not about ' +
         'whoever has its person\'s old name', r.text);
    directory.deletePerson(directory.objectFor('rps-gilbert').entry.dn);
    r = await door('session', { sid: gil.id });
    note(r.status === HttpStatus.OK && r.body.live === false,
         '5. a deleted person\'s ' +
         'session is not live', r.text);

    // --- 6. WS-Trust.
    const WSSE = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-' +
      'wssecurity-secext-1.0.xsd';
    const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
    const rst = async function (credential) {
      const res = await fetch(at + '/sts', { method: 'POST',
        headers: { 'content-type': 'application/soap+xml; charset=utf-8' },
        body: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-' +
          'envelope"><s:Header><o:Security xmlns:o="' + WSSE + '">' +
          credential + '</o:Security></s:Header><s:Body><t:' +
          'RequestSecurityToken xmlns:t="' + WST + '"><t:RequestType>' + WST +
          '/Issue</t:RequestType></t:RequestSecurityToken></s:Body>' +
          '</s:Envelope>' });
      const text = await res.text();
      const m = /<saml:Assertion[\s\S]*<\/saml:Assertion>/.exec(text);
      return { status: res.status, assertion: m ? m[0] : '',
               text: res.status + ' ' + text.slice(0, 700) };
    };
    signIn('rps-hal');
    const first = await rst('<o:UsernameToken><o:Username>rps-hal' +
      '</o:Username><o:Password>x</o:Password></o:UsernameToken>');
    r = await rst(first.assertion);
    note(first.assertion && r.assertion, '6. an assertion of the token ' +
         'service is taken as its person\'s (the control)', r.text);
    const renew = async function (assertion) {
      const res = await fetch(at + '/sts', { method: 'POST',
        headers: { 'content-type': 'application/soap+xml; charset=utf-8' },
        body: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-' +
          'envelope"><s:Body><t:RequestSecurityToken xmlns:t="' + WST +
          '"><t:RequestType>' + WST + '/Renew</t:RequestType>' +
          '<t:RenewTarget>' + assertion + '</t:RenewTarget></t:' +
          'RequestSecurityToken></s:Body></s:Envelope>' });
      const text = await res.text();
      return { status: res.status, issued: /<saml:Assertion/.test(text),
               text: res.status + ' ' + text.slice(0, 500) };
    };
    r = await renew(first.assertion);
    note(r.status === HttpStatus.OK && r.issued, '6. and renewed by whoever ' +
         'has it (the control)', r.text);
    // Issued where nothing said whose it is.
    const about = require(ROOT + '/saml/assertion_subject');
    const stamp = about.stamp;
    about.stamp = function (id) {
      return id;
    };
    const unsaid = await rst('<o:UsernameToken><o:Username>rps-hal' +
      '</o:Username><o:Password>x</o:Password></o:UsernameToken>');
    about.stamp = stamp;
    r = await rst(unsaid.assertion);
    note(unsaid.assertion && !r.assertion, '6. one that does not say whose ' +
         'it is, is not taken', r.text);
    helpers.subjectForNameOrThrow = function () {
      throw new Error('the directory cannot be read');
    };
    r = await rst('<o:UsernameToken><o:Username>rps-hal' +
      '</o:Username><o:Password>x</o:Password></o:UsernameToken>');
    helpers.subjectForNameOrThrow = subjectLookup;
    note(!r.assertion, '6. and none is issued while its person cannot be ' +
         'read', r.text);
    renamed('rps-hal', 'rps-harold');
    r = await rst(first.assertion);
    note(!r.assertion && r.status !== HttpStatus.OK,
         '6. and not as that of whoever ' +
         'has their old name', r.text);
    r = await renew(first.assertion);
    note(r.status !== HttpStatus.OK && !r.issued, '6. nor renewed as one',
         r.text);
    // --- 7. A party's queries, authenticated as it is in product.
    const mode = require(ROOT + '/common/mode');
    const open = mode.opensTestControls;
    const soapCaller = require(ROOT + '/saml/request_signature');
    const calls = soapCaller.authenticateSoapCaller;
    require(ROOT + '/saml/saml2_sso').Saml2Sso.prototype
      .authenticateQueryCaller = function () {
        return { refuse: false };
      };
    const party = 'urn:rps:query';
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
      held.saml2ServiceProviders = { [party]: { acs: 'https://rps.example/a',
        idpEntityId: 'urn:x', at: Date.now(), nameId: nameId,
        nameIdFormat: '' } };
      held.saml11RelyingParties = { [party]: { nameId: nameId,
        at: Date.now() } };
      authn.noteSessionChanged(held);
    };
    const KINDS = ['saml2', 'AttributeQuery', 'AuthenticationQuery'];
    const jan = signIn('rps-jan');
    known(jan.id, 'rps-jan');
    for (const kind of KINDS) {
      r = await query(kind, 'rps-jan');
      note(/Success/.test(r) && />rps-jan</.test(r), '7. ' + kind + ' is ' +
           'answered about its person (the control)', r.slice(0, 900));
    }
    renamed('rps-jan', 'rps-janet');
    signIn('rps-jan');
    for (const kind of KINDS) {
      r = await unreadable(function () {
        return query(kind, 'rps-jan');
      });
      note(/Responder/.test(r) && !/Assertion /.test(r), '7. ' + kind +
           ' is asked for again while they cannot be read', r.slice(0, 700));
      r = await query(kind, 'rps-jan');
      // The NameID stays the one the party was given in SAML 2.0.
      const own = kind === 'saml2' ? r.replace(/<[a-z0-9:]*NameID[^>]*>[^<]*/g,
                                               '') : r;
      note(/Success/.test(r) && />rps-janet</.test(r) &&
           !/>rps-jan</.test(own), '7. and ' + kind + ' about them by the ' +
           'name they have now, and nobody else', r.slice(0, 1500));
    }
    // Somebody else's sign-in, under the name they had before.
    const earlier = authn.sessionById(signIn('rps-kim').id);
    const later = Math.floor(Date.now() / 1000) + 1000;
    earlier.authTime = later;
    (earlier.events || []).forEach(function (one) {
      one.at = later;
    });
    authn.noteSessionChanged(earlier);
    renamed('rps-kim', 'rps-kimberly');
    known(signIn('rps-kim').id, 'rps-kim');
    r = await query('AuthenticationQuery', 'rps-kim');
    const instant = /AuthenticationInstant="([^"]+)"/.exec(r);
    note(instant && Date.parse(instant[1]) < Date.now() + 60000, '7. an ' +
         'AuthenticationQuery tells of its person\'s own sign-in',
         r.slice(0, 900));
    directory.deletePerson(directory.objectFor('rps-janet').entry.dn);
    for (const kind of KINDS) {
      r = await query(kind, 'rps-jan');
      note(!/Assertion /.test(r) && !/Success/.test(r), '7. and ' + kind +
           ' about nobody once they are gone', r.slice(0, 700));
    }
    server.close();
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    process.stdout.write('\n' + process.env.RPS_MARK +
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
        RPS_ROOT: path.join(__dirname, '..'), RPS_MARK: MARK,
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
  name: 'renamed_person_sessions',
  describe: 'a sign-on session and what is read from one are a person\'s, ' +
            'whatever they are called now and whoever has their old name',
  run: run
};

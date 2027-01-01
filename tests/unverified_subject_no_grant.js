// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/unverified_subject_no_grant.js
//
// ===========================================================================
// NO IDENTITY ASSERTION AND NO JWT AUTHORIZATION GRANT IS ISSUED ABOUT A
// PERSON WHO WAS NEVER VERIFIED HERE.
//
// In a CHILD PROCESS (it switches `global.mode`), at a real token endpoint,
// for an ordinary client, a pairwise one and an agent's:
//   1. what development answers an exchange of a token from elsewhere with is
//      refused as the subject of an ID-JAG and of RFC 10092's grant: the
//      access token, the refresh token, what they are refreshed to and what
//      they are exchanged for;
//   2. each is `invalid_request`, recorded as STS-AGENT-1076 and nothing
//      else, signs nothing, asks no home cell, reads no actor, and leaves the
//      refresh token good;
//   3. the same with identity continuation and the actor profile on;
//   4. a token issued before is refused in product too;
//   5. a person who signed in here is issued each, as before, in every form;
//   6. what WS-Trust issues about whoever a token from elsewhere names is
//      refused too, with what it is exchanged for;
//   7. nothing about them reaches a realm in PRODUCT that trusts this one,
//      from any type of subject token and in either form, and a verified
//      person's still does.
// Over HTTP: section N of `tests/protocol/sts_token_exchange_response.js`.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'unverified_subject_no_grant',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.USG_ROOT;
  const HttpStatus = require(ROOT + '/common/http_status');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  const b64u = function (o) {
    return Buffer.from(JSON.stringify(o)).toString('base64url');
  };
  const claimsOf = function (jwt) {
    return JSON.parse(Buffer.from(String(jwt || '.e30').split('.')[1],
                                  'base64url').toString('utf8'));
  };
  (async function () {
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const helpers = require(ROOT + '/common/helpers');
    const realms = require(ROOT + '/common/realms');
    const audit = require(ROOT + '/common/audit');
    const agents = require(ROOT + '/common/agents');
    const applications = require(ROOT + '/common/applications');
    const cells = require(ROOT + '/common/cell_sessions');
    const actors = require(ROOT + '/oauth-oidc/actor_profile');
    const directory = require(ROOT + '/ldap/ldap_server');
    const server = require('http').createServer(
      require(ROOT + '/common/app'));
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const base = 'http://127.0.0.1:' + server.address().port;
    // A platform's issuer is an https URL, so this service is named by one.
    config.setOverride('global.publicBaseUrl', 'https://sts.usg.example');
    const T = 'urn:ietf:params:oauth:token-type:';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const SECRET = 'usg-confidential-secret-0123456789abcdef';
    const OTHER = 'https://as.usg.example';
    const AGENT_API = 'https://agent.usg.example';
    const RESOURCE = base + '/resource';

    const post = async function (client, form) {
      const r = await fetch(base + '/oauth2/token', { method: 'POST',
        body: new URLSearchParams(Object.assign({ client_id: client,
          client_secret: SECRET }, form)) });
      const text = await r.text();
      return { status: r.status, text: text, json: JSON.parse(text) };
    };
    const exchange = function (client, token, type, extra) {
      return post(client, Object.assign({ grant_type: EXCHANGE,
        subject_token: token, subject_token_type: T + type }, extra || {}));
    };
    // What another server is to be told, in each of the two forms.
    const grantFor = function (client, token, type, form, extra) {
      return exchange(client, token, type, Object.assign({ audience: OTHER,
        requested_token_type: T + form }, extra || {}));
    };
    const clientOf = function (id, fields) {
      const made = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: Object.assign({
          oauthClientId: id, oauthClientSecret: SECRET,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://' + id + '.example/cb'],
          oauthAllowedScope: ['openid', 'profile', 'usg.read'],
          oauthGlobalConsent: ['openid', 'profile', 'usg.read'],
          oauthIdentityAssertionAudience: [OTHER],
          oauthGrantType: ['password', 'refresh_token', EXCHANGE] },
        fields || {}) });
      note(made && made.ok, 'precondition: ' + id, JSON.stringify(made));
    };
    clientOf('usg-client');
    clientOf('usg-pairwise', { oauthSubjectType: 'pairwise' });
    clientOf('usg-agent', { oauthAudience: [AGENT_API] });
    directory.createUser('usg-alice', { invent: false });
    const alice = helpers.subjectForName('usg-alice');
    config.setOverride('oauth2.consentRequired', false);
    // Reading needs nobody's approval, one request at a time.
    config.setOverride('agents.operationClasses', ['read=read',
      'usg.read=read']);
    // A pairwise client's person is named as another client knows them.
    const servers = require(ROOT + '/oauth-oidc/authorization_servers');
    const told = [servers.create({ id: 'default', label: 'own' }),
      servers.setMember('default', 'identity_assertion_targets',
        [{ issuer: OTHER, relyingParty: 'usg-pairwise' }])];
    note(told.every(function (one) { return one.ok; }),
         'precondition: who the other server is', JSON.stringify(told));

    // The third is an agent's, and Alice delegated to it.
    const agentOf = function (client, scopes, audiences) {
      const agent = agents.act('create', { owner: 'usg-alice',
        sponsor: 'usg-alice', purpose: 'usg' }, 'usg').agent.id;
      const dn = directory.locateEntry('usg-alice').stored.dn;
      return [agents.act('activate', { id: agent }, 'usg'),
        agents.act('issueCredential', { id: agent, kind: 'oauth-client',
          ref: client }, 'usg'),
        require(ROOT + '/common/agent_hosts').create({ administrator: true,
          name: 'usg', realm: 'example' }, { displayName: 'usg host',
          owners: [dn], clientId: client }),
        require(ROOT + '/common/agent_delegations').grant({ delegator: dn,
          delegate: 'urn:uuid:' + agent, sponsor: dn, scopes: scopes,
          heldScopes: scopes, audiences: audiences, resources: audiences,
          operations: ['read'], approval: 'none',
          expiresAt: '2099-01-01T00:00:00Z' })];
    };
    const ready = agentOf('usg-agent', ['openid', 'usg.read'],
                          [OTHER, RESOURCE, AGENT_API]);
    note(ready.every(function (one) { return one && one.ok === true; }),
         'precondition: the agent', JSON.stringify(ready.filter(
           function (one) { return !one || one.ok !== true; }))
           .slice(0, 600));

    const refusals = function () {
      return audit.list().filter(function (one) {
        return one.errorCode;
      }).map(function (one) { return one.errorCode; });
    };
    const tokens = realms.handleFor('admin_stats.tokens')
      .partition(realms.DEFAULT_ID);
    const asked = { home: 0, actor: 0 };
    const confirm = cells.confirmSubject;
    cells.confirmSubject = function () {
      asked.home += 1;
      return confirm.apply(this, arguments);
    };
    const credential = actors.credential;
    actors.credential = function () {
      asked.actor += 1;
      return credential.apply(this, arguments);
    };
    const refused = async function (what, client, token, type, form, extra) {
      const rows = tokens.size;
      const before = refusals();
      const seen = function (list) {
        return list.filter(function (one) {
          return one === 'STS-AGENT-1076';
        }).length;
      };
      const count = Object.assign({}, asked);
      const r = await grantFor(client, token, type, form, extra);
      const codes = refusals();
      const fresh = codes.length === before.length + 1 &&
        seen(codes) === seen(before) + 1;
      note(r.status === HttpStatus.BAD_REQUEST &&
           r.json.error === 'invalid_request' && !r.json.access_token &&
           /never verified/.test(r.json.error_description) &&
           r.text.indexOf('STS-') < 0 && fresh, what + ': refused, and ' +
           'recorded once', r.status + ' ' + r.text.slice(0, 300) + ' ' +
           (codes.length - before.length));
      note(tokens.size === rows && asked.home === count.home &&
           asked.actor === count.actor, what + ': nothing signed, and ' +
           'nobody else asked', JSON.stringify([rows, tokens.size, count,
             asked]));
    };

    const PEOPLE = [['by subject', { sub: alice }],
      ['by name beside another subject', { sub: 'usg-ext',
        username: 'usg-alice' }]];
    const kept = {};
    for (const client of ['usg-client', 'usg-pairwise', 'usg-agent']) {
      for (const [how, claims] of PEOPLE) {
        const n = client + ', ' + how;
        const elsewhere = b64u({ alg: 'none', typ: 'JWT' }) + '.' +
          b64u(Object.assign({ iss: 'https://elsewhere.example',
            scope: 'openid usg.read',
            exp: Math.floor(Date.now() / 1000) + 600 }, claims)) + '.';
        // An agent's client presents no token from elsewhere. It is called
        // with one that another client was issued for it.
        // Its delegation is for a scope and an API, which it names.
        const asks = client !== 'usg-agent' ? {}
          : { audience: AGENT_API, scope: 'usg.read' };
        const sent = client !== 'usg-agent' ? null : await exchange(
          'usg-client', elsewhere, 'access_token', asks);
        if (sent) {
          await refused('1. ' + n + ': jwt from the token it was called with',
                        client, sent.json.access_token, 'access_token',
                        'jwt');
        }
        const first = await exchange(client, sent ? sent.json.access_token
          : elsewhere, 'access_token', Object.assign({
          requested_token_type: T + 'refresh_token' }, asks));
        note(first.status === HttpStatus.OK &&
             claimsOf(first.json.access_token).sts_unverified_subject === true,
             '1. ' + n + ': development answers the exchange',
             first.text.slice(0, 300));
        const again = await post(client, { grant_type: 'refresh_token',
          refresh_token: first.json.refresh_token });
        const onward = await exchange(client, first.json.access_token,
          'access_token', Object.assign({
            requested_token_type: T + 'refresh_token' }, asks));
        const refresh = again.json.refresh_token || first.json.refresh_token;
        for (const [what, token, type, forms] of [
          ['the access token', first.json.access_token, 'access_token',
            ['jwt']],
          ['a refreshed access token', again.json.access_token,
            'access_token', ['jwt']],
          ['the refresh token', refresh, 'refresh_token', ['id-jag', 'jwt']],
          ['what it was exchanged for', onward.json.access_token,
            'access_token', ['jwt']],
          ['the refresh token of that', onward.json.refresh_token,
            'refresh_token', ['id-jag', 'jwt']]]) {
          for (const form of forms) {
            await refused('1. ' + n + ': ' + form + ' from ' + what, client,
                          token, type, form);
          }
        }
        for (const key of ['oauth2.identityContinuation',
          'oauth2.actorProfile']) {
          config.setOverride(key, true);
        }
        await refused('3. ' + n + ': with both profiles on', client, refresh,
                      'refresh_token', 'id-jag', { actor_token:
                        first.json.access_token, actor_token_type:
                        T + 'access_token' });
        config.clearOverride('oauth2.identityContinuation');
        config.clearOverride('oauth2.actorProfile');
        const still = await post(client, { grant_type: 'refresh_token',
          refresh_token: refresh });
        note(still.status === HttpStatus.OK, '2. ' + n + ': and the ' +
             'refresh token is still good', still.text.slice(0, 200));
        kept[client] = still.json.refresh_token || refresh;
      }
    }

    // What WS-Trust issues about whoever a token from elsewhere names.
    const wsTrust = async function (token, type) {
      const trust = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
      const r = await fetch(base + '/sts', { method: 'POST',
        headers: { 'content-type': 'application/soap+xml' },
        body: '<s:Envelope xmlns:s="http://www.w3.org/2003/05/' +
          'soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/' +
          '01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><s:Header>' +
          '<wsse:Security><wsse:UsernameToken><wsse:Username>usg-client' +
          '</wsse:Username><wsse:Password>' + SECRET + '</wsse:Password>' +
          '</wsse:UsernameToken></wsse:Security></s:Header><s:Body>' +
          '<wst:RequestSecurityToken xmlns:wst="' + trust + '">' +
          '<wst:RequestType>' + trust + '/Issue</wst:RequestType>' +
          '<wst:TokenType>' + type + '</wst:TokenType><wsp:AppliesTo ' +
          'xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy">' +
          '<wsa:EndpointReference xmlns:wsa="http://www.w3.org/2005/08/' +
          'addressing"><wsa:Address>https://usg-client.example' +
          '</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>' +
          '<wst:OnBehalfOf><wsse:BinarySecurityToken ValueType="' + T +
          'jwt">' + token + '</wsse:BinarySecurityToken></wst:OnBehalfOf>' +
          '</wst:RequestSecurityToken></s:Body></s:Envelope>' });
      const text = await r.text();
      return (/<saml:Assertion[\s\S]*<\/saml:Assertion>/.exec(text) ||
        /BinarySecurityToken[^>]*>([^<]+)</.exec(text) || []).pop() || '';
    };
    const stated = b64u({ alg: 'none', typ: 'JWT' }) + '.' + b64u({
      iss: 'https://elsewhere.example', sub: alice, scope: 'openid',
      exp: Math.floor(Date.now() / 1000) + 600 }) + '.';
    const signed = await wsTrust(stated, T + 'jwt');
    note(claimsOf(signed).sub === alice, '6. WS-Trust answers with a JWT',
         signed.slice(0, 300));
    await refused('6. usg-client: jwt from a WS-Trust JWT', 'usg-client',
                  signed, 'access_token', 'jwt');
    const traded = await exchange('usg-client', signed, 'jwt', {
      requested_token_type: T + 'refresh_token' });
    await refused('6. usg-client: jwt from what that is exchanged for',
                  'usg-client', traded.json.access_token, 'access_token',
                  'jwt');
    await refused('6. usg-client: id-jag from its refresh token',
                  'usg-client', traded.json.refresh_token, 'refresh_token',
                  'id-jag');
    const assertion = await wsTrust(stated, 'http://docs.oasis-open.org/wss/' +
      'oasis-wss-saml-token-profile-1.1#SAMLV2.0');
    const fromSaml = await grantFor('usg-client',
      Buffer.from(assertion).toString('base64url'), 'saml2', 'id-jag');
    note(/^<saml:Assertion/.test(assertion) && fromSaml.status ===
         HttpStatus.BAD_REQUEST && !fromSaml.json.access_token, '6. nor an ' +
         'id-jag from its assertion', fromSaml.text);

    // Whoever signed in here, by every client and in every form.
    const verified = async function (n, client) {
      const own = await post(client, { grant_type: 'password',
        username: 'usg-alice', password: 'anything', scope: 'openid' });
      const more = await exchange(client, own.json.access_token,
        'access_token', { requested_token_type: T + 'refresh_token' });
      for (const [type, token, form] of [
        ['id_token', own.json.id_token, 'id-jag'],
        ['access_token', own.json.access_token, 'jwt'],
        ['refresh_token', more.json.refresh_token, 'id-jag'],
        ['refresh_token', more.json.refresh_token, 'jwt'],
        ['access_token', more.json.access_token, 'jwt']]) {
        // A pairwise client's ID Token says nobody another server knows.
        if (client === 'usg-pairwise' && type === 'id_token') {
          continue;
        }
        const r = await grantFor(client, token, type, form);
        const claims = claimsOf(r.json.access_token);
        note(r.status === HttpStatus.OK && claims.aud === OTHER &&
             !!claims.sub && claims.client_id === client &&
             !('sts_unverified_subject' in claims), n + client + ': ' +
             form + ' from their ' + type, r.text.slice(0, 300) +
             ' own ' + own.text.slice(0, 200));
      }
    };
    await verified('5. ', 'usg-client');
    await verified('5. ', 'usg-pairwise');

    // --- 7. A product realm that trusts this one -----------------------------
    const issuerOf = async function (realm) {
      return (await (await fetch(base + realm +
        '/.well-known/openid-configuration')).json());
    };
    const RECEIVER = '/realm/usg-b';
    const here = await issuerOf('');
    // A registered key set holds at most 32 keys.
    const jwks = { keys: (await (await fetch(base +
      new URL(here.jwks_uri).pathname)).json()).keys.filter(
      function (key) { return key.kty === 'EC' || key.kty === 'RSA'; }) };
    const made = realms.create({ id: 'usg-b', name: 'usg-b',
                                 description: 'trusts the first' });
    const there = (await issuerOf(RECEIVER)).issuer;
    const RAS = there + '/usgras';
    const federation = require(ROOT + '/federation/federation');
    const links = require(ROOT + '/federation/federation_links');
    const setup = [servers.setMember('default', 'identity_assertion_targets',
      [{ issuer: OTHER, relyingParty: 'usg-pairwise' },
       { issuer: there, audienceSubject: 'uid' }])];
    clientOf('usg-sender', { oauthIdentityAssertionAudience: [there, RAS] });
    clientOf('usg-worker', { oauthIdentityAssertionAudience: [there, RAS] });
    let local = '';
    realms.run(realms.get('usg-b'), function () {
      directory.createUser('usg-alice', { invent: false });
      local = helpers.subjectForName('usg-alice');
      clientOf('usg-sender', { oauthGrantType: [
        'urn:ietf:params:oauth:grant-type:jwt-bearer'],
      oauthAssertionIssuer: [here.issuer],
      oauthAssertionJwks: JSON.stringify(jwks) });
      clientOf('usg-worker', { oauthGrantType: [
        'urn:ietf:params:oauth:grant-type:jwt-bearer'] });
      setup.push(servers.create({ id: 'usgras', label: 'usgras' }));
      setup.push(servers.setMember('usgras', 'resource_authorization', {
          issuers: [{ issuer: here.issuer, federation: 'usg-fed' }],
          policy: { scopes: ['openid', 'profile'] } }),
        federation.create({ fedId: 'usg-fed', fedRole: 'service-provider',
          fedProtocol: 'oidc', fedPeer: here.issuer }),
        require(ROOT + '/common/agent_platforms').act('register', {
          name: 'usg', profile: 'id-jag', issuer: here.issuer,
          jwks: JSON.stringify(jwks), federation: 'usg-fed',
          scopes: ['openid'], audiences: [RAS] }, 'usg'),
        federation.writeFederationLink('usg-alice', links.linkValue('usg-fed',
          here.issuer, alice), true));
      clientOf('usg-api', { oauthAudience: [RAS],
        oauthResourceAuthorizationServer: ['usgras'] });
      // An identity assertion is redeemed by an agent's client.
      agentOf('usg-worker', ['openid'], [RAS]).forEach(function (one) {
        setup.push(one);
      });
      for (const [key, value] of [['global.mode', 'product'],
        ['oauth2.requirePublicKeyClientAuthentication', false],
        ['oauth2.accessTokenRequireSenderConstraint', false],
        ['oauth2.identityAssertionBinding', 'optional'],
        ['agents.operationClasses', ['openid=read', 'read=read']],
        ['oauth2.consentRequired', false]]) {
        config.setOverride(key, value);
      }
    });
    note(made.ok && setup.every(function (one) {
      return one === true || (one && one.ok);
    }), 'precondition: the product realm', JSON.stringify(setup.filter(
      function (one) { return !one || !one.ok; })).slice(0, 900));
    // The product realm binds what it answers to a key, so each request
    // proves one (RFC 9449).
    const nodeCrypto = require('crypto');
    const key = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const proof = function (at) {
      const input = b64u({ typ: 'dpop+jwt', alg: 'ES256',
                           jwk: key.publicKey.export({ format: 'jwk' }) }) +
        '.' + b64u({ jti: nodeCrypto.randomUUID(), htm: 'POST',
                     htu: base + RECEIVER + at +
                       '/oauth2/token',
                     iat: Math.floor(Date.now() / 1000) });
      return input + '.' + nodeCrypto.sign('sha256', Buffer.from(input),
        { key: key.privateKey, dsaEncoding: 'ieee-p1363' })
        .toString('base64url');
    };
    const redeem = async function (client, assertion, at) {
      const r = await fetch(base + RECEIVER + at + '/oauth2/token', {
        method: 'POST', headers: { DPoP: proof(at) },
        body: new URLSearchParams({ client_id: client,
          client_secret: SECRET, scope: 'openid', assertion: assertion,
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer' }) });
      const text = await r.text();
      return { status: r.status, text: text + (r.ok ? ''
        : ' ' + JSON.stringify(realms.run(realms.get('usg-b'), function () {
          return audit.list().slice(0, 2);
        }))), json: JSON.parse(text) };
    };
    const bySecret = { grant_type: 'password', username: 'usg-alice',
                       password: 'anything', scope: 'openid' };
    const SAML1 = await wsTrust(stated, 'http://docs.oasis-open.org/wss/' +
      'oasis-wss-saml-token-profile-1.1#SAMLV1.1');
    const encoded = function (xml) {
      return Buffer.from(xml).toString('base64url');
    };
    const accepted = [];
    for (const [client, form, audience, at] of [
      ['usg-worker', 'id-jag', RAS, '/usgras'],
      ['usg-sender', 'jwt', there, '']]) {
      const withRefresh = async function (token, type) {
        return (await exchange(client, token, type, {
          requested_token_type: T + 'refresh_token' })).json;
      };
      const signedIn = (await post(client, bySecret)).json;
      const more = await withRefresh(signedIn.access_token, 'access_token');
      const first = await withRefresh(stated, 'access_token');
      const signedOn = await withRefresh(signed, 'jwt');
      note([signedIn.id_token, more.refresh_token, first.refresh_token,
            signedOn.refresh_token].every(Boolean),
           '7. ' + client + ' holds each token it offers');
      // `true` where it is about whoever signed in here.
      const SUBJECTS = [
        ['their ID Token', signedIn.id_token, 'id_token', true],
        ['their access token', signedIn.access_token, 'access_token', true],
        ['their refresh token', more.refresh_token, 'refresh_token', true],
        ['the token from elsewhere', stated, 'access_token'],
        ['it, as a jwt', stated, 'jwt'],
        ['it, as an ID Token', stated, 'id_token'],
        ['the access token issued from it', first.access_token,
         'access_token'],
        ['the refresh token issued from it', first.refresh_token,
         'refresh_token'],
        ['a WS-Trust JWT', signed, 'access_token'],
        ['a WS-Trust JWT, as a jwt', signed, 'jwt'],
        ['a WS-Trust JWT, as an ID Token', signed, 'id_token'],
        ['what that is exchanged for', signedOn.access_token,
         'access_token'],
        ['its refresh token', signedOn.refresh_token, 'refresh_token'],
        ['a WS-Trust SAML 2.0 assertion', encoded(assertion), 'saml2'],
        ['a WS-Trust SAML 1.1 assertion', encoded(SAML1), 'saml1']];
      for (const [what, token, type, verifiedHere] of SUBJECTS) {
        const sent = await exchange(client, token, type, {
          audience: audience, requested_token_type: T + form });
        const got = sent.status === HttpStatus.OK
          ? await redeem(client, sent.json.access_token, at) : null;
        const n = '7. ' + what + ', as ' + form + ': ';
        if (got && got.status === HttpStatus.OK) {
          accepted.push(verifiedHere ? form : 'nobody verified');
          note(verifiedHere && claimsOf(got.json.access_token).sub === local,
               n + 'the product realm answers about its own person',
               got.text.slice(0, 500));
        } else {
          note(verifiedHere ? sent.status !== HttpStatus.OK
            : sent.status === HttpStatus.BAD_REQUEST && !sent.json.access_token,
               n + 'nothing is issued to take there', sent.text.slice(0, 300) +
               ' ' + (got && got.text.slice(0, 900)));
        }
      }
    }
    note(accepted.indexOf('id-jag') >= 0 && accepted.indexOf('jwt') >= 0,
         '7. a verified person\'s reach it, in both forms',
         JSON.stringify(accepted));

    config.setOverride('global.mode', 'product');
    config.setOverride('oauth2.requirePublicKeyClientAuthentication', false);
    config.setOverride('oauth2.accessTokenRequireSenderConstraint', false);
    config.setOverride('oauth2.identityAssertionBinding', 'optional');
    for (const client of Object.keys(kept)) {
      await refused('4. product, ' + client + ': a refresh token issued ' +
                    'before', client, kept[client], 'refresh_token',
                    'id-jag');
    }
  })().catch(function (e) {
    note(false, 'the child ran to its end', (e && e.stack) || e);
  }).then(function () {
    require('fs').writeFileSync(process.env.USG_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'usg-'));
  const out = path.join(dir, 'out.json');
  const env = Object.assign({}, process.env, { USG_ROOT: ROOT, USG_OUT: out,
    LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal', STS_HTTPS: 'false' });
  delete env.CONFIG_FILE;
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], { cwd: ROOT, env: env,
      encoding: 'utf8', timeout: 240000, maxBuffer: 1 << 28 });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // It died before it reported; the count below says so.
    findings = [];
  }
  fs.rmSync(dir, { recursive: true, force: true });
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 175, 'every assertion ran', findings.length +
          ' ' + String(result.stderr || '').slice(-1500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unverified_subject_no_grant',
  describe: 'no identity assertion and no JWT authorization grant about a ' +
            'person who was never verified here',
  run: run
};

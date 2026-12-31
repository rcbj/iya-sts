// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_grant_doors.js
//
// ===========================================================================
// NO GRANT ISSUES WHAT AN AGENT CONTROL REFUSED (#3028).
//
// A child process runs the whole protocol stack on an http listener of its
// own, and every token here is asked for over HTTP. Only the fixtures (the
// person, the agent, its host, its delegation) are written in process.
//
// 1. RFC 7523 and RFC 7522 assertions are about a person: one that names an
//    agent of this realm is refused, wherever it names it, and so is any that
//    an agent's own client presents, delegation or not. One that declares
//    itself a workload grant or an identity assertion is refused, because no
//    platform is registered. The same at an RFC 8693 exchange, for both
//    tokens. An assertion cannot state a delegation. An ordinary client is
//    unchanged.
// 2. RFC 8693: a delegation that requires an approval refuses an access
//    token without one. A workload grant is never issued. An identity
//    assertion is issued from a refresh token, and not from an access
//    token, and only for an authorization server the realm knows and the
//    client is allowed to ask for: one of the realm's own Resource
//    Authorization Servers that trusts its issuer, or an outside one the
//    client's oauthIdentityAssertionAudience declares. Anything else, a
//    list in one value included, is refused invalid_target, signs nothing
//    and records its code without sending it.
// 3. A refresh token from an agent's exchange renews with the delegation's
//    claims, never wider, and not once the delegation is revoked.
//    An agent acting for an agent is issued on the delegation between them,
//    made under the one the token it presents names, and not once that is
//    revoked.
// 4. A client credential suspended on its agent is refused at the token
//    endpoint, the authorization endpoint, PAR, device authorization, CIBA
//    and introspection. Revoking a token stays possible.
// 5. A PERSON'S GRANT TO AN AGENT'S OWN CLIENT, by authorization code,
//    device code and CIBA, polled or pushed: signing in and consenting is
//    no delegation, so the person is stopped before they are asked, and
//    what they approved gets nothing once the delegation is gone, spending
//    no device code or CIBA request. With one it is what an exchange would have issued, and
//    its refresh stops with the delegation. No token comes from the
//    authorization endpoint, and a password or an ordinary client's
//    refresh token gets the agent nothing. An agent HOST's client is no
//    agent's, and is served. An agent's own token is nobody's subject token.
// ===========================================================================

// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'agent_grant_doors',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT_DIR = process.env.AGD_ROOT;
  const OUT = process.env.AGD_OUT;
  const http = require('http');
  const nodeCrypto = require('crypto');
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  let port = 0;
  function send(method, where, form, accept) {
    return new Promise(function (resolve, reject) {
      const body = new URLSearchParams(form || {}).toString();
      const req = http.request({ host: '127.0.0.1', port: port,
        path: where, method: method,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded',
                   Accept: accept || 'application/json',
                   'Content-Length': Buffer.byteLength(body) } },
      function (res) {
        let text = '';
        res.on('data', function (d) {
          text += d;
        });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            // Not JSON; the finding reports the text.
            json = null;
          }
          resolve({ status: res.statusCode, text: text, json: json || {},
                    location: res.headers.location || '' });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  }
  const token = function (form) {
    return send('POST', '/oauth2/token', form);
  };
  const b64u = function (o) {
    return Buffer.from(JSON.stringify(o)).toString('base64url');
  };
  const claimsOf = function (r) {
    return r.json.access_token ? JSON.parse(Buffer.from(
      r.json.access_token.split('.')[1], 'base64url').toString()) : {};
  };
  const brief = function (r) {
    return r.status + ' ' + r.text.slice(0, 300) + ' ' +
      JSON.stringify(claimsOf(r));
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const agents = require(ROOT_DIR + '/common/agents');
    const delegations = require(ROOT_DIR + '/common/agent_delegations');
    const hosts = require(ROOT_DIR + '/common/agent_hosts');
    const stsCrypto = require(ROOT_DIR + '/common/crypto');
    const signer = require(ROOT_DIR + '/tests/protocol/saml_xmldsig.js');
    const audit = require(ROOT_DIR + '/common/audit');
    const realms = require(ROOT_DIR + '/common/realms');
    const config = require(ROOT_DIR + '/common/config');
    const chain = require(ROOT_DIR +
      '/tests/protocol/token_exchange_chain_kit.js');
    config.setOverride('oauth2.deviceAuthorization', 'true');
    config.setOverride('oauth2.ciba', 'true');

    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    port = server.address().port;
    const TOKEN = 'http://127.0.0.1:' + port + '/oauth2/token';
    const stamp = Date.now().toString(36);
    const ALICE = 'agd-alice-' + stamp;
    const AUDIENCE = 'https://api.example/agd-' + stamp;
    const READ = 'agd.read';
    const WRITE = 'agd.write';
    const JWT_ISS = 'urn:test:agd-jwt-' + stamp;
    const SAML_ISS = 'urn:test:agd-saml-' + stamp;
    const JWT_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
    const SAML_GRANT = 'urn:ietf:params:oauth:grant-type:saml2-bearer';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const TYPE = 'urn:ietf:params:oauth:token-type:';
    const pair = nodeCrypto.generateKeyPairSync('rsa',
                                                { modulusLength: 3072 });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
      { kid: 'agd-' + stamp, alg: 'RS256', use: 'sig' });
    const samlCert = stsCrypto.selfSignedRsaCertificate({
      commonName: 'agd saml issuer ' + stamp, bits: 3072 });

    const BOB = 'agd-bob-' + stamp;
    const personOf = function (name) {
      return ldap.createUser(name, { invent: false, attributes: {
        cn: name, givenName: 'A', sn: 'Doors',
        mail: name + '@example.test' } }).dn;
    };
    const dn = personOf(ALICE);
    const bobDn = personOf(BOB);
    const clientOf = function (name, more) {
      const id = 'agd-' + name + '-' + stamp;
      const made = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: {
          oauthClientId: [id],
          oauthClientSecret: 'secret-' + id,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://client.example/' + id],
          oauthAllowedScope: [READ, WRITE],
          oauthBackchannelTokenDeliveryMode: 'poll',
          oauthGrantType: [JWT_GRANT, SAML_GRANT, EXCHANGE, 'password',
            'refresh_token', 'client_credentials', 'authorization_code',
            'urn:ietf:params:oauth:grant-type:device_code',
            'urn:openid:params:grant-type:ciba'],
          ...more
        } });
      note(made.ok === true, 'fixture: the client ' + name,
        JSON.stringify(made.errors));
      return id;
    };
    // The one application that declares the assertion issuers.
    applications.createApplication({ identifier: 'agd-issuer-' + stamp,
      protocols: ['oauth2'], fields: {
        oauthClientId: ['agd-issuer-' + stamp],
        oauthJwks: JSON.stringify({ keys: [jwk] }),
        oauthAssertionIssuer: JWT_ISS,
        oauthSamlAssertionIssuer: SAML_ISS,
        oauthSamlAssertionSigningCertificate: samlCert.certPem } });
    applications.createApplication({ identifier: 'agd-tool-' + stamp,
      protocols: ['oauth2'], fields: { oauthClientId: ['agd-tool-' + stamp],
        oauthClientSecret: 'secret-agd-tool-' + stamp,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthAudience: [AUDIENCE] } });
    const agentOf = function (name, more) {
      const client = clientOf(name, more);
      const id = agents.act('create', { owner: ALICE, sponsor: ALICE,
        purpose: name + ' ' + stamp }, 'agd').agent.id;
      const ready = [agents.act('activate', { id: id }, 'agd'),
        agents.act('issueCredential', { id: id, kind: 'oauth-client',
          ref: client }, 'agd'),
        hosts.create({ administrator: true, name: 'agd', realm: 'example' },
          { displayName: 'host ' + name, owners: [dn], clientId: client })];
      note(ready.every(function (one) {
        return one.ok === true;
      }), 'fixture: the agent "' + name + '", its client and its host',
      JSON.stringify(ready).slice(0, 400));
      return { id: id, urn: 'urn:uuid:' + id, client: client };
    };
    const delegate = function (agent, extra) {
      const made = delegations.grant(Object.assign({ delegator: dn,
        delegate: agent.urn, sponsor: dn,
        scopes: [READ], heldScopes: [READ, WRITE], audiences: [AUDIENCE],
        resources: [AUDIENCE], operations: ['read'],
        expiresAt: '2099-01-01T00:00:00Z' }, extra || {}));
      note(made.ok === true, 'fixture: a delegation', JSON.stringify(made));
      return made.ok ? made.relationship.id : '';
    };
    const as = function (client, form) {
      return token(Object.assign({ client_id: client,
        client_secret: 'secret-' + client }, form));
    };
    const jwtFor = function (extra, header) {
      const head = b64u(Object.assign({ alg: 'RS256', typ: 'JWT',
                                        kid: jwk.kid }, header || {}));
      const now = Math.floor(Date.now() / 1000);
      const body = b64u(Object.assign({ iss: JWT_ISS, sub: ALICE,
        aud: TOKEN, iat: now, exp: now + 120, scope: READ + ' ' + WRITE,
        jti: nodeCrypto.randomBytes(12).toString('hex') }, extra || {}));
      return head + '.' + body + '.' + nodeCrypto.sign('sha256',
        Buffer.from(head + '.' + body), pair.privateKey)
        .toString('base64url');
    };
    const samlFor = function (attributes, subject) {
      return signer.b64u(signer.sign(signer.buildAssertion({
        issuer: SAML_ISS, subject: subject || ALICE, audience: TOKEN,
        recipient: TOKEN, attributes: attributes || {} }),
      samlCert.privateKeyPem, samlCert.certPem, {}));
    };
    const bearer = {
      'RFC 7523': function (client, claims) {
        return as(client, { grant_type: JWT_GRANT, resource: AUDIENCE,
          scope: READ + ' ' + WRITE, assertion: jwtFor(claims) });
      },
      'RFC 7522': function (client, attributes) {
        return as(client, { grant_type: SAML_GRANT, resource: AUDIENCE,
          scope: READ + ' ' + WRITE, assertion: samlFor(attributes) });
      }
    };
    const refusedAs = function (r, status, error) {
      return r.status === status && r.json.error === error &&
        !r.json.access_token && r.text.indexOf('STS-') < 0;
    };
    const coded = function (code) {
      return audit.list().filter(function (one) {
        return one.errorCode === code;
      }).length;
    };

    // --- 1. Assertions about a person.
    const plain = clientOf('plain');
    const bearerAgent = agentOf('bearer');
    for (const name of Object.keys(bearer)) {
      const ordinary = await bearer[name](plain, {
        sts_agent: bearerAgent.urn, relationshipId: 'invented',
        relationshipAncestors: 'invented' });
      note(ordinary.status === HttpStatus.OK && !!ordinary.json.refresh_token &&
        claimsOf(ordinary).sts_agent === undefined &&
        claimsOf(ordinary).relationshipId === undefined &&
        claimsOf(ordinary).relationshipAncestors === undefined,
      '1. ' + name + ': an ordinary client is issued a token, and no ' +
      'agent claim the assertion wrote', brief(ordinary));
    }
    delegate(bearerAgent);
    for (const name of Object.keys(bearer)) {
      const got = await bearer[name](bearerAgent.client);
      note(refusedAs(got, HttpStatus.BAD_REQUEST, 'invalid_grant'),
        '1. ' + name + ': an agent\'s client is refused, though ' +
        'the person delegated to it',
      brief(got));
    }
    note(coded('STS-AGENT-0602') === 2, '1. each is recorded under ' +
      'STS-AGENT-0602', coded('STS-AGENT-0602'));
    const present = function (assertion, client) {
      return as(client || plain, { grant_type: JWT_GRANT, resource: AUDIENCE,
        scope: READ, assertion: assertion });
    };
    const agentDn = 'cn=' + bearerAgent.id + ',ou=agents,' +
      dn.slice(dn.indexOf('dc='));
    const naming = {
      'its urn as the subject': { sub: bearerAgent.urn },
      'its urn in capitals': { sub: bearerAgent.urn.toUpperCase() },
      'its bare id': { sub: bearerAgent.id },
      'its distinguished name': { sub: agentDn },
      'its client': { sub: bearerAgent.client },
      'it as the actor': { act: { sub: bearerAgent.urn } },
      'it as a prior actor': { act: { sub: 'x',
        act: { sub: bearerAgent.urn } } }
    };
    for (const what of Object.keys(naming)) {
      const got = await present(jwtFor(naming[what]));
      note(refusedAs(got, 400, 'invalid_grant'), '1. an assertion naming ' +
        what + ' is refused', brief(got));
    }
    const samlNamed = await as(plain, { grant_type: SAML_GRANT,
      resource: AUDIENCE, scope: READ,
      assertion: samlFor({}, bearerAgent.urn) });
    note(refusedAs(samlNamed, 400, 'invalid_grant'), '1. and a SAML one',
      brief(samlNamed));
    note(coded('STS-AGENT-0601') === Object.keys(naming).length + 1,
      '1. each is recorded under STS-AGENT-0601', coded('STS-AGENT-0601'));
    const STRANGER = 'agd-stranger-' + stamp;
    await present(jwtFor({ sub: STRANGER }), bearerAgent.client);
    note(!ldap.locateEntry(STRANGER).stored,
      '1. a refused assertion creates nobody');
    const kinds = ['oauth-wag+jwt', 'oauth-id-jag+jwt',
      'application/oauth-wag+jwt', 'OAuth-ID-JAG+JWT'];
    for (const typ of kinds) {
      for (const client of [plain, bearerAgent.client]) {
        const got = await present(jwtFor({}, { typ: typ }), client);
        note(refusedAs(got, 400, 'invalid_grant'), '1. with no platform ' +
          'registered, a "' + typ + '" is refused to ' +
          (client === plain ? 'an ordinary client' : 'an agent\'s'),
        brief(got));
      }
    }
    note(coded('STS-AGENT-0600') === kinds.length * 2, '1. each is ' +
      'recorded under STS-AGENT-0600', coded('STS-AGENT-0600'));
    // Where a client has to be granted a permission, a platform's grant with
    // no client is decided by its registration, and nothing else is.
    const RIGHT = 'https://right-' + stamp + '.example/';
    applications.createApplication({ identifier: 'agd-right-' + stamp,
      protocols: ['oauth2'], fields: { oauthPermissionBaseUri: RIGHT,
        oauthAudience: [RIGHT],
        oauthPermission: ['go|Go'] } });
    config.setOverride('oauth2.delegatedPermissionsEnforced', 'true');
    const bare = function (typ, extra) {
      return token(Object.assign({ grant_type: JWT_GRANT,
        resource: RIGHT, scope: RIGHT + 'go',
        assertion: jwtFor({}, { typ: typ }) }, extra || {}));
    };
    const unnamed = await bare('oauth-wag+jwt');
    const usual = await bare('JWT');
    const byName = await bare('oauth-wag+jwt', { client_id: plain,
      client_secret: 'secret-' + plain });
    config.clearOverride('oauth2.delegatedPermissionsEnforced');
    note(refusedAs(unnamed, 400, 'invalid_grant') &&
      coded('STS-AGENT-0600') === kinds.length * 2 + 1,
    '1. a platform\'s grant with no client is held to its registration, ' +
      'and not to a client\'s permissions', brief(unnamed));
    note(refusedAs(byName, 400, 'invalid_scope') &&
      usual.json.error === 'invalid_scope',
    '1. one that names a client is held to that client\'s, and any other ' +
      'assertion to what it was', brief(byName) + ' ' + brief(usual));
    const claimed = await present(jwtFor({ typ: 'oauth-id-jag+jwt' }));
    note(claimed.status === HttpStatus.OK && !claimsOf(claimed).sts_agent,
      '1. a typ in the payload declares nothing', brief(claimed));

    // The same assertions as the tokens of an exchange.
    const alone = await as(plain, { grant_type: JWT_GRANT,
      resource: AUDIENCE, scope: READ, assertion: jwtFor() });
    const swap = function (extra, client) {
      return as(client || plain, Object.assign({ grant_type: EXCHANGE,
        subject_token: alone.json.access_token,
        subject_token_type: TYPE + 'access_token', resource: AUDIENCE,
        scope: READ }, extra));
    };
    const JWT_TYPE = TYPE + 'jwt';
    const forged = jwtFor({ sub: bearerAgent.urn }).split('.').slice(0, 2)
      .concat('AAAA').join('.');
    const outside = {
      'a subject_token naming an agent': { code: '0601', form: {
        subject_token: jwtFor({ sub: bearerAgent.urn }),
        subject_token_type: JWT_TYPE } },
      'one that does not verify': { code: '0601', form: {
        subject_token: forged } },
      'an actor_token naming an agent': { code: '0601', form: {
        actor_token: jwtFor({ sub: bearerAgent.urn }),
        actor_token_type: JWT_TYPE } },
      'a person\'s, from an agent\'s client': { code: '0602',
        client: bearerAgent.client, form: { subject_token: jwtFor(),
          subject_token_type: JWT_TYPE } },
      'a workload grant': { code: '0604', form: {
        subject_token: jwtFor({}, { typ: 'oauth-wag+jwt' }),
        subject_token_type: JWT_TYPE } },
      'an identity assertion as the actor': { code: '0604', form: {
        actor_token: jwtFor({}, { typ: 'oauth-id-jag+jwt' }),
        actor_token_type: JWT_TYPE } }
    };
    for (const what of Object.keys(outside)) {
      const one = outside[what];
      const earlier = coded('STS-AGENT-' + one.code);
      const got = await swap(one.form, one.client);
      note(refusedAs(got, 400, 'invalid_request') &&
        coded('STS-AGENT-' + one.code) === earlier + 1,
      '1. an exchange refuses ' + what + ' (STS-AGENT-' + one.code + ')',
      brief(got));
    }
    const person = await swap({ subject_token: jwtFor(),
      subject_token_type: JWT_TYPE });
    note(person.status === HttpStatus.OK,
      '1. and still takes a person\'s from an ' +
      'ordinary client', brief(person));

    // --- 2. A delegation that requires an approval nobody gave.
    // A token per agent: one exchanged by an agent is refused to another.
    const personToken = async function (name, by) {
      const through = by || plain;
      const redirectUri = 'https://client.example/' + through;
      const granted = await chain.authorizationCode(
        'http://127.0.0.1:' + port, { clientId: through,
          redirectUri: redirectUri, username: name || ALICE, password: 'x',
          scope: READ + ' ' + WRITE, extra: { resource: AUDIENCE } });
      const got = await as(through, { grant_type: 'authorization_code',
        code: granted.code, code_verifier: granted.verifier,
        redirect_uri: redirectUri });
      note(!!got.json.access_token, 'fixture: the person\'s own token',
        brief(got));
      return got;
    };
    let alice = await personToken();
    const exchange = function (client, asked, extra) {
      return as(client, Object.assign({ grant_type: EXCHANGE,
        subject_token: alice.json.access_token,
        subject_token_type: TYPE + 'access_token',
        requested_token_type: TYPE + asked,
        resource: AUDIENCE, scope: READ + ' ' + WRITE }, extra || {}));
    };
    const asking = agentOf('asking');
    delegate(asking, { approval: 'ciba' });
    const unapproved = await exchange(asking.client, 'access_token');
    note(refusedAs(unapproved, HttpStatus.BAD_REQUEST, 'invalid_request'),
      '2. a delegation that requires an approval refuses a token without one',
    brief(unapproved));

    // --- 3. Renewal.
    const renewing = agentOf('renewing');
    const relationship = delegate(renewing);
    alice = await personToken();
    for (const asked of ['wag', 'id-jag']) {
      for (const client of [renewing.client, plain]) {
        const got = await exchange(client, asked);
        // Neither request names an authorization server.
        note(refusedAs(got, HttpStatus.BAD_REQUEST, asked !== 'wag'
          ? 'invalid_request' : client === plain ? 'unauthorized_client'
            : 'invalid_target'),
        '2. an exchange does not issue a ' + asked + ' to ' +
            (client === plain
          ? 'an ordinary client' : 'an agent with a delegation'),
        brief(got));
      }
    }
    note(coded('STS-AGENT-0971') === 1 && coded('STS-AGENT-0973') === 1,
      '2. a workload grant is an agent\'s own, for a server it names',
      coded('STS-AGENT-0971') + ' ' + coded('STS-AGENT-0973'));
    note(coded('STS-AGENT-0902') === 2, '2. an access token is not an ' +
      'identity assertion', coded('STS-AGENT-0902'));
    // AN IDENTITY ASSERTION IS ISSUED ONLY FOR AN AUTHORIZATION SERVER THE
    // REALM KNOWS, AND ONLY TO A CLIENT ALLOWED TO ASK FOR IT. The server
    // here is one of this realm's own Resource Authorization Servers, which
    // trusts this realm's issuer, and `plain` lists it in
    // oauthIdentityAssertionAudience. Everything else is refused
    // invalid_target, and signs and records nothing.
    const issuer = (await send('GET', '/.well-known/openid-configuration'))
      .json.issuer;
    const ras = 'agd-ras-' + stamp;
    const stranger = 'agd-stranger-' + stamp;
    const servers = require(ROOT_DIR + '/oauth-oidc/authorization_servers');
    const servers0 = [ras, stranger].map(function (id) {
      return servers.create({ id: id, label: id });
    }).concat([servers.setMember(ras, 'resource_authorization',
      { issuers: [{ issuer: issuer, federation: 'agd-fed-' + stamp }] }),
    // Trusts somebody else's assertions, not this realm's.
    servers.setMember(stranger, 'resource_authorization',
      { issuers: [{ issuer: 'https://idp-' + stamp + '.example.net',
        federation: 'agd-fed-' + stamp }] })]);
    const resourceAs = issuer + '/' + ras;
    const strangerAs = issuer + '/' + stranger;
    const outsideAs = 'https://as-' + stamp + '.example.org';
    const listed = [resourceAs, strangerAs, outsideAs].map(function (one) {
      return applications.updateApplication(plain, { mode: 'add',
        attribute: 'oauthIdentityAssertionAudience', value: one,
        actor: 'agd' });
    });
    note(servers0.concat(listed).every(function (one) {
      return one && one.ok !== false;
    }), 'fixture: two Resource Authorization Servers, and the client ' +
      'allowed to ask for both and for an outside one',
    JSON.stringify(servers0.concat(listed).filter(function (one) {
      return !one || one.ok === false;
    })).slice(0, 600));
    const assertionFor = function (client, refreshToken, audience) {
      return as(client, { grant_type: EXCHANGE,
        requested_token_type: TYPE + 'id-jag',
        subject_token: refreshToken,
        subject_token_type: TYPE + 'refresh_token', audience: audience });
    };
    const fromRefresh = await assertionFor(plain, alice.json.refresh_token,
      resourceAs);
    const jagClaims = claimsOf(fromRefresh);
    const jagHeader = fromRefresh.json.access_token ? JSON.parse(
      Buffer.from(fromRefresh.json.access_token.split('.')[0],
        'base64url').toString()) : {};
    note(fromRefresh.status === HttpStatus.OK &&
      fromRefresh.json.token_type === 'N_A' &&
      fromRefresh.json.issued_token_type === TYPE + 'id-jag' &&
      fromRefresh.json.refresh_token === undefined &&
      jagHeader.typ === 'oauth-id-jag+jwt' &&
      jagClaims.aud === resourceAs && jagClaims.client_id === plain &&
      typeof jagClaims.sub === 'string' && !!jagClaims.sub,
    '2. a refresh token is issued an identity assertion',
    brief(fromRefresh));
    const outsideOne = await assertionFor(plain, alice.json.refresh_token,
      outsideAs);
    note(outsideOne.status === HttpStatus.OK &&
      claimsOf(outsideOne).aud === outsideAs, '2. an outside authorization ' +
      'server the client is allowed to ask for is issued one',
    brief(outsideOne));
    // Each refusal: invalid_target, no token, the code recorded and not
    // sent, and nothing signed for that audience in the token register.
    const tokens = realms.handleFor('admin_stats.tokens')
      .partition(realms.DEFAULT_ID);
    const signedFor = function (audience) {
      return Array.from(tokens.entries()).filter(function (one) {
        return JSON.stringify(one).indexOf(JSON.stringify(audience)) >= 0;
      }).length;
    };
    const refusedFor = async function (label, client, refreshToken,
        audience, code) {
      const before = coded(code);
      const signed = signedFor(String(audience));
      const got = await assertionFor(client, refreshToken, audience);
      // A list is more than one value (section 4.3.3): invalid_request;
      // a server the client may not use is invalid_target (#3682).
      note(refusedAs(got, HttpStatus.BAD_REQUEST,
        code === 'STS-AGENT-0906' ? 'invalid_request' : 'invalid_target') &&
        coded(code) === before + 1 &&
        signedFor(String(audience)) === signed,
      '2. ' + label + ' is refused, signs nothing and records ' + code,
      brief(got) + ' coded ' + (coded(code) - before) + ' signed ' +
        (signedFor(String(audience)) - signed));
    };
    await refusedFor('a comma-joined audience', plain,
      alice.json.refresh_token, resourceAs + ',' + outsideAs,
      'STS-AGENT-0906');
    await refusedFor('an audience with a space in it', plain,
      alice.json.refresh_token, resourceAs + ' ' + outsideAs,
      'STS-AGENT-0906');
    await refusedFor('an issuer nobody declared', plain,
      alice.json.refresh_token, 'https://undeclared-' + stamp + '.example.net',
      'STS-AGENT-0908');
    await refusedFor('a client id as the audience', plain,
      alice.json.refresh_token, plain, 'STS-AGENT-0908');
    await refusedFor('an authorization server of this realm that does ' +
      'not trust its assertions', plain, alice.json.refresh_token,
    strangerAs, 'STS-AGENT-0907');
    await refusedFor('this realm\'s own issuer', plain,
      alice.json.refresh_token, issuer, 'STS-AGENT-0908');
    // A configured server, but a client nobody allowed to ask for it.
    const otherClient = clientOf('otherClient');
    const otherToken = await personToken(ALICE, otherClient);
    await refusedFor('a configured authorization server, for a client not ' +
      'allowed to ask for it', otherClient, otherToken.json.refresh_token,
    resourceAs, 'STS-AGENT-0908');
    // What the client may list is checked when it is written.
    const badValues = [resourceAs + ',' + outsideAs, 'not-a-url',
      'https://as.example.org/#fragment', 'ftp://as.example.org'];
    const written = badValues.map(function (one) {
      return applications.updateApplication(otherClient, { mode: 'add',
        attribute: 'oauthIdentityAssertionAudience', value: one,
        actor: 'agd' });
    });
    note(written.every(function (one) {
      return one && one.ok === false;
    }), '2. a client cannot be allowed a list, a name or a URL that is not ' +
      'an http(s) issuer identifier', JSON.stringify(written).slice(0, 600));
    // AN IDENTITY ASSERTION IS NOT AN ID TOKEN (2026-12-28): one presented
    // as the subject of another exchange is refused, not renewed.
    const zeroNineBefore = coded('STS-AGENT-0902');
    const renewed = fromRefresh.json.access_token ? await as(plain, {
      grant_type: EXCHANGE, requested_token_type: TYPE + 'id-jag',
      subject_token: fromRefresh.json.access_token,
      subject_token_type: TYPE + 'id_token',
      audience: resourceAs }) : null;
    note(!!renewed &&
      refusedAs(renewed, HttpStatus.BAD_REQUEST, 'invalid_request') &&
      coded('STS-AGENT-0902') === zeroNineBefore + 1,
    '2. an identity assertion presented as an ID Token is refused',
    renewed ? brief(renewed) : 'none');
    // The exchange's projection settles the execution session.
    const apart = await exchange(renewing.client, 'access_token',
      { agent_session: 'no-such-session' });
    note(refusedAs(apart, HttpStatus.BAD_REQUEST, 'invalid_request') &&
      coded('STS-AGENT-0092') === 1, '3. a session nobody ' +
      'opened is refused', brief(apart));
    const hidden = await exchange(renewing.client, 'access_token',
      { exchange_semantics: 'impersonation' });
    note(refusedAs(hidden, HttpStatus.BAD_REQUEST, 'invalid_request') &&
      coded('STS-AGENT-0112') === 1, '3. an impersonation the delegation ' +
      'does not allow is refused', brief(hidden));
    const first = await exchange(renewing.client, 'refresh_token');
    note(first.status === HttpStatus.OK && !!first.json.refresh_token &&
      claimsOf(first).scope === READ &&
      claimsOf(first).relationshipId === relationship,
    '3. an exchange may issue a refresh token', brief(first));
    const wider = await as(renewing.client, { grant_type: 'refresh_token',
      refresh_token: first.json.refresh_token, scope: READ + ' ' + WRITE });
    note(refusedAs(wider, HttpStatus.BAD_REQUEST, 'invalid_scope'),
      '3. a refresh asking wider than the delegation is refused',
      brief(wider));
    const second = await as(renewing.client, { grant_type: 'refresh_token',
      refresh_token: first.json.refresh_token });
    const before = claimsOf(first);
    const after = claimsOf(second);
    note(second.status === HttpStatus.OK && after.scope === READ &&
      after.relationshipId === relationship &&
      after.situation === before.situation && !!after.situation &&
      after.subject === before.subject && after.actor === before.actor &&
      JSON.stringify(after.act) === JSON.stringify(before.act),
    '3. a renewed token says what the first said of the agent',
    brief(second) + ' first: ' + JSON.stringify(before));
    const next = second.json.refresh_token || first.json.refresh_token;

    // Where the token register cannot be read, nobody can say which sign-on
    // the presented token rests on, so nothing is issued or spent.
    const register = realms.handleFor('admin_stats.tokens')
      .partition(realms.DEFAULT_ID);
    const away = async function (ask) {
      const rows = Array.from(register.entries());
      register.clear();
      realms.setOnDemandReader({
        active: function (handle) {
          return handle === 'admin_stats.tokens';
        },
        journalled: function () {
          return false;
        },
        // As the store's reader: a failure is thrown to who asks strictly.
        read: function (handle, realmId, key, strict) {
          if (strict) {
            throw new Error('the store is away');
          }
          return null;
        }
      });
      const got = await ask();
      realms.setOnDemandReader(null);
      rows.forEach(function (one) {
        register.set(one[0], one[1]);
      });
      return got;
    };
    const renew = function () {
      return as(renewing.client, { grant_type: 'refresh_token',
        refresh_token: next });
    };
    for (const [what, code, ask] of [['a refresh', 'STS-OAUTH-1034', renew],
      ['an exchange by an agent', 'STS-AGENT-0871', function () {
        return exchange(renewing.client, 'access_token');
      }]]) {
      const told = coded(code);
      const unread = await away(ask);
      note(refusedAs(unread, HttpStatus.SERVICE_UNAVAILABLE,
                     'temporarily_unavailable') &&
        coded(code) === told + 1,
      '3. ' + what + ' whose token cannot be looked up is refused, to be ' +
        'asked again', brief(unread));
      const later = await ask();
      note(later.status === HttpStatus.OK, '3. and ' + what + ' with the ' +
        'same token is answered once it can be', brief(later));
    }
    // Nor is a person's approval spent on it.
    const approvals = require(ROOT_DIR + '/common/agent_approvals');
    const paying = agentOf('paying');
    delegate(paying, { approval: 'ciba', operations: ['pay'] });
    // One token is exchanged by one agent.
    alice = await personToken();
    const pay = function () {
      return exchange(paying.client, 'access_token', { scope: READ,
        authorization_details: JSON.stringify([{ type: 'agent_transaction',
          transaction_id: 'agd-' + stamp, actions: ['pay'],
          identifier: AUDIENCE, payee: 'Acme Ltd', amount: '10.00',
          currency: 'USD' }]) });
    };
    const pending = await pay();
    const waiting = approvals.waitingFor(ALICE)[0] || {};
    const agreed = await approvals.answer(waiting.id, ALICE, true, {});
    note(refusedAs(pending, HttpStatus.BAD_REQUEST,
                   'authorization_pending') && agreed.ok === true,
    'fixture: a person approves a transaction', brief(pending) +
      JSON.stringify(agreed));
    const kept = await away(pay);
    const spent = await pay();
    note(refusedAs(kept, HttpStatus.SERVICE_UNAVAILABLE,
                   'temporarily_unavailable') &&
      spent.status === HttpStatus.OK &&
      claimsOf(spent).operations.join() === 'pay',
    '3. an approval is not spent on a token that cannot be looked up',
    brief(kept) + ' then ' + brief(spent));
    // No agent is a party to it, and it is answered as it always was.
    const plainly = await away(function () {
      return swap({ subject_token: alice.json.access_token });
    });
    note(plainly.status === HttpStatus.OK, '3. an exchange between two ' +
      'ordinary parties does not ask, and is answered', brief(plainly));
    delegations.revoke(relationship);
    const gone = await as(renewing.client, { grant_type: 'refresh_token',
      refresh_token: next });
    note(refusedAs(gone, HttpStatus.BAD_REQUEST, 'invalid_grant'),
      '3. and none is issued once the delegation is revoked', brief(gone));

    // --- 3b. An agent acting for an agent, on the row between the two.
    const parent = agentOf('parent');
    const child = agentOf('child');
    const beside = agentOf('beside');
    const onto = function (from, extra) {
      const made = delegations.grant(Object.assign({ sponsor: dn,
        delegator: from.urn, delegate: child.urn,
        scopes: [READ], heldScopes: [READ], audiences: [AUDIENCE], resources: [AUDIENCE],
        operations: ['read'], expiresAt: '2099-01-01T00:00:00Z' }, extra));
      note(made.ok === true, 'fixture: a delegation below another',
        JSON.stringify(made));
      return made.ok ? made.relationship.id : '';
    };
    const above = delegate(parent, { depth: 2, delegates: [child.urn] });
    delegate(beside, { depth: 2, delegates: [child.urn] });
    const below = onto(parent, { parent: above, depth: 1 });
    const heldBy = async function (agent, name) {
      alice = await personToken(name);
      const got = await exchange(agent.client, 'access_token');
      note(got.status === HttpStatus.OK, 'fixture: a token held by an agent',
        brief(got));
      return { subject_token: got.json.access_token };
    };
    const onward = await heldBy(parent);
    const passed = await exchange(child.client, 'access_token', onward);
    const nested = claimsOf(passed);
    note(passed.status === HttpStatus.OK && nested.relationshipId === below &&
      JSON.stringify(nested.relationshipAncestors) ===
        JSON.stringify([above]) &&
      nested.situation === 'agent-for-agent' && nested.scope === READ &&
      (nested.act || {}).sub === child.urn &&
      ((nested.act || {}).act || {}).sub === parent.urn,
    '3b. a delegation between two agents is what the second is issued on',
    brief(passed));
    const exchanger = require(ROOT_DIR + '/oauth-oidc/agent_exchange');
    note(!!exchanger.onward({ relationshipId: above, username: ALICE },
      child.urn) && !exchanger.onward({ relationshipId: above, username: BOB },
      child.urn), '3b. and only for the person the chain begins with');
    const other = await exchange(child.client, 'access_token',
      await heldBy(beside));
    note(refusedAs(other, HttpStatus.BAD_REQUEST, 'invalid_request'),
      '3b. a token an agent that did not delegate to it holds is refused',
      brief(other));
    const foreign = await exchange(child.client, 'access_token', {
      subject_token: jwtFor({ relationshipId: above, sid: 's-' + stamp }) });
    note(refusedAs(foreign, HttpStatus.BAD_REQUEST, 'invalid_request'),
      '3b. a relationship ' +
      'named by a token this service did not sign is not used',
    brief(foreign));
    delegate(parent, { delegator: bobDn, sponsor: bobDn, depth: 2,
      delegates: [child.urn] });
    const bobs = await exchange(child.client, 'access_token',
      await heldBy(parent, BOB));
    note(refusedAs(bobs, HttpStatus.BAD_REQUEST, 'invalid_request'),
      '3b. a delegation made ' +
      'under one person\'s is not used for another\'s token', brief(bobs));
    const again = await heldBy(parent);
    delegations.revoke(above);
    const ended = await exchange(child.client, 'access_token', again);
    note(refusedAs(ended, HttpStatus.BAD_REQUEST, 'invalid_request') ||
      refusedAs(ended, HttpStatus.BAD_REQUEST, 'invalid_grant'),
    '3b. revoking the first delegation refuses the second agent',
    brief(ended));

    // --- 4. The client credential, at every endpoint that asks for one.
    const stopped = agentOf('stopped');
    delegate(stopped);
    const back = 'https://client.example/' + stopped.client;
    const secret = { client_id: stopped.client,
      client_secret: 'secret-' + stopped.client };
    const doors = {
      'client credentials': function () {
        return token(Object.assign({ grant_type: 'client_credentials',
          scope: READ }, secret));
      },
      'device authorization': function () {
        return send('POST', '/oauth2/device_authorization',
          Object.assign({ scope: READ }, secret));
      },
      'CIBA': function () {
        return send('POST', '/oauth2/bc-authorize', Object.assign({
          scope: 'openid', login_hint: ALICE }, secret));
      },
      'a pushed authorization request': function () {
        return send('POST', '/oauth2/par', Object.assign({
          response_type: 'code', redirect_uri: back, scope: READ,
          state: 's', code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWb' +
            'uGJSstw-cM', code_challenge_method: 'S256' }, secret));
      }
    };
    const authorize = '/oauth2/authorize?' + new URLSearchParams({
      client_id: stopped.client, response_type: 'code', redirect_uri: back,
      scope: READ, state: 's' });
    const INVALID = /invalid_client|unauthorized_client/;
    for (const name of Object.keys(doors)) {
      const got = await doors[name]();
      note(got.status < HttpStatus.BAD_REQUEST,
        '4. ' + name + ': an active credential is ' +
        'served', brief(got));
    }
    const open = await send('GET', authorize);
    note(open.status < HttpStatus.BAD_REQUEST,
      '4. the authorization endpoint serves it',
      open.status);
    const issued = agents.list({ agent: stopped.id }).agent.credentials[0];
    agents.act('suspendCredential', { id: stopped.id,
      credential: issued.id }, 'agd');
    const counted = coded('STS-AGENT-0161');
    for (const name of Object.keys(doors)) {
      const got = await doors[name]();
      note(got.status >= HttpStatus.BAD_REQUEST &&
        INVALID.test(String(got.json.error)) &&
        got.text.indexOf('STS-') < 0,
      '4. ' + name + ': a suspended credential is refused', brief(got));
    }
    // The answer that authenticates its caller in development mode too.
    const looked = await send('POST', '/oauth2/introspect', Object.assign({
      token: alice.json.access_token }, secret),
    'application/token-introspection+jwt');
    note(looked.status === HttpStatus.UNAUTHORIZED &&
      looked.json.error === 'invalid_client',
      '4. introspection: a suspended credential is refused', brief(looked));
    const shut = await send('GET', authorize);
    note(shut.status >= HttpStatus.BAD_REQUEST && !shut.location,
      '4. the authorization endpoint refuses it, and does not redirect',
      shut.status + ' ' + shut.location);
    note(coded('STS-AGENT-0161') === counted + 6,
      '4. each refusal is recorded under STS-AGENT-0161',
      counted + ' then ' + coded('STS-AGENT-0161'));
    const given = await send('POST', '/oauth2/revoke', Object.assign({
      token: 'nothing' }, secret));
    note(given.status === HttpStatus.OK, '4. revoking a token stays possible',
      brief(given));

    // --- 5. A person's grant to an agent's own client.
    const device = require(ROOT_DIR + '/oauth-oidc/device_authorization');
    const ciba = require(ROOT_DIR + '/oauth-oidc/ciba');
    const oauth2 = require(ROOT_DIR + '/oauth-oidc/oauth2');
    const credentials = require(ROOT_DIR + '/common/credentials');
    const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
    const CIBA = 'urn:openid:params:grant-type:ciba';
    const BOTH = 'openid ' + READ + ' ' + WRITE;
    const proved = { acr: '1', amr: ['pwd'],
                     authTime: Math.floor(Date.now() / 1000) };
    // Each gives a function that redeems what the person approved, or the
    // text they were refused with.
    const approved = {
      'an authorization code': async function (client) {
        const to = 'https://client.example/' + client;
        let got = null;
        try {
          got = await chain.authorizationCode('http://127.0.0.1:' + port,
            { clientId: client, redirectUri: to, username: ALICE,
              password: 'x', scope: BOTH, extra: { resource: AUDIENCE } });
        } catch (e) {
          return String((e && e.message) || e);
        }
        return function () {
          return as(client, { grant_type: 'authorization_code',
            code: got.code, code_verifier: got.verifier, redirect_uri: to });
        };
      },
      'a device code': async function (client) {
        const begun = await send('POST', '/oauth2/device_authorization',
          { client_id: client, client_secret: 'secret-' + client,
            scope: BOTH, resource: AUDIENCE });
        const said = await device.answer(begun.json.user_code, ALICE, true,
          proved);
        if (said.ok !== true) {
          return said.errorCode + ' access_denied ' + said.why;
        }
        return function () {
          return as(client, { grant_type: DEVICE,
            device_code: begun.json.device_code });
        };
      },
      'CIBA': async function (client) {
        const begun = await send('POST', '/oauth2/bc-authorize',
          { client_id: client, client_secret: 'secret-' + client,
            scope: BOTH, login_hint: ALICE });
        if (!begun.json.auth_req_id) {
          return begun.text;
        }
        const said = await ciba.answer(begun.json.auth_req_id, ALICE, true,
          proved);
        note(said.ok === true, 'fixture: the CIBA request is approved',
          begun.text + JSON.stringify(said.why));
        return function () {
          return as(client, { grant_type: CIBA,
            auth_req_id: begun.json.auth_req_id });
        };
      }
    };
    const pushed = async function (client) {
      const out = { claims: {}, why: '' };
      try {
        const body = await oauth2.cibaPushTokens({ clientId: client,
          username: ALICE, scope: BOTH, base: 'http://127.0.0.1:' + port,
          authReqId: 'push-' + nodeCrypto.randomBytes(6).toString('hex'),
          approval: proved });
        out.claims = claimsOf({ json: body });
      } catch (e) {
        out.why = String((e && e.message) || e);
      }
      return out;
    };
    // What an exchange says of the same agent, person and delegation.
    const told = function (claims) {
      return JSON.stringify([claims.sub, claims.scope, claims.aud,
        claims.relationshipId, claims.situation, claims.subject,
        claims.actor, (claims.act || {}).sub, !!claims.sessionId]);
    };
    const own = agentOf('own');
    for (const name of Object.keys(approved)) {
      const plainly = await (await approved[name](plain))();
      note(plainly.status === HttpStatus.OK &&
        !claimsOf(plainly).relationshipId,
        '5. ' + name + ': an ordinary client is served as before',
        brief(plainly));
      const before398 = coded('STS-AGENT-0398');
      const stoppedAt = await approved[name](own.client);
      note(/access_denied/.test(String(stoppedAt)) &&
        (name === 'a device code' ||
          coded('STS-AGENT-0398') === before398 + 1),
      '5. ' + name + ': the person is stopped without a delegation',
      String(stoppedAt));
      const passing = delegate(own);
      const redeem = await approved[name](own.client);
      delegations.revoke(passing);
      const none = await redeem();
      note(refusedAs(none, HttpStatus.BAD_REQUEST, 'invalid_grant'),
        '5. ' + name +
        ': approved, and refused once the delegation is gone', brief(none));
      const held = delegate(own);
      alice = await personToken();
      const model = claimsOf(await exchange(own.client, 'access_token'));
      const again = name === 'an authorization code'
        ? await approved[name](own.client) : redeem;
      const got = await again();
      note(got.status === HttpStatus.OK && !!model.relationshipId &&
        told(claimsOf(got)) === told(model) && !got.json.id_token,
      '5. ' + name + ': with one it is the exchange\'s token' +
        (again === redeem ? ', and the refusal spent nothing' : ''),
      brief(got) + ' exchange: ' + told(model));
      const renewed = await as(own.client, { grant_type: 'refresh_token',
        refresh_token: got.json.refresh_token });
      note(renewed.status === HttpStatus.OK &&
        told(claimsOf(renewed)) === told(model),
        '5. ' + name + ': and is renewed as the same', brief(renewed));
      delegations.revoke(held);
      const late = await as(own.client, { grant_type: 'refresh_token',
        refresh_token: renewed.json.refresh_token ||
          got.json.refresh_token });
      note(refusedAs(late, HttpStatus.BAD_REQUEST, 'invalid_grant'),
        '5. ' + name +
        ': not once the delegation is revoked', brief(late));
    }
    const undelegated = await pushed(own.client);
    note(!!undelegated.why && !undelegated.claims.sub,
      '5. a CIBA push: nothing without a delegation',
      JSON.stringify(undelegated));
    const pushRow = delegate(own);
    const sent = await pushed(own.client);
    note(sent.claims.relationshipId === pushRow &&
      sent.claims.scope === READ, '5. a CIBA push: the overlap with one',
    JSON.stringify(sent));
    const ordinary = await pushed(plain);
    note(!!ordinary.claims.sub && !ordinary.claims.relationshipId,
      '5. a CIBA push: an ordinary client is sent its tokens',
      JSON.stringify(ordinary));
    const cred = agents.list({ agent: own.id }).agent.credentials[0].id;
    agents.act('suspendCredential', { id: own.id, credential: cred }, 'agd');
    const noCredential = await pushed(own.client);
    note(/credential|authenticate/i.test(noCredential.why),
      '5. a CIBA push: nothing on a suspended credential',
      JSON.stringify(noCredential));
    agents.act('activateCredential', { id: own.id, credential: cred }, 'agd');
    const real = credentials.agentStore;
    credentials.agentStore = function (operation, args) {
      return operation === 'agentEntriesBySlot' ? null
        : real.call(credentials, operation, args);
    };
    const unread = [await pushed(own.client), await pushed(plain)];
    const unasked = require(ROOT_DIR + '/oauth-oidc/agent_renewal')
      .personRefusal(plain, ALICE);
    const whose = agents.agentForOauthClient;
    agents.agentForOauthClient = function () {
      // Two agents hold it, so whose it is cannot be said.
      return { ok: false };
    };
    note(!!require(ROOT_DIR + '/oauth-oidc/agent_renewal')
      .personRefusal(plain, ALICE), '5. a client that is two agents\' ' +
      'signs nobody in');
    agents.agentForOauthClient = whose;
    const asked503 = await as(plain, { grant_type: 'client_credentials',
      scope: READ });
    credentials.agentStore = real;
    note(unread.every(function (one) {
      return !!one.why && !one.claims.sub;
    }) && asked503.status === HttpStatus.SERVICE_UNAVAILABLE && !!unasked,
    '5. a register that cannot be read issues nothing, pushed or asked for',
    JSON.stringify(unread) + brief(asked503));

    const engine = new oauth2.OAuth2Server(
      oauth2.OAuth2Server.defaultDeps());
    const priced = { base: 'http://127.0.0.1:' + port, clientId: own.client,
      username: ALICE, scope: READ, resources: [AUDIENCE], jkt: '' };
    note(engine.agentPersonGrant(priced).refused === false &&
      engine.agentPersonGrant(Object.assign({ details:
        [{ type: 'payment' }] }, priced)).code === 'STS-AGENT-0106',
    '5. authorization_details are in no delegation, and are refused',
    JSON.stringify(engine.agentPersonGrant(priced)));
    // A resource is held to the delegation's resources in every grant.
    const unlisted = agentOf('unlisted');
    delegate(unlisted, { resources: [] });
    alice = await personToken();
    const byDoor = [await exchange(unlisted.client, 'access_token'),
      await bearer['RFC 7523'](unlisted.client),
      await bearer['RFC 7522'](unlisted.client),
      await (await approved['a device code'](unlisted.client))()];
    note(byDoor.every(function (one) {
      return one.status === HttpStatus.BAD_REQUEST && !one.json.access_token;
    }), '5. a resource the delegation does not list is refused by an ' +
      'exchange, an assertion grant and a person\'s grant alike',
    byDoor.map(brief).join(' | '));
    // The delegation made for the push still stands: these are refused for
    // what they are.
    const front = await send('GET', '/oauth2/authorize?' +
      new URLSearchParams({ client_id: own.client, response_type: 'token',
        redirect_uri: 'https://client.example/' + own.client, scope: READ,
        state: 's' }));
    note(/error=unauthorized_client/.test(front.location) &&
      coded('STS-AGENT-0399') === 1,
    '5. no token from the authorization endpoint',
    front.status + ' ' + front.location);
    const typed = await as(own.client, { grant_type: 'password',
      username: ALICE, password: 'x', scope: READ, resource: AUDIENCE });
    note(refusedAs(typed, HttpStatus.BAD_REQUEST, 'invalid_grant') &&
      /their delegation/.test(typed.text), '5. nor for the person\'s password',
    brief(typed));
    const later = clientOf('later');
    const early = await (await approved['an authorization code'](later))();
    const became = agents.act('create', { owner: ALICE, sponsor: ALICE,
      purpose: 'later ' + stamp }, 'agd').agent.id;
    agents.act('activate', { id: became }, 'agd');
    agents.act('issueCredential', { id: became, kind: 'oauth-client',
      ref: later }, 'agd');
    const stale = await as(later, { grant_type: 'refresh_token',
      refresh_token: early.json.refresh_token });
    note(!!early.json.refresh_token &&
      refusedAs(stale, HttpStatus.BAD_REQUEST, 'invalid_grant'),
        '5. a refresh token from ' +
      'before the client was an agent\'s names no delegation, and is refused',
    brief(stale));
    const hostClient = clientOf('hostonly');
    hosts.create({ administrator: true, name: 'agd', realm: 'example' },
      { displayName: 'host only', owners: [dn], clientId: hostClient });
    const hosted = await (await approved['a device code'](hostClient))();
    note(hosted.status === HttpStatus.OK && !claimsOf(hosted).relationshipId,
      '5. a person still signs an agent host in by the device grant',
      brief(hosted));

    // An agent's own token, presented as if it were a person's.
    const self = await as(own.client, { grant_type: 'client_credentials',
      scope: READ, resource: AUDIENCE });
    alice = self;
    const rival = agentOf('rival');
    delegate(rival);
    for (const client of [own.client, rival.client]) {
      const got = await exchange(client, 'access_token');
      note(!!self.json.access_token &&
        refusedAs(got, HttpStatus.BAD_REQUEST, 'invalid_request'),
          '5. an agent\'s own token ' +
        'is not a subject token, for ' + client.split('-')[1],
      brief(got));
    }

    // --- 6. Introspection reads the register again.
    const sessions = require(ROOT_DIR + '/common/agent_sessions');
    const active = async function (r) {
      const seen = await send('POST', '/oauth2/introspect',
        { token: r.json.access_token || 'none' });
      return seen.json.active;
    };
    const top = agentOf('top');
    const under = agentOf('under');
    const underneath = async function (extra) {
      const id = delegate(top, Object.assign({ depth: 2,
        delegates: [under.urn] }, extra || {}));
      alice = await personToken();
      return { id: id, got: await exchange(top.client, 'access_token') };
    };
    const ways = {
      'a revoked delegation': function (made) {
        delegations.revoke(made.id);
      },
      'an expired delegation': function () {
        return new Promise(function (resolve) {
          setTimeout(resolve, 4100);
        });
      },
      'an ended session': function (made) {
        sessions.terminate(claimsOf(made.got).sessionId);
      },
      'a delegation revoked above it': function (made) {
        delegations.revoke(made.id);
      },
      'an agent that is suspended': function () {
        agents.act('suspend', { id: top.id }, 'agd');
      }
    };
    for (const name of Object.keys(ways)) {
      const made = await underneath(name === 'an expired delegation'
        ? { expiresAt: new Date(Date.now() + 4000).toISOString() } : {});
      const row = made.id;
      if (name === 'a delegation revoked above it') {
        delegate(under, { delegator: top.urn, parent: row, depth: 1 });
        alice = made.got;
        made.got = await exchange(under.client, 'access_token');
      }
      const was = await active(made.got);
      await ways[name](made);
      const is = await active(made.got);
      note(was === true && is === false, '6. a token is not active after ' +
        name, was + ' ' + is + ' ' + brief(made.got));
      delegations.revoke(row);
    }
    // The person's own token, at the tool it is for and at another. The
    // signed answer is the one that authenticates its caller (RFC 9701).
    const mine = await personToken();
    const shownTo = async function (client) {
      const r = await send('POST', '/oauth2/introspect', {
        token: mine.json.access_token, client_id: client,
        client_secret: 'secret-' + client },
      'application/token-introspection+jwt');
      const said = r.status === HttpStatus.OK ? JSON.parse(Buffer.from(
        r.text.split('.')[1], 'base64url')) : {};
      return said.aud === client ? JSON.stringify(said.token_introspection)
        : r.status + ' ' + r.text;
    };
    const atIts = await shownTo('agd-tool-' + stamp);
    const atOther = await shownTo(clientOf('far'));
    note(JSON.parse(atIts).active === true &&
      atOther === '{"active":false}', '6. the person\'s own token is ' +
      'active at the tool it is for, and not at another',
    atIts.slice(0, 200) + ' ' + atOther);
    // What the person has lost since is off the token, and a token with
    // nothing left is not active.
    const keeper = agentOf('keeper');
    delegate(keeper, { scopes: [READ, WRITE] });
    alice = await personToken();
    const wide = await exchange(keeper.client, 'refresh_token');
    const one = await exchange(keeper.client, 'access_token',
      { scope: WRITE });
    const authority = require(ROOT_DIR + '/common/delegator_authority');
    const real6 = authority.holding;
    const seen6 = async function (lost) {
      authority.holding = function () {
        const held = Object.assign({}, real6.apply(null, arguments));
        Object.keys(lost).forEach(function (list) {
          held[list] = held[list].filter(function (value) {
            return lost[list].indexOf(value) < 0;
          });
        });
        return held;
      };
      const out = [];
      for (const value of [wide.json.access_token, wide.json.refresh_token,
        one.json.access_token]) {
        const got = await send('POST', '/oauth2/introspect',
          { token: value });
        out.push(got.json.active === true ? got.json.scope : got.text);
      }
      authority.holding = real6;
      return out.map(function (text) {
        return text.replace(/\s/g, '+');
      }).join(' ');
    };
    const OFF = '{"active":false}';
    const whole = await seen6({});
    note(whole === [READ + '+' + WRITE, READ + '+' + WRITE, WRITE].join(' '),
      '6. a token has the scopes it was issued with', whole);
    const part = await seen6({ scopes: [WRITE] });
    note(part === [READ, READ, OFF].join(' '), '6. without the one the ' +
      'person has lost, and not active with none', part);
    const shutApi = await seen6({ audiences: [AUDIENCE],
                                  resources: [AUDIENCE] });
    note(shutApi === [OFF, OFF, OFF].join(' '), '6. nor for an API the ' +
      'person may no longer use', shutApi);

    // --- 7. An approval asked for over CIBA (#3322).
    const ciba7 = agentOf('ciba7');
    const row7 = delegate(ciba7, { approval: 'ciba' });
    const detail7 = function (id, extra) {
      return JSON.stringify([Object.assign({ type: 'agent_transaction',
        transaction_id: id, actions: ['read'], identifier: AUDIENCE },
      extra || {})]);
    };
    const ask7 = function (client, details, extra) {
      return send('POST', '/oauth2/bc-authorize', Object.assign({
        client_id: client, client_secret: 'secret-' + client,
        scope: 'openid ' + READ, login_hint: ALICE, resource: AUDIENCE,
        authorization_details: details }, extra || {}));
    };
    const poll7 = function (got) {
      return as(ciba7.client, { grant_type:
        'urn:openid:params:grant-type:ciba',
      auth_req_id: got.json.auth_req_id });
    };
    const waiting7 = function (id) {
      return approvals.waitingFor(ALICE).filter(function (one) {
        return one.transactionId === id;
      });
    };
    const oauthCiba = require(ROOT_DIR + '/oauth-oidc/ciba');
    const asked7 = await ask7(ciba7.client, detail7('t1'),
      { binding_message: 'Invoice 7' });
    note(asked7.status === HttpStatus.OK && !!asked7.json.auth_req_id &&
      waiting7('t1').length === 1 && waiting7('t1')[0].message === 'Invoice 7',
    '7. a request makes one approval, with the client\'s message',
    brief(asked7) + JSON.stringify(waiting7('t1')));
    note(oauthCiba.pendingFor(ALICE).every(function (one) {
      return !one.agentApproval;
    }), '7. and is no sign-in request');
    const again7 = await ask7(ciba7.client, detail7('t1'));
    note(again7.status === HttpStatus.OK && waiting7('t1').length === 1,
      '7. asked for twice, it is one approval', brief(again7));
    const other7 = await ask7(ciba7.client, detail7('t1',
      { details: { note: 'other' } }));
    note(other7.status >= HttpStatus.BAD_REQUEST && !other7.json.auth_req_id,
      '7. the same id for something else is refused', brief(other7));
    const early7 = await poll7(asked7);
    note(refusedAs(early7, 400, 'authorization_pending'),
      '7. nothing is issued before the answer', brief(early7));
    const both7 = await Promise.all([true, false].map(function (yes) {
      return approvals.answer(waiting7('t1')[0].id, ALICE, yes, { amr: [] });
    }));
    note(both7.filter(function (one) {
      return one.ok === true;
    }).length === 1, '7. of two answers at once one counts',
    JSON.stringify(both7));
    const yes7 = both7[0].ok === true;
    const all7 = await Promise.all([poll7(asked7), poll7(again7)]);
    note(all7.filter(function (one) {
      return !!one.json.access_token;
    }).length === (yes7 ? 1 : 0), '7. and is worth one token at most',
    all7.map(brief).join(' | '));
    const t2 = await ask7(ciba7.client, detail7('t2'));
    await approvals.answer(waiting7('t2')[0].id, ALICE, true, { amr: [] });
    const got7 = await poll7(t2);
    const claims7 = claimsOf(got7);
    note(got7.status === HttpStatus.OK && claims7.relationshipId === row7 &&
      claims7.scope === READ && !got7.json.id_token &&
      !got7.json.refresh_token && got7.json.expires_in <=
        Number(config.value('agents.approvedTokenLifetimeS')) &&
      JSON.stringify(claims7.authorization_details || '')
        .indexOf('"t2"') > 0,
    '7. an approved one is a short token for that transaction, with no ID ' +
      'Token and no refresh token', brief(got7));
    const spent7 = await poll7(t2);
    note(refusedAs(spent7, 400, 'invalid_grant'), '7. once', brief(spent7));
    const t3 = await ask7(ciba7.client, detail7('t3'));
    await approvals.answer(waiting7('t3')[0].id, ALICE, false, {});
    const no7 = await poll7(t3);
    note(refusedAs(no7, 400, 'access_denied'), '7. a denial is access_denied',
      brief(no7));
    const t4 = await ask7(ciba7.client, detail7('t4'));
    await approvals.answer(waiting7('t4')[0].id, ALICE, true, { amr: [] });
    delegations.revoke(row7);
    const gone7 = await poll7(t4);
    note(gone7.status === HttpStatus.BAD_REQUEST && !gone7.json.access_token,
      '7. an approval outlives no delegation', brief(gone7));
    const bad7 = [await ask7(plain, detail7('t5')),
      await ask7(ciba7.client, detail7('t5')),
      await ask7(ciba7.client, JSON.stringify(JSON.parse(detail7('t6'))
        .concat({ type: 'other' }))),
      await ask7(ciba7.client, detail7('t7', { unknown: 'x' }))];
    note(bad7.every(function (one) {
      return one.status >= HttpStatus.BAD_REQUEST && !one.json.auth_req_id &&
        one.text.indexOf('STS-') < 0;
    }), '7. an ordinary client, a revoked delegation, a second detail and ' +
      'an unknown member are refused', bad7.map(brief).join(' | '));

    // Ping and push: the client is told of a yes, a no and an expiry, once
    // each. What would be sent is kept here in place of sending it.
    const queue7 = oauthCiba.Ciba.prototype.queue;
    let sent7 = [];
    oauthCiba.Ciba.prototype.queue = function (record, body) {
      sent7.push(body);
      return {};
    };
    for (const mode of ['ping', 'push']) {
      const it = agentOf('ciba7' + mode, {
        oauthBackchannelTokenDeliveryMode: mode,
        oauthBackchannelClientNotificationEndpoint:
          'https://client.example/' + mode });
      delegate(it, { approval: 'ciba' });
      for (const end of ['approved', 'denied', 'expired']) {
        sent7 = [];
        const id = mode + '-' + end;
        const made = await ask7(it.client, detail7(id),
          { client_notification_token: 'a-notification-token-' + stamp });
        const silent = sent7.length === 0 && waiting7(id).length === 1;
        if (end === 'expired') {
          (oauthCiba.get(made.json.auth_req_id) || {}).expiresAt = 1;
          await oauthCiba.sweep();
          await oauthCiba.sweep();
        } else {
          await approvals.answer(waiting7(id)[0].id, ALICE,
            end === 'approved', { amr: [] });
        }
        const one = sent7[0] || {};
        const claims = claimsOf({ json: one });
        const right = mode === 'ping'
          ? Object.keys(one).join() === 'auth_req_id'
          : end === 'approved'
            ? !!claims.relationshipId && !one.id_token && !one.refresh_token &&
              JSON.stringify(claims.authorization_details || '')
                .indexOf('"' + id + '"') > 0
            : !one.access_token && one.error === (end === 'denied'
              ? 'access_denied' : 'expired_token');
        note(silent && sent7.length === 1 && right &&
          one.auth_req_id === made.json.auth_req_id,
        '7. ' + mode + ', ' + end + ': the client is told once',
        brief(made) + JSON.stringify(sent7).slice(0, 700));
        if (mode === 'ping') {
          const got = await as(it.client, { grant_type:
            'urn:openid:params:grant-type:ciba',
          auth_req_id: made.json.auth_req_id });
          note(end === 'approved' ? !!got.json.access_token
            : refusedAs(got, HttpStatus.BAD_REQUEST, end === 'denied'
              ? 'access_denied' : 'expired_token'),
          '7. ping, ' + end + ': and what it then asks for is answered so',
          brief(got));
        }
      }
    }
    oauthCiba.Ciba.prototype.queue = queue7;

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
  log.debug('Entering run().');
  const out = path.join(os.tmpdir(), 'agd-' + process.pid + '-' +
    Date.now() + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal',
        STS_LOG_LEVEL: 'fatal', AGD_ROOT: ROOT, AGD_OUT: out,
        STS_AGENTS_OPERATION_CLASSES:
          process.env.STS_AGENTS_OPERATION_CLASSES }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings) && findings.length >= 128,
    'the child process reported every finding',
    'exit ' + result.status + ' ' + (findings || []).length + ' ' +
      String(result.stderr || '').slice(-800)) || findings) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_grant_doors',
  describe: 'Over HTTP, no OAuth grant and no client endpoint serves an ' +
    'agent a control refused (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    run)
};

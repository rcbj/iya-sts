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
// 1. RFC 7523 and RFC 7522 assertions about a person: an agent's client is
//    refused without a delegation from them, and with one gets the overlap,
//    a token naming the agent, and no refresh token. An assertion cannot
//    state a delegation itself. An ordinary client is unchanged.
// 2. RFC 8693: a delegation that requires an approval refuses an access
//    token, a workload grant and an identity assertion alike, and an
//    assertion grant refuses it too.
// 3. A refresh token from an agent's exchange renews with the delegation's
//    claims, never wider, and not once the delegation is revoked.
//    An agent acting for an agent is issued on the delegation between them,
//    made under the one the token it presents names, and not once that is
//    revoked.
// 4. A client credential suspended on its agent is refused at the token
//    endpoint, the authorization endpoint, PAR, device authorization, CIBA
//    and introspection. Revoking a token stays possible.
// ===========================================================================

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
    const clientOf = function (name) {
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
            'urn:openid:params:grant-type:ciba']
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
        oauthAudience: [AUDIENCE] } });
    const agentOf = function (name) {
      const client = clientOf(name);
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
        delegate: agent.urn, sponsor: dn, scopes: [READ],
        heldScopes: [READ, WRITE], audiences: [AUDIENCE],
        resources: [AUDIENCE],
        expiresAt: '2099-01-01T00:00:00Z' }, extra || {}));
      note(made.ok === true, 'fixture: a delegation', JSON.stringify(made));
      return made.ok ? made.relationship.id : '';
    };
    const as = function (client, form) {
      return token(Object.assign({ client_id: client,
        client_secret: 'secret-' + client }, form));
    };
    const jwtFor = function (extra) {
      const head = b64u({ alg: 'RS256', typ: 'JWT', kid: jwk.kid });
      const now = Math.floor(Date.now() / 1000);
      const body = b64u(Object.assign({ iss: JWT_ISS, sub: ALICE,
        aud: TOKEN, iat: now, exp: now + 120, scope: READ + ' ' + WRITE,
        jti: nodeCrypto.randomBytes(12).toString('hex') }, extra || {}));
      return head + '.' + body + '.' + nodeCrypto.sign('sha256',
        Buffer.from(head + '.' + body), pair.privateKey)
        .toString('base64url');
    };
    const samlFor = function () {
      return signer.b64u(signer.sign(signer.buildAssertion({
        issuer: SAML_ISS, subject: ALICE, audience: TOKEN,
        recipient: TOKEN }), samlCert.privateKeyPem, samlCert.certPem, {}));
    };
    const bearer = {
      'RFC 7523': function (client, claims) {
        return as(client, { grant_type: JWT_GRANT, resource: AUDIENCE,
          scope: READ + ' ' + WRITE, assertion: jwtFor(claims) });
      },
      'RFC 7522': function (client) {
        return as(client, { grant_type: SAML_GRANT, resource: AUDIENCE,
          scope: READ + ' ' + WRITE, assertion: samlFor() });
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
        sts_agent: bearerAgent.urn, relationshipId: 'invented' });
      note(ordinary.status === 200 && !!ordinary.json.refresh_token &&
        claimsOf(ordinary).sts_agent === undefined &&
        claimsOf(ordinary).relationshipId === undefined,
      '1. ' + name + ': an ordinary client is issued a token, and no ' +
      'agent claim the assertion wrote', brief(ordinary));
      const none = await bearer[name](bearerAgent.client);
      note(refusedAs(none, 400, 'invalid_grant'), '1. ' + name +
        ': an agent with no delegation from the person is refused',
      brief(none));
    }
    delegate(bearerAgent);
    for (const name of Object.keys(bearer)) {
      const got = await bearer[name](bearerAgent.client);
      const claims = claimsOf(got);
      note(got.status === 200 && claims.scope === READ &&
        [].concat(claims.aud).join() === AUDIENCE &&
        claims.sts_agent === bearerAgent.urn && !got.json.refresh_token,
      '1. ' + name + ': with a delegation it gets the overlap, named as ' +
      'the agent\'s, and no refresh token', brief(got));
    }

    // --- 2. A delegation that requires an approval nobody gave.
    // A token per agent: one exchanged by an agent is refused to another.
    const personToken = async function (name) {
      const redirectUri = 'https://client.example/' + plain;
      const granted = await chain.authorizationCode(
        'http://127.0.0.1:' + port, { clientId: plain,
          redirectUri: redirectUri, username: name || ALICE, password: 'x',
          scope: READ + ' ' + WRITE, extra: { resource: AUDIENCE } });
      const got = await as(plain, { grant_type: 'authorization_code',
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
    for (const asked of ['access_token', 'wag', 'id-jag']) {
      const got = await exchange(asking.client, asked);
      note(refusedAs(got, 400, 'invalid_request'), '2. a delegation that ' +
        'requires an approval refuses a ' + asked + ' without one',
      brief(got));
    }
    for (const name of Object.keys(bearer)) {
      const got = await bearer[name](asking.client);
      note(refusedAs(got, 400, 'invalid_grant'),
        '2. ' + name + ': and an assertion grant', brief(got));
    }
    note(coded('STS-AGENT-0353') === 2, '2. those two are recorded under ' +
      'STS-AGENT-0353', coded('STS-AGENT-0353'));

    // --- 3. Renewal.
    const renewing = agentOf('renewing');
    const relationship = delegate(renewing);
    alice = await personToken();
    for (const asked of ['wag', 'id-jag']) {
      const got = await exchange(renewing.client, asked);
      note(got.status === 200 && claimsOf(got).scope === READ &&
        !got.json.refresh_token, '3. a ' + asked + ' is issued to an ' +
        'agent with a delegation, and is not renewable', brief(got));
    }
    // A token no sign-on session stands behind: only the exchange's own
    // projection asks for one.
    const direct = await as(plain, { grant_type: 'password',
      username: ALICE, password: 'x', scope: READ });
    const apart = { subject_token: direct.json.access_token };
    note(!!direct.json.access_token, 'fixture: a token with no session',
      brief(direct));
    for (const asked of ['access_token', 'wag', 'id-jag']) {
      const got = await exchange(renewing.client, asked, apart);
      note(refusedAs(got, 400, 'invalid_request'), '3. what the exchange ' +
        'refuses, a ' + asked + ' is refused', brief(got));
    }
    note(coded('STS-AGENT-0108') === 3, '3. each is recorded under ' +
      'STS-AGENT-0108', coded('STS-AGENT-0108'));
    const hidden = await exchange(renewing.client, 'access_token',
      { exchange_semantics: 'impersonation' });
    note(refusedAs(hidden, 400, 'invalid_request') &&
      coded('STS-AGENT-0112') === 1, '3. an impersonation the delegation ' +
      'does not allow is refused', brief(hidden));
    const first = await exchange(renewing.client, 'refresh_token');
    note(first.status === 200 && !!first.json.refresh_token &&
      claimsOf(first).scope === READ &&
      claimsOf(first).relationshipId === relationship,
    '3. an exchange may issue a refresh token', brief(first));
    const wider = await as(renewing.client, { grant_type: 'refresh_token',
      refresh_token: first.json.refresh_token, scope: READ + ' ' + WRITE });
    note(refusedAs(wider, 400, 'invalid_scope'),
      '3. a refresh asking wider than the delegation is refused',
      brief(wider));
    const second = await as(renewing.client, { grant_type: 'refresh_token',
      refresh_token: first.json.refresh_token });
    const before = claimsOf(first);
    const after = claimsOf(second);
    note(second.status === 200 && after.scope === READ &&
      after.relationshipId === relationship &&
      after.situation === before.situation && !!after.situation &&
      after.subject === before.subject && after.actor === before.actor &&
      JSON.stringify(after.act) === JSON.stringify(before.act),
    '3. a renewed token says what the first said of the agent',
    brief(second) + ' first: ' + JSON.stringify(before));
    const next = second.json.refresh_token || first.json.refresh_token;
    delegations.revoke(relationship);
    const gone = await as(renewing.client, { grant_type: 'refresh_token',
      refresh_token: next });
    note(refusedAs(gone, 400, 'invalid_grant'),
      '3. and none is issued once the delegation is revoked', brief(gone));

    // --- 3b. An agent acting for an agent, on the row between the two.
    const parent = agentOf('parent');
    const child = agentOf('child');
    const beside = agentOf('beside');
    const onto = function (from, extra) {
      const made = delegations.grant(Object.assign({ sponsor: dn,
        delegator: from.urn, delegate: child.urn, scopes: [READ],
        heldScopes: [READ], audiences: [AUDIENCE], resources: [AUDIENCE],
        expiresAt: '2099-01-01T00:00:00Z' }, extra));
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
      note(got.status === 200, 'fixture: a token held by an agent',
        brief(got));
      return { subject_token: got.json.access_token };
    };
    const onward = await heldBy(parent);
    const passed = await exchange(child.client, 'access_token', onward);
    const nested = claimsOf(passed);
    note(passed.status === 200 && nested.relationshipId === below &&
      nested.situation === 'agent-for-agent' && nested.scope === READ &&
      JSON.stringify(nested.act || {}).indexOf(parent.client) > 0 &&
      JSON.stringify(nested.act || {}).indexOf(child.client) > 0,
    '3b. a delegation between two agents is what the second is issued on',
    brief(passed));
    const other = await exchange(child.client, 'access_token',
      await heldBy(beside));
    note(refusedAs(other, 400, 'invalid_request'),
      '3b. a token an agent that did not delegate to it holds is refused',
      brief(other));
    const foreign = await exchange(child.client, 'access_token', {
      subject_token: jwtFor({ relationshipId: above, sid: 's-' + stamp }) });
    note(refusedAs(foreign, 400, 'invalid_request'), '3b. a relationship ' +
      'named by a token this service did not sign is not used',
    brief(foreign));
    delegate(parent, { delegator: bobDn, sponsor: bobDn, depth: 2,
      delegates: [child.urn] });
    const bobs = await exchange(child.client, 'access_token',
      await heldBy(parent, BOB));
    note(refusedAs(bobs, 400, 'invalid_request'), '3b. a delegation made ' +
      'under one person\'s is not used for another\'s token', brief(bobs));
    const again = await heldBy(parent);
    delegations.revoke(above);
    const ended = await exchange(child.client, 'access_token', again);
    note(refusedAs(ended, 400, 'invalid_request') ||
      refusedAs(ended, 400, 'invalid_grant'),
    '3b. revoking the first delegation refuses the second agent',
    brief(ended));

    // --- 4. The client credential, at every endpoint that asks for one.
    const stopped = agentOf('stopped');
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
      note(got.status < 400, '4. ' + name + ': an active credential is ' +
        'served', brief(got));
    }
    const open = await send('GET', authorize);
    note(open.status < 400, '4. the authorization endpoint serves it',
      open.status);
    const issued = agents.list({ agent: stopped.id }).agent.credentials[0];
    agents.act('suspendCredential', { id: stopped.id,
      credential: issued.id }, 'agd');
    const counted = coded('STS-AGENT-0161');
    for (const name of Object.keys(doors)) {
      const got = await doors[name]();
      note(got.status >= 400 && INVALID.test(String(got.json.error)) &&
        got.text.indexOf('STS-') < 0,
      '4. ' + name + ': a suspended credential is refused', brief(got));
    }
    // The answer that authenticates its caller in development mode too.
    const looked = await send('POST', '/oauth2/introspect', Object.assign({
      token: alice.json.access_token }, secret),
    'application/token-introspection+jwt');
    note(looked.status === 401 && looked.json.error === 'invalid_client',
      '4. introspection: a suspended credential is refused', brief(looked));
    const shut = await send('GET', authorize);
    note(shut.status >= 400 && !shut.location,
      '4. the authorization endpoint refuses it, and does not redirect',
      shut.status + ' ' + shut.location);
    note(coded('STS-AGENT-0161') === counted + 6,
      '4. each refusal is recorded under STS-AGENT-0161',
      counted + ' then ' + coded('STS-AGENT-0161'));
    const given = await send('POST', '/oauth2/revoke', Object.assign({
      token: 'nothing' }, secret));
    note(given.status === 200, '4. revoking a token stays possible',
      brief(given));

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
        STS_LOG_LEVEL: 'fatal', AGD_ROOT: ROOT, AGD_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings) && findings.length >= 60,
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
  run: run
};

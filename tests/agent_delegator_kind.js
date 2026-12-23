// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegator_kind.js
//
// ===========================================================================
// A DELEGATION IS THE PARTY'S THAT MADE IT, AND NOT ITS NAMESAKE'S (#3028).
//
// A person and an application of one name are two parties. A child process
// runs the whole protocol stack on an http listener of its own. The token
// exchange and WS-Trust are asked over HTTP. GNAP is asked at the method its
// derivation calls, with the record of a stored token.
//
// 1. The person delegates. The person's token gets the agent a token, and
//    the application's own token does not.
// 2. The application delegates. The mirror of 1.
// 3. An application with a name of its own delegates, and its own token
//    gets the agent a token that names the relationship.
// 4. A SAML assertion says a name and no kind. A name two parties have is
//    neither, and a name one party has is that party.
// 5. The grants that take an assertion read its subject, and nothing else
//    it says, as the delegator.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'agent_delegator_kind',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT_DIR = process.env.ADK_ROOT;
  const OUT = process.env.ADK_OUT;
  const http = require('http');
  const nodeCrypto = require('crypto');
  const HttpStatus = require(ROOT_DIR + '/common/http_status');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  let port = 0;
  function post(where, type, body) {
    return new Promise(function (resolve, reject) {
      const req = http.request({ host: '127.0.0.1', port: port,
        path: where, method: 'POST',
        headers: { 'Content-Type': type, Accept: type ===
          'application/soap+xml' ? type : 'application/json',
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
          resolve({ status: res.statusCode, text: text, json: json || {} });
        });
      });
      req.on('error', reject);
      req.end(body);
    });
  }
  const read = function (jwt) {
    return jwt ? JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url')
      .toString()) : {};
  };
  const claimsOf = function (r) {
    return read(r.json.access_token);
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
    const { GnapGrants } = require(ROOT_DIR + '/gnap/gnap_grants');
    const chain = require(ROOT_DIR +
      '/tests/protocol/token_exchange_chain_kit.js');
    const soap = require(ROOT_DIR + '/tests/protocol/wstrust_chain_kit.js');

    const server = http.createServer(app);
    await new Promise(function (r) {
      server.listen(0, '127.0.0.1', r);
    });
    port = server.address().port;
    const TOKEN = 'http://127.0.0.1:' + port + '/oauth2/token';
    const stamp = Date.now().toString(36);
    const SHARED = 'adk-shared-' + stamp;
    const PERSON = 'adk-person-' + stamp;
    const ALONE = 'adk-alone-' + stamp;
    const ISSUER = 'adk-issuer-' + stamp;
    const AUDIENCE = 'https://api.example/adk-' + stamp;
    const READ = 'adk.read';
    const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    const BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
    const TYPE = 'urn:ietf:params:oauth:token-type:';
    const pair = nodeCrypto.generateKeyPairSync('rsa',
                                                { modulusLength: 3072 });
    const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
      { kid: 'adk-' + stamp, alg: 'RS256', use: 'sig' });

    const personOf = function (name) {
      return ldap.createUser(name, { invent: false, attributes: {
        cn: name, givenName: 'A', sn: 'Kind',
        mail: name + '@example.test' } }).dn;
    };
    const clientOf = function (id, extra) {
      const made = applications.createApplication({ identifier: id,
        protocols: ['oauth2', 'oidc'], fields: Object.assign({
          oauthClientId: [id],
          oauthClientSecret: 'secret-' + id,
          oauthTokenEndpointAuthMethod: 'client_secret_post',
          oauthRedirectUri: ['https://client.example/' + id],
          oauthAllowedScope: [READ],
          oauthGrantType: [EXCHANGE, BEARER, 'client_credentials',
            'authorization_code', 'refresh_token']
        }, extra || {}) });
      note(made.ok === true, 'fixture: the application ' + id,
        JSON.stringify(made.errors));
      return applications.get(id).dn;
    };
    const sharedPerson = personOf(SHARED);
    const sharedClient = clientOf(SHARED);
    const personDn = personOf(PERSON);
    const aloneClient = clientOf(ALONE);
    const web = 'adk-web-' + stamp;
    clientOf(web);
    applications.createApplication({ identifier: 'adk-tool-' + stamp,
      protocols: ['oauth2', 'wstrust'], fields: {
        oauthClientId: ['adk-tool-' + stamp], oauthAudience: [AUDIENCE],
        oauthAllowedScope: [READ], wstrustJwtScope: [READ],
        wstrustAppliesTo: [AUDIENCE] } });
    // An assertion issuer whose own name a person here has.
    const issuerPerson = personOf(ISSUER);
    applications.createApplication({ identifier: 'adk-iss-' + stamp,
      protocols: ['oauth2'], fields: {
        oauthClientId: ['adk-iss-' + stamp],
        oauthJwks: JSON.stringify({ keys: [jwk] }),
        oauthAssertionIssuer: ISSUER } });
    note(sharedPerson && sharedClient && sharedPerson !== sharedClient,
      'fixture: a person and an application of one name',
      sharedPerson + ' ' + sharedClient);

    const agentOf = function (name) {
      const client = 'adk-' + name + '-' + stamp;
      clientOf(client);
      const id = agents.act('create', { owner: PERSON, sponsor: PERSON,
        purpose: name + ' ' + stamp }, 'adk').agent.id;
      const ready = [agents.act('activate', { id: id }, 'adk'),
        agents.act('issueCredential', { id: id, kind: 'oauth-client',
          ref: client }, 'adk'),
        hosts.create({ administrator: true, name: 'adk', realm: 'example' },
          { displayName: 'host ' + name, owners: [personDn],
            clientId: client })];
      note(ready.every(function (one) {
        return one.ok === true;
      }), 'fixture: the agent "' + name + '"',
      JSON.stringify(ready).slice(0, 400));
      return { urn: 'urn:uuid:' + id, client: client };
    };
    const delegate = function (from, agent) {
      const made = delegations.grant({ delegator: from,
        delegate: agent.urn, sponsor: personDn, operations: ['read'],
        scopes: [READ], heldScopes: [READ], audiences: [AUDIENCE],
        resources: [AUDIENCE], impersonation: true,
        expiresAt: '2099-01-01T00:00:00Z' });
      note(made.ok === true, 'fixture: a delegation', JSON.stringify(made));
      return made.ok ? made.relationship.id : '';
    };
    const as = function (client, form) {
      return post('/oauth2/token', 'application/x-www-form-urlencoded',
        new URLSearchParams(Object.assign({ client_id: client,
          client_secret: 'secret-' + client }, form)).toString());
    };
    const personToken = async function (name) {
      const redirectUri = 'https://client.example/' + web;
      const granted = await chain.authorizationCode(
        'http://127.0.0.1:' + port, { clientId: web,
          redirectUri: redirectUri, username: name, password: 'x',
          scope: READ, extra: { resource: AUDIENCE } });
      const got = await as(web, { grant_type: 'authorization_code',
        code: granted.code, code_verifier: granted.verifier,
        redirect_uri: redirectUri });
      note(claimsOf(got).username === name, 'fixture: the token of the ' +
        'person ' + name, brief(got));
      return got.json.access_token;
    };
    const clientToken = async function (name) {
      const got = await as(name, { grant_type: 'client_credentials',
        scope: READ, resource: AUDIENCE });
      note(claimsOf(got).sub && claimsOf(got).username === undefined,
        'fixture: the own token of the application ' + name, brief(got));
      return got.json.access_token;
    };
    const exchange = function (agent, subject, asked) {
      return as(agent.client, { grant_type: EXCHANGE,
        subject_token: subject, subject_token_type: TYPE + 'access_token',
        requested_token_type: TYPE + (asked || 'access_token'),
        resource: AUDIENCE, scope: READ });
    };
    const bst = function (jwt) {
      return '<wsse:BinarySecurityToken ValueType="urn:ietf:params:oauth:' +
        'token-type:jwt">' + jwt + '</wsse:BinarySecurityToken>';
    };
    const named = function (name) {
      return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:' +
        'assertion" ID="_' + nodeCrypto.randomUUID() + '"><saml:Subject>' +
        '<saml:NameID>' + name + '</saml:NameID></saml:Subject>' +
        '</saml:Assertion>';
    };
    const actAs = function (agent, inner) {
      return post('/sts', 'application/soap+xml', soap.rstWith(
        soap.usernameToken(agent.client, 'secret-' + agent.client),
        soap.JWT_TOKEN_TYPE, AUDIENCE, 'ActAs', inner));
    };
    // What a WS-Trust answer issued, or null for a fault.
    const issuedBy = function (r) {
      const found = /<wsse:BinarySecurityToken[^>]*>([^<]+)</.exec(r.text);
      return r.status === HttpStatus.OK && found ? read(found[1].trim())
        : null;
    };
    const grants = new GnapGrants(GnapGrants.defaultDeps());
    const derive = function (agent, record) {
      return grants.projectDerived({ id: 'g-' + nodeCrypto.randomUUID(),
        client: { identifier: agent.client, instanceId: agent.client } },
      applications.get(agent.client), Object.assign({
        jti: nodeCrypto.randomUUID(),
        exp: Math.floor(Date.now() / 1000) + 600 }, record),
      [{ access: [{ actions: [READ], locations: [AUDIENCE] }] }], null);
    };
    const ofPerson = function (name) {
      return { sub: 'urn:uuid:' + String(ldap.existingUserEntry(name)
        .attributes.entryuuid[0]), username: name, instanceId: web };
    };
    const ofClient = function (name) {
      return { sub: null, username: '', instanceId: name };
    };

    // Every door, for a token of the person and one of the application.
    const doors = async function (agent, name, who) {
      const token = who === 'person' ? await personToken(name)
        : await clientToken(name);
      const record = who === 'person' ? ofPerson(name) : ofClient(name);
      const got = await exchange(agent, token);
      const soapy = await actAs(agent, bst(token));
      const derived = derive(agent, record);
      return {
        exchange: { id: got.status === HttpStatus.OK
          ? claimsOf(got).relationshipId || 'none' : '', text: brief(got) },
        'WS-Trust': { id: issuedBy(soapy)
          ? issuedBy(soapy).relationshipId || 'none' : '',
        text: soapy.status + ' ' + soapy.text.slice(-700) },
        GNAP: { id: derived.ok ? derived.relationshipId : '',
          text: JSON.stringify(derived) }
      };
    };
    const expect = async function (label, agent, name, who, id) {
      const got = await doors(agent, name, who);
      Object.keys(got).forEach(function (door) {
        note(got[door].id === id, label + ', at ' + door, got[door].text);
      });
    };

    // --- 1. The person delegates.
    const first = agentOf('first');
    const hers = delegate(sharedPerson, first);
    await expect('1. the person\'s token is served on their delegation',
      first, SHARED, 'person', hers);
    await expect('1. and the application\'s of that name is refused',
      first, SHARED, 'application', '');
    for (const asked of ['wag', 'id-jag']) {
      const got = await exchange(first, await clientToken(SHARED), asked);
      note(got.status === HttpStatus.BAD_REQUEST && !got.json.access_token,
        '1. nor is it a ' + asked, brief(got));
    }

    // --- 2. The application delegates.
    const second = agentOf('second');
    const its = delegate(sharedClient, second);
    await expect('2. the person\'s token is refused on the application\'s ' +
      'delegation', second, SHARED, 'person', '');
    const own = await exchange(second, await clientToken(SHARED));
    note(own.status === HttpStatus.OK &&
      claimsOf(own).relationshipId === its,
    '2. and the application\'s own token is served', brief(own));
    const kept = derive(second, ofClient(SHARED));
    note(kept.ok === true && kept.relationshipId === its,
      '2. and its own GNAP token', JSON.stringify(kept));

    // --- 3. An application no person shares a name with.
    const third = agentOf('third');
    const alone = delegate(aloneClient, third);
    await expect('3. an application\'s own token is served on its own ' +
      'delegation', third, ALONE, 'application', alone);
    await expect('3. and the token of an application that delegated nothing ' +
      'is refused', third, web, 'application', '');

    // --- 4. A name with no kind.
    const both = await actAs(first, named(SHARED));
    note(!issuedBy(both), '4. an assertion that names two parties is ' +
      'neither\'s', both.status + ' ' + both.text.slice(-500));
    const fourth = agentOf('fourth');
    const theirs = delegate(personDn, fourth);
    const one = await actAs(fourth, named(PERSON));
    note((issuedBy(one) || {}).relationshipId === theirs,
      '4. and one that names one person is theirs',
      one.status + ' ' + one.text.slice(-500));

    // --- 5. An assertion's subject, and not its issuer or its act.
    const fifth = agentOf('fifth');
    delegate(issuerPerson, fifth);
    const now = Math.floor(Date.now() / 1000);
    const head = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT',
      kid: jwk.kid })).toString('base64url');
    const assertion = function (claims) {
      const signed = head + '.' + Buffer.from(JSON.stringify(Object.assign({
        iss: ISSUER, sub: PERSON, aud: TOKEN, iat: now, exp: now + 120,
        scope: READ, jti: nodeCrypto.randomUUID() }, claims)))
        .toString('base64url');
      return signed + '.' + nodeCrypto.sign('sha256', Buffer.from(signed),
        pair.privateKey).toString('base64url');
    };
    const bearer = function (claims) {
      return as(fifth.client, { grant_type: BEARER, resource: AUDIENCE,
        scope: READ, assertion: assertion(claims) });
    };
    const aside = await bearer({ act: { sub: ISSUER } });
    note(aside.status === HttpStatus.BAD_REQUEST && !aside.json.access_token,
      '5. a delegation from whoever is named as the issuer or the actor is ' +
      'not the subject\'s', brief(aside));
    const right = await bearer({ sub: ISSUER });
    note(right.status === HttpStatus.OK, '5. and is, when they are the ' +
      'subject', brief(right));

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
  const out = path.join(os.tmpdir(), 'adk-' + process.pid + '-' +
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
        STS_LOG_LEVEL: 'fatal', ADK_ROOT: ROOT, ADK_OUT: out }),
      encoding: 'utf8', timeout: 180000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
  }
  if (t.check(Array.isArray(findings) && findings.length >= 50,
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
  name: 'agent_delegator_kind',
  describe: 'An agent acts on the delegation of the party that was ' +
    'authenticated, a person or an application, at every door (#3028)',
  run: run
};

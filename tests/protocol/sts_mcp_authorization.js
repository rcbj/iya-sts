// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_mcp_authorization.js
//
// ===========================================================================
// MODEL CONTEXT PROTOCOL AUTHORIZATION (revision 2026-07-28), WITH THIS
// SERVICE AS THE IDENTITY PROVIDER AND AUTHORIZATION SERVER (#3716), OVER HTTP.
//
// The MCP client and the MCP servers are `mcp_kit.js`'s, written from the
// specification. The client starts with an MCP server's address and nothing
// else. `sts_mcp_agentgateway.js` is the same with a server nobody here wrote.
//
//  1. DISCOVERY: from the server's challenge to the realm's metadata, at every
//     address the specification lists, and what a client must find there.
//  2. A CLIENT REGISTERED BEFOREHAND, public, on the person's machine: PKCE,
//     `resource`, the consent page naming where the answer goes, `iss`, and a
//     token for that server alone.
//  3. THE TOKEN'S AUDIENCE: another MCP server of the realm refuses it, and so
//     does a server of another realm. A token for no server is refused.
//  4. WHAT MUST BE REFUSED: no PKCE, `plain`, a wrong verifier, a code used
//     twice, an address nobody registered, a `resource` that was not asked for,
//     and one that is not registered.
//  5. THE SERVER'S ADDRESS WRITTEN ANOTHER WAY is the registered server's.
//  6. STEP-UP: a tool that needs more answers 403 with the scope; the person
//     is asked for it, and the new token runs both tools.
//  7. REFRESH: rotated, still for that server, the old one dead, and the
//     family with it.
//  8. A CLIENT THAT DESCRIBES ITSELF: listed; not listed; and, with any
//     publisher accepted, still not at an internal address.
//  9. DYNAMIC CLIENT REGISTRATION.
// 10. THE OAUTH CLIENT CREDENTIALS EXTENSION, with a key.
// 11. A CLIENT IN A BROWSER: what a page may read, and what it may not.
// 12. THIS SERVICE'S OWN API as the protected resource: discovered the same
//     way, and a client that only found it gets nothing.
// 13. ENTERPRISE-MANAGED AUTHORIZATION: a company's realm issues the identity
//     assertion, the MCP server's realm redeems it for an agent the person
//     delegated to, and the MCP server takes the token.
// 14. PRODUCT MODE: a client with a key, a pushed request and a DPoP-bound
//     token, which is refused at the MCP server without its proof.
//
// `local: true`.
// ===========================================================================

const assert = require('assert');
const nodeCrypto = require('crypto');
const K = require('./oauth_wire_kit.js').kit('sts_mcp_authorization');
const M = require('./mcp_kit.js');
const agents = require('./agent_job_kit.js');
const exchanges = require('./agent_exchange_kit.js');
const platforms = require('./agent_platform_kit.js');
const HttpStatus = require('../../common/http_status');

const log = K.log;
const CODE = 'authorization_code';
const ASSERTION = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const people = M.people(K);
const PASSWORD = people.PASSWORD;
const LOOPBACK = people.LOOPBACK;
const { realmFor, authorize, publicClient, documentHost } = people;
const TOOLS = { search: 'tools.read', publish: 'tools.write' };

// An MCP server of a realm, and the application that represents it there.
async function mcpServer(realm, name) {
  log.debug('Entering mcpServer(). ' + name);
  const server = await M.server({ tools: TOOLS });
  server.application = 'mcp-' + name + '-' + K.STAMP;
  server.read = server.url + '/tools.read';
  server.write = server.url + '/tools.write';
  await K.ok(K.rb(realm.id) + '/admin-api/applications/create', {
    identifier: server.application, name: 'Tools of ' + name,
    kind: 'oauth2-resource-server', protocols: ['oauth2'],
    fields: { oauthAudience: [server.url],
              oauthPermissionBaseUri: server.url,
              oauthPermission: ['tools.read', 'tools.write'] } });
  server.protect(realm.issuer, realm.keys, { 'tools.read': server.read,
                                             'tools.write': server.write });
  log.debug('Leaving mcpServer(). ' + server.url);
  return server;
}

function run(server, tool, token, headers) {
  log.debug('Entering run(). ' + tool);
  log.debug('Leaving run().');
  return M.call(server.url, 'tools/call', { name: tool, arguments: {} },
                Object.assign({ Authorization: 'Bearer ' + token },
                              headers || {}));
}

function proofFor(key, server, token) {
  log.debug('Entering proofFor().');
  log.debug('Leaving proofFor().');
  return K.dpop(key, 'POST', server.url, { ath: nodeCrypto
    .createHash('sha256').update(token).digest('base64url') });
}

// Holds that a call was refused as `why` and that the tool did not run.
async function refused(what, server, tool, token, why) {
  log.debug('Entering refused(). ' + what);
  const before = server.calls.length;
  const r = await run(server, tool, token);
  K.check(what, function () {
    assert.ok(!r.ok && server.calls.length === before, r.text);
    assert.strictEqual(server.refused[server.refused.length - 1], why);
  });
  log.debug('Leaving refused().');
  return r;
}

async function discovery(realm, server) {
  log.debug('Entering discovery().');
  const found = await M.discover(server.url);
  K.check('1. from the MCP server\'s address, a client finds this realm',
          function () {
    assert.strictEqual(found.issuer, realm.issuer);
  });
  K.check('1. at each address the specification lists for its issuer',
          function () {
    assert.deepStrictEqual(found.tried.map(function (one) {
      return [one.status, one.issuer];
    }), found.tried.map(function () {
      return [HttpStatus.OK, realm.issuer];
    }));
  });
  K.check('1. and what a client must see before it goes on', function () {
    const as = found.server;
    assert.ok(as.code_challenge_methods_supported.indexOf('S256') >= 0);
    assert.strictEqual(as.authorization_response_iss_parameter_supported,
                       true);
    assert.ok(as.authorization_endpoint && as.token_endpoint);
    [CODE, 'refresh_token', 'client_credentials'].forEach(function (one) {
      assert.ok(as.grant_types_supported.indexOf(one) >= 0, one);
    });
    assert.ok(as.token_endpoint_auth_methods_supported.indexOf('none') >= 0 &&
      as.token_endpoint_auth_methods_supported.indexOf('private_key_jwt') >=
        0, String(as.token_endpoint_auth_methods_supported));
  });
  log.debug('Leaving discovery().');
}

async function registered(realm, server) {
  log.debug('Entering registered().');
  const client = await publicClient(realm, 'desk');
  const done = await authorize(realm, client, server);
  K.check('2. a registered public client gets a token', function () {
    assert.ok(done.token && done.token.status === HttpStatus.OK &&
              done.token.json.access_token, K.shown(done.token || done.last));
  });
  const view = (done.opened || {}).view || {};
  K.check('2. the consent page names the host the answer goes to',
          function () {
    assert.strictEqual(view.redirectHost, new URL(LOOPBACK).host,
                       JSON.stringify(view).slice(0, 600));
  });
  const said = M.claims(done.token.json.access_token);
  K.check('2. the token is for that MCP server and nothing else', function () {
    assert.deepStrictEqual([].concat(said.aud), [server.url]);
    assert.strictEqual(said.iss, realm.issuer);
    assert.strictEqual(said.client_id, client.id);
    assert.deepStrictEqual(String(said.scope).split(' '), ['tools.read']);
  });
  const ran = await run(server, 'search', done.token.json.access_token);
  K.check('2. and the MCP server runs the tool for the person', function () {
    assert.ok(ran.ok, ran.text);
    assert.strictEqual(server.calls[0].claims.sub, said.sub);
    assert.ok(/^urn:uuid:/.test(said.sub), said.sub);
  });
  log.debug('Leaving registered().');
  return { client: client, done: done, token: done.token.json };
}

async function audiences(realm, server, other, held) {
  log.debug('Entering audiences().');
  await refused('3. another MCP server of the realm refuses the token', other,
                'search', held.token.access_token, 'audience');
  const plain = await authorize(realm, held.client, server,
    { scope: 'openid', ask: { resource: undefined },
      spend: { resource: undefined } });
  await refused('3. a token asked for with no resource is good at none',
                server, 'search', plain.token.json.access_token, 'audience');
  const parts = held.token.access_token.split('.');
  const forged = Buffer.from(JSON.stringify(Object.assign(
    M.claims(held.token.access_token), { aud: other.url })))
    .toString('base64url');
  await refused('3. nor can its audience be changed', other, 'search',
                [parts[0], forged, parts[2]].join('.'), 'signature');
  log.debug('Leaving audiences().');
}

async function mustRefuse(realm, server, held) {
  log.debug('Entering mustRefuse().');
  const client = held.client;
  for (const one of [
    ['no PKCE', { code_challenge: undefined,
                  code_challenge_method: undefined }],
    ['PKCE plain', { code_challenge_method: 'plain' }]]) {
    const got = await authorize(realm, client, server, { ask: one[1] });
    K.check('4. ' + one[0] + ' is refused, at the client\'s own address',
            function () {
      assert.ok(got.answer && !got.answer.get('code') &&
                got.answer.get('error') === 'invalid_request',
                K.shown(got.last));
    });
  }
  const away = await authorize(realm, client, server,
    { ask: { redirect_uri: 'http://127.0.0.1:33418/other' } });
  K.check('4. an address nobody registered is refused, and the browser is ' +
          'not sent there', function () {
    assert.ok(away.last.status >= HttpStatus.BAD_REQUEST &&
              !away.last.location, K.shown(away.last));
  });
  const stranger = await authorize(realm, client, server,
    { resource: 'https://unknown-' + K.STAMP + '.example.com/mcp',
      scope: 'openid' });
  K.check('4. a resource that is not registered is refused', function () {
    const error = stranger.answer && stranger.answer.get('error') ||
      ((stranger.token || {}).json || {}).error;
    assert.strictEqual(error, 'invalid_target', K.shown(stranger.last));
  });
  const wrong = await authorize(realm, client, server,
    { spend: { code_verifier: 'x'.repeat(43) } });
  K.check('4. a wrong verifier gets no token', function () {
    assert.ok(wrong.token.status === HttpStatus.BAD_REQUEST &&
              wrong.token.json.error === 'invalid_grant',
              K.shown(wrong.token));
  });
  const moved = await authorize(realm, client, server,
    { spend: { resource: held.other.url } });
  K.check('4. nor does the code for another MCP server\'s resource',
          function () {
    assert.ok(moved.token.status === HttpStatus.BAD_REQUEST &&
              moved.token.json.error === 'invalid_target',
              K.shown(moved.token));
  });
  const twice = await authorize(realm, client, server);
  const again = await twice.spend();
  K.check('4. nor a code used twice', function () {
    assert.ok(twice.token.status === HttpStatus.OK &&
              again.status === HttpStatus.BAD_REQUEST &&
              again.json.error === 'invalid_grant', K.shown(again));
  });
  log.debug('Leaving mustRefuse().');
}

async function spelled(realm, server, held) {
  log.debug('Entering spelled().');
  const loud = server.url.replace('http://localhost', 'HTTP://LocalHost');
  const got = await authorize(realm, held.client, server, { resource: loud });
  K.check('5. a client may write the scheme and host in capitals, and the ' +
          'token carries the registered address', function () {
    assert.ok(got.token && got.token.status === HttpStatus.OK,
              K.shown(got.token || got.last));
    assert.deepStrictEqual([].concat(M.claims(got.token.json.access_token)
      .aud), [server.url]);
  });
  const slash = await authorize(realm, held.client, server,
    { resource: server.url + '/', scope: 'openid' });
  K.check('5. a slash after the path is another address', function () {
    const token = slash.token && slash.token.json.access_token;
    assert.ok(!token || [].concat(M.claims(token).aud)
      .indexOf(server.url) < 0, K.shown(slash.token || slash.last));
  });
  log.debug('Leaving spelled().');
}

async function stepUp(realm, server, held) {
  log.debug('Entering stepUp().');
  const r = await refused('6. a tool that needs more is not run', server,
    'publish', held.token.access_token, 'scope');
  K.check('6. and the answer says what it needs', function () {
    assert.strictEqual(r.status, HttpStatus.FORBIDDEN);
    assert.strictEqual(r.challenge.error, 'insufficient_scope');
    assert.strictEqual(r.challenge.scope, server.write);
  });
  const more = await authorize(realm, held.client, server,
    { scope: server.read + ' ' + r.challenge.scope });
  K.check('6. the person is asked for the scope that is new', function () {
    const asked = JSON.stringify(((more.opened || {}).view || {}).scopes);
    assert.ok(asked && asked.indexOf('tools.write') >= 0, asked);
  });
  const search = await run(server, 'search', more.token.json.access_token);
  const publish = await run(server, 'publish', more.token.json.access_token);
  K.check('6. and the new token runs both tools', function () {
    assert.ok(search.ok && publish.ok, search.text + publish.text);
  });
  log.debug('Leaving stepUp().');
}

async function refresh(realm, server) {
  log.debug('Entering refresh().');
  const client = await publicClient(realm, 'stay');
  const done = await authorize(realm, client, server,
    { scope: server.read + ' offline_access' });
  const first = done.token.json.refresh_token;
  const ask = function (token, more) {
    return K.send(done.found.server.token_endpoint, { form: Object.assign({
      grant_type: 'refresh_token', client_id: client.id, refresh_token: token,
      resource: server.url }, more || {}) });
  };
  const next = await ask(first);
  K.check('7. a refresh token gives another token for that server',
          function () {
    assert.ok(next.status === HttpStatus.OK, K.shown(next));
    assert.deepStrictEqual([].concat(M.claims(next.json.access_token).aud),
                           [server.url]);
  });
  K.check('7. and is replaced', function () {
    assert.ok(next.json.refresh_token && next.json.refresh_token !== first);
  });
  const old = await ask(first);
  const family = await ask(next.json.refresh_token);
  K.check('7. the old one is dead, and presenting it ends the new one',
          function () {
    assert.ok(old.status === HttpStatus.BAD_REQUEST &&
              old.json.error === 'invalid_grant', K.shown(old));
    assert.ok(family.status === HttpStatus.BAD_REQUEST &&
              family.json.error === 'invalid_grant', K.shown(family));
  });
  log.debug('Leaving refresh().');
}

async function describesItself(realm, server) {
  log.debug('Entering describesItself().');
  const host = await documentHost({ client_name: 'A coding tool',
    redirect_uris: [LOOPBACK], grant_types: [CODE, 'refresh_token'],
    response_types: ['code'], token_endpoint_auth_method: 'none',
    scope: 'openid ' + server.read });
  await K.set(realm.id, 'oauth2.clientIdMetadataDocuments', true);
  await K.set(realm.id, 'oauth2.clientIdMetadataInternalAddresses', true);
  const found = await M.discover(server.url);
  K.check('8. the realm says it takes a client that describes itself',
          function () {
    assert.strictEqual(found.server.client_id_metadata_document_supported,
                       true);
  });
  const client = { id: host.origin + '/tool.json', redirect: LOOPBACK };
  let got = await authorize(realm, client, server);
  K.check('8. one nobody listed is refused, and not looked at', function () {
    assert.ok(got.last.status >= HttpStatus.BAD_REQUEST &&
              !got.last.location, K.shown(got.last));
    assert.strictEqual(host.hits.length, 0);
  });
  // Any publisher is any PUBLIC one: this host is on the suite's network.
  await K.set(realm.id, 'oauth2.clientIdMetadataAnyPublisher', true);
  got = await authorize(realm, client, server);
  K.check('8. with any publisher accepted, one at an internal address is ' +
          'not dialled', function () {
    assert.ok(got.last.status >= HttpStatus.BAD_REQUEST &&
              !got.last.location, K.shown(got.last));
    assert.strictEqual(host.hits.length, 0);
  });
  await K.set(realm.id, 'oauth2.clientIdMetadataAnyPublisher', false);
  await K.set(realm.id, 'oauth2.clientIdMetadataAllowed', host.origin);
  got = await authorize(realm, client, server);
  const view = (got.opened || {}).view || {};
  K.check('8. listed, the person is shown its host, that nobody checked it, ' +
          'and that it answers on their own machine', function () {
    const about = (view.clientDisplay || {}).document || {};
    assert.ok(about.host === new URL(host.origin).host &&
              about.reviewed === false && about.loopbackOnly === true,
              JSON.stringify(view).slice(0, 800));
  });
  const ran = await run(server, 'search', got.token.json.access_token);
  K.check('8. and it has a token the MCP server takes', function () {
    assert.ok(ran.ok, ran.text);
    assert.strictEqual(M.claims(got.token.json.access_token).client_id,
                       client.id);
  });
  const silent = await authorize(realm, client, server,
    { ask: { scope: undefined } });
  K.check('8. a request that names no scope is asked about too', function () {
    assert.ok(silent.opened, K.shown(silent.last));
  });
  log.debug('Leaving describesItself().');
}

async function registersItself(realm, server) {
  log.debug('Entering registersItself().');
  const found = await M.discover(server.url);
  const made = await K.send(found.server.registration_endpoint, { json: {
    client_name: 'An older tool', redirect_uris: [LOOPBACK],
    application_type: 'native', grant_types: [CODE, 'refresh_token'],
    response_types: ['code'], token_endpoint_auth_method: 'none',
    scope: 'openid ' + server.read } });
  K.check('9. a client registers itself', function () {
    assert.ok(made.status === HttpStatus.CREATED && made.json.client_id &&
              !made.json.client_secret, K.shown(made));
  });
  const got = await authorize(realm, { id: made.json.client_id,
                                       redirect: LOOPBACK }, server);
  const ran = await run(server, 'search', got.token.json.access_token);
  K.check('9. and has a token the MCP server takes', function () {
    assert.ok(ran.ok, ran.text);
  });
  log.debug('Leaving registersItself().');
}

function signed(realm, id, key) {
  log.debug('Entering signed().');
  const now = Math.floor(Date.now() / 1000);
  log.debug('Leaving signed().');
  return { client_assertion_type: ASSERTION,
    client_assertion: K.jws('ES256', { typ: 'client-authentication+jwt',
                                       kid: key.kid },
      { iss: id, sub: id, aud: realm.issuer, jti: K.rand(12), iat: now,
        exp: now + 60 }, key) };
}

// A client that has a key and is granted the MCP server's reading.
async function keyClient(realm, server, name, more) {
  log.debug('Entering keyClient(). ' + name);
  const id = 'mcp-' + name + '-' + K.STAMP;
  const key = K.keyPair('ES256', name);
  await K.app(realm.id, id, Object.assign({ oauthClientId: id,
    oauthTokenEndpointAuthMethod: 'private_key_jwt',
    oauthJwks: JSON.stringify({ keys: [key.jwk] }),
    oauthAllowedScope: ['openid', server.read],
    oauthDelegatedPermission: [server.read] }, more));
  log.debug('Leaving keyClient().');
  return { id: id, key: key, form: function () {
    return signed(realm, id, key);
  } };
}

async function machine(realm, server) {
  log.debug('Entering machine().');
  const client = await keyClient(realm, server, 'job',
                                 { oauthGrantType: ['client_credentials'] });
  const found = await M.discover(server.url);
  const ask = function (more) {
    return K.send(found.server.token_endpoint, { form: Object.assign({
      grant_type: 'client_credentials', client_id: client.id,
      resource: server.url, scope: server.read }, client.form(), more) });
  };
  const none = await ask();
  K.check('10. a client an administrator gave no role gets no token',
          function () {
    assert.ok(none.status === HttpStatus.BAD_REQUEST &&
              none.json.error === 'invalid_scope', K.shown(none));
  });
  const role = 'reader@' + server.application;
  const roles = K.rb(realm.id) + '/admin-api/roles/';
  await K.ok(roles + 'create-role', { role: 'reader',
                                      application: server.application });
  await K.ok(roles + 'add-member', { role: role, kind: 'application',
                                     member: client.id });
  await K.ok(roles + 'add-permission', { role: role,
                                         permission: server.read });
  const got = await ask();
  const ran = await run(server, 'search', got.json.access_token);
  K.check('10. client credentials with a key: a token for the MCP server, ' +
          'with no person', function () {
    assert.ok(ran.ok, K.shown(got) + ran.text);
    const said = M.claims(got.json.access_token);
    assert.deepStrictEqual([].concat(said.aud), [server.url]);
    assert.strictEqual(said.client_id, client.id);
  });
  const forged = await ask(signed(realm, client.id,
                                  K.keyPair('ES256', client.key.kid)));
  K.check('10. and none with another key', function () {
    assert.ok(forged.status === HttpStatus.UNAUTHORIZED &&
              forged.json.error === 'invalid_client', K.shown(forged));
  });
  log.debug('Leaving machine().');
}

async function inBrowser(realm, server) {
  log.debug('Entering inBrowser().');
  const page = 'https://page-' + K.STAMP + '.example.com';
  const found = await M.discover(server.url);
  const allowed = async function (url, preflight) {
    const r = await fetch(url, { method: preflight ? 'OPTIONS' : 'GET',
      redirect: 'manual', headers: Object.assign({ Origin: page }, preflight
        ? { 'Access-Control-Request-Method': 'POST' } : {}) });
    await r.arrayBuffer();
    assert.strictEqual(r.headers.get('access-control-allow-credentials'),
                       null);
    return r.headers.get('access-control-allow-origin') === page;
  };
  const says = {};
  for (const one of found.tried) {
    says[one.url] = await allowed(one.url);
  }
  says[found.server.jwks_uri] = await allowed(found.server.jwks_uri);
  says[found.server.token_endpoint] =
    await allowed(found.server.token_endpoint, true);
  K.check('11. a page on any origin may read the metadata and the keys, and ' +
          'ask the token endpoint, where clients describe themselves',
  function () {
    assert.ok(Object.values(says).every(Boolean), JSON.stringify(says));
  });
  const form = new URLSearchParams({ grant_type: CODE, code: 'x',
    client_id: 'mcp-desk-' + K.STAMP, redirect_uri: LOOPBACK });
  const r = await fetch(found.server.token_endpoint, { method: 'POST',
    headers: { Origin: page }, body: form });
  await r.arrayBuffer();
  const door = await allowed(found.server.authorization_endpoint, true);
  K.check('11. it may not read an answer to somebody else\'s client, nor ' +
          'call the authorization endpoint', function () {
    assert.strictEqual(r.headers.get('access-control-allow-origin'), null);
    assert.strictEqual(door, false);
  });
  log.debug('Leaving inBrowser().');
}

async function ownApi(realm, server, held) {
  log.debug('Entering ownApi().');
  const api = realm.base + '/account-api';
  const r = await K.send(api + '/me');
  const told = M.challenge(r.headers.get
    ? r.headers.get('www-authenticate') : r.headers['www-authenticate']);
  const about = await M.get(told.resource_metadata || api);
  K.check('12. this service\'s own API says where a token for it comes from',
          function () {
    assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED, K.shown(r));
    assert.strictEqual(about.status, HttpStatus.OK, about.text);
    assert.strictEqual(about.json.resource, api);
    assert.deepStrictEqual(about.json.authorization_servers, [realm.issuer]);
    assert.ok(about.json.scopes_supported.indexOf('account:manage') >= 0);
  });
  const wrong = await K.send(api + '/me', { headers: {
    Authorization: 'Bearer ' + held.token.access_token } });
  K.check('12. and takes no MCP server\'s token', function () {
    assert.ok(wrong.status >= HttpStatus.BAD_REQUEST &&
              wrong.json.error === 'invalid_token', K.shown(wrong));
  });
  const got = await authorize(realm, held.client, server,
    { resource: api, scope: 'account:manage' });
  K.check('12. a client that only found it is not given its scope',
          function () {
    const token = got.token && got.token.json.access_token;
    assert.ok(!token || String(M.claims(token).scope || '').split(' ')
      .indexOf('account:manage') < 0, K.shown(got.token || got.last));
  });
  log.debug('Leaving ownApi().');
}

// THE EXTENSION'S TWO SERVERS. `company` signs the person in; `there` has the
// MCP server, whose Resource Authorization Server trusts the company's realm.
async function enterprise() {
  log.debug('Entering enterprise().');
  const company = await realmFor('mcpe', 'development', {
    'keys.signingAlgorithms': 'RS256,ES256' });
  await K.set(company.id, 'oauth2.consentRequired', false);
  const id = await K.realm('mcpt', 'development', { 'mail.transport': 'off',
    'keys.signingAlgorithms': 'RS256,ES256' });
  const base = K.rb(id);
  const server = await M.server({ tools: { search: exchanges.SCOPE } });
  const world = await exchanges.world(base, [], server.url,
                                      server.url + '/');
  await agents.classify(base, 'read=read,list=read,' + exchanges.SCOPE +
    '=read,' + world.scope + '=read');
  await agents.admin(base, '/authorization-servers/create',
    { id: 'tools', label: 'The MCP server\'s authorization server' });
  const ras = await M.serverMetadata(base + '/tools');
  server.protect(ras.server.issuer, ras.server.jwks_uri,
                 { [exchanges.SCOPE]: world.scope });
  const about = (await M.serverMetadata(company.issuer)).server;
  const keys = (await M.get(about.jwks_uri)).json.keys.filter(function (one) {
    return one.kty === 'RSA' || one.kty === 'EC';
  });
  const login = 'login-' + K.STAMP;
  await agents.admin(base, '/federation/create', { id: login,
    role: 'service-provider', protocol: 'oidc', peer: about.issuer });
  await agents.admin(base, '/agent-platforms/register', {
    name: 'The company', profile: 'id-jag', issuer: about.issuer,
    jwks: JSON.stringify({ keys: keys }), federation: login,
    scopes: [world.scope], audiences: [server.url] });
  await agents.admin(base, '/authorization-servers/set', { id: 'tools',
    member: 'resource_authorization', value: { issuers: [
      { issuer: about.issuer, federation: login }],
    policy: { scopes: [world.scope] } } });
  await agents.admin(base, '/applications/set', { application: world.tool,
    attribute: 'oauthResourceAuthorizationServer', value: 'tools' });
  const found = await M.discover(server.url);
  K.check('13. the MCP server\'s authorization server says it redeems an ' +
          'identity assertion', function () {
    assert.ok(found.server.authorization_grant_profiles_supported.indexOf(
      'urn:ietf:params:oauth:grant-profile:id-jag') >= 0);
  });
  const agent = await world.agent('client');
  const redirect = 'https://' + agent.client + '.example.com/callback';
  const secret = K.rand(24);
  await K.app(company.id, agent.client, { oauthClientId: agent.client,
    oauthClientSecret: secret, oauthRedirectUri: [redirect],
    oauthTokenEndpointAuthMethod: 'client_secret_post',
    oauthGrantType: [CODE, exchanges.EXCHANGE], oauthResponseType: ['code'],
    oauthIdentityAssertionAudience: [found.issuer] });
  const b = K.browser();
  const proof = K.pkce();
  const first = await b.go(about.authorization_endpoint + '?' +
    new URLSearchParams({ response_type: 'code', client_id: agent.client,
      redirect_uri: redirect, scope: 'openid', state: 'e',
      code_challenge: proof.challenge, code_challenge_method: 'S256' }));
  const back = K.answerAt(await K.signIn(company.id, b, first,
    company.person, PASSWORD), redirect);
  const signedIn = await K.send(about.token_endpoint, { form: {
    grant_type: CODE, code: back.get('code'), redirect_uri: redirect,
    client_id: agent.client, client_secret: secret,
    code_verifier: proof.verifier } });
  const assertion = function (audience) {
    return K.send(about.token_endpoint, { form: {
      grant_type: exchanges.EXCHANGE, client_id: agent.client,
      client_secret: secret, subject_token: signedIn.json.id_token,
      subject_token_type: exchanges.TYPE + 'id_token',
      requested_token_type: exchanges.TYPE + 'id-jag', audience: audience,
      resource: server.url, scope: world.scope } });
  };
  const jag = await assertion(found.issuer);
  K.check('13. the company\'s identity provider issues it, naming the MCP ' +
          'server and its authorization server', function () {
    assert.ok(jag.status === HttpStatus.OK && jag.json.issued_token_type ===
              exchanges.TYPE + 'id-jag' && jag.json.token_type === 'N_A',
              K.shown(jag));
    const said = M.claims(jag.json.access_token);
    assert.strictEqual(said.aud, found.issuer);
    assert.deepStrictEqual([].concat(said.resource), [server.url]);
    assert.strictEqual(said.client_id, agent.client);
  });
  const elsewhere = await assertion('https://other-' + K.STAMP +
                                    '.example.com');
  K.check('13. and for no authorization server its administrator did not ' +
          'list', function () {
    assert.ok(elsewhere.status === HttpStatus.BAD_REQUEST &&
              elsewhere.json.error === 'invalid_target', K.shown(elsewhere));
  });
  await refused('13. the assertion itself is no access token', server,
                'search', jag.json.access_token, 'typ');
  await agents.admin(base, '/users/federation-link', { user: world.username,
    relationship: login, subject: M.claims(jag.json.access_token).sub });
  const holder = K.keyPair('ES256', 'holder');
  const redeem = function () {
    return world.token(agent.client, { grant_type: platforms.GRANT,
      assertion: jag.json.access_token, scope: world.scope,
      resource: server.url }, found.server.token_endpoint,
    { DPoP: K.dpop(holder, 'POST', found.server.token_endpoint) });
  };
  const got = await redeem();
  K.check('13. the MCP server\'s authorization server redeems it, with no ' +
          'page shown to anybody', function () {
    assert.ok(exchanges.issued(got), got.text.slice(0, 400));
    const said = M.claims(got.json.access_token);
    assert.deepStrictEqual([].concat(said.aud), [server.url]);
    assert.strictEqual(said.iss, found.issuer);
    assert.strictEqual(said.act.sub, agent.urn);
  });
  const token = got.json.access_token;
  const ran = await M.call(server.url, 'tools/call', { name: 'search',
    arguments: {} }, { Authorization: 'DPoP ' + token,
    DPoP: proofFor(holder, server, token) });
  K.check('13. and the MCP server runs the tool', function () {
    assert.ok(ran.ok, ran.text + ' ' + server.refused.join());
  });
  const again = await redeem();
  K.check('13. an assertion is good once', function () {
    assert.ok(again.status === HttpStatus.BAD_REQUEST &&
              again.json.error === 'invalid_grant', again.text.slice(0, 300));
  });
  server.close();
  log.debug('Leaving enterprise().');
}

async function product() {
  log.debug('Entering product().');
  const realm = await realmFor('mcpp', 'product',
                               { 'authn.allowOptionalSecondFactor': 'true' });
  const server = await mcpServer(realm, 'product');
  const redirect = 'https://agent-' + K.STAMP + '.example.com/callback';
  const client = await keyClient(realm, server, 'app', {
    oauthRedirectUri: [redirect], oauthGrantType: [CODE, 'refresh_token'],
    oauthResponseType: ['code'] });
  const holder = K.keyPair('ES256', 'holder');
  Object.assign(client, { redirect: redirect, pushes: true,
    headers: function (url) {
      return { DPoP: K.dpop(holder, 'POST', url) };
    } });
  const got = await authorize(realm, client, server);
  K.check('14. product mode: a client with a key gets a token bound to one',
          function () {
    assert.ok(got.token && got.token.status === HttpStatus.OK &&
              got.token.json.token_type === 'DPoP',
              K.shown(got.token || got.last));
    const said = M.claims(got.token.json.access_token);
    assert.deepStrictEqual([].concat(said.aud), [server.url]);
    assert.strictEqual(said.cnf.jkt, K.thumbprint(holder.jwk));
  });
  const token = got.token.json.access_token;
  await refused('14. the MCP server refuses it without its proof', server,
                'search', token, 'proof');
  const ran = await run(server, 'search', token, {
    Authorization: 'DPoP ' + token,
    DPoP: proofFor(holder, server, token) });
  K.check('14. and takes it with one', function () {
    assert.ok(ran.ok, ran.text + ' ' + server.refused.join());
  });
  const bare = await K.send(got.found.server.authorization_endpoint + '?' +
    new URLSearchParams({ response_type: 'code', client_id: client.id,
      redirect_uri: redirect, scope: server.read, resource: server.url }));
  K.check('14. a request without PKCE, not pushed, is refused', function () {
    const said = K.answerAt(bare, redirect);
    assert.ok(!K.toSignIn(bare) && !(said && said.get('code')) &&
              (bare.status >= HttpStatus.BAD_REQUEST ||
               (said && said.get('error'))), K.shown(bare));
  });
  server.close();
  log.debug('Leaving product().');
}

async function test() {
  log.debug('Entering test().');
  // The specification is OAuth 2.1, which a development realm is told to be.
  const realm = await realmFor('mcp', 'development', {
    'oauth2.oauth21': 'true', 'federation.outboundSkipTlsVerification':
      'true' });
  const server = await mcpServer(realm, 'files');
  const other = await mcpServer(realm, 'mail');
  await discovery(realm, server);
  const held = await registered(realm, server);
  held.other = other;
  await audiences(realm, server, other, held);
  await mustRefuse(realm, server, held);
  await spelled(realm, server, held);
  await stepUp(realm, server, held);
  await refresh(realm, server);
  await describesItself(realm, server);
  await registersItself(realm, server);
  await machine(realm, server);
  await inBrowser(realm, server);
  await ownApi(realm, server, held);
  await enterprise();
  await product();
  server.close();
  other.close();
  log.debug('Leaving test().');
}

K.main(test, 50);

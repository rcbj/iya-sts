// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_mcp_agentgateway.js
//
// ===========================================================================
// A PROTECTED MCP SERVER NOBODY HERE WROTE (#3716): agentgateway, its
// project's own image, unmodified, doing Model Context Protocol authorization
// with a realm of this service as its authorization server. Its configuration
// is tests/agent-gateways/agentgateway-mcp.yaml, filled in here.
//
// `sts_mcp_authorization.js` holds the same to an MCP server written from the
// specification. This one is what shows that the two sides meet: the
// challenge, the metadata and the verdict on every token are the product's.
//
//  1. The client starts with the gateway's address. The gateway's challenge
//     and metadata lead it to the realm.
//  2. A public client signs a person in and calls the tool its scope covers.
//     The tool behind the gateway is not given the person's token.
//  3. The gateway refuses no token, a forged one, one for another resource
//     and one of another realm.
//  4. A tool the token's scope does not cover is neither listed nor run, and
//     is with a token that has the scope.
//  5. A client that describes itself (a Client ID Metadata Document) works
//     the same.
//
// `local: true`. It shares its gateway with sts_agent_gateway_agentgateway.js,
// which writes a configuration of its own; jobs run one after another.
// ===========================================================================

const assert = require('assert');
const K = require('./oauth_wire_kit.js').kit('sts_mcp_agentgateway');
const M = require('./mcp_kit.js');
const gateways = require('./agent_gateway_kit.js');
const serviceTrust = require('../tools/service_trust.js');
const testCa = require('./outbound_test_ca.js');
const toolServers = require('./agent_gateway_tools.js');
const HttpStatus = require('../../common/http_status');

const log = K.log;
const NAME = 'agentgateway';
const people = M.people(K);
const w = {};

function call(token, method, tool) {
  log.debug('Entering call(). ' + method);
  log.debug('Leaving call().');
  return M.call(w.server.url, method, tool ? { name: tool, arguments: {} } : {},
                token ? { Authorization: 'Bearer ' + token } : {});
}

async function setUp() {
  log.debug('Entering setUp().');
  // It refuses a JWK Set whole for one key of a type it does not know.
  const overrides = { 'oauth2.oauth21': 'true',
                      'keys.signingAlgorithms': 'RS256,ES256' };
  w.realm = await people.realmFor('mcpg', 'development', overrides);
  w.elsewhere = await people.realmFor('mcpo', 'development', overrides);
  const at = gateways.gatewayUrl(NAME) + '/mcp';
  w.server = { url: at, read: at + '/tools.read', write: at + '/tools.write' };
  // The same address in both realms: a token of the other one differs in its
  // issuer alone.
  for (const realm of [w.realm, w.elsewhere]) {
    await K.ok(realm.base + '/admin-api/applications/create', {
      identifier: 'mcp-gateway-' + K.STAMP, name: 'The gateway\'s tools',
      kind: 'oauth2-resource-server', protocols: ['oauth2'],
      fields: { oauthAudience: [at], oauthPermissionBaseUri: at,
                oauthPermission: ['tools.read', 'tools.write'] } });
  }
  w.tools = await M.server({ host: toolServers.here(), open: true,
    tools: { search: '', publish: '' } });
  gateways.place(NAME, 'ca.pem', await serviceTrust.serviceRoot(K.base));
  gateways.place(NAME, 'config.yaml',
    gateways.template('agentgateway-mcp.yaml', { ISSUER: w.realm.issuer,
      JWKS_URI: w.realm.keys, RESOURCE: at, READ: w.server.read,
      WRITE: w.server.write, TOOLS_URL: w.tools.url }));
  await gateways.until('agentgateway asks for a token of the new realm', 90,
    async function () {
      const about = await M.get(at.replace('/mcp',
        '/.well-known/oauth-protected-resource/mcp'));
      return about.json && (about.json.authorization_servers || [])[0] ===
        w.realm.issuer;
    });
  log.debug('Leaving setUp().');
}

async function discovery() {
  log.debug('Entering discovery().');
  const found = await M.discover(w.server.url);
  K.check('1. the gateway\'s challenge and metadata lead to the realm',
          function () {
    assert.ok(found.challenge.resource_metadata);
    assert.strictEqual(found.issuer, w.realm.issuer);
    assert.deepStrictEqual(found.resource.scopes_supported,
                           [w.server.read, w.server.write]);
  });
  log.debug('Leaving discovery().');
}

async function works() {
  log.debug('Entering works().');
  w.client = await people.publicClient(w.realm, 'gw');
  const got = await people.authorize(w.realm, w.client, w.server);
  w.token = got.token.json.access_token;
  const ran = await call(w.token, 'tools/call', 'search');
  K.check('2. a person signs in and the gateway runs the tool', function () {
    assert.ok(ran.ok && w.tools.calls.length === 1, ran.text);
  });
  K.check('2. the tool behind it is not given the person\'s token',
          function () {
    assert.ok(w.tools.seen.every(function (one) {
      return JSON.stringify(one.headers).indexOf(w.token) < 0;
    }));
  });
  log.debug('Leaving works().');
}

async function mustRefuse() {
  log.debug('Entering mustRefuse().');
  const parts = w.token.split('.');
  const forged = [parts[0], Buffer.from(JSON.stringify(Object.assign(
    M.claims(w.token), { sub: 'someone-else' }))).toString('base64url'),
  parts[2]].join('.');
  const plain = await people.authorize(w.realm, w.client, w.server,
    { scope: 'openid', ask: { resource: undefined },
      spend: { resource: undefined } });
  // The same person's kind of client, at the other realm.
  const other = await people.publicClient(w.elsewhere, 'gw');
  const page = { resource: { resource: w.server.url } };
  const strange = await people.authorize(w.elsewhere, other, w.server,
    { found: Object.assign(page, { issuer: w.elsewhere.issuer,
      server: (await M.serverMetadata(w.elsewhere.issuer)).server }) });
  assert.deepStrictEqual([].concat(M.claims(strange.token.json.access_token)
    .aud), [w.server.url]);
  const before = w.tools.seen.length;
  for (const one of [['no token', ''], ['a changed token', forged],
    ['a token for no MCP server', plain.token.json.access_token],
    ['another realm\'s token for this address',
     strange.token.json.access_token]]) {
    const r = await call(one[1], 'tools/call', 'search');
    K.check('3. ' + one[0] + ' is refused, and the tool hears nothing',
            function () {
      assert.ok(r.status === HttpStatus.UNAUTHORIZED, r.status + r.text);
      assert.strictEqual(w.tools.seen.length, before);
    });
  }
  log.debug('Leaving mustRefuse().');
}

function names(r) {
  log.debug('Entering names().');
  log.debug('Leaving names().');
  return ((r.json.result || {}).tools || []).map(function (one) {
    return one.name;
  }).sort().join(',');
}

async function byScope() {
  log.debug('Entering byScope().');
  const listed = await call(w.token, 'tools/list');
  const before = w.tools.calls.length;
  const ran = await call(w.token, 'tools/call', 'publish');
  K.check('4. a tool the scope does not cover is not listed and does not run',
          function () {
    assert.strictEqual(names(listed), 'search', listed.text);
    assert.ok(!ran.ok && w.tools.calls.length === before, ran.text);
  });
  const more = (await people.authorize(w.realm, w.client, w.server, {
    scope: w.server.read + ' ' + w.server.write })).token.json.access_token;
  const all = await call(more, 'tools/list');
  const now = await call(more, 'tools/call', 'publish');
  K.check('4. with the scope it is listed, and runs', function () {
    assert.strictEqual(names(all), 'publish,search', all.text);
    assert.ok(now.ok, now.text);
  });
  log.debug('Leaving byScope().');
}

async function describesItself() {
  log.debug('Entering describesItself().');
  const ca = await testCa.makeCa();
  await K.set(w.realm.id, 'federation.outboundCaFile', testCa.publishCa(ca));
  const host = await people.documentHost({ client_name: 'A coding tool',
    redirect_uris: [people.LOOPBACK], response_types: ['code'],
    grant_types: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_method: 'none',
    scope: 'openid ' + w.server.read }, ca);
  await K.set(w.realm.id, 'oauth2.clientIdMetadataDocuments', true);
  await K.set(w.realm.id, 'oauth2.clientIdMetadataInternalAddresses', true);
  await K.set(w.realm.id, 'oauth2.clientIdMetadataAllowed', host.origin);
  const got = await people.authorize(w.realm, { id: host.origin + '/tool.json',
    redirect: people.LOOPBACK }, w.server);
  const ran = await call(got.token.json.access_token, 'tools/call', 'search');
  K.check('5. a client that describes itself calls the tool too', function () {
    assert.ok(ran.ok, ran.text);
  });
  log.debug('Leaving describesItself().');
}

async function test() {
  log.debug('Entering test().');
  await setUp();
  await discovery();
  await works();
  await mustRefuse();
  await byScope();
  await describesItself();
  w.tools.close();
  log.debug('Leaving test().');
}

if (!gateways.declines(NAME)) {
  K.main(test, 10);
}

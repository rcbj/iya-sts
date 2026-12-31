// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/authzen_ext_authz.js
//
// ===========================================================================
// EXTERNAL AUTHORIZATION OVER AUTHZEN, ON THE MAIN LISTENER'S STACK (#3257).
//
// The whole stack in a child process, an HTTP/2 listener with the main port's
// posture, a realm of its own, and a real gRPC client with a client
// certificate that the realm issued. The policy is this file's.
//
//   A. a yes and a no, from the policy; the same question over AuthZEN has
//      the same answer; nothing is added to the request on a yes
//   B. the realm is the one that issued the certificate, with no realm in
//      the path; no certificate is nobody
//   C. the gateway's own errors are gRPC errors: off, a caller not
//      admitted, another application, no message, one too large, no gRPC
//   D. the request's own faults are denials, with the client's status: no
//      token, a bad one, another audience, a revoked one, no rule, a query,
//      a body that is not one message
//   E. an MCP call: the tool is the resource
//   F. a rule that cannot be read, and a register that cannot, are 503
//   G. a DPoP proof is held to the request, is good once here, and is not
//      spent for the server behind
//   H. an agent: its delegation, an approval that is needed, and an approved
//      call, good once and for its arguments, twenty asked at once
//      Its claim is the agent's and lasts as long as the approval; under a
//      rule that is not for tools/call an approval is good for nothing
//   L. a fault anywhere is a 503 in the protocol's message, never an HTTP
//      status or a gRPC error, and so is a policy that cannot be decided
//   M. an unknown opaque token is counted for the gateway
//   N. (#3328) with authzen.extAuthzHoldCalls on, a call that needs an
//      approval is answered "input required" to a client that says it speaks
//      MCP 2026-07-28 in its header and its body; approved, the same call is
//      a yes once; the policy is asked again when it is spent
//   I. no answer holds an error code, and each refusal has an audit row
//   J. two realms' checks by turns, on one connection and on six: each is
//      decided and audited in its own realm
//   K. the ready set for an MCP server: one act writes its rules, once, and
//      the policy from the template permits what it says; a relay hands a
//      gRPC answer's trailers on, and no other answer's. Two such acts at
//      once both stay, and one overtaken each time writes nothing
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const nodeCrypto = require('crypto');
const http2 = require('http2');
const path = require('path');

const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'STS_AUTHZEN_EXT_AUTHZ_CHILD';
const MARK = 'EXT-AUTHZ-CHILD ';
const REALM = 'extgate';
const OTHER = 'extgate-two';
const APP = 'extgate-files';
const GATEWAY = 'extgate-gateway';
const CHECK = '/envoy.service.auth.v3.Authorization/Check';

const log = require('bunyan').createLogger({ name: 'authzen_ext_authz',
  level: process.env.LOG_LEVEL || 'info' });

const POLICY = [
  'namespace extgate {',
  '    attribute act { category = actionCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id"',
  '        type = string }',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    attribute resourceId { category = resourceCat',
  '        id = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"',
  '        type = string }',
  '    attribute absent { category = subjectCat id = "urn:test:absent"',
  '        type = string }',
  '    policy extgateRoot {',
  '        id = "urn:test:extgate-root"',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule connect { permit target clause act == "mcp.connect" }',
  '        rule look { permit target clause act == "mcp.call"',
  '            target clause resourceId == "look" or resourceId == "pay" }',
  '        rule odd { permit target clause act == "odd.ask"',
  '            target clause absent[mustbepresent] == "x" }',
  '        rule read { permit target clause act == "invoice.read"',
  '            target clause resourceId == "inv-1" }',
  '    }',
  '}'
].join('\n');

function recorder() {
  log.debug('Entering recorder().');
  const rows = [];
  log.debug('Leaving recorder().');
  return { rows: rows, check: function (ok, what, detail) {
    log.debug('Entering check().');
    rows.push({ ok: !!ok, what: what,
                detail: detail === undefined ? '' : String(detail) });
    log.debug('Leaving check().');
  } };
}

async function childBody() {
  log.debug('Entering childBody().');
  const t = recorder();
  require(ROOT + '/common/protocol_stack');
  const grpc = require('@grpc/grpc-js');
  const loader = require('@grpc/proto-loader');
  const app = require(ROOT + '/common/app');
  const world = require('./tools/agent_authz_world');
  const k = world.registers();
  const keystore = require(ROOT + '/common/keystore');
  const pki = require(ROOT + '/common/pki');
  const helpers = require(ROOT + '/common/helpers');
  const config = require(ROOT + '/common/config');
  const audit = require(ROOT + '/common/audit');
  const stats = require(ROOT + '/common/admin_stats');
  const tls = require(ROOT + '/tls/tls_server');
  const tlsClient = require(ROOT + '/common/tls_client_certificates');
  const adminActions = require(ROOT + '/admin-core/admin_actions');
  const alfa = require(ROOT + '/xacml/xacml_alfa');
  const approvals = require(ROOT + '/common/agent_approvals');
  const claims = require(ROOT + '/cluster/cluster_claims');
  const rules = require(ROOT + '/authzen/ext_authz_rules');
  const realms = k.realms;

  await keystore.start();
  realms.create({ id: REALM, name: REALM, domain: REALM + '.example' });
  realms.create({ id: OTHER, name: OTHER, domain: OTHER + '.example' });
  await pki.start({ realmIds: ['', REALM, OTHER], keySetFor: function (id) {
    return helpers.stsKeysFor.of(id);
  }, keySetHeldFor: function () {
    return false;
  } });
  await pki.ensureScope(REALM);
  const inRealm = function (fn) {
    return realms.run(realms.get(REALM), fn);
  };
  const set = function (name, value) {
    return inRealm(function () {
      return config.setOverride(name, value);
    });
  };
  set('authzen.extAuthz', true);
  set('agents.operationClasses',
    'read=read,list=read,openid=read,mcp.connect=read,mcp.call=read');

  // THE APPLICATION, ITS RULES, AND THE GATEWAY.
  const audience = 'https://files.extgate.example';
  const write = function (value) {
    return inRealm(function () {
      return k.applications.updateApplication(APP, { mode: 'add',
        attribute: 'appExtAuthzRule', value: value });
    });
  };
  inRealm(function () {
    world.must(k.applications.createApplication({ identifier: APP,
      protocols: ['oauth2'], fields: { oauthClientId: APP,
        oauthAudience: [audience] } }), 'application');
    world.must(k.applications.createApplication({ identifier: GATEWAY,
      protocols: ['oauth2'], fields: { oauthClientId: GATEWAY,
        appAuthzenApplication: [APP] } }), 'gateway');
    adminActions.groupsAction({ action: 'add-member',
      group: String(config.value('roles.authzenPepGroup')),
      member: k.applications.get(GATEWAY).dn });
    k.store.write('extgate-root', k.xml.writePolicy(alfa.parse(POLICY)),
                  { enabled: true, isRoot: true });
  });
  rules.mcpSet('/mcp', APP).map(rules.valueOf).concat([
    '{"path":"/invoices/{id}","method":"GET","action":"invoice.read",' +
      '"type":"invoice","id":"{id}"}',
    '{"path":"/odd","method":"GET","action":"odd.ask","type":"x","id":"x"}',
    '{"path":"/plain/{id}","method":"POST","action":"mcp.call",' +
      '"type":"tool","id":"{id}"}'
  ]).forEach(function (one) {
    const got = write(one);
    t.check(got && got.ok, 'setup: a rule is written', JSON.stringify(got));
  });
  const clash = write('{"path":"/invoices/{no}","method":"GET","action":"x",' +
                      '"type":"x","id":"x"}');
  t.check(!clash.ok && k.errorCodes.codeOf(clash) === rules.CODE_TWICE,
    'A. a second rule for the same requests is refused at the write',
    JSON.stringify(clash));

  const made = await inRealm(function () {
    return tlsClient.issue(undefined, { kind: 'application',
      application: GATEWAY, label: 'gateway', keyAlg: 'ec-p256' });
  });
  t.check(made.ok, 'setup: the realm issues the gateway a certificate',
    JSON.stringify(made.errors || ''));

  // THE LISTENER.
  const own = tls.serverCertificate();
  const server = http2.createSecureServer(Object.assign({ allowHTTP1: true,
    cert: tls.presentedBundlePem(own), key: own.privateKeyPem,
    ca: tls.clientTruststoreOptions().ca }, tls.clientAuthOptions('optional'),
  tls.protocolOptions()), app);
  server.prependListener('request',
    require(ROOT + '/common/http2_framing').markFramedBody);
  tls.registerHttpListener(server, 'main');
  tls.trustClientCertificatesOn(server, 'the ext_authz listener',
    function () {
      return { key: own.privateKeyPem, cert: tls.presentedBundlePem(own) };
    });
  await new Promise(function (ok) {
    server.listen(0, '127.0.0.1', ok);
  });
  const port = server.address().port;
  const authority = '127.0.0.1:' + port;
  const base = 'https://' + authority;
  const anchors = Buffer.from([].concat(tls.trustAnchorPems()).join('\n'));

  // THE CLIENT, over the protocol's own definition.
  const definition = loader.loadSync(ROOT + '/authzen/protos/ext_authz.proto',
    { keepCase: true, longs: String, defaults: true, oneofs: true })[
    'envoy.service.auth.v3.Authorization'].Check;
  const clientFor = function (issued) {
    return new grpc.Client(authority, grpc.credentials.createSsl(anchors,
      issued ? Buffer.from(issued.privateKeyPem) : null,
      issued ? Buffer.from([issued.certificatePem].concat(issued.chainPem)
        .join('\n')) : null), { 'grpc.use_local_subchannel_pool': 1 });
  };
  const gateway = clientFor(made.issued);
  const nobody = clientFor(null);
  const answers = [];
  const call = function (over, client, method, metadata) {
    const o = over || {};
    const http = Object.assign({ id: '1', method: 'GET',
      path: '/invoices/inv-1', host: 'files.extgate.example',
      scheme: 'https', protocol: 'HTTP/2', headers: {} }, o.http || {});
    const message = o.message || { attributes: { source: {
      address: { socket_address: { address: '192.0.2.7' } },
      certificate: o.certificate || '' }, request: { http: http },
    context_extensions: o.extensions || {} } };
    return new Promise(function (resolve) {
      (client || gateway).makeUnaryRequest(method || CHECK,
        definition.requestSerialize, definition.responseDeserialize, message,
        metadata || new grpc.Metadata(), { deadline: Date.now() + 30000 },
        function (e, value) {
          const out = e ? { grpc: e.code, details: e.details }
            : { ok: value.http_response === 'ok_response',
                status: (value.denied_response || { status: {} }).status.code,
                body: value.denied_response && value.denied_response.body
                  ? JSON.parse(value.denied_response.body) : null,
                headers: value.denied_response
                  ? value.denied_response.headers : [],
                raw: value };
          answers.push(JSON.stringify(out));
          resolve(out);
        });
    });
  };
  const brief = function (r) {
    return JSON.stringify(r).slice(0, 400);
  };

  // THE TOKENS. The realm's issuer is the one its own metadata says.
  const issuer = inRealm(function () {
    return base + realms.currentPrefix();
  });
  inRealm(function () {
    k.ldap.createUser('extalice', { invent: false });
  });
  const mint = function (over, header) {
    const now = Math.floor(Date.now() / 1000);
    return inRealm(function () {
      return helpers.signJwtAsOffLoop(Object.assign({ iss: issuer,
        sub: 'extalice', username: 'extalice', aud: audience,
        client_id: APP, scope: 'openid', jti: nodeCrypto.randomUUID(),
        iat: now, exp: now + 600 }, over || {}), 'RS256', undefined,
      { header: Object.assign({ typ: 'at+jwt' }, header || {}) });
    });
  };
  const alice = await mint();
  const as = function (token, http) {
    const h = http || {};
    return Object.assign({}, h, { headers: Object.assign({
      authorization: 'Bearer ' + token }, h.headers || {}) });
  };
  const rpc = function (body, headers) {
    const raw = Buffer.from(typeof body === 'string' ? body
      : JSON.stringify(Object.assign({ jsonrpc: '2.0', id: 1 }, body)));
    return { method: 'POST', path: '/mcp', raw_body: raw,
             size: String(raw.length), headers: Object.assign({
               'content-type': 'application/json' }, headers || {}) };
  };
  const tool = function (name, args) {
    return rpc({ method: 'tools/call', params: { name: name,
                                                 arguments: args || {} } });
  };

  // -- A ------------------------------------------------------------------
  let r = await call({ http: as(alice) });
  t.check(r.ok === true, 'A. a request the policy permits is a yes, with no ' +
    'realm in the path (B)', brief(r));
  t.check(r.ok && r.raw.status.code === 0 &&
    JSON.stringify(r.raw.ok_response) === '{}',
  'A. and nothing is added to the request', brief(r));
  r = await call({ http: as(alice, { path: '/invoices/inv-2' }) });
  t.check(r.status === HttpStatus.FORBIDDEN && r.body.error === 'access_denied',
    'A. one it does not permit is 403', brief(r));
  const evaluated = [];
  for (const id of ['inv-1', 'inv-2']) {
    const got = await inRealm(function () {
      return require(ROOT + '/authzen/authzen').evaluateInside({
        subject: { type: 'user', id: 'extalice' },
        action: { name: 'invoice.read' },
        resource: { type: 'invoice', id: id },
        context: { application: APP } },
      { kind: 'entry', name: k.applications.get(GATEWAY).dn, door: 'mtls',
        identifier: '', clientId: '', roles: [] }, '',
      'a test');
    });
    evaluated.push(got.decision);
  }
  t.check(evaluated.join() === 'true,false',
    'A. and AuthZEN answers the same question the same way',
    evaluated.join());

  // -- B ------------------------------------------------------------------
  r = await call({ http: as(alice) }, gateway, '/realm/' + REALM + CHECK);
  t.check(r.ok === true, 'B. the realm\'s own path answers alike', brief(r));
  r = await call({ http: as(alice) }, nobody);
  t.check(r.grpc === 12, 'B. no certificate is the default realm, where it ' +
    'is off: UNIMPLEMENTED', brief(r));
  r = await call({ http: as(alice) }, nobody, '/realm/' + REALM + CHECK);
  t.check(r.grpc === 16, 'B. and nobody in the realm: UNAUTHENTICATED',
    brief(r));
  r = await call({ http: as(alice, { headers: { 'x-realm': 'default' } }) });
  t.check(r.ok === true, 'B. a header of the request chooses nothing',
    brief(r));

  // -- C ------------------------------------------------------------------
  set('authzen.extAuthz', false);
  r = await call({ http: as(alice) });
  set('authzen.extAuthz', true);
  t.check(r.grpc === 12, 'C. off: UNIMPLEMENTED', brief(r));
  r = await call({ http: as(alice), extensions: { application: 'other' } });
  t.check(r.grpc === 7, 'C. another application: PERMISSION_DENIED',
    brief(r));
  r = await call({ message: {} });
  t.check(r.grpc === 3, 'C. no request in it: INVALID_ARGUMENT', brief(r));
  set('authzen.extAuthzMaxMessageBytes', 4096);
  r = await call({ http: as(alice, { headers: { big: 'x'.repeat(5000) } }) });
  set('authzen.extAuthzMaxMessageBytes', 1048576);
  t.check(r.grpc === 8, 'C. too large: RESOURCE_EXHAUSTED', brief(r));
  const plain = await new Promise(function (resolve) {
    const session = http2.connect(base, { ca: anchors,
      cert: [made.issued.certificatePem].concat(made.issued.chainPem)
        .join('\n'), key: made.issued.privateKeyPem });
    const stream = session.request({ ':method': 'POST', ':path': CHECK,
      'content-type': 'application/json' });
    let status = 0;
    stream.on('response', function (h) {
      status = h[':status'];
    });
    stream.on('error', function (e) {
      log.debug('Caught in childBody(): ' + e.message);
    });
    stream.on('close', function () {
      session.close();
      resolve(status);
    });
    stream.resume();
    stream.end('{}');
  });
  t.check(plain === 415, 'C. what is not gRPC is 415', plain);

  // -- D ------------------------------------------------------------------
  r = await call({});
  t.check(r.status === HttpStatus.UNAUTHORIZED &&
    r.body.error === 'token_required' &&
    r.headers.some(function (one) {
      return one.header.key === 'www-authenticate' &&
        one.header.value === 'Bearer';
    }), 'D. no token is 401, with a challenge', brief(r));
  const bad = {
    'no token of this realm': 'a.b.c',
    'one that is expired': await mint({ exp: 1000 }),
    'an ID token': await mint({}, { typ: 'JWT' }),
    'another audience': await mint({ aud: 'https://other.example' }),
    'another issuer': await mint({ iss: 'https://other.example' }),
    'an actor with no name': await mint({ act: {} })
  };
  const revoked = nodeCrypto.randomUUID();
  bad['one that is revoked'] = await mint({ jti: revoked });
  inRealm(function () {
    stats.revoke(revoked, 'test', 'a test');
  });
  for (const name of Object.keys(bad)) {
    r = await call({ http: as(bad[name]) });
    t.check(r.status === HttpStatus.UNAUTHORIZED &&
      r.body.error === 'invalid_token',
      'D. ' + name + ' is 401', brief(r));
  }
  const refused = {
    'no rule': { path: '/elsewhere' },
    'a query': { path: '/invoices/inv-1?x=1' },
    'an odd escape': { path: '/invoices/inv%2D1' },
    'another method': { method: 'DELETE' },
    'a batch': rpc('[{"jsonrpc":"2.0","id":1,"method":"ping"}]'),
    'a member twice': rpc('{"jsonrpc":"2.0","id":1,"method":"ping",' +
                          '"method":"tools/call"}'),
    'no body': { method: 'POST', path: '/mcp' }
  };
  for (const name of Object.keys(refused)) {
    r = await call({ http: as(alice, refused[name]) });
    t.check(r.status === HttpStatus.FORBIDDEN &&
      r.body.error === 'request_refused',
      'D. ' + name + ' is 403', brief(r));
  }

  // -- E ------------------------------------------------------------------
  r = await call({ http: as(alice, rpc({ method: 'initialize',
    params: { protocolVersion: '1' } })) });
  t.check(r.ok === true, 'E. initialize, by the policy', brief(r));
  r = await call({ http: as(alice, rpc({ method: 'tools/list' })) });
  t.check(r.status === HttpStatus.FORBIDDEN,
    'E. the list, which no rule of the policy ' +
    'permits', brief(r));
  r = await call({ http: as(alice, tool('look')) });
  t.check(r.ok === true, 'E. a tool it permits', brief(r));
  r = await call({ http: as(alice, tool('remove')) });
  t.check(r.status === HttpStatus.FORBIDDEN && r.body.error === 'access_denied',
    'E. and one it does not', brief(r));
  const hidden = JSON.stringify(r.raw);
  for (const name of ['nowhere', 'REMOVE']) {
    r = await call({ http: as(alice, tool(name)) });
    t.check(JSON.stringify(r.raw) === hidden, 'E. a tool there is no rule ' +
      'for is refused in the same words: ' + name, brief(r));
  }

  // -- F ------------------------------------------------------------------
  // A value that no door here writes, as another tool may leave one.
  const get = k.applications.get;
  k.applications.get = function (id) {
    const found = get.apply(this, arguments);
    return id !== APP || !found ? found : Object.assign({}, found, {
      fields: Object.assign({}, found.fields, { appExtAuthzRule:
        [].concat(found.fields.appExtAuthzRule, '{"path":"/x"}') }) });
  };
  r = await call({ http: as(alice) });
  k.applications.get = get;
  t.check(r.status === HttpStatus.SERVICE_UNAVAILABLE &&
    r.body.error === 'temporarily_unavailable',
    'F. one rule that is not one, and no rule is used: 503', brief(r));
  const isRevoked = stats.isRevoked;
  stats.isRevoked = function () {
    throw new Error('the register is down');
  };
  r = await call({ http: as(alice) });
  stats.isRevoked = isRevoked;
  t.check(r.status === HttpStatus.SERVICE_UNAVAILABLE,
    'F. a register that cannot be read: 503',
    brief(r));

  // -- G ------------------------------------------------------------------
  const pair = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const b64 = function (value) {
    return Buffer.from(JSON.stringify(value)).toString('base64url');
  };
  const jkt = nodeCrypto.createHash('sha256').update(JSON.stringify({
    crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url');
  const bound = await mint({ cnf: { jkt: jkt } });
  const proof = function (over) {
    const head = b64({ typ: 'dpop+jwt', alg: 'ES256', jwk: jwk }) + '.' +
      b64(Object.assign({ jti: nodeCrypto.randomUUID(), htm: 'GET',
        htu: 'https://files.extgate.example/invoices/inv-1',
        iat: Math.floor(Date.now() / 1000), ath: nodeCrypto
          .createHash('sha256').update(bound).digest('base64url') },
      over || {}));
    return head + '.' + nodeCrypto.sign('sha256', Buffer.from(head), {
      key: pair.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  };
  const proved = function (one, scheme) {
    return call({ http: { headers: { authorization: (scheme || 'DPoP') + ' ' +
      bound, dpop: one } } });
  };
  const good = proof();
  r = await proved(good);
  t.check(r.ok === true, 'G. a bound token with its proof', brief(r));
  const behind = inRealm(function () {
    return require(ROOT + '/oauth-oidc/dpop').verifyProof(good, {
      htm: 'GET', htu: 'https://files.extgate.example/invoices/inv-1',
      accessToken: bound, expectedJkt: jkt });
  });
  t.check(behind.ok === true, 'G. the proof is still good for the server ' +
    'behind', JSON.stringify(behind));
  r = await proved(good);
  t.check(r.status === HttpStatus.UNAUTHORIZED,
    'G. and is good once here', brief(r));
  r = await proved(proof({ htu: 'https://files.extgate.example/other' }));
  t.check(r.status === HttpStatus.UNAUTHORIZED,
    'G. a proof for another URL', brief(r));
  r = await proved(proof(), 'Bearer');
  t.check(r.status === HttpStatus.UNAUTHORIZED,
    'G. a bound token as a bearer token', brief(r));

  // -- H ------------------------------------------------------------------
  const transaction = { type: 'agent_transaction', transaction_id: 'ext-1',
    actions: ['mcp.call'], identifier: 'pay', payee: 'Acme',
    amount: '10.00', currency: 'EUR', details: { invoice: 'inv-1' } };
  const shown = { invoice: 'inv-1', payee: 'Acme', amount: '10.00',
                  currency: 'EUR' };
  const terms = { audiences: [audience], resources: ['look', 'pay'],
                  operations: ['mcp.call'] };
  const parties = inRealm(function () {
    const party = function (name, more) {
      const owner = world.person(k, name);
      const it = world.agent(k, owner);
      const held = world.grant(k, owner.dn, it.urn,
                               Object.assign({}, terms, more));
      return { owner: owner, agent: it, relationship: held.id,
               session: world.session(k, it.urn, held.id, audience) };
    };
    return { free: party('extfree', {}),
             asks: party('extasks', { approval: 'ciba' }) };
  });
  const agentToken = function (w, over) {
    return mint(Object.assign({ sub: w.owner.name, username: w.owner.name,
      client_id: w.agent.client, act: { sub: w.agent.urn },
      sts_agent: w.agent.urn, relationshipId: w.relationship,
      sessionId: w.session }, over || {}));
  };
  r = await call({ http: as(await agentToken(parties.free), tool('look')) });
  t.check(r.ok === true, 'H. an agent, within its delegation', brief(r));
  r = await call({ http: as(await agentToken(parties.free),
                            tool('remove')) });
  t.check(r.status === HttpStatus.FORBIDDEN, 'H. and outside it', brief(r));
  const w = parties.asks;
  r = await call({ http: as(await agentToken(w), tool('pay', shown)) });
  t.check(r.status === HttpStatus.FORBIDDEN &&
    r.body.error === 'approval_required' &&
    r.body.approval.actions[0] === 'mcp.call' &&
    r.body.approval.identifier === 'pay',
  'H. an approval is needed: denied, and it says so', brief(r));
  const settle = function () {
    return inRealm(function () {
      return approvals.settle({ agentId: w.agent.urn,
        relationshipId: w.relationship, sessionId: w.session,
        // Not as the token writes them: the approval's own are what count.
        scopes: ['files:pay'], audiences: ['urn:test:' + APP],
        transaction: transaction,
        approval: 'ciba', subject: w.owner.dn, risk: 'LOW',
        refusal: function () {
          return null;
        } });
    });
  };
  const withIt = await agentToken(w, { authorization_details: [transaction] });
  r = await call({ http: as(withIt, tool('pay', shown)) });
  t.check(r.status === HttpStatus.FORBIDDEN &&
    r.body.error === 'approval_required',
    'H. a transaction nobody approved', brief(r));
  await settle();
  const said = await inRealm(function () {
    const row = approvals.waitingFor(w.owner.name)[0];
    return approvals.answer(row && row.id, w.owner.name, true,
                            { amr: ['pwd'] });
  });
  t.check(said && said.ok, 'setup: the owner approves', JSON.stringify(said));
  const spent = await settle();
  t.check(spent && spent.ok !== false, 'setup: the exchange spends it',
    JSON.stringify(spent));
  const about = { payer: as(withIt, { method: 'POST', path: '/plain/pay' }),
                  none: as(await agentToken(w), { method: 'POST',
                                                  path: '/plain/pay' }) };
  for (const name of Object.keys(about)) {
    r = await call({ http: about[name] });
    t.check(r.status === HttpStatus.FORBIDDEN &&
      r.body.error === 'access_denied', 'H. under a rule that is not for ' +
      'tools/call: no, ' + (name === 'payer' ? 'though it was approved'
      : 'and nobody is told to have it approved'), brief(r));
  }
  r = await call({ http: as(withIt, tool('pay', Object.assign({}, shown,
    { amount: '99.00' }))) });
  t.check(r.status === HttpStatus.FORBIDDEN && r.body.error === 'access_denied',
    'H. approved, and other arguments: no', brief(r));
  const claim = claims.claim;
  claims.claim = function () {
    return Promise.resolve({ ok: false, reason: 'unavailable' });
  };
  r = await call({ http: as(withIt, tool('pay', shown)) });
  claims.claim = claim;
  t.check(r.status === HttpStatus.SERVICE_UNAVAILABLE,
    'H. whether it was made cannot be read: 503',
    brief(r));
  // The first of them is made with a token that ends long before the approval.
  const short = await agentToken(w, { authorization_details: [transaction],
    // Nor does it name the session, and it is the same approval all the same.
    sessionId: undefined, exp: Math.floor(Date.now() / 1000) + 30 });
  const good2 = inRealm(function () {
    return approvals.evidence({ agentId: w.agent.urn,
      relationshipId: w.relationship, sessionId: w.session,
      transactionId: 'ext-1' });
  });
  const kept = [];
  claims.claim = function (options) {
    kept.push(Object.assign({ until: Date.now() + options.ttlMs }, options));
    return claim.apply(this, arguments);
  };
  const many = await Promise.all(Array.from({ length: 20 }, function (_o, i) {
    return call({ http: as(i % 2 ? withIt : short, tool('pay', shown)) });
  }));
  claims.claim = claim;
  t.check(kept.length === 20 && good2.goodUntil > Date.now() + 100000 &&
    kept.every(function (one) {
      return one.until >= good2.goodUntil;
    }), 'H. the claim lasts as long as the approval, whichever token is ' +
    'sent', JSON.stringify([good2, kept[0]]));
  t.check(new Set(kept.map(function (one) {
    return one.value;
  })).size === 1, 'H. and it is one claim for one approval, whatever each ' +
    'token on it names', JSON.stringify([kept[0].value, kept[1].value]));
  t.check(many.filter(function (one) {
    return one.ok;
  }).length === 1 && many.every(function (one) {
    return one.ok || one.status === HttpStatus.FORBIDDEN;
  }), 'H. approved, twenty at once: one yes', many.map(function (one) {
    return one.ok ? 'yes' : one.status;
  }).join());
  r = await call({ http: as(withIt, tool('pay', shown)) });
  t.check(r.status === HttpStatus.FORBIDDEN && r.body.error === 'access_denied',
    'H. and called again: no', brief(r));

  // Tokens with an actor and nothing else of a delegation, whose agents both
  // chose one transaction id.
  const alike = [];
  for (const each of inRealm(function () {
    return ['extone', 'exttwo'].map(function (name) {
      const owner = world.person(k, name);
      const it = world.agent(k, owner);
      world.session(k, it.urn, world.grant(k, owner.dn, it.urn, terms).id,
                    audience);
      return { owner: owner, agent: it };
    });
  })) {
    r = await call({ http: as(await agentToken(each,
      { authorization_details: [transaction] }), tool('pay', shown)) });
    alike.push(r);
  }
  t.check(alike.every(function (one) {
    return one.ok === true;
  }), 'H. two agents that chose one transaction id do not use up each ' +
    'other\'s', alike.map(brief).join());

  // -- L ------------------------------------------------------------------
  r = await call({ http: as(alice, { path: '/odd' }) });
  t.check(r.status === HttpStatus.SERVICE_UNAVAILABLE &&
    r.body.error === 'temporarily_unavailable',
  'L. a policy that cannot be decided: 503', brief(r));
  const door = require(ROOT + '/authzen/ext_authz').ExtAuthz.prototype;
  const asker = require(ROOT + '/authzen/authzen_caller').AuthzenCaller
    .prototype;
  const placement = require(ROOT + '/common/cell_placement');
  const lines = function (code) {
    return inRealm(function () {
      return audit.list().filter(function (row) {
        return row.errorCode === (code || 'STS-AUTHZEN-0197');
      }).length;
    });
  };
  const faults = {
    'reading the check': [door, 'enabled', alice],
    'admitting the caller': [door, 'callerOf', alice],
    'asking for its applications': [asker, 'gatewayApplicationOf', alice],
    'passing it to another cell': [placement, 'relayByToken', alice],
    'judging it': [door, 'judge', alice],
    'writing the audit row': [audit, 'audit', 'a.b.c'],
    'writing the answer': [door, 'send', alice]
  };
  for (const name of Object.keys(faults)) {
    const [owner, method, token] = faults[name];
    const real = owner[method];
    const rows = lines();
    const parser = lines('STS-HTTP-0014');
    owner[method] = function () {
      throw new Error('a fault of the test');
    };
    r = await call({ http: as(token) });
    owner[method] = real;
    t.check(r.grpc === undefined && r.ok === false &&
      r.status === HttpStatus.SERVICE_UNAVAILABLE,
    'L. a fault in ' + name + ': 503', brief(r));
    t.check(method === 'audit' || lines() === rows + 1,
      'L. a fault in ' + name + ' has its audit row', lines() - rows);
    t.check(lines('STS-HTTP-0014') === parser, 'L. and no other');
  }
  // One that nothing can be written after has an end all the same.
  const cut = Object.create(door);
  let ended = 0;
  cut.deps = { errorCodes: k.errorCodes, audit: audit };
  cut.deny = cut.write = function () {
    throw new Error('a fault of the test');
  };
  cut.fault({ headersSent: false, destroy: function () {
    ended += 1;
  } }, new Error('a fault of the test'), '');
  t.check(ended === 1, 'L. a check that nothing can be written to is cut ' +
    'off', ended);
  // The door behind this one, for now not admitting anybody.
  for (const status of [HttpStatus.TOO_MANY_REQUESTS,
                        HttpStatus.SERVICE_UNAVAILABLE]) {
    const real = asker.authenticate;
    asker.authenticate = function (_req, res) {
      res.set('Retry-After', '37').status(status);
      return null;
    };
    r = await call({ http: as(alice) });
    asker.authenticate = real;
    t.check(r.grpc === undefined && r.ok === false && r.status === status,
            'L. a caller answered ' + status + ' there has a denial', brief(r));
    t.check(r.headers.some((one) => one.header.key === 'retry-after' &&
      one.header.value === '37'), 'L. and is told when to ask again',
    brief(r));
  }
  // What decides about an agent, unable to.
  const verdicts = require(ROOT + '/xacml/agent_verdicts').AgentVerdicts
    .prototype;
  const tools = require(ROOT + '/xacml/agent_tool_policy').AgentToolPolicy
    .prototype;
  const bounded = verdicts.bounded;
  const read = tools.read;
  const judgeWith = tools.judgeWith;
  const pdps = {
    'the boundary threw': function () {
      throw new Error('a fault of the test');
    },
    'the boundary said neither': function () {
      return { decision: 'NotApplicable', status: {} };
    }
  };
  for (const name of Object.keys(pdps).concat('the policy said neither')) {
    if (pdps[name]) {
      verdicts.bounded = function (action) {
        if (action !== 'act') {
          return bounded.apply(this, arguments);
        }
        const self = Object.create(this);
        self.deps = Object.assign({}, this.deps, { pdp: function () {
          return { evaluate: pdps[name] };
        } });
        return bounded.apply(self, arguments);
      };
    } else {
      tools.judgeWith = function (loaded, facts) {
        if (facts.action === 'act') {
          this.read = function () {
            return read.call(this, { decision: 'Indeterminate' });
          };
        }
        try {
          return judgeWith.apply(this, arguments);
        } finally {
          delete this.read;
        }
      };
    }
    r = await call({ http: as(await agentToken(parties.free),
                              tool('look')) });
    verdicts.bounded = bounded;
    tools.judgeWith = judgeWith;
    t.check(r.ok === false && r.status === HttpStatus.SERVICE_UNAVAILABLE,
            'L. ' + name + ' about an agent: 503', brief(r));
  }
  // Each register, unable to say what the question needs. Only this door's
  // question is touched: the token's own standing is read before it.
  const { AgentQuestion } = require(ROOT + '/common/agent_question');
  const gather = AgentQuestion.prototype.gather;
  const down = function () {
    throw new Error('a register of the test is down');
  };
  const unread = function () {
    return k.errorCodes.mark({ ok: false, errors: ['not read'] },
                           'STS-AGENT-0330');
  };
  const registers = {
    'the hosts threw': ['hosts', { hostForClient: down, hostsOfClient: down }],
    'the holds threw': ['holds', { check: down }],
    'the agents threw': ['agents', { lifecycleOf: down }],
    'the evidence was not read': ['agents', { evidenceOf: () => null }],
    'the risk was not read': ['risk', { evaluate: () => ({ ok: false }) }],
    'the sessions threw': ['sessions', { stored: down }],
    'the chain was not read': ['delegations', { chainOf: unread }]
  };
  for (const name of Object.keys(registers)) {
    const [register, over] = registers[name];
    let asked = 0;
    AgentQuestion.prototype.gather = function (asking) {
      if (asking.door !== 'authzen') {
        return gather.call(this, asking);
      }
      asked += 1;
      const self = Object.create(this);
      self.deps = Object.assign({}, this.deps, { [register]: () =>
        Object.assign(Object.create(this.deps[register]()), over) });
      return gather.call(self, asking);
    };
    r = await call({ http: as(await agentToken(parties.free),
                              tool('look')) });
    AgentQuestion.prototype.gather = gather;
    t.check(asked > 0 && r.ok === false &&
      r.status === HttpStatus.SERVICE_UNAVAILABLE,
            'L. ' + name + ' about an agent: 503', asked + brief(r));
  }
  // EVERY REASON A VERDICT CAN GIVE, and which of them are faults. A word
  // that is new in agent_verdicts.ts fails here until it is in one of the
  // two lists: the code of each is the one that file gives it for `act`.
  const notNow = ['unknown', 'unreadable', 'risk-unknown'];
  const decisions = ['undelegated', 'has-sponsor', 'unattended', 'not-sponsor',
    'pause-risk', 'pause-refusals', 'pause-review', 'pause-drill', 'never',
    'direction', 'cycle', 'expired', 'no-expiry', 'not-live', 'depth',
    'named', 'approval-unknown', 'no-operations', 'widened', 'standing',
    'sponsor', 'not-person', 'scope-lost', 'target-lost', 'not-held',
    'not-delegate', 'other-client', 'uncovered', 'semantics', 'no-principal',
    'no-host', 'held', 'held-above', 'lifecycle', 'restricted-delegator',
    'inactive-delegator', 'attestation', 'session-other', 'session-ended',
    'no-session', 'compromised', 'compromised-above', 'unassessed',
    'answerable',
    'approval-strength', 'approval', 'first-use-off', 'credential',
    'oversized', 'value'];
  const text = require('fs').readFileSync(
    ROOT + '/xacml/agent_verdicts.js', 'utf8');
  const words = [];
  text.replace(/^ {2,4}'([a-z-]+)': \{\s*default:/gm, (_all, word) =>
    words.push(word));
  t.check(words.slice().sort().join() ===
    notNow.concat(decisions).sort().join(),
          'L. every reason of a verdict is a fault or a decision here',
          words.join());
  const Verdicts = require(ROOT + '/xacml/agent_verdicts').AgentVerdicts;
  const ask = verdicts.ask;
  // EVERY CODE, for a reason that has none of its own: the policy's word is
  // one. A code in the source of what decides that is in neither list fails,
  // and so does one of a register whose summary says it was not read.
  // 1044 is a proof the register could not read (#3597): nothing was
  // decided, the same kind of fault as 0330 and 0350.
  const missed = ['0330', '0350', '0432', '0434', '0436', '0442', '1044'];
  const decided =
    ['0072', '0073', '0074', '0075', '0076', '0077', '0078', '0079', '0092',
      '0106', '0107', '0112', '0121', '0122', '0123', '0124', '0160', '0215',
      '0223', '0288', '0302', '0331', '0352', '0353', '0372', '0394', '0395',
      '0397', '0398', '0416', '0417', '0418', '0419', '0420', '0421', '0430',
      '0431', '0433', '0435', '0438', '0439', '0440', '0441', '0443', '0445',
      '0446', '0537', '0625', '0626', '0710', '0711', '0713', '0714', '0715',
      '0716', '0745', '0790', '0791', '0793', '0795', '0986', '0987',
      '1054', '1075'];
  // Said of a register, and not a refusal of the agent, or one that reaches
  // the decision as `unreadable`, which is a fault whatever the code. 1062
  // refuses an administrator's change to a host, never an agent's request.
  const apart = ['0469', '0522', '1062'];
  const codesIn = function (file) {
    return Array.from(new Set((require('fs').readFileSync(ROOT + file,
      'utf8').match(/STS-AGENT-\d{4}/g) || []).map((one) => one.slice(-4))));
  };
  const listed = missed.concat(decided);
  const unlisted = ['/authzen/agent_decision.js', '/xacml/agent_verdicts.js',
    '/xacml/agent_tool_policy.js'].flatMap(codesIn).filter((one) =>
    listed.indexOf(one) < 0);
  const unreadCodes = ['/common/agent_question.js',
    '/common/agent_delegations.js', '/common/agents.js',
    '/common/agent_holds.js', '/common/agent_hosts.js',
    '/common/agent_sessions.js', '/common/agent_approvals.js',
    '/risk/agent_facts.js'].flatMap(codesIn).filter((one) =>
    /not be (read|evaluated|said)|cannot be read|not load/.test(
      k.errorCodes.describe('STS-AGENT-' + one).summary) &&
      listed.concat(apart).indexOf(one) < 0);
  t.check(!unlisted.length && !unreadCodes.length, 'L. every code that can ' +
    'refuse an agent here is a fault or a decision',
  unlisted.join() + ' ' + unreadCodes.join());
  const cases = notNow.map((one) => [one, '', true])
    .concat(decisions.map((one) => [one, '', false]))
    .concat(decided.map((one) => ['policy', 'STS-AGENT-' + one, false]))
    .concat(missed.map((one) => ['policy', 'STS-AGENT-' + one, true]));
  const wrong = [];
  for (const [reason, code, fault] of cases) {
    verdicts.ask = function (asked) {
      return asked.action !== 'act' ? ask.call(this, asked)
        : { ok: false, kept: [], dropped: [], advice: [],
            policy: { name: '', id: '', revision: 0, digest: '' },
            refused: { reason: reason, why: 'the test', approval: null,
                       code: code || Verdicts.codeOf(reason, 'act') } };
    };
    r = await call({ http: as(await agentToken(parties.free),
                              tool('look')) });
    verdicts.ask = ask;
    if (r.ok !== false || r.status !== (fault
      ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.FORBIDDEN)) {
      wrong.push(reason + ' ' + code + ' ' + r.status);
    }
  }
  t.check(!wrong.length, 'L. a fault is 503 and a decision 403, for each ' +
          'reason and each code', cases.length + ' ' + wrong.join());
  r = await call({ http: as(alice) });
  t.check(r.ok === true, 'L. and then it answers again', brief(r));

  // -- M ------------------------------------------------------------------
  const web = require(ROOT + '/common/websecurity');
  const share = web.attemptAndShare;
  const misses = [];
  web.attemptAndShare = function (what, from) {
    misses.push(from.url || from.socket.remoteAddress);
    return share.apply(this, arguments);
  };
  set('oauth2.accessTokenFormat', 'opaque');
  r = await call({ http: as('a-handle-nobody-was-given') });
  set('oauth2.accessTokenFormat', 'jwt');
  web.attemptAndShare = share;
  t.check(r.status === HttpStatus.UNAUTHORIZED && misses.join() ===
    CHECK + ',192.0.2.7', 'M. an unknown opaque token is refused, and ' +
    'counted for the gateway and for its client',
    brief(r) + misses.join());
  // An address the gateway says is counted as one, in one spelling, and not
  // past its limit; the limiter writes a line for each it is asked past it.
  const handles = require(ROOT + '/oauth-oidc/opaque_access_token');
  const counted = inRealm(function () {
    const seen = [];
    set('oauth2.accessTokenFormat', 'opaque');
    web.attemptAndShare = function (_what, from) {
      seen.push(from.socket.remoteAddress);
      return share.apply(this, arguments);
    };
    ['', 'x'.repeat(5000), '192.0.2.7, 192.0.2.8', 'fe80::1%' +
      'z'.repeat(5000), '2001:DB8:0:0::1', '2001:db8::1', '::ffff:192.0.2.7',
      '::FFFF:c000:207'].forEach((one) =>
      handles.noteMissFrom(one));
    const spelled = seen.splice(0).join();
    for (let i = 0; i < 2000; i += 1) {
      handles.noteMissFrom('192.0.2.9');
    }
    web.attemptAndShare = share;
    set('oauth2.accessTokenFormat', 'jwt');
    return { spelled: spelled, many: seen.length };
  });
  t.check(counted.spelled === '2001:db8::1,2001:db8::1,192.0.2.7,' +
    '192.0.2.7' && counted.many > 0 && counted.many < 2000,
  'M. only an address is counted, and up to its limit',
  JSON.stringify(counted));

  // -- N ------------------------------------------------------------------
  const h = inRealm(function () {
    const owner = world.person(k, 'extholds');
    const it = world.agent(k, owner);
    const held = world.grant(k, owner.dn, it.urn,
                             Object.assign({ approval: 'ciba' }, terms));
    return { owner: owner, agent: it, relationship: held.id,
             session: world.session(k, it.urn, held.id, audience) };
  });
  const holder = await agentToken(h);
  const WAITS = '2026-07-28';
  const held = function (args, more, headers, version, name) {
    return as(holder, rpc({ id: 7, method: 'tools/call', params:
      Object.assign({ name: name || 'pay', arguments: args,
        _meta: version === '' ? {}
          : { 'io.modelcontextprotocol/protocolVersion': version || WAITS } },
      more || {}) }, Object.assign({ 'mcp-protocol-version': WAITS,
        'mcp-method': 'tools/call' }, headers || {})));
  };
  const waiting = function () {
    return inRealm(function () {
      return approvals.waitingFor(h.owner.name);
    });
  };
  const refusedAsBefore = async function (what, http) {
    const got = await call({ http: http });
    t.check(got.status === HttpStatus.FORBIDDEN &&
      got.body.error === 'approval_required' && !waiting().length,
    'N. ' + what + ' is refused as before, and nobody is asked', brief(got));
  };
  await refusedAsBefore('a call while the setting is off', held(shown));
  set('authzen.extAuthzHoldCalls', true);
  await refusedAsBefore('a client of an older version',
    held(shown, {}, { 'mcp-protocol-version': '2025-11-25' }, '2025-11-25'));
  const headless = held(shown);
  delete headless.headers['mcp-protocol-version'];
  await refusedAsBefore('a call whose gateway dropped the header', headless);
  await refusedAsBefore('a call whose body names no version',
    held(shown, {}, {}, ''));
  r = await call({ http: held({ payee: 'Acme' }) });
  t.check(r.status === HttpStatus.FORBIDDEN && !waiting().length,
    'N. a call that a person cannot be shown is refused', brief(r));
  r = await call({ http: held({}, {}, {}, '', 'remove') });
  t.check(r.status === HttpStatus.FORBIDDEN && r.body.error === 'access_denied',
    'N. so is one that no approval would permit', brief(r));
  r = await call({ http: held(shown) });
  const state = ((r.body || {}).result || {}).requestState;
  t.check(r.status === HttpStatus.OK && r.body.id === 7 &&
    r.body.jsonrpc === '2.0' && !!state &&
    r.body.result.resultType === 'input_required' &&
    Object.keys(r.body.result).length === 2 && r.raw.status.code === 7,
  'N. a call that needs an approval waits', brief(r));
  t.check(waiting().length === 1 && waiting()[0].payee === 'Acme' &&
    waiting()[0].amount === '10.00' && waiting()[0].operation === 'mcp.call' &&
    waiting()[0].details[0].value === 'inv-1',
  'N. the person is shown all of it', JSON.stringify(waiting()));
  r = await call({ http: held(shown, { requestState: state }) });
  t.check(r.status === HttpStatus.OK && waiting().length === 1 &&
    r.body.result.requestState === state, 'N. it still waits', brief(r));
  const yes = await inRealm(function () {
    return approvals.answer(waiting()[0].id, h.owner.name, true,
                            { amr: ['pwd'] });
  });
  t.check(yes.ok === true, 'setup: approved', JSON.stringify(yes));
  r = await call({ http: held(Object.assign({}, shown, { amount: '99.00' }),
                              { requestState: state }) });
  t.check(r.status === HttpStatus.FORBIDDEN && r.body.error === 'not_approved',
    'N. approved, and another amount: no', brief(r));
  const once = await Promise.all(Array.from({ length: 10 }, function () {
    return call({ http: held(shown, { requestState: state }) });
  }));
  t.check(once.filter(function (one) {
    return one.ok;
  }).length === 1, 'N. sent ten times at once, it is let through once',
  once.map(function (one) {
    return one.ok ? 'yes' : one.status;
  }).join());
  r = await call({ http: held(shown, { requestState: state }) });
  t.check(r.status === HttpStatus.FORBIDDEN && r.body.error === 'not_approved',
    'N. and not again', brief(r));
  r = await call({ http: held(shown) });
  const later = r.body.result.requestState;
  await inRealm(function () {
    return approvals.answer(waiting()[0].id, h.owner.name, true, {});
  });
  inRealm(function () {
    return world.must(require(ROOT + '/common/agent_delegations').revoke(
      h.relationship), 'the delegation revoked');
  });
  r = await call({ http: held(shown, { requestState: later }) });
  t.check(!r.ok, 'N. approved, and the delegation then revoked: no',
    brief(r));
  set('authzen.extAuthzHoldCalls', false);

  // -- I ------------------------------------------------------------------
  t.check(!answers.some(function (one) {
    return /STS-[A-Z]+-\d/.test(one);
  }), 'I. no answer holds an error code');
  const codes = inRealm(function () {
    return audit.list();
  }).map(function (row) {
    return row.errorCode;
  }).filter(Boolean);
  ['0186', '0187', '0188', '0189', '0190', '0192', '0193', '0194', '0196',
    '0197', '0198'].forEach(function (one) {
    t.check(codes.indexOf('STS-AUTHZEN-' + one) >= 0,
      'I. an audit row has STS-AUTHZEN-' + one, codes.slice(0, 12).join());
  });

  // -- J ------------------------------------------------------------------
  // TWO REALMS AT ONCE, in which the same names mean something else: the
  // second one's policy permits the other invoice.
  const other = realms.get(OTHER);
  await pki.ensureScope(OTHER);
  const second = await realms.run(other, async function () {
    config.setOverride('authzen.extAuthz', true);
    config.setOverride('authzen.callerAuthentication', 'bearer');
    world.must(k.applications.createApplication({ identifier: APP,
      protocols: ['oauth2'], fields: { oauthClientId: APP,
        oauthAudience: [audience] } }), 'application');
    world.must(k.applications.createApplication({ identifier: GATEWAY,
      protocols: ['oauth2'], fields: { oauthClientId: GATEWAY,
        oauthDelegatedPermission: ['urn:sts:authzen-api:authzen:evaluate'],
        appAuthzenApplication: [APP] } }), 'gateway');
    adminActions.groupsAction({ action: 'add-member',
      group: String(config.value('roles.authzenPepGroup')),
      member: k.applications.get(GATEWAY).dn });
    k.store.write('extgate-root', k.xml.writePolicy(alfa.parse(
      POLICY.replace('"inv-1"', '"inv-2"'))), { enabled: true,
                                                isRoot: true });
    world.must(k.applications.updateApplication(APP, { mode: 'add',
      attribute: 'appExtAuthzRule', value: '{"path":"/invoices/{id}",' +
        '"method":"GET","action":"invoice.read","type":"invoice",' +
        '"id":"{id}"}' }), 'rule');
    k.ldap.createUser('extalice', { invent: false });
    const now = Math.floor(Date.now() / 1000);
    const iss = base + realms.currentPrefix();
    const sign = function (claims) {
      return helpers.signJwtAsOffLoop(Object.assign({ iss: iss,
        jti: nodeCrypto.randomUUID(), iat: now, exp: now + 600 }, claims),
      'RS256', undefined, { header: { typ: 'at+jwt' } });
    };
    return {
      person: await sign({ sub: 'extalice', username: 'extalice',
        aud: audience, client_id: APP, scope: 'openid' }),
      gateway: await sign({ sub: GATEWAY, client_id: GATEWAY,
        aud: iss + '/access/v1', scope: 'authzen:evaluate' }),
      certificate: await tlsClient.issue(undefined, { kind: 'application',
        application: GATEWAY, label: 'gateway', keyAlg: 'ec-p256' }) };
  });
  const mine = await mint();
  // A round of checks in both realms by turns, each about both invoices.
  // `asA` and `asB` make one check, given the request.
  const round = async function (what, asA, asB) {
    const all = [];
    for (let i = 0; i < 40; i++) {
      const inA = i % 2 === 0;
      const invoice = 1 + Math.floor(i / 2) % 2;
      const id = what + (inA ? '-a-' : '-b-') + i + '-end';
      const http = as(inA ? mine : second.person, {
        path: '/invoices/inv-' + invoice, headers: { 'x-request-id': id } });
      all.push({ id: id, inA: inA, yes: (invoice === 1) === inA,
                 answer: (inA ? asA : asB)(http, i) });
    }
    const wrong = [];
    for (const one of all) {
      const got = await one.answer;
      if ((got.ok === true) !== one.yes ||
          (!one.yes && got.status !== HttpStatus.FORBIDDEN)) {
        wrong.push(one.id + ' ' + brief(got));
      }
    }
    t.check(!wrong.length, 'J. ' + what + ': each is decided in its own ' +
      'realm', wrong.slice(0, 3).join('; '));
    const rowsOf = function (id) {
      return realms.run(realms.get(id), function () {
        return JSON.stringify(audit.list());
      });
    };
    const logs = [rowsOf(REALM), rowsOf(OTHER), rowsOf(realms.DEFAULT_ID)];
    const astray = all.filter(function (one) {
      const at = logs.map(function (text) {
        return text.indexOf(one.id) >= 0;
      });
      return at[0] !== one.inA || at[1] === one.inA || at[2];
    });
    t.check(!astray.length, 'J. ' + what + ': and is in that realm\'s ' +
      'audit log alone', astray.length + ' of ' + all.length);
  };
  const bearer = new grpc.Metadata();
  bearer.set('authorization', 'Bearer ' + second.gateway);
  await round('one-connection', function (http) {
    return call({ http: http });
  }, function (http) {
    return call({ http: http }, gateway, '/realm/' + OTHER + CHECK, bearer);
  });
  realms.run(other, function () {
    config.setOverride('authzen.callerAuthentication', 'mtls');
  });
  const connections = [0, 1, 2].map(function () {
    return [clientFor(made.issued), clientFor(second.certificate.issued)];
  });
  await round('six-connections', function (http, i) {
    return call({ http: http }, connections[i % 3][0]);
  }, function (http, i) {
    return call({ http: http }, connections[i % 3][1]);
  });
  connections.forEach(function (pair) {
    pair[0].close();
    pair[1].close();
  });

  // -- K ------------------------------------------------------------------
  const templates = require(ROOT + '/xacml/xacml_templates');
  const act = function (body) {
    return inRealm(function () {
      return adminActions.applicationsAction(Object.assign({
        action: 'add-mcp-gateway-rules' }, body));
    });
  };
  const rulesOf = function () {
    return inRealm(function () {
      return [].concat(k.applications.get(APP).fields.appExtAuthzRule);
    });
  };
  const before = rulesOf().length;
  const added = await act({ application: APP, path: '/tools/mcp' });
  t.check(added.ok && rulesOf().length === before + 8,
    'K. one act writes the eight rules of an MCP server',
    JSON.stringify(added) + rulesOf().length);
  const twice = await act({ application: APP, path: '/tools/mcp' });
  t.check(rulesOf().length === before + 8, 'K. and a second one adds none',
    JSON.stringify(twice));
  const refusedPath = await act({ application: APP, path: 'tools' });
  t.check(!refusedPath.ok && rulesOf().length === before + 8,
    'K. a path that is not one is refused', JSON.stringify(refusedPath));
  // Two at once, and one that another node overtakes.
  const paths = function () {
    return new Set(rulesOf().map(function (one) {
      return JSON.parse(one).path;
    }));
  };
  const pair2 = await Promise.all(['/one/mcp', '/two/mcp', '/two/mcp'].map(
    function (at) {
      return act({ application: APP, path: at });
    }));
  t.check(pair2.every(function (one) {
    return one.ok;
  }) && rulesOf().length === before + 24, 'K. acts at once all stay, each ' +
    'rule once', JSON.stringify(pair2) + rulesOf().length);
  const guard = k.applications.guardApplicationWrite;
  let overtaken = 0;
  // The store puts back what the other node wrote, and drops what was here.
  k.applications.guardApplicationWrite = function (id, compared) {
    overtaken += 1;
    t.check(compared.join() === 'appExtAuthzRule', 'K. the rules are what ' +
      'is guarded', compared.join());
    rulesOf().filter(function (one) {
      return JSON.parse(one).path === '/late/mcp';
    }).forEach(function (one) {
      world.must(k.applications.updateApplication(APP, { mode: 'remove',
        attribute: 'appExtAuthzRule', value: one }), 'put back');
    });
    if (overtaken === 1) {
      rules.mcpSet('/other/mcp', APP).map(rules.valueOf).forEach(write);
    }
    return Promise.resolve({ held: false, conflicts: compared });
  };
  const lost = await act({ application: APP, path: '/late/mcp' });
  t.check(!lost.ok && k.errorCodes.codeOf(lost) === 'STS-AUTHZEN-0199' &&
    !paths().has('/late/mcp') && paths().has('/other/mcp'),
  'K. overtaken each time, it is refused and wrote nothing',
  JSON.stringify(lost));
  const always = k.applications.guardApplicationWrite;
  let first = true;
  k.applications.guardApplicationWrite = function () {
    const real = first ? always : guard;
    first = false;
    return real.apply(this, arguments);
  };
  const late = await act({ application: APP, path: '/late/mcp' });
  k.applications.guardApplicationWrite = guard;
  t.check(late.ok && paths().has('/late/mcp') && paths().has('/other/mcp'),
    'K. overtaken once, it adds to what is there now',
    JSON.stringify(late));
  // WHAT THE GUARD IS FOR: rules that are each good and together are not.
  // The store's verdict is played here, one process being all there is;
  // tests/directory_guarded_writes.js has the store's own comparison.
  const drop = function (at) {
    rulesOf().filter((one) => JSON.parse(one).path === at).forEach((one) =>
      world.must(inRealm(() => k.applications.updateApplication(APP, {
        mode: 'remove', attribute: 'appExtAuthzRule', value: one })), 'drop'));
  };
  const overtakenBy = async function (at, theirs) {
    let once = false;
    k.applications.guardApplicationWrite = function () {
      if (once) {
        return guard.apply(this, arguments);
      }
      once = true;
      drop(at);
      theirs.forEach(write);
      return Promise.resolve({ held: false, conflicts: ['appExtAuthzRule'] });
    };
    const said = await act({ application: APP, path: at });
    k.applications.guardApplicationWrite = guard;
    return said;
  };
  const whole = rules.mcpSet('/clash/mcp', APP).filter((one) => one.rpc)[0];
  const bare = rules.valueOf(Object.assign({}, whole, { rpc: '', tool: '' }));
  const clashed = await overtakenBy('/clash/mcp', [bare]);
  t.check(!clashed.ok && rulesOf().filter((one) =>
    JSON.parse(one).path === '/clash/mcp').join() === bare &&
    rules.listOf(rulesOf()).problems.length === 0,
  'K. overtaken by a rule it clashes with, it is refused and wrote nothing',
  JSON.stringify(clashed));
  drop('/clash/mcp');
  const fill = [];
  while (rulesOf().length + 16 <= rules.MOST) {
    fill.push('/fill-' + fill.length + '/mcp');
    world.must(await act({ application: APP, path: fill[fill.length - 1] }),
               'fill');
  }
  const theirs = rules.mcpSet('/theirs/mcp', APP).map(rules.valueOf);
  const most = rulesOf().length;
  t.check(rules.listOf(rulesOf().concat(theirs, rules.mcpSet('/ours/mcp',
    APP).map(rules.valueOf))).problems.length > 0,
  'K. fixture: there is room for one of two servers', String(most));
  const tooMany = await overtakenBy('/ours/mcp', theirs);
  t.check(!tooMany.ok && !paths().has('/ours/mcp') &&
    rulesOf().length === most + 8 &&
    rules.listOf(rulesOf()).problems.length === 0,
  'K. overtaken by the last there is room for, it is refused and wrote ' +
    'nothing', JSON.stringify(tooMany) + rulesOf().length);
  fill.concat('/theirs/mcp').forEach(drop);
  // TWO OPERATIONS AT ONCE, the first overtaken while the second is asked:
  // it writes again, and must not then stand on the second's write.
  const scope = require(ROOT + '/persistence/write_scope');
  const cycles = scope.unitStats().cycles;
  let waited = false;
  // With no store nothing is noted of a directory write, so it is noted here
  // as persistence.js does: that is what makes one operation stand on another.
  const update = k.applications.updateApplication;
  k.applications.updateApplication = function () {
    scope.wrote('d', APP);
    return update.apply(this, arguments);
  };
  k.applications.guardApplicationWrite = async function () {
    if (waited) {
      return guard.apply(this, arguments);
    }
    waited = true;
    for (let i = 0; i < 50; i += 1) {
      await new Promise((go) => setImmediate(go));
    }
    drop('/turn-1/mcp');
    return { held: false, conflicts: ['appExtAuthzRule'] };
  };
  const turns = await Promise.all(['/turn-1/mcp', '/turn-2/mcp'].map((at) =>
    scope.unit(at, async function () {
      const said = await act({ application: APP, path: at });
      // The second is still open when the first writes again, as it is while
      // it waits for the store.
      for (let i = 0; at === '/turn-2/mcp' && i < 200; i += 1) {
        await new Promise((go) => setImmediate(go));
      }
      return said;
    }).then((said) => String(said.ok),
            (e) => String((e && e.code) || e))));
  k.applications.guardApplicationWrite = guard;
  k.applications.updateApplication = update;
  t.check(turns.join() === 'true,true' && scope.unitStats().cycles ===
    cycles && paths().has('/turn-1/mcp') && paths().has('/turn-2/mcp'),
  'K. two operations at once, one overtaken: both are done',
  turns.join() + ' cycles ' + (scope.unitStats().cycles - cycles));
  ['/turn-1/mcp', '/turn-2/mcp'].forEach(drop);
  // ONE ENTRY IS ONE LINE, however it is spelled.
  let first2 = null;
  const order = [];
  k.applications.guardApplicationWrite = async function (id) {
    order.push(id);
    if (!first2) {
      await new Promise((go) => {
        first2 = go;
      });
    }
    return guard.apply(this, arguments);
  };
  const here = act({ application: APP, path: '/spelled/mcp' });
  const there = act({ application: APP.toUpperCase(), path: '/spelled/mcp' });
  for (let i = 0; i < 50; i += 1) {
    await new Promise((go) => setImmediate(go));
  }
  const before2 = order.join();
  first2();
  const both2 = [await here, await there];
  k.applications.guardApplicationWrite = guard;
  t.check(both2.every((one) => one.ok) && before2 === APP &&
    rulesOf().filter((one) => JSON.parse(one).path === '/spelled/mcp')
      .length === 8, 'K. two spellings of one application wait for each ' +
    'other, and write each rule once', before2 + JSON.stringify(both2));
  drop('/spelled/mcp');
  // THE TURN IS GIVEN BACK: by one that threw, and by one whose verdict
  // never comes, as when its request is cut off with the store gone.
  const known = require(ROOT + '/admin-core/properties');
  const turnMs = known.MCP_RULES_TURN_MS;
  const from = function (at, verdict) {
    k.applications.guardApplicationWrite = verdict;
    const said = act({ application: APP, path: at });
    k.applications.guardApplicationWrite = guard;
    return said;
  };
  const threw = from('/threw/mcp', () =>
    Promise.reject(new Error('a fault of the test'))).then(() => 'answered',
    (e) => e.message);
  const nextIn = await act({ application: APP, path: '/behind/mcp' });
  t.check(await threw === 'a fault of the test' && nextIn.ok &&
    paths().has('/behind/mcp'), 'K. one that threw gives its turn back',
  JSON.stringify(nextIn));
  known.MCP_RULES_TURN_MS = 400;
  const never = () => new Promise(() => {});
  from('/never/mcp', never);
  const began = Date.now();
  inRealm(() => world.must(k.applications.createApplication({
    identifier: 'extgate-aside', protocols: ['oauth2'],
    fields: { oauthClientId: 'extgate-aside' } }), 'aside'));
  const aside = await act({ application: 'extgate-aside', path: '/mcp' });
  const asideMs = Date.now() - began;
  const after = await act({ application: APP, path: '/after/mcp' });
  const afterMs = Date.now() - began;
  t.check(aside.ok && asideMs < 350, 'K. another application does not wait',
          JSON.stringify(aside) + asideMs);
  t.check(after.ok && afterMs >= 350 && paths().has('/after/mcp'),
    'K. one whose verdict never comes gives its turn back in time',
    JSON.stringify(after) + afterMs);
  // THE WAIT HAS A BOUND: the second takes the turn when the first one's is
  // over and keeps it, so the third's time is up before its turn.
  from('/never-1/mcp', never);
  let asked = 0;
  k.applications.guardApplicationWrite = function () {
    asked += 1;
    return asked === 1 ? never() : guard.apply(this, arguments);
  };
  act({ application: APP, path: '/never-2/mcp' });
  const late3 = await act({ application: APP, path: '/late-3/mcp' });
  const wrote = paths().has('/late-3/mcp');
  known.MCP_RULES_TURN_MS = turnMs;
  const last = await act({ application: APP, path: '/last/mcp' });
  k.applications.guardApplicationWrite = guard;
  t.check(!late3.ok && k.errorCodes.codeOf(late3) === 'STS-AUTHZEN-0199' &&
    !wrote, 'K. one that waited too long is refused and wrote nothing',
  JSON.stringify(late3));
  t.check(last.ok && paths().has('/last/mcp'), 'K. and lets nobody past, ' +
    'nor keeps anybody out', JSON.stringify(last));
  ['/threw/mcp', '/behind/mcp', '/never/mcp', '/after/mcp', '/never-1/mcp',
    '/never-2/mcp', '/last/mcp'].forEach(drop);
  inRealm(function () {
    const built = templates.build('mcp-server',
      { application: APP, tools: 'look' }, { name: 'ext-mcp' });
    k.store.write('extgate-root', k.xml.writePolicy(built.policy),
                  { enabled: true, isRoot: true });
  });
  const ready = [];
  for (const one of [rpc({ method: 'initialize', params: {
    protocolVersion: '1' } }), rpc({ method: 'tools/list' }), tool('look'),
    tool('pay')]) {
    ready.push((await call({ http: as(mine, Object.assign(one,
      { path: '/tools/mcp' })) })).ok === true);
  }
  const types = [];
  for (const type of ['tool', 'mcp-server']) {
    types.push((await inRealm(function () {
      return require(ROOT + '/authzen/authzen').evaluateInside({
        subject: { type: 'user', id: 'extalice' },
        action: { name: 'mcp.call' }, resource: { type: type, id: 'look' },
        context: { application: APP } },
      { kind: 'entry', name: k.applications.get(GATEWAY).dn, door: 'mtls',
        identifier: '', clientId: '', roles: [] }, '', 'a test');
    })).decision);
  }
  t.check(types.join() === 'true,false', 'K. and a call of a tool alone, not ' +
    'of another thing with its name', types.join());
  t.check(ready.join() === 'true,true,true,false', 'K. the template permits ' +
    'a session, the list and the tool it names', ready.join());

  const source = require('fs').readFileSync(path.join(ROOT, 'common',
    'app.js'), 'utf8');
  t.check(source.indexOf("'" + CHECK + "'") > 0,
    'K. app.js reads the same path before the parsers');
  const relay = require(ROOT + '/common/grpc_trailers');
  const http = require('http');
  const listening = async function (handler) {
    const at = http.createServer(handler);
    await new Promise(function (ok) {
      at.listen(0, '127.0.0.1', ok);
    });
    return at;
  };
  const far = await listening(function (req, res) {
    res.writeHead(HttpStatus.OK, { 'Content-Type': req.url === '/grpc'
      ? 'application/grpc' : 'text/plain', 'Transfer-Encoding': 'chunked',
    Trailer: 'grpc-status' });
    res.write('x');
    res.addTrailers({ 'grpc-status': '0', 'x-other': '1' });
    res.end();
  });
  const near = await listening(function (req, res) {
    http.get({ port: far.address().port, path: req.url }, function (got) {
      res.writeHead(HttpStatus.OK, {
        'Content-Type': got.headers['content-type'],
        'Transfer-Encoding': 'chunked' });
      relay.relay(got, res);
      got.pipe(res);
    });
  });
  const trailers = function (at) {
    return new Promise(function (ok, no) {
      http.get({ port: near.address().port, path: at }, function (got) {
        got.resume().on('end', function () {
          ok(JSON.stringify(got.trailers));
        });
      }).on('error', no);
    });
  };
  const passed = [await trailers('/grpc'), await trailers('/text')];
  t.check(passed.join() === '{"grpc-status":"0"},{}', 'K. a relay hands ' +
    'the status of a gRPC answer on, and nothing else', passed.join());
  far.close();
  near.close();
  gateway.close();
  nobody.close();
  log.debug('Leaving childBody().');
  return t.rows;
}

function spawnChild() {
  log.debug('Entering spawnChild().');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  clean[CHILD_FLAG] = '1';
  clean.LOG_LEVEL = 'fatal';
  const result = childProcess.spawnSync(process.execPath, [__filename], {
    cwd: ROOT, env: clean, encoding: 'utf8', timeout: 300000,
    maxBuffer: 64 * 1024 * 1024 });
  const line = String(result.stdout || '').split('\n').filter(function (one) {
    return one.indexOf(MARK) === 0;
  })[0];
  log.debug('Leaving spawnChild(). ' + !!line);
  return line ? { rows: JSON.parse(line.slice(MARK.length)) }
    : { error: 'the child produced no result (exit ' + result.status + '): ' +
        String(result.stderr || '').slice(-1500) };
}

function run(t) {
  log.debug('Entering run().');
  const got = spawnChild();
  if (got.error) {
    t.bad('the child did not run', got.error);
    log.debug('Leaving run(). No child.');
    return;
  }
  got.rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  log.debug('Leaving run().');
}

if (require.main === module && process.env[CHILD_FLAG]) {
  childBody().then(function (rows) {
    process.stdout.write('\n' + MARK + JSON.stringify(rows) + '\n');
    process.exit(0);
  }, function (e) {
    process.stderr.write('child failed: ' + String((e && e.stack) || e) +
                         '\n');
    process.exit(1);
  });
}

module.exports = {
  name: 'authzen_ext_authz',
  describe: 'external authorization over AuthZEN (#3257): a real gRPC ' +
            'client over HTTP/2, the realm of its certificate, the token, ' +
            'the rules, DPoP, approvals and every refusal',
  run: run
};

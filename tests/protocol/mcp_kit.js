// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mcp_kit.js
//
// ===========================================================================
// THE TWO SIDES OF MODEL CONTEXT PROTOCOL AUTHORIZATION (revision
// 2026-07-28), WRITTEN FROM ITS TEXT (#3716). Not a job.
//
// THE SERVER is an MCP server as the specification's *resource server*: it
// publishes RFC 9728 metadata, answers a call with no good token with a
// challenge that names it, and takes a token only when the authorization
// server's own key signed it, for this server's address, with the scope the
// tool needs. It asks this service nothing but its public keys.
//
// THE CLIENT knows the MCP server's address and nothing else. Everything it
// learns about the authorization server it learns the way the specification
// says, and it holds the service to each thing a client must check.
//
// Neither uses anything of the service's own code: a check made with the
// implementation that made the token would prove that it agrees with itself.
// ===========================================================================

const assert = require('assert');
const http = require('http');
const https = require('https');
const nodeCrypto = require('crypto');
const HttpStatus = require('../../common/http_status');
const consentScreen = require('./authn_signin.js');
const testCa = require('./outbound_test_ca.js');

const log = require('bunyan').createLogger({ name: 'mcp_kit',
  level: process.env.LOG_LEVEL || 'info' });

const VERSION = '2026-07-28';
const WELL_KNOWN = '/.well-known/oauth-protected-resource';
const JSON_TYPE = 'application/json';
const CODE = 'authorization_code';

async function get(url, headers) {
  log.debug('Entering get(). ' + url);
  const r = await fetch(url, { redirect: 'manual', headers: headers || {},
                               signal: AbortSignal.timeout(30000) });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (e) {
    log.debug('Caught in get(): ' + ((e && e.message) || e));
    // Not JSON; the caller looks at the status or at `text`.
  }
  log.debug('Leaving get(). ' + r.status);
  return { status: r.status, headers: r.headers, text: text, json: json };
}

// What a JWT says, unverified.
function claims(token) {
  log.debug('Entering claims().');
  log.debug('Leaving claims().');
  return JSON.parse(Buffer.from(String(token).split('.')[1] || '',
                                'base64url').toString());
}

// The parameters of a Bearer or DPoP challenge.
function challenge(header) {
  log.debug('Entering challenge().');
  const out = { scheme: String(header || '').split(' ')[0] };
  String(header || '').replace(/([a-z_]+)="([^"]*)"/g,
    function (all, name, value) {
      out[name] = value;
      return all;
    });
  log.debug('Leaving challenge(). ' + out.scheme);
  return out;
}

/**
 * Checks a JWS's signature against a published key set.
 *
 * @param {string} token - the compact JWS
 * @param {Array} keys - the JWK Set's keys
 * @returns {boolean} whether a key of the set made it
 */
function signedBy(token, keys) {
  log.debug('Entering signedBy().');
  const parts = String(token).split('.');
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
  const jwk = keys.find(function (one) {
    return one.kid === header.kid;
  });
  const kind = /^(ES|RS|PS)(256|384|512)$/.exec(header.alg || '');
  if (!jwk || !kind || parts.length !== 3) {
    log.debug('Leaving signedBy(). ' + header.alg + ' ' + header.kid);
    return false;
  }
  const key = { key: nodeCrypto.createPublicKey({ key: jwk, format: 'jwk' }) };
  if (kind[1] === 'ES') {
    key.dsaEncoding = 'ieee-p1363';
  } else if (kind[1] === 'PS') {
    key.padding = nodeCrypto.constants.RSA_PKCS1_PSS_PADDING;
    key.saltLength = Number(kind[2]) / 8;
  }
  const out = nodeCrypto.verify('sha' + kind[2],
    Buffer.from(parts[0] + '.' + parts[1]), key,
    Buffer.from(parts[2], 'base64url'));
  log.debug('Leaving signedBy(). ' + out);
  return out;
}

/**
 * An MCP server that needs a token.
 *
 * @param {object} o - `tools`, each tool's name to the scope it needs; `host`,
 *   the name it is reached at (127.0.0.1); `open`, that it asks for no token
 * @returns {Promise<object>} `url`, its address; `protect(issuer, keysAt,
 *   scopes)`; `calls`, each tool that ran, with the token's claims; `refused`,
 *   why each other call was not; and `close()`
 */
async function server(o) {
  log.debug('Entering server().');
  const self = { calls: [], refused: [], seen: [], issuer: '', scopes: {} };

  // Answers `{ claims }`, or `{ status, error }`.
  async function judged(req) {
    log.debug('Entering judged().');
    const sent = /^(Bearer|DPoP) (\S+)$/.exec(req.headers.authorization ||
                                              '');
    if (!sent) {
      log.debug('Leaving judged(). No token.');
      return { status: HttpStatus.UNAUTHORIZED, why: 'none' };
    }
    const bad = function (why) {
      return { status: HttpStatus.UNAUTHORIZED, error: 'invalid_token',
               why: why };
    };
    let said;
    let header;
    try {
      said = claims(sent[2]);
      header = JSON.parse(Buffer.from(sent[2].split('.')[0], 'base64url'));
    } catch (e) {
      log.debug('Caught in judged(): ' + ((e && e.message) || e));
      return bad('unreadable');
    }
    const keys = (await get(self.keysAt)).json.keys;
    let out = { claims: said };
    if (header.typ !== 'at+jwt') {
      out = bad('typ');
    } else if (!signedBy(sent[2], keys)) {
      out = bad('signature');
    } else if (said.iss !== self.issuer) {
      out = bad('issuer');
    } else if ([].concat(said.aud).indexOf(self.url) < 0) {
      out = bad('audience');
    } else if (!(said.exp > Date.now() / 1000)) {
      out = bad('expired');
    } else if (said.cnf && said.cnf.jkt &&
               !proved(req, sent[1], sent[2], said.cnf.jkt)) {
      out = bad('proof');
    }
    log.debug('Leaving judged(). ' + (out.why || 'good'));
    return out;
  }

  // RFC 9449 section 7: the token's key made this proof, for this call.
  function proved(req, scheme, token, jkt) {
    log.debug('Entering proved().');
    let out = false;
    try {
      const proof = String(req.headers.dpop || '');
      const key = JSON.parse(Buffer.from(proof.split('.')[0],
                                         'base64url')).jwk;
      const made = claims(proof);
      out = scheme === 'DPoP' && made.htm === 'POST' && made.htu === self.url &&
        made.ath === nodeCrypto.createHash('sha256').update(token)
          .digest('base64url') &&
        nodeCrypto.createHash('sha256').update(JSON.stringify({ crv: key.crv,
          kty: key.kty, x: key.x, y: key.y })).digest('base64url') === jkt &&
        nodeCrypto.verify('sha256', Buffer.from(proof.split('.').slice(0, 2)
          .join('.')), { key: nodeCrypto.createPublicKey({ key: key,
          format: 'jwk' }), dsaEncoding: 'ieee-p1363' },
        Buffer.from(proof.split('.')[2], 'base64url'));
    } catch (e) {
      log.debug('Caught in proved(): ' + ((e && e.message) || e));
      // No proof, or not one: it proves nothing.
    }
    log.debug('Leaving proved(). ' + out);
    return out;
  }

  function answer(res, status, body, headers) {
    log.debug('Entering answer(). ' + status);
    res.writeHead(status, Object.assign({ 'Content-Type': JSON_TYPE },
                                        headers || {}));
    res.end(body === undefined ? '' : JSON.stringify(body));
    log.debug('Leaving answer().');
  }

  function result(message) {
    log.debug('Entering result(). ' + message.method);
    let out;
    if (message.method === 'initialize') {
      out = { protocolVersion: (message.params || {}).protocolVersion ||
                VERSION, capabilities: { tools: {} },
              serverInfo: { name: 'mcp_kit', version: '1' } };
    } else if (message.method === 'tools/list') {
      out = { tools: Object.keys(o.tools).map(function (name) {
        return { name: name, description: name,
                 inputSchema: { type: 'object' } };
      }) };
    } else if (message.method === 'tools/call') {
      out = { content: [{ type: 'text',
                          text: 'ran ' + message.params.name }] };
    } else {
      out = {};
    }
    log.debug('Leaving result().');
    return out;
  }

  async function called(req, res, message) {
    log.debug('Entering called(). ' + message.method);
    self.seen.push({ method: message.method, headers: req.headers });
    const token = o.open ? { claims: null } : await judged(req);
    const at = new URL(self.url);
    const pointer = 'resource_metadata="' + at.origin + WELL_KNOWN +
      at.pathname + '"';
    if (token.status) {
      self.refused.push(token.why);
      answer(res, token.status, { error: token.error || 'unauthorized' }, {
        'WWW-Authenticate': 'Bearer ' + (token.error ? 'error="' +
          token.error + '", ' : '') + pointer });
      log.debug('Leaving called(). Refused.');
      return;
    }
    const tool = message.method === 'tools/call' ? message.params.name : '';
    const needs = o.tools[tool] || '';
    if (!o.open && tool && String(token.claims.scope || '').split(' ')
      .indexOf(needs) < 0) {
      self.refused.push('scope');
      answer(res, HttpStatus.FORBIDDEN, { error: 'insufficient_scope' }, {
        'WWW-Authenticate': 'Bearer error="insufficient_scope", scope="' +
          self.scopes[needs] + '", ' + pointer });
      log.debug('Leaving called(). Scope.');
      return;
    }
    if (tool) {
      self.calls.push({ tool: tool, claims: token.claims,
                        authorization: req.headers.authorization || '' });
    }
    if (message.id === undefined) {
      answer(res, HttpStatus.ACCEPTED);
    } else {
      answer(res, HttpStatus.OK, { jsonrpc: '2.0', id: message.id,
                                   result: result(message) });
    }
    log.debug('Leaving called().');
  }

  const listener = http.createServer(function (req, res) {
    const path = String(req.url).split('?')[0];
    if (req.method === 'GET' && !o.open &&
        path === WELL_KNOWN + new URL(self.url).pathname) {
      answer(res, HttpStatus.OK, { resource: self.url,
        authorization_servers: [self.issuer],
        scopes_supported: Object.values(self.scopes),
        bearer_methods_supported: ['header'] });
      return;
    }
    if (req.method !== 'POST' || path !== new URL(self.url).pathname) {
      answer(res, HttpStatus.NOT_FOUND, { error: 'not_found' });
      return;
    }
    const chunks = [];
    req.on('data', function (c) {
      chunks.push(c);
    });
    req.on('end', function () {
      Promise.resolve().then(function () {
        return called(req, res, JSON.parse(Buffer.concat(chunks)));
      }).catch(function (e) {
        log.debug('Caught in server(): ' + ((e && e.message) || e));
        answer(res, HttpStatus.INTERNAL_SERVER_ERROR,
               { error: String(e && e.message) });
      });
    });
  });
  await new Promise(function (resolve) {
    listener.listen(0, o.host ? '0.0.0.0' : '127.0.0.1', resolve);
  });
  self.url = 'http://' + (o.host || 'localhost') + ':' +
    listener.address().port + '/mcp';
  // `scopes` is each scope's name in a token to its name in a request.
  self.protect = function (issuer, keysAt, scopes) {
    log.debug('Entering protect(). ' + issuer);
    self.issuer = issuer;
    self.keysAt = keysAt;
    self.scopes = scopes;
    log.debug('Leaving protect().');
  };
  self.close = function () {
    log.debug('Entering close().');
    listener.close();
    log.debug('Leaving close().');
  };
  log.debug('Leaving server(). ' + self.url);
  return self;
}

/**
 * One MCP request, with a token or without.
 *
 * @param {string} url - the MCP server's address
 * @param {string} method - the JSON-RPC method
 * @param {object} [params] - its parameters
 * @param {object} [headers] - more headers, the token's among them
 * @returns {Promise<object>} `{ status, json, text, headers, challenge, ok }`
 */
async function call(url, method, params, headers) {
  log.debug('Entering call(). ' + method);
  const r = await fetch(url, { method: 'POST', redirect: 'manual',
    signal: AbortSignal.timeout(30000),
    headers: Object.assign({ 'Content-Type': JSON_TYPE,
      Accept: JSON_TYPE + ', text/event-stream',
      'MCP-Protocol-Version': '2025-06-18' }, headers || {}),
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: method,
                           params: params || {} }) });
  const text = await r.text();
  // A Streamable HTTP server may answer as one event.
  const data = (/^data: ?(.*)$/m.exec(text) || [])[1] || text;
  let json = {};
  try {
    json = JSON.parse(data);
  } catch (e) {
    log.debug('Caught in call(): ' + ((e && e.message) || e));
    // Not a message; `text` says what it was.
  }
  log.debug('Leaving call(). ' + r.status);
  return { status: r.status, json: json, text: text, headers: r.headers,
           challenge: challenge(r.headers.get('www-authenticate')),
           ok: r.status === HttpStatus.OK && !!json.result &&
             !json.result.isError };
}

/**
 * THE CLIENT'S DISCOVERY, from an MCP server's address: the call without a
 * token, the metadata its challenge names, and the authorization server's
 * metadata at each address the specification lists, in its order.
 *
 * @param {string} url - the MCP server's address
 * @returns {Promise<object>} `{ challenge, resource, issuer, server, tried }`,
 *   `resource` and `server` being the two documents, and `tried` what each
 *   address answered
 */
async function discover(url) {
  log.debug('Entering discover(). ' + url);
  const first = await call(url, 'ping');
  assert.strictEqual(first.status, HttpStatus.UNAUTHORIZED,
                     first.text.slice(0, 300));
  const at = new URL(url);
  // The challenge's address, and where there is none the well-known one.
  const where = first.challenge.resource_metadata ||
    at.origin + WELL_KNOWN + at.pathname;
  const about = await get(where);
  assert.strictEqual(about.status, HttpStatus.OK, where + ': ' +
    about.text.slice(0, 300));
  // RFC 9728 section 3.3: anything else and the document is not used.
  assert.strictEqual(about.json.resource, url);
  const issuer = about.json.authorization_servers[0];
  const read = await serverMetadata(issuer);
  log.debug('Leaving discover(). ' + issuer);
  return { challenge: first.challenge, resource: about.json, issuer: issuer,
           server: read.server, tried: read.tried };
}

// The authorization server's metadata, at each address there is for an issuer.
async function serverMetadata(issuer) {
  log.debug('Entering serverMetadata(). ' + issuer);
  const is = new URL(issuer);
  const path = is.pathname.replace(/\/$/, '');
  const tried = [];
  for (const one of [
    is.origin + '/.well-known/oauth-authorization-server' + path,
    is.origin + '/.well-known/openid-configuration' + path,
    is.origin + path + '/.well-known/openid-configuration']) {
    const r = await get(one);
    tried.push({ url: one, status: r.status, issuer: (r.json || {}).issuer,
                 json: r.json });
  }
  const good = tried.find(function (one) {
    return one.status === HttpStatus.OK;
  });
  assert.ok(good, issuer + ' has no metadata');
  // RFC 8414 section 3.3: anything else and the document is not used.
  assert.strictEqual(good.issuer, issuer);
  log.debug('Leaving serverMetadata().');
  return { server: good.json, tried: tried };
}

/**
 * A person, their browser and an MCP client, in a realm of this service: what
 * the jobs share.
 *
 * @param {object} K - the job's oauth_wire_kit.js
 * @returns {object} `realmFor`, `authorize`, `publicClient`, `documentHost`,
 *   and the `PASSWORD` and `LOOPBACK` they use
 */
function people(K) {
  log.debug('Entering people().');
  const PASSWORD = 'Mcp-' + K.rand(6) + '-9a!B';
  // A client on the person's machine, as most MCP clients are.
  const LOOPBACK = 'http://127.0.0.1:33418/callback';

  async function realmFor(prefix, mode, overrides) {
    log.debug('Entering realmFor(). ' + prefix);
    const id = await K.realm(prefix, mode, Object.assign({
      'mail.transport': 'off' }, overrides || {}));
    const realm = { id: id, base: K.rb(id), person: prefix + '-' + K.STAMP,
                    mode: mode };
    await K.person(id, realm.person, PASSWORD);
    // The kit turns consent off, and this job is about what a person is asked.
    await K.set(id, 'oauth2.consentRequired', true);
    const about = await get(realm.base +
      '/.well-known/oauth-authorization-server');
    realm.issuer = about.json.issuer;
    realm.keys = about.json.jwks_uri;
    log.debug('Leaving realmFor(). ' + realm.issuer);
    return realm;
  }

  // Follows the service's own redirects to the first page there is.
  async function arrive(b, r) {
    log.debug('Entering arrive().');
    let at = r;
    for (let i = 0; i < 8 && at.location && !K.toSignIn(at) &&
         !consentScreen.isConsent(at.location) &&
         new URL(at.location, K.base).origin === new URL(K.base).origin;
      i += 1) {
      at = await b.go(at.location);
    }
    log.debug('Leaving arrive(). ' + at.status);
    return at;
  }

  /**
   * THE CLIENT'S AUTHORIZATION, from an MCP server's address to a token.
   *
   * @param {object} realm - whose person signs in
   * @param {object} client - `id`, `redirect`; `form()` and `headers()`, how it
   *   authenticates; `browser`, which it keeps
   * @param {object} server - the MCP server
   * @param {object} [o] - `scope`; `resource`; `ask` and `spend`, members that
   *   replace the authorization and the token request's; `found`, what was
   *   discovered, instead of asking
   * @returns {Promise<object>} `{ found, first, opened, answer, proof, token }`
   */
  async function authorize(realm, client, server, o) {
    log.debug('Entering authorize(). ' + client.id);
    const opts = o || {};
    const found = opts.found || await discover(server.url);
    const proof = K.pkce();
    const resource = opts.resource || found.resource.resource;
    client.browser = client.browser || K.browser();
    const b = client.browser;
    let asked = Object.assign({ response_type: 'code', client_id: client.id,
      redirect_uri: client.redirect, scope: opts.scope || server.read,
      state: 's-' + K.rand(6), code_challenge: proof.challenge,
      code_challenge_method: 'S256', resource: resource }, opts.ask || {});
    Object.keys(asked).forEach(function (name) {
      if (asked[name] === undefined) {
        delete asked[name];
      }
    });
    const state = asked.state;
    if (client.pushes) {
      const pushed = await K.send(found.server
        .pushed_authorization_request_endpoint,
      { form: Object.assign({}, asked, client.form()) });
      assert.strictEqual(pushed.status, HttpStatus.CREATED, K.shown(pushed));
      asked = { client_id: client.id, request_uri: pushed.json.request_uri };
    }
    let r = await arrive(b, await b.go(found.server.authorization_endpoint +
      '?' + new URLSearchParams(asked)));
    const first = r;
    if (K.toSignIn(r)) {
      r = await K.signIn(realm.id, b, r, realm.person, PASSWORD);
    }
    let opened = null;
    const at = r.consent || (consentScreen.isConsent(r.location || '')
      ? new URL(r.location, K.base).href : '');
    if (at) {
      r = await K.consent(b, at);
      opened = r.opened;
    }
    const answer = K.answerAt(r, client.redirect);
    const out = { found: found, first: first, last: r, opened: opened,
                  answer: answer, proof: proof, resource: resource };
    if (answer && answer.get('code')) {
      // RFC 9207 section 2.4, and the state: a client goes no further without.
      assert.strictEqual(answer.get('iss'), found.issuer);
      assert.strictEqual(answer.get('state'), state);
      out.spend = function (more) {
        return K.send(found.server.token_endpoint, { form: Object.assign({
          grant_type: CODE, code: answer.get('code'), client_id: client.id,
          redirect_uri: client.redirect, code_verifier: proof.verifier,
          resource: resource }, client.form ? client.form() : {}, more || {}),
        headers: client.headers ? client.headers(found.server.token_endpoint)
          : {} });
      };
      out.token = opts.hold ? null : await out.spend(opts.spend);
    }
    log.debug('Leaving authorize().');
    return out;
  }

  async function publicClient(realm, name, more) {
    log.debug('Entering publicClient(). ' + name);
    const id = 'mcp-' + name + '-' + K.STAMP;
    await K.app(realm.id, id, Object.assign({ oauthClientId: id,
      oauthRedirectUri: [LOOPBACK], oauthTokenEndpointAuthMethod: 'none',
      oauthGrantType: [CODE, 'refresh_token'], oauthResponseType: ['code'] },
    more || {}));
    log.debug('Leaving publicClient().');
    return { id: id, redirect: LOOPBACK };
  }

  // An https host with one client's document, which the service dials. Its
  // certificate is `ca`'s (outbound_test_ca.js), or its own.
  async function documentHost(members, ca) {
    log.debug('Entering documentHost().');
    const credential = await testCa.listenerCertificate(ca || null, K.HOST);
    const hits = [];
    let origin = '';
    const listener = https.createServer({ key: credential.key,
      cert: credential.cert }, function (req, res) {
      hits.push(req.url);
      res.writeHead(HttpStatus.OK, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(Object.assign({ client_id: origin + req.url },
                                           members)));
    });
    await new Promise(function (resolve) {
      listener.listen(0, '0.0.0.0', resolve);
    });
    origin = 'https://' + K.HOST + ':' + listener.address().port;
    log.debug('Leaving documentHost(). ' + origin);
    return { origin: origin, hits: hits };
  }

  log.debug('Leaving people().');
  return { realmFor: realmFor, authorize: authorize,
           publicClient: publicClient, documentHost: documentHost,
           PASSWORD: PASSWORD, LOOPBACK: LOOPBACK };
}

module.exports = { VERSION: VERSION, people: people, server: server, call: call,
  discover: discover, serverMetadata: serverMetadata, claims: claims,
  challenge: challenge, signedBy: signedBy, get: get };

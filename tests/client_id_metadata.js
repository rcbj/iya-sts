// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/client_id_metadata.js
//
// ===========================================================================
// OAUTH CLIENT ID METADATA DOCUMENTS
// (draft-ietf-oauth-client-id-metadata-document-03, #3516).
//
// The whole stack in a child process over loopback HTTP, with a stand-in
// resolver and a stand-in https transport under the real
// `federation/federation_http.ts`: no request leaves the process, and every
// rule of a dial is the one the service runs.
//
//   A. Off, the default: the client_id is what it was, nothing is dialled
//      and the metadata member is absent.
//   B. The whole of a client that authenticates by its key: fetched once,
//      registered, given a token; the metadata member.
//   C. Every refusal: the URL, the list, the fetch and the document.
//   D. Many requests at once, in one process and in two that share a store,
//      dial once.
//   E. A host that cannot be reached: 503 for a client that has no
//      document, the last document for one that has, and never after a
//      refusal.
//   F. What a changed document does: a key added, a key replaced, a redirect
//      URI removed, another client_id, an administrator's narrowed scope.
//   G. What a person is shown, and that consent is asked for every time.
//   H. The optional parts: reviewed publishers and their logos, same-origin
//      redirect URIs, revocation on a refusal, pre-registration, and
//      documents this realm publishes.
//   I. The clean-up, which keeps a client an agent's credential names.
//   J. The cache lifetime.
//   M. An address that is public when the document is checked and internal
//      when it is connected to.
//   N. When a change ends what was issued and when the client starts again:
//      the commit between the two, keys at a jwks_uri, a client_id taken off
//      the list, and an administrator registering the same client_id.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'client_id_metadata',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// The child's whole program, serialised with toString() and run by `node -e`
// — exempt from the Entering/Leaving rule (root CLAUDE.md, Code style), and it
// carries its errors on the result it writes.
function childMain() {
  const ROOT = process.env.CIMD_ROOT;
  const OUT = process.env.CIMD_OUT;
  const http = require('http');
  const HttpStatus = require(ROOT + '/common/http_status');
  const fs = require('fs');
  const net = require('net');
  const EventEmitter = require('events');
  const nodeCrypto = require('crypto');
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };

  // --- The world outside ---------------------------------------------------
  const PUBLIC = '93.184.216.34';
  const addresses = { 'inside.example': '10.1.2.3',
                      'here.example': '127.0.0.1' };
  const pages = {};
  const dialled = [];
  // Put in place before anything of the service is loaded.
  const lookup = require('dns').lookup;
  require('dns').lookup = function (host, options, callback) {
    if (!/\.example$/.test(host)) {
      return lookup.apply(this, arguments);
    }
    setImmediate(function () {
      if (/nowhere/.test(host)) {
        callback(new Error('getaddrinfo ENOTFOUND ' + host));
        return;
      }
      const known = addresses[host];
      const address = (typeof known === 'function' ? known() : known) ||
        PUBLIC;
      callback(null, [{ address: address, family: net.isIP(address) }]);
    });
    return undefined;
  };
  require('https').request = function (options, onResponse) {
    const url = 'https://' + options.hostname +
      (Number(options.port) === 443 ? '' : ':' + options.port) + options.path;
    dialled.push({ url: url, headers: options.headers });
    const page = pages[url] || { status: HttpStatus.NOT_FOUND, body: '' };
    const listeners = {};
    const request = {
      on: function (name, fn) { listeners[name] = fn; return request; },
      once: function (name, fn) { listeners[name] = fn; return request; },
      removeListener: function () { return request; },
      setTimeout: function (ms, fn) {
        if (page.slow) {
          setTimeout(fn, 20);
        }
        return request;
      },
      write: function () { return true; },
      destroy: function () { return request; },
      end: function () {
        if (page.slow || page.drips) {
          return;
        }
        setTimeout(function () {
          if (page.fails) {
            listeners.error(new Error('ECONNRESET'));
            return;
          }
          const response = new EventEmitter();
          response.statusCode = page.status || HttpStatus.OK;
          response.headers = Object.assign(
            { 'content-type': 'application/json' }, page.headers || {});
          response.destroy = function () { return response; };
          response.setEncoding = function () { return response; };
          onResponse(response);
          response.emit('data', Buffer.isBuffer(page.body) ? page.body
            : Buffer.from(typeof page.body === 'string' ? page.body
                          : JSON.stringify(page.body || '')));
          response.emit('end');
        }, page.delay || 1);
      }
    };
    return request;
  };

  const key = function () {
    const pair = nodeCrypto.generateKeyPairSync('ec',
      { namedCurve: 'P-256' });
    const jwk = pair.publicKey.export({ format: 'jwk' });
    jwk.kid = 'k-' + nodeCrypto.randomBytes(4).toString('hex');
    jwk.use = 'sig';
    jwk.alg = 'ES256';
    return { priv: pair.privateKey, jwk: jwk };
  };
  const document = function (url, extra) {
    return Object.assign({ client_id: url, client_name: 'A client',
      redirect_uris: [new URL(url).origin + '/cb'],
      grant_types: ['authorization_code', 'client_credentials'] },
      extra || {});
  };
  const keyed = function (url, one, extra) {
    return document(url, Object.assign({
      token_endpoint_auth_method: 'private_key_jwt',
      jwks: { keys: [].concat(one).map(function (k) { return k.jwk; }) }
    }, extra || {}));
  };

  (async function () {
    // The instance the composition root builds is the one the endpoints ask,
    // and it is caught as it is installed so its clock can be moved.
    const InstanceSlot = require(ROOT + '/common/instance_slot');
    const install = InstanceSlot.prototype.install;
    let one = null;
    InstanceSlot.prototype.install = function (made) {
      if (made && made.constructor.name === 'ClientIdMetadata') {
        one = made;
      }
      return install.apply(this, arguments);
    };
    // The margin of an end, a minute, is waited out below.
    const MARGIN = 1000;
    require(ROOT + '/common/properties').TOKEN_END_MARGIN_MS = MARGIN;
    const settled = function () {
      return new Promise(function (r) { setTimeout(r, MARGIN + 1100); });
    };
    require(ROOT + '/common/protocol_stack');
    const app = require(ROOT + '/common/app');
    const config = require(ROOT + '/common/config');
    const applications = require(ROOT + '/common/applications');
    const agents = require(ROOT + '/common/agents');
    const errorCodes = require(ROOT + '/common/error_codes');
    const consent = require(ROOT + '/common/consent');
    const cimd = require(ROOT + '/oauth-oidc/client_id_metadata');
    const Doc = require(ROOT + '/oauth-oidc/client_id_document');
    const bcp = require(ROOT + '/oauth-oidc/oauth2_bcp');
    let clock = 0;
    const instance = function (extra) {
      return new cimd.ClientIdMetadata(Object.assign(
        cimd.ClientIdMetadata.defaultDeps(), {
          now: function () { return Date.now() + clock; } }, extra || {}));
    };
    one.deps.now = function () { return Date.now() + clock; };

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const codes = [];
    const realMark = errorCodes.mark;
    errorCodes.mark = function (target, code) {
      codes.push(code);
      return realMark.apply(errorCodes, arguments);
    };
    const send = function (method, p, form, headers) {
      const body = form ? new URLSearchParams(form).toString() : '';
      return new Promise(function (resolve) {
        const req = http.request({ host: '127.0.0.1', port: port, path: p,
          method: method, agent: false, headers: Object.assign(form ? {
            'content-type': 'application/x-www-form-urlencoded',
            'content-length': Buffer.byteLength(body) } : {},
            headers || {}) }, function (res) {
          const chunks = [];
          res.on('data', function (c) { chunks.push(c); });
          res.on('end', function () {
            const text = Buffer.concat(chunks).toString('utf8');
            let json = null;
            try {
              json = JSON.parse(text);
            } catch (e) {
              json = { unparsed: e.message };
            }
            resolve({ status: res.statusCode, text: text, json: json,
                      headers: res.headers });
          });
        });
        req.on('error', function (e) {
          resolve({ status: 0, text: e.message, json: {}, headers: {} });
        });
        req.end(body);
      });
    };
    const base = 'http://127.0.0.1:' + port;
    const assertion = function (url, k, header) {
      const b64 = function (o) {
        return Buffer.from(JSON.stringify(o)).toString('base64url');
      };
      const now = Math.floor(Date.now() / 1000);
      const input = b64(Object.assign({ alg: 'ES256', kid: k.jwk.kid },
                                      header || {})) + '.' +
        b64({ iss: url, sub: url, aud: base + '/oauth2/token', iat: now,
              exp: now + 120,
              jti: nodeCrypto.randomBytes(12).toString('hex') });
      return input + '.' + nodeCrypto.sign('sha256', Buffer.from(input),
        { key: k.priv, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    };
    const JWT = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
    const token = function (url, k, header) {
      return send('POST', '/oauth2/token', {
        grant_type: 'client_credentials', client_id: url,
        client_assertion_type: JWT,
        client_assertion: assertion(url, k, header) });
    };
    const active = async function (jwt) {
      const got = await send('POST', '/oauth2/introspect', { token: jwt });
      return got.json.active;
    };
    const set = function (name, value) {
      const got = config.setOverride('oauth2.' + name, value);
      if (!got.ok) {
        note(false, 'could not set ' + name, JSON.stringify(got));
      }
    };
    const dials = function (url) {
      return dialled.filter(function (d) { return d.url === url; }).length;
    };
    const admit = function (url, by) {
      return (by || one).admit({ headers: { host: 'sts.test' },
        protocol: 'https', query: {}, get: function () { return 'sts.test'; }
      }, [url], { federation: false, credential: false, signIn: true });
    };
    const metadata = async function () {
      return (await send('GET', '/.well-known/oauth-authorization-server'))
        .json;
    };

    // --- A. Off -------------------------------------------------------------
    const A = 'https://app.example/client.json';
    const ka = key();
    pages[A] = { body: keyed(A, ka) };
    const off = await metadata();
    note(off.issuer && !('client_id_metadata_document_supported' in off),
         'A1. off, the metadata does not name the feature');
    await send('GET', '/oauth2/authorize?response_type=code&client_id=' +
               encodeURIComponent(A));
    note(dialled.length === 0, 'A2. off, a URL as client_id dials nothing',
         JSON.stringify(dialled));

    // --- B. On --------------------------------------------------------------
    set('clientIdMetadataDocuments', 'true');
    let r = await token(A, ka);
    note(r.status === HttpStatus.UNAUTHORIZED &&
      r.json.error === 'invalid_client' &&
         dialled.length === 0 && codes.indexOf('STS-OAUTH-1101') >= 0,
         'C1. a URL not on the list is refused before anything is dialled',
         r.status + ' ' + r.text);
    note(!/STS-/.test(r.text), 'C2. and no code is sent', r.text);
    set('clientIdMetadataAllowed', 'https://app.example,' +
        'https://q.example/c?v=1,https://inside.example,' +
        'https://here.example,https://nowhere.example');
    note((await metadata()).client_id_metadata_document_supported === true,
         'B1. on, the metadata names the feature');
    r = await token(A, ka);
    note(r.status === HttpStatus.OK && !!r.json.access_token,
         'B2. a client proved by the key in its document has a token',
         r.status + ' ' + r.text);
    const headers = Object.keys((dialled[0] || {}).headers || {}).sort();
    note(headers.join(',') === 'Accept,User-Agent',
         'B3. the fetch carries no cookie and no other header',
         headers.join(','));
    const client = applications.clientConfigOf(A);
    note(client.known && client.metadata_document === true &&
         client.token_endpoint_auth_method === 'private_key_jwt',
         'B4. it is an ordinary application entry', JSON.stringify(client));
    r = await token(A, ka);
    note(r.status === HttpStatus.OK && dials(A) === 1,
         'B5. a second request does not fetch again', dials(A));
    r = await token(A, key());
    note(r.status === HttpStatus.UNAUTHORIZED,
         'B6. another key is refused, in development too',
         r.status + ' ' + r.text);
    r = await send('POST', '/oauth2/token',
      { grant_type: 'client_credentials', client_id: A });
    note(r.status === HttpStatus.UNAUTHORIZED,
         'B7. and so is no authentication at all',
         r.status + ' ' + r.text);
    r = await token(A, ka, { typ: 'client-authentication+jwt' });
    const other = await token(A, ka, { typ: 'at+jwt' });
    note(r.status === HttpStatus.OK &&
      other.status === HttpStatus.UNAUTHORIZED &&
         codes.indexOf('STS-OAUTH-1126') >= 0,
         'B8. an assertion that says it is another kind of JWT is refused',
         r.status + ' ' + other.status);

    // --- C. The refusals ----------------------------------------------------
    const refusal = async function (what, url, page, code, transient) {
      if (page) {
        pages[url] = page;
      }
      const got = await admit(url);
      note(got && got.code === code && !!got.transient === !!transient &&
           got.error === (transient ? 'temporarily_unavailable'
                                    : 'invalid_client') &&
           !/STS-|10\.1\.2\.3/.test(got.description) &&
           !applications.clientConfigOf(url).known,
           'C. ' + what + ' (' + code + ')', JSON.stringify(got));
    };
    const at = function (name) {
      return 'https://app.example/' + name;
    };
    const doc = function (name, extra) {
      return { body: document(at(name), extra) };
    };
    for (const bad of ['https://app.example', 'https://app.example/',
      'https://u:p@app.example/c', 'https://app.example/c#f',
      'https://app.example/a/../c', 'https://APP.example/c',
      'https://app.example:443/c']) {
      await refusal('a malformed URL, ' + bad, bad, null, 'STS-OAUTH-1100');
    }
    const dialledBefore = dialled.length;
    await refusal('a query on a URL only its origin admits', at('c?x=1'),
                  null, 'STS-OAUTH-1101');
    note(dialled.length === dialledBefore,
         'C3. a refusal of the URL dials nothing');
    const Q = 'https://q.example/c?v=1';
    pages[Q] = { body: document(Q) };
    note(await admit(Q) === null, 'C4. an exact entry admits a query');
    await refusal('a document naming another client', at('other'),
                  { body: document(at('someone')) }, 'STS-OAUTH-1107');
    await refusal('a redirect', at('moved'), { status: HttpStatus.FOUND,
      headers: { location: A } }, 'STS-OAUTH-1103');
    await refusal('a document too large', at('large'),
                  doc('large', { pad: 'x'.repeat(6000) }), 'STS-OAUTH-1104');
    await refusal('a host too slow', at('slow'), { slow: true },
                  'STS-OAUTH-1102', true);
    // Never silent long enough to be idle: only the whole call's deadline
    // ends it.
    const Bounds = require(ROOT + '/oauth-oidc/properties');
    const whole = Bounds.CLIENT_DOCUMENT_FETCH_MS;
    Bounds.CLIENT_DOCUMENT_FETCH_MS = 60;
    await refusal('a host that never finishes', at('drips'),
                  { drips: true }, 'STS-OAUTH-1102', true);
    Bounds.CLIENT_DOCUMENT_FETCH_MS = whole;
    await refusal('a server error', at('down'), {
      status: HttpStatus.BAD_GATEWAY, body: '' },
                  'STS-OAUTH-1102', true);
    await refusal('a host that does not resolve',
                  'https://nowhere.example/c', null, 'STS-OAUTH-1102', true);
    await refusal('a page that is not there', at('gone'), {
      status: HttpStatus.NOT_FOUND,
      body: '' }, 'STS-OAUTH-1106');
    await refusal('a 201', at('made'), Object.assign({
      status: HttpStatus.CREATED },
                  doc('made')), 'STS-OAUTH-1106');
    await refusal('a page of HTML', at('html'), { body: '<p>',
      headers: { 'content-type': 'text/html' } }, 'STS-OAUTH-1106');
    await refusal('a private address', 'https://inside.example/c',
                  { body: document('https://inside.example/c') },
                  'STS-OAUTH-1105');
    await refusal('a loopback address', 'https://here.example/c',
                  { body: document('https://here.example/c') },
                  'STS-OAUTH-1105');
    await refusal('a jwks_uri at a private address', at('inkeys'),
      doc('inkeys', { token_endpoint_auth_method: 'private_key_jwt',
                      jwks_uri: 'https://inside.example/jwks' }),
      'STS-OAUTH-1105');
    note(dials('https://inside.example/jwks') === 0 &&
         dials('https://inside.example/c') === 0,
         'C5. no private address was dialled');
    await refusal('a client_secret', at('secret'),
                  doc('secret', { client_secret: 's' }), 'STS-OAUTH-1108');
    await refusal('a client_secret_expires_at', at('expires'),
      doc('expires', { client_secret_expires_at: 0 }), 'STS-OAUTH-1108');
    await refusal('a secret-based method', at('basic'), doc('basic',
      { token_endpoint_auth_method: 'client_secret_basic' }),
      'STS-OAUTH-1108');
    const priv = ka.priv.export({ format: 'jwk' });
    await refusal('a private key', at('private'), doc('private',
      { token_endpoint_auth_method: 'private_key_jwt',
        jwks: { keys: [priv] } }), 'STS-OAUTH-1108');
    await refusal('a private key in a software statement', at('statement'),
      doc('statement', { software_statement: 'e30.' + Buffer.from(
        JSON.stringify({ jwks: { keys: [priv] } })).toString('base64url') +
        '.x' }), 'STS-OAUTH-1108');
    await refusal('both jwks and jwks_uri', at('both'), doc('both',
      { jwks: { keys: [ka.jwk] }, jwks_uri: at('jwks') }),
      'STS-OAUTH-1109');
    await refusal('a key method and no key', at('nokey'), doc('nokey',
      { token_endpoint_auth_method: 'private_key_jwt' }), 'STS-OAUTH-1109');
    await refusal('no method in common', at('method'), doc('method',
      { token_endpoint_auth_method: 'made_up' }), 'STS-OAUTH-1110');
    await refusal('two members that disagree', at('disagree'),
      doc('disagree', { token_endpoint_auth_method: 'none',
        token_endpoint_auth_methods_supported: ['private_key_jwt'],
        jwks: { keys: [ka.jwk] } }), 'STS-OAUTH-1110');
    await refusal('no grant in common', at('grant'), doc('grant',
      { grant_types: ['urn:example:none'] }), 'STS-OAUTH-1111');
    await refusal('no redirect_uris', at('redirects'), doc('redirects',
      { redirect_uris: undefined }), 'STS-OAUTH-1112');
    await refusal('a redirect URI no client may have', at('script'),
      doc('script', { redirect_uris: ['javascript:alert(1)'] }),
      'STS-OAUTH-1112');
    // Nothing of a refusal is kept.
    pages[at('large')] = doc('large');
    note(await admit(at('large')) === null,
         'C6. a document that was refused is used once it is valid');
    pages[at('plus')] = Object.assign({ headers: {
      'content-type': 'application/oauth-client+json; charset=utf-8' } },
      doc('plus'));
    note(await admit(at('plus')) === null,
         'C7. application/*+json is accepted');
    pages[at('machine')] = { body: keyed(at('machine'), ka,
      { redirect_uris: undefined, grant_types: ['client_credentials'] }) };
    note(await admit(at('machine')) === null,
         'C8. a client that uses no redirect needs no redirect_uris');
    r = await send('GET', '/oauth2/authorize?response_type=code&client_id=' +
      encodeURIComponent(at('other')) + '&state=s&redirect_uri=' +
      encodeURIComponent('https://app.example/cb'));
    note(r.status === HttpStatus.BAD_REQUEST && !r.headers.location,
         'C9. the authorization endpoint does not redirect a refusal',
         r.status + ' ' + r.headers.location);
    r = await send('POST', '/oauth2/token', { client_id: at('down'),
      grant_type: 'client_credentials' });
    note(r.status === HttpStatus.SERVICE_UNAVAILABLE &&
      !!r.headers['retry-after'] &&
         r.json.error === 'temporarily_unavailable',
         'C10. a host that is down is a 503 at the token endpoint',
         r.status + ' ' + r.text);
    pages[at('public')] = doc('public');
    r = await send('POST', '/oauth2/token', { client_id: at('public'),
      grant_type: 'authorization_code', code: 'x', client_secret: 'y' });
    note(r.status === HttpStatus.UNAUTHORIZED &&
      r.json.error === 'invalid_client' &&
         codes.indexOf('STS-OAUTH-1115') >= 0,
         'C11. a public client that authenticates is refused',
         r.status + ' ' + r.text);
    note(bcp.checkRedirectUri({ clientId: at('machine'),
           client: applications.clientConfigOf(at('machine')),
           redirectUri: 'https://app.example/cb' }).errorCode ===
         'STS-OAUTH-1124',
         'C12. a document with no redirect URI admits none');
    set('clientIdMetadataMaxClients', '1');
    await refusal('one client too many', at('full'), doc('full'),
                  'STS-OAUTH-1113', true);
    set('clientIdMetadataMaxClients', '1000');
    // A client_id an administrator put on an application of another name.
    const listing = applications.createApplication({ identifier: 'listed-app',
      kinds: ['oauth2-client'], fields: { oauthClientId: [at('listed')] },
      actor: 'admin' });
    pages[at('listed')] = doc('listed');
    note(listing.ok && await admit(at('listed')) === null &&
         dials(at('listed')) === 0 &&
         applications.clientDocumentStateOf(at('listed')) === 'other' &&
         applications.register(at('listed'), { client_id: at('listed') },
                               { document: true }) === null,
         'C13. a client_id another application lists is never fetched, nor ' +
         'registered from a document', JSON.stringify(listing.errors));
    // The record of ends at its bound (#3426), one row held.
    applications.endClientTokens('somebody');
    config.setOverride('applications.tokenEndsMax', '1');
    await refusal('a new client while the record of ends is full',
                  at('ends'), doc('ends'), 'STS-REG-0386', true);
    note(dials(at('ends')) === 0 && await admit(at('plus')) === null,
         'C14. which dials nothing, and a client already registered is ' +
         'served');
    config.setOverride('applications.tokenEndsMax', '100000');

    // --- D. At once ---------------------------------------------------------
    const B = at('busy');
    pages[B] = Object.assign({ delay: 60 }, doc('busy'));
    const two = instance();
    const many = [];
    for (let i = 0; i < 40; i++) {
      many.push(admit(B, i % 2 ? two : one));
    }
    const answers = await Promise.all(many);
    note(answers.every(function (a) { return a === null; }) &&
         dials(B) === 1,
         'D1. 40 requests in two processes dial once and are all admitted',
         dials(B) + ' ' + JSON.stringify(answers.filter(Boolean)[0]));
    const bad = at('busybad');
    pages[bad] = Object.assign({ delay: 30 },
      { body: document(at('someone')) });
    const refused = await Promise.all([admit(bad), admit(bad), admit(bad)]);
    note(refused.every(function (a) {
      return a && a.code === 'STS-OAUTH-1107';
    }) && dials(bad) === 1,
         'D2. requests that wait share a refusal too', dials(bad));

    // --- E. A host that cannot be reached -----------------------------------
    clock += 2 * 3600 * 1000;
    pages[A] = { fails: true };
    r = await token(A, ka);
    note(r.status === HttpStatus.OK && dials(A) === 2,
         'E1. past its lifetime and unreachable, the last document is used',
         r.status + ' ' + dials(A));
    await token(A, ka);
    note(dials(A) === 2, 'E2. and its host is left alone for a minute',
         dials(A));
    clock += 25 * 3600 * 1000;
    r = await token(A, ka);
    note(r.status === HttpStatus.SERVICE_UNAVAILABLE,
         'E3. but not for more than a day', r.status);
    pages[A] = { body: document(A, { client_secret: 's' }) };
    r = await token(A, ka);
    pages[A] = { fails: true };
    const after = await token(A, ka);
    note(r.status === HttpStatus.UNAUTHORIZED &&
      after.status === HttpStatus.SERVICE_UNAVAILABLE,
         'E4. nor once the client replaced it with a bad one',
         r.status + ' ' + after.status);

    // --- F. A changed document ----------------------------------------------
    pages[A] = { body: keyed(A, ka) };
    r = await token(A, ka);
    const first = r.json.access_token;
    note(await active(first) === true, 'F1. a token of the client is active',
         r.text);
    const kb = key();
    const kc = key();
    const expire = async function (url) {
      const got = await cimd.expire(url);
      if (!got.ok) {
        note(false, 'expire ' + url, JSON.stringify(got));
      }
    };
    applications.updateApplication(A, { attribute: 'oauthAllowedScope',
                                        mode: 'add', value: 'openid' });
    pages[A] = { body: keyed(A, [ka, kb], { scope: 'openid profile' }) };
    await expire(A);
    r = await token(A, kb);
    note(r.status === HttpStatus.OK && await active(first) === true,
         'F2. a key added beside the old one revokes nothing', r.text);
    note(JSON.stringify([].concat(applications.get(A).fields
           .oauthAllowedScope)) === '["openid"]',
         'F3. a scope an administrator narrowed stays narrowed',
         JSON.stringify(applications.get(A).fields.oauthAllowedScope));
    note(applications.tokensEnded(A, Date.now()) === false,
         'F3b. and none of it ends anything');
    pages[A] = { body: keyed(A, kc, {
      redirect_uris: ['https://app.example/new'] }) };
    await expire(A);
    const beforeChange = Date.now() - 1;
    r = await token(A, kc);
    note(r.status === HttpStatus.SERVICE_UNAVAILABLE &&
         applications.tokensEnded(A, Date.now()) === true,
         'F4a. every key replaced: nothing is issued until the end\'s ' +
         'margin has passed', r.status + ' ' + r.text);
    await settled();
    r = await token(A, ka);
    note(r.status === HttpStatus.UNAUTHORIZED && await active(first) === false,
         'F4. every key replaced: the old key is refused and what the ' +
         'client held is revoked', r.status + ' ' + r.text);
    r = await token(A, kc);
    const second = r.json.access_token;
    note(applications.tokensEnded(A, beforeChange) === true &&
         applications.tokensEnded(A, Date.now()) === false,
         'F4b. what was issued before is refused at use, found by the ' +
         'revocation or not, and what is issued since is not');
    note(r.status === HttpStatus.OK && await active(second) === true,
         'F5. and the new key is served', r.text);
    const uris = applications.clientConfigOf(A).redirect_uris;
    note(JSON.stringify(uris) === '["https://app.example/new"]' &&
         !bcp.checkRedirectUri({ clientId: A,
           client: applications.clientConfigOf(A),
           redirectUri: 'https://app.example/cb' }).ok,
         'F6. a redirect URI that left the document is refused',
         JSON.stringify(uris));
    pages[A] = { body: document(at('someone')) };
    await expire(A);
    r = await token(A, kc);
    note(r.status === HttpStatus.UNAUTHORIZED && await active(second) === false,
         'F7. a document that names another client revokes what it held',
         r.status);

    // --- G. What a person is shown ------------------------------------------
    pages[A] = { body: keyed(A, kc, { client_name: 'Shop',
      logo_uri: 'https://app.example/logo.png' }) };
    note(await admit(A) === null, 'G1. valid again, it is admitted again');
    let shown = applications.clientDisplayOf(A);
    note(shown.name === 'Shop' && shown.logo === '' &&
         shown.logoOrigin === '' && shown.document.host === 'app.example' &&
         shown.document.reviewed === false && shown.document.logo === '',
         'G2. the host is shown, and no logo is loaded from its address',
         JSON.stringify(shown));
    note(consent.alwaysAsks(A) === true && consent.alwaysAsks('x') === false,
         'G3. a person is asked every time');

    // --- H. The optional parts ----------------------------------------------
    const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJA' +
      'AAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
    pages['https://app.example/logo.png'] = { body: png,
      headers: { 'content-type': 'image/png' } };
    const written = function (name, value) {
      return config.checkWriteCode('oauth2.' + name, value, false);
    };
    note(written('clientIdMetadataAllowed', 'https://*.app.example') ===
           'STS-OAUTH-1118' &&
         written('clientIdMetadataAllowed', 'http://app.example') ===
           'STS-OAUTH-1118' &&
         !written('clientIdMetadataAllowed', 'https://app.example') &&
         written('clientIdMetadataReviewed', 'https://*.example') ===
           'STS-OAUTH-1118' &&
         !written('clientIdMetadataReviewed', 'https://*.app.example'),
         'H1. a pattern, or an http address, is refused on the list');
    set('clientIdMetadataReviewed', 'https://app.example');
    set('clientIdMetadataLogos', 'true');
    await expire(A);
    await admit(A);
    shown = applications.clientDisplayOf(A);
    note(shown.document.reviewed && /^\/web\/client-logo\/[0-9a-f]{64}$/
           .test(shown.document.logo),
         'H2. a reviewed client has its logo, on this origin',
         JSON.stringify(shown.document));
    r = await send('GET', shown.document.logo || '/web/client-logo/x');
    note(r.status === HttpStatus.OK && r.headers['content-type'] ===
      'image/png' &&
         r.headers['x-content-type-options'] === 'nosniff' &&
         /sandbox/.test(r.headers['content-security-policy']) &&
         /frame-ancestors/.test(r.headers['content-security-policy']),
         'H3. served as an image and nothing else',
         r.status + ' ' + JSON.stringify(r.headers));
    pages['https://app.example/logo.png'] = { body: '<svg onload="x"/>',
      headers: { 'content-type': 'image/png' } };
    pages[A] = { body: keyed(A, kc, { client_name: 'Shop 2',
      logo_uri: 'https://app.example/logo.png' }) };
    await expire(A);
    note(await admit(A) === null &&
         applications.clientDisplayOf(A).document.logo === '',
         'H4. a logo that is not an image is no logo');
    set('clientIdMetadataSameOriginRedirects', 'true');
    await refusal('a redirect URI on another origin', at('offsite'),
      doc('offsite', { redirect_uris: ['http://127.0.0.1/cb'] }),
      'STS-OAUTH-1116');
    r = await token(A, kc);
    const third = r.json.access_token;
    set('clientIdMetadataRevokeOnRefusal', 'true');
    pages[A] = { status: HttpStatus.GONE, body: '' };
    await expire(A);
    const gone = await admit(A);
    note(gone && gone.code === 'STS-OAUTH-1106' &&
         await active(third) === false,
         'H5. asked for, any lasting refusal revokes', JSON.stringify(gone));
    set('clientIdMetadataRevokeOnRefusal', 'false');
    const req = { headers: { host: 'sts.test' }, protocol: 'https',
                  query: {}, get: function () { return 'sts.test'; } };
    let made = cimd.publish(req, { client_name: 'x' }, 'admin');
    note(!made.ok && errorCodes.codeOf(made) === 'STS-OAUTH-1122',
         'H6. a realm that does not publish documents publishes none');
    set('clientIdMetadataService', 'true');
    made = cimd.publish(req, { client_name: 'In progress',
      client_secret: 's' }, 'admin');
    note(!made.ok, 'H7. nor one with a secret');
    made = cimd.publish(req, { client_name: 'In progress',
      redirect_uris: ['http://127.0.0.1/cb'] }, 'admin');
    const count = dialled.length;
    const dev = made.clientId || 'https://none.example/x';
    note(made.ok && await admit(dev) === null && dialled.length === count &&
         applications.clientDisplayOf(dev).document.development === true,
         'H8. one it publishes is accepted without a dial, exempt from the ' +
         'same-origin rule, and shown as under development',
         JSON.stringify(made));
    r = await send('GET', new URL(dev).pathname);
    note(r.status === HttpStatus.OK && r.json.client_id === dev &&
         r.headers['cache-control'] === 'no-store',
         'H9. its address serves the document', r.status + ' ' + r.text);
    note(cimd.unpublish(dev).ok &&
         (await send('GET', new URL(dev).pathname)).status ===
           HttpStatus.NOT_FOUND &&
         (await admit(dev)).code === 'STS-OAUTH-1101' &&
         !applications.clientConfigOf(dev).known,
         'H10. taken away, it is served and accepted no more');
    set('clientIdMetadataSameOriginRedirects', 'false');
    const P = 'https://pre.example/c';
    pages[P] = { body: document(P) };
    made = await cimd.preRegister(req, P, 'admin');
    const again = await cimd.preRegister(req, P, 'admin');
    pages[P] = { body: document(P, { client_name: 'Changed' }) };
    clock += 3 * 3600 * 1000;
    note(made.ok && !again.ok && await admit(P) === null && dials(P) === 1 &&
         applications.clientConfigOf(P).metadata_document === false,
         'H11. a pre-registered client is ordinary and never fetched again',
         JSON.stringify([made, again, dials(P)]));

    // --- K. An administrator's acts, and the pages that draw them -----------
    const adminActions = require(ROOT + '/admin-core/admin_actions');
    const act = function (action, body) {
      return adminActions.applicationsAction(Object.assign({ action: action },
        body), [], { via: 'api', actor: 'admin', request: req });
    };
    const R = 'https://acts.example/c';
    pages[R] = { body: document(R) };
    made = await act('register-client-document', { application: R });
    note(made.ok && dials(R) === 1 &&
         applications.clientConfigOf(R).known, 'K1. registers a client from ' +
         'its document', JSON.stringify(made));
    made = await act('register-client-document', { application: R });
    note(!made.ok && errorCodes.codeOf(made) === 'STS-OAUTH-1121' &&
         JSON.stringify(made).indexOf('STS-') < 0,
         'K2. and refuses to do it twice', JSON.stringify(made));
    made = await act('refresh-client-document', { application: 'nobody' });
    note(!made.ok && errorCodes.codeOf(made) === 'STS-OAUTH-1120',
         'K3. a client with no document has none to fetch',
         JSON.stringify(made));
    made = await act('publish-client-document', { document: '[1]' });
    note(!made.ok && errorCodes.codeOf(made) === 'STS-OAUTH-1122',
         'K4. what is not a JSON object is not published',
         JSON.stringify(made));
    made = await act('publish-client-document', { document:
      JSON.stringify({ client_name: '<b>Mine</b>',
                       redirect_uris: ['http://127.0.0.1/cb'] }) });
    const listed = cimd.publishedView();
    note(made.ok && listed.accepts && listed.publishes &&
         listed.published.length === 1 &&
         listed.published[0].clientId === made.clientId &&
         listed.published[0].createdBy === 'admin',
         'K5. one is published from the form\'s text, and listed',
         JSON.stringify([made, listed]));
    const Pages = require(ROOT + '/admin-ui/web_applications');
    const tr = require(ROOT + '/admin-ui/web_kit').context().t;
    let drawn = Pages.clientDocumentsSection(tr, listed);
    note(drawn.indexOf('value="register-client-document"') > 0 &&
         drawn.indexOf('value="publish-client-document"') > 0 &&
         drawn.indexOf('value="unpublish-client-document"') > 0 &&
         drawn.indexOf('&lt;b&gt;Mine') > 0 && drawn.indexOf('<b>') < 0,
         'K6. the create page draws the three forms, escaped', drawn);
    note(Pages.clientDocumentsSection(tr, { accepts: false,
      publishes: false, published: [] }) === '',
         'K7. and none of them where the realm has it off');
    drawn = Pages.clientDocumentSection(tr, cimd.describe(A), '');
    note(drawn.indexOf('value="refresh-client-document"') > 0 &&
         drawn.indexOf('app.example') > 0 &&
         Pages.clientDocumentSection(tr, cimd.describe(R), '') === '',
         'K8. only a client whose document is fetched has the panel', drawn);
    const Display = require(ROOT + '/authn/web_client_display');
    set('clientIdMetadataReviewed', '');
    drawn = Display.render(applications.clientDisplayOf(A), { html:
      function (key, values) {
        return key + (values ? '=' + Object.values(values).join() : '');
      } }, 'consent');
    note(drawn.indexOf('consent.client.host=app.example') >= 0 &&
         drawn.indexOf('consent.client.unchecked') >= 0,
         'K9. a person is shown the host, and that the name is unchecked',
         drawn);
    note((await act('unpublish-client-document',
                    { application: made.clientId })).ok &&
         cimd.publishedView().published.length === 0,
         'K10. and the published one is withdrawn');

    // --- L. This service as such a client -----------------------------------
    const federation = require(ROOT + '/federation/federation');
    const relationship = function (id, fields) {
      const results = [federation.create({ fedId: id,
        fedRole: 'service-provider', fedProtocol: 'oidc',
        fedPeer: 'https://op.example' })];
      const all = Object.assign({ fedSsoUrl: 'https://op.example/authorize',
        fedTokenUrl: 'https://op.example/token',
        fedJwksUri: 'https://op.example/jwks',
        fedClientId: base + '/federation/client-metadata/' + id }, fields,
        { fedEnabled: 'TRUE' });
      Object.keys(all).forEach(function (field) {
        results.push(federation.update(id, { field: field,
                                             value: all[field] }));
      });
      return JSON.stringify(results.filter(function (x) { return !x.ok; }));
    };
    let wrong = relationship('cimd-key', { fedFapi: '2-security' });
    r = await send('GET', '/federation/client-metadata/cimd-key');
    note(r.status === HttpStatus.OK &&
         r.json.client_id === base + '/federation/client-metadata/cimd-key' &&
         r.json.token_endpoint_auth_method === 'private_key_jwt' &&
         r.json.jwks.keys.length === 1 && !r.json.jwks.keys[0].d &&
         r.json.redirect_uris.length === 1 &&
         r.headers['cache-control'] === 'no-store',
         'L1. a relationship that signs with a key describes itself at its ' +
         'client_id', wrong + r.status + r.text);
    note(!Doc.secretProblem(r.json),
         'L2. and its document would be accepted here',
         JSON.stringify(Doc.secretProblem(r.json)));
    wrong = relationship('cimd-secret', { fedClientSecret: 'shared-secret' });
    r = await send('GET', '/federation/client-metadata/cimd-secret');
    note(r.status === HttpStatus.NOT_FOUND &&
      codes.indexOf('STS-FED-0300') >= 0 &&
         r.text.indexOf('STS-') < 0,
         'L3. one that holds a shared secret has no document',
         wrong + r.status + r.text);
    wrong = relationship('cimd-other', { fedFapi: '2-security',
                                         fedClientId: 'plain' });
    r = await send('GET', '/federation/client-metadata/cimd-other');
    note(r.status === HttpStatus.NOT_FOUND,
         'L4. nor one registered under another client_id',
         wrong + r.status);

    // --- M. An address that changes ------------------------------------------
    set('clientIdMetadataAllowed', 'https://app.example');
    const clientJwks = require(ROOT + '/oauth-oidc/client_jwks');
    const fedHttp = require(ROOT + '/federation/federation_http');
    // Public the first `n` times it is looked up, and internal after.
    const flips = function (host, n) {
      let asked = 0;
      addresses[host] = function () {
        asked += 1;
        return asked <= n ? PUBLIC : '10.1.2.3';
      };
    };
    const KEYS = 'https://flip1.example/jwks';
    pages[KEYS] = { body: { keys: [ka.jwk] } };
    flips('flip1.example', 1);
    pages[at('flipkeys')] = doc('flipkeys', { jwks_uri: KEYS,
      token_endpoint_auth_method: 'private_key_jwt' });
    r = await token(at('flipkeys'), ka);
    note(r.status !== HttpStatus.OK && dials(KEYS) === 0,
         'M1. a jwks_uri that has become internal is not connected to',
         dials(KEYS) + ' ' + r.status + ' ' + r.text);
    // The same address registered by hand is fetched; what that brought back
    // answers no client that a document describes.
    const plain = await clientJwks.ensure(KEYS, '');
    const pinned = await clientJwks.ensure(KEYS, '', true);
    note(plain.ok && dials(KEYS) === 1 && !pinned.ok && !pinned.jwks &&
         !!clientJwks.cachedKeys(KEYS) &&
         clientJwks.cachedKeys(KEYS, true) === null,
         'M2. and keys fetched for another client do not answer for it',
         JSON.stringify([plain.ok, dials(KEYS), pinned]));
    const SECTOR = 'https://flip2.example/sector';
    pages[SECTOR] = { body: ['https://app.example/cb'] };
    flips('flip2.example', 1);
    pages[at('flipsector')] = doc('flipsector', {
      sector_identifier_uri: SECTOR, subject_type: 'pairwise' });
    r = await admit(at('flipsector'));
    const sectorDials = dials(SECTOR);
    flips('flip2.example', 100);
    const sectorAgain = await admit(at('flipsector'));
    note(r && sectorDials === 0 && sectorAgain === null &&
         dials(SECTOR) === 1,
         'M3. nor a sector_identifier_uri, and at a public address it is',
         JSON.stringify([r, sectorDials, sectorAgain, dials(SECTOR)]));
    note(applications.dialsPublicOnly(at('flipsector')) === true &&
         applications.dialsPublicOnly(at('never-seen')) === true &&
         applications.dialsPublicOnly(P) === false &&
         applications.dialsPublicOnly('plain') === false,
         'M4. every later dial asks which clients are held to it');
    const OBJECT = 'https://flip3.example/object';
    pages[OBJECT] = { body: 'not.a.jwt',
      headers: { 'content-type': 'application/oauth-authz-req+jwt' } };
    flips('flip3.example', 1);
    pages[at('flipobject')] = doc('flipobject', { request_uris: [OBJECT] });
    note(await admit(at('flipobject')) === null, 'M5. admitted');
    const asking = '/oauth2/authorize?response_type=code&client_id=' +
      encodeURIComponent(at('flipobject')) + '&request_uri=' +
      encodeURIComponent(OBJECT) + '&redirect_uri=' +
      encodeURIComponent('https://app.example/cb');
    await send('GET', asking);
    const objectDials = dials(OBJECT);
    flips('flip3.example', 100);
    await send('GET', asking);
    note(objectDials === 0 && dials(OBJECT) === 1,
         'M6. a request_uri is checked again when it is fetched',
         objectDials + ' ' + dials(OBJECT));
    // The object is signed, so its key is looked for, at the same address.
    clientJwks.forget(KEYS);
    const keyDials = dials(KEYS);
    await send('GET', '/oauth2/authorize?response_type=code&client_id=' +
      encodeURIComponent(at('flipkeys')) + '&request=' +
      assertion(at('flipkeys'), ka, { typ: 'oauth-authz-req+jwt' }));
    const SelfSigned = require(ROOT + '/oauth-oidc/self_signed_subject');
    await new SelfSigned(SelfSigned.defaultDeps()).verify(
      assertion(at('flipkeys'), ka), at('flipkeys'), base);
    note(dials(KEYS) === keyDials,
         'M8. nor is the key of a signed request or subject token fetched ' +
         'from there', dials(KEYS) - keyDials);
    const OUTLET = 'https://flip4.example/logout';
    pages[OUTLET] = { body: '' };
    flips('flip4.example', 0);
    const held = await fedHttp.deliverForm({ id: 'x',
      oauthBackchannelLogoutUri: OUTLET }, 'oauthBackchannelLogoutUri',
      { a: 'b' }, { publicOnly: true });
    const heldDials = dials(OUTLET);
    await fedHttp.deliverForm({ id: 'x',
      oauthBackchannelLogoutUri: OUTLET }, 'oauthBackchannelLogoutUri',
      { a: 'b' }, {});
    note(!held.ok && heldDials === 0 && dials(OUTLET) === 1,
         'M7. and so is a delivery', JSON.stringify(held) + dials(OUTLET));

    // A Shared Signals stream of such a client pushes to public addresses.
    const Signals = require(ROOT + '/ssf/ssf').SharedSignals;
    const pushOptions = function (record) {
      return Signals.prototype.pushOptionsFor.call({ deps: {
        log: { debug: function () {} }, applications: applications,
        streams: { ownerSetting: function () { return {}; } } } },
        Object.assign({ delivery: {} }, record)).publicOnly;
    };
    const HOOK = 'https://flip5.example/events';
    pages[HOOK] = { body: '', status: HttpStatus.ACCEPTED };
    flips('flip5.example', 0);
    config.setOverride('ssf.pushDelivery', 'true');
    const push = require(ROOT + '/ssf/ssf_http').pushSet;
    const heldPush = await push(HOOK, 'x', { publicOnly: true });
    const hookDials = dials(HOOK);
    await push(HOOK, 'x', {});
    note(!heldPush.ok && hookDials === 0 && dials(HOOK) === 1 &&
         pushOptions({ createdBy: at('flipkeys') }) === true &&
         pushOptions({ createdBy: 'urn:uuid:x',
                       ownerPerson: { client: at('flipkeys') } }) === true &&
         pushOptions({ createdBy: P }) === false,
         'M9. and a push of its Shared Signals stream',
         JSON.stringify(heldPush) + hookDials + dials(HOOK));

    // --- N. The end, and the new start ---------------------------------------
    const N = at('ending');
    const n1 = key();
    const n2 = key();
    pages[N] = { body: keyed(N, n1) };
    r = await token(N, n1);
    const early = r.json.access_token;
    pages[N] = { body: document(at('someone')) };
    await expire(N);
    await admit(N);
    pages[N] = { body: keyed(N, n1) };
    const realCommit = one.deps.commit;
    let during = null;
    one.deps.commit = async function () {
      throw new Error('the store is away');
    };
    r = await admit(N);
    note(r && r.code === 'STS-OAUTH-1117' && r.transient &&
         applications.tokensEnded(N, Date.now()) === true,
         'N1. valid again with the key it had: until that is stored, ' +
         'nothing issued is good', JSON.stringify(r));
    one.deps.commit = async function () {
      during = applications.tokensEnded(N, Date.now());
      await realCommit();
    };
    r = await token(N, n1);
    one.deps.commit = realCommit;
    note(during === true && r.status === HttpStatus.OK &&
         await active(r.json.access_token) === true &&
         await active(early) === false,
         'N2. and it starts again after the commit, not before it',
         during + ' ' + r.status + ' ' + r.text);

    const byUri = at('byuri');
    const SET = 'https://app.example/byuri-jwks';
    pages[SET] = { body: { keys: [n1.jwk] } };
    pages[byUri] = doc('byuri', { jwks_uri: SET,
      token_endpoint_auth_method: 'private_key_jwt' });
    r = await token(byUri, n1);
    note(r.status === HttpStatus.OK, 'N3. a client with its keys at a ' +
         'jwks_uri has a token', r.text);
    pages[SET] = { body: { keys: [n2.jwk] } };
    clientJwks.forget(SET);
    await expire(byUri);
    r = await admit(byUri);
    note(r && r.code === 'STS-OAUTH-1117' && r.transient &&
         applications.tokensEnded(byUri, Date.now()) === true,
         'N4. every key there replaced: refused for the margin of the end',
         JSON.stringify(r));
    await settled();
    r = await token(byUri, n2);
    note(r.status === HttpStatus.OK && await active(r.json.access_token),
         'N5. and served after it', r.text);
    await clientJwks.ensure(SET, '', true);
    note(clientJwks.forgetOlder(SET, Date.now() - 60 * 1000) === false &&
         clientJwks.forgetOlder(SET, Date.now() + 1) === true &&
         clientJwks.cachedKeys(SET) === null,
         'N6. a set fetched before the replacement is dropped');

    r = await token(N, n1);
    const listedToken = r.json.access_token;
    const wasActive = await active(listedToken);
    set('clientIdMetadataAllowed', 'https://other.example');
    note(wasActive === true && await active(listedToken) === false,
         'N7. a client_id taken off the list holds nothing from then on',
         r.text);
    await new Promise(function (resolve) { setTimeout(resolve, 100); });
    set('clientIdMetadataAllowed', 'https://app.example');
    r = await token(N, n1);
    note(r.status === HttpStatus.OK && await active(listedToken) === false &&
         await active(r.json.access_token) === true,
         'N8. and putting it back does not bring that back', r.text);

    const RACE = at('race');
    pages[RACE] = Object.assign({ delay: 80 }, doc('race'));
    const racing = admit(RACE);
    await new Promise(function (resolve) { setTimeout(resolve, 20); });
    const byAdmin = await act('create', { application: 'race-app',
      identifier: 'race-app', kind: 'oauth2-client',
      'field.oauthClientId': RACE });
    const raced = await racing;
    note(raced === null && !byAdmin.ok &&
         errorCodes.codeOf(byAdmin) === 'STS-OAUTH-1114' &&
         !applications.get('race-app'),
         'N9. an administrator cannot register a client_id while its ' +
         'document is being read', JSON.stringify([raced, byAdmin]));
    const byHand = at('by-hand');
    pages[byHand] = doc('by-hand');
    const created = await act('create', { application: 'hand-app',
      identifier: 'hand-app', kind: 'oauth2-client',
      'field.oauthClientId': byHand });
    note(created.ok && await admit(byHand) === null && dials(byHand) === 0,
         'N10. and one who came first keeps it', JSON.stringify(created));

    // Over LDAP, and from an LDIF file.
    const ldap = require(ROOT + '/ldap/ldap_server');
    const ready = await ldap.listen().whenReady;
    const connection = require('ldapjs').createClient({ url:
      'ldap://127.0.0.1:' + ready.port, reconnect: false });
    connection.on('error', function (e) {
      note(false, 'the LDAP connection', e.message);
    });
    const baseDn = ldap.baseDn();
    const over = function (name, rest) {
      return new Promise(function (resolve) {
        connection[name].apply(connection, rest.concat(function (e) {
          resolve(e ? e.name : 'done');
        }));
      });
    };
    const bound = await over('bind', ['cn=admin,' + baseDn, 'x']);
    const entry = function (name, id) {
      return ['cn=' + name + ',ou=applications,' + baseDn, {
        cn: name, objectClass: ['top', 'stsApplication'],
        appIdentifier: name, oauthClientId: id }];
    };
    const LRACE = at('ldap-race');
    pages[LRACE] = Object.assign({ delay: 80 }, doc('ldap-race'));
    const reading = admit(LRACE);
    await new Promise(function (resolve) { setTimeout(resolve, 20); });
    const whileRead = await over('add', entry('ldap-race-app', LRACE));
    const wasRead = await reading;
    note(bound === 'done' && whileRead === 'BusyError' && wasRead === null &&
         !applications.get('ldap-race-app'),
         'N11. nor over LDAP', [bound, whileRead, JSON.stringify(wasRead)]);
    const byLdap = at('by-ldap');
    pages[byLdap] = doc('by-ldap');
    const added = await over('add', entry('ldap-app', byLdap));
    note(added === 'done' && await admit(byLdap) === null &&
         dials(byLdap) === 0, 'N12. where one who came first keeps it too',
         added + ' ' + dials(byLdap));
    const RRACE = at('ldap-rename');
    pages[RRACE] = Object.assign({ delay: 80 }, doc('ldap-rename'));
    const renaming = function (id) {
      return over('modifyDN', ['cn=ldap-app,ou=applications,' + baseDn,
        'cn=' + id + ',ou=applications,' + baseDn]);
    };
    const readingAgain = admit(RRACE);
    await new Promise(function (resolve) { setTimeout(resolve, 20); });
    const renamed = await renaming(RRACE);
    await readingAgain;
    const plainRename = await renaming('ldap-app-2');
    // This connection may not rename an application, and is told so once
    // the rename itself is asked.
    note(renamed === 'BusyError' &&
         plainRename === 'InsufficientAccessRightsError' &&
         applications.clientConfigOf(RRACE).metadata_document === true,
         'N14. a rename to such a client_id waits too, and another is ' +
         'decided at once', renamed + ' ' + plainRename);
    connection.destroy();
    note(JSON.stringify(applications.identifiersInLdif('dn: cn=x,' +
           'ou=applications,' + baseDn + '\nappIdentifier: x\n' +
           'oauthClientId: ' + byLdap + '\n')) ===
         JSON.stringify(['x', byLdap]),
         'N13. and an LDIF import knows which client_ids it brings');

    // --- O. Any publisher (#3716) -------------------------------------------
    const cors = require(ROOT + '/common/cors');
    const screen = require(ROOT + '/tests/tools/authn_screen');
    const S = 'https://stranger.example/mcp.json';
    const LOCAL = 'http://localhost:3000/cb';
    const LOGOUT_TO = 'http://localhost:3000/out';
    pages[S] = { body: document(S, { client_name: 'A tool',
      redirect_uris: [LOCAL], post_logout_redirect_uris: [LOGOUT_TO],
      response_types: ['code', 'token'],
      grant_types: ['authorization_code', 'refresh_token',
                    'client_credentials', 'implicit'] }) };
    const originOf = function (id, origin) {
      return cors.decide({ method: 'POST', path: '/oauth2/token', url:
        '/oauth2/token', headers: { origin: origin, host: 'sts.test',
          'content-type': 'application/x-www-form-urlencoded' },
        query: {}, body: 'client_id=' + encodeURIComponent(id),
        get: function (name) {
          return this.headers[String(name).toLowerCase()];
        } }).allowed;
    };
    r = await admit(S);
    note(r && r.code === 'STS-OAUTH-1101' && dials(S) === 0 &&
         consent.required(S) === (config.value('oauth2.consentRequired') ===
                                  true) &&
         originOf(S, 'https://stranger.example') === false,
         'O1. off, a client nobody listed is refused unread, and allows no ' +
         'origin', JSON.stringify(r));
    set('clientIdMetadataAnyPublisher', 'true');
    r = await admit(S);
    const stranger = applications.clientConfigOf(S);
    const flows = applications.declaredFlowsOf(S);
    note(r === null && stranger.known && dials(S) === 1 &&
         JSON.stringify([].concat(flows.grant_types).sort()) ===
           '["authorization_code","refresh_token"]' &&
         JSON.stringify([].concat(flows.response_types)) === '["code"]',
         'O2. on, it is accepted, with the authorization code flow and no ' +
         'other', JSON.stringify([r, flows]));
    r = await send('POST', '/oauth2/token',
                   { grant_type: 'client_credentials', client_id: S });
    note(r.status >= HttpStatus.BAD_REQUEST && !r.json.access_token,
         'O3. so it has no token of its own', r.status + ' ' + r.text);
    r = await send('POST', '/oauth2/device_authorization',
                   { client_id: S, scope: 'openid' });
    note(r.status === HttpStatus.UNAUTHORIZED &&
         r.json.error === 'invalid_client' && !/STS-/.test(r.text) &&
         codes.indexOf('STS-OAUTH-1136') >= 0,
         'O4. nor a device code', r.status + ' ' + r.text);
    set('clientIdMetadataInternalAddresses', 'true');
    pages['https://inside.example/s'] =
      { body: document('https://inside.example/s') };
    r = await admit('https://inside.example/s');
    note(r && r.code === 'STS-OAUTH-1105' &&
         dials('https://inside.example/s') === 0,
         'O5. a private address is not dialled, whatever ' +
         'clientIdMetadataInternalAddresses says', JSON.stringify(r));
    set('clientIdMetadataInternalAddresses', 'false');
    r = await admit('https://stranger.example/c?v=1');
    note(r && r.code === 'STS-OAUTH-1101',
         'O6. nor is an address with a query accepted', JSON.stringify(r));
    shown = applications.clientDisplayOf(S);
    drawn = Display.render(shown, { html: function (name) { return name; } },
                           'consent');
    note(shown.document.reviewed === false &&
         shown.document.loopbackOnly === true &&
         drawn.indexOf('consent.client.unchecked') >= 0 &&
         drawn.indexOf('consent.client.loopback') >= 0 &&
         applications.clientDisplayOf(at('plus')).document.loopbackOnly ===
           false,
         'O7. a person is told it is unchecked, and that it answers on ' +
         'their own machine', drawn);
    note(originOf(S, 'https://stranger.example') === true &&
         originOf(S, 'http://localhost:3000') === true &&
         originOf(S, 'https://elsewhere.example') === false,
         'O8. its own origins may read its answers, and no other');

    const jar = {};
    const ask = function (state, extra, inJar) {
      return screen.call({ port: port, jar: inJar || jar, method: 'GET',
        path: '/oauth2/authorize?' + new URLSearchParams(Object.assign({
          client_id: S, response_type: 'code', redirect_uri: LOCAL,
          state: state, code_challenge_method: 'S256', code_challenge:
            nodeCrypto.createHash('sha256').update('v'.repeat(43))
              .digest('base64url') }, extra || {})).toString() });
    };
    const where = function (got) {
      return String((got.headers || {}).location || '');
    };
    set('consentRequired', 'false');
    r = await ask('s1');
    const sent = await screen.submit({ port: port, jar: jar, at: where(r),
      fields: { action: 'login', username: 'cimd-alice', password: 'x' } });
    r = await screen.call({ port: port, jar: jar, method: 'GET',
      path: String(sent.location).replace(/^https?:\/\/[^/]+/, '') });
    note(/\/oauth2\/consent\?/.test(where(r)),
         'O9. a request with no scope is asked about, with consent turned ' +
         'off for the realm', r.status + ' ' + where(r));
    const answered = await screen.answerConsent({ port: port, jar: jar,
                                                   at: where(r) });
    note(answered.view && answered.view.redirectHost === 'localhost:3000',
         'O10. and the page names the host the answer goes to',
         JSON.stringify(answered.view));
    r = await screen.call({ port: port, jar: jar, method: 'GET',
      path: String(answered.location).replace(/^https?:\/\/[^/]+/, '') });
    const got = where(r).indexOf(LOCAL) === 0
      ? new URL(where(r)).searchParams : new URLSearchParams();
    note(!!got.get('code') && got.get('state') === 's1' && !!got.get('iss'),
         'O11. Allow gives it a code, and names the issuer',
         r.status + ' ' + where(r));
    r = await send('POST', '/oauth2/token', { grant_type:
      'authorization_code', client_id: S, code: got.get('code') || '',
      redirect_uri: LOCAL, code_verifier: 'v'.repeat(43) },
      { origin: 'http://localhost:3000' });
    const strangerToken = r.json.access_token;
    note(r.status === HttpStatus.OK && !!strangerToken &&
         r.headers['access-control-allow-origin'] === 'http://localhost:3000',
         'O12. which its page exchanges, and may read', r.status + r.text);
    r = await ask('s2');
    note(/\/oauth2\/consent\?/.test(where(r)),
         'O13. the next request is asked about again', where(r));
    // ITS ERRORS ARE SHOWN HERE UNTIL THE PERSON HAS ANSWERED THE CONSENT
    // SCREEN FOR THE REQUEST: its redirect_uris are its own document's.
    const onPage = function (got, error) {
      return got.status === HttpStatus.BAD_REQUEST && !where(got) &&
        /text\/html/.test(String(got.headers['content-type'] || '')) &&
        got.text.indexOf(error) >= 0 && got.text.indexOf(LOCAL + '?') < 0;
    };
    r = await ask('s3', { prompt: 'none' });
    note(onPage(r, 'consent_required'),
         'O14. and prompt=none is shown consent_required on this service\'s ' +
         'page, not sent to the client', r.status + ' ' + where(r));
    r = await ask('s3b', { prompt: 'none' }, {});
    note(onPage(r, 'login_required'),
         'O14a. with nobody signed in, prompt=none is shown login_required ' +
         'here too', r.status + ' ' + where(r));
    r = await ask('s3c', { response_type: 'code id_token', nonce: 'n' });
    note(onPage(r, 'invalid_scope') || onPage(r, 'unauthorized_client') ||
         onPage(r, 'unsupported_response_type'),
         'O14b. so is another error for a signed-in person, before they are ' +
         'asked', r.status + ' ' + where(r));
    r = await ask('s3d', { consent_error: 'access_denied' });
    note(onPage(r, 'access_denied'),
         'O14c. and a consent_error the person never gave', r.status + ' ' +
         where(r));
    r = await ask('s3e');
    const denial = await screen.answerConsent({ port: port, jar: jar,
      at: where(r), decision: 'deny' });
    r = await screen.call({ port: port, jar: jar, method: 'GET',
      path: String(denial.location).replace(/^https?:\/\/[^/]+/, '') });
    const deniedAt = where(r).indexOf(LOCAL) === 0
      ? new URL(where(r)).searchParams : new URLSearchParams();
    note(deniedAt.get('error') === 'access_denied' &&
         deniedAt.get('state') === 's3e' && !deniedAt.get('code'),
         'O14d. a Deny on the consent screen is sent to the client as ' +
         'access_denied', r.status + ' ' + where(r));
    r = await screen.call({ port: port, jar: jar, method: 'GET',
      path: String(denial.location).replace(/^https?:\/\/[^/]+/, '') });
    note(onPage(r, 'access_denied'),
         'O14e. once: the same answer again is shown here',
         r.status + ' ' + where(r));

    // And the realm's own ceiling on what it fetches for such clients, every
    // host and caller together: past it, one more is not dialled.
    set('clientIdMetadataUnlistedPerMinute', '1');
    const C1 = 'https://ceiling-one.example/c';
    const C2 = 'https://ceiling-two.example/c';
    pages[C1] = { body: document(C1) };
    pages[C2] = { body: document(C2) };
    await admit(C1);
    r = await admit(C2);
    note(r && r.code === 'STS-OAUTH-1137' && r.transient === true &&
         dials(C2) === 0,
         'O14f. past the realm\'s ceiling a document is not fetched, and ' +
         'the client may try again', JSON.stringify(r));
    set('clientIdMetadataUnlistedPerMinute', '600');
    r = await admit(C2);
    note(r === null && dials(C2) === 1,
         'O14g. under it, the same document is fetched', JSON.stringify(r));

    // AN ANSWER IS ONE REQUEST'S: another request for the same scopes, with
    // another state, has none to spend, a Deny or an Allow.
    r = await ask('s5');
    const deniedOnce = await screen.answerConsent({ port: port, jar: jar,
      at: where(r), decision: 'deny' });
    r = await ask('s5b', { consent_error: 'access_denied' });
    note(onPage(r, 'access_denied'),
         'O14h. a Deny is not spent by another request', r.status + ' ' +
         where(r));
    r = await screen.call({ port: port, jar: jar, method: 'GET',
      path: String(deniedOnce.location).replace(/^https?:\/\/[^/]+/, '') });
    note(where(r).indexOf(LOCAL) === 0 &&
         new URL(where(r)).searchParams.get('state') === 's5',
         'O14i. and still reaches the request it answered', where(r));
    r = await ask('s6');
    const allowedOnce = await screen.answerConsent({ port: port, jar: jar,
                                                    at: where(r) });
    // What the Allow is recorded under is the tag's digest, never the tag.
    const allowTag = new URL('http://x' + String(allowedOnce.location)
      .replace(/^https?:\/\/[^/]+/, '')).searchParams.get('consent_answer') ||
      '';
    const consentedRows = JSON.stringify(require(ROOT + '/common/realms')
      .handleFor('authorization_details.consented').dump('default'));
    note(allowTag.length >= 16 && consentedRows.indexOf(allowTag) < 0 &&
         consentedRows.indexOf(nodeCrypto.createHash('sha256')
           .update(allowTag).digest('base64url')) >= 0,
         'O14j0. an answer is recorded under its tag\'s digest, never the ' +
         'tag', allowTag ? 'tag of ' + allowTag.length : 'no tag');
    r = await ask('s6b');
    note(/\/oauth2\/consent\?/.test(where(r)),
         'O14j. nor is an Allow: the other request is asked', where(r));
    r = await screen.call({ port: port, jar: jar, method: 'GET',
      path: String(allowedOnce.location).replace(/^https?:\/\/[^/]+/, '') });
    note(where(r).indexOf(LOCAL) === 0 &&
         !!new URL(where(r)).searchParams.get('code') &&
         new URL(where(r)).searchParams.get('state') === 's6',
         'O14k. which the request it answered spends', where(r));

    // ONLY A CLIENT ADMITTED FROM SUCH A DOCUMENT: one an administrator
    // registered, or OpenID Federation did, under an https client_id that
    // nobody listed is answered as it always was.
    const PRE = 'https://pre-registered.example/app';
    const PRE_CB = 'http://localhost:3001/cb';
    const preMade = applications.createApplication({ identifier:
      'pre-registered-app', kinds: ['oauth2-client'], fields: {
        oauthClientId: [PRE], oauthRedirectUri: [PRE_CB] }, actor: 'admin' });
    const FED = 'https://federated-rp.example/rp';
    const FED_CB = 'http://localhost:3002/cb';
    const fedMade = applications.register(FED, { client_id: FED,
      redirect_uris: [FED_CB], response_types: ['code'],
      grant_types: ['authorization_code'] }, { federation: {
        type: 'automatic', expiresAt: Math.floor(Date.now() / 1000) + 3600,
        trustAnchor: 'https://anchor.example' } });
    const asOther = async function (id, cb) {
      const got = await screen.call({ port: port, jar: jar, method: 'GET',
        path: '/oauth2/authorize?' + new URLSearchParams({ client_id: id,
          response_type: 'code id_token', nonce: 'n', redirect_uri: cb,
          state: 'o1', code_challenge_method: 'S256', code_challenge:
            nodeCrypto.createHash('sha256').update('v'.repeat(43))
              .digest('base64url') }).toString() });
      return [where(got).indexOf(cb) === 0 &&
              /[?#&]error=/.test(where(got)),
              !applications.unlistedDocumentClient(id) &&
              consent.required(id) === false, got.status + ' ' + where(got)];
    };
    let otherAsk = await asOther(PRE, PRE_CB);
    note(preMade.ok && otherAsk[0] && otherAsk[1],
         'O14l. a client an administrator registered under an https ' +
         'client_id is sent its error as before, and asked about as before',
         JSON.stringify([preMade.errors, otherAsk[2]]));
    otherAsk = await asOther(FED, FED_CB);
    note(fedMade !== null && otherAsk[0] && otherAsk[1],
         'O14m. and so is one OpenID Federation registered',
         JSON.stringify([fedMade, otherAsk[2]]));

    // ITS POST-LOGOUT ADDRESSES ARE ITS DOCUMENT'S TOO, and are not followed:
    // with nobody signed in, with a valid id_token_hint, and as a POST.
    r = await ask('s7', { scope: 'openid', nonce: 'n7' });
    const forHint = await screen.answerConsent({ port: port, jar: jar,
                                                at: where(r) });
    r = await screen.call({ port: port, jar: jar, method: 'GET',
      path: String(forHint.location).replace(/^https?:\/\/[^/]+/, '') });
    const hintCode = where(r).indexOf(LOCAL) === 0
      ? new URL(where(r)).searchParams.get('code') || '' : '';
    r = await send('POST', '/oauth2/token', { grant_type:
      'authorization_code', client_id: S, code: hintCode,
      redirect_uri: LOCAL, code_verifier: 'v'.repeat(43) });
    const hint = String(r.json.id_token || '');
    note(!!hint, 'O14n. (an ID Token to name the client by)', r.text);
    const outOf = function (got) {
      return String((got.headers || {}).location || '')
        .indexOf(LOGOUT_TO) === 0;
    };
    const before1138 = codes.filter(function (c) {
      return c === 'STS-OAUTH-1138';
    }).length;
    r = await send('GET', '/oauth2/logout?' + new URLSearchParams({
      client_id: S, post_logout_redirect_uri: LOGOUT_TO, state: 'l1' }));
    const bare = r;
    r = await send('GET', '/oauth2/logout?' + new URLSearchParams({
      id_token_hint: hint, post_logout_redirect_uri: LOGOUT_TO, state: 'l2' }));
    const hinted = r;
    r = await send('POST', '/oauth2/logout', { client_id: S,
      post_logout_redirect_uri: LOGOUT_TO, state: 'l3' });
    const posted = r;
    note(!outOf(bare) && bare.status < HttpStatus.MULTIPLE_CHOICES &&
         !outOf(hinted) && hinted.status < HttpStatus.MULTIPLE_CHOICES &&
         !outOf(posted) && posted.status < HttpStatus.MULTIPLE_CHOICES &&
         codes.filter(function (c) { return c === 'STS-OAUTH-1138'; })
           .length - before1138 >= 3,
         'O14o. a sign-out for it ends on this service\'s page, with nobody ' +
         'signed in, with its id_token_hint, and posted',
         [bare, hinted, posted].map(function (one) {
           return one.status + ' ' + (one.headers.location || '');
         }).join(' | '));

    // AND SO ARE THEY UNDER ANOTHER SPELLING OF ITS client_id, which the
    // directory files as the same client.
    const spellings = ['https://STRANGER.example/mcp.json',
      'https://stranger.example:443/mcp.json',
      'https://stranger.example/./mcp.json',
      'https://stranger.example/mcp.json#'];
    const spelt = [];
    for (const one of spellings) {
      const out = await send('GET', '/oauth2/logout?' + new URLSearchParams({
        client_id: one, post_logout_redirect_uri: LOGOUT_TO, state: 'l5' }));
      const asked = await ask('s8', { client_id: one, prompt: 'none' });
      spelt.push([one, outOf(out), out.status, where(asked).indexOf(LOCAL)]);
    }
    note(spelt.every(function (row) {
      return row[1] === false && row[2] < 300 && row[3] !== 0;
    }), 'O14p. another spelling of its client_id is neither signed out to ' +
         'its address nor sent an error', JSON.stringify(spelt));

    const heldNow = require(ROOT + '/common/realms')
      .handleFor('oauth2.clientIdDocuments');
    const rowCount = heldNow ? heldNow.dump('default').length : 0;
    note(rowCount > 4, 'O15. (the rows are found)', rowCount);
    set('clientIdMetadataMaxClients', String(rowCount + 1));
    const S2 = 'https://stranger2.example/c';
    pages[S2] = { body: document(S2) };
    pages[at('chosen')] = doc('chosen');
    r = await admit(S2);
    note(r && r.code === 'STS-OAUTH-1113' && dials(S2) === 0 &&
         await admit(at('chosen')) === null,
         'O16. they cannot take the room of the ones an administrator listed',
         JSON.stringify(r));
    set('clientIdMetadataMaxClients', '1000');
    set('clientIdMetadataAllowed', 'https://app.example,' + S);
    pages[S] = { body: document(S, { client_name: 'A tool',
      redirect_uris: [LOCAL], post_logout_redirect_uris: [LOGOUT_TO],
      response_types: ['code'],
      grant_types: ['authorization_code', 'refresh_token',
                    'client_credentials'] }) };
    r = await admit(S);
    note(r === null && dials(S) === 2 && [].concat(applications
      .declaredFlowsOf(S).grant_types).indexOf('client_credentials') >= 0,
         'O17. listed, it is read again and may use every grant it declares',
         JSON.stringify([r, dials(S), applications.declaredFlowsOf(S)]));
    r = await send('GET', '/oauth2/logout?' + new URLSearchParams({
      id_token_hint: hint, post_logout_redirect_uri: LOGOUT_TO, state: 'l4' }));
    note(outOf(r), 'O17a. and listed, its sign-out goes to the address it ' +
         'registered', r.status + ' ' + (r.headers.location || ''));
    set('clientIdMetadataAllowed', 'https://app.example');
    note(await admit(S) === null && dials(S) === 3 && [].concat(applications
      .declaredFlowsOf(S).grant_types).indexOf('client_credentials') < 0,
         'O18. and off the list, it is held to the code flow again',
         JSON.stringify([dials(S), applications.declaredFlowsOf(S)]));
    set('clientIdMetadataAnyPublisher', 'false');
    note(!applications.clientConfigOf(S).known &&
         await active(strangerToken) === false &&
         originOf(S, 'https://stranger.example') === false,
         'O19. off again, it is unknown and what it held is not good');

    // --- I. The clean-up ----------------------------------------------------
    set('clientIdMetadataAllowed', 'https://app.example,' +
        'https://q.example/c?v=1');
    clock += 91 * 24 * 3600 * 1000;
    const kept = instance({ agents: function () {
      return Object.assign({}, agents, { recordsClient: function (id) {
        return id === Q;
      } });
    } });
    const swept = await kept.cleanUp();
    note(swept.removed > 3 && applications.clientConfigOf(Q).known &&
         applications.clientDocumentStateOf(B) === 'none' &&
         applications.clientConfigOf(P).known,
         'I1. idle clients go; an agent\'s and a pre-registered one stay',
         JSON.stringify(swept));
    set('clientIdMetadataDocuments', 'false');
    note(!applications.clientConfigOf(Q).known,
         'I2. turned off, a client it registered is unknown');

    // --- J. The lifetime ----------------------------------------------------
    const life = function (h) { return Doc.lifetimeS(h, 300, 3600); };
    note(life({}) === 300 && life({ 'cache-control': 'max-age=900' }) === 900 &&
         life({ 'cache-control': 'max-age=900', age: '500' }) === 400 &&
         life({ 'cache-control': 'max-age=99999' }) === 3600 &&
         life({ 'cache-control': 'no-store, max-age=900' }) === 300,
         'J1. max-age less Age, between the least and the greatest');

    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    note(false, 'the child failed', (e && e.stack) || e);
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(1);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cimd-'));
  const out = path.join(dir, 'findings.json');
  const clean = {};
  Object.keys(process.env).forEach(function (name) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$|ADMIN_API_)/
      .test(name)) {
      clean[name] = process.env[name];
    }
  });
  const child = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')();'], {
      cwd: ROOT, encoding: 'utf8', timeout: 180000,
      maxBuffer: 64 * 1024 * 1024,
      env: Object.assign(clean, { CIMD_ROOT: ROOT, CIMD_OUT: out,
        LDAP_PORT: '0', LDAPS_PORT: '0',
        STS_AUTHN_MULTIPLE_ACCOUNTS: 'false',
        LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal' }) });
  let findings = [];
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    // The child wrote nothing: what it printed is the finding.
    t.check(false, 'the child process reported its findings',
          String(child.stderr || child.stdout || e).slice(-3000));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'client-id-metadata',
  describe: 'OAuth Client ID Metadata Documents: the fetch, every refusal, ' +
            'many requests at once, a changed document and the optional ' +
            'parts (draft-ietf-oauth-client-id-metadata-document-03, #3516)',
  run: run
};

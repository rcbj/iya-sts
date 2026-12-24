// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/capture-token-samples.js
//
// ===========================================================================
// CAPTURES THE JOSE SAMPLES OF docs/v1.2.x/token-samples.md (#3229).
//
// Every kind of token is made three times against a RUNNING service: with a
// classical, a hybrid (composite) and a post-quantum algorithm. It writes one
// JSON document, which the page is written from, so that the next recapture
// is a run of this file.
//
// IT CHANGES SETTINGS on the service it is pointed at and does not know what
// they were, so it is for a throwaway development-mode container and
// refuses any host but a loopback one.
//
//   node tests/tools/capture-token-samples.js https://127.0.0.1:38081 \
//     out.json hybrid
//
// The third argument is the family, and each family wants a FRESH container:
// a signed status list is reused for half its ttl, past a change of
// algorithm.
//
// STS_SAMPLE_RECEIVER is an address of this host the service can reach; the
// Logout Token is POSTed to it.
// STS_ADMIN_API_CLIENT_SECRET is the service's ADMIN_API_CLIENT_SECRET.
// A tool and not a test: it asserts nothing about the service beyond each
// answer having the algorithm that was asked for.
// ===========================================================================

const fs = require('fs');
const http = require('http');
const https = require('https');
const nodeCrypto = require('crypto');
const zlib = require('zlib');
const screen = require('./authn_screen.js');
const gnap = require('../protocol/gnap_client.js');
const HttpStatus = require('../../common/http_status');
const log = require('bunyan').createLogger({ name: 'capture-token-samples',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = String(process.argv[2] || '').replace(/\/+$/, '');
const OUT = process.argv[3];
const ONLY = process.argv[4] || '';
const HOST = new URL(BASE);
const AGENT = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 ' +
  '(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
const REDIRECT = 'https://client.example.org/cb';
// One of each family; ES384 is what a new 1.2 install signs with.
const FAMILIES = [['classical', 'ES384'], ['hybrid', 'ML-DSA-65-ES384'],
                  ['postQuantum', 'ML-DSA-65']];
const SECEVENT = 'https://schemas.openid.net/secevent/';
const ACTS = [
  ['/users/set-password', { user: 'alice', password: 'Docs-3229-Aa1!' }],
  ['/users/disable', { user: 'alice' }],
  ['/users/enable', { user: 'alice' }]];
const BY_HAND = {
  'caep/event-type/assurance-level-change': { namespace: 'NIST-AAL',
    current_level: 'nist-aal2', previous_level: 'nist-aal1',
    change_direction: 'increase' },
  'caep/event-type/token-claims-change': { claims: { role: 'auditor' } },
  'caep/event-type/device-compliance-change': {
    previous_status: 'compliant', current_status: 'not-compliant' },
  'caep/event-type/risk-level-change': { principal: 'USER',
    risk_reason: 'PASSWORD_FOUND_IN_DATA_BREACH', current_level: 'HIGH',
    previous_level: 'LOW' },
  'risc/event-type/credential-compromise': { credential_type: 'password',
    reason_admin: { en: 'Found in a public breach corpus' } },
  'risc/event-type/account-credential-change-required': {},
  'risc/event-type/identifier-changed': {
    'new-value': 'alice.new@example.com' }
};
const state = { ca: null, admin: '',
  receiverSecret: nodeCrypto.randomBytes(24).toString('base64url') };
const samples = {};

/**
 * One request to the service.
 *
 * @param {string} method - the method
 * @param {string} path - the path
 * @param {object} headers - the headers
 * @param {string|undefined} body - the body
 * @returns {Promise<object>} `{ status, headers, text, json, bytes }`
 */
function send(method, path, headers, body) {
  log.debug("Entering send(). " + method + " " + path);
  log.debug("Leaving send().");
  return new Promise(function (resolve, reject) {
    const r = https.request({ host: HOST.hostname, port: HOST.port,
      method: method, path: path, ca: state.ca,
      headers: Object.assign({ 'user-agent': AGENT }, headers || {}),
      maxHeaderSize: 1048576 }, function (res) {
      const parts = [];
      res.on('data', function (d) {
        parts.push(d);
      });
      res.on('end', function () {
        const bytes = Buffer.concat(parts);
        const text = bytes.toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in send(): " + ((e && e.message) || e));
        }
        resolve({ status: res.statusCode, headers: res.headers, text: text,
                  json: json, bytes: bytes });
      });
    });
    r.on('error', reject);
    r.end(body);
  });
}

/**
 * A form POST that must answer 2xx.
 *
 * @param {string} path - the path
 * @param {object} fields - the form
 * @param {object} [headers] - more headers
 * @returns {Promise<object>} the answer
 */
async function form(path, fields, headers) {
  log.debug("Entering form(). " + path);
  const r = await send('POST', path, Object.assign(
    { 'content-type': 'application/x-www-form-urlencoded' }, headers || {}),
    new URLSearchParams(fields).toString());
  if (r.status >= HttpStatus.MULTIPLE_CHOICES) {
    log.debug("Leaving form(). Refused.");
    throw new Error(path + ' answered ' + r.status + ': ' +
                    r.text.slice(0, 400));
  }
  log.debug("Leaving form().");
  return r;
}

/**
 * A management API call that must succeed.
 *
 * @param {string} path - under /admin-api
 * @param {object} [body] - a POST's body; left out, a GET
 * @returns {Promise<object>} the JSON answer
 */
async function admin(path, body) {
  log.debug("Entering admin(). " + path);
  const r = await send(body ? 'POST' : 'GET', '/admin-api' + path,
    { authorization: 'Bearer ' + state.admin, accept: 'application/json',
      'content-type': 'application/json' },
    body ? JSON.stringify(body) : undefined);
  if (r.status >= HttpStatus.MULTIPLE_CHOICES) {
    log.debug("Leaving admin(). Refused.");
    throw new Error('/admin-api' + path + ' answered ' + r.status + ': ' +
                    r.text.slice(0, 400));
  }
  log.debug("Leaving admin().");
  return r.json;
}

/**
 * Sets one setting.
 *
 * @param {string} key - the setting
 * @param {string} value - its value
 * @returns {Promise<void>} when it is set
 */
async function setting(key, value) {
  log.debug("Entering setting(). " + key + "=" + value);
  await admin('/config/set', { key: key, value: value });
  log.debug("Leaving setting().");
}

/**
 * Decodes a compact JWS or JWE.
 *
 * @param {string} token - the token
 * @returns {object} its header, claims (a JWS) and sizes
 */
function decode(token) {
  log.debug("Entering decode().");
  const parts = token.split('~')[0].split('.');
  const read = function (part) {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  };
  const jws = parts.length === 3;
  log.debug("Leaving decode().");
  return { encoded: token, length: token.length, header: read(parts[0]),
           payload: jws ? read(parts[1]) : undefined,
           signatureBytes: jws ?
             Buffer.from(parts[2], 'base64url').length : undefined };
}

/**
 * Records one sample, and holds it to the algorithm it was asked for.
 *
 * @param {string} kind - the kind of token
 * @param {string} family - classical, hybrid or postQuantum
 * @param {string} token - the token
 * @param {string} [alg] - the algorithm it must name
 * @returns {object} the decoded sample
 */
function record(kind, family, token, alg) {
  log.debug("Entering record(). " + kind + " " + family);
  const one = decode(token);
  if (alg && one.header.alg !== alg) {
    log.debug("Leaving record(). The wrong algorithm.");
    throw new Error(kind + ': asked for ' + alg + ' and got ' +
                    one.header.alg);
  }
  samples[kind] = samples[kind] || {};
  samples[kind][family] = one;
  log.info(kind + ' / ' + family + ': ' + one.header.alg + ', ' +
           one.length + ' characters');
  log.debug("Leaving record().");
  return one;
}

/**
 * The code flow in a browser: the sign-in and consent screens, then the
 * token endpoint.
 *
 * @param {object} jar - the browser's cookies
 * @param {object} client - `{ id, secret }`
 * @returns {Promise<object>} the token response
 */
async function codeFlow(jar, client) {
  log.debug("Entering codeFlow().");
  const o = { port: HOST.port, ca: state.ca, jar: jar, userAgent: AGENT };
  const start = '/oauth2/authorize?' + new URLSearchParams({
    response_type: 'code', client_id: client.id, redirect_uri: REDIRECT,
    scope: 'openid profile email', state: 's1', nonce: 'n1' });
  let at = start;
  let code = '';
  for (let step = 0; step < 8 && !code; step += 1) {
    const r = await screen.call(Object.assign({ method: 'GET',
      path: at.replace(/^https?:\/\/[^/]+/, '') }, o));
    const to = String(r.headers.location || '');
    if (to.indexOf(REDIRECT) === 0) {
      code = new URL(to).searchParams.get('code') || '';
      if (!code) {
        throw new Error('the code flow answered ' + to);
      }
    } else if (/\/oauth2\/consent\?/.test(to)) {
      at = (await screen.answerConsent(Object.assign({ at: to }, o))).location;
    } else if (/\/authn\//.test(to)) {
      const answer = await screen.submit(Object.assign({ at: to,
        fields: { action: 'login', username: 'alice', password: 'x' } }, o));
      const done = await screen.ignoreOffer(o, answer);
      at = done.location || (done.headers && done.headers.location) || start;
    } else {
      throw new Error('the code flow stopped at ' + r.status + ' ' + to +
                      ' ' + String(r.text).slice(0, 300));
    }
  }
  const t = await form('/oauth2/token', { grant_type: 'authorization_code',
    code: code, redirect_uri: REDIRECT },
    { authorization: 'Basic ' + Buffer.from(client.id + ':' + client.secret)
      .toString('base64') });
  log.debug("Leaving codeFlow().");
  return t.json;
}

/**
 * Registers a client whose OpenID Connect answers are all signed with one
 * algorithm.
 *
 * @param {string} alg - the algorithm
 * @param {object} [more] - more client metadata
 * @returns {Promise<object>} `{ id, secret }`
 */
async function register(alg, more) {
  log.debug("Entering register(). " + alg);
  const r = await send('POST', '/oauth2/register',
    { 'content-type': 'application/json' }, JSON.stringify(
      Object.assign({
      client_name: 'Token samples ' + alg, redirect_uris: [REDIRECT],
      grant_types: ['authorization_code', 'refresh_token',
                    'urn:ietf:params:oauth:grant-type:token-exchange'],
      token_endpoint_auth_method: 'client_secret_basic',
      id_token_signed_response_alg: alg, userinfo_signed_response_alg: alg,
      introspection_signed_response_alg: alg,
      authorization_signed_response_alg: alg }, more || {})));
  if (r.status >= HttpStatus.MULTIPLE_CHOICES) {
    log.debug("Leaving register(). Refused.");
    throw new Error('registration answered ' + r.status + ': ' +
                    r.text.slice(0, 400));
  }
  log.debug("Leaving register().");
  return { id: r.json.client_id, secret: r.json.client_secret };
}

/**
 * The OAuth 2.0 and OpenID Connect samples of one family.
 *
 * @param {string} family - the family
 * @param {string} alg - its algorithm
 * @returns {Promise<void>} when they are recorded
 */
async function oauth(family, alg) {
  log.debug("Entering oauth(). " + family);
  await setting('oauth2.accessTokenSigningAlg', alg);
  await setting('oauth2.signedMetadataAlgorithm', alg);
  await setting('oauth2.softwareStatementSigningAlg', alg);
  const client = await register(alg);
  const basic = { authorization: 'Basic ' + Buffer.from(client.id + ':' +
    client.secret).toString('base64') };
  const t = await codeFlow({}, client);
  record('accessToken', family, t.access_token, alg);
  record('idToken', family, t.id_token, alg);
  const refresh = (await form('/oauth2/token', { grant_type: 'password',
    client_id: 'demo', username: 'alice', password: 'x',
    scope: 'openid profile offline_access' })).json;
  record('refreshToken', family, refresh.refresh_token);
  record('tokenExchange', family, (await form('/oauth2/token', {
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    subject_token: t.access_token,
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    audience: 'https://api.example.org' }, basic)).json.access_token, alg);
  record('introspection', family, (await form('/oauth2/introspect',
    { token: t.access_token }, Object.assign(
      { accept: 'application/token-introspection+jwt' }, basic))).text, alg);
  record('userinfo', family, (await send('GET', '/oauth2/userinfo',
    { authorization: 'Bearer ' + t.access_token })).text, alg);
  record('signedMetadata', family, (await send('GET',
    '/.well-known/oauth-authorization-server')).json.signed_metadata, alg);
  record('softwareStatement', family, (await admin(
    '/applications/issue-software-statement', { application: client.id,
      metadata: JSON.stringify({ software_id: 'acme-mobile-app',
        software_version: '4.2', client_name: 'Acme Mobile' }) }))
    .softwareStatement, alg);
  log.debug("Leaving oauth().");
}

/**
 * The Security Event Tokens of one family: every event type the transmitter
 * supports, sent by hand over one poll stream.
 *
 * @param {string} family - the family
 * @param {string} alg - its algorithm
 * @returns {Promise<void>} when they are recorded
 */
async function signals(family, alg) {
  log.debug("Entering signals(). " + family);
  await setting('ssf.signingAlgorithm', alg);
  const token = (await form('/oauth2/token', {
    grant_type: 'client_credentials', scope: 'ssf.manage' },
    { authorization: 'Basic ' + Buffer.from('ssf-rx:' + state.receiverSecret)
      .toString('base64') })).json.access_token;
  const headers = { authorization: 'Bearer ' + token,
                    'content-type': 'application/json' };
  const made = await send('POST', '/ssf/stream', headers, JSON.stringify(
    { delivery: { method: 'urn:ietf:rfc:8936' } }));
  if (made.status >= HttpStatus.MULTIPLE_CHOICES) {
    throw new Error('the stream answered ' + made.status + ' ' + made.text);
  }
  const id = made.json.stream_id;
  await send('PATCH', '/ssf/stream', headers, JSON.stringify({ stream_id: id,
    events_requested: made.json.events_supported }));
  const subject = { format: 'iss_sub', iss: BASE, sub: state.subject };
  // An application's stream is about the people with a live session on it
  // (ssf.applicationStreamScope), so the receiver is signed in to first.
  const receiver = { id: 'ssf-rx', secret: state.receiverSecret };
  const jar = {};
  await codeFlow(jar, receiver);
  const added = await send('POST', '/ssf/subjects/add', headers,
    JSON.stringify({ stream_id: id, subject: subject, verified: true }));
  if (added.status >= HttpStatus.MULTIPLE_CHOICES) {
    throw new Error('the subject was not added: ' + added.status + ' ' +
                    added.text);
  }
  await send('POST', '/ssf/verify', headers, JSON.stringify(
    { stream_id: id, state: 'docs-1' }));
  // What the service emits by itself: a sign-in, a second application on the
  // same session, a sign-out, a password set and an account disabled and
  // enabled by an administrator.
  await codeFlow(jar, await register(alg));
  // What it never emits by itself is sent by hand, while the session lives.
  for (const type of Object.keys(BY_HAND)) {
    await admin('/ssf/transmit', { stream_id: id, type: SECEVENT + type,
      subject: subject, payload: BY_HAND[type] });
  }
  await screen.signOut({ port: HOST.port, ca: state.ca, jar: jar,
                         userAgent: AGENT });
  const again = {};
  for (const [path, body] of ACTS) {
    if (path === '/users/enable') {
      // Nobody disabled has a session, so only `all` delivers this one.
      await setting('ssf.applicationStreamScope', 'all');
    } else {
      await codeFlow(again, receiver);
    }
    await admin(path, body);
  }
  // An event is queued after the act that caused it has been answered, so
  // the stream is asked again until the last one is there.
  const last = 'set:risc/event-type/account-enabled';
  for (let i = 0; i < 20 && !(samples[last] && samples[last][family]);
       i += 1) {
    const got = await send('POST', '/ssf/poll', headers, JSON.stringify(
      { stream_id: id, maxEvents: 50, returnImmediately: true }));
    Object.keys(got.json.sets || {}).forEach(function (jti) {
      const type = Object.keys(decode(got.json.sets[jti]).payload.events)[0];
      const kind = 'set:' + type.split('/').slice(-3).join('/');
      // The first of each type is the one the page shows.
      if (!(samples[kind] && samples[kind][family])) {
        record(kind, family, got.json.sets[jti], alg);
      }
    });
    await new Promise(function (resolve) {
      setTimeout(resolve, 250);
    });
  }
  if (!(samples[last] && samples[last][family])) {
    throw new Error('account-enabled never reached the stream');
  }
  await send('DELETE', '/ssf/stream?stream_id=' + encodeURIComponent(id),
             headers);
  log.debug("Leaving signals().");
}

/**
 * The credentials, status lists and OpenID4VP request object of one family.
 *
 * @param {string} family - the family
 * @param {string} alg - its algorithm
 * @returns {Promise<void>} when they are recorded
 */
async function credentials(family, alg) {
  log.debug("Entering credentials(). " + family);
  await setting('oid4vci.credentialSigningAlgorithm', alg);
  await setting('oid4vp.requestObjectSigningAlgorithm', alg);
  const holder = nodeCrypto.generateKeyPairSync('ec',
                                                { namedCurve: 'P-256' });
  const b64 = function (o) {
    return Buffer.from(JSON.stringify(o)).toString('base64url');
  };
  for (const [kind, id, scope] of [
    ['sdJwtVc', 'IdentityCredential', 'identity_credential'],
    ['jwtVcJson', 'IdentityCredentialJwtVcJson', 'identity_credential_jwt'],
    ['ldpVc', 'IdentityCredentialLdpVc', 'identity_credential_ldp']]) {
    const token = (await form('/oauth2/token', { grant_type: 'password',
      client_id: 'wallet', username: 'alice', password: 'x',
      scope: scope })).json.access_token;
    const nonce = (await send('POST', '/oid4vci/nonce')).json.c_nonce;
    const input = b64({ typ: 'openid4vci-proof+jwt', alg: 'ES256',
      jwk: holder.publicKey.export({ format: 'jwk' }) }) + '.' + b64({
      iss: 'wallet', aud: BASE, iat: Math.floor(Date.now() / 1000),
      nonce: nonce });
    const proof = input + '.' + nodeCrypto.sign('sha256',
      Buffer.from(input), { key: holder.privateKey,
                            dsaEncoding: 'ieee-p1363' })
      .toString('base64url');
    const r = await send('POST', '/oid4vci/credential',
      { authorization: 'Bearer ' + token,
        'content-type': 'application/json' },
      JSON.stringify({ credential_configuration_id: id,
                       proofs: { jwt: [proof] } }));
    if (r.status >= HttpStatus.MULTIPLE_CHOICES) {
      throw new Error(id + ' answered ' + r.status + ' ' + r.text);
    }
    const credential = r.json.credentials[0].credential;
    if (kind === 'ldpVc') {
      samples.ldpVc = samples.ldpVc || {};
      samples.ldpVc[family] = { json: credential,
        length: JSON.stringify(credential).length };
    } else {
      record(kind, family, credential, alg);
    }
  }
  record('tokenStatusList', family, (await send('GET',
    '/oid4vci/status-lists/1', { accept: 'application/statuslist+jwt' }))
    .text, alg);
  record('bitstringStatusList', family, (await send('GET',
    '/oid4vci/status-lists/bitstring/revocation',
    { accept: 'application/vc+jwt' })).text, alg);
  const linked = (await send('GET', '/.well-known/did-configuration.json'))
    .json.linked_dids[0];
  record('domainLinkage', family, linked, alg);
  const started = await admin('/verifications/start',
    { by: 'reference', format: 'dc+sd-jwt' });
  const uri = new URL(started.walletUrl).searchParams.get('request_uri');
  record('requestObject', family, (await send('GET',
    new URL(uri).pathname)).text, alg);
  log.debug("Leaving credentials().");
}

/**
 * The GNAP access tokens of one family. Only the JWT formats have an
 * algorithm to choose; macaroon and biscuit are made once.
 *
 * @param {string} family - the family
 * @param {string} alg - its algorithm
 * @returns {Promise<void>} when they are recorded
 */
async function gnapTokens(family, alg) {
  log.debug("Entering gnapTokens(). " + family);
  await setting('gnap.accessTokenSigningAlg', alg);
  // The Data Integrity suites have no hybrid.
  await setting('gnap.zcapCryptosuite', family === 'postQuantum'
    ? 'mldsa44-jcs-2024' : 'eddsa-jcs-2022');
  const formats = ['jwt-signed', 'jwt-encrypted'].concat(
    family === 'classical' ? ['macaroon', 'biscuit'] : [],
    family === 'hybrid' ? [] : ['zcap']);
  for (const format of formats) {
    const key = gnap.newKey('ES256', 'docs-' + format + '-' + family);
    const name = 'gnap-docs-' + format + '-' + family.toLowerCase();
    await admin('/applications/create', { identifier: name,
      protocols: ['gnap'], fields: { gnapKey: JSON.stringify(
        new gnap.Client({ key: key }).keyObject()), gnapSkipInteraction: 'TRUE',
        gnapAccessTokenFormat: format } });
    const client = new gnap.Client({ key: key });
    const r = await client.send('POST', BASE + '/gnap', { json: {
      client: { key: client.keyObject() }, access_token: { access: [
        { type: 'photo-api', actions: ['read'],
          locations: ['https://server.example.net/'] }] } } });
    const answer = r.json || JSON.parse(r.text || r.body);
    if (!answer.access_token) {
      throw new Error(format + ' was refused: ' + JSON.stringify(answer));
    }
    const value = answer.access_token.value;
    if (format === 'jwt-signed') {
      record('gnap:' + format, family, value, alg);
    } else {
      samples['gnap:' + format] = samples['gnap:' + format] || {};
      samples['gnap:' + format][family] = { encoded: value,
        length: value.length, response: answer };
    }
  }
  log.debug("Leaving gnapTokens().");
}

/**
 * The Logout Token of one family: a client signed in to, then a sign-out.
 *
 * @param {string} family - the family
 * @param {string} alg - its algorithm
 * @returns {Promise<void>} when it is recorded
 */
async function logout(family, alg) {
  log.debug("Entering logout(). " + family);
  const where = process.env.STS_SAMPLE_RECEIVER;
  if (!where) {
    log.warn('no STS_SAMPLE_RECEIVER: no Logout Token');
    log.debug("Leaving logout(). No receiver.");
    return;
  }
  let arrived = null;
  const got = new Promise(function (resolve) {
    arrived = resolve;
  });
  // The receiver is plain HTTP, on this host alone.
  await setting('federation.outboundAllowHttp', 'true');
  const server = http.createServer(function (req, res) {
    let body = '';
    req.on('data', function (d) {
      body += d;
    });
    req.on('end', function () {
      res.end();
      arrived(new URLSearchParams(body).get('logout_token'));
    });
  });
  await new Promise(function (resolve) {
    server.listen(0, where, resolve);
  });
  try {
    const client = await register(alg, { backchannel_logout_uri: 'http://' +
      where + ':' + server.address().port + '/logout',
      backchannel_logout_session_required: true });
    const jar = {};
    await codeFlow(jar, client);
    await screen.signOut({ port: HOST.port, ca: state.ca, jar: jar,
                           userAgent: AGENT });
    const token = await Promise.race([got, new Promise(function (resolve) {
      setTimeout(resolve, 15000, null);
    })]);
    if (!token) {
      throw new Error('no Logout Token arrived in 15 s');
    }
    record('logoutToken', family, token, alg);
  } finally {
    server.close();
  }
  log.debug("Leaving logout().");
}

/**
 * A browser taken from one address, through the sign-in screen, to the page
 * that posts the answer.
 *
 * @param {object} jar - the browser's cookies
 * @param {string} start - the first address
 * @returns {Promise<object>} the last answer, `at` its address
 */
async function browse(jar, start) {
  log.debug("Entering browse().");
  const o = { port: HOST.port, ca: state.ca, jar: jar, userAgent: AGENT };
  let at = start;
  for (let step = 0; step < 8; step += 1) {
    const r = await screen.call(Object.assign({ method: 'GET',
      path: at.replace(/^https?:\/\/[^/]+/, '') }, o));
    const to = String(r.headers.location || '');
    if (!to || !/^(\/|https:\/\/127\.0\.0\.1:)/.test(to)) {
      log.debug("Leaving browse().");
      return { status: r.status, text: r.text, at: to || at };
    }
    if (/\/authn\//.test(to)) {
      const answer = await screen.submit(Object.assign({ at: to,
        fields: { action: 'login', username: 'alice', password: 'x' } }, o));
      const done = await screen.ignoreOffer(o, answer);
      at = done.location || (done.headers && done.headers.location) || start;
    } else {
      at = to;
    }
  }
  throw new Error('eight redirects from ' + start);
}

/**
 * A field of the self-posting page, unescaped.
 *
 * @param {string} text - the page
 * @param {string} name - the field
 * @returns {string} its value
 */
function field(text, name) {
  log.debug("Entering field(). " + name);
  const tag = (String(text).match(/<input[^>]*>/g) || []).filter(
    function (one) {
      return one.indexOf('name="' + name + '"') >= 0;
    })[0];
  const m = tag && /value="([^"]*)"/.exec(tag);
  if (!m) {
    throw new Error('no ' + name + ' in ' + String(text).slice(0, 500));
  }
  log.debug("Leaving field().");
  // `&amp;` last, so that an escaped entity is unescaped once.
  return m[1].replace(/&#x([0-9a-f]+);/gi, function (all, hex) {
    return String.fromCodePoint(parseInt(hex, 16));
  }).replace(/&#(\d+);/g, function (all, n) {
    return String.fromCodePoint(Number(n));
  }).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&');
}

/**
 * Records one XML document, and holds it to its SignatureMethod.
 *
 * @param {string} kind - the kind of document
 * @param {string} family - the family
 * @param {string} xml - the document
 * @param {string} ending - what the SignatureMethod must end with
 * @returns {void}
 */
function recordXml(kind, family, xml, ending) {
  log.debug("Entering recordXml(). " + kind + " " + family);
  const methods = (xml.match(/SignatureMethod[^>]*Algorithm="[^"]+"/g) || [])
    .map(function (one) {
      return /Algorithm="([^"]+)"/.exec(one)[1];
    });
  samples[kind] = samples[kind] || {};
  samples[kind][family] = { xml: xml, length: xml.length,
                            signatureMethods: methods };
  log.info(kind + ' / ' + family + ': ' + methods.join(' ') + ', ' +
           xml.length + ' characters');
  if (!methods.length || !methods.every(function (one) {
    return one.toLowerCase().endsWith(ending);
  })) {
    throw new Error(kind + ': not every signature is ' + ending);
  }
  log.debug("Leaving recordXml().");
}

/**
 * The XML documents of one family. It runs LAST: the post-quantum family
 * changes the realm's signer model, which every JOSE key follows.
 *
 * @param {string} family - the family
 * @returns {Promise<void>} when they are recorded
 */
async function xmlDocuments(family) {
  log.debug("Entering xmlDocuments(). " + family);
  let ending = 'rsa-sha256';
  if (family === 'hybrid') {
    for (const surface of ['saml2', 'saml11', 'wsfed', 'wstrust']) {
      await setting(surface + '.xmlComposites', 'ML-DSA-65-ES384');
      await setting(surface + '.signatureAlgorithm', 'ml-dsa-65-es384');
    }
    ending = 'ml-dsa-65-es384';
  } else if (family === 'postQuantum') {
    await setting('keys.signerModel', 'hybrid-groups');
    await setting('saml.signatureAlgorithm', 'ml-dsa-65');
    ending = 'ml-dsa-65';
  }
  const problems = [];
  const one = async function (kind, make) {
    // An XML key chosen now signs once it is certified, and RSA-SHA256 signs
    // until then: asked again for up to 40 seconds.
    let problem = '';
    for (let n = 0; n < 20; n += 1) {
      try {
        recordXml(kind, family, await make(), ending);
        return;
      } catch (e) {
        log.debug("Caught in xmlDocuments(): " + e.message);
        problem = e.message;
      }
      await new Promise(function (resolve) {
        setTimeout(resolve, 2000);
      });
    }
    problems.push(problem);
  };
  // A new ID each time: a request's ID is accepted once.
  const request = function () {
    return '<samlp:AuthnRequest ' +
    'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' +
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_' +
    nodeCrypto.randomBytes(8).toString('hex') + '" ' +
    'Version="2.0" IssueInstant="' +
    new Date().toISOString().replace(/\.\d+Z/, 'Z') + '" Destination="' +
    BASE + '/saml2/sso" AssertionConsumerServiceURL=' +
    '"https://sp.example.org/saml/acs" ProtocolBinding=' +
    '"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>' +
    'https://sp.example.org</saml:Issuer></samlp:AuthnRequest>';
  };
  const jar = {};
  await one('saml2Response', async function () {
    const page = await browse(jar, '/saml2/sso?' + new URLSearchParams({
      SAMLRequest: zlib.deflateRawSync(request()).toString('base64'),
      RelayState: 'r1' }));
    return Buffer.from(field(page.text, 'SAMLResponse'), 'base64')
      .toString('utf8');
  });
  await one('saml11Response', async function () {
    const page = await browse(jar, '/saml11/sso?' + new URLSearchParams({
      TARGET: 'https://sp11.example.org/app',
      shire: 'https://sp11.example.org/saml11/acs',
      providerId: 'https://sp11.example.org' }));
    return Buffer.from(field(page.text, 'SAMLResponse'), 'base64')
      .toString('utf8');
  });
  await one('wsfedResponse', async function () {
    const page = await browse(jar, '/wsfed?' + new URLSearchParams({
      wa: 'wsignin1.0', wtrealm: 'https://rp.example.org/',
      wreply: 'https://rp.example.org/', wctx: 'c1' }));
    return field(page.text, 'wresult');
  });
  await one('saml2Metadata', async function () {
    return (await send('GET', '/saml2/metadata')).text;
  });
  for (const [kind, type] of [['wstrustSaml2', ''], ['wstrustJwt',
    '<wst:TokenType>urn:ietf:params:oauth:token-type:jwt</wst:TokenType>']]) {
    const soap = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/' +
      'soap-envelope" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/' +
      'oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wst="http://docs.' +
      'oasis-open.org/ws-sx/ws-trust/200512" xmlns:wsp="http://schemas.' +
      'xmlsoap.org/ws/2004/09/policy" xmlns:wsa="http://www.w3.org/2005/' +
      '08/addressing"><s:Header><wsse:Security><wsse:UsernameToken>' +
      '<wsse:Username>alice</wsse:Username><wsse:Password>x' +
      '</wsse:Password></wsse:UsernameToken></wsse:Security></s:Header>' +
      '<s:Body><wst:RequestSecurityToken><wst:RequestType>http://docs.' +
      'oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>' + type +
      '<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>' +
      'https://rp.example.org/</wsa:Address></wsa:EndpointReference>' +
      '</wsp:AppliesTo></wst:RequestSecurityToken></s:Body></s:Envelope>';
    const answer = await send('POST', '/sts', { 'content-type':
      'application/soap+xml; charset=utf-8' }, soap);
    if (kind === 'wstrustSaml2') {
      await one(kind, async function () {
        return (await send('POST', '/sts', { 'content-type':
          'application/soap+xml; charset=utf-8' }, soap)).text;
      });
      continue;
    }
    // The JWT is not an XML signature, and its algorithm is classical only.
    const held = /BinarySecurityToken[^>]*>([^<]+)</.exec(answer.text);
    if (!held) {
      problems.push('no JWT in ' + answer.text.slice(0, 600));
      continue;
    }
    record('wstrustJwt', family, held[1].indexOf('.') > 0 ? held[1]
      : Buffer.from(held[1], 'base64').toString('utf8'));
    samples.wstrustJwt[family].response = answer.text;
  }
  if (problems.length) {
    throw new Error(problems.join(' | '));
  }
  log.debug("Leaving xmlDocuments().");
}

/**
 * The signed documents that are not tokens of a protocol.
 *
 * @param {string} family - the family
 * @param {string} alg - its algorithm
 * @returns {Promise<void>} when they are recorded
 */
async function documents(family, alg) {
  log.debug("Entering documents(). " + family);
  await setting('pki.policyExportAlgorithm', alg);
  record('cryptoMetadata', family, (await send('GET',
    '/crypto/metadata.jwt')).text);
  log.debug("Leaving documents().");
}

/**
 * The applications the samples name: a resource server for the token
 * exchange, and GNAP's.
 *
 * @returns {Promise<void>} when they exist
 */
async function seed() {
  log.debug("Entering seed().");
  await admin('/applications/create', { identifier: 'api-example-org',
    protocols: ['oauth2'], fields: { oauthClientId: 'api-example-org',
      oauthAudience: 'https://api.example.org' } });
  await admin('/applications/create', { identifier: 'photo-api',
    protocols: ['gnap'], fields: {
      gnapResourceServerUri: ['https://server.example.net/'],
      oauthAuthorizationDetailsType: [JSON.stringify({ type: 'photo-api',
        description: 'Photos', actions: ['read'] })] } });
  await admin('/applications/create', { identifier: 'ssf-rx',
    protocols: ['oauth2'], fields: { oauthClientId: 'ssf-rx',
      oauthClientSecret: state.receiverSecret,
      oauthTokenEndpointAuthMethod: ['client_secret_basic'],
      oauthGrantType: ['client_credentials', 'authorization_code'],
      oauthResponseType: ['code'], oauthRedirectUri: [REDIRECT],
      oauthAllowedScope: ['ssf.manage', 'openid', 'profile', 'email'] } });
  await admin('/roles/add-member', { role: 'SSF_MANAGE', kind: 'application',
                                     member: 'ssf-rx' });
  const who = decode((await form('/oauth2/token', { grant_type: 'password',
    client_id: 'demo', username: 'alice', password: 'x', scope: 'openid' }))
    .json.access_token);
  state.subject = who.payload.sub;
  log.debug("Leaving seed().");
}

/**
 * Runs the capture and writes the document.
 *
 * @returns {Promise<void>} when it is written
 */
async function main() {
  log.debug("Entering main().");
  if (['127.0.0.1', 'localhost', '[::1]'].indexOf(HOST.hostname) < 0) {
    log.debug("Leaving main(). Not a loopback service.");
    throw new Error('this changes settings: loopback services only');
  }
  state.ca = fs.readFileSync(process.env.STS_CA_FILE);
  state.admin = (await form('/oauth2/token', {
    grant_type: 'client_credentials', scope: 'admin:read admin:write',
    resource: BASE + '/admin-api' }, { authorization: 'Basic ' + Buffer.from(
      'sts-api-client:' + process.env.STS_ADMIN_API_CLIENT_SECRET)
      .toString('base64') })).json.access_token;
  https.globalAgent.options.ca = state.ca;
  await seed();
  // Every stage is run, so that one refusal does not hide the next one's.
  for (const [family, alg] of FAMILIES.filter(function (one) {
    return !ONLY || one[0] === ONLY;
  })) {
    for (const stage of [oauth, logout, signals, credentials, gnapTokens,
                         documents, xmlDocuments]) {
      try {
        await stage(family, alg);
      } catch (e) {
        log.error(stage.name + ' / ' + family + ': ' + e.message);
        process.exitCode = 1;
      }
    }
  }
  fs.writeFileSync(OUT, JSON.stringify({ base: BASE, node: process.version,
    nonce: nodeCrypto.randomUUID(), samples: samples }, null, 2));
  log.info('wrote ' + OUT);
  log.debug("Leaving main().");
}

main().catch(function (e) {
  log.error('capture-token-samples: ' + ((e && e.stack) || e));
  process.exitCode = 1;
});

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_exchange_approved_token.js
//
// ===========================================================================
// THE TOKENS ISSUED ON AN APPROVAL, AT THE TOKEN ENDPOINT (#3028).
//
// Every request goes through the token endpoint's own code (`tokenGrant()`,
// `backchannelAuthentication()`), and every token is minted, signed and
// decoded here. The registers, the approval engine and the policies are the
// real ones.
//
//   A  a token issued on an approval, at the token exchange and over CIBA,
//      carries of the scopes that name an operation only the approved one's
//      and those the realm classes only `read`; one the request adds is
//      dropped, and with the classes unread no `read` one is kept
//   B  that token exchanged again: a repeat of the first exchange is the
//      same token (jti, iat, exp, cnf, status-list index), held once in the
//      register; while the first has not finished it is answered
//      temporarily_unavailable; another key, subject token, audience,
//      scope, client or detail is refused
//   C  a scope today's policy no longer issues is not carried by the
//      exchange because the token presented held it
//   D  an exchange of that token asking only for the approved operation's
//      scope is decided on the carried approval; the same request on a
//      token issued on no approval is still refused
//   E  two applications that both define a `pay` permission: an approval
//      of `pay` at one is issued, over the token exchange and CIBA, for
//      that application's audience and its `pay` alone, and the exchange
//      of that token keeps the same; the other's `pay` and audience are
//      dropped or refused; with no audience asked for, at the exchange, by
//      the agent alone and over CIBA, the token is for the transaction's
//      service with none of the other's scopes, or is refused
//   F  an application whose permission base is another address than its
//      audience: an approval of `pay` at it is issued, at the token
//      exchange, at the exchange of that token and over CIBA, for that
//      audience with the operation and the transaction, and with no
//      permission based elsewhere by its whole identifier, its own or
//      another application's (over CIBA, asked for by those alone, nobody
//      is asked); its bare name is kept on that audience
//   G  the service of a resource of exactly 32 path segments is found by
//      walking up to its origin; one of 33 is not walked, and with no
//      audience asked for it is its own service
//   H  a transaction whose resource is a name (an MCP tool, `pay`): with
//      the address of the one application whose gateway rules name it for
//      the operation as the one audience, the token is issued, at the
//      token exchange and over CIBA, for that application alone with only
//      its scopes; with no audience, several, an address nobody answers
//      to, or an application whose rules do not name it, it is refused
//      (STS-AGENT-0985) and the name is never an audience
//   I  a permission whose name is not a bare word (`orders.send`) is the
//      operation of that name: approved for it, its permission at the
//      transaction's service is kept, by its whole identifier, at the token
//      exchange, at the exchange of that token and over CIBA; another
//      application's permission of the same name is dropped; approved for
//      `send`, it is another operation, and is not kept
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const EventEmitter = require('events');
const HttpStatus = require('../common/http_status');
const world = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({
  name: 'agent_exchange_approved_token',
  level: process.env.LOG_LEVEL || 'info' });

const HOST = 'sts.approved-token.example';
const PAY = world.RESOURCE;
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const CIBA = 'urn:openid:params:grant-type:ciba';
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';
// The scopes asked for: one naming no operation (`openid`), one the realm
// classes `read` (`list`), the approved operation (`pay`), one it classes
// as needing an approval (`payroll.pay`), and one nobody delegated.
const ASKED = 'openid list pay payroll.pay unlisted.scope';
const CLASSES = 'read=read,list=read,openid=read,payroll.pay=consequential';

function serverOf() {
  log.debug('Entering serverOf().');
  const oauth2 = require('../oauth-oidc/oauth2');
  log.debug('Leaving serverOf().');
  return new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
}

// A response a test finishes when it says so: `finish()` is the response
// having been written, which spends a claim bound to it.
function responseOf() {
  log.debug('Entering responseOf().');
  const res = new EventEmitter();
  Object.assign(res, { statusCode: HttpStatus.OK, headers: {}, body: '',
    locals: {} });
  res.status = function (n) {
    res.statusCode = n;
    return res;
  };
  res.type = function () {
    return res;
  };
  res.set = function (k, v) {
    if (typeof k === 'object') {
      Object.keys(k).forEach(function (one) {
        res.headers[one.toLowerCase()] = k[one];
      });
    } else {
      res.headers[String(k).toLowerCase()] = v;
    }
    return res;
  };
  res.setHeader = res.set;
  res.get = function (k) {
    return res.headers[String(k).toLowerCase()];
  };
  res.header = res.set;
  res.getHeader = function (k) {
    return res.headers[String(k).toLowerCase()];
  };
  res.removeHeader = function (k) {
    delete res.headers[String(k).toLowerCase()];
  };
  res.cookie = function () {
    return res;
  };
  res.send = function (b) {
    res.body = typeof b === 'string' ? b : JSON.stringify(b);
    return res;
  };
  res.end = res.send;
  res.json = function (b) {
    res.body = JSON.stringify(b);
    return res;
  };
  res.finish = function () {
    res.emit('finish');
  };
  log.debug('Leaving responseOf().');
  return res;
}

function requestOf(path, form, headers) {
  log.debug('Entering requestOf(). ' + path);
  const prefix = require('../common/realms').currentPrefix();
  const all = Object.assign({ host: HOST,
    'content-type': 'application/x-www-form-urlencoded' }, headers || {});
  const url = prefix + path;
  log.debug('Leaving requestOf().');
  return { method: 'POST', path: path, url: url, originalUrl: url,
    query: {}, headers: all, cookies: {},
    body: new URLSearchParams(form).toString(),
    protocol: 'https', secure: true, ip: '127.0.0.1',
    socket: { remoteAddress: '127.0.0.1' },
    get: function (k) {
      return all[String(k).toLowerCase()];
    } };
}

function claimsOf(token) {
  log.debug('Entering claimsOf().');
  const part = String(token || '').split('.')[1] || '';
  let out = {};
  try {
    out = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch (e) {
    log.debug('Caught in claimsOf(): ' + ((e && e.message) || e));
    out = {};
  }
  log.debug('Leaving claimsOf().');
  return out;
}

function scopesOf(claims) {
  log.debug('Entering scopesOf().');
  log.debug('Leaving scopesOf().');
  return String((claims && claims.scope) || '').split(' ').filter(Boolean);
}

// Every scope of the token names no operation, the approved one, or one
// the realm classes only `read`: decided by the same rule the server uses.
function onlyTransaction(scopes, w) {
  log.debug('Entering onlyTransaction().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const relationship = require('../common/agent_delegations')
    .liveById(w.relationship).relationship;
  const kept = oauth2.OAuth2Server.transactionScopes(scopes, 'pay', PAY,
    relationship, [PAY]).split(' ').filter(Boolean);
  log.debug('Leaving onlyTransaction().');
  return kept.length === scopes.length;
}

// One call to the token endpoint, or `null` for `finish` to hold the
// response open.
async function call(server, method, path, form, opts) {
  log.debug('Entering call(). ' + path);
  const o = opts || {};
  const res = responseOf();
  const req = requestOf(path, form, o.headers);
  req.res = res;
  await server[method](req, res);
  if (o.hold !== true) {
    res.finish();
  }
  let json = {};
  try {
    json = JSON.parse(res.body || '{}');
  } catch (e) {
    log.debug('Caught in call(): ' + ((e && e.message) || e));
    json = {};
  }
  log.debug('Leaving call(). ' + res.statusCode);
  return { status: res.statusCode, json: json, res: res,
    code: require('../common/error_codes').codeOf(res) || '',
    claims: claimsOf(json.access_token) };
}

function brief(got) {
  log.debug('Entering brief().');
  log.debug('Leaving brief().');
  return JSON.stringify({ status: got.status, code: got.code,
    error: got.json.error, description: got.json.error_description,
    scope: got.claims.scope, jti: got.claims.jti });
}

// A DPoP key, and a fresh proof for each request.
function keyOf() {
  log.debug('Entering keyOf().');
  const rp = require('../common/oidc_rp');
  const key = rp.dpopKey();
  log.debug('Leaving keyOf().');
  return {
    proof: function () {
      const url = 'https://' + HOST +
        require('../common/realms').currentPrefix() + '/oauth2/token';
      return { dpop: rp.dpopProof(key, 'POST', url, {}) };
    }
  };
}

async function approveFor(w) {
  log.debug('Entering approveFor().');
  const approvals = require('../common/agent_approvals');
  const row = approvals.waitingFor(w.owner.name)[0];
  world.must(await approvals.answer(row && row.id, w.owner.name, true, {}),
             'approval');
  log.debug('Leaving approveFor().');
}

// The person's own token, from an ordinary client, for the agent to
// exchange.
async function personToken(k, w) {
  log.debug('Entering personToken().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const plain = 'client-person-' + w.agent.id;
  if (!k.applications.get(plain)) {
    world.application(k, plain);
  }
  const base = 'https://' + HOST + require('../common/realms').currentPrefix();
  const token = await oauth2.accessTokenAsync(base, { client_id: plain,
    username: w.owner.name, scope: ASKED, audience: PAY });
  log.debug('Leaving personToken().');
  return token;
}

// A: the approved token from the token exchange.
async function exchangeDoor(t, k, server) {
  log.debug('Entering exchangeDoor().');
  const w = world.ready(k, { operations: ['read', 'pay'], approval: 'ciba',
    scopes: ['openid', 'list', 'pay', 'payroll.pay'] });
  const detail = { type: 'agent_transaction', transaction_id: 'tx-' +
    w.agent.id, actions: ['pay'], identifier: PAY, payee: 'Acme Ltd',
  amount: '10.00', currency: 'USD' };
  const subjectToken = await personToken(k, w);
  const form = { grant_type: EXCHANGE, client_id: w.agent.client,
    subject_token: subjectToken, subject_token_type: ACCESS,
    resource: PAY, scope: ASKED,
    authorization_details: JSON.stringify([detail]) };
  const asked = await call(server, 'tokenGrant', '/oauth2/token', form);
  t.check(asked.status !== HttpStatus.OK && !asked.json.access_token,
    'fixture: the exchange asks a person', brief(asked));
  await approveFor(w);
  const got = await call(server, 'tokenGrant', '/oauth2/token', form);
  const scopes = scopesOf(got.claims);
  t.check(got.status === HttpStatus.OK && scopes.indexOf('pay') >= 0 &&
    JSON.stringify(got.claims.authorization_details) ===
      JSON.stringify([detail]),
  'A. exchange: the approved token is issued, with the approved operation',
  brief(got));
  t.check(scopes.indexOf('payroll.pay') < 0 &&
    scopes.indexOf('unlisted.scope') < 0 && onlyTransaction(scopes, w),
  'A. exchange: no other operation\'s scope, nor one the request added',
  brief(got));
  // `openid` names no operation and is kept by the approval; RFC 9068's
  // audience plan then takes it off a token for another resource server.
  t.check(scopes.indexOf('list') >= 0,
    'A. exchange: a read-classed scope is kept', brief(got));
  log.debug('Leaving exchangeDoor().');
  return { w: w, token: got.json.access_token, claims: got.claims,
           detail: detail };
}

// A: the approved token over CIBA.
async function cibaDoor(t, k, server) {
  log.debug('Entering cibaDoor().');
  const config = require('../common/config');
  config.setOverride('oauth2.ciba', 'true');
  try {
    const w = world.ready(k, { operations: ['read', 'pay'],
      approval: 'ciba', scopes: ['openid', 'list', 'pay', 'payroll.pay'] });
    const secret = 'secret-' + w.agent.id;
    const changed = ['oauth2', 'oidc'].map(function (one) {
      return k.applications.updateApplication(w.agent.client, {
        mode: 'add', attribute: 'appAllowedProtocol', value: one,
        actor: 'the-admin' });
    }).concat([['oauthBackchannelTokenDeliveryMode', 'poll'],
      ['oauthClientSecret', secret],
      ['oauthTokenEndpointAuthMethod', 'client_secret_post', 'add']]
      .map(function (one) {
        return k.applications.updateApplication(w.agent.client, {
          mode: one[2] || 'set', attribute: one[0], value: one[1],
          actor: 'the-admin' });
      }));
    t.check(changed.every(function (one) {
      return !!one && one.ok !== false;
    }), 'fixture: CIBA: the agent\'s client polls, with a secret',
    JSON.stringify(changed));
    const detail = { type: 'agent_transaction', transaction_id: 'cb-' +
      w.agent.id, actions: ['pay'], identifier: PAY, payee: 'Acme Ltd',
    amount: '10.00', currency: 'USD' };
    const started = await call(server, 'backchannelAuthentication',
      '/oauth2/bc-authorize', { client_id: w.agent.client,
        client_secret: secret, scope: ASKED,
        login_hint: w.owner.name, resource: PAY,
        authorization_details: JSON.stringify([detail]) });
    t.check(!!started.json.auth_req_id,
      'fixture: CIBA: the approval is asked for', brief(started) + ' ' +
      JSON.stringify(started.json));
    await approveFor(w);
    const got = await call(server, 'tokenGrant', '/oauth2/token', {
      grant_type: CIBA, client_id: w.agent.client, client_secret: secret,
      auth_req_id: String(started.json.auth_req_id || '') });
    const scopes = scopesOf(got.claims);
    t.check(got.status === HttpStatus.OK && scopes.indexOf('pay') >= 0 &&
      scopes.indexOf('payroll.pay') < 0 &&
      scopes.indexOf('unlisted.scope') < 0 && onlyTransaction(scopes, w),
    'A. CIBA: the approved token carries no other operation\'s scope, nor ' +
      'one the request added', brief(got) + ' ' + JSON.stringify(got.json));
    t.check(scopes.indexOf('list') >= 0,
      'A. CIBA: a read-classed scope is kept', brief(got));
  } finally {
    config.clearOverride('oauth2.ciba');
  }
  log.debug('Leaving cibaDoor().');
}

// B and C: the approved token exchanged again.
async function repeats(t, k, server, first) {
  log.debug('Entering repeats().');
  const w = first.w;
  const key = keyOf();
  const form = { grant_type: EXCHANGE, client_id: w.agent.client,
    subject_token: first.token, subject_token_type: ACCESS,
    resource: PAY, scope: ASKED };
  const held = await call(server, 'tokenGrant', '/oauth2/token', form,
    { headers: key.proof(), hold: true });
  const one = held.claims;
  t.check(held.status === HttpStatus.OK && !!one.jti && !!one.cnf &&
    !!one.status && !!one.status.status_list,
  'B. the approved token is exchanged, bound to the key', brief(held));
  // C: the scope today's policy no longer issues (`payroll.pay`, which
  // needs an approval) is not carried because the token presented held it.
  t.check(scopesOf(one).indexOf('payroll.pay') < 0 &&
    scopesOf(one).indexOf('pay') >= 0 && onlyTransaction(scopesOf(one), w),
  'C. the exchange carries only what today\'s policy issues, and the ' +
    'approved operation', brief(held));
  const meanwhile = await call(server, 'tokenGrant', '/oauth2/token', form,
    { headers: key.proof() });
  t.check(meanwhile.status === HttpStatus.SERVICE_UNAVAILABLE &&
    meanwhile.json.error === 'temporarily_unavailable' &&
    meanwhile.code === 'STS-AGENT-0982' && !meanwhile.json.access_token,
  'B. while the first has not finished, the same exchange is asked to ' +
    'try again', brief(meanwhile));
  const stats = require('../common/admin_stats');
  const recorded = JSON.stringify(stats.tokenRecordOf(one.jti) || null);
  held.res.finish();
  const again = await call(server, 'tokenGrant', '/oauth2/token', form,
    { headers: key.proof() });
  const two = again.claims;
  t.check(again.status === HttpStatus.OK && two.jti === one.jti &&
    two.iat === one.iat && two.exp === one.exp &&
    JSON.stringify(two.cnf) === JSON.stringify(one.cnf) &&
    two.status.status_list.idx === one.status.status_list.idx,
  'B. the same exchange again is the same token: jti, iat, exp, cnf and ' +
    'status-list index', JSON.stringify({ first: one, again: two }));
  const strip = function (c) {
    return Object.assign({}, c);
  };
  t.check(JSON.stringify(strip(two)) === JSON.stringify(strip(one)),
    'B. and every claim of it', JSON.stringify({ first: one, again: two }));
  t.check(JSON.stringify(stats.tokenRecordOf(one.jti) || null) === recorded &&
    recorded !== 'null',
  'B. the register holds it once, as first recorded', recorded);
  // Each of these is not that exchange. Asked after the repeat above, so
  // each finds the first exchange's row spent.
  const otherKey = keyOf();
  const variants = {
    'another DPoP key': { headers: otherKey.proof() },
    'no DPoP key': { headers: {} },
    'another subject token (the one the exchange issued)': {
      form: { subject_token: held.json.access_token } },
    'another scope': { form: { scope: 'openid pay' } },
    'another audience': { form: { resource: PAY + '/payments' } },
    'authorization_details': { form: {
      authorization_details: JSON.stringify([first.detail]) } },
    'another client': { form: { client_id: 'client-other-' + w.agent.id } }
  };
  world.application(k, 'client-other-' + w.agent.id);
  const answers = {};
  for (const what of Object.keys(variants)) {
    const v = variants[what];
    const got = await call(server, 'tokenGrant', '/oauth2/token',
      Object.assign({}, form, v.form || {}),
      { headers: v.headers || key.proof() });
    answers[what] = { status: got.status, code: got.code,
      error: got.json.error, jti: got.claims.jti || '' };
  }
  log.info('the variants were answered ' + JSON.stringify(answers));
  Object.keys(answers).forEach(function (what) {
    const a = answers[what];
    t.check(a.status >= HttpStatus.BAD_REQUEST && !a.jti,
      'B. ' + what + ' is refused, and no token is issued',
      JSON.stringify(a));
  });
  // What refuses each, as observed. Those that reach the approved
  // transaction's row are refused there (STS-AGENT-0982). Another
  // audience is refused before it: the projection holds the token to the
  // audience it was exchanged for (STS-AGENT-0109). A detail is a request
  // for an approval of its own, already spent (STS-AGENT-0495). A client
  // that is no agent presents the agent's act chain (STS-AGENT-0110).
  const expected = {
    'another DPoP key': ['STS-AGENT-0982', 'invalid_grant'],
    'no DPoP key': ['STS-AGENT-0982', 'invalid_grant'],
    'another subject token (the one the exchange issued)':
      ['STS-AGENT-0982', 'invalid_grant'],
    'another scope': ['STS-AGENT-0982', 'invalid_grant'],
    'another audience': ['STS-AGENT-0109', 'invalid_request'],
    'authorization_details': ['STS-AGENT-0495', 'invalid_grant'],
    'another client': ['STS-AGENT-0110', 'invalid_request']
  };
  Object.keys(expected).forEach(function (what) {
    t.check(answers[what].code === expected[what][0] &&
      answers[what].error === expected[what][1],
    'B. ' + what + ': ' + expected[what].join(', '),
    JSON.stringify(answers[what]));
  });
  log.debug('Leaving repeats().');
}

// D: a request naming only the approved operation's scope is decided on
// the approval the subject token carries, and on no other token.
async function approvedScopeOnly(t, k, server) {
  log.debug('Entering approvedScopeOnly().');
  const first = await exchangeDoor(t, k, server);
  const w = first.w;
  const only = await call(server, 'tokenGrant', '/oauth2/token', {
    grant_type: EXCHANGE, client_id: w.agent.client,
    subject_token: first.token, subject_token_type: ACCESS,
    resource: PAY, scope: 'pay' });
  t.check(only.status === HttpStatus.OK &&
    JSON.stringify(scopesOf(only.claims)) === '["pay"]' &&
    JSON.stringify(only.claims.authorization_details) ===
      JSON.stringify([first.detail]),
  'D. the approved token, exchanged for the approved operation\'s scope ' +
    'alone, is issued that scope', brief(only));
  const person = await personToken(k, w);
  const unapproved = await call(server, 'tokenGrant', '/oauth2/token', {
    grant_type: EXCHANGE, client_id: w.agent.client,
    subject_token: person, subject_token_type: ACCESS,
    resource: PAY, scope: 'pay' });
  t.check(unapproved.status === HttpStatus.BAD_REQUEST &&
    !unapproved.json.access_token &&
    unapproved.code === 'STS-AGENT-0490',
  'D. the same request on a token issued on no approval is refused ' +
    '(STS-AGENT-0490)', brief(unapproved));
  log.debug('Leaving approvedScopeOnly().');
}

// A: with the realm's classes unreadable, nothing read-classed is kept.
function unreadClasses(t, w) {
  log.debug('Entering unreadClasses().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const operations = require('../common/agent_operations');
  const relationship = require('../common/agent_delegations')
    .liveById(w.relationship).relationship;
  // The one resolver (#3584), and the realm's layer it is asked for.
  const real = operations.ofRealm;
  const resolver = operations.forChain;
  operations.ofRealm = function () {
    throw new Error('the classes cannot be read');
  };
  operations.forChain = function () {
    throw new Error('the classes cannot be read');
  };
  let kept = '';
  try {
    kept = oauth2.OAuth2Server.transactionScopes(
      ['openid', 'list', 'pay', 'payroll.pay'], 'pay', PAY, relationship,
      [PAY]);
  } finally {
    operations.ofRealm = real;
    operations.forChain = resolver;
  }
  t.check(kept === 'pay',
    'A. with the classes unread, only the approved operation\'s scope is ' +
    'kept', kept);
  log.debug('Leaving unreadClasses().');
}

// L2: whether an address is the service a resource is under.
function under(t) {
  log.debug('Entering under().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const is = oauth2.OAuth2Server.resourceUnder;
  const rows = [
    ['https://pay.example/a', 'https://pay.example/a', true],
    ['https://pay.example/a/b', 'https://pay.example/a', true],
    ['https://pay.example/a/b', 'https://pay.example/a/', true],
    ['https://pay.example/a/b', 'https://pay.example/', true],
    ['https://pay.example/ab', 'https://pay.example/a', false],
    ['https://pay.example/a', 'https://pay.example/a/b', false],
    ['https://pay.example/a', 'https://pay.example:8443/a', false],
    ['https://pay.example/a', 'http://pay.example/a/', false],
    ['https://pay.example.evil/a', 'https://pay.example/', false],
    ['https://pay.example/a', 'https://u:p@pay.example/', false],
    ['https://pay.example/a', 'https://pay.example/#x', false],
    ['https://pay.example/a', 'not a url', false],
    ['urn:pay:a', 'urn:pay:', false],
    ['urn:pay:a', 'urn:pay:a', true],
    ['https://pay.example/a/../b', 'https://pay.example/a', false]
  ];
  rows.forEach(function (row) {
    t.check(is(row[0], row[1]) === row[2], 'L2. ' + row[1] + ' is ' +
      (row[2] ? '' : 'not ') + 'over ' + row[0], String(is(row[0], row[1])));
  });
  log.debug('Leaving under().');
}

// E: two applications, each defining a `pay` permission.
const ONE = 'https://pay-one.example/';
const TWO = 'https://pay-two.example/';

// A form with every value of a repeated member, as a list of pairs.
function pairsOf(form, resources) {
  log.debug('Entering pairsOf().');
  const out = Object.keys(form).map(function (k) {
    return [k, form[k]];
  });
  resources.forEach(function (one) {
    out.push(['resource', one]);
  });
  log.debug('Leaving pairsOf().');
  return out;
}

function audiencesOf(claims) {
  log.debug('Entering audiencesOf().');
  log.debug('Leaving audiencesOf().');
  return [].concat(claims.aud || []).map(String);
}

// Whether a token's scope names the other application's `pay` in any
// spelling: its whole identifier, or the bare name on its audience.
function holdsOther(claims) {
  log.debug('Entering holdsOther().');
  const scopes = scopesOf(claims);
  const out = scopes.indexOf(TWO + 'pay') >= 0 ||
    (scopes.indexOf('pay') >= 0 && audiencesOf(claims).indexOf(TWO) >= 0);
  log.debug('Leaving holdsOther(). ' + out);
  return out;
}

// Whether a token's scope names the transaction's application's `pay`.
function holdsOne(claims) {
  log.debug('Entering holdsOne().');
  const scopes = scopesOf(claims);
  log.debug('Leaving holdsOne().');
  return scopes.indexOf('pay') >= 0 || scopes.indexOf(ONE + 'pay') >= 0;
}

// The agent's client polls over CIBA, with a secret.
function polling(t, k, w, secret) {
  log.debug('Entering polling().');
  const changed = ['oauth2', 'oidc'].map(function (one) {
    return k.applications.updateApplication(w.agent.client, {
      mode: 'add', attribute: 'appAllowedProtocol', value: one,
      actor: 'the-admin' });
  }).concat([['oauthBackchannelTokenDeliveryMode', 'poll'],
    ['oauthClientSecret', secret],
    ['oauthTokenEndpointAuthMethod', 'client_secret_post', 'add']]
    .map(function (one) {
      return k.applications.updateApplication(w.agent.client, {
        mode: one[2] || 'set', attribute: one[0], value: one[1],
        actor: 'the-admin' });
    }));
  t.check(changed.every(function (one) {
    return !!one && one.ok !== false;
  }), 'fixture: E. CIBA: the agent\'s client polls, with a secret',
  JSON.stringify(changed));
  log.debug('Leaving polling().');
}

// E: the rule, the issuance at the token exchange, and its carried
// exchange.
async function twoServices(t, k, server) {
  log.debug('Entering twoServices().');
  const oauth2 = require('../oauth-oidc/oauth2');
  [ONE, TWO].forEach(function (at, i) {
    world.must(k.applications.createApplication({
      identifier: 'pay-api-' + (i + 1), kind: 'oauth2-client',
      name: 'pay-api-' + (i + 1), protocols: ['oauth2'],
      fields: { oauthClientId: ['pay-api-' + (i + 1)], oauthAudience: [at],
        oauthPermissionBaseUri: at,
        oauthPermission: ['pay|Pay', 'read-thing|Read a thing'] } }),
    'the application at ' + at);
  });
  // The world's own resource is delegated too: its agent session is
  // opened for it.
  const w = world.ready(k, { operations: ['read', 'pay'], approval: 'ciba',
    scopes: ['openid', ONE + 'pay', TWO + 'pay'],
    audiences: [ONE, TWO, PAY], resources: [ONE, TWO, PAY] });
  // Both permissions are delegated to the agent's client.
  [ONE, TWO].forEach(function (at) {
    world.must(k.applications.updateApplication(w.agent.client, {
      mode: 'add', attribute: 'oauthDelegatedPermission', value: at + 'pay',
      actor: 'the-admin' }), 'the permission at ' + at);
  });
  const relationship = require('../common/agent_delegations')
    .liveById(w.relationship).relationship;
  const resource = ONE + 'payments/1';
  const keeps = function (audiences) {
    return oauth2.OAuth2Server.transactionScopes(
      ['openid', ONE + 'pay', TWO + 'pay', TWO + 'read-thing', 'pay'],
      'pay', resource, relationship, audiences);
  };
  const kept = [keeps([ONE]), keeps([ONE, TWO]), keeps([])];
  t.check(JSON.stringify(kept) === JSON.stringify(['openid ' + ONE +
    'pay pay', 'openid ' + ONE + 'pay', 'openid ' + ONE + 'pay']),
  'E. of two applications\' scopes, only the transaction\'s service\'s ' +
    'are kept, and the bare name only where every audience is that service',
  JSON.stringify(kept));
  const narrowed = [oauth2.OAuth2Server.transactionAudiences([ONE, TWO],
    resource), oauth2.OAuth2Server.transactionAudiences([], resource)];
  t.check(JSON.stringify(narrowed) === JSON.stringify([[ONE], [ONE]]),
    'E. of the audiences, only the transaction\'s service is kept, and it ' +
    'is the audience where none was asked for', JSON.stringify(narrowed));
  const scope = 'openid ' + ONE + 'pay ' + TWO + 'pay';
  const plain = 'client-person-' + w.agent.id;
  world.application(k, plain);
  const base = 'https://' + HOST + require('../common/realms').currentPrefix();
  const subjectToken = await oauth2.accessTokenAsync(base, {
    client_id: plain, username: w.owner.name, scope: scope,
    audience: [ONE, TWO] });
  const detail = { type: 'agent_transaction', transaction_id: 'two-' +
    w.agent.id, actions: ['pay'], identifier: resource, payee: 'Acme Ltd',
  amount: '10.00', currency: 'USD' };
  const form = pairsOf({ grant_type: EXCHANGE, client_id: w.agent.client,
    subject_token: subjectToken, subject_token_type: ACCESS, scope: scope,
    authorization_details: JSON.stringify([detail]) }, [ONE, TWO]);
  const asked = await call(server, 'tokenGrant', '/oauth2/token', form);
  t.check(asked.status !== HttpStatus.OK && !asked.json.access_token,
    'fixture: E. the exchange asks a person', brief(asked));
  await approveFor(w);
  const got = await call(server, 'tokenGrant', '/oauth2/token', form);
  log.info('E. the approved token: ' + JSON.stringify(got.claims));
  t.check(got.status === HttpStatus.OK &&
    JSON.stringify(audiencesOf(got.claims)) === JSON.stringify([ONE]),
  'E. exchange: the approved token is for the transaction\'s service alone',
  brief(got) + ' ' + JSON.stringify(got.claims.aud));
  t.check(!holdsOther(got.claims) && holdsOne(got.claims),
    'E. exchange: it holds that application\'s `pay`, and not the other\'s',
    brief(got));
  // The token issued, exchanged again: the other application's `pay` and
  // audience are not carried.
  const carried = await call(server, 'tokenGrant', '/oauth2/token',
    pairsOf({ grant_type: EXCHANGE, client_id: w.agent.client,
      subject_token: got.json.access_token, subject_token_type: ACCESS,
      scope: ONE + 'pay ' + TWO + 'pay' }, [ONE]));
  log.info('E. the carried token: ' + JSON.stringify(carried.claims));
  t.check(carried.status === HttpStatus.OK &&
    JSON.stringify(audiencesOf(carried.claims)) === JSON.stringify([ONE]) &&
    !holdsOther(carried.claims) && holdsOne(carried.claims),
  'E. carried exchange: the approved `pay` is kept, and the other ' +
    'application\'s is dropped', brief(carried));
  const elsewhere = await call(server, 'tokenGrant', '/oauth2/token',
    pairsOf({ grant_type: EXCHANGE, client_id: w.agent.client,
      subject_token: got.json.access_token, subject_token_type: ACCESS,
      scope: TWO + 'pay' }, [TWO]));
  t.check(elsewhere.status >= HttpStatus.BAD_REQUEST &&
    !elsewhere.json.access_token,
    'E. carried exchange: the other application\'s audience is refused',
    brief(elsewhere));
  // The carry itself, on a token that held both: the other application's
  // `pay` is not the approved operation, though the token named it.
  const carriedAs = await server.carriedApproval({
    subject: { exp: Math.floor(Date.now() / 1000) + 300,
      jti: 'both-' + w.agent.id, aud: [ONE],
      scope: 'openid ' + ONE + 'pay ' + TWO + 'pay' },
    clientId: w.agent.client, scope: ONE + 'pay ' + TWO + 'pay' },
  relationship, { audiences: [ONE], scope: '' },
  { entry: detail, transaction: { actions: ['pay'], identifier: resource,
    transaction_id: 'both-' + w.agent.id } });
  t.check(carriedAs.refused !== true && carriedAs.scope === ONE + 'pay',
    'E. carried exchange: of a token holding both, only the transaction\'s ' +
    'service\'s `pay` is kept', JSON.stringify({ refused: carriedAs.refused,
      code: carriedAs.code, scope: carriedAs.scope }));
  await cibaTwo(t, k, server, w, resource);
  await noAudience(t, k, server, resource);
  log.debug('Leaving twoServices().');
}

// E over CIBA: the approval of `pay` at one application, asked for both.
async function cibaTwo(t, k, server, w, resource) {
  log.debug('Entering cibaTwo().');
  const config = require('../common/config');
  config.setOverride('oauth2.ciba', 'true');
  try {
    const secret = 'secret-' + w.agent.id;
    polling(t, k, w, secret);
    const detail = { type: 'agent_transaction', transaction_id: 'two-cb-' +
      w.agent.id, actions: ['pay'], identifier: resource, payee: 'Acme Ltd',
    amount: '10.00', currency: 'USD' };
    const started = await call(server, 'backchannelAuthentication',
      '/oauth2/bc-authorize', pairsOf({ client_id: w.agent.client,
        client_secret: secret, scope: 'openid ' + ONE + 'pay ' + TWO + 'pay',
        login_hint: w.owner.name,
        authorization_details: JSON.stringify([detail]) }, [ONE, TWO]));
    t.check(!!started.json.auth_req_id,
      'fixture: E. CIBA: the approval is asked for', brief(started) + ' ' +
      JSON.stringify(started.json));
    await approveFor(w);
    const got = await call(server, 'tokenGrant', '/oauth2/token', {
      grant_type: CIBA, client_id: w.agent.client, client_secret: secret,
      auth_req_id: String(started.json.auth_req_id || '') });
    log.info('E. the CIBA token: ' + JSON.stringify(got.claims));
    t.check(got.status === HttpStatus.OK &&
      JSON.stringify(audiencesOf(got.claims)) === JSON.stringify([ONE]) &&
      !holdsOther(got.claims) && holdsOne(got.claims),
    'E. CIBA: the approved token is for that application\'s audience and ' +
      '`pay` alone', brief(got) + ' ' + JSON.stringify(got.json));
  } finally {
    config.clearOverride('oauth2.ciba');
  }
  log.debug('Leaving cibaTwo().');
}

// E, with no audience asked for: the scope names the other application's
// read-classed permission and the bare `pay`. The token is for the
// transaction's service with none of the other's scopes, or no token is
// issued: STS-AGENT-0985, or the door's own refusal of a request that
// names no audience (`before`, as observed: the exchange STS-AGENT-0109,
// the agent alone STS-AGENT-0090, CIBA STS-AGENT-0106), which comes before
// any approval is asked for.
function noAudienceOutcome(t, what, got, resource, before) {
  log.debug('Entering noAudienceOutcome().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const auds = audiencesOf(got.claims);
  const scopes = scopesOf(got.claims);
  const issued = got.status === HttpStatus.OK && !!got.json.access_token;
  const fine = issued
    ? auds.length > 0 && auds.every(function (one) {
      return oauth2.OAuth2Server.resourceUnder(resource, one);
    }) && scopes.every(function (one) {
      return one.indexOf(TWO) !== 0 && one !== 'read-thing';
    })
    : (got.code === 'STS-AGENT-0985' || got.code === before) &&
      !got.json.access_token;
  t.check(fine, 'E. no audience, ' + what + ': a token for the ' +
    'transaction\'s service with none of the other application\'s scopes, ' +
    'or none (STS-AGENT-0985, ' + before + ')', brief(got) + ' ' +
    JSON.stringify(got.claims.aud));
  log.debug('Leaving noAudienceOutcome(). ' + issued);
}

// Asked, approved, and asked again: the second answer, or the first where
// it does not wait for a person.
async function approvedOutcome(w, ask) {
  log.debug('Entering approvedOutcome().');
  const first = await ask();
  if (first.json.error !== 'authorization_pending') {
    log.debug('Leaving approvedOutcome(). At once.');
    return first;
  }
  await approveFor(w);
  const got = await ask();
  log.debug('Leaving approvedOutcome().');
  return got;
}

async function noAudience(t, k, server, resource) {
  log.debug('Entering noAudience().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const scope = TWO + 'read-thing pay';
  const terms = { operations: ['read', 'pay'], approval: 'ciba',
    scopes: ['openid', 'pay', ONE + 'pay', TWO + 'read-thing'],
    audiences: [ONE, TWO, PAY], resources: [ONE, TWO, PAY] };
  const delegate = function (w) {
    [ONE + 'pay', TWO + 'read-thing'].forEach(function (one) {
      world.must(k.applications.updateApplication(w.agent.client, {
        mode: 'add', attribute: 'oauthDelegatedPermission', value: one,
        actor: 'the-admin' }), 'the permission ' + one);
    });
  };
  const detailOf = function (w, prefix) {
    return { type: 'agent_transaction', transaction_id: prefix + '-' +
      w.agent.id, actions: ['pay'], identifier: resource, payee: 'Acme Ltd',
    amount: '10.00', currency: 'USD' };
  };
  // At the token exchange.
  const w = world.ready(k, terms);
  delegate(w);
  const plain = 'client-person-' + w.agent.id;
  world.application(k, plain);
  const base = 'https://' + HOST + require('../common/realms').currentPrefix();
  const subjectToken = await oauth2.accessTokenAsync(base, {
    client_id: plain, username: w.owner.name, scope: scope });
  const exchanged = await approvedOutcome(w, function () {
    return call(server, 'tokenGrant', '/oauth2/token', {
      grant_type: EXCHANGE, client_id: w.agent.client,
      subject_token: subjectToken, subject_token_type: ACCESS, scope: scope,
      authorization_details: JSON.stringify([detailOf(w, 'na-x')]) });
  });
  log.info('E. no audience, the exchanged token: ' +
           JSON.stringify(exchanged.claims));
  noAudienceOutcome(t, 'exchange', exchanged, resource, 'STS-AGENT-0109');
  // Asked for the other application's audience alone, the approved token
  // is refused before anybody is asked.
  const other = await call(server, 'tokenGrant', '/oauth2/token', {
    grant_type: EXCHANGE, client_id: w.agent.client,
    subject_token: subjectToken, subject_token_type: ACCESS, scope: scope,
    resource: TWO,
    authorization_details: JSON.stringify([detailOf(w, 'na-o')]) });
  t.check(other.code === 'STS-AGENT-0985' &&
    other.status === HttpStatus.BAD_REQUEST &&
    other.json.error === 'invalid_target' && !other.json.access_token,
  'E. exchange: for the other application\'s audience alone, ' +
    'STS-AGENT-0985', brief(other));
  // The agent alone, with nobody present.
  const alone = world.ready(k, Object.assign({ unattended: true }, terms));
  delegate(alone);
  const itself = await approvedOutcome(alone, function () {
    return call(server, 'tokenGrant', '/oauth2/token', {
      grant_type: 'client_credentials', client_id: alone.agent.client,
      client_secret: 'x', scope: scope,
      authorization_details: JSON.stringify([detailOf(alone, 'na-a')]) });
  });
  log.info('E. no audience, the agent\'s own token: ' +
           JSON.stringify(itself.claims));
  noAudienceOutcome(t, 'the agent alone', itself, resource,
                    'STS-AGENT-0090');
  // Over CIBA.
  const config = require('../common/config');
  config.setOverride('oauth2.ciba', 'true');
  try {
    const secret = 'secret-' + w.agent.id;
    polling(t, k, w, secret);
    let authReqId = '';
    const ciba = await approvedOutcome(w, async function () {
      if (!authReqId) {
        const started = await call(server, 'backchannelAuthentication',
          '/oauth2/bc-authorize', { client_id: w.agent.client,
            client_secret: secret, scope: 'openid ' + scope,
            login_hint: w.owner.name,
            authorization_details: JSON.stringify([detailOf(w, 'na-c')]) });
        if (!started.json.auth_req_id) {
          return started;
        }
        authReqId = String(started.json.auth_req_id);
      }
      return call(server, 'tokenGrant', '/oauth2/token', {
        grant_type: CIBA, client_id: w.agent.client, client_secret: secret,
        auth_req_id: authReqId });
    });
    log.info('E. no audience, the CIBA token: ' + JSON.stringify(ciba.claims));
    noAudienceOutcome(t, 'CIBA', ciba, resource, 'STS-AGENT-0106');
  } finally {
    config.clearOverride('oauth2.ciba');
  }
  log.debug('Leaving noAudience().');
}

// F: two applications, each serving one address (its audience) and
// basing its permissions at another.
const AT_OWN = 'https://pay-own.example/';
const BASE_OWN = 'https://perms.pay-own.example/';
const AT_ELSE = 'https://pay-else.example/';
const BASE_ELSE = 'https://perms.pay-else.example/';

// Whether a token's scope names either application's `pay` by its whole
// identifier.
function holdsBased(claims) {
  log.debug('Entering holdsBased().');
  const scopes = scopesOf(claims);
  const out = scopes.indexOf(BASE_OWN + 'pay') >= 0 ||
    scopes.indexOf(BASE_ELSE + 'pay') >= 0;
  log.debug('Leaving holdsBased(). ' + out);
  return out;
}

// The approved token of F: for the owner's audience alone, with neither
// whole identifier, and still carrying the approved operation and the
// transaction.
function basedOutcome(t, what, got, detail) {
  log.debug('Entering basedOutcome().');
  t.check(got.status === HttpStatus.OK &&
    JSON.stringify(audiencesOf(got.claims)) === JSON.stringify([AT_OWN]) &&
    !holdsBased(got.claims) &&
    JSON.stringify(got.claims.operations) === JSON.stringify(['pay']) &&
    JSON.stringify(got.claims.authorization_details) ===
      JSON.stringify([detail]),
  'F. ' + what + ': for the owner\'s audience, with the operation and the ' +
    'transaction, and no permission based elsewhere', brief(got) + ' ' +
    JSON.stringify({ aud: got.claims.aud, ops: got.claims.operations }));
  log.debug('Leaving basedOutcome().');
}

// F: the rule, the issuance at the token exchange, the exchange of that
// token, and CIBA. A whole identifier makes its base the token's
// audience, and the token is for the transaction's service alone, so no
// permission based elsewhere is kept, the owner's included; the bare name
// is, on the owner's audience.
async function baseElsewhere(t, k, server) {
  log.debug('Entering baseElsewhere().');
  const oauth2 = require('../oauth-oidc/oauth2');
  [[AT_OWN, BASE_OWN, 'pay-own-api'], [AT_ELSE, BASE_ELSE, 'pay-else-api']]
    .forEach(function (one) {
      world.must(k.applications.createApplication({
        identifier: one[2], kind: 'oauth2-client', name: one[2],
        protocols: ['oauth2'], fields: { oauthClientId: [one[2]],
          oauthAudience: [one[0]], oauthPermissionBaseUri: one[1],
          oauthPermission: ['pay|Pay', 'read-thing|Read a thing'] } }),
      'the application at ' + one[0]);
    });
  const all = [AT_OWN, BASE_OWN, BASE_ELSE];
  const w = world.ready(k, { operations: ['read', 'pay'], approval: 'ciba',
    scopes: ['openid', 'pay', BASE_OWN + 'pay', BASE_ELSE + 'pay'],
    audiences: all.concat([AT_ELSE, PAY]),
    resources: all.concat([AT_ELSE, PAY]) });
  [BASE_OWN, BASE_ELSE].forEach(function (at) {
    world.must(k.applications.updateApplication(w.agent.client, {
      mode: 'add', attribute: 'oauthDelegatedPermission', value: at + 'pay',
      actor: 'the-admin' }), 'the permission at ' + at);
  });
  const relationship = require('../common/agent_delegations')
    .liveById(w.relationship).relationship;
  const resource = AT_OWN + 'payments/1';
  const service = oauth2.OAuth2Server.transactionService(resource);
  const kept = oauth2.OAuth2Server.transactionScopes(
    ['openid', 'pay', BASE_OWN + 'pay', BASE_ELSE + 'pay',
      BASE_OWN + 'read-thing'], 'pay', resource, relationship, [AT_OWN]);
  t.check(service === AT_OWN && kept === 'openid pay',
    'F. the service is found through the audience; the bare name is kept ' +
    'on it, and no permission based elsewhere', JSON.stringify({
      service: service, kept: kept }));
  const scope = 'openid ' + BASE_OWN + 'pay ' + BASE_ELSE + 'pay';
  const plain = 'client-person-' + w.agent.id;
  world.application(k, plain);
  const base = 'https://' + HOST + require('../common/realms').currentPrefix();
  const subjectToken = await oauth2.accessTokenAsync(base, {
    client_id: plain, username: w.owner.name, scope: scope, audience: all });
  const detail = { type: 'agent_transaction', transaction_id: 'base-' +
    w.agent.id, actions: ['pay'], identifier: resource, payee: 'Acme Ltd',
  amount: '10.00', currency: 'USD' };
  const form = pairsOf({ grant_type: EXCHANGE, client_id: w.agent.client,
    subject_token: subjectToken, subject_token_type: ACCESS, scope: scope,
    authorization_details: JSON.stringify([detail]) }, all);
  const asked = await call(server, 'tokenGrant', '/oauth2/token', form);
  t.check(asked.status !== HttpStatus.OK && !asked.json.access_token,
    'fixture: F. the exchange asks a person', brief(asked));
  await approveFor(w);
  const got = await call(server, 'tokenGrant', '/oauth2/token', form);
  log.info('F. the approved token: ' + JSON.stringify(got.claims));
  basedOutcome(t, 'exchange', got, detail);
  const carried = await call(server, 'tokenGrant', '/oauth2/token',
    pairsOf({ grant_type: EXCHANGE, client_id: w.agent.client,
      subject_token: got.json.access_token, subject_token_type: ACCESS,
      scope: 'openid' }, [AT_OWN]));
  log.info('F. the carried token: ' + JSON.stringify(carried.claims));
  basedOutcome(t, 'carried exchange', carried, detail);
  // The carry itself, on a token that held both whole identifiers.
  const carriedAs = await server.carriedApproval({
    subject: { exp: Math.floor(Date.now() / 1000) + 300,
      jti: 'base-both-' + w.agent.id, aud: [AT_OWN],
      scope: 'openid pay ' + BASE_OWN + 'pay ' + BASE_ELSE + 'pay' },
    clientId: w.agent.client,
    scope: 'pay ' + BASE_OWN + 'pay ' + BASE_ELSE + 'pay' },
  relationship, { audiences: [AT_OWN], scope: '' },
  { entry: detail, transaction: { actions: ['pay'], identifier: resource,
    transaction_id: 'base-both-' + w.agent.id } });
  t.check(carriedAs.refused !== true && carriedAs.scope === 'pay',
    'F. carried exchange: of a token holding both, the bare name is kept ' +
    'and neither permission based elsewhere', JSON.stringify({
      refused: carriedAs.refused, code: carriedAs.code,
      scope: carriedAs.scope }));
  await cibaElsewhere(t, k, server, w, resource, scope, all);
  log.debug('Leaving baseElsewhere().');
}

// F over CIBA: asked for by the whole identifiers alone, nothing is left
// for the person to approve, and nobody is asked (STS-AGENT-0490, as
// observed); asked for by the bare name on the owner's audience, it is
// issued with it.
async function cibaElsewhere(t, k, server, w, resource, scope, all) {
  log.debug('Entering cibaElsewhere().');
  const config = require('../common/config');
  config.setOverride('oauth2.ciba', 'true');
  try {
    const secret = 'secret-' + w.agent.id;
    polling(t, k, w, secret);
    const detailOf = function (prefix) {
      return { type: 'agent_transaction', transaction_id: prefix + '-' +
        w.agent.id, actions: ['pay'], identifier: resource,
      payee: 'Acme Ltd', amount: '10.00', currency: 'USD' };
    };
    const based = await call(server, 'backchannelAuthentication',
      '/oauth2/bc-authorize', pairsOf({ client_id: w.agent.client,
        client_secret: secret, scope: scope, login_hint: w.owner.name,
        authorization_details: JSON.stringify([detailOf('base-cb')]) },
      all));
    t.check(!based.json.auth_req_id && based.code === 'STS-AGENT-0490' &&
      based.status === HttpStatus.BAD_REQUEST,
    'F. CIBA: by the whole identifiers alone, nobody is asked ' +
      '(STS-AGENT-0490)', brief(based));
    const detail = detailOf('base-cn');
    const started = await call(server, 'backchannelAuthentication',
      '/oauth2/bc-authorize', pairsOf({ client_id: w.agent.client,
        client_secret: secret, scope: 'openid pay',
        login_hint: w.owner.name,
        authorization_details: JSON.stringify([detail]) }, [AT_OWN]));
    t.check(!!started.json.auth_req_id,
      'fixture: F. CIBA: the approval is asked for', brief(started) + ' ' +
      JSON.stringify(started.json));
    await approveFor(w);
    const got = await call(server, 'tokenGrant', '/oauth2/token', {
      grant_type: CIBA, client_id: w.agent.client, client_secret: secret,
      auth_req_id: String(started.json.auth_req_id || '') });
    log.info('F. the CIBA token: ' + JSON.stringify(got.claims));
    basedOutcome(t, 'CIBA', got, detail);
    t.check(scopesOf(got.claims).indexOf('pay') >= 0,
      'F. CIBA: the bare name is kept on the owner\'s audience',
      brief(got));
  } finally {
    config.clearOverride('oauth2.ciba');
  }
  log.debug('Leaving cibaElsewhere().');
}

// G: a resource `n` path segments deep at an application's audience.
const AT_DEEP = 'https://pay-deep.example/';

function deepOf(n) {
  log.debug('Entering deepOf(). ' + n);
  const parts = [];
  for (let i = 1; i <= n; i++) {
    parts.push('s' + i);
  }
  log.debug('Leaving deepOf().');
  return AT_DEEP + parts.join('/');
}

// G: the walk of a resource's path is bounded; past the bound the
// resource is its own service, the narrowest answer.
function deepResources(t, k) {
  log.debug('Entering deepResources().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const max = require('../oauth-oidc/properties').TRANSACTION_SEGMENTS_MAX;
  t.check(max === 32, 'G. the walk is bounded at 32 segments', String(max));
  world.must(k.applications.createApplication({
    identifier: 'pay-deep-api', kind: 'oauth2-client', name: 'pay-deep-api',
    protocols: ['oauth2'], fields: { oauthClientId: ['pay-deep-api'],
      oauthAudience: [AT_DEEP], oauthPermissionBaseUri: AT_DEEP,
      oauthPermission: ['pay|Pay'] } }), 'the application at ' + AT_DEEP);
  const at = deepOf(max);
  const service = oauth2.OAuth2Server.transactionService(at);
  const audiences = oauth2.OAuth2Server.transactionAudiences([], at);
  t.check(service === AT_DEEP &&
    JSON.stringify(audiences) === JSON.stringify([AT_DEEP]),
  'G. 32 segments: walked to the application at its origin',
  JSON.stringify({ service: service, audiences: audiences }));
  const past = deepOf(max + 1);
  const itself = oauth2.OAuth2Server.transactionService(past);
  const alone = oauth2.OAuth2Server.transactionAudiences([], past);
  // Asked for, the application's audience is still kept: it is over the
  // resource, which is not a walk.
  const asked = oauth2.OAuth2Server.transactionAudiences([AT_DEEP], past);
  t.check(itself === past &&
    JSON.stringify(alone) === JSON.stringify([past]) &&
    JSON.stringify(asked) === JSON.stringify([AT_DEEP]),
  'G. 33 segments: not walked; with no audience asked for, the resource ' +
    'is its own service', JSON.stringify({ service: itself,
    audiences: alone, asked: asked }));
  log.debug('Leaving deepResources().');
}

// H: an MCP server's application, whose gateway rules name every tool for
// `mcp.call`, and another whose rules name only the tool `look`.
const MCP = 'https://mcp-tool.example/';
const MCP_LOOK = 'https://mcp-look.example/';
const NOBODY = 'https://mcp-nobody.example/';
// An MCP server whose permission base is another address than its own.
const MCP_SPLIT = 'https://mcp-split.example/';
const SPLIT_BASE = 'https://perms.mcp-split.example/';
const TOOL = 'pay';
const CALL_OP = 'mcp.call';
// What the tool's token is asked for: a read-classed permission and the
// approved operation's own.
const TOOL_SCOPE = 'openid ' + MCP + 'call ' + MCP + CALL_OP;

function mcpApplications(t, k) {
  log.debug('Entering mcpApplications().');
  const rules = require('../authzen/ext_authz_rules');
  const look = { path: '/mcp', method: 'POST', rpc: 'tools/call',
    tool: 'look', query: '', action: CALL_OP, type: 'tool', id: '{tool}' };
  // `mcp.call` is the approved operation's own permission, with no class.
  [[MCP, 'mcp-tool-api', rules.mcpSet('/mcp', 'mcp-tool'), MCP],
    [MCP_LOOK, 'mcp-look-api', [look], MCP_LOOK],
    [MCP_SPLIT, 'mcp-split-api', rules.mcpSet('/mcp', 'mcp-split'),
      SPLIT_BASE]].forEach(function (one) {
    world.must(k.applications.createApplication({
      identifier: one[1], kind: 'oauth2-client', name: one[1],
      protocols: ['oauth2'], fields: { oauthClientId: [one[1]],
        oauthAudience: [one[0]], oauthPermissionBaseUri: one[3],
        oauthPermission: ['call|Call', 'read-thing|Read a thing',
          CALL_OP + '|Call a tool'],
        appExtAuthzRule: one[2].map(function (rule) {
          return rules.valueOf(rule);
        }) } }), 'the application at ' + one[0]);
  });
  log.debug('Leaving mcpApplications().');
}

// H: the rule, asked directly.
function namedRule(t, w) {
  log.debug('Entering namedRule().');
  const S = require('../oauth-oidc/oauth2').OAuth2Server;
  const relationship = require('../common/agent_delegations')
    .liveById(w.relationship).relationship;
  const audiences = [S.transactionAudiences([MCP], TOOL, CALL_OP),
    S.transactionAudiences([], TOOL, CALL_OP),
    S.transactionAudiences([MCP, MCP_LOOK], TOOL, CALL_OP),
    S.transactionAudiences([NOBODY], TOOL, CALL_OP),
    S.transactionAudiences([MCP_LOOK], TOOL, CALL_OP),
    S.transactionAudiences([MCP_LOOK], 'look', CALL_OP),
    S.transactionAudiences([MCP], TOOL, 'mcp.list'),
    S.transactionAudiences([MCP], TOOL, ''),
    S.transactionAudiences([], 'urn:tool:pay', CALL_OP),
    S.transactionAudiences(['urn:tool:pay'], 'urn:tool:pay', CALL_OP),
    S.transactionAudiences([MCP], 'urn:tool:pay', CALL_OP)];
  t.check(JSON.stringify(audiences) === JSON.stringify([[MCP], [], [], [],
    [], [MCP_LOOK], [], [], [], [], [MCP]]),
  'H. a name\'s service (`pay`, `urn:tool:pay`): the one audience of the ' +
    'application whose rules name it for the operation, and nothing else, ' +
    'never the name',
  JSON.stringify(audiences));
  const kept = S.transactionScopes(['openid', MCP + 'call', MCP_LOOK + 'call',
    MCP + 'read-thing', MCP_LOOK + 'read-thing', 'call'], CALL_OP, TOOL,
  relationship, [MCP]);
  t.check(kept === 'openid ' + MCP + 'call ' + MCP + 'read-thing call',
    'H. of the scopes, only that application\'s are kept', kept);
  const none = S.transactionScopes(['openid', MCP + 'call', 'call'],
    CALL_OP, TOOL, relationship, [MCP_LOOK]);
  t.check(none === 'openid call',
    'H. for an application whose rules do not name it, no permission by ' +
    'its whole identifier is kept', none);
  const own = [S.transactionScopes(['openid', MCP + CALL_OP,
    MCP_LOOK + CALL_OP], CALL_OP, TOOL, relationship, [MCP]),
  S.transactionScopes(['openid', MCP + CALL_OP, MCP_LOOK + CALL_OP],
    CALL_OP, TOOL, relationship, [MCP_LOOK]),
  S.transactionScopes(['openid', 'call', SPLIT_BASE + CALL_OP], CALL_OP,
    TOOL, relationship, [MCP_SPLIT])];
  t.check(JSON.stringify(own) === JSON.stringify(['openid ' + MCP + CALL_OP,
    'openid', 'openid call']),
  'H. the approved operation\'s own permission is kept on the tool\'s ' +
    'application, and dropped on another, and where its base is not the ' +
    'audience', JSON.stringify(own));
  log.debug('Leaving namedRule().');
}

// H: one exchange for a call of the tool, `resources` its audiences.
async function nameExchange(server, w, subjectToken, resources, prefix,
    scope) {
  log.debug('Entering nameExchange(). ' + prefix);
  const detail = { type: 'agent_transaction', transaction_id: prefix + '-' +
    w.agent.id, actions: [CALL_OP], identifier: TOOL, payee: 'Acme Ltd',
  amount: '10.00', currency: 'USD' };
  const got = await approvedOutcome(w, function () {
    return call(server, 'tokenGrant', '/oauth2/token', pairsOf({
      grant_type: EXCHANGE, client_id: w.agent.client,
      subject_token: subjectToken, subject_token_type: ACCESS,
      scope: scope || TOOL_SCOPE,
      authorization_details: JSON.stringify([detail]) }, resources));
  });
  log.debug('Leaving nameExchange().');
  return { got: got, detail: detail };
}

// The token for a call of the tool: for the application alone, with its
// scope and nobody else's.
function forTheTool(t, what, got, detail) {
  log.debug('Entering forTheTool().');
  const scopes = scopesOf(got.claims);
  t.check(got.status === HttpStatus.OK &&
    JSON.stringify(audiencesOf(got.claims)) === JSON.stringify([MCP]) &&
    scopes.indexOf('call') >= 0 && scopes.indexOf(CALL_OP) >= 0 &&
    scopes.every(function (one) {
      return one === 'call' || one === 'read-thing' || one === CALL_OP;
    }) && audiencesOf(got.claims).indexOf(TOOL) < 0 &&
    JSON.stringify(got.claims.operations) === JSON.stringify([CALL_OP]) &&
    JSON.stringify(got.claims.authorization_details) ===
      JSON.stringify([detail]),
  'H. ' + what + ': for the tool\'s application alone, with its scope only',
  brief(got) + ' ' + JSON.stringify({ aud: got.claims.aud,
    ops: got.claims.operations }));
  log.debug('Leaving forTheTool().');
}

function nameRefused(t, what, got) {
  log.debug('Entering nameRefused().');
  t.check(got.status === HttpStatus.BAD_REQUEST &&
    got.code === 'STS-AGENT-0985' && got.json.error === 'invalid_target' &&
    !got.json.access_token,
  'H. ' + what + ': refused, STS-AGENT-0985', brief(got));
  log.debug('Leaving nameRefused().');
}

async function namedTool(t, k, server) {
  log.debug('Entering namedTool().');
  const oauth2 = require('../oauth-oidc/oauth2');
  mcpApplications(t, k);
  const all = [MCP, MCP_LOOK, NOBODY];
  const w = world.ready(k, { operations: ['read', CALL_OP],
    approval: 'ciba', scopes: ['openid', MCP + 'call', MCP_LOOK + 'call',
      MCP + CALL_OP, SPLIT_BASE + CALL_OP, 'list'],
    audiences: all.concat([PAY, MCP_SPLIT, SPLIT_BASE]),
    resources: all.concat([TOOL, PAY, MCP_SPLIT, SPLIT_BASE]) });
  [MCP + 'call', MCP_LOOK + 'call', MCP + CALL_OP, SPLIT_BASE + CALL_OP]
    .forEach(function (one) {
      world.must(k.applications.updateApplication(w.agent.client, {
        mode: 'add', attribute: 'oauthDelegatedPermission', value: one,
        actor: 'the-admin' }), 'the permission ' + one);
    });
  namedRule(t, w);
  const plain = 'client-person-' + w.agent.id;
  world.application(k, plain);
  const base = 'https://' + HOST + require('../common/realms').currentPrefix();
  const subjectToken = await oauth2.accessTokenAsync(base, {
    client_id: plain, username: w.owner.name,
    scope: TOOL_SCOPE, audience: [MCP] });
  const ok = await nameExchange(server, w, subjectToken, [MCP], 'nm-ok');
  log.info('H. the approved token: ' + JSON.stringify(ok.got.claims));
  forTheTool(t, 'exchange', ok.got, ok.detail);
  // With no audience, the exchange's own refusal of a request that names
  // none comes first, before anybody is asked; the rule above refuses it
  // too.
  const bare = (await nameExchange(server, w, subjectToken, [],
    'nm-none')).got;
  t.check(bare.status === HttpStatus.BAD_REQUEST &&
    bare.code === 'STS-AGENT-0109' && !bare.json.access_token,
  'H. exchange, no audience: refused (STS-AGENT-0109)', brief(bare));
  // Each subject token is for the audiences asked, so the exchange's own
  // check of its audience passes and the approval's is the one asked.
  const rows = [['several audiences', [MCP, MCP_LOOK], 'openid'],
    ['an address nobody answers to', [NOBODY], 'openid'],
    ['an application whose rules do not name it', [MCP_LOOK],
      'openid ' + MCP_LOOK + 'call']];
  for (const row of rows) {
    const subject = await oauth2.accessTokenAsync(base, {
      client_id: plain, username: w.owner.name, scope: row[2],
      audience: row[1] });
    const got = (await nameExchange(server, w, subject, row[1],
      'nm-' + rows.indexOf(row), row[2])).got;
    log.info('H. ' + row[0] + ': ' + brief(got));
    nameRefused(t, 'exchange, ' + row[0], got);
  }
  await namedCiba(t, k, server, w);
  log.debug('Leaving namedTool().');
}

// H over CIBA.
async function namedCiba(t, k, server, w) {
  log.debug('Entering namedCiba().');
  const config = require('../common/config');
  config.setOverride('oauth2.ciba', 'true');
  try {
    const secret = 'secret-' + w.agent.id;
    polling(t, k, w, secret);
    const detail = { type: 'agent_transaction', transaction_id: 'nm-cb-' +
      w.agent.id, actions: [CALL_OP], identifier: TOOL, payee: 'Acme Ltd',
    amount: '10.00', currency: 'USD' };
    const started = await call(server, 'backchannelAuthentication',
      '/oauth2/bc-authorize', pairsOf({ client_id: w.agent.client,
        client_secret: secret, scope: TOOL_SCOPE,
        login_hint: w.owner.name,
        authorization_details: JSON.stringify([detail]) }, [MCP]));
    t.check(!!started.json.auth_req_id,
      'fixture: H. CIBA: the approval is asked for', brief(started) + ' ' +
      JSON.stringify(started.json));
    await approveFor(w);
    const got = await call(server, 'tokenGrant', '/oauth2/token', {
      grant_type: CIBA, client_id: w.agent.client, client_secret: secret,
      auth_req_id: String(started.json.auth_req_id || '') });
    log.info('H. the CIBA token: ' + JSON.stringify(got.claims));
    forTheTool(t, 'CIBA', got, detail);
    const elsewhere = await call(server, 'backchannelAuthentication',
      '/oauth2/bc-authorize', pairsOf({ client_id: w.agent.client,
        client_secret: secret, scope: 'openid ' + MCP_LOOK + 'call',
        login_hint: w.owner.name,
        authorization_details: JSON.stringify([Object.assign({}, detail,
          { transaction_id: 'nm-cb2-' + w.agent.id })]) }, [MCP_LOOK]));
    log.info('H. CIBA elsewhere: ' + brief(elsewhere));
    nameRefused(t, 'CIBA, an application whose rules do not name it',
      elsewhere);
    await splitBase(t, server, w, secret, detail);
  } finally {
    config.clearOverride('oauth2.ciba');
  }
  log.debug('Leaving namedCiba().');
}

// H: an approval for the tool at an application whose permission base is
// another address than its own: the permission by its whole identifier is
// not kept, so the token the person approved is issued without it, with
// the read-classed `list`.
async function splitBase(t, server, w, secret, detail) {
  log.debug('Entering splitBase().');
  const one = Object.assign({}, detail, { transaction_id: 'nm-sp-' +
    w.agent.id });
  const started = await call(server, 'backchannelAuthentication',
    '/oauth2/bc-authorize', pairsOf({ client_id: w.agent.client,
      client_secret: secret, scope: 'openid list ' + SPLIT_BASE + CALL_OP,
      login_hint: w.owner.name,
      authorization_details: JSON.stringify([one]) }, [MCP_SPLIT]));
  log.info('H. split, asked: ' + brief(started) + ' ' +
           JSON.stringify(started.json));
  if (started.json.auth_req_id) {
    await approveFor(w);
  }
  const got = started.json.auth_req_id ? await call(server, 'tokenGrant',
    '/oauth2/token', { grant_type: CIBA, client_id: w.agent.client,
      client_secret: secret,
      auth_req_id: String(started.json.auth_req_id) }) : started;
  log.info('H. split, the token: ' + brief(got) + ' ' +
           JSON.stringify(got.claims));
  t.check(got.status === HttpStatus.OK &&
    JSON.stringify(audiencesOf(got.claims)) === JSON.stringify([MCP_SPLIT]) &&
    scopesOf(got.claims).indexOf('list') >= 0 &&
    scopesOf(got.claims).indexOf(CALL_OP) < 0 &&
    scopesOf(got.claims).indexOf(SPLIT_BASE + CALL_OP) < 0,
  'H. CIBA, a permission base elsewhere: the approved token is issued, ' +
    'without that permission', brief(got));
  log.debug('Leaving splitBase().');
}

// I: two applications, each defining `orders.send`.
const OPS_ONE = 'https://orders-one.example/';
const OPS_TWO = 'https://orders-two.example/';
const SEND = 'orders.send';

// One exchange approved for `action`, of `scope`, for `resources`.
async function opExchange(server, w, subjectToken, scope, resources, action,
    prefix) {
  log.debug('Entering opExchange(). ' + prefix);
  const detail = { type: 'agent_transaction', transaction_id: prefix + '-' +
    w.agent.id, actions: [action], identifier: OPS_ONE + 'orders/1',
  payee: 'Acme Ltd', amount: '10.00', currency: 'USD' };
  const got = await approvedOutcome(w, function () {
    return call(server, 'tokenGrant', '/oauth2/token', pairsOf({
      grant_type: EXCHANGE, client_id: w.agent.client,
      subject_token: subjectToken, subject_token_type: ACCESS, scope: scope,
      authorization_details: JSON.stringify([detail]) }, resources));
  });
  log.debug('Leaving opExchange().');
  return { got: got, detail: detail };
}

// The token approved for `orders.send`: for the first application alone,
// with its `orders.send`.
function sendKept(t, what, got, detail) {
  log.debug('Entering sendKept().');
  const scopes = scopesOf(got.claims);
  t.check(got.status === HttpStatus.OK &&
    JSON.stringify(audiencesOf(got.claims)) === JSON.stringify([OPS_ONE]) &&
    (scopes.indexOf(SEND) >= 0 || scopes.indexOf(OPS_ONE + SEND) >= 0) &&
    scopes.indexOf(OPS_TWO + SEND) < 0 &&
    JSON.stringify(got.claims.authorization_details) ===
      JSON.stringify([detail]),
  'I. ' + what + ': approved for `orders.send`, its permission at the ' +
    'transaction\'s service is kept, and no other application\'s',
  brief(got) + ' ' + JSON.stringify(got.claims.aud));
  log.debug('Leaving sendKept().');
}

async function namedOperation(t, k, server) {
  log.debug('Entering namedOperation().');
  const oauth2 = require('../oauth-oidc/oauth2');
  [[OPS_ONE, 'orders-one-api'], [OPS_TWO, 'orders-two-api']]
    .forEach(function (one) {
      world.must(k.applications.createApplication({
        identifier: one[1], kind: 'oauth2-client', name: one[1],
        protocols: ['oauth2'], fields: { oauthClientId: [one[1]],
          oauthAudience: [one[0]], oauthPermissionBaseUri: one[0],
          oauthPermission: [SEND + '|Send'] } }),
      'the application at ' + one[0]);
    });
  const w = world.ready(k, { operations: ['read', SEND, 'send'],
    approval: 'ciba', scopes: ['openid', OPS_ONE + SEND, OPS_TWO + SEND],
    audiences: [OPS_ONE, OPS_TWO, PAY], resources: [OPS_ONE, OPS_TWO, PAY] });
  [OPS_ONE, OPS_TWO].forEach(function (at) {
    world.must(k.applications.updateApplication(w.agent.client, {
      mode: 'add', attribute: 'oauthDelegatedPermission', value: at + SEND,
      actor: 'the-admin' }), 'the permission at ' + at);
  });
  const relationship = require('../common/agent_delegations')
    .liveById(w.relationship).relationship;
  const S = oauth2.OAuth2Server;
  const resource = OPS_ONE + 'orders/1';
  const asked = ['openid', OPS_ONE + SEND, OPS_TWO + SEND];
  const kept = [S.transactionScopes(asked, SEND, resource, relationship,
    [OPS_ONE]), S.transactionScopes(asked, 'send', resource, relationship,
    [OPS_ONE])];
  t.check(JSON.stringify(kept) === JSON.stringify(['openid ' + OPS_ONE + SEND,
    'openid']),
  'I. a permission is the operation of its own name: approved for it, the ' +
    'transaction\'s service\'s is kept; approved for `send`, none is',
  JSON.stringify(kept));
  const plain = 'client-person-' + w.agent.id;
  world.application(k, plain);
  const base = 'https://' + HOST + require('../common/realms').currentPrefix();
  const subjectToken = await oauth2.accessTokenAsync(base, {
    client_id: plain, username: w.owner.name,
    scope: 'openid ' + OPS_ONE + SEND, audience: [OPS_ONE] });
  const scope = 'openid ' + OPS_ONE + SEND;
  const first = await opExchange(server, w, subjectToken, scope, [OPS_ONE],
    SEND, 'op');
  log.info('I. the approved token: ' + JSON.stringify(first.got.claims));
  sendKept(t, 'exchange', first.got, first.detail);
  const carried = await call(server, 'tokenGrant', '/oauth2/token',
    pairsOf({ grant_type: EXCHANGE, client_id: w.agent.client,
      subject_token: first.got.json.access_token,
      subject_token_type: ACCESS, scope: OPS_ONE + SEND }, [OPS_ONE]));
  log.info('I. the carried token: ' + JSON.stringify(carried.claims));
  sendKept(t, 'carried exchange', carried, first.detail);
  // Both applications', asked together: the other's is dropped.
  const both = await oauth2.accessTokenAsync(base, {
    client_id: plain, username: w.owner.name,
    scope: 'openid ' + OPS_ONE + SEND + ' ' + OPS_TWO + SEND,
    audience: [OPS_ONE, OPS_TWO] });
  const two = await opExchange(server, w, both, 'openid ' + OPS_ONE + SEND +
    ' ' + OPS_TWO + SEND, [OPS_ONE, OPS_TWO], SEND, 'op-two');
  log.info('I. asked for both: ' + JSON.stringify(two.got.claims));
  sendKept(t, 'exchange for both applications', two.got, two.detail);
  // Approved for `send`, which is another operation.
  const other = await opExchange(server, w, subjectToken, scope, [OPS_ONE],
    'send', 'op-send');
  log.info('I. approved for send: ' + brief(other.got));
  t.check(!holdsSend(other.got.claims),
    'I. exchange: approved for `send`, the token holds no `orders.send`',
    brief(other.got));
  await opCiba(t, k, server, w, scope);
  log.debug('Leaving namedOperation().');
}

function holdsSend(claims) {
  log.debug('Entering holdsSend().');
  const scopes = scopesOf(claims);
  log.debug('Leaving holdsSend().');
  return scopes.indexOf(SEND) >= 0 || scopes.indexOf(OPS_ONE + SEND) >= 0 ||
    scopes.indexOf(OPS_TWO + SEND) >= 0;
}

// I over CIBA.
async function opCiba(t, k, server, w, scope) {
  log.debug('Entering opCiba().');
  const config = require('../common/config');
  config.setOverride('oauth2.ciba', 'true');
  try {
    const secret = 'secret-' + w.agent.id;
    polling(t, k, w, secret);
    const detail = { type: 'agent_transaction', transaction_id: 'op-cb-' +
      w.agent.id, actions: [SEND], identifier: OPS_ONE + 'orders/1',
    payee: 'Acme Ltd', amount: '10.00', currency: 'USD' };
    const started = await call(server, 'backchannelAuthentication',
      '/oauth2/bc-authorize', pairsOf({ client_id: w.agent.client,
        client_secret: secret, scope: scope, login_hint: w.owner.name,
        authorization_details: JSON.stringify([detail]) }, [OPS_ONE]));
    t.check(!!started.json.auth_req_id,
      'fixture: I. CIBA: the approval is asked for', brief(started) + ' ' +
      JSON.stringify(started.json));
    await approveFor(w);
    const got = await call(server, 'tokenGrant', '/oauth2/token', {
      grant_type: CIBA, client_id: w.agent.client, client_secret: secret,
      auth_req_id: String(started.json.auth_req_id || '') });
    log.info('I. the CIBA token: ' + JSON.stringify(got.claims));
    sendKept(t, 'CIBA', got, detail);
  } finally {
    config.clearOverride('oauth2.ciba');
  }
  log.debug('Leaving opCiba().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  under(t);
  await world.inRealm(k, 'approved-token', async function () {
    const set = require('../common/config').setOverride(
      'agents.operationClasses', CLASSES);
    t.check(!!set && set.ok !== false, 'fixture: the classes are set',
            JSON.stringify(set));
    // The service the tokens are addressed to, registered ahead of time.
    world.must(k.applications.createApplication({
      identifier: 'payroll-api', kind: 'oauth2-client', name: 'payroll-api',
      fields: { oauthClientId: ['payroll-api'], oauthAudience: [PAY] } }),
    'the resource');
    const server = serverOf();
    const first = await exchangeDoor(t, k, server);
    await repeats(t, k, server, first);
    await cibaDoor(t, k, server);
    await approvedScopeOnly(t, k, server);
    unreadClasses(t, first.w);
  });
  await world.inRealm(k, 'approved-two', async function () {
    const set = require('../common/config').setOverride(
      'agents.operationClasses', CLASSES + ',read-thing=read');
    t.check(!!set && set.ok !== false, 'fixture: E. the classes are set',
            JSON.stringify(set));
    await twoServices(t, k, serverOf());
  });
  await world.inRealm(k, 'approved-base', async function () {
    const set = require('../common/config').setOverride(
      'agents.operationClasses', CLASSES + ',read-thing=read');
    t.check(!!set && set.ok !== false, 'fixture: F. the classes are set',
            JSON.stringify(set));
    await baseElsewhere(t, k, serverOf());
    deepResources(t, k);
  });
  await world.inRealm(k, 'approved-name', async function () {
    const set = require('../common/config').setOverride(
      'agents.operationClasses', CLASSES + ',read-thing=read,call=read');
    t.check(!!set && set.ok !== false, 'fixture: H. the classes are set',
            JSON.stringify(set));
    await namedTool(t, k, serverOf());
  });
  await world.inRealm(k, 'approved-op', async function () {
    const set = require('../common/config').setOverride(
      'agents.operationClasses', CLASSES + ',orders.send=reversible,' +
      'send=reversible');
    t.check(!!set && set.ok !== false, 'fixture: I. the classes are set',
            JSON.stringify(set));
    await namedOperation(t, k, serverOf());
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_exchange_approved_token',
  describe: 'at the token endpoint, a token issued on an approval carries ' +
            'only its transaction, and a repeat of its exchange is the same ' +
            'token (#3028)',
  run: require('./tools/operation_classes').during('read=read', run)
};

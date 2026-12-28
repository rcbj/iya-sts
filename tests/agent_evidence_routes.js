// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_routes.js
//
// ===========================================================================
// THE WORKLOAD-EVIDENCE LINK'S TWO DOORS (#3028, section 18), in process:
// `/admin-api/agent-evidence/offer`, and the page a person answers on,
// `/account-api/agent-evidence`.
//
// The register, the directory, the roster and the link are the real modules.
// `mail.send()` keeps what it was handed, because this process has no relay.
//
//  1. Who may offer: admin:write, or the agent's owner or operator. No
//     Authorization header is development's open API.
//  2. What the offer refuses, and that no answer carries the token.
//  3. There is no operation that gives a token back or takes an answer.
//  4. The page: the person is the access token's subject. The GET shows the
//     link's agent and spends nothing; the POST records what they wrote,
//     once. A refusal carries the view it is drawn from.
//  5. A register that cannot be read is a refusal at both doors.
//  6. The page as the browser draws it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const errorCodes = require('../common/error_codes');
const agents = require('../common/agents');
const HttpStatus = require('../common/http_status');
const api = require('../mgmt-api/agent_evidence_api');
const portal = require('../portal/portal_agent_evidence');
const page = require('../portal/web_agent_evidence');
const mail = require('../common/mail');
const realms = require('../common/realms');
const { gated } = require('./tools/agent_callers');

const log = require('bunyan').createLogger({
  name: 'agent-evidence-routes',
  level: process.env.LOG_LEVEL || 'info'
});

// Another realm, which there is: a caller of one there is not cannot be read.
const ELSEWHERE = 'aer' + process.pid;

const OFFER = '/admin-api/agent-evidence/offer';
const PAGE = '/account-api/agent-evidence';

const NEEDS_WRITE = 'This operation needs admin:write.';
const WRITE_CODE = 'STS-AGENT-0071';
const MAILBOX = 'ada-evidence@example.test';
const DIGEST = nodeCrypto.createHash('sha256')
  .update('workload-evidence-door', 'utf8').digest('hex');

const sent = [];

// Made by `people()`, before a case runs.
const made = {
  owner: '', operator: '', sponsor: '', stranger: '', agent: '',
  credential: ''
};

function codeOf(res) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(res);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(text) {
  log.debug('Entering clean().');
  const ok = String(text || '').indexOf('STS-') < 0;
  log.debug('Leaving clean().');
  return ok;
}

function response() {
  log.debug('Entering response().');
  const res = {
    locals: {},
    statusCode: 0,
    body: '',
    headers: {},
    status: function (n) {
      res.statusCode = n;
      return res;
    },
    type: function () {
      return res;
    },
    set: function (name, value) {
      res.headers[String(name).toLowerCase()] = value;
      return res;
    },
    send: function (text) {
      res.body = text;
      return res;
    }
  };
  log.debug('Leaving response().');
  return res;
}

function asCaller(name, scopes, more) {
  log.debug('Entering asCaller().');
  const res = response();
  res.locals.apiCaller = gated(Object.assign({ name: name, kind: 'person',
    realm: 'default', scopes: scopes }, more || {}));
  log.debug('Leaving asCaller().');
  return res;
}

function jsonOf(res) {
  log.debug('Entering jsonOf().');
  let parsed = null;
  try {
    parsed = JSON.parse(res.body || '');
  } catch (e) {
    // An empty or broken body is a failed answer, not a thrown test.
    log.debug('Caught in jsonOf(): ' + ((e && e.message) || e));
    parsed = null;
  }
  log.debug('Leaving jsonOf().');
  return parsed;
}

function sentence(body) {
  log.debug('Entering sentence().');
  const errors = body && body.errors;
  const text = errors && errors.length === 1 ? errors[0] : '';
  log.debug('Leaving sentence().');
  return text;
}

function uncached(res) {
  log.debug('Entering uncached().');
  const value = res.headers && res.headers['cache-control'];
  log.debug('Leaving uncached().');
  return value === 'no-store';
}

function handler(method, path) {
  log.debug('Entering handler().');
  const routes = api.ROUTES || [];
  let found = null;
  routes.forEach(function (row) {
    if (row && row.method === method && row.path === path &&
        typeof row.handler === 'function') {
      found = row.handler;
    }
  });
  log.debug('Leaving handler().');
  return found;
}

function minted(scope) {
  log.debug('Entering minted().');
  let token = '';
  try {
    const oauth2 = require('../oauth-oidc/oauth2');
    token = String(oauth2.accessToken('https://agents.example', {
      client_id: 'sts-api-client',
      sub: 'sts-api-client',
      grant: 'client_credentials',
      scope: scope
    }) || '');
  } catch (e) {
    // No token is a failed precondition. It is not the open API.
    log.debug('Caught in minted(): ' + ((e && e.message) || e));
    token = '';
  }
  log.debug('Leaving minted().');
  return token;
}

function scopeList(t) {
  log.debug('Entering scopeList().');
  const stranger = asCaller(made.stranger, ['admin:read']);
  const writer = asCaller(made.stranger, ['admin:write']);
  const work = post(OFFER, fields({
    addresseeRole: 'operator'
  }), stranger).then(function () {
    const body = jsonOf(stranger);
    t.check(stranger.statusCode === HttpStatus.FORBIDDEN && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(stranger) === WRITE_CODE && clean(stranger.body) &&
      uncached(stranger),
      'a scope list without admin:write is 403 for a stranger',
      'status=' + stranger.statusCode);
    return post(OFFER, fields(), writer);
  }).then(function () {
    const body = jsonOf(writer);
    t.check(writer.statusCode !== HttpStatus.FORBIDDEN &&
      writer.statusCode === HttpStatus.OK &&
      body && body.ok === true && clean(writer.body) &&
      uncached(writer),
      'admin:write offers the link',
      'status=' + writer.statusCode);
    log.debug('Leaving scopeList().');
  });
  log.debug('Leaving scopeList(). Pending.');
  return work;
}

function bearer(t) {
  log.debug('Entering bearer().');
  const weak = minted('admin:read');
  const parts = weak.split('.').length;
  t.check(parts === 3,
    'a token without admin:write was minted',
    'parts=' + parts);
  if (parts !== 3) {
    log.debug('Leaving bearer(). Not a token.');
    return Promise.resolve();
  }
  const read = response();
  const garbage = response();
  const work = post(OFFER, fields(), read, {
    authorization: 'Bearer ' + weak
  }).then(function () {
    const body = jsonOf(read);
    t.check(read.statusCode === HttpStatus.FORBIDDEN && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(read) === WRITE_CODE && clean(read.body) &&
      uncached(read),
      'a bearer token without admin:write is 403',
      'status=' + read.statusCode);
    return post(OFFER, fields(), garbage, {
      authorization: 'Bearer not-a-token'
    });
  }).then(function () {
    const body = jsonOf(garbage);
    t.check(garbage.statusCode === HttpStatus.FORBIDDEN && body &&
      body.ok === false && sentence(body) === NEEDS_WRITE &&
      codeOf(garbage) === WRITE_CODE && clean(garbage.body) &&
      uncached(garbage),
      'a bearer token that does not verify is 403',
      'status=' + garbage.statusCode);
    log.debug('Leaving bearer().');
  });
  log.debug('Leaving bearer(). Pending.');
  return work;
}

function userOf(ldap, name, given) {
  log.debug('Entering userOf().');
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: given,
    sn: 'Evidence',
    mail: name + '@example.test',
    cn: given + ' Evidence'
  } });
  log.debug('Leaving userOf().');
  return made;
}

function fields(over) {
  log.debug('Entering fields().');
  log.debug('Leaving fields().');
  return Object.assign({ agentId: made.agent, addresseeDn: made.owner },
    over || {});
}

function post(path, payload, res, headers) {
  log.debug('Entering post().');
  const fn = handler('POST', path);
  if (typeof fn !== 'function') {
    log.debug('Leaving post(). No handler.');
    return Promise.resolve();
  }
  const sent = Object.assign({
    'content-type': 'application/json'
  }, headers || {});
  let work = null;
  try {
    work = fn({
      headers: sent,
      body: JSON.stringify(payload || {})
    }, res);
  } catch (e) {
    // A throw is not an answer. The assertion reads the empty body.
    log.debug('Caught in post(): ' + ((e && e.message) || e));
    log.debug('Leaving post(). Threw.');
    return Promise.resolve();
  }
  log.debug('Leaving post().');
  return Promise.resolve(work);
}

function people(t) {
  log.debug('Entering people().');
  const ldap = require('../ldap/ldap_server');
  const stamp = nodeCrypto.randomBytes(3).toString('hex');
  ['owner', 'sponsor', 'operator', 'stranger'].forEach(function (what) {
    made[what] = 'ev-' + what + '-' + stamp;
    const created = userOf(ldap, made[what], what);
    t.check(!!created && created.ok !== false,
      'the ' + what + ' exists', JSON.stringify(created &&
        created.errors));
  });
  const created = agents.act('create', {
    owner: made.owner,
    sponsor: made.sponsor,
    operators: [made.operator],
    purpose: 'evidence door ' + stamp
  }, 'the-admin');
  made.agent = String((created && created.agent && created.agent.id) ||
    '');
  agents.act('activate', { id: made.agent }, 'the-admin');
  const bound = agents.act('issueCredential', { id: made.agent,
    kind: 'spiffe', ref: 'spiffe://example.test/' + made.agent },
  'the-admin');
  made.credential = String((((bound.agent || {}).credentials ||
    [])[0] || {}).id || '');
  t.check(!!made.agent && !!made.credential,
    'the agent is registered, with a SPIFFE credential',
    JSON.stringify([created && created.errors, bound && bound.errors]));
  log.debug('Leaving people().');
  return !!made.agent && !!made.credential;
}

async function holders(t) {
  log.debug('Entering holders().');
  for (const what of ['owner', 'operator']) {
    const res = asCaller(made[what], ['owner:write']);
    await post(OFFER, fields(), res);
    const body = jsonOf(res);
    t.check(res.statusCode === HttpStatus.OK && body && body.ok === true &&
      clean(res.body) && uncached(res),
      'the ' + what + ' offers without admin:write',
      'status=' + res.statusCode);
  }
  const barred = [
    ['the sponsor', asCaller(made.sponsor, ['owner:write'])],
    ['the owner\'s name in another realm', asCaller(made.owner,
      ['owner:write'], { realm: ELSEWHERE })],
    ['an application with the owner\'s name', asCaller(made.owner,
      ['owner:write'], { kind: 'application' })]
  ];
  for (const [who, res] of barred) {
    await post(OFFER, fields(), res);
    const body = jsonOf(res);
    t.check(res.statusCode === HttpStatus.FORBIDDEN && body &&
      body.ok === false &&
      sentence(body) === NEEDS_WRITE && codeOf(res) === WRITE_CODE &&
      clean(res.body) && uncached(res),
      who + ' is not an owner or an operator',
      'status=' + res.statusCode);
  }
  log.debug('Leaving holders().');
}

// No Authorization header is development's open API.
async function opened(t) {
  log.debug('Entering opened().');
  const res = response();
  await post(OFFER, fields(), res);
  t.equal(res.statusCode, HttpStatus.OK,
    '1. a request with no token offers one');
  log.debug('Leaving opened().');
}

function lastToken() {
  log.debug('Entering lastToken().');
  const link = sent.length ? sent[sent.length - 1].links.link : '';
  log.debug('Leaving lastToken().');
  return decodeURIComponent(link.slice(link.indexOf('#token=') + 7));
}

async function refusals(t) {
  log.debug('Entering refusals().');
  const cases = [
    ['an address', { address: MAILBOX }, 'STS-AGENT-0264'],
    ['a digest', { digest: DIGEST }, 'STS-AGENT-0530'],
    ['a text', { text: 'said for them' }, 'STS-AGENT-0530'],
    ['a stranger the body calls an owner',
      { addresseeDn: made.stranger, addresseeRole: 'owner' },
      'STS-AGENT-0263'],
    ['the sponsor the body calls an operator',
      { addresseeDn: made.sponsor, addresseeRole: 'operator' },
      'STS-AGENT-0263'],
    ['an addressee the directory does not hold',
      { addresseeDn: 'ev-nobody' }, 'STS-AGENT-0312'],
    ['an agent the register does not hold',
      { agentId: 'no-such-agent' }, 'STS-AGENT-0005']
  ];
  const mailed = sent.length;
  for (const [what, over, code] of cases) {
    const res = asCaller(made.stranger, ['admin:write']);
    await post(OFFER, fields(over), res);
    const body = jsonOf(res);
    t.check(res.statusCode === HttpStatus.BAD_REQUEST && body &&
      body.ok === false &&
      codeOf(res) === code && clean(res.body) && uncached(res) &&
      res.body.indexOf(MAILBOX) < 0,
    '2. ' + what + ' is refused',
    'status=' + res.statusCode + ' code=' + codeOf(res));
  }
  t.equal(sent.length, mailed, '2. and nothing was mailed');
  const res = asCaller(made.stranger, ['admin:write']);
  await post(OFFER, fields(), res);
  t.check(res.statusCode === HttpStatus.OK && sent.length === mailed + 1 &&
    Object.keys(jsonOf(res)).sort().join() === 'expiresAt,offerId,ok' &&
    res.body.indexOf(lastToken()) < 0,
  '2. an offer answers its id and its expiry, and not the token', res.body);
  t.equal(api.ROUTES.map(function (row) {
    return row.path;
  }).join(), OFFER, '3. the offer is the only operation here');
  log.debug('Leaving refusals().');
}

// `/account-api`'s own operations, over answer helpers that keep the answer.
function door() {
  log.debug('Entering door().');
  let last = null;
  const operations = portal.accountOperations({
    BASE: '/account-api', PORTAL: '/portal', errorCodes: errorCodes,
    translatorFor: function () {
      return { text: function (key) {
        return key;
      } };
    },
    json: function (_res, status, body) {
      last = { status: status, body: body, code: '' };
      return body;
    },
    refuse: function (_res, status, code, errors, extra) {
      last = { status: status, code: code, body: Object.assign({ ok: false,
        errors: [].concat(errors) }, extra || {}) };
      return last.body;
    }
  });
  const ask = async function (who, method, given) {
    log.debug('Entering ask(). ' + method);
    const op = operations.filter(function (one) {
      return one.method === method && one.path === PAGE &&
        one.access === 'person';
    })[0];
    const read = method === 'POST' ? op.body.safeParse(given || {}) :
      { success: true, data: {} };
    last = { status: HttpStatus.BAD_REQUEST, body: null, code: 'the model' };
    if (read.success) {
      await op.handler({ headers: method === 'GET' && given ?
        { 'x-link-token': given } : {} }, {},
      { username: who, realm: 'default' }, { query: {}, body: read.data });
    }
    log.debug('Leaving ask(). ' + last.status);
    return last;
  };
  log.debug('Leaving door().');
  return ask;
}

function answerOf(token, extra) {
  log.debug('Entering answerOf().');
  log.debug('Leaving answerOf().');
  return Object.assign({ token: token, credential: made.credential,
    text: 'evidence ' + nodeCrypto.randomBytes(8).toString('hex'),
    expiresInDays: 30 }, extra || {});
}

async function answering(t, ask) {
  log.debug('Entering answering().');
  await post(OFFER, fields(), asCaller(made.stranger, ['admin:write']));
  const token = lastToken();
  const shown = await ask(made.owner, 'GET', token);
  t.check(shown.status === HttpStatus.OK && shown.body.agent === made.agent &&
    shown.body.credentials.length === 1 && shown.body.token === token,
  '4. the page says what the link asks for', JSON.stringify(shown));
  const bare = await ask(made.owner, 'GET', '');
  t.check(bare.status === HttpStatus.OK && !!bare.body.refused &&
    Object.keys(bare.body).sort().join() === 'kind,refused',
  '4. opened without its link, the page says so and names no agent',
  JSON.stringify(bare));
  const barred = [
    ['a guess', made.owner, 'guess', HttpStatus.BAD_REQUEST, 'STS-AGENT-0268'],
    ['somebody else', made.stranger, token, HttpStatus.FORBIDDEN,
      'STS-AGENT-0270'],
    ['nobody', '', token, HttpStatus.FORBIDDEN, 'STS-AGENT-0270']
  ];
  for (const [what, who, given, status, code] of barred) {
    const said = await ask(who, 'GET', given);
    t.check(said.status === status && said.code === code &&
      said.body.view.refused === said.body.errors[0] &&
      !said.body.view.agent, '4. ' + what + ' is refused, and the page ' +
      'says so', JSON.stringify(said));
  }
  t.equal((await ask(made.stranger, 'POST', answerOf(token))).code,
    'STS-AGENT-0270', '4. the caller is the person, whoever has the link');
  for (const extra of [{ expiresInDays: 0 }, { expiresInDays: 366 },
    { text: '' }]) {
    t.equal((await ask(made.owner, 'POST', answerOf(token, extra))).status,
      HttpStatus.BAD_REQUEST,
      '4. ' + Object.keys(extra)[0] + ' has its bounds');
  }
  const text = 'our own build ' + made.agent;
  const done = await ask(made.owner, 'POST', answerOf(token,
    { text: text, expiresInDays: 7 }));
  const held = agents.list({ agent: made.agent }).agent.attestations;
  const days = held.length ?
    (Date.parse(held[0].expiresAt) - Date.now()) / 86400000 : 0;
  t.check(done.status === HttpStatus.OK && done.body.view.submitted === true &&
    held.length === 1 && held[0].digest === nodeCrypto.createHash('sha256')
      .update(text, 'utf8').digest('hex') && days > 6.9 && days <= 7 &&
    JSON.stringify(done).indexOf(text) < 0,
  '4. what the person wrote is recorded as its digest',
  JSON.stringify([done, held]));
  const again = await ask(made.owner, 'POST', answerOf(token));
  t.check(again.status === HttpStatus.BAD_REQUEST &&
    again.code === 'STS-AGENT-0272',
    '4. once', JSON.stringify(again));
  log.debug('Leaving answering().');
}

async function unreadable(t, ask) {
  log.debug('Entering unreadable().');
  await post(OFFER, fields(), asCaller(made.stranger, ['admin:write']));
  const token = lastToken();
  const broken = function () {
    throw new Error('the register is not there');
  };
  const link = new portal.PortalAgentEvidence(Object.assign(
    portal.PortalAgentEvidence.defaultDeps(), { links: broken }));
  let said = null;
  const rows = link.accountOperations({ BASE: '/account-api',
    PORTAL: '/portal', refuse: function (_res, status, code) {
      said = { status: status, code: code };
    } });
  await rows[1].handler({ headers: {} }, {}, { username: made.owner },
    { body: answerOf(token) });
  t.check(said && said.status === HttpStatus.SERVICE_UNAVAILABLE &&
    said.code === 'STS-AGENT-0273',
    '5. the page refuses when the link cannot be read',
    JSON.stringify(said));
  const Api = api.AgentEvidenceApi;
  const offering = new Api(Object.assign(Api.defaultDeps(),
    { loadMail: broken }));
  const res = asCaller(made.owner, ['admin:write']);
  await offering.offer({ headers: { 'content-type': 'application/json' },
    body: JSON.stringify(fields()) }, res);
  t.check(res.statusCode === HttpStatus.SERVICE_UNAVAILABLE &&
    codeOf(res) === 'STS-AGENT-0273' &&
    clean(res.body), '5. and so does the offer', res.body);
  t.equal((await ask(made.owner, 'GET', token)).status, HttpStatus.OK,
    '5. and the link is still there');
  log.debug('Leaving unreadable().');
}

function drawn(t) {
  log.debug('Entering drawn().');
  const ctx = { t: { html: function (key) {
    return '[' + key + ']';
  } } };
  const form = page.PAGES[0].render({ kind: 'evidence', agent: made.agent,
    agentName: '<b>', credentials: [{ id: 'c1', ref: 'spiffe://a/"b' }],
    token: 'the-token' }, ctx);
  t.check(form.indexOf('name="token" value="the-token"') > 0 &&
    form.indexOf('action="/portal/agent-evidence"') > 0 &&
    form.indexOf('<b>') < 0 && form.indexOf('a/"b') < 0 &&
    page.PAGES[0].linkToken === true,
  '6. the form carries the token, and what it draws is escaped', form);
  const no = page.PAGES[0].render({ kind: 'evidence', refused: 'No <i>.' },
    ctx);
  t.check(no.indexOf('No &lt;i&gt;.') > 0 && no.indexOf('<form') < 0,
    '6. a refusal is drawn, and no form', no);
  t.check(page.PAGES[0].render({ kind: 'evidence', submitted: true }, ctx)
    .indexOf('<form') < 0, '6. nor after it is recorded');
  log.debug('Leaving drawn().');
}

async function body(t) {
  log.debug('Entering body().');
  if (typeof handler('POST', OFFER) !== 'function' || !people(t)) {
    t.check(false, 'the offer answers on its path, about an agent');
    log.debug('Leaving body(). Nobody.');
    return;
  }
  const send = mail.send;
  mail.send = function (req) {
    sent.push(req);
    return { ok: true };
  };
  try {
    await opened(t);
    await scopeList(t);
    await bearer(t);
    await holders(t);
    await refusals(t);
    const ask = door();
    await answering(t, ask);
    await unreadable(t, ask);
    drawn(t);
    t.check(sent.length > 0 && sent.every(function (req) {
      return !!req.username && req.username.indexOf('@') < 0 &&
        !Object.prototype.hasOwnProperty.call(req, 'to');
    }), 'each link is mailed to a username, never to an address',
    'sent=' + sent.length);
  } finally {
    mail.send = send;
  }
  log.debug('Leaving body().');
}

async function run(t) {
  log.debug('Entering run().');
  const made = realms.create({ id: ELSEWHERE, name: ELSEWHERE });
  t.check(made.ok === true, 'fixture: another realm',
    JSON.stringify(made.errors));
  try {
    await body(t);
  } finally {
    realms.remove(ELSEWHERE);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent-evidence-routes',
  describe: 'the workload-evidence link\'s doors (#3028): who offers one, ' +
    'and the page a person answers on',
  run: run
};

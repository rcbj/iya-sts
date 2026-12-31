// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_lab.js
//
// ===========================================================================
// THE COMPANION'S AGENT LAB (#3028, section 11), against a stand-in realm.
//
// The lab itself is the real one, on a socket. The realm is a small server
// here that signs tokens and answers AuthZEN as each case tells it to, which
// is how the cases the real realm does not produce are held: an answer that
// is not a decision, a token with no expiry, two requests at one instant.
// `tests/protocol/sts_agent_mcp.js` holds the lab against the service.
//
// 1. `_setup` answers public keys, keeps them, refuses an incomplete or
//    ambiguous one and any origin but the configured, and leaves the last
//    setup in force when it refuses.
// 2. Each client authenticates with an assertion of its own key, made for the
//    realm, short and used once.
// 3. The gateway asks about the caller the token names, never about what the
//    request says; anything but a plain yes is a no; it remembers none.
// 4. The tool's checks: signature, issuer, expiry, audience, an agent's
//    token, scope, operation, what was approved, and once only, of eight at
//    once too. `Txn-Token` reaches a check that was added to the tool, and
//    has to be of the access token's delegation or of one above it.
// 5. The scripts: all seven play, a waiting run goes on once, and only by its
//    own agent.
// 6. MCP's shape, the external check, the model's answer.
// 7. Two labs do not see each other. The number of labs, runs and call rows
//    is bounded.
// 8. A token that nobody could look at is not refused as a bad one.
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const http = require('http');
const HttpStatus = require('../common/http_status');
const { AgentLab } = require('../companion/agent_lab');
const { AgentRunner } = require('../companion/agent_runner');
const CompanionProperties = require('../companion/properties');

const log = require('bunyan').createLogger({ name: 'agent_lab',
  level: process.env.LOG_LEVEL || 'info' });

const GATEWAY = 'https://gateway.example';
const EDGE = 'urn:uuid:11111111-2222-4333-8444-555555555551';
const WORKER = 'urn:uuid:11111111-2222-4333-8444-555555555552';
const TOOLS = [
  { name: 'directory.search', audience: 'https://search.example',
    scope: 'lab.search', operation: 'search' },
  { name: 'notes.read', audience: 'https://notes.example',
    scope: 'lab.read', operation: 'read', resource: 'notes' }];
const DETAIL = { type: 'agent_transaction', transaction_id: 't-1',
  actions: ['read'], identifier: 'notes',
  details: { note: 'n-1', copies: '2' } };
const ARGUMENTS = DETAIL.details;

function segment(value) {
  log.debug('Entering segment().');
  log.debug('Leaving segment().');
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

function listen(handler) {
  log.debug('Entering listen().');
  const server = http.createServer(handler);
  log.debug('Leaving listen().');
  return new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      resolve(server);
    });
  });
}

function read(req) {
  log.debug('Entering read().');
  log.debug('Leaving read().');
  return new Promise(function (resolve) {
    let text = '';
    req.on('data', function (chunk) {
      text += chunk;
    });
    req.on('end', function () {
      resolve(text);
    });
  });
}

// The stand-in realm. `answer(question)` is its AuthZEN, `issue(form, proof)`
// its token endpoint's `{ claims }` or `{ error }`; `proof` is the `DPoP`
// header.
async function realm() {
  log.debug('Entering realm().');
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                            { kid: 'k1', alg: 'ES256', use: 'sig' });
  const it = { questions: [], forms: [], ids: [], registered: {},
               secrets: {},
               introspected: [], live: true };
  it.sign = function (claims, key, typ) {
    log.debug('Entering sign().');
    const now = Math.floor(Date.now() / 1000);
    const body = segment({ alg: 'ES256', kid: 'k1', typ: typ }) + '.' + segment(
      Object.assign({ iss: it.base, sub: 'alice', iat: now, exp: now + 300,
        jti: crypto.randomUUID() }, claims));
    log.debug('Leaving sign().');
    return body + '.' + crypto.sign('sha256', Buffer.from(body),
      { key: key || pair.privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('base64url');
  };
  it.agent = function (audience, more) {
    log.debug('Entering agent().');
    log.debug('Leaving agent().');
    return it.sign(Object.assign({ aud: audience, scope: 'lab.read',
      act: { sub: WORKER }, relationshipId: 'd-1', sessionId: 's-1' },
    more || {}));
  };
  // A Transaction Token of one delegation, for the tool `notes.read`.
  it.txn = function (delegation, more) {
    log.debug('Entering txn(). ' + delegation);
    log.debug('Leaving txn().');
    return it.sign(Object.assign({ aud: it.base, scope: 'lab.read',
      txn: 't-1', req_wl: 'worker', tctx: { delegation: delegation } },
    more || {}), undefined, 'txntoken+jwt');
  };
  it.reset = function () {
    log.debug('Entering reset().');
    it.answer = function () {
      return { decision: true, context: { sts_agent: { decision_id: 'x' } } };
    };
    it.issue = function (form) {
      return { claims: { aud: form.get('resource'), scope: form.get('scope'),
        act: { sub: form.get('client_id') === 'edge' ? EDGE : WORKER,
               act: { sub: WORKER } },
        relationshipId: 'd-2', relationshipAncestors: ['d-1'],
        sessionId: 's-2' } };
    };
    log.debug('Leaving reset().');
  };
  // Whether an assertion is the client's own, for this realm. The lab
  // signs one with ES384 (#3334).
  it.client = function (form) {
    log.debug('Entering client().');
    if (form.get('client_secret')) {
      log.debug('Leaving client(). By its secret.');
      return it.secrets[form.get('client_id')] === form.get('client_secret');
    }
    const parts = String(form.get('client_assertion')).split('.');
    const claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
    const key = it.registered[form.get('client_id')];
    const ok = !!key && crypto.verify('sha384',
      Buffer.from(parts[0] + '.' + parts[1]),
      { key: crypto.createPublicKey({ key: key, format: 'jwk' }),
        dsaEncoding: 'ieee-p1363' }, Buffer.from(parts[2], 'base64url')) &&
      claims.iss === form.get('client_id') && claims.sub === claims.iss &&
      claims.aud === it.base && claims.exp - claims.iat <= 60 &&
      it.ids.indexOf(claims.jti) < 0;
    it.ids.push(claims.jti);
    log.debug('Leaving client(). ' + ok);
    return ok;
  };
  it.reset();
  it.server = await listen(async function (req, res) {
    const text = await read(req);
    let status = HttpStatus.OK;
    let out = { keys: [jwk] };
    if (/jwks$/.test(req.url) && it.keysDown) {
      status = HttpStatus.SERVICE_UNAVAILABLE;
    } else if (/openid-configuration$/.test(req.url)) {
      out = { issuer: it.base };
    } else if (/token$/.test(req.url)) {
      const form = new URLSearchParams(text);
      it.forms.push(form);
      const got = it.client(form) ? (form.get('scope') === 'authzen:evaluate'
        ? { claims: { aud: it.base + '/access/v1' } } : it.issue(form,
          req.headers.dpop))
        : { error: 'invalid_client' };
      status = got.error ? HttpStatus.BAD_REQUEST : HttpStatus.OK;
      out = got.error ? { error: got.error }
        : { access_token: got.raw || it.sign(got.claims),
            expires_in: 300 };
    } else if (/introspect$/.test(req.url)) {
      const form = new URLSearchParams(text);
      it.introspected.push(form.get('client_id'));
      out = it.client(form) ? { active: it.live } : { active: false };
    } else if (/evaluation$/.test(req.url)) {
      const question = JSON.parse(text);
      it.questions.push({ asked: question, id: req.headers['x-request-id'] });
      out = it.answer(question);
      status = out.status || HttpStatus.OK;
    }
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(typeof out === 'string' ? out : JSON.stringify(out));
  });
  it.base = 'http://127.0.0.1:' + it.server.address().port;
  log.debug('Leaving realm().');
  return it;
}

async function world() {
  log.debug('Entering world().');
  const it = { realm: await realm() };
  it.server = await listen(function (req, res) {
    it.lab.handle(req, res).catch(function (e) {
      log.debug('Caught in world(): ' + ((e && e.stack) || e));
      res.writeHead(HttpStatus.INTERNAL_SERVER_ERROR);
      res.end('{}');
    });
  });
  it.origin = 'http://127.0.0.1:' + it.server.address().port;
  // In MIT Kerberos's place.
  it.gss = { files: [], accept: async function (token, keytab) {
    log.debug('Entering accept().');
    it.gss.files.push(keytab);
    log.debug('Leaving accept().');
    return it.gss.refuses ? { ok: false, client: '', target: '',
      response: null, error: 'refused' } : { ok: true, response: null,
      client: 'alice@EXAMPLE.NET', error: '',
      target: it.gss.target || 'HTTP@old.example.com' };
  } };
  it.lab = new AgentLab({ origins: [it.realm.base], publicUrl: it.origin,
                          agentOrigins: [it.origin], gss: it.gss });
  it.at = async function (path, body, headers) {
    log.debug('Entering at(). ' + path);
    const r = await fetch(it.origin + '/agent-lab' + path,
      body === undefined ? {} : { method: 'POST', headers: headers || {},
        body: typeof body === 'string' ? body : JSON.stringify(body) });
    const text = await r.text();
    let json = {};
    try {
      json = JSON.parse(text);
    } catch (e) {
      // The page is HTML; `text` holds it.
      log.debug('Caught in at(): ' + ((e && e.message) || e));
    }
    log.debug('Leaving at(). ' + r.status);
    return { status: r.status, json: json, text: text, headers: r.headers };
  };
  it.setup = async function (more) {
    log.debug('Entering setup().');
    const r = await it.at('/_setup', Object.assign({ base: it.realm.base,
      gateway: { audience: GATEWAY, client: 'edge' },
      tools: TOOLS, agents: [{ name: 'worker', client: 'worker' },
        { name: 'helper', client: 'helper' }] }, more || {}));
    Object.assign(it.realm.registered, r.json.keys || {});
    log.debug('Leaving setup().');
    return r;
  };
  it.mcp = function (token, method, params, headers) {
    log.debug('Entering mcp(). ' + method);
    log.debug('Leaving mcp().');
    return it.at('/mcp', { jsonrpc: '2.0', id: 7, method: method,
      params: params || {} }, Object.assign(token
      ? { authorization: 'Bearer ' + token } : {}, headers || {}));
  };
  it.tool = function (token, args, name) {
    log.debug('Entering tool().');
    log.debug('Leaving tool().');
    return it.at('/tools/' + (name || 'notes.read'),
      { arguments: args || {} }, { authorization: 'Bearer ' + token });
  };
  it.run = function (body, name) {
    log.debug('Entering run().');
    log.debug('Leaving run().');
    return it.at('/agents/' + (name || 'worker') + '/run', Object.assign(
      body.run ? {} : { subjectToken: 'person', tool: 'notes.read' }, body));
  };
  log.debug('Leaving world().');
  return it;
}

async function settingUp(t, w) {
  log.debug('Entering settingUp().');
  const before = await w.at('/mcp', {});
  t.check(before.status === HttpStatus.CONFLICT,
    '1a. a lab nobody set up answers nothing', before.text);
  const one = await w.setup();
  const two = await w.setup();
  t.check(one.status === HttpStatus.OK && one.json.issuer === w.realm.base &&
    Object.keys(one.json.keys).sort().join() === 'edge,helper,worker' &&
    one.text.indexOf('"d"') < 0 &&
    JSON.stringify(two.json.keys) === JSON.stringify(one.json.keys),
    '1b. it answers each client\'s public key, and keeps them', one.text);
  let dialled = 0;
  const other = await listen(function (req, res) {
    dialled += 1;
    res.end('{}');
  });
  const wrong = [
    { base: 'http://127.0.0.1:' + other.address().port }, { base: '' },
    { base: 'file:///etc' }, { tools: [] }, { agents: [] },
    { tools: [TOOLS[0], Object.assign({}, TOOLS[1],
      { audience: TOOLS[0].audience })] },
    { tools: [Object.assign({}, TOOLS[0], { audience: GATEWAY })] },
    { tools: [Object.assign({}, TOOLS[0], { operation: '' })] },
    { tools: [Object.assign({}, TOOLS[0], { name: '../x' })] },
    { gateway: { audience: GATEWAY } }, { mode: 'open' },
    { lab: '../x' }, { caPem: 'not one' },
    { agents: Array.from({ length: CompanionProperties.LAB_NAMES },
      function (_, i) {
        return { name: 'a' + i, client: 'a' + i };
      }) }];
  const said = [];
  for (const more of wrong) {
    said.push((await w.setup(more)).status);
  }
  other.close();
  const still = await w.mcp(w.realm.agent(GATEWAY), 'tools/list');
  t.check(said.every(function (status) {
    return status === HttpStatus.BAD_REQUEST;
  }) && dialled === 0 && still.json.result.tools.length === 2,
  '1c. a wrong setup is refused, another origin is not dialled, and the ' +
    'last setup stays', said.join() + ' dialled=' + dialled + still.text);
  log.debug('Leaving settingUp().');
}

async function gateway(t, w) {
  log.debug('Entering gateway().');
  const { realm: r } = w;
  const token = r.agent(GATEWAY);
  const txn = r.txn('d-1');
  r.questions.length = 0;
  r.forms.length = 0;
  const done = await w.mcp(token, 'tools/call', { name: 'notes.read',
    arguments: { note: 'n' }, agent: EDGE, _meta: { session: 'mine' } },
  { 'txn-token': txn });
  const asked = r.questions[0].asked;
  t.check(done.json.result && done.json.id === 7 && r.questions.length === 1 &&
    asked.subject.id === WORKER && asked.action.name === 'read' &&
    asked.resource.id === 'notes' &&
    JSON.stringify(asked.context.sts_agent) ===
      '{"session":"s-1","delegation":"d-1"}',
    '3a. the realm is asked about the agent, the session and the ' +
      'delegation the token names', JSON.stringify(asked) + done.text);
  const form = r.forms[r.forms.length - 1];
  const said = done.json.result.structuredContent;
  t.check(form.get('client_id') === 'edge' &&
    form.get('subject_token') === token &&
    form.get('resource') === TOOLS[1].audience &&
    form.get('scope') === 'lab.read' && !form.get('client_secret') &&
    said.audience === TOOLS[1].audience && said.chain.join() ===
      [EDGE, WORKER].join(),
    '3b. and exchanges as itself, for that one tool', String(form));
  const calls = (await w.at('/_calls')).json.calls;
  const tool = calls[calls.length - 1];
  t.check(tool.kind === 'tool' && tool.requestId &&
    tool.requestId === r.questions[0].id && tool.bearerHash !== crypto
      .createHash('sha256').update(token).digest('hex').slice(0, 16),
    '3c. the tool gets the decision\'s id and another token',
    JSON.stringify(tool));

  // `reason` is `not-asked` where the realm said nothing that is an answer.
  const refuse = async function (what, answer, reason) {
    log.debug('Entering refuse(). ' + what);
    r.reset();
    r.answer = answer;
    const forms = r.forms.length;
    const call = await w.mcp(token, 'tools/call', { name: 'notes.read' });
    const list = await w.mcp(token, 'tools/list');
    const listed = reason ? !list.json.result &&
      list.json.error.data.reason === reason
      : list.json.result.tools.length === 0;
    t.check(call.json.error && call.json.error.data.reason ===
      (reason || 'not-permitted') && listed &&
      !r.forms.slice(forms).some(function (one) {
        // The gateway's own AuthZEN token is no exchange.
        return one.get('client_id') === 'edge' &&
          one.get('grant_type') !== 'client_credentials';
      }), '3d. refused, and nothing exchanged: ' + what,
    call.text + list.text);
    log.debug('Leaving refuse().');
    return call.json.error;
  };
  const no = await refuse('a no', function () {
    return { decision: false };
  });
  const absent = async function (as, what) {
    log.debug('Entering absent(). ' + what);
    const got = (await w.mcp(token, 'tools/call',
                             { name: 'nothing' })).json.error;
    got.data.tool = as.data.tool;
    t.equal(JSON.stringify(got), JSON.stringify(as),
            '3d. in the same words as a tool there is not: ' + what);
    log.debug('Leaving absent().');
  };
  await absent(no, 'a no');
  await refuse('a yes that is text', function () {
    return { decision: 'true' };
  });
  await refuse('an empty answer', function () {
    return {};
  });
  await refuse('an answer that is not JSON', function () {
    return 'yes';
  }, 'not-asked');
  const unasked = await refuse('an error that says yes', function () {
    return { status: HttpStatus.INTERNAL_SERVER_ERROR, decision: true };
  }, 'not-asked');
  await absent(unasked, 'no answer');
  r.reset();
  let yes = true;
  r.answer = function () {
    return { decision: yes };
  };
  const first = await w.mcp(token, 'tools/call', { name: 'notes.read' });
  yes = false;
  const second = await w.mcp(token, 'tools/call', { name: 'notes.read' });
  t.check(first.json.result && second.json.error,
    '3e. a yes is not remembered', second.text);
  r.reset();
  r.issue = function () {
    return { error: 'authorization_pending' };
  };
  const waits = await w.mcp(token, 'tools/call', { name: 'notes.read',
    _meta: { authorization_details: [DETAIL] } });
  t.check(waits.json.error.data.reason === 'approval-pending' &&
    r.forms.pop().get('authorization_details') === null,
    '3f. an exchange that waits is said to, and what a call names in _meta ' +
    'is not put in it', waits.text);
  await approvals(t, w, token);
  r.reset();
  r.registered.edge = r.registered.worker;
  const unknown = await w.mcp(token, 'tools/call', { name: 'notes.read' });
  t.check(unknown.json.error.data.reason === 'not-exchanged' &&
    unknown.json.error.data.error === 'invalid_client',
    '2. a client is known by its own key', unknown.text);
  await w.setup();
  log.debug('Leaving gateway().');
}

// A no that a person can lift, and one that nobody can: the agent asks for
// the approval, or, where the lab says so, the gateway does.
async function approvals(t, w, token) {
  log.debug('Entering approvals().');
  const r = w.realm;
  const ASK = { xacml_obligation: 'urn:sts:xacml:obligation:agent-approval',
                approval: 'ciba', approver: 'urn:uuid:alice' };
  const asking = function (properties) {
    return function () {
      return { decision: false, context: { obligations: [{ id: 'o',
        type: 'custom', properties: properties }] } };
    };
  };
  const MODERN = { 'mcp-protocol-version': '2026-07-28' };
  const ran = async function () {
    return (await w.at('/_calls')).json.calls.filter(function (one) {
      return one.kind === 'tool';
    }).length;
  };
  const call = async function (says, issue, params, headers, as) {
    log.debug('Entering call().');
    r.reset();
    r.answer = says;
    r.issue = issue || r.issue;
    const before = { forms: r.forms.length, asked: r.questions.length,
                     tools: await ran() };
    const got = await w.mcp(as || token, 'tools/call', Object.assign({
      name: 'notes.read' }, params), headers);
    const result = got.json.result || {};
    log.debug('Leaving call().');
    return { data: (got.json.error || {}).data || {}, text: got.text,
      result: result, state: result.resultType === 'input_required'
        ? String(result.requestState || '') : '',
      asked: r.questions.slice(before.asked),
      exchanged: r.forms.slice(before.forms).filter(function (one) {
        // The gateway's own AuthZEN token is no exchange.
        return one.get('client_id') === 'edge' &&
          one.get('grant_type') !== 'client_credentials';
      }), tools: await ran() - before.tools };
  };
  const pending = function () {
    return { error: 'authorization_pending' };
  };
  const approved = function (form) {
    return { claims: { aud: form.get('resource'), scope: form.get('scope'),
      act: { sub: EDGE, act: { sub: WORKER } }, relationshipId: 'd-1',
      sessionId: 's-2', authorization_details: JSON.parse(
        form.get('authorization_details')) } };
  };

  const bare = await call(asking(ASK), null,
    { _meta: { authorization_details: [DETAIL] } }, MODERN);
  t.check(bare.data.error === 'approval_required' && !bare.exchanged.length &&
    JSON.stringify(bare.data.approval) === JSON.stringify(
      { actions: ['read'], identifier: 'notes' }) &&
    bare.asked[0].asked.context.supported_obligations.join() === 'custom',
  '3g. a no that a person can lift says what to ask for, and exchanges ' +
    'nothing, whatever the call names', bare.text);
  const no = await call(asking({ xacml_obligation: 'urn:other' }));
  t.check(no.data.reason === 'not-permitted' && !no.exchanged.length,
    '3g. any other no is final', no.text);

  await w.setup({ gateway: { audience: GATEWAY, client: 'edge',
                             approvals: 'gateway' } });
  const args = { arguments: { amount: '10.00', note: 'n-1' } };
  const old = await call(asking(ASK), pending, args);
  t.check(old.data.error === 'approval_required' && !old.exchanged.length,
    '3h. where the gateway asks, a caller that could not send the call ' +
    'again is told as before', old.text);
  const final = await call(asking({ xacml_obligation: 'urn:other' }), pending,
                           args, MODERN);
  t.check(final.data.reason === 'not-permitted' && !final.exchanged.length,
    '3h. it asks nobody about a no that is final', final.text);
  const first = await call(asking(ASK), pending, args, MODERN);
  const form = first.exchanged[0] || new URLSearchParams();
  const entry = (JSON.parse(form.get('authorization_details')) || [{}])[0];
  t.check(!!first.state && first.exchanged.length === 1 && !first.tools &&
    form.get('subject_token') === token && entry.actions.join() === 'read' &&
    entry.identifier === 'notes' && entry.amount === '10.00' &&
    entry.details.note === 'n-1' && form.get('scope') === 'lab.read',
  '3h. it names the call in its own exchange, and the caller is to send it ' +
    'again', first.text + form);
  const back = Object.assign({ requestState: first.state }, args);
  const again = await call(asking(ASK), pending, back, MODERN);
  t.check(again.state === first.state && again.exchanged.length === 1 &&
    again.exchanged[0].get('authorization_details') ===
      form.get('authorization_details'),
  '3h. the same call again is the same transaction', again.text);
  const others = [
    ['with other arguments', { requestState: first.state,
      arguments: { amount: '99.00', note: 'n-1' } }],
    ['with a state somebody changed', Object.assign({}, back, {
      requestState: first.state.slice(0, -4) + 'AAAA' })],
    ['from another session', back, r.agent(GATEWAY, { sessionId: 's-9' })],
    ['on another delegation', back,
      r.agent(GATEWAY, { relationshipId: 'd-9' })]];
  for (const one of others) {
    const got = await call(asking(ASK), approved, one[1], MODERN, one[2]);
    t.check(got.data.reason === 'not-approved' && !got.exchanged.length &&
      !got.tools, '3h. a call ' + one[0] + ' is not that call', got.text);
  }
  const denied = await call(asking(ASK), function () {
    return { error: 'access_denied' };
  }, back, MODERN);
  t.check(denied.data.reason === 'not-approved' && !denied.tools,
    '3h. a person who says no ends it', denied.text);
  const taken = await call(asking({ xacml_obligation: 'urn:other' }), approved,
                           back, MODERN);
  t.check(taken.data.reason === 'not-permitted' && !taken.exchanged.length,
    '3h. and so does a realm that no longer permits it', taken.text);
  const yes = await call(asking(ASK), approved, back, MODERN);
  t.check(yes.tools === 1 && yes.result.isError === false,
    '3h. approved, the tool is called once, with the token for that call',
    yes.text);
  await w.setup();
  log.debug('Leaving approvals().');
}

async function tool(t, w) {
  log.debug('Entering tool().');
  const r = w.realm;
  const aud = TOOLS[1].audience;
  const forged = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const past = Math.floor(Date.now() / 1000) - 10;
  const agent = { act: { sub: WORKER }, relationshipId: 'd', sessionId: 's',
                  aud: aud, scope: 'lab.read' };
  const cases = [
    ['not-signed-by-the-realm', r.sign(agent, forged.privateKey)],
    ['another-issuer', r.agent(aud, { iss: 'https://other.example' })],
    ['expired', r.agent(aud, { exp: past })],
    ['expired', r.agent(aud, { exp: undefined })],
    ['another-audience', r.agent(TOOLS[0].audience)],
    ['another-audience', r.agent([aud, TOOLS[0].audience])],
    ['another-audience', r.agent(undefined)],
    ['not-an-agent', r.agent(aud, { act: undefined })],
    ['not-an-agent', r.agent(aud, { relationshipId: undefined })],
    ['no-token', '']];
  for (const one of cases) {
    const got = await w.tool(one[1]);
    t.check(got.status === HttpStatus.UNAUTHORIZED &&
      got.json.reason === one[0], '4a. ' + one[0], got.text);
  }
  const forbidden = [
    ['another-scope', { scope: 'lab.reading lab.search' }, {}],
    ['another-operation', { operations: ['list'] }, {}],
    ['not-what-was-approved', { authorization_details: [DETAIL] },
      { note: 'n-2' }],
    ['not-what-was-approved', { authorization_details: [DETAIL] },
      Object.assign({ more: 'x' }, ARGUMENTS)],
    ['not-what-was-approved', { authorization_details: [DETAIL] },
      { note: 'n-1' }],
    ['not-what-was-approved', { authorization_details: [Object.assign({},
      DETAIL, { actions: ['send'] })] }, ARGUMENTS],
    ['not-what-was-approved', { authorization_details: [Object.assign({},
      DETAIL, { identifier: 'other' })] }, ARGUMENTS],
    ['not-what-was-approved', { authorization_details: [DETAIL] }, {}],
    ['not-what-was-approved', { authorization_details: [DETAIL, DETAIL] },
      ARGUMENTS]];
  for (const one of forbidden) {
    const got = await w.tool(r.agent(aud, one[1]), one[2]);
    t.check(got.status === HttpStatus.FORBIDDEN &&
      got.json.reason === one[0], '4b. ' + one[0] + ' ' +
      JSON.stringify(one[2]), got.text);
  }
  const approved = r.agent(aud, { authorization_details: [DETAIL] });
  const wrong = await w.tool(approved, { note: 'n-2' });
  const many = await Promise.all(Array.from({ length: 8 }, function () {
    return w.tool(approved, ARGUMENTS);
  }));
  t.check(!wrong.json.ok && many.filter(function (one) {
    return one.json.ok;
  }).length === 1 && many.filter(function (one) {
    return one.json.reason === 'already-used';
  }).length === 7, '4c. an approved token does one thing once, and a refused ' +
    'call does not use it up', many.map(function (one) {
    return one.text;
  }).join());
  const plain = r.agent(aud);
  t.check((await w.tool(plain)).json.ok && (await w.tool(plain)).json.ok,
    '4d. one without a transaction is good until it expires');

  // A permission asked for by its identifier is on its API's token by name.
  const home = 'https://notes.example/';
  const door = GATEWAY + '/lab.enter';
  const declared = async function (scope) {
    await w.setup({ gateway: { audience: GATEWAY, client: 'edge',
      scope: door },
    tools: [Object.assign({}, TOOLS[1], { audience: home, scope: scope })] });
    const said = [];
    for (const one of ['lab.read', 'lab.reading', home + 'lab.read']) {
      const got = await w.tool(r.agent(home, { scope: one }));
      said.push(got.json.ok ? 'ok' : got.json.reason);
    }
    return said.join();
  };
  t.equal(await declared(home + 'lab.read'), 'ok,another-scope,another-scope',
    '4e. a declared permission is the name its own API gave it');
  t.equal(await declared('https://other.example/lab.read'),
    'another-scope,another-scope,another-scope',
    '4e. and not one of the same name at another API');
  r.forms.length = 0;
  await w.run({ script: 'list-and-read' });
  t.equal(r.forms.length && r.forms[0].get('scope'), door,
    '4e. an agent asks for the gateway\'s own scope there, where it has one');
  await w.setup({ agents: [{ name: 'worker', client: 'worker' },
    { name: 'helper', client: 'helper', audience: 'https://helper.example' }]
  });
  r.forms.length = 0;
  await w.run({ script: 'delegate-child', child: 'helper' });
  t.equal(r.forms.slice(0, 2).map(function (one) {
    return [one.get('client_id'), one.get('resource'),
            one.get('scope')].join(' ');
  }).join(), 'worker https://helper.example openid,helper ' + GATEWAY +
    ' lab.read', '4f. an agent with an address of its own is handed a token ' +
    'for it, and exchanges that one for the gateway');
  await w.setup();

  const seen = [];
  w.lab.labs.get('default').tools.check(async function (call) {
    seen.push(call.headers['txn-token']);
    return call.headers['txn-token'] === 'bad' ? 'another-transaction' : '';
  });
  const value = r.txn('d-1');
  const passed = await w.mcp(r.agent(GATEWAY), 'tools/call',
    { name: 'notes.read' }, { 'txn-token': value });
  const bad = await w.mcp(r.agent(GATEWAY), 'tools/call',
    { name: 'notes.read' }, { 'txn-token': 'bad' });
  t.check(passed.json.result && passed.json.result.structuredContent.txn ===
    't-1' && /^transaction-token: /.test(bad.json.error.data.error) &&
    seen.join() === value,
    '4e. a check added to the tool reads the Transaction Token the gateway ' +
      'passed on, after the lab\'s own', seen.join() + bad.text);
  w.lab.labs.get('default').tools.checks.pop();

  const through = async function (more) {
    return w.mcp(r.agent(GATEWAY), 'tools/call', { name: 'notes.read' },
                 more);
  };
  const child = await through({ 'txn-token': r.txn('d-1') });
  const same = await through({ 'txn-token': r.txn('d-2') });
  t.check(child.json.result && same.json.result,
    '4f. the gateway\'s token is of the Transaction Token\'s delegation or ' +
      'of one below it', child.text + same.text);
  const others = [];
  for (const one of [r.txn('d-3'), r.txn('d-1', { sub: 'bob' }),
    r.txn('d-1', { scope: 'lab.search' }), r.txn('d-1',
      { aud: 'https://other.example' }), r.agent(GATEWAY)]) {
    others.push((await through({ 'txn-token': one })).json.error);
  }
  t.check(others.every(function (one) {
    return one && /^transaction-token: /.test(one.data.error);
  }), '4f. and of no other, nor another person\'s, nor for another scope ' +
    'or domain, nor an access token', JSON.stringify(others));
  await w.setup({ tools: [TOOLS[0], Object.assign({ transactionToken: true },
    TOOLS[1])] });
  const absent = await through({});
  const there = await through({ 'txn-token': r.txn('d-1') });
  await w.setup();
  const free = await through({});
  t.check(absent.json.error && absent.json.error.data.error ===
    'transaction-token: no Transaction Token' && there.json.result &&
    free.json.result, '4g. a tool that asks for one is not called without ' +
    'it, and any other is', absent.text + there.text + free.text);
  log.debug('Leaving tool().');
}

async function scripts(t, w) {
  log.debug('Entering scripts().');
  const played = [];
  for (const name of Object.keys(AgentRunner.SCRIPTS)) {
    let r = await w.run({ script: name, child: 'helper',
                          outsideTool: 'directory.search' });
    if (r.json.status === 'waiting') {
      r = await w.run({ run: r.json.run });
    }
    played.push(name + ':' + r.json.ran + ':' + r.json.status + ':' +
                (r.json.steps || []).length);
  }
  t.check(played.join() === 'list-and-read:true:done:2,' +
    'call-needs-approval:true:done:2,delegate-child:true:done:1,' +
    'call-outside-delegation:true:done:2,forward-human-token:true:done:1,' +
    'replay-approval:true:done:3,use-after-revoke:true:done:2',
    '5a. all seven scripts play', played.join());
  const wrong = [{ script: 'invented' }, { script: 'constructor' },
    { script: 'list-and-read', subjectToken: '' },
    { script: 'list-and-read', tool: 'none' },
    { script: 'call-outside-delegation' }, { script: 'delegate-child' },
    { run: 'none' }];
  const said = [];
  for (const body of wrong) {
    const r = await w.run(body);
    said.push(r.status === HttpStatus.BAD_REQUEST && r.json.ran === false);
  }
  said.push((await w.run({ script: 'list-and-read' }, 'nobody')).status ===
    HttpStatus.BAD_REQUEST);
  t.check(said.every(Boolean), '5b. what cannot be played says so',
          said.join());
  const waits = await w.run({ script: 'use-after-revoke' });
  const both = await Promise.all([w.run({ run: waits.json.run }),
    w.run({ run: waits.json.run })]);
  t.check(both.filter(function (one) {
    return one.json.ran;
  }).length === 1, '5c. a waiting run goes on once, of two at once');
  const mine = await w.run({ script: 'use-after-revoke' });
  t.check((await w.run({ run: mine.json.run }, 'helper')).status ===
    HttpStatus.BAD_REQUEST, '5d. and not by another agent');
  const direct = w.realm.agent(GATEWAY);
  const task = await w.at('/a2a/tasks', { tool: 'notes.read' },
    { authorization: 'Bearer ' + direct });
  t.check(task.status === HttpStatus.UNAUTHORIZED &&
    task.json.reason === 'not-handed-on',
    '5e. a task is taken only from another agent', task.text);
  log.debug('Leaving scripts().');
}

async function shapes(t, w) {
  log.debug('Entering shapes().');
  const token = w.realm.agent(GATEWAY);
  const init = await w.mcp(token, 'initialize');
  const none = await w.mcp('', 'initialize');
  const person = await w.mcp(w.realm.sign({ aud: GATEWAY }), 'tools/list');
  const odd = await w.mcp(token, 'tools/rename');
  const lost = await w.mcp(token, 'tools/call', { name: 'none' });
  const text = await w.at('/mcp', 'not json');
  const note = await w.at('/mcp', { jsonrpc: '2.0',
    method: 'notifications/initialized' }, { authorization: 'Bearer ' +
    token });
  t.check(init.json.result.capabilities.tools &&
    none.status === HttpStatus.UNAUTHORIZED &&
    /Bearer/.test(none.headers.get('www-authenticate')) &&
    person.json.error.data.reason === 'not-an-agent' &&
    odd.json.error.code === -32601 && lost.json.error.code === -32001 &&
    text.json.error.code === -32700 && note.status === HttpStatus.ACCEPTED,
    '6a. MCP over HTTP', [init, none, person, odd, lost, text, note].map(
      function (one) {
        return one.status + one.text;
      }).join());
  const ask = function (value, name) {
    log.debug('Entering ask().');
    log.debug('Leaving ask().');
    return w.at('/ext-authz', { method: 'tools/call',
      params: { name: name } }, { authorization: 'Bearer ' + value });
  };
  const yes = await ask(token, 'notes.read');
  const unknown = await ask(token, 'none');
  const nobody = await ask('x', 'notes.read');
  w.realm.answer = function () {
    return { decision: false };
  };
  const no = await ask(token, 'notes.read');
  w.realm.reset();
  t.check([yes, unknown, nobody, no].map(function (one) {
    return one.status;
  }).join() === '200,403,401,403',
  '6b. another gateway gets the realm\'s answer');
  const model = await w.at('/llm/v1/chat/completions', { model: 'm',
    tools: [{ type: 'function', function: { name: 'notes.read' } }] });
  const idle = await w.at('/llm/v1/chat/completions', {});
  t.check(model.json.choices[0].message.tool_calls[0].function.name ===
    'notes.read' && idle.json.choices[0].finish_reason === 'stop',
    '6c. the model calls the tool it is offered', model.text);
  const page = await w.at('/');
  t.check(page.status === HttpStatus.OK && !/<script/i.test(page.text) &&
    page.text.indexOf('forward-human-token') > 0,
    '6d. a page without a script says what there is');
  log.debug('Leaving shapes().');
}

async function bounds(t, w) {
  log.debug('Entering bounds().');
  const all = (await w.at('/_calls')).text;
  t.check(all.indexOf('eyJ') < 0 && all.indexOf('bearerHash') > 0,
    '7a. the call log holds hashes and no token');
  await w.setup({ lab: 'second' });
  const second = await w.at('/labs/second/_calls');
  t.check(second.json.calls.length === 0 && (await w.at('/_calls')).json.calls
    .length > 0, '7b. a second lab has its own log', second.text);
  const lab = w.lab.labs.get('second');
  for (let i = 0; i <= CompanionProperties.LAB_CALLS; i += 1) {
    lab.note({ kind: 'n' + i });
  }
  t.check(lab.calls.length === CompanionProperties.LAB_CALLS &&
    lab.calls[0].kind === 'n1', '7c. the log keeps the newest');
  for (let i = 0; i < CompanionProperties.LABS; i += 1) {
    await w.setup({ lab: 'l' + i });
  }
  t.check(w.lab.labs.size === CompanionProperties.LABS &&
    !w.lab.labs.has('default') && w.lab.labs.has('l0'),
    '7d. a new lab replaces the oldest', String(w.lab.labs.size));
  log.debug('Leaving bounds().');
}

// A token nobody could look at, because the realm's keys could not be read, is
// not a bad token.
async function unread(t, w) {
  log.debug('Entering unread().');
  const r = w.realm;
  const token = r.agent(GATEWAY);
  const own = r.agent(TOOLS[1].audience);
  const task = { tool: 'notes.read' };
  const chain = { act: { sub: EDGE, act: { sub: WORKER } } };
  const doors = async function () {
    log.debug('Entering doors().');
    const bearer = function (one) {
      return { authorization: 'Bearer ' + one };
    };
    const list = await w.mcp(token, 'tools/list');
    const call = await w.mcp(token, 'tools/call', { name: 'notes.read' });
    const tool = await w.tool(own);
    const check = await w.at('/ext-authz', { jsonrpc: '2.0', id: 1,
      method: 'tools/call', params: { name: 'notes.read' } }, bearer(token));
    const said = await w.at('/a2a/tasks', task,
                            bearer(r.agent(GATEWAY, chain)));
    log.debug('Leaving doors().');
    return [list, call].map(function (one) {
      return one.status + ' ' + (one.json.error
        ? one.json.error.data.reason : 'yes');
    }).concat([tool, check, said].map(function (one) {
      return one.status + ' ' + (one.json.reason || '');
    })).join(', ');
  };
  r.reset();
  await w.setup();
  t.equal(await doors(), '200 yes, 200 yes, 200 , 200 , 200 ',
    '8a. with the realm\'s keys, each door lets the caller in');
  r.keysDown = true;
  await w.setup();
  const forms = r.forms.length;
  t.equal(await doors(), '200 not-asked, 200 not-asked, 503 not-asked, 503 ' +
    ', 503 not-asked', '8b. without them, each says that it could not ask');
  t.equal(r.forms.length, forms, '8c. and nothing was exchanged');
  r.keysDown = false;
  const forged = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const bad = await w.mcp(r.sign({ aud: GATEWAY }, forged.privateKey),
                          'tools/list');
  t.check(bad.status === HttpStatus.UNAUTHORIZED &&
    bad.json.error.data.reason === 'not-signed-by-the-realm',
  '8d. and a token that is bad is refused as one', bad.text);
  t.equal(await doors(), '200 yes, 200 yes, 200 , 200 , 200 ',
    '8e. with the keys back, each lets the caller in, and nothing was kept');
  log.debug('Leaving unread().');
}

async function run(t) {
  log.debug('Entering run().');
  const w = await world();
  try {
    t.log.info('=== 1. setting up ===');
    await settingUp(t, w);
    t.log.info('=== 2, 3. the gateway ===');
    await gateway(t, w);
    t.log.info('=== 5. the scripts ===');
    await scripts(t, w);
    t.log.info('=== 6. the shapes ===');
    await shapes(t, w);
    t.log.info('=== 4. the tool ===');
    await tool(t, w);
    t.log.info('=== 8. keys that cannot be read ===');
    await unread(t, w);
    t.log.info('=== 7. the bounds ===');
    await bounds(t, w);
  } finally {
    w.server.close();
    w.realm.server.close();
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_lab',
  describe: 'the companion\'s agent lab (#3028): the gateway asks the realm ' +
    'and remembers nothing, a tool takes its own token once, and seven ' +
    'scripts play',
  run: run,
  // The stand-in realm and the lab, for `agent_lab_parties.js`.
  WORKER: WORKER,
  world: world
};
